//! `Sign` on the snap socket. The key is the peer's own (its kernel uid), polkit is asked once per call about the
//! peer's process (`unix-process` on its pidfd and uid, `AllowUserInteraction`) and the answer is never kept. The
//! parse, the signing by storage kind and the audit entry are the bus service's own code
//! ([`crate::dbus`]): only who the caller is and how polkit is asked differ.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use crate::app_id::AppIdOutcome;
use crate::audit::{AuditSink, Caller, Outcome, PeerLabel};
use crate::creds::Credentials;
use crate::dbus::{audit_parts, parse_sign_request, record_sign, sign_entry, sign_with_record};
use crate::dialog::clean;
use crate::dialog::message::{Operation, Program, details};
use crate::error::ServiceError;
use crate::polkit::{ACTION_ID, AuthError, ProcessAuthorizer, process_has_exited};
use crate::program::snap_program;
use crate::remembered::{Remembered, Subject, identity_of};
use crate::store::Policy;
use crate::store::{KeyStore, StoreError};
use crate::tpm::TpmAccess;

/// What signing needs besides the store: polkit, the journal, and the two ways a key is read.
#[derive(Clone)]
pub struct Signing {
    pub authorizer: Arc<dyn ProcessAuthorizer>,
    pub sink: Arc<dyn AuditSink>,
    pub key_creds: Option<Arc<dyn Credentials>>,
    pub tpm: Arc<dyn TpmAccess>,
    /// The remembered approvals, shared with the bus service: one table for both.
    pub remembered: Arc<Remembered>,
}

/// One admitted connection: everything the kernel said about its peer, and nothing the peer said.
pub(super) struct Session {
    pub store: Arc<KeyStore>,
    pub signing: Option<Signing>,
    pub uid: u32,
    pub pid: u32,
    pub label: PeerLabel,
    pub pidfd: OwnedFd,
}

impl Session {
    /// The call: validate, find the peer's key, ask polkit, sign, record one entry, then reply.
    ///
    /// # Errors
    /// The D-Bus error of the bus method for the same case; `AuthorizationUnavailable` when the service has no
    /// signing set up.
    pub(super) async fn sign(
        &self,
        id: &str,
        mechanism: u32,
        hash: u32,
        salt_len: u32,
        data: &[u8],
    ) -> Result<Vec<u8>, ServiceError> {
        let request = parse_sign_request(id, mechanism, hash, salt_len, data)
            .map_err(|e| ServiceError::from(&e))?;
        let (key_id, audit_mechanism) = audit_parts(&request.id, &request.mechanism)?;
        let signing = self
            .signing
            .as_ref()
            .ok_or(ServiceError::AuthorizationUnavailable)?;
        // A missing key or another uid's key: no polkit call, no entry, as on the bus.
        let key = match self.store.get(self.uid, &request.id) {
            Err(StoreError::NotFound) => return Err(ServiceError::NoSuchKey),
            other => other.map_err(|e| ServiceError::from(&e)),
        };
        if let Ok(record) = &key {
            crate::audit::report_policy_fallback(signing.sink.as_ref(), record);
        }
        let kind = key.as_ref().ok().map(crate::store::Record::kind);
        let (outcome, result, unasked) = self.attempt(signing, key, &request, data).await;
        let caller = Caller {
            uid: self.uid,
            pid: self.pid,
        };
        let entry = sign_entry(
            (outcome, Some(caller), kind),
            key_id,
            audit_mechanism,
            AppIdOutcome::Undetermined,
            &result,
        )
        .with_socket_peer(self.label.clone());
        let entry = if unasked {
            entry.with_remembered()
        } else {
            entry
        };
        record_sign(&signing.sink, entry, result).await
    }

    /// Polkit, then the signature. A `15s` key of a peer on pidfs goes through the remembered approval (the same
    /// table as the bus): the peer's pidfd gives the identity. Returns the outcome, the reply and whether the
    /// signature was made without asking.
    async fn attempt(
        &self,
        signing: &Signing,
        key: Result<crate::store::Record, ServiceError>,
        request: &crate::dbus::SignRequest,
        data: &[u8],
    ) -> (Outcome, Result<Vec<u8>, ServiceError>, bool) {
        let sign = |record: &crate::store::Record| {
            sign_with_record(
                signing.tpm.as_ref(),
                signing.key_creds.as_deref(),
                record,
                request.mechanism,
                data,
            )
        };
        if let Ok(record) = &key
            && record.policy() == Policy::Fifteen
            && let Some(identity) = identity_of(self.pidfd.as_fd())
        {
            let subject = Subject {
                identity,
                uid: self.uid,
                owner: self.uid,
                key: request.id.clone(),
            };
            let ran = signing
                .remembered
                .run(
                    &subject,
                    &self.pidfd,
                    || self.authorize(signing, &request.id, Operation::SignRemembered),
                    || sign(record),
                )
                .await;
            return (ran.outcome, ran.result, ran.unasked);
        }
        match self.authorize(signing, &request.id, Operation::Sign).await {
            Ok(()) => {
                let signed = key.and_then(|record| sign(&record));
                let outcome = if signed.is_ok() {
                    Outcome::Signed
                } else {
                    Outcome::SigningFailed
                };
                (outcome, signed, false)
            }
            Err(AuthError::Denied) => (Outcome::Denied, Err(ServiceError::PolkitDenied), false),
            Err(AuthError::BadSender | AuthError::Unavailable(_)) => (
                Outcome::AuthorizationUnavailable,
                Err(ServiceError::AuthorizationUnavailable),
                false,
            ),
        }
    }

    /// One polkit question about the peer's process. A peer that has exited is not asked about: its pidfd names
    /// nothing any more.
    async fn authorize(
        &self,
        signing: &Signing,
        id: &str,
        operation: fn(Option<clean::KeyId>) -> Operation,
    ) -> Result<(), AuthError> {
        if process_has_exited(self.pidfd.as_fd()) {
            return Err(AuthError::Unavailable("the peer has exited".to_owned()));
        }
        // The snap socket looks up no Flatpak app-id and reads no `comm`: only its label can name the caller.
        let program =
            snap_program(Some(self.label.as_str().as_bytes())).unwrap_or(Program::Unknown);
        let details = details(&program, &operation(clean::key_id(id)));
        signing
            .authorizer
            .authorize_process(self.pidfd.as_fd(), self.uid, ACTION_ID, &details)
            .await
    }
}
