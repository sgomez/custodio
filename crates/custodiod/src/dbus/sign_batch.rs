//! `SignBatch`: several signatures with one key under one polkit question, all or none.
//!
//! Order: the arguments, the caller, the key among the caller's keys, then one question under its own action. After an
//! approval the items are signed in order on a thread of their own, so the bus keeps answering; the first failure ends
//! the call and no signature is returned. The remembered approval of a `15s` key is neither used nor created. Until the
//! journal has its own batch operation the call leaves one entry with the signing fields of `Sign`.

use std::sync::Arc;

use super::{
    Custodio, audit_parts, parse_sign_batch_request, record_sign, sign_entry, sign_with_record,
};
use crate::app_id::AppIdOutcome;
use crate::audit::{Caller, Outcome};
use crate::credentials::CallerCredentials;
use crate::error::ServiceError;
use crate::offload::run_on_thread;
use crate::polkit::{AuthError, Authorizer, BATCH_ACTION_ID};
use crate::sign::Mechanism;
use crate::store::{Kind as StorageKind, Record, StoreError};

/// What a batch records: the outcome, the caller if known, the reply and the storage kind of the record read.
type Attempt = (
    Outcome,
    Option<Caller>,
    Result<Vec<Vec<u8>>, ServiceError>,
    Option<StorageKind>,
);

/// The items and how to sign them.
struct Job {
    mechanism: Mechanism,
    items: Vec<Vec<u8>>,
    title: Option<crate::dialog::clean::Title>,
}

impl<A: Authorizer + Sync, C: CallerCredentials + Sync> Custodio<A, C> {
    /// The `SignBatch` call after the bus handed over the sender.
    ///
    /// # Errors
    /// As `Sign` for the key, polkit and each signature; [`ServiceError::InvalidArgs`] for a bad argument;
    /// [`ServiceError::AuditUnavailable`] if the entry could not be recorded (no signature is returned then).
    pub async fn sign_batch_call(
        &self,
        sender: Option<&str>,
        id: &str,
        params: (u32, u32, u32),
        items: Vec<Vec<u8>>,
        title: &str,
    ) -> Result<Vec<Vec<u8>>, ServiceError> {
        let request = parse_sign_batch_request(id, params, &items, title)
            .map_err(|e| ServiceError::from(&e))?;
        let (key_id, audit_mechanism) = audit_parts(&request.sign.id, &request.sign.mechanism)?;
        let job = Job {
            mechanism: request.sign.mechanism,
            items,
            title: request.title,
        };
        let Some((attempt, app_id)) = self.batch_attempt(sender, id, job).await else {
            return Err(ServiceError::NoSuchKey);
        };
        let (outcome, caller, result, kind) = attempt;
        // The entry is the one of a `Sign`: it never holds a signature.
        let shown = result.as_ref().map(|_| Vec::new()).map_err(|e| *e);
        let entry = sign_entry(
            (outcome, caller, kind),
            key_id,
            audit_mechanism,
            app_id,
            &shown,
        );
        record_sign(&self.sink, entry, shown).await?;
        result
    }

    /// Caller, key, polkit and signing. `None`: the caller has no such key; nothing is asked or recorded.
    async fn batch_attempt(
        &self,
        sender: Option<&str>,
        id: &str,
        job: Job,
    ) -> Option<(Attempt, AppIdOutcome)> {
        let Some((sender, caller, pidfd, label)) = self.known_caller(sender).await else {
            let attempt = (
                Outcome::AuthorizationUnavailable,
                None,
                Err(ServiceError::AuthorizationUnavailable),
                None,
            );
            return Some((attempt, AppIdOutcome::Undetermined));
        };
        if self.deletes.is_unusable(caller.uid, id) {
            return None;
        }
        let key = match self.store.get(caller.uid, id) {
            Err(StoreError::NotFound) => return None,
            other => other.map_err(|e| ServiceError::from(&e)),
        };
        if let Ok(record) = &key {
            crate::audit::report_policy_fallback(self.sink.as_ref(), record);
        }
        let who = self.who((&pidfd, &label), caller.uid).await;
        let kind = key.as_ref().ok().map(Record::kind);
        let details = who.batch_details(id, job.items.len(), job.title.clone());
        let asked = self
            .authorizer
            .authorize(sender, BATCH_ACTION_ID, &details)
            .await;
        let attempt = match asked {
            Ok(()) => {
                let result = self.sign_all(key, job).await;
                let outcome = if result.is_ok() {
                    Outcome::Signed
                } else {
                    Outcome::SigningFailed
                };
                (outcome, Some(caller), result, kind)
            }
            Err(AuthError::Denied) => (
                Outcome::Denied,
                Some(caller),
                Err(ServiceError::PolkitDenied),
                kind,
            ),
            Err(AuthError::BadSender | AuthError::Unavailable(_)) => (
                Outcome::AuthorizationUnavailable,
                Some(caller),
                Err(ServiceError::AuthorizationUnavailable),
                kind,
            ),
        };
        Some((attempt, who.app_id))
    }

    /// Signs the items in order on a thread of their own; the first failure ends it.
    async fn sign_all(
        &self,
        key: Result<Record, ServiceError>,
        job: Job,
    ) -> Result<Vec<Vec<u8>>, ServiceError> {
        let record = key?;
        let tpm = Arc::clone(&self.tpm);
        let creds = self.key_creds.clone();
        let signed = run_on_thread(move || {
            job.items
                .iter()
                .map(|item| {
                    sign_with_record(tpm.as_ref(), creds.as_deref(), &record, job.mechanism, item)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .await;
        signed.unwrap_or(Err(ServiceError::Internal))
    }
}
