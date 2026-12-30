//! The `com.rfirma.Custodio1` D-Bus service: list keys with their certificates, import a `.p12`, sign.
//!
//! Every `Sign` call for one of the caller's keys asks polkit and never caches the answer. Argument parsing lives in
//! plain functions ([`parse_sign_request`], [`parse_import_request`]) so it can be fuzzed.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use zbus::interface;
use zbus::message::Header;

use crate::app_id::AppIdOutcome;
use crate::app_id_source::{AppIdSource, GuardedSource};
use crate::audit::{AuditMechanism, AuditSink, Caller, Entry, KeyId, Outcome};
use crate::credentials::CallerCredentials;
use crate::creds::Credentials;
use crate::dialog::message::Operation;
use crate::error::ServiceError;
use crate::import::{P12Decoder, RealDecoder};
use crate::offload::run_on_thread;
use crate::polkit::{ACTION_ID, AuthError, Authorizer};
use crate::program::{Identifier, NoSource};
use crate::remembered::{Identity, Remembered, Subject, identity_of};
use crate::sign::Mechanism;
use crate::storage::Diagnosis;
use crate::store::{KeyStore, Kind as StorageKind, Policy, Record, StoreError};
use crate::tpm::TpmAccess;
use crate::tpm::open::NoTpm;

pub use custodio_client::{BUS_NAME, OBJECT_PATH};
pub use replace::parse_replace_request;

/// `CKM_RSA_PKCS`.
pub const CKM_RSA_PKCS: u32 = 0x0001;
/// `CKM_RSA_PKCS_PSS`.
pub const CKM_RSA_PKCS_PSS: u32 = 0x000D;
/// `CKM_ECDSA`.
pub const CKM_ECDSA: u32 = 0x1041;
/// `CKM_SHA256`.
pub const CKM_SHA256: u32 = 0x0250;
/// `CKM_SHA384`.
pub const CKM_SHA384: u32 = 0x0260;
/// `CKM_SHA512`.
pub const CKM_SHA512: u32 = 0x0270;

const CERT_SUFFIX: &str = "-cert";
/// Keeps `<id>-cert` within the key store's id length limit.
const MAX_ID_LEN: usize = 64 - CERT_SUFFIX.len();
/// Largest data to sign: a `DigestInfo` or digest is far smaller.
const MAX_SIGN_DATA_LEN: usize = 1024;
/// Largest message that can carry a legal `Sign` (header about 150 bytes, an id, three words, the data: under 1.5 KiB),
/// with room for the sender and destination fields. The snap socket's message bound is this value.
pub const MAX_SIGN_MESSAGE_LEN: usize = 4096;
/// Largest password accepted for a `.p12`.
const MAX_PASSWORD_LEN: usize = 1024;

/// The key id and mechanism for the audit entry of a checked request.
pub(crate) fn audit_parts(
    id: &str,
    mechanism: &Mechanism,
) -> Result<(KeyId, AuditMechanism), ServiceError> {
    let key_id = KeyId::new(id).map_err(|_| ServiceError::AuditUnavailable)?;
    Ok((key_id, AuditMechanism::from(mechanism)))
}

/// The entry of one `Sign` call, bus or socket: the outcome, the caller if known and the storage kind of the record
/// read, with the app-id case and the details of a failure.
pub(crate) fn sign_entry(
    (outcome, caller, kind): (Outcome, Option<Caller>, Option<StorageKind>),
    key_id: KeyId,
    mechanism: AuditMechanism,
    app_id: AppIdOutcome,
    result: &Result<Vec<u8>, ServiceError>,
) -> Entry {
    let entry = match caller {
        Some(caller) => Entry::new(outcome, caller, key_id, Some(mechanism)),
        None => Entry::without_caller(key_id, Some(mechanism)),
    }
    .with_app_id(app_id);
    sign_kind::sign_details(entry, kind, result)
}

/// Records `entry` and only then gives the reply: if it cannot be recorded nothing is returned but
/// `AuditUnavailable`.
pub(crate) async fn record_sign(
    sink: &Arc<dyn AuditSink>,
    entry: Entry,
    result: Result<Vec<u8>, ServiceError>,
) -> Result<Vec<u8>, ServiceError> {
    let sink = Arc::clone(sink);
    match run_on_thread(move || sink.record(&entry)).await {
        Some(Ok(())) => result,
        _ => Err(ServiceError::AuditUnavailable),
    }
}

/// What a `Sign` call records: the outcome, the caller if known, the reply, and the storage kind of the record that
/// was read (none when no record was read).
type Attempt = (
    Outcome,
    Option<Caller>,
    Result<Vec<u8>, ServiceError>,
    Option<StorageKind>,
    bool,
);

/// A caller the bus named: the sender, its credentials, the pidfd the bus pinned, if any, and the connection's
/// security label bytes, if the bus gave one.
type Known<'a> = (&'a str, Caller, Option<OwnedFd>, Option<Vec<u8>>);

/// The object served at [`OBJECT_PATH`].
pub struct Custodio<A, C> {
    store: Arc<KeyStore>,
    authorizer: A,
    credentials: C,
    sink: Arc<dyn AuditSink>,
    /// The credential service that encrypts and decrypts stored keys (not the bus `credentials`).
    key_creds: Option<Arc<dyn Credentials>>,
    /// How the TPM is reached for an import. Without a call to [`Custodio::with_tpm`] the machine has none.
    tpm: Arc<dyn TpmAccess>,
    decoder: Arc<dyn P12Decoder>,
    app_ids: Option<GuardedSource>,
    programs: Identifier<NoSource>,
    deletes: delete_state::DeleteState,
    remembered: Arc<Remembered>,
    storage: Diagnosis,
}

impl<A, C> Custodio<A, C> {
    #[must_use]
    pub fn new(
        store: Arc<KeyStore>,
        authorizer: A,
        credentials: C,
        sink: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            store,
            authorizer,
            credentials,
            sink,
            key_creds: None,
            tpm: Arc::new(NoTpm),
            decoder: Arc::new(RealDecoder),
            app_ids: None,
            programs: Identifier::new(NoSource),
            deletes: delete_state::DeleteState::default(),
            remembered: Remembered::new(),
            storage: Diagnosis::default(),
        }
    }

    /// Shares the remembered approvals with another entry point (the snap socket), or gives a test a clock of
    /// its own. Without it the service has its own, on the shipped clock.
    #[must_use]
    pub fn with_remembered(mut self, remembered: Arc<Remembered>) -> Self {
        self.remembered = remembered;
        self
    }

    /// The result `StateStorage` returns.
    #[must_use]
    pub const fn with_state_storage(mut self, storage: Diagnosis) -> Self {
        self.storage = storage;
        self
    }

    /// Sets the credential service that protects stored keys. Without one, an import or a signature
    /// fails with an internal error: a key is never stored or read in the clear.
    #[must_use]
    pub fn with_key_credentials(mut self, creds: Arc<dyn Credentials>) -> Self {
        self.key_creds = Some(creds);
        self
    }

    /// Sets how the TPM is reached: the daemon passes the production access point, tests a software or faulty TPM.
    #[must_use]
    pub fn with_tpm(mut self, tpm: Arc<dyn TpmAccess>) -> Self {
        self.tpm = tpm;
        self
    }

    /// Replaces the `.p12` decoder. Production uses the real parser; tests count the calls.
    #[must_use]
    pub fn with_decoder(mut self, decoder: Arc<dyn P12Decoder>) -> Self {
        self.decoder = decoder;
        self
    }

    /// Sets where the flatpak app-id of a caller is read from. Without one every entry says the
    /// app-id could not be determined. The app-id only goes into the entry: it never changes a reply,
    /// the polkit request or the store.
    #[must_use]
    pub fn with_app_id_source(mut self, source: impl AppIdSource + 'static) -> Self {
        self.app_ids = Some(GuardedSource::new(source));
        self
    }

    /// Replaces the reader of a caller's `/proc/<pid>/comm` that names a native program. Tests give a name no
    /// process can have, or none.
    #[must_use]
    pub fn with_comm_reader(
        mut self,
        reader: impl Fn(u32) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        self.programs = self.programs.with_comm_reader(reader);
        self
    }

    /// As [`with_app_id_source`](Self::with_app_id_source), with a source that is already guarded
    /// (tests choose its deadline).
    #[must_use]
    pub fn with_guarded_app_id_source(mut self, source: GuardedSource) -> Self {
        self.app_ids = Some(source);
        self
    }
}

impl<A: Authorizer + Sync, C: CallerCredentials + Sync> Custodio<A, C> {
    /// The `Sign` call after the bus handed over the sender: validate, look up the caller, ask polkit,
    /// sign, then record exactly one entry. The reply is built only after the entry is recorded; if
    /// that fails nothing is returned but an error.
    ///
    /// # Errors
    /// A D-Bus error for a refused or failed call, [`ServiceError::AuditUnavailable`] if the entry could
    /// not be recorded.
    pub async fn sign_call(
        &self,
        sender: Option<&str>,
        id: &str,
        mechanism: u32,
        hash: u32,
        salt_len: u32,
        data: &[u8],
    ) -> Result<Vec<u8>, ServiceError> {
        let request = parse_sign_request(id, mechanism, hash, salt_len, data)
            .map_err(|e| ServiceError::from(&e))?;
        let (key_id, audit_mechanism) = audit_parts(&request.id, &request.mechanism)?;
        // A missing key or another uid's key is refused here: no polkit call and no entry. The
        // entry would add nothing the caller does not know, and `NoSuchKey` must look the same
        // for both. See `docs/decisions.md`.
        let Some(((outcome, caller, result, kind, unasked), app_id)) =
            self.attempt(sender, &request, data).await?
        else {
            return Err(ServiceError::NoSuchKey);
        };
        let entry = sign_entry(
            (outcome, caller, kind),
            key_id,
            audit_mechanism,
            app_id,
            &result,
        );
        let entry = if unasked {
            entry.with_remembered()
        } else {
            entry
        };
        record_sign(&self.sink, entry, result).await
    }

    /// The caller of a call, when the bus names one: the sender, its credentials and the pinned pidfd.
    async fn known_caller<'a>(&self, sender: Option<&'a str>) -> Option<Known<'a>> {
        let sender = sender?;
        let pinned = self.credentials.pinned_with_label(sender).await.ok()?;
        Some((sender, pinned.caller, pinned.pidfd, pinned.label))
    }

    /// The app-id case of a caller, asked once per call and never later than the lookup deadline. No
    /// pinned process or no source is `Undetermined`. It is only recorded, never acted on.
    async fn app_id_of(&self, pidfd: Option<&OwnedFd>, uid: u32) -> AppIdOutcome {
        match (&self.app_ids, pidfd) {
            (Some(source), Some(pidfd)) => source.app_id(pidfd, uid).await,
            _ => AppIdOutcome::Undetermined,
        }
    }

    /// The owner of this call: the uid the bus reports for the sender, never an argument.
    async fn owner(&self, sender: Option<&str>) -> Result<u32, ServiceError> {
        let sender = sender.ok_or(ServiceError::AuthorizationUnavailable)?;
        self.credentials
            .credentials(sender)
            .await
            .map(|c| c.uid)
            .map_err(|_| ServiceError::AuthorizationUnavailable)
    }

    /// `ListKeys` after the bus handed over the sender: `(id, key type, storage kind, DER certificate)` of every
    /// key of the caller. Asks no polkit.
    ///
    /// # Errors
    /// [`ServiceError::AuthorizationUnavailable`] if the caller is unknown; [`ServiceError::Internal`]
    /// if the store cannot be read or a key has no readable certificate or a readable type.
    pub async fn list_keys_call(
        &self,
        sender: Option<&str>,
    ) -> Result<Vec<ListedKey>, ServiceError> {
        let owner = self.owner(sender).await?;
        list_owned(&self.store, owner, &|id| {
            self.deletes.is_unusable(owner, id)
        })
    }

    /// Credentials, the caller's key, polkit and signing, with the outcome to record and the app-id
    /// case of the caller. `Ok(None)`:
    /// the caller has no key with this id; nothing is recorded and polkit was not asked.
    async fn attempt(
        &self,
        sender: Option<&str>,
        request: &SignRequest,
        data: &[u8],
    ) -> Result<Option<(Attempt, AppIdOutcome)>, ServiceError> {
        let unavailable = || ServiceError::AuthorizationUnavailable;
        let Some((sender, caller, pidfd, label)) = self.known_caller(sender).await else {
            let attempt = (
                Outcome::AuthorizationUnavailable,
                None,
                Err(unavailable()),
                None,
                false,
            );
            return Ok(Some((attempt, AppIdOutcome::Undetermined)));
        };
        // Only the caller's own keys are looked at. Any other store failure is reported after
        // polkit, as a failed signature, as before.
        if self.deletes.is_unusable(caller.uid, &request.id) {
            return Ok(None);
        }
        let key = match self.store.get(caller.uid, &request.id) {
            Err(StoreError::NotFound) => return Ok(None),
            other => other.map_err(|e| ServiceError::from(&e)),
        };
        if let Ok(record) = &key {
            crate::audit::report_policy_fallback(self.sink.as_ref(), record);
        }
        let who = self.who((&pidfd, &label), caller.uid).await;
        let attempt = self
            .authorize_and_sign((sender, &pidfd), caller, key, request, data, &who)
            .await;
        Ok(Some((attempt, who.app_id)))
    }

    /// Polkit, then the signature with the key already looked up. A `15s` key of a caller with an identity goes
    /// through the remembered approval instead.
    async fn authorize_and_sign(
        &self,
        from: (&str, &Option<OwnedFd>),
        caller: Caller,
        key: Result<Record, ServiceError>,
        request: &SignRequest,
        data: &[u8],
        who: &Who,
    ) -> Attempt {
        let (sender, pidfd) = from;
        let kind = key.as_ref().ok().map(Record::kind);
        if let (Ok(record), Some(pidfd)) = (&key, pidfd)
            && record.policy() == Policy::Fifteen
            && let Some(identity) = identity_of(pidfd.as_fd())
        {
            let subject = subject(identity, caller, &request.id);
            let ran = self
                .remembered
                .run(
                    &subject,
                    pidfd,
                    || self.ask(sender, who, Operation::SignRemembered, &request.id),
                    || self.sign_record(record, request.mechanism, data),
                )
                .await;
            return (ran.outcome, Some(caller), ran.result, kind, ran.unasked);
        }
        let unavailable = || ServiceError::AuthorizationUnavailable;
        match self.ask(sender, who, Operation::Sign, &request.id).await {
            Ok(()) => {}
            Err(AuthError::Denied) => {
                let denied = Err(ServiceError::PolkitDenied);
                return (Outcome::Denied, Some(caller), denied, kind, false);
            }
            Err(AuthError::BadSender | AuthError::Unavailable(_)) => {
                let outcome = Outcome::AuthorizationUnavailable;
                return (outcome, Some(caller), Err(unavailable()), kind, false);
            }
        }
        let signed = key.and_then(|record| self.sign_record(&record, request.mechanism, data));
        let outcome = if signed.is_ok() {
            Outcome::Signed
        } else {
            Outcome::SigningFailed
        };
        (outcome, Some(caller), signed, kind, false)
    }

    /// One polkit question about a `Sign`, with the details of `operation`.
    async fn ask(
        &self,
        sender: &str,
        who: &Who,
        operation: fn(Option<crate::dialog::clean::KeyId>) -> Operation,
        id: &str,
    ) -> Result<(), AuthError> {
        let details = who.details(operation, id);
        self.authorizer.authorize(sender, ACTION_ID, &details).await
    }
}

/// What an approval of this `Sign` matches on.
fn subject(identity: Identity, caller: Caller, id: &str) -> Subject {
    Subject {
        identity,
        uid: caller.uid,
        owner: caller.uid,
        key: id.to_owned(),
    }
}

#[interface(name = "com.rfirma.Custodio1")]
impl<A, C> Custodio<A, C>
where
    A: Authorizer + Send + Sync + 'static,
    C: CallerCredentials + Send + Sync + 'static,
{
    /// `(key id, key type, storage kind, DER certificate)` for every stored key of the caller.
    async fn list_keys(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<ListedKey>, ServiceError> {
        self.list_keys_call(header.sender().map(zbus::names::UniqueName::as_str))
            .await
    }

    /// The result found at start; asks no polkit.
    fn state_storage(&self) -> &'static str {
        self.storage.storage().name()
    }

    /// Why it is `unknown`; empty otherwise. Asks no polkit.
    fn state_storage_reason(&self) -> &'static str {
        self.storage.reason_name()
    }

    /// Imports a `.p12` as key `id` of the caller; returns the key type and the storage kind.
    // The `interface` macro cannot deserialize a borrowed `[u8]`, so the bytes are owned.
    #[allow(clippy::needless_pass_by_value)]
    async fn import_p12(
        &self,
        #[zbus(header)] header: Header<'_>,
        id: &str,
        p12: Vec<u8>,
        password: &str,
    ) -> Result<ImportReply, ServiceError> {
        self.import_call(
            header.sender().map(zbus::names::UniqueName::as_str),
            id,
            &p12,
            password,
        )
        .await
    }

    /// Deletes key `id` of the caller with its certificate, after polkit approves this one call.
    async fn delete_key(
        &self,
        #[zbus(header)] header: Header<'_>,
        id: &str,
    ) -> Result<(), ServiceError> {
        self.delete_call(header.sender().map(zbus::names::UniqueName::as_str), id)
            .await
    }

    /// Replaces the certificate of key `id` of the caller with one for the same key, after polkit
    /// approves this one call.
    // The `interface` macro cannot deserialize a borrowed `[u8]`, so the bytes are owned.
    #[allow(clippy::needless_pass_by_value)]
    async fn replace_certificate(
        &self,
        #[zbus(header)] header: Header<'_>,
        id: &str,
        certificate: Vec<u8>,
    ) -> Result<(), ServiceError> {
        self.replace_call(
            header.sender().map(zbus::names::UniqueName::as_str),
            id,
            &certificate,
        )
        .await
    }

    /// The policy of key `id` of the caller, `always` or `15s`. Asks no polkit.
    async fn key_policy(
        &self,
        #[zbus(header)] header: Header<'_>,
        id: &str,
    ) -> Result<String, ServiceError> {
        self.key_policy_call(header.sender().map(zbus::names::UniqueName::as_str), id)
            .await
    }

    /// Sets the policy of key `id` of the caller to `always` or `15s`; `15s` asks polkit once.
    async fn set_key_policy(
        &self,
        #[zbus(header)] header: Header<'_>,
        id: &str,
        policy: &str,
    ) -> Result<(), ServiceError> {
        self.set_key_policy_call(
            header.sender().map(zbus::names::UniqueName::as_str),
            id,
            policy,
        )
        .await
    }

    /// Signs `data` with key `id`, after polkit approves this one call.
    async fn sign(
        &self,
        #[zbus(header)] header: Header<'_>,
        id: String,
        mechanism: u32,
        hash: u32,
        salt_len: u32,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, ServiceError> {
        self.sign_call(
            header.sender().map(zbus::names::UniqueName::as_str),
            &id,
            mechanism,
            hash,
            salt_len,
            &data,
        )
        .await
    }
}

mod delete;
mod delete_state;
mod import;
pub use import::ImportReply;
mod list;
pub use list::{ListedKey, list_for_peer};
use list::{kind_name, list_owned};
mod policy;
pub use policy::parse_policy_request;
mod replace;
mod request;
use request::check_id;
pub use request::{
    ImportRequest, RequestError, SignRequest, parse_delete_request, parse_import_request,
    parse_sign_request,
};
mod sign_kind;
mod who;
pub(crate) use sign_kind::sign_with_record;
pub(crate) use who::Who;
#[cfg(test)]
mod tests;
