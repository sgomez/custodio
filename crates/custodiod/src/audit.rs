//! Audit trail: one journal entry per signing attempt.
//!
//! [`AuditSink`] is the interface; [`JournalSink`] is the production implementation (Native Journal
//! Protocol, one datagram per call) and [`MemorySink`] / [`FailingSink`] are test doubles. An [`Entry`]
//! is built only from typed parts, so key material, passwords, data, digests, signatures and strings
//! that failed validation cannot be put in it. `record` returns an error the caller must handle.
//!
//! # Fields
//!
//! | Field | Value |
//! |---|---|
//! | `MESSAGE` | fixed text per outcome, with uid, pid and key id |
//! | `MESSAGE_ID` | [`MESSAGE_ID`], 32 lower-case hex digits |
//! | `PRIORITY` | `6` signed, `5` denied, `4` authorization unavailable, `3` signing failed |
//! | `SYSLOG_IDENTIFIER` | `custodiod` |
//! | `CUSTODIO_UID`, `CUSTODIO_PID` | the caller, decimal; omitted when the bus gave none |
//! | `CUSTODIO_KEY_ID` | the key id |
//! | `CUSTODIO_OPERATION` | `sign`, `import`, `delete` or `replace_certificate` |
//! | `CUSTODIO_OUTCOME` | `signed`, `signing_failed`, `denied` or `authorization_unavailable` |
//! | `CUSTODIO_MECHANISM` | only when known: `rsa_pkcs`, `rsa_pkcs_pss_sha256`, `rsa_pkcs_pss_sha384`, `rsa_pkcs_pss_sha512`, `ecdsa` |
//! | `CUSTODIO_KEY_TYPE` | import entries only, when known: `rsa_2048`, `ecdsa_p256` |
//! | `CUSTODIO_APP_ID_STATE` | always: `read`, `none` or `undetermined` |
//! | `CUSTODIO_APP_ID` | only with the state `read`: the validated flatpak app-id |
//! | `CUSTODIO_TRANSPORT` | every request entry: `bus` or `socket` (not `purge` entries) |
//! | `CUSTODIO_PEER_LABEL` | socket entries only: the peer's security label, which passed `peer_label::check` |
//! | `CUSTODIO_REMEMBERED` | `yes` only on a signature made without asking, under the remembered approval of a `15s` key |
//!
//! This table and the outcomes below are for signing; the other operations are in [`OperationEntry`] and docs/audit.md.
//!
//! ```
//! use custodiod::audit::{AuditSink, Caller, Entry, KeyId, MemorySink, Outcome};
//! let key = KeyId::new("my-key").unwrap();
//! let entry = Entry::new(Outcome::Denied, Caller { uid: 1000, pid: 42 }, key, None);
//! let sink = MemorySink::default();
//! sink.record(&entry).unwrap();
//! assert_eq!(sink.entries(), vec![entry]);
//! ```
//!
//! A struct literal from outside the module is refused, but the constructor works:
//!
//! ```compile_fail
//! use custodiod::audit::{Caller, Entry, KeyId, Outcome};
//! let key_id = KeyId::new("k").unwrap();
//! let _ = Entry { outcome: Outcome::Denied, caller: Caller { uid: 1, pid: 2 }, key_id, mechanism: None };
//! ```
//!
//! ```
//! use custodiod::audit::{Caller, Entry, KeyId, Outcome};
//! let _ = Entry::new(Outcome::Denied, Caller { uid: 1, pid: 2 }, KeyId::new("k").unwrap(), None);
//! ```
//!
//! No conversion from a string to an entry part exists, except the validating [`KeyId::new`]:
//!
//! ```compile_fail
//! use custodiod::audit::KeyId;
//! let _ = KeyId::from("x");
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::KeyId;
//! let _: KeyId = "x".into();
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::Entry;
//! let _: Entry = "x".into();
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{Caller, Entry, Outcome};
//! let _ = Entry::new(Outcome::Denied, Caller { uid: 1, pid: 2 }, String::from("k"), None);
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{Caller, Entry, KeyId, Outcome};
//! let k = KeyId::new("k").unwrap();
//! let _ = Entry::new(Outcome::Denied, Caller { uid: 1, pid: 2 }, k, Some(vec![1u8, 2]));
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{Entry, KeyId, Outcome};
//! let k = KeyId::new("k").unwrap();
//! let _ = Entry::new(Outcome::Denied, String::from("1000"), k, None);
//! ```
//!
//! The app-id of an entry is an [`AppId`](crate::app_id::AppId), which only validation builds; a string is refused:
//!
//! ```compile_fail
//! use custodiod::audit::{Caller, Entry, KeyId, Outcome};
//! let k = KeyId::new("k").unwrap();
//! let _ = Entry::new(Outcome::Denied, Caller { uid: 1, pid: 2 }, k, None).with_app_id("org.example.App");
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{DeleteOutcome, KeyId, OperationEntry};
//! let k = KeyId::new("k").unwrap();
//! let _ = OperationEntry::delete(DeleteOutcome::Deleted, None, k).with_app_id(String::from("org.example.App"));
//! ```
//!
//! The entries of the other operations take typed parts only, and only the outcomes of their own
//! operation:
//!
//! ```
//! use custodiod::audit::{AuditKeyType, ImportOutcome, KeyId, OperationEntry};
//! let _ = OperationEntry::import(ImportOutcome::Stored, None, KeyId::new("k").unwrap(), Some(AuditKeyType::Rsa2048));
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{DeleteOutcome, KeyId, OperationEntry};
//! let _ = OperationEntry::delete(DeleteOutcome::Deleted, None, String::from("k"));
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{ImportOutcome, KeyId, OperationEntry};
//! let _ = OperationEntry::import(ImportOutcome::Stored, None, KeyId::new("k").unwrap(), Some("rsa_2048"));
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{DeleteOutcome, ImportOutcome, KeyId, OperationEntry};
//! let _ = OperationEntry::import(DeleteOutcome::Deleted, None, KeyId::new("k").unwrap(), None);
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::{ImportOutcome, KeyId, OperationEntry};
//! let _ = OperationEntry::import(ImportOutcome::Stored, None, KeyId::new("k").unwrap(), Some(vec![1u8]));
//! ```
//!
//! ```compile_fail
//! use custodiod::audit::OperationEntry;
//! let _: OperationEntry = "x".into();
//! ```

mod cause;
mod error;
mod journal;
mod memory;
mod operation;
mod policy;
mod storage;
mod transport;
mod wire;

use std::fmt;

use crate::app_id::{AppId, AppIdOutcome};
use crate::sign::{Mechanism, PssHash};
use crate::storage::StateStorage;
use crate::store::{Kind as StorageKind, PolicyFault, valid_key_id};

pub use cause::{ImportCause, SignCause};
pub use error::AuditError;
pub use journal::{DEFAULT_JOURNAL_SOCKET, JournalSink, MAX_DATAGRAM};
pub use memory::{FailingSink, MemorySink};
pub use operation::{
    AuditKeyType, CHANGE_POLICY_MESSAGE_ID, DELETE_MESSAGE_ID, DeleteOutcome, IMPORT_MESSAGE_ID,
    ImportOutcome, Operation, OperationEntry, PURGE_MESSAGE_ID, PolicyOutcome, PurgeOutcome,
    REPLACE_CERTIFICATE_MESSAGE_ID, ReplaceOutcome,
};
#[cfg(test)]
pub(crate) use policy::fields as policy_entry_fields;
pub use policy::{
    POLICY_FALLBACK_MESSAGE_ID, POLICY_FAULT_FIELD, report as report_policy_fallback,
};
pub use storage::{STATE_STORAGE_FIELD, STATE_STORAGE_MESSAGE_ID};
pub(crate) use transport::push_transport;
pub use transport::{PEER_LABEL_FIELD, PeerLabel, TRANSPORT_FIELD, Transport};

/// `MESSAGE_ID` of every signing entry, generated once from a random source.
pub const MESSAGE_ID: &str = "29c3d30e6c4242406c6db3f120d36401";

/// Where audit entries go. Tests replace it with [`MemorySink`] or [`FailingSink`].
pub trait AuditSink: Send + Sync {
    /// Records one entry. The error must be handled: an entry that was not recorded is never silent.
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use custodiod::audit::{AuditSink, Caller, Entry, KeyId, MemorySink, Outcome};
    /// let e = Entry::new(Outcome::Denied, Caller { uid: 1, pid: 2 }, KeyId::new("k").unwrap(), None);
    /// let sink = MemorySink::default();
    /// sink.record(&e);
    /// ```
    ///
    /// ```
    /// #![deny(unused_must_use)]
    /// use custodiod::audit::{AuditSink, Caller, Entry, KeyId, MemorySink, Outcome};
    /// let e = Entry::new(Outcome::Denied, Caller { uid: 1, pid: 2 }, KeyId::new("k").unwrap(), None);
    /// let sink = MemorySink::default();
    /// let _ = sink.record(&e);
    /// ```
    ///
    /// # Errors
    ///
    /// [`AuditError`] when the entry could not be handed over completely.
    fn record(&self, entry: &Entry) -> Result<(), AuditError>;

    /// Records one entry of an import, delete or replace certificate; same contract as [`Self::record`].
    ///
    /// # Errors
    ///
    /// [`AuditError`] when the entry could not be handed over completely.
    fn record_operation(&self, entry: &OperationEntry) -> Result<(), AuditError>;

    /// Records the state directory's storage result at start-up; the default drops it.
    ///
    /// # Errors
    ///
    /// [`AuditError`], as for [`Self::record`].
    fn record_state_storage(&self, _storage: StateStorage) -> Result<(), AuditError> {
        Ok(())
    }

    /// Records that the stored policy of a key was unknown or unreadable and read as `always`; the
    /// default drops it.
    ///
    /// # Errors
    ///
    /// [`AuditError`], as for [`Self::record`].
    fn record_policy_fallback(
        &self,
        _owner: u32,
        _key_id: &str,
        _fault: PolicyFault,
    ) -> Result<(), AuditError> {
        Ok(())
    }
}

/// What happened to a signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Approved and signed.
    Signed,
    /// Approved but signing failed.
    SigningFailed,
    /// Denied.
    Denied,
    /// Authorization was not possible.
    AuthorizationUnavailable,
}

impl Outcome {
    /// Syslog priority of the outcome.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Signed => 6,
            Self::Denied => 5,
            Self::AuthorizationUnavailable => 4,
            Self::SigningFailed => 3,
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::SigningFailed => "signing_failed",
            Self::Denied => "denied",
            Self::AuthorizationUnavailable => "authorization_unavailable",
        }
    }

    const fn phrase(self) -> &'static str {
        match self {
            Self::Signed => "signature made",
            Self::SigningFailed => "signing failed after approval",
            Self::Denied => "signature denied",
            Self::AuthorizationUnavailable => "authorization unavailable, no signature",
        }
    }
}

/// The process that asked, as the bus reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub pid: u32,
}

/// The id of a key, validated by the rule of the key store. Holds no other text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyId(String);

/// A key id that does not follow the rule. Carries no copy of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidKeyId;

impl fmt::Display for InvalidKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid key id")
    }
}

impl std::error::Error for InvalidKeyId {}

impl KeyId {
    /// Accepts 1 to 64 bytes of `[A-Za-z0-9_-]`, like the key store.
    ///
    /// # Errors
    ///
    /// [`InvalidKeyId`] for anything else.
    pub fn new(id: &str) -> Result<Self, InvalidKeyId> {
        if valid_key_id(id) {
            Ok(Self(id.to_owned()))
        } else {
            Err(InvalidKeyId)
        }
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The mechanism of a request, by fixed name only (no parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditMechanism {
    RsaPkcs,
    RsaPkcsPssSha256,
    RsaPkcsPssSha384,
    RsaPkcsPssSha512,
    Ecdsa,
}

impl AuditMechanism {
    /// Value of `CUSTODIO_MECHANISM`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RsaPkcs => "rsa_pkcs",
            Self::RsaPkcsPssSha256 => "rsa_pkcs_pss_sha256",
            Self::RsaPkcsPssSha384 => "rsa_pkcs_pss_sha384",
            Self::RsaPkcsPssSha512 => "rsa_pkcs_pss_sha512",
            Self::Ecdsa => "ecdsa",
        }
    }
}

impl From<&Mechanism> for AuditMechanism {
    fn from(m: &Mechanism) -> Self {
        match m {
            Mechanism::RsaPkcs => Self::RsaPkcs,
            Mechanism::RsaPkcsPss { hash, .. } => match hash {
                PssHash::Sha256 => Self::RsaPkcsPssSha256,
                PssHash::Sha384 => Self::RsaPkcsPssSha384,
                PssHash::Sha512 => Self::RsaPkcsPssSha512,
            },
            Mechanism::Ecdsa => Self::Ecdsa,
        }
    }
}

/// One audit entry. Built only by [`Entry::new`] and [`Entry::without_caller`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    outcome: Outcome,
    caller: Option<Caller>,
    key_id: KeyId,
    mechanism: Option<AuditMechanism>,
    app_id: AppIdOutcome,
    storage_kind: Option<StorageKind>,
    cause: Option<SignCause>,
    transport: Transport,
    peer_label: Option<PeerLabel>,
    remembered: bool,
}

impl Entry {
    #[must_use]
    pub const fn new(
        outcome: Outcome,
        caller: Caller,
        key_id: KeyId,
        mechanism: Option<AuditMechanism>,
    ) -> Self {
        Self {
            outcome,
            caller: Some(caller),
            key_id,
            mechanism,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            transport: Transport::Bus,
            peer_label: None,
            remembered: false,
        }
    }

    /// The entry of a signature made without asking, under an approval already remembered (`15s` keys).
    #[must_use]
    pub const fn with_remembered(mut self) -> Self {
        self.remembered = true;
        self
    }

    /// Whether the signature was made under a remembered approval.
    #[must_use]
    pub const fn remembered(&self) -> bool {
        self.remembered
    }

    /// The entry with the app-id case of the caller. Without this the case is `undetermined`.
    #[must_use]
    pub fn with_app_id(mut self, app_id: AppIdOutcome) -> Self {
        self.app_id = app_id;
        self
    }

    /// The entry of a call that came through a snap socket, from the peer with this label.
    #[must_use]
    pub fn with_socket_peer(mut self, label: PeerLabel) -> Self {
        self.transport = Transport::Socket;
        self.peer_label = Some(label);
        self
    }

    /// How the request arrived.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// The peer's label, for a socket entry.
    #[must_use]
    pub const fn peer_label(&self) -> Option<&PeerLabel> {
        self.peer_label.as_ref()
    }

    /// The entry with the storage kind of the record that was used, when it was read.
    #[must_use]
    pub const fn with_storage_kind(mut self, kind: StorageKind) -> Self {
        self.storage_kind = Some(kind);
        self
    }

    /// The entry with the cause of a failed signature. Only a [`Outcome::SigningFailed`] entry carries one; for any
    /// other outcome the cause is not recorded.
    #[must_use]
    pub const fn with_cause(mut self, cause: SignCause) -> Self {
        if matches!(self.outcome, Outcome::SigningFailed) {
            self.cause = Some(cause);
        }
        self
    }

    /// The storage kind of the record, when it was read.
    #[must_use]
    pub const fn storage_kind(&self) -> Option<StorageKind> {
        self.storage_kind
    }

    /// The cause of a failed signature, when it has one.
    #[must_use]
    pub const fn cause(&self) -> Option<SignCause> {
        self.cause
    }

    /// The app-id case of the caller.
    #[must_use]
    pub const fn app_id(&self) -> &AppIdOutcome {
        &self.app_id
    }

    /// An entry for a call whose caller the bus could not name: the outcome is always
    /// [`Outcome::AuthorizationUnavailable`] and no uid or pid is written (none is invented).
    #[must_use]
    pub const fn without_caller(key_id: KeyId, mechanism: Option<AuditMechanism>) -> Self {
        Self {
            outcome: Outcome::AuthorizationUnavailable,
            caller: None,
            key_id,
            mechanism,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            transport: Transport::Bus,
            peer_label: None,
            remembered: false,
        }
    }

    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    #[must_use]
    pub const fn caller(&self) -> Option<Caller> {
        self.caller
    }

    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    #[must_use]
    pub const fn mechanism(&self) -> Option<AuditMechanism> {
        self.mechanism
    }

    /// The text of `MESSAGE`, built only from typed values.
    #[must_use]
    pub fn message(&self) -> String {
        message(self.outcome.phrase(), self.caller, &self.key_id)
    }

    /// The fields in wire order.
    #[must_use]
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let mut f = base_fields(
            self.message(),
            Operation::Sign,
            self.outcome.priority(),
            self.caller,
            &self.key_id,
            self.outcome.name(),
        );
        if let Some(m) = self.mechanism {
            f.push(("CUSTODIO_MECHANISM", m.name().to_owned()));
        }
        push_storage(&mut f, self.storage_kind, self.cause.map(SignCause::name));
        push_app_id(&mut f, &self.app_id);
        push_transport(&mut f, self.transport, self.peer_label.as_ref());
        if self.remembered {
            f.push((REMEMBERED_FIELD, REMEMBERED_VALUE.to_owned()));
        }
        f
    }
}

/// Field marking a signature made without asking, under a remembered approval.
pub const REMEMBERED_FIELD: &str = "CUSTODIO_REMEMBERED";
/// Its only value.
pub const REMEMBERED_VALUE: &str = "yes";

/// Field holding the storage kind of the key: a wire string of [`StorageKind`].
pub const STORAGE_KIND_FIELD: &str = "CUSTODIO_STORAGE_KIND";
/// Field holding the cause of a failure: a name of [`ImportCause`] or [`SignCause`].
pub const CAUSE_FIELD: &str = "CUSTODIO_CAUSE";

/// Appends the storage kind and the cause, each only when there is one.
pub(crate) fn push_storage(
    f: &mut Vec<(&'static str, String)>,
    kind: Option<StorageKind>,
    cause: Option<&'static str>,
) {
    if let Some(kind) = kind {
        f.push((STORAGE_KIND_FIELD, kind.wire().to_owned()));
    }
    if let Some(cause) = cause {
        f.push((CAUSE_FIELD, cause.to_owned()));
    }
}

/// Field holding which of the three app-id cases an entry records.
pub const APP_ID_STATE_FIELD: &str = "CUSTODIO_APP_ID_STATE";
/// Field holding the validated flatpak app-id; only with the state `read`.
pub const APP_ID_FIELD: &str = "CUSTODIO_APP_ID";

/// Value of [`APP_ID_STATE_FIELD`] for a case.
#[must_use]
pub const fn app_id_state(app_id: &AppIdOutcome) -> &'static str {
    match app_id {
        AppIdOutcome::Read(_) => "read",
        AppIdOutcome::None => "none",
        AppIdOutcome::Undetermined => "undetermined",
    }
}

/// Appends the app-id fields. The only text that goes in is an [`AppId`], which is validated.
pub(crate) fn push_app_id(f: &mut Vec<(&'static str, String)>, app_id: &AppIdOutcome) {
    f.push((APP_ID_STATE_FIELD, app_id_state(app_id).to_owned()));
    if let AppIdOutcome::Read(id) = app_id {
        f.push((APP_ID_FIELD, AppId::as_str(id).to_owned()));
    }
}

/// `<phrase>: uid <uid> pid <pid> key <key id>`, the shape of every `MESSAGE`.
fn message(phrase: &str, caller: Option<Caller>, key_id: &KeyId) -> String {
    let who = caller.map_or_else(
        || "uid unknown pid unknown".to_owned(),
        |c| format!("uid {} pid {}", c.uid, c.pid),
    );
    format!("{phrase}: {who} key {}", key_id.as_str())
}

/// The fields every entry has, in wire order, up to `CUSTODIO_OUTCOME`.
fn base_fields(
    message: String,
    operation: Operation,
    priority: u8,
    caller: Option<Caller>,
    key_id: &KeyId,
    outcome: &str,
) -> Vec<(&'static str, String)> {
    let mut f = vec![
        ("MESSAGE", message),
        ("MESSAGE_ID", operation.message_id().to_owned()),
        ("PRIORITY", priority.to_string()),
        ("SYSLOG_IDENTIFIER", crate::SERVICE_NAME.to_owned()),
    ];
    if let Some(c) = caller {
        f.push(("CUSTODIO_UID", c.uid.to_string()));
        f.push(("CUSTODIO_PID", c.pid.to_string()));
    }
    f.push(("CUSTODIO_KEY_ID", key_id.as_str().to_owned()));
    f.push(("CUSTODIO_OPERATION", operation.name().to_owned()));
    f.push(("CUSTODIO_OUTCOME", outcome.to_owned()));
    f
}

#[cfg(test)]
mod app_id_tests;
#[cfg(test)]
mod docs_tests;
#[cfg(test)]
mod operation_tests;
#[cfg(test)]
mod tests;
