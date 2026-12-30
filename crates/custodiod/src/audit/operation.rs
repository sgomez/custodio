//! The operations an entry can name, and the entries of the operations other than signing.
//!
//! Every entry has `CUSTODIO_OPERATION`. Each of import, delete and replace certificate has its own
//! outcome type, so an outcome cannot be paired with an operation it does not belong to, and one
//! `MESSAGE_ID` per operation. Like [`super::Entry`], an [`OperationEntry`] is built from typed parts only:
//! a `.p12`, a password, certificate bytes, data and signatures have no place in it.

use super::{AuditMechanism, Caller, ImportCause, KeyId, Outcome, SignCause};
use crate::app_id::AppIdOutcome;
use crate::store::{Kind as StorageKind, Policy};

#[path = "operation_outcomes.rs"]
mod outcomes;
#[path = "operation_results.rs"]
mod results;
pub use outcomes::{PolicyOutcome, PurgeOutcome};
pub use results::{AuditKeyType, DeleteOutcome, ImportOutcome, ReplaceOutcome};

/// What a request asked Custodio to do. Value of `CUSTODIO_OPERATION`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Sign,
    /// A `SignBatch`: several signatures under one question.
    SignBatch,
    Import,
    Delete,
    ReplaceCertificate,
    /// A change of a key's confirmation policy.
    ChangePolicy,
    /// The removal of a key of the earlier format at start-up. No request, so no caller.
    Purge,
}

impl Operation {
    /// Every operation; the exhaustive match stops compiling when a variant is added.
    #[must_use]
    pub const fn all() -> [Self; 7] {
        match Self::Sign {
            Self::Sign
            | Self::SignBatch
            | Self::Import
            | Self::Delete
            | Self::ReplaceCertificate
            | Self::ChangePolicy
            | Self::Purge => [
                Self::Sign,
                Self::SignBatch,
                Self::Import,
                Self::Delete,
                Self::ReplaceCertificate,
                Self::ChangePolicy,
                Self::Purge,
            ],
        }
    }

    /// The operations a caller can ask for: every operation but the purge, which start-up does.
    #[must_use]
    pub const fn requests() -> [Self; 6] {
        [
            Self::Sign,
            Self::SignBatch,
            Self::Import,
            Self::Delete,
            Self::ReplaceCertificate,
            Self::ChangePolicy,
        ]
    }

    /// Value of `CUSTODIO_OPERATION`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::SignBatch => "sign_batch",
            Self::Import => "import",
            Self::Delete => "delete",
            Self::ReplaceCertificate => "replace_certificate",
            Self::ChangePolicy => "change_policy",
            Self::Purge => "purge",
        }
    }

    /// `MESSAGE_ID` of the entries of this operation.
    #[must_use]
    pub const fn message_id(self) -> &'static str {
        match self {
            Self::Sign => super::MESSAGE_ID,
            Self::SignBatch => SIGN_BATCH_MESSAGE_ID,
            Self::Import => IMPORT_MESSAGE_ID,
            Self::Delete => DELETE_MESSAGE_ID,
            Self::ReplaceCertificate => REPLACE_CERTIFICATE_MESSAGE_ID,
            Self::ChangePolicy => CHANGE_POLICY_MESSAGE_ID,
            Self::Purge => PURGE_MESSAGE_ID,
        }
    }
}

/// `MESSAGE_ID` of every sign batch entry.
pub const SIGN_BATCH_MESSAGE_ID: &str = "b3a7d90c5e1f4286a0c9e47d12f85b36";
/// `MESSAGE_ID` of every import entry.
pub const IMPORT_MESSAGE_ID: &str = "4c7163ce45d0b9faf8e7c38d098bdb22";
/// `MESSAGE_ID` of every delete entry.
pub const DELETE_MESSAGE_ID: &str = "13d1a981ea8f64fc1a6f390bee7fd66c";
/// `MESSAGE_ID` of every replace certificate entry.
pub const REPLACE_CERTIFICATE_MESSAGE_ID: &str = "336e0b53720a735afb179ebc7f779ed6";

/// `MESSAGE_ID` of every change policy entry.
pub const CHANGE_POLICY_MESSAGE_ID: &str = "5e2c9b7d1f8a4036b9d4e7a1c3f60285";

/// `MESSAGE_ID` of every purge entry.
pub const PURGE_MESSAGE_ID: &str = "8e1f5a6c0b3d4972a4c6d58f31b7e902";

/// Field holding the number of signatures of a batch entry.
pub const BATCH_COUNT_FIELD: &str = "CUSTODIO_SIGNATURES";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Import(ImportOutcome, Option<AuditKeyType>),
    Delete(DeleteOutcome),
    Replace(ReplaceOutcome),
    Policy(PolicyOutcome),
    Purge(PurgeOutcome),
    /// A `SignBatch`: the outcome of a signature, the mechanism if known and the number of signatures.
    Batch(Outcome, Option<AuditMechanism>, u32),
}

/// One audit entry of an import, delete or replace certificate. Built only by its constructors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationEntry {
    kind: Kind,
    caller: Option<Caller>,
    key_id: KeyId,
    app_id: AppIdOutcome,
    storage_kind: Option<StorageKind>,
    cause: Option<ImportCause>,
    /// The owner of a purged key; the entry has no caller.
    owner: Option<u32>,
    /// The policy before and after, of a change policy entry.
    policies: Option<(Policy, Policy)>,
    /// The cause of a failed batch, as for a signature.
    sign_cause: Option<SignCause>,
}

impl OperationEntry {
    /// An import entry. `key_type` is `None` when the file did not get far enough to have one (an
    /// unreadable file, a wrong password, a refusal before decoding). `caller` is `None` when the
    /// bus named none.
    #[must_use]
    pub const fn import(
        outcome: ImportOutcome,
        caller: Option<Caller>,
        key_id: KeyId,
        key_type: Option<AuditKeyType>,
    ) -> Self {
        Self {
            kind: Kind::Import(outcome, key_type),
            caller,
            key_id,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            owner: None,
            policies: None,
            sign_cause: None,
        }
    }

    /// A delete entry.
    #[must_use]
    pub const fn delete(outcome: DeleteOutcome, caller: Option<Caller>, key_id: KeyId) -> Self {
        Self {
            kind: Kind::Delete(outcome),
            caller,
            key_id,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            owner: None,
            policies: None,
            sign_cause: None,
        }
    }

    /// A replace certificate entry.
    #[must_use]
    pub const fn replace_certificate(
        outcome: ReplaceOutcome,
        caller: Option<Caller>,
        key_id: KeyId,
    ) -> Self {
        Self {
            kind: Kind::Replace(outcome),
            caller,
            key_id,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            owner: None,
            policies: None,
            sign_cause: None,
        }
    }

    /// A change policy entry: the policy the key had and the one asked for (the stored one only when `outcome` is
    /// `Changed`).
    #[must_use]
    pub const fn change_policy(
        outcome: PolicyOutcome,
        caller: Option<Caller>,
        key_id: KeyId,
        old: Policy,
        new: Policy,
    ) -> Self {
        Self {
            kind: Kind::Policy(outcome),
            caller,
            key_id,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            owner: None,
            policies: Some((old, new)),
            sign_cause: None,
        }
    }

    /// A `SignBatch` entry. `count` is the number of signatures asked for; on [`Outcome::Signed`] it is the number
    /// returned, which is all of them. `caller` is `None` when the bus named none.
    #[must_use]
    pub const fn sign_batch(
        outcome: Outcome,
        caller: Option<Caller>,
        key_id: KeyId,
        mechanism: Option<AuditMechanism>,
        count: u32,
    ) -> Self {
        Self {
            kind: Kind::Batch(outcome, mechanism, count),
            caller,
            key_id,
            app_id: AppIdOutcome::Undetermined,
            storage_kind: None,
            cause: None,
            owner: None,
            policies: None,
            sign_cause: None,
        }
    }

    /// A purge entry: the key `key_id` of `owner` (none for the M0–M2 layout), in the earlier format, removed at
    /// start-up. It has no caller and no app-id (the case is `none`: no request was made).
    #[must_use]
    pub const fn purge(owner: Option<u32>, key_id: KeyId) -> Self {
        Self {
            kind: Kind::Purge(PurgeOutcome::Purged),
            caller: None,
            key_id,
            app_id: AppIdOutcome::None,
            storage_kind: None,
            cause: None,
            owner,
            policies: None,
            sign_cause: None,
        }
    }

    /// The owner of a purged key.
    #[must_use]
    pub const fn owner(&self) -> Option<u32> {
        self.owner
    }

    /// The entry with the app-id case of the caller. Without this the case is `undetermined`.
    #[must_use]
    pub fn with_app_id(mut self, app_id: AppIdOutcome) -> Self {
        self.app_id = app_id;
        self
    }

    /// The import entry with the storage kind of the key that was stored. Other operations ignore it: only an import
    /// chooses a kind.
    #[must_use]
    pub fn with_storage_kind(mut self, kind: StorageKind) -> Self {
        if matches!(self.kind, Kind::Import(..) | Kind::Batch(..)) {
            self.storage_kind = Some(kind);
        }
        self
    }

    /// The import entry with the cause of a failure. Other operations ignore it.
    #[must_use]
    pub fn with_cause(mut self, cause: ImportCause) -> Self {
        if matches!(self.kind, Kind::Import(..)) {
            self.cause = Some(cause);
        }
        self
    }

    /// The batch entry with the cause of a failed signature. Only a [`Outcome::SigningFailed`] batch carries one.
    #[must_use]
    pub const fn with_sign_cause(mut self, cause: SignCause) -> Self {
        if matches!(self.kind, Kind::Batch(Outcome::SigningFailed, ..)) {
            self.sign_cause = Some(cause);
        }
        self
    }

    /// The number of signatures of a batch entry: asked for, and on `signed` the number returned.
    #[must_use]
    pub const fn count(&self) -> Option<u32> {
        match self.kind {
            Kind::Batch(_, _, n) => Some(n),
            _ => None,
        }
    }

    /// The mechanism of a batch entry, when known.
    #[must_use]
    pub const fn mechanism(&self) -> Option<AuditMechanism> {
        match self.kind {
            Kind::Batch(_, m, _) => m,
            _ => None,
        }
    }

    /// The cause of a failed batch, when it has one.
    #[must_use]
    pub const fn sign_cause(&self) -> Option<SignCause> {
        self.sign_cause
    }

    /// The storage kind of an import that stored a key.
    #[must_use]
    pub const fn storage_kind(&self) -> Option<StorageKind> {
        self.storage_kind
    }

    /// The cause of a failed import, when it has one.
    #[must_use]
    pub const fn cause(&self) -> Option<ImportCause> {
        self.cause
    }

    /// The app-id case of the caller.
    #[must_use]
    pub const fn app_id(&self) -> &AppIdOutcome {
        &self.app_id
    }

    /// The operation.
    #[must_use]
    pub const fn operation(&self) -> Operation {
        match self.kind {
            Kind::Import(..) => Operation::Import,
            Kind::Delete(_) => Operation::Delete,
            Kind::Replace(_) => Operation::ReplaceCertificate,
            Kind::Policy(_) => Operation::ChangePolicy,
            Kind::Purge(_) => Operation::Purge,
            Kind::Batch(..) => Operation::SignBatch,
        }
    }

    /// Value of `CUSTODIO_OUTCOME`.
    #[must_use]
    pub const fn outcome_name(&self) -> &'static str {
        match self.kind {
            Kind::Import(o, _) => o.name(),
            Kind::Delete(o) => o.name(),
            Kind::Replace(o) => o.name(),
            Kind::Policy(o) => o.name(),
            Kind::Purge(o) => o.name(),
            Kind::Batch(o, ..) => o.name(),
        }
    }

    /// Syslog priority.
    #[must_use]
    pub const fn priority(&self) -> u8 {
        match self.kind {
            Kind::Import(o, _) => o.priority(),
            Kind::Delete(o) => o.priority(),
            Kind::Policy(o) => o.priority(),
            Kind::Replace(o) => o.priority(),
            Kind::Purge(o) => o.priority(),
            Kind::Batch(o, ..) => o.priority(),
        }
    }

    /// The caller, when the bus named one.
    #[must_use]
    pub const fn caller(&self) -> Option<Caller> {
        self.caller
    }

    /// The key id.
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The policy before and after, of a change policy entry.
    #[must_use]
    pub const fn policies(&self) -> Option<(Policy, Policy)> {
        self.policies
    }

    /// The key type of an import, when known.
    #[must_use]
    pub const fn key_type(&self) -> Option<AuditKeyType> {
        match self.kind {
            Kind::Import(_, t) => t,
            _ => None,
        }
    }

    /// The text of `MESSAGE`, built only from typed values.
    #[must_use]
    pub fn message(&self) -> String {
        let phrase = match self.kind {
            Kind::Import(o, _) => o.phrase(),
            Kind::Delete(o) => o.phrase(),
            Kind::Replace(o) => o.phrase(),
            Kind::Policy(o) => o.phrase(),
            Kind::Batch(o, ..) => o.batch_phrase(),
            Kind::Purge(o) => {
                let owner = self
                    .owner
                    .map_or_else(|| "no owner".to_owned(), |u| format!("owner uid {u}"));
                return format!("{}: {owner} key {}", o.phrase(), self.key_id.as_str());
            }
        };
        super::message(phrase, self.caller, &self.key_id)
    }

    /// The fields in wire order.
    #[must_use]
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let op = self.operation();
        let mut f = super::base_fields(
            self.message(),
            op,
            self.priority(),
            self.caller,
            &self.key_id,
            self.outcome_name(),
        );
        if let Some(owner) = self.owner
            && let Some(at) = f.iter().position(|(n, _)| *n == "CUSTODIO_KEY_ID")
        {
            f.insert(at, ("CUSTODIO_OWNER_UID", owner.to_string()));
        }
        if let Kind::Batch(_, mechanism, count) = self.kind {
            if let Some(m) = mechanism {
                f.push(("CUSTODIO_MECHANISM", m.name().to_owned()));
            }
            f.push((BATCH_COUNT_FIELD, count.to_string()));
        }
        if let Some(t) = self.key_type() {
            f.push(("CUSTODIO_KEY_TYPE", t.name().to_owned()));
        }
        if let Some((old, new)) = self.policies {
            f.push(("CUSTODIO_POLICY_OLD", old.wire().to_owned()));
            f.push(("CUSTODIO_POLICY_NEW", new.wire().to_owned()));
        }
        let cause = self
            .cause
            .map(ImportCause::name)
            .or(self.sign_cause.map(SignCause::name));
        super::push_storage(&mut f, self.storage_kind, cause);
        super::push_app_id(&mut f, &self.app_id);
        if !matches!(self.kind, Kind::Purge(_)) {
            super::push_transport(&mut f, super::Transport::Bus, None);
        }
        f
    }
}
