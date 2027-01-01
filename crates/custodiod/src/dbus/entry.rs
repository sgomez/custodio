//! The pieces of the journal entry of a signature that the bus `Sign` and `SignBatch` and the snap socket share.

use std::sync::Arc;

use super::sign_kind;
use crate::app_id::AppIdOutcome;
use crate::audit::{AuditMechanism, AuditSink, Caller, Entry, KeyId, Outcome};
use crate::error::ServiceError;
use crate::offload::run_on_thread;
use crate::sign::Mechanism;
use crate::store::Kind as StorageKind;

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
