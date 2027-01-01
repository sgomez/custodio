//! The entry that says a key's stored confirmation policy could not be used and was read as `always`.

use super::AuditSink;
use crate::store::{PolicyFault, Record};

/// `MESSAGE_ID` of the entry for a policy that read as `always` because it was unknown or unreadable.
pub const POLICY_FALLBACK_MESSAGE_ID: &str = "a99eaaba746a475bbb41680f4a5b3ed2";
/// The field that says why: `unknown` or `unreadable`.
pub const POLICY_FAULT_FIELD: &str = "CUSTODIO_POLICY_FAULT";

/// The fields in wire order. The key's certificate and protected bytes are never in it.
#[must_use]
pub fn fields(owner: u32, key_id: &str, fault: PolicyFault) -> Vec<(&'static str, String)> {
    vec![
        (
            "MESSAGE",
            format!("key {key_id} of owner {owner}: stored policy {fault}, read as always"),
        ),
        ("MESSAGE_ID", POLICY_FALLBACK_MESSAGE_ID.to_owned()),
        ("PRIORITY", "4".to_owned()),
        ("SYSLOG_IDENTIFIER", crate::SERVICE_NAME.to_owned()),
        ("CUSTODIO_OWNER_UID", owner.to_string()),
        ("CUSTODIO_KEY_ID", key_id.to_owned()),
        (POLICY_FAULT_FIELD, fault.name().to_owned()),
    ]
}

/// Journals the fallback of a key just read, once per read that finds one; nothing for a clean key.
/// The key is still used, as `always`, whether or not the entry could be written.
pub fn report(sink: &dyn AuditSink, record: &Record) {
    if let Some(fault) = record.policy_fault()
        && let Err(e) = sink.record_policy_fallback(record.owner(), record.id(), fault)
    {
        eprintln!(
            "{}: policy fallback of a key not recorded: {e}",
            crate::SERVICE_NAME
        );
    }
}

#[cfg(test)]
mod tests;
