//! The entry of a `SignBatch`.
use super::*;

use super::operation_tests::{get, key, literal};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_batch_entry_has_the_signing_fields_and_the_count() -> TestResult {
    let caller = Caller {
        uid: 1000,
        pid: 4242,
    };
    let e = OperationEntry::sign_batch(
        Outcome::SigningFailed,
        Some(caller),
        key()?,
        Some(AuditMechanism::Ecdsa),
        4,
    )
    .with_storage_kind(StorageKind::Tpm)
    .with_sign_cause(SignCause::KeyLost);
    assert_eq!(e.operation(), Operation::SignBatch);
    assert_eq!(
        (e.outcome_name(), e.priority(), e.count()),
        ("signing_failed", 3, Some(4))
    );
    assert_eq!(
        literal(&e.fields()),
        [
            (
                "MESSAGE",
                "batch signing failed after approval, no signature returned: uid 1000 pid 4242 key k9"
            ),
            ("MESSAGE_ID", "b3a7d90c5e1f4286a0c9e47d12f85b36"),
            ("PRIORITY", "3"),
            ("SYSLOG_IDENTIFIER", "custodiod"),
            ("CUSTODIO_UID", "1000"),
            ("CUSTODIO_PID", "4242"),
            ("CUSTODIO_KEY_ID", "k9"),
            ("CUSTODIO_OPERATION", "sign_batch"),
            ("CUSTODIO_OUTCOME", "signing_failed"),
            ("CUSTODIO_MECHANISM", "ecdsa"),
            ("CUSTODIO_SIGNATURES", "4"),
            ("CUSTODIO_STORAGE_KIND", "tpm"),
            ("CUSTODIO_CAUSE", "key_lost"),
            ("CUSTODIO_APP_ID_STATE", "undetermined"),
            ("CUSTODIO_TRANSPORT", "bus"),
        ]
    );
    // A cause is only for a failed batch; other operations have no count.
    let signed = OperationEntry::sign_batch(Outcome::Signed, Some(caller), key()?, None, 2)
        .with_sign_cause(SignCause::KeyLost);
    assert_eq!(signed.sign_cause(), None);
    assert_eq!(
        get(&signed.fields(), "CUSTODIO_SIGNATURES").as_deref(),
        Some("2")
    );
    assert_eq!(get(&signed.fields(), "CUSTODIO_MECHANISM"), None);
    let delete = OperationEntry::delete(DeleteOutcome::Deleted, Some(caller), key()?);
    assert_eq!(delete.count(), None);
    assert_eq!(get(&delete.fields(), "CUSTODIO_SIGNATURES"), None);
    Ok(())
}
