//! A denial, an unavailable polkit and a failing item sign nothing; the journal; the bus stays responsive.

use std::sync::Arc;

use super::{Rig, item, params, start, start_journal, wait_for};
use crate::bus::{Answer, TestResult, call};
use crate::common::{CKM_ECDSA, assert_entry};
use custodiod::audit::{AuditMechanism, FailingSink, MemorySink, Outcome};
use custodiod::creds::CredsError;

const PREFIX: &str = "com.rfirma.Custodio1.Error.";

fn items(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| item(CKM_ECDSA, i)).collect()
}

async fn ec_batch(rig: &Rig, n: usize) -> Result<Vec<Vec<u8>>, String> {
    let (id, p) = params(CKM_ECDSA);
    rig.batch(id, p, &items(n), "").await
}

#[test]
fn a_denial_and_an_unavailable_polkit_sign_nothing() -> TestResult {
    zbus::block_on(async {
        for (answer, error, outcome) in [
            (Answer::No, "PolkitDenied", Outcome::Denied),
            (Answer::Challenge, "PolkitDenied", Outcome::Denied),
            (
                Answer::Fail,
                "AuthorizationUnavailable",
                Outcome::AuthorizationUnavailable,
            ),
        ] {
            let rig = start().await?;
            rig.f.set_answer(answer);
            assert_eq!(ec_batch(&rig, 3).await, Err(format!("{PREFIX}{error}")));
            assert_eq!(rig.questions(), 1);
            assert_eq!(rig.spy.attempts(), 0, "nothing was signed");
            let entries = rig.sink.entries();
            assert_eq!(entries.len(), 1);
            assert_entry(
                &entries[0],
                "ec",
                AuditMechanism::from(&custodiod::sign::Mechanism::Ecdsa),
                outcome,
            );
        }
        Ok(())
    })
}

#[test]
fn a_failing_item_returns_no_signature_and_the_error_sign_reports() -> TestResult {
    zbus::block_on(async {
        for (cause, error) in [
            (CredsError::CannotDecrypt, "KeyLost"),
            (CredsError::Unavailable, "TemporarilyUnavailable"),
        ] {
            for at in [0, 1, 3] {
                let rig = start().await?;
                rig.spy.fail_at(at, cause);
                assert_eq!(ec_batch(&rig, 4).await, Err(format!("{PREFIX}{error}")));
                assert_eq!(
                    rig.spy.attempts(),
                    at + 1,
                    "the items were attempted in order up to the failure"
                );
                assert_eq!(rig.questions(), 1);
                let entries = rig.sink.entries();
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].outcome(), Outcome::SigningFailed);
            }
        }
        Ok(())
    })
}

#[test]
fn a_successful_batch_leaves_one_entry_with_the_signing_fields() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        ec_batch(&rig, 5).await?;
        let entries = rig.sink.entries();
        assert_eq!(entries.len(), 1);
        assert_entry(
            &entries[0],
            "ec",
            AuditMechanism::from(&custodiod::sign::Mechanism::Ecdsa),
            Outcome::Signed,
        );
        Ok(())
    })
}

#[test]
fn a_journal_that_cannot_record_returns_no_signature() -> TestResult {
    zbus::block_on(async {
        let seen = Arc::new(MemorySink::default());
        let rig = start_journal(Arc::new(FailingSink), seen).await?;
        assert_eq!(
            ec_batch(&rig, 2).await,
            Err(format!("{PREFIX}AuditUnavailable"))
        );
        Ok(())
    })
}

#[test]
fn the_bus_answers_while_a_batch_signs() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        rig.spy.park_at(1);
        let own = rig.f.bus.connect().await?;
        let other = rig.f.bus.connect().await?;
        let batch = {
            let items = items(3);
            std::thread::spawn(move || {
                zbus::block_on(async {
                    call(&own, "SignBatch", &("ec", CKM_ECDSA, 0u32, 0u32, items, ""))
                        .await
                        .map(|_| ())
                })
            })
        };
        wait_for("the batch parked at its second item", || rig.spy.parked()).await;
        for client in [&rig.f.client, &other] {
            let listed = call(client, "ListKeys", &()).await?;
            let keys: Vec<(String, String, String, Vec<u8>)> = listed.body().deserialize()?;
            assert_eq!(keys.len(), 2);
        }
        assert!(!batch.is_finished(), "the batch is still signing");
        rig.spy.release();
        wait_for("the batch finished", || batch.is_finished()).await;
        batch.join().expect("thread").map_err(|e| e.to_string())?;
        assert_eq!(rig.spy.attempts(), 3);
        Ok(())
    })
}
