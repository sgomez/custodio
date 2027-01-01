//! The journal entry of a `SignBatch` (F241), read from the entries the service recorded: one entry of the
//! `sign_batch` operation for every batch that reached polkit, with the number of signatures, and never the title.
//! The rejected calls (no entry at all) are in `sign_batch::rejections`; the entry that cannot be recorded is in
//! `sign_batch::failures`. The same rig as `sign_batch`: a private bus, a scripted polkit, software keys and a double of
//! the credential service that fails or parks at a chosen signature.

// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;

use custodiod::audit::{
    AuditMechanism, Operation, OperationEntry, Outcome, SIGN_BATCH_MESSAGE_ID, SignCause,
};
use custodiod::creds::CredsError;
use custodiod::sign::Mechanism;

use crate::bus::{Answer, TestResult, call, sign};
use crate::common::{CKM_ECDSA, assert_entry};
use crate::sign_batch::{Rig, item, params, start, wait_for};

/// A title no other field can hold by accident.
const TITLE: &str = "Zebra-Quartz Contrato-7731.pdf";

fn items(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| item(CKM_ECDSA, i)).collect()
}

async fn ec_batch(rig: &Rig, n: usize) -> Result<Vec<Vec<u8>>, String> {
    let (id, p) = params(CKM_ECDSA);
    rig.batch(id, p, &items(n), TITLE).await
}

/// The one batch entry, with no entry of the `sign` operation next to it.
fn only_entry(rig: &Rig) -> OperationEntry {
    assert_eq!(rig.sink.entries().len(), 0, "a sign entry for a batch");
    let mut entries = rig.sink.operation_entries();
    assert_eq!(entries.len(), 1, "exactly one entry per batch");
    let entry = entries.remove(0);
    assert_eq!(entry.operation(), Operation::SignBatch);
    assert_eq!(
        entry.fields()[1],
        ("MESSAGE_ID", SIGN_BATCH_MESSAGE_ID.to_owned())
    );
    entry
}

fn field(entry: &OperationEntry, name: &str) -> Option<String> {
    entry
        .fields()
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// Whether `needle` or a fragment of it (each word, and each run of 5 characters) is anywhere in the entry: every
/// field name and value, and its debug text.
fn mentions(entry: &OperationEntry, needle: &str) -> bool {
    let mut text = format!("{entry:?}");
    for (name, value) in entry.fields() {
        text.push_str(name);
        text.push_str(&value);
    }
    let words = needle.split([' ', '-', '.']).filter(|w| w.len() > 3);
    let chars: Vec<char> = needle.chars().collect();
    let runs = chars.windows(5).map(|w| w.iter().collect::<String>());
    text.contains(needle)
        || words
            .chain(runs.map(|r| r.leak() as &str))
            .any(|f| text.contains(f))
}

#[test]
fn the_title_scan_finds_a_planted_string() -> TestResult {
    // The negative control of the scan: a title planted in the one place a bug would put it (the message) is found.
    let planted = OperationEntry::sign_batch(
        Outcome::Signed,
        None,
        custodiod::audit::KeyId::new("Zebra-Quartz")?,
        None,
        1,
    );
    assert!(
        mentions(&planted, TITLE),
        "the scan cannot see a planted fragment"
    );
    let clean = OperationEntry::sign_batch(
        Outcome::Signed,
        None,
        custodiod::audit::KeyId::new("ec")?,
        None,
        1,
    );
    assert!(!mentions(&clean, TITLE));
    Ok(())
}

/// The fields of a batch entry and of the `Sign` entry of the same call that name the caller, the key and the way in.
const SHARED: [&str; 9] = [
    "CUSTODIO_UID",
    "CUSTODIO_PID",
    "CUSTODIO_KEY_ID",
    "CUSTODIO_MECHANISM",
    "CUSTODIO_STORAGE_KIND",
    "CUSTODIO_APP_ID_STATE",
    "CUSTODIO_TRANSPORT",
    "PRIORITY",
    "CUSTODIO_OUTCOME",
];

fn shared(fields: Vec<(&'static str, String)>) -> BTreeMap<&'static str, String> {
    fields
        .into_iter()
        .filter(|(n, _)| SHARED.contains(n))
        .collect()
}

async fn signed(n: usize) -> TestResult {
    let rig = start().await?;
    let signatures = ec_batch(&rig, n).await?;
    assert_eq!(signatures.len(), n);
    let batch = only_entry(&rig);
    assert_eq!(batch.outcome_name(), "signed");
    assert_eq!(batch.count(), Some(u32::try_from(signatures.len())?));
    assert_eq!(field(&batch, "CUSTODIO_SIGNATURES"), Some(n.to_string()));
    assert!(!mentions(&batch, TITLE), "the title is in the entry");
    // The same key, called through `Sign` in the same test, leaves an entry with the same caller, key and way in.
    let (id, _) = params(CKM_ECDSA);
    sign(&rig.f.client, id, CKM_ECDSA, &item(CKM_ECDSA, 0)).await?;
    let entries = rig.sink.entries();
    assert_eq!(entries.len(), 1);
    assert_entry(
        &entries[0],
        id,
        AuditMechanism::from(&Mechanism::Ecdsa),
        Outcome::Signed,
    );
    assert_eq!(shared(batch.fields()), shared(entries[0].fields()));
    assert_eq!(rig.sink.operation_entries().len(), 1);
    Ok(())
}

#[test]
fn a_batch_of_one_is_recorded_as_signed_with_a_count_of_one() -> TestResult {
    zbus::block_on(signed(1))
}

#[test]
fn a_batch_of_the_maximum_is_recorded_as_signed_with_the_number_returned() -> TestResult {
    zbus::block_on(signed(8))
}

async fn nothing_returned(answer: Answer, error: &str, outcome: &str) -> TestResult {
    let rig = start().await?;
    rig.f.set_answer(answer);
    assert_eq!(
        ec_batch(&rig, 3).await,
        Err(format!("com.rfirma.Custodio1.Error.{error}"))
    );
    assert_eq!(rig.spy.attempts(), 0);
    let entry = only_entry(&rig);
    assert_eq!(entry.outcome_name(), outcome);
    assert_eq!(entry.count(), Some(3), "the number asked for");
    assert_eq!(field(&entry, "CUSTODIO_CAUSE"), None);
    assert_eq!(
        field(&entry, "CUSTODIO_UID"),
        Some(crate::common::uid().to_string())
    );
    assert_eq!(field(&entry, "CUSTODIO_KEY_ID").as_deref(), Some("ec"));
    assert_eq!(
        field(&entry, "CUSTODIO_MECHANISM").as_deref(),
        Some("ecdsa")
    );
    assert_eq!(field(&entry, "CUSTODIO_TRANSPORT").as_deref(), Some("bus"));
    assert!(!mentions(&entry, TITLE), "the title is in the entry");
    Ok(())
}

#[test]
fn a_denied_batch_is_recorded_as_denied_with_the_number_asked_for() -> TestResult {
    zbus::block_on(nothing_returned(Answer::No, "PolkitDenied", "denied"))
}

#[test]
fn a_challenge_is_recorded_as_denied() -> TestResult {
    zbus::block_on(nothing_returned(
        Answer::Challenge,
        "PolkitDenied",
        "denied",
    ))
}

#[test]
fn an_unavailable_polkit_is_recorded_as_authorization_unavailable() -> TestResult {
    zbus::block_on(nothing_returned(
        Answer::Fail,
        "AuthorizationUnavailable",
        "authorization_unavailable",
    ))
}

/// A batch of 4 whose signature `at` fails: nothing is returned, the entry is `signing_failed` with the 4 asked for
/// (not `at`, the number made, and never `signed`).
async fn failed(cause: CredsError, error: &str, at: usize, why: Option<SignCause>) -> TestResult {
    let rig = start().await?;
    rig.spy.fail_at(at, cause);
    assert_eq!(
        ec_batch(&rig, 4).await,
        Err(format!("com.rfirma.Custodio1.Error.{error}"))
    );
    assert_eq!(rig.spy.attempts(), at + 1, "signatures attempted");
    let entry = only_entry(&rig);
    assert_eq!(entry.outcome_name(), "signing_failed");
    assert_eq!(entry.count(), Some(4));
    assert_eq!(entry.sign_cause(), why);
    assert_eq!(
        field(&entry, "CUSTODIO_CAUSE"),
        why.map(|c| c.name().to_owned())
    );
    assert_eq!(field(&entry, "PRIORITY").as_deref(), Some("3"));
    assert!(!mentions(&entry, TITLE), "the title is in the entry");
    Ok(())
}

#[test]
fn a_lost_key_at_the_first_item_is_recorded_as_failed_with_its_cause() -> TestResult {
    zbus::block_on(failed(
        CredsError::CannotDecrypt,
        "KeyLost",
        0,
        Some(SignCause::KeyLost),
    ))
}

#[test]
fn a_lost_key_at_the_last_item_is_recorded_as_failed_not_signed_though_three_were_made()
-> TestResult {
    zbus::block_on(failed(
        CredsError::CannotDecrypt,
        "KeyLost",
        3,
        Some(SignCause::KeyLost),
    ))
}

#[test]
fn an_unavailable_credential_service_in_the_middle_is_recorded_with_its_cause() -> TestResult {
    zbus::block_on(failed(
        CredsError::Unavailable,
        "TemporarilyUnavailable",
        1,
        Some(SignCause::TemporarilyUnavailable),
    ))
}

#[test]
fn any_other_failure_is_recorded_as_failed_without_a_cause() -> TestResult {
    zbus::block_on(failed(CredsError::BadRequest, "Internal", 2, None))
}

#[test]
fn two_batches_leave_two_entries_with_their_own_counts() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        ec_batch(&rig, 2).await?;
        ec_batch(&rig, 5).await?;
        let counts: Vec<_> = rig
            .sink
            .operation_entries()
            .iter()
            .map(OperationEntry::count)
            .collect();
        assert_eq!(counts, [Some(2), Some(5)]);
        assert_eq!(rig.sink.entries().len(), 0);
        Ok(())
    })
}

/// Sends a `SignBatch` of 3 on `client` and stops waiting for the reply, by dropping the call, as soon as `done`;
/// then closes the connection. The service runs on this thread, so the wait polls it.
async fn abandon(client: zbus::Connection, done: impl Fn() -> bool) {
    use std::future::Future;
    use std::task::Poll;
    let body = ("ec", CKM_ECDSA, 0u32, 0u32, items(3), "");
    let mut pending = Box::pin(call(&client, "SignBatch", &body));
    std::future::poll_fn(|cx| {
        if done() || pending.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
    drop(pending);
    drop(client);
}

/// A client that stops waiting while the dialog is open (polkit has the question): when the person answers, the
/// service goes on, signs and records. Written in `docs/api.md` as this test shows it.
#[test]
fn a_client_that_stops_waiting_while_the_dialog_is_open_still_gets_its_batch_signed_and_recorded()
-> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        rig.f.hold.store(99, std::sync::atomic::Ordering::SeqCst);
        let own = rig.f.bus.connect().await?;
        abandon(own, || rig.f.asked().len() == 1).await;
        assert!(
            rig.sink.operation_entries().is_empty(),
            "nothing is recorded before the answer"
        );
        rig.f.hold.store(0, std::sync::atomic::Ordering::SeqCst);
        wait_for("the batch was recorded", || {
            !rig.sink.operation_entries().is_empty()
        })
        .await;
        let entry = only_entry(&rig);
        assert_eq!((entry.outcome_name(), entry.count()), DROPPED_DIALOG);
        assert_eq!(rig.spy.attempts(), DROPPED_DIALOG_SIGNATURES);
        Ok(())
    })
}

/// A client that stops waiting after the approval, while the second signature is being made.
#[test]
fn a_client_that_stops_waiting_after_the_approval_still_gets_its_batch_signed_and_recorded()
-> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        rig.spy.park_at(1);
        let own = rig.f.bus.connect().await?;
        abandon(own, || rig.spy.parked()).await;
        assert!(
            rig.sink.operation_entries().is_empty(),
            "nothing is recorded while it signs"
        );
        rig.spy.release();
        wait_for("the batch was recorded", || {
            !rig.sink.operation_entries().is_empty()
        })
        .await;
        let entry = only_entry(&rig);
        assert_eq!((entry.outcome_name(), entry.count()), DROPPED_APPROVED);
        assert_eq!(rig.spy.attempts(), DROPPED_APPROVED_SIGNATURES);
        Ok(())
    })
}

// What the two tests above show; `docs/api.md` states the same.
const DROPPED_DIALOG: (&str, Option<u32>) = ("signed", Some(3));
const DROPPED_DIALOG_SIGNATURES: usize = 3;
const DROPPED_APPROVED: (&str, Option<u32>) = ("signed", Some(3));
const DROPPED_APPROVED_SIGNATURES: usize = 3;
