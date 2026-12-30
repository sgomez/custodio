//! `SetKeyPolicy` and `KeyPolicy` over a private bus with a scripted polkit: the order of the checks, the rules of a
//! change, the journal entry, the lock shared with a delete, and the policy surviving a restart of the service.

// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use custodiod::audit::{AuditSink, FailingSink, MemorySink, OperationEntry, PolicyOutcome};
use custodiod::credentials::BusCredentials;
use custodiod::dbus::{BUS_NAME, Custodio, OBJECT_PATH};
use custodiod::dialog::clean;
use custodiod::dialog::message::{Details, Operation, Program, details};
use custodiod::polkit::{ACTION_ID, POLICY_ACTION_ID, PolkitAuthorizer};
use custodiod::store::{KeyStore, Policy};
use zbus::Connection;

use crate::bus::{Answer, CommReader, Fixture, TestResult, call, error_name};
use crate::common::{EC_P12, NoCredentials, import_with, uid};

type Rig = (Fixture, Arc<MemorySink>);

async fn start(answer: Answer) -> Result<Rig, Box<dyn std::error::Error>> {
    let sink = Arc::new(MemorySink::default());
    let comm: CommReader = Arc::new(|_| Some(b"rfirma\n".to_vec()));
    let f = Fixture::start_all(
        answer,
        |c: &Connection| BusCredentials::new(c.clone()),
        sink.clone(),
        None,
        (None, Some(comm)),
    )
    .await?;
    import_with(&f, "k", EC_P12, crate::common::PASSWORD).await?;
    Ok((f, sink))
}

async fn set(c: &Connection, id: &str, policy: &str) -> Result<(), String> {
    call(c, "SetKeyPolicy", &(id, policy))
        .await
        .map(|_| ())
        .map_err(|e| error_name(&e))
}

async fn read(c: &Connection, id: &str) -> Result<String, String> {
    let reply = call(c, "KeyPolicy", &(id,))
        .await
        .map_err(|e| error_name(&e))?;
    reply.body().deserialize().map_err(|e| e.to_string())
}

fn error(name: &str) -> Result<(), String> {
    Err(format!("com.rfirma.Custodio1.Error.{name}"))
}

fn entries(sink: &MemorySink) -> Vec<OperationEntry> {
    sink.operation_entries()
}

fn stored(f: &Fixture) -> Result<Policy, Box<dyn std::error::Error>> {
    Ok(f.store.get(uid(), "k")?.policy())
}

fn record_file(f: &Fixture) -> std::path::PathBuf {
    f.store.dir().join(uid().to_string()).join("k")
}

#[test]
fn the_read_asks_nothing_and_says_always_then_15s() -> TestResult {
    zbus::block_on(async {
        // Every polkit call would fail, so a question would show as an error and as a request.
        let (f, sink) = start(Answer::Fail).await?;
        let listed = call(&f.client, "ListKeys", &())
            .await?
            .body()
            .data()
            .to_vec();
        assert_eq!(read(&f.client, "k").await, Ok("always".to_owned()));
        f.store.set_policy(uid(), "k", Policy::Fifteen)?;
        assert_eq!(read(&f.client, "k").await, Ok("15s".to_owned()));
        assert_eq!(f.asked().len(), 0);
        assert_eq!(entries(&sink).len(), 0);
        // `ListKeys` keeps its reply: the policy is not in it.
        let again = call(&f.client, "ListKeys", &())
            .await?
            .body()
            .data()
            .to_vec();
        assert_eq!(listed, again);
        Ok(())
    })
}

#[test]
fn arguments_come_before_the_caller_and_the_key() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start(Answer::Yes).await?;
        for bad in ["", "ALWAYS", "15", "15S", "15s ", "never", "always\n"] {
            assert_eq!(set(&f.client, "missing", bad).await, error("InvalidArgs"));
            assert_eq!(set(&f.client, "k", bad).await, error("InvalidArgs"));
        }
        for bad in ["", "not a valid id!", "k-cert", &"a".repeat(80)] {
            assert_eq!(set(&f.client, bad, "15s").await, error("InvalidArgs"));
            assert_eq!(read(&f.client, bad).await, Err(error_of("InvalidArgs")));
        }
        assert_eq!(f.asked().len(), 0);
        assert_eq!(entries(&sink).len(), 0);
        assert_eq!(stored(&f)?, Policy::Always);
        // An unknown caller and a bad argument: the argument is the first answer.
        let sink = Arc::new(MemorySink::default());
        let g = Fixture::start(Answer::Yes, |_: &Connection| NoCredentials, sink).await?;
        assert_eq!(set(&g.client, "k", "bad").await, error("InvalidArgs"));
        assert_eq!(
            read(&g.client, "bad id!").await,
            Err(error_of("InvalidArgs"))
        );
        Ok(())
    })
}

fn error_of(name: &str) -> String {
    format!("com.rfirma.Custodio1.Error.{name}")
}

#[test]
fn an_unknown_caller_comes_before_the_key() -> TestResult {
    zbus::block_on(async {
        let sink = Arc::new(MemorySink::default());
        let g = Fixture::start(Answer::Yes, |_: &Connection| NoCredentials, sink.clone()).await?;
        // The key is missing, and the caller is unknown: the caller is the answer.
        assert_eq!(
            set(&g.client, "missing", "15s").await,
            error("AuthorizationUnavailable")
        );
        assert_eq!(
            read(&g.client, "missing").await,
            Err(error_of("AuthorizationUnavailable"))
        );
        assert_eq!(g.asked().len(), 0);
        assert_eq!(entries(&sink).len(), 0);
        Ok(())
    })
}

#[test]
fn a_missing_key_or_another_users_key_is_no_such_key_without_a_dialog() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start(Answer::Yes).await?;
        let p12 = EC_P12;
        custodiod::import::import_p12(
            &f.store,
            &custodiod::creds::memory::MemoryCreds::host(),
            &custodiod::tpm::open::NoTpm,
            uid() + 1,
            "foreign",
            p12,
            &secrecy::SecretString::from(crate::common::PASSWORD.to_owned()),
        )?;
        for id in ["missing", "foreign"] {
            for policy in ["15s", "always"] {
                assert_eq!(set(&f.client, id, policy).await, error("NoSuchKey"));
            }
            assert_eq!(read(&f.client, id).await, Err(error_of("NoSuchKey")));
        }
        assert_eq!(f.asked().len(), 0);
        assert_eq!(entries(&sink).len(), 0);
        assert_eq!(f.store.get(uid() + 1, "foreign")?.policy(), Policy::Always);
        Ok(())
    })
}

fn expected_details() -> HashMap<String, String> {
    // The test process has no program the service can name, so the dialog says so.
    let program = Program::Unknown;
    let message = details(&program, &Operation::ChangeTo15s(clean::key_id("k")));
    let Details(pairs) = message;
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

#[test]
fn to_15s_asks_once_under_its_own_action_and_is_journalled() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start(Answer::Yes).await?;
        let file = std::fs::read(record_file(&f))?;
        assert_eq!(set(&f.client, "k", "15s").await, Ok(()));
        let requests = f
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, POLICY_ACTION_ID);
        assert_eq!(POLICY_ACTION_ID, "com.rfirma.custodio.change-policy");
        // The same interaction flag as the other actions.
        assert_eq!(requests[0].1, 1);
        let sent = f
            .details
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(sent, [expected_details()]);
        assert_eq!(read(&f.client, "k").await, Ok("15s".to_owned()));
        assert_eq!(stored(&f)?, Policy::Fifteen);
        assert_ne!(std::fs::read(record_file(&f))?, file);
        let all = entries(&sink);
        assert_eq!(all.len(), 1);
        let e = &all[0];
        assert_eq!(e.policies(), Some((Policy::Always, Policy::Fifteen)));
        assert_eq!(e.outcome_name(), "changed");
        assert_eq!(e.key_id().as_str(), "k");
        assert_eq!(e.caller().map(|c| c.uid), Some(uid()));
        assert!(entries_are_policy(&all));
        // The key still lists and a signature still asks: the new action is not the sign action.
        assert!(!requests.iter().any(|r| r.0 == ACTION_ID));
        Ok(())
    })
}

fn entries_are_policy(all: &[OperationEntry]) -> bool {
    all.iter()
        .all(|e| e.operation() == custodiod::audit::Operation::ChangePolicy)
}

#[test]
fn a_denied_change_leaves_always_and_an_entry() -> TestResult {
    zbus::block_on(async {
        let (f, sink) = start(Answer::No).await?;
        assert_eq!(set(&f.client, "k", "15s").await, error("PolkitDenied"));
        assert_eq!(read(&f.client, "k").await, Ok("always".to_owned()));
        assert_eq!(stored(&f)?, Policy::Always);
        let all = entries(&sink);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].outcome_name(), "denied");
        assert_eq!(all[0].policies(), Some((Policy::Always, Policy::Fifteen)));
        assert_eq!(all[0].priority(), 5);
        Ok(())
    })
}

#[test]
fn unavailable_polkit_changes_nothing_and_journals_authorization_unavailable() -> TestResult {
    zbus::block_on(async {
        for answer in [Answer::Fail, Answer::Challenge] {
            let (f, sink) = start(answer).await?;
            let expected = if matches!(answer, Answer::Fail) {
                error("AuthorizationUnavailable")
            } else {
                error("PolkitDenied")
            };
            assert_eq!(set(&f.client, "k", "15s").await, expected);
            assert_eq!(stored(&f)?, Policy::Always);
            let all = entries(&sink);
            assert_eq!(all.len(), 1);
            let outcome = if matches!(answer, Answer::Fail) {
                PolicyOutcome::AuthorizationUnavailable
            } else {
                PolicyOutcome::Denied
            };
            assert_eq!(all[0].outcome_name(), outcome.name());
        }
        Ok(())
    })
}

#[test]
fn to_always_asks_nothing_and_is_journalled() -> TestResult {
    zbus::block_on(async {
        // Polkit would deny and fail: it is never asked.
        let (f, sink) = start(Answer::Fail).await?;
        f.store.set_policy(uid(), "k", Policy::Fifteen)?;
        assert_eq!(set(&f.client, "k", "always").await, Ok(()));
        assert_eq!(f.asked().len(), 0);
        assert_eq!(read(&f.client, "k").await, Ok("always".to_owned()));
        assert_eq!(stored(&f)?, Policy::Always);
        let all = entries(&sink);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].policies(), Some((Policy::Fifteen, Policy::Always)));
        assert_eq!(all[0].outcome_name(), "changed");
        Ok(())
    })
}

#[test]
fn the_same_policy_again_asks_nothing_writes_nothing_and_leaves_no_entry() -> TestResult {
    use std::os::unix::fs::MetadataExt;
    zbus::block_on(async {
        for (start_with, again) in [(Policy::Always, "always"), (Policy::Fifteen, "15s")] {
            let (f, sink) = start(Answer::Fail).await?;
            f.store.set_policy(uid(), "k", start_with)?;
            let (bytes, meta) = (
                std::fs::read(record_file(&f))?,
                std::fs::metadata(record_file(&f))?,
            );
            assert_eq!(set(&f.client, "k", again).await, Ok(()));
            let after = std::fs::metadata(record_file(&f))?;
            assert_eq!(std::fs::read(record_file(&f))?, bytes);
            // A rewrite of the same bytes would be another inode (rename) and another mtime.
            assert_eq!(
                (after.ino(), after.mtime_nsec()),
                (meta.ino(), meta.mtime_nsec())
            );
            assert_eq!(f.asked().len(), 0);
            assert_eq!(entries(&sink).len(), 0);
        }
        Ok(())
    })
}

#[test]
fn an_entry_that_cannot_be_submitted_refuses_the_change() -> TestResult {
    zbus::block_on(async {
        for (from, to) in [(Policy::Always, "15s"), (Policy::Fifteen, "always")] {
            let sink: Arc<dyn AuditSink> = Arc::new(FailingSink);
            let f = Fixture::start(
                Answer::Yes,
                |c: &Connection| BusCredentials::new(c.clone()),
                sink,
            )
            .await?;
            import_with(&f, "k", EC_P12, crate::common::PASSWORD).await?;
            f.store.set_policy(uid(), "k", from)?;
            assert_eq!(set(&f.client, "k", to).await, error("AuditUnavailable"));
            assert_eq!(stored(&f)?, from);
        }
        Ok(())
    })
}

#[test]
fn a_denied_change_with_a_failing_sink_is_audit_unavailable() -> TestResult {
    zbus::block_on(async {
        let sink: Arc<dyn AuditSink> = Arc::new(FailingSink);
        let f = Fixture::start(
            Answer::No,
            |c: &Connection| BusCredentials::new(c.clone()),
            sink,
        )
        .await?;
        import_with(&f, "k", EC_P12, crate::common::PASSWORD).await?;
        assert_eq!(set(&f.client, "k", "15s").await, error("AuditUnavailable"));
        assert_eq!(stored(&f)?, Policy::Always);
        Ok(())
    })
}

/// Waits until `cond` holds, for a bounded time.
fn until(cond: impl Fn() -> bool) -> TestResult {
    for _ in 0..500 {
        if cond() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err("condition not reached".into())
}

/// The rig after two calls, and what each of them answered.
type Raced = (Rig, [Result<(), String>; 2]);

/// One call parked at polkit holds the key; the other call waits for it and does not reach polkit.
/// `first` and `second` are `(method, body)` of the two requests.
fn race(
    first: (&'static str, &'static str),
    second: (&'static str, &'static str),
) -> Result<Raced, Box<dyn std::error::Error>> {
    let rig = zbus::block_on(start(Answer::Yes))?;
    let f = &rig.0;
    f.hold.store(100, Ordering::SeqCst);
    let ask = |(method, arg): (&'static str, &'static str)| {
        let client = f.client.clone();
        std::thread::spawn(move || {
            zbus::block_on(async {
                let reply = if method == "SetKeyPolicy" {
                    call(&client, method, &("k", arg)).await
                } else {
                    call(&client, method, &("k",)).await
                };
                reply.map(|_| ()).map_err(|e| error_name(&e))
            })
        })
    };
    let one = ask(first);
    until(|| f.asked().len() == 1)?;
    let two = ask(second);
    // The second call is queued behind the first: it never reaches polkit while the first is parked.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(f.asked().len(), 1, "the second call overtook the first");
    f.hold.store(0, Ordering::SeqCst);
    let results = [
        one.join().map_err(|_| "thread")?,
        two.join().map_err(|_| "thread")?,
    ];
    Ok((rig, results))
}

#[test]
fn a_delete_started_while_a_change_waits_runs_after_it() -> TestResult {
    let ((f, sink), results) = race(("SetKeyPolicy", "15s"), ("DeleteKey", ""))?;
    assert_eq!(results, [Ok(()), Ok(())]);
    zbus::block_on(async {
        assert_eq!(read(&f.client, "k").await, Err(error_of("NoSuchKey")));
        // The deleted key's policy is not resurrected: a new import reads `always`.
        import_with(&f, "k", EC_P12, crate::common::PASSWORD).await?;
        assert_eq!(read(&f.client, "k").await, Ok("always".to_owned()));
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let ops: Vec<_> = entries(&sink)
        .iter()
        .map(OperationEntry::outcome_name)
        .collect();
    assert_eq!(ops, ["changed", "deleted"]);
    Ok(())
}

#[test]
fn a_change_started_while_a_delete_waits_finds_no_key() -> TestResult {
    let ((f, sink), results) = race(("DeleteKey", ""), ("SetKeyPolicy", "15s"))?;
    assert_eq!(results, [Ok(()), error("NoSuchKey")]);
    zbus::block_on(async {
        import_with(&f, "k", EC_P12, crate::common::PASSWORD).await?;
        assert_eq!(read(&f.client, "k").await, Ok("always".to_owned()));
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let ops: Vec<_> = entries(&sink)
        .iter()
        .map(OperationEntry::outcome_name)
        .collect();
    assert_eq!(ops, ["deleted"]);
    Ok(())
}

// The fixture names the service connection `_service` because most tests never touch it; this one stops it.
#[allow(clippy::used_underscore_binding)]
#[test]
fn the_policy_survives_a_restart_of_the_service() -> TestResult {
    zbus::block_on(async {
        let (f, _sink) = start(Answer::Yes).await?;
        assert_eq!(set(&f.client, "k", "15s").await, Ok(()));
        // The service goes away; another one opens the same state directory.
        f._service.release_name(BUS_NAME).await?;
        f._service
            .object_server()
            .remove::<Custodio<PolkitAuthorizer, BusCredentials>, _>(OBJECT_PATH)
            .await?;
        let service = f.bus.connect().await?;
        let object = Custodio::new(
            Arc::new(KeyStore::open(f.store.dir())?),
            PolkitAuthorizer::new(service.clone()),
            BusCredentials::new(service.clone()),
            Arc::new(MemorySink::default()),
        );
        service.object_server().at(OBJECT_PATH, object).await?;
        service.request_name(BUS_NAME).await?;
        assert_eq!(read(&f.client, "k").await, Ok("15s".to_owned()));
        Ok(())
    })
}
