//! `Sign` on a key whose policy is `15s`: the remembered approval over a private bus with a scripted polkit and a
//! clock the test moves. Time is never slept.

// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::future::Future;
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use custodiod::audit::Caller;
use custodiod::audit::MemorySink;
use custodiod::credentials::{CallerCredentials, CredentialsError, Pinned};
use custodiod::remembered::{Clock, Remembered};
use custodiod::store::Policy;
use zbus::Connection;

use crate::bus::{Answer, Fixture, TestResult, call, error_name, sign};
use crate::common::{CKM_ECDSA, EC_P12, PASSWORD, digest, import_with, uid};

/// A clock the test moves, in milliseconds.
#[derive(Clone)]
struct Manual(Arc<AtomicU64>);

impl Manual {
    fn advance(&self, by: Duration) {
        self.0
            .fetch_add(u64::try_from(by.as_millis()).unwrap(), Ordering::SeqCst);
    }
}

impl Clock for Manual {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

const RECERT: &[u8] = include_bytes!("fixtures/cert-p256-recert.der");

/// The process the next caller is: the fake credentials hand out its pidfd, as the bus does for the real peer.
#[derive(Clone)]
struct Who(Arc<Mutex<u32>>);

impl Who {
    fn set(&self, pid: u32) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = pid;
    }
}

fn pidfd_of(pid: u32) -> Option<OwnedFd> {
    let pid = rustix::process::Pid::from_raw(i32::try_from(pid).ok()?)?;
    rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
}

impl CallerCredentials for Who {
    async fn credentials(&self, sender: &str) -> Result<Caller, CredentialsError> {
        self.pinned_with_label(sender).await.map(|p| p.caller)
    }

    async fn pinned_credentials(
        &self,
        sender: &str,
    ) -> Result<(Caller, Option<OwnedFd>), CredentialsError> {
        self.pinned_with_label(sender)
            .await
            .map(|p| (p.caller, p.pidfd))
    }

    fn pinned_with_label(
        &self,
        _: &str,
    ) -> impl Future<Output = Result<Pinned, CredentialsError>> + Send {
        let pid = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        std::future::ready(Ok(Pinned {
            caller: Caller { uid: uid(), pid },
            pidfd: pidfd_of(pid),
            label: None,
        }))
    }
}

/// Another process of the same user, alive until the guard is dropped.
struct Other(Child);

impl Other {
    fn start() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self(
            Command::new("sleep")
                .arg("120")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        ))
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Rig {
    sink: Arc<MemorySink>,
    who: Who,
    f: Fixture,
    clock: Manual,
    remembered: Arc<Remembered>,
}

async fn start(policy: Policy) -> Result<Rig, Box<dyn std::error::Error>> {
    let sink = Arc::new(MemorySink::default());
    start_with(policy, sink.clone(), sink).await
}

async fn start_with(
    policy: Policy,
    sink: Arc<dyn custodiod::audit::AuditSink>,
    seen: Arc<MemorySink>,
) -> Result<Rig, Box<dyn std::error::Error>> {
    let clock = Manual(Arc::new(AtomicU64::new(1_000_000)));
    let remembered = Remembered::with_clock(Arc::new(clock.clone()));
    let who = Who(Arc::new(Mutex::new(std::process::id())));
    let creds = who.clone();
    let f = Fixture::start_remembering(
        Answer::Yes,
        move |_: &Connection| creds,
        sink,
        None,
        (None, None),
        Some(remembered.clone()),
    )
    .await?;
    import_with(&f, "k", EC_P12, PASSWORD).await?;
    import_with(&f, "other", EC_P12, PASSWORD).await?;
    f.store.set_policy(uid(), "k", policy)?;
    f.store.set_policy(uid(), "other", policy)?;
    Ok(Rig {
        sink: seen,
        who,
        f,
        clock,
        remembered,
    })
}

impl Rig {
    /// One `Sign` of key `id` over a connection of its own, as a new client of the same process would.
    async fn sign_on_new_connection(&self, id: &str) -> Result<Vec<u8>, String> {
        let c = self.f.bus.connect().await.map_err(|e| e.to_string())?;
        sign(&c, id, CKM_ECDSA, &digest())
            .await
            .map_err(|e| error_name(&e))
    }

    fn questions(&self) -> usize {
        self.f.asked().len()
    }
}

#[test]
fn every_sign_on_an_always_key_asks() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Always).await?;
        for n in 1..=4 {
            assert!(rig.sign_on_new_connection("k").await.is_ok());
            assert_eq!(rig.questions(), n);
        }
        assert_eq!(rig.remembered.held(), 0);
        Ok(())
    })
}

#[test]
fn the_same_process_signs_again_over_a_new_connection_without_asking() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 1);
        for _ in 0..5 {
            assert!(rig.sign_on_new_connection("k").await.is_ok());
        }
        assert_eq!(rig.questions(), 1);
        Ok(())
    })
}

#[test]
fn the_seventh_signature_asks_again() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        for _ in 0..6 {
            assert!(rig.sign_on_new_connection("k").await.is_ok());
        }
        assert_eq!(rig.questions(), 1);
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 2);
        // The new approval is a fresh one.
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 2);
        Ok(())
    })
}

#[test]
fn the_window_is_fifteen_seconds_from_the_approval_and_a_signature_does_not_extend_it() -> TestResult
{
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        rig.clock.advance(Duration::from_secs(10));
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        rig.clock.advance(Duration::from_millis(4_999));
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 1);
        rig.clock.advance(Duration::from_millis(1));
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 2);
        Ok(())
    })
}

#[test]
fn another_key_asks_for_itself() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert!(rig.sign_on_new_connection("other").await.is_ok());
        assert_eq!(rig.questions(), 2);
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert!(rig.sign_on_new_connection("other").await.is_ok());
        assert_eq!(rig.questions(), 2);
        Ok(())
    })
}

#[test]
fn a_denied_dialog_remembers_nothing() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        rig.f.set_answer(Answer::No);
        assert_eq!(
            rig.sign_on_new_connection("k").await,
            Err("com.rfirma.Custodio1.Error.PolkitDenied".to_owned())
        );
        rig.f.set_answer(Answer::Yes);
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 2);
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.questions(), 2);
        Ok(())
    })
}

/// An approval of `k` by this process, so the next `Sign` would not ask.
async fn approved(rig: &Rig) -> TestResult {
    assert!(rig.sign_on_new_connection("k").await.is_ok());
    let asked = rig.questions();
    assert!(rig.sign_on_new_connection("k").await.is_ok());
    assert_eq!(rig.questions(), asked, "the approval is live");
    Ok(())
}

/// The next `Sign` of `k` asks (exactly one more question) and signs.
async fn asks_next(rig: &Rig) {
    let before = rig.questions();
    assert!(rig.sign_on_new_connection("k").await.is_ok());
    assert_eq!(rig.questions(), before + 1);
}

/// The next `Sign` of `k` does not ask.
async fn does_not_ask_next(rig: &Rig) {
    let before = rig.questions();
    assert!(rig.sign_on_new_connection("k").await.is_ok());
    assert_eq!(rig.questions(), before);
}

#[test]
fn another_process_of_the_same_user_asks_for_itself() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        let other = Other::start()?;
        rig.who.set(other.0.id());
        asks_next(&rig).await;
        does_not_ask_next(&rig).await;
        rig.who.set(std::process::id());
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn delete_replace_and_import_ask_and_leave_the_approval_alone() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        let before = rig.questions();
        call(
            &rig.f.client,
            "ReplaceCertificate",
            &("other", RECERT.to_vec()),
        )
        .await?;
        call(&rig.f.client, "DeleteKey", &("other",)).await?;
        call(
            &rig.f.client,
            "ImportP12",
            &("third", EC_P12.to_vec(), PASSWORD),
        )
        .await?;
        assert_eq!(rig.questions(), before + 3);
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_successful_delete_ends_the_approval() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        call(&rig.f.client, "DeleteKey", &("k",)).await?;
        import_with(&rig.f, "k", EC_P12, PASSWORD).await?;
        rig.f.store.set_policy(uid(), "k", Policy::Fifteen)?;
        asks_next(&rig).await;
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_denied_delete_or_replace_leaves_the_approval_usable() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        rig.f.set_answer(Answer::No);
        assert!(call(&rig.f.client, "DeleteKey", &("k",)).await.is_err());
        assert!(
            call(&rig.f.client, "ReplaceCertificate", &("k", RECERT.to_vec()))
                .await
                .is_err()
        );
        rig.f.set_answer(Answer::Yes);
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_failed_replace_leaves_the_approval_usable() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        // Not a certificate: refused after the approval, so nothing was replaced.
        assert!(
            call(
                &rig.f.client,
                "ReplaceCertificate",
                &("k", vec![1_u8, 2, 3])
            )
            .await
            .is_err()
        );
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_successful_replace_ends_the_approval() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        call(&rig.f.client, "ReplaceCertificate", &("k", RECERT.to_vec())).await?;
        asks_next(&rig).await;
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_policy_change_ends_the_approval_and_a_same_policy_one_does_not() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        call(&rig.f.client, "SetKeyPolicy", &("k", "15s")).await?;
        does_not_ask_next(&rig).await;
        call(&rig.f.client, "SetKeyPolicy", &("k", "always")).await?;
        // `always` now: every Sign asks, and the table holds nothing for the key.
        asks_next(&rig).await;
        asks_next(&rig).await;
        assert_eq!(rig.remembered.held(), 0);
        call(&rig.f.client, "SetKeyPolicy", &("k", "15s")).await?;
        asks_next(&rig).await;
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_denied_dialog_leaves_a_live_approval_usable() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        // Another process is denied; this one keeps its approval.
        let other = Other::start()?;
        rig.who.set(other.0.id());
        rig.f.set_answer(Answer::No);
        assert!(rig.sign_on_new_connection("k").await.is_err());
        rig.who.set(std::process::id());
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn the_exit_of_the_process_ends_its_approval() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        let mut other = Other::start()?;
        rig.who.set(other.0.id());
        assert!(rig.sign_on_new_connection("k").await.is_ok());
        assert_eq!(rig.remembered.held(), 1);
        other.0.kill()?;
        other.0.wait()?;
        let start = Instant::now();
        while rig.remembered.held() != 0 {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "entry never went"
            );
            std::thread::yield_now();
        }
        Ok(())
    })
}

/// Waits, bounded, for `condition`, while the service (which runs on this thread) keeps being polled.
async fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < Duration::from_secs(10), "never: {what}");
        let mut yielded = false;
        std::future::poll_fn(|cx| {
            if yielded {
                return std::task::Poll::Ready(());
            }
            yielded = true;
            std::thread::sleep(Duration::from_millis(1));
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        })
        .await;
    }
}

/// `n` `Sign` calls of `k` sent at once, each on a connection of its own, while polkit holds every dialog.
/// `answers` says what polkit answers to the dialog with that number (1-based); `release` runs when all the calls
/// are in (one dialog, the others waiting) and lets the held dialog go. Returns the results of the calls.
async fn concurrent(
    rig: &Rig,
    n: usize,
    answers: fn(usize) -> Answer,
    expect_held: usize,
) -> (Vec<Result<Vec<u8>, String>>, usize) {
    let most_open = Arc::new(AtomicU64::new(0));
    {
        let (answer, asked, remembered, most) = (
            rig.f.answer.clone(),
            rig.f.asked.clone(),
            rig.remembered.clone(),
            most_open.clone(),
        );
        rig.f.on_request(move || {
            let k = asked.lock().unwrap().len();
            *answer.lock().unwrap() = answers(k);
            most.fetch_max(remembered.open_dialogs() as u64, Ordering::SeqCst);
        });
    }
    rig.f.hold.store(usize::MAX, Ordering::SeqCst);
    let finished = Arc::new(AtomicU64::new(0));
    let mut calls = Vec::new();
    for _ in 0..n {
        let c = rig.f.bus.connect().await.unwrap();
        let finished = finished.clone();
        calls.push(std::thread::spawn(move || {
            let r = zbus::block_on(sign(&c, "k", CKM_ECDSA, &digest())).map_err(|e| error_name(&e));
            finished.fetch_add(1, Ordering::SeqCst);
            r
        }));
    }
    wait_for("one dialog and the others waiting", || {
        rig.questions() == 1 && rig.remembered.held() == expect_held
    })
    .await;
    rig.f.hold.store(0, Ordering::SeqCst);
    let n = n as u64;
    wait_for("every call done", || finished.load(Ordering::SeqCst) == n).await;
    let results: Vec<_> = calls.into_iter().map(|c| c.join().unwrap()).collect();
    let most = usize::try_from(most_open.load(Ordering::SeqCst)).unwrap();
    (results, most)
}

#[test]
fn three_calls_at_once_show_one_dialog_when_it_is_approved() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        let (results, most) = concurrent(&rig, 3, |_| Answer::Yes, 3).await;
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(rig.questions(), 1);
        assert_eq!(most, 1);
        Ok(())
    })
}

#[test]
fn when_the_dialog_is_denied_the_next_waiting_call_asks_and_its_approval_serves_the_last()
-> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        let (results, most) = concurrent(
            &rig,
            3,
            |k| if k == 1 { Answer::No } else { Answer::Yes },
            3,
        )
        .await;
        let denied = "com.rfirma.Custodio1.Error.PolkitDenied".to_owned();
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(denied.clone()))
                .count(),
            1
        );
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 2);
        assert_eq!(rig.questions(), 2);
        assert_eq!(most, 1);
        Ok(())
    })
}

#[test]
fn two_denials_in_a_row_ask_three_times_one_dialog_at_a_time() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        let (results, most) =
            concurrent(&rig, 3, |k| if k < 3 { Answer::No } else { Answer::Yes }, 3).await;
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 2);
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(rig.questions(), 3);
        assert_eq!(most, 1);
        Ok(())
    })
}

#[test]
fn a_held_dialog_delays_no_other_key_and_a_waiting_call_ends_with_its_process() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        let mut other = Other::start()?;
        rig.who.set(other.0.id());
        rig.f.hold.store(usize::MAX, Ordering::SeqCst);
        let finished = Arc::new(AtomicU64::new(0));
        let mut calls = Vec::new();
        for _ in 0..2 {
            let c = rig.f.bus.connect().await?;
            let finished = finished.clone();
            calls.push(std::thread::spawn(move || {
                let r =
                    zbus::block_on(sign(&c, "k", CKM_ECDSA, &digest())).map_err(|e| error_name(&e));
                finished.fetch_add(1, Ordering::SeqCst);
                r
            }));
        }
        wait_for("a dialog and a waiting call", || {
            rig.questions() == 1 && rig.remembered.held() == 2
        })
        .await;
        // Another process asking about another key reaches polkit while the first dialog is held.
        rig.who.set(std::process::id());
        let c = rig.f.bus.connect().await?;
        let third = std::thread::spawn(move || {
            let _ = zbus::block_on(sign(&c, "other", CKM_ECDSA, &digest()));
        });
        wait_for("the other key's own dialog", || rig.questions() == 2).await;
        other.0.kill()?;
        other.0.wait()?;
        // The waiting call ends without a signature, the dialog's call is still held.
        wait_for("the waiting call to end", || {
            finished.load(Ordering::SeqCst) == 1
        })
        .await;
        rig.f.hold.store(0, Ordering::SeqCst);
        wait_for("all calls done", || finished.load(Ordering::SeqCst) == 2).await;
        let _ = third.join();
        let results: Vec<_> = calls.into_iter().map(|c| c.join().unwrap()).collect();
        let failed = results.iter().filter(|r| r.is_err()).count();
        assert_eq!(failed, 1, "the waiting call failed: {results:?}");
        Ok(())
    })
}

#[path = "remembered_sign/socket.rs"]
mod socket;

#[test]
fn only_the_signatures_made_without_asking_are_marked() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        for _ in 0..3 {
            rig.sign_on_new_connection("k").await?;
        }
        let marks: Vec<_> = rig.sink.entries().iter().map(|e| e.remembered()).collect();
        assert_eq!(marks, [false, true, true]);
        let fields = rig.sink.entries()[1].fields();
        let marked = |name: &str| fields.iter().filter(|(n, _)| *n == name).count();
        assert_eq!(marked("CUSTODIO_REMEMBERED"), 1);
        assert!(fields.contains(&("CUSTODIO_REMEMBERED", "yes".to_owned())));
        assert!(fields.contains(&("CUSTODIO_OPERATION", "sign".to_owned())));
        assert!(fields.contains(&("CUSTODIO_OUTCOME", "signed".to_owned())));
        let first = rig.sink.entries()[0].fields();
        assert!(first.iter().all(|(n, _)| *n != "CUSTODIO_REMEMBERED"));
        Ok(())
    })
}

#[test]
fn an_entry_that_cannot_be_recorded_refuses_the_call_and_the_attempt_stays_counted() -> TestResult {
    zbus::block_on(async {
        let rig = start_with(
            Policy::Fifteen,
            Arc::new(custodiod::audit::FailingSink),
            Arc::new(MemorySink::default()),
        )
        .await?;
        let refused = "com.rfirma.Custodio1.Error.AuditUnavailable";
        assert_eq!(rig.sign_on_new_connection("k").await, Err(refused.into()));
        // The approval was given and counted: the next call does not ask, and is refused the same way.
        assert_eq!(rig.sign_on_new_connection("k").await, Err(refused.into()));
        assert_eq!(rig.questions(), 1);
        Ok(())
    })
}

#[test]
fn the_dialog_of_a_fifteen_second_key_says_it_is_remembered() -> TestResult {
    zbus::block_on(async {
        let always = start(Policy::Always).await?;
        always.sign_on_new_connection("k").await?;
        let fifteen = start(Policy::Fifteen).await?;
        fifteen.sign_on_new_connection("k").await?;
        let take = |r: &Rig| {
            r.f.details
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        };
        let (a, b) = (take(&always), take(&fifteen));
        let (a, b) = (&a[0], &b[0]);
        let program = custodiod::dialog::message::Program::Unknown;
        let key = || custodiod::dialog::clean::key_id("k");
        let wire =
            |d: custodiod::dialog::message::Details| -> std::collections::HashMap<String, String> {
                d.0.iter()
                    .map(|(k, v)| ((*k).to_owned(), v.clone()))
                    .collect()
            };
        use custodiod::dialog::message::{Operation, details};
        assert_eq!(a, &wire(details(&program, &Operation::Sign(key()))));
        assert_eq!(
            b,
            &wire(details(&program, &Operation::SignRemembered(key())))
        );
        assert_ne!(a, b);
        Ok(())
    })
}
