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
use custodiod::dialog::message::{Operation, details};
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

// The fixture names the service connection `_service` because most tests never touch it; this one stops it.
#[allow(clippy::used_underscore_binding)]
#[test]
fn a_service_restart_on_the_same_state_dir_forgets_the_approval() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        // The service goes away and a new one runs on the same keys, with an empty memory.
        rig.f
            ._service
            .release_name(custodiod::dbus::BUS_NAME)
            .await?;
        let service = rig.f.bus.connect().await?;
        let creds = rig.who.clone();
        let object = custodiod::dbus::Custodio::new(
            rig.f.store.clone(),
            custodiod::polkit::PolkitAuthorizer::new(service.clone()),
            creds,
            Arc::new(MemorySink::default()),
        )
        .with_key_credentials(Arc::new(custodiod::creds::memory::MemoryCreds::host()))
        .with_remembered(Remembered::with_clock(Arc::new(rig.clock.clone())));
        service
            .object_server()
            .at(custodiod::dbus::OBJECT_PATH, object)
            .await?;
        service.request_name(custodiod::dbus::BUS_NAME).await?;
        asks_next(&rig).await;
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn the_fifteen_seconds_start_at_the_approval_not_at_the_question() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        rig.f.hold.store(usize::MAX, Ordering::SeqCst);
        let c = rig.f.bus.connect().await?;
        let done = Arc::new(AtomicU64::new(0));
        let d = done.clone();
        let call = std::thread::spawn(move || {
            let r = zbus::block_on(sign(&c, "k", CKM_ECDSA, &digest()));
            d.fetch_add(1, Ordering::SeqCst);
            r.is_ok()
        });
        wait_for("the dialog", || rig.questions() == 1).await;
        rig.clock.advance(Duration::from_secs(20));
        rig.f.hold.store(0, Ordering::SeqCst);
        wait_for("the call", || done.load(Ordering::SeqCst) == 1).await;
        assert!(call.join().unwrap());
        rig.clock.advance(Duration::from_millis(14_999));
        does_not_ask_next(&rig).await;
        rig.clock.advance(Duration::from_millis(1));
        asks_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_polkit_error_ends_the_dialog_so_the_next_sign_asks() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        rig.f.set_answer(Answer::Fail);
        assert!(rig.sign_on_new_connection("k").await.is_err());
        assert_eq!(rig.remembered.open_dialogs(), 0);
        rig.f.set_answer(Answer::Yes);
        asks_next(&rig).await;
        does_not_ask_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_call_dropped_during_its_dialog_does_not_leave_the_dialog_open() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        let pidfd = pidfd_of(std::process::id()).unwrap();
        let identity =
            custodiod::remembered::identity_of(std::os::fd::AsFd::as_fd(&pidfd)).unwrap();
        let subject = custodiod::remembered::Subject {
            identity,
            uid: uid(),
            owner: uid(),
            key: "k".to_owned(),
        };
        // A dialog that never answers, as when the client's call is dropped while polkit waits.
        let mut run = Box::pin(rig.remembered.run(
            &subject,
            &pidfd,
            std::future::pending::<Result<(), custodiod::polkit::AuthError>>,
            || Ok(Vec::new()),
        ));
        std::future::poll_fn(|cx| {
            let _ = run.as_mut().poll(cx);
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(rig.remembered.open_dialogs(), 1);
        drop(run);
        assert_eq!(rig.remembered.open_dialogs(), 0);
        asks_next(&rig).await;
        Ok(())
    })
}

#[test]
fn the_watch_of_a_process_ends_when_it_holds_nothing_and_stays_while_it_does() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?;
        assert_eq!(rig.remembered.watching(), 1);
        // A tick of the watch passes while the approval is live: the watch stays.
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(1_300) {
            wait_for("a turn", || true).await;
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(rig.remembered.watching(), 1);
        rig.remembered.key_deleted(uid(), "k");
        wait_for("the watch to end", || rig.remembered.watching() == 0).await;
        Ok(())
    })
}

/// Three calls of one process on one key, the first with a dialog the test answers: returns their futures.
mod dropped {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;

    type Call<'a> = Pin<Box<dyn Future<Output = custodiod::remembered::Ran> + 'a>>;

    fn call<'a>(
        rig: &'a Rig,
        subject: &'a custodiod::remembered::Subject,
        pidfd: &'a OwnedFd,
        deny: &'a AtomicBool,
    ) -> Call<'a> {
        Box::pin(rig.remembered.run(
            subject,
            pidfd,
            move || async move {
                std::future::poll_fn(|_| {
                    if deny.load(Ordering::SeqCst) {
                        std::task::Poll::Ready(Err(custodiod::polkit::AuthError::Denied))
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await
            },
            || Ok(Vec::new()),
        ))
    }

    async fn poll_once(c: &mut Call<'_>) -> bool {
        std::future::poll_fn(|cx| std::task::Poll::Ready(c.as_mut().poll(cx).is_ready())).await
    }

    #[test]
    fn a_waiting_call_that_is_dropped_leaves_the_line() -> TestResult {
        zbus::block_on(async {
            let rig = start(Policy::Fifteen).await?;
            let pidfd = pidfd_of(std::process::id()).unwrap();
            let identity =
                custodiod::remembered::identity_of(std::os::fd::AsFd::as_fd(&pidfd)).unwrap();
            let subject = custodiod::remembered::Subject {
                identity,
                uid: uid(),
                owner: uid(),
                key: "k".to_owned(),
            };
            let deny = AtomicBool::new(false);
            let mut a = call(&rig, &subject, &pidfd, &deny);
            let mut b = call(&rig, &subject, &pidfd, &deny);
            assert!(!poll_once(&mut a).await);
            assert!(!poll_once(&mut b).await);
            assert_eq!(rig.remembered.held(), 2);
            drop(b);
            assert_eq!(rig.remembered.held(), 1, "the waiting call left");
            Ok(())
        })
    }

    #[test]
    fn a_dialog_handed_to_a_dropped_waiter_goes_to_the_next_one() -> TestResult {
        zbus::block_on(async {
            let rig = start(Policy::Fifteen).await?;
            let pidfd = pidfd_of(std::process::id()).unwrap();
            let identity =
                custodiod::remembered::identity_of(std::os::fd::AsFd::as_fd(&pidfd)).unwrap();
            let subject = custodiod::remembered::Subject {
                identity,
                uid: uid(),
                owner: uid(),
                key: "k".to_owned(),
            };
            let deny = AtomicBool::new(false);
            let mut a = call(&rig, &subject, &pidfd, &deny);
            let mut b = call(&rig, &subject, &pidfd, &deny);
            let mut c = call(&rig, &subject, &pidfd, &deny);
            assert!(!poll_once(&mut a).await);
            assert!(!poll_once(&mut b).await);
            assert!(!poll_once(&mut c).await);
            // A is denied: B is handed the dialog but is dropped before it runs.
            deny.store(true, Ordering::SeqCst);
            assert!(poll_once(&mut a).await);
            assert_eq!(rig.remembered.open_dialogs(), 1, "B was handed the dialog");
            drop(b);
            assert_eq!(rig.remembered.open_dialogs(), 1, "C was handed it in turn");
            drop(c);
            assert_eq!(rig.remembered.open_dialogs(), 0, "nobody is left to ask");
            Ok(())
        })
    }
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

#[path = "remembered_sign/concurrent.rs"]
mod concurrent;
#[path = "remembered_sign/journal.rs"]
mod journal;
#[path = "remembered_sign/socket.rs"]
mod socket;
