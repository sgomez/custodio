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

/// Checks `signature` over the test digest against the certificate stored for key `id`.
fn verify(rig: &Rig, id: &str, signature: &[u8]) {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use x509_cert::der::Decode;
    let record = rig.f.store.get(uid(), id).unwrap();
    let cert = x509_cert::Certificate::from_der(record.certificate()).unwrap();
    let point = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
    let signature = p256::ecdsa::Signature::from_slice(signature).unwrap();
    key.verify_prehash(&digest(), &signature).unwrap();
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
fn a_key_with_an_unknown_stored_policy_asks_every_time() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        // The key's file rewritten as a version 2 record whose policy is not one this service knows.
        let path = rig.f.store.dir().join(uid().to_string()).join("k");
        let mut bytes = rig.f.store.get(uid(), "k")?.encode()?;
        bytes[8] = 2;
        bytes.extend_from_slice(b"\x0330s");
        std::fs::write(path, bytes)?;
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
        verify(&rig, "k", &rig.sign_on_new_connection("k").await?);
        assert_eq!(rig.questions(), 1);
        for _ in 0..5 {
            verify(&rig, "k", &rig.sign_on_new_connection("k").await?);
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
        // The approval made 2 signatures before; none of the three operations took a place in its count:
        // 4 more sign without asking (the 3rd to the 6th), the 7th asks.
        for _ in 0..4 {
            does_not_ask_next(&rig).await;
        }
        asks_next(&rig).await;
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

/// Records into a `MemorySink` but refuses the entry of a delete, so a `DeleteKey` fails after polkit approved.
struct RefusesDelete(Arc<MemorySink>);

impl custodiod::audit::AuditSink for RefusesDelete {
    fn record(&self, e: &custodiod::audit::Entry) -> Result<(), custodiod::audit::AuditError> {
        self.0.record(e)
    }

    fn record_operation(
        &self,
        e: &custodiod::audit::OperationEntry,
    ) -> Result<(), custodiod::audit::AuditError> {
        if e.fields()
            .iter()
            .any(|(n, v)| *n == "CUSTODIO_OPERATION" && v == "delete")
        {
            return Err(custodiod::audit::AuditError::Io(std::io::ErrorKind::Other));
        }
        self.0.record_operation(e)
    }
}

#[test]
fn a_failed_delete_leaves_the_approval_usable() -> TestResult {
    zbus::block_on(async {
        let seen = Arc::new(MemorySink::default());
        let rig = start_with(Policy::Fifteen, Arc::new(RefusesDelete(seen.clone())), seen).await?;
        approved(&rig).await?;
        let before = rig.questions();
        // Approved by polkit, then refused for want of a journal entry: the key is still there.
        assert!(call(&rig.f.client, "DeleteKey", &("k",)).await.is_err());
        assert_eq!(rig.questions(), before + 1);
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
        // The same process is denied on another key; its approval of `k` stays usable.
        rig.f.set_answer(Answer::No);
        assert!(rig.sign_on_new_connection("other").await.is_err());
        rig.f.set_answer(Answer::Yes);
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

#[path = "remembered_sign/concurrent.rs"]
mod concurrent;
#[path = "remembered_sign/dialogs.rs"]
mod dialogs;
#[path = "remembered_sign/journal.rs"]
mod journal;
#[path = "remembered_sign/lifecycle.rs"]
mod lifecycle;
#[path = "remembered_sign/socket.rs"]
mod socket;
