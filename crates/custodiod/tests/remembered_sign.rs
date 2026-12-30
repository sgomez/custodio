//! `Sign` on a key whose policy is `15s`: the remembered approval over a private bus with a scripted polkit and a
//! clock the test moves. Time is never slept.

// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use custodiod::audit::MemorySink;
use custodiod::credentials::BusCredentials;
use custodiod::remembered::{Clock, Remembered};
use custodiod::store::Policy;
use zbus::Connection;

use crate::bus::{Answer, Fixture, TestResult, error_name, sign};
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

struct Rig {
    f: Fixture,
    clock: Manual,
    remembered: Arc<Remembered>,
}

async fn start(policy: Policy) -> Result<Rig, Box<dyn std::error::Error>> {
    let clock = Manual(Arc::new(AtomicU64::new(1_000_000)));
    let remembered = Remembered::with_clock(Arc::new(clock.clone()));
    let f = Fixture::start_remembering(
        Answer::Yes,
        |c: &Connection| BusCredentials::new(c.clone()),
        Arc::new(MemorySink::default()),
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
