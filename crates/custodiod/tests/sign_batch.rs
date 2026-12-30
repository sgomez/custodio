//! `SignBatch` on the system bus (F240): one polkit question under its own action for a closed list, all or none.
//! A private bus with a scripted polkit and software keys; the failures are a double of the credential service, which
//! also counts every signature attempt.

// A test fails by panicking: unwrap, expect and indexing on data the test itself built are the intended failure mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use custodiod::audit::MemorySink;
use custodiod::credentials::BusCredentials;
use custodiod::creds::memory::MemoryCreds;
use custodiod::creds::{Credentials, CredsError};
use custodiod::polkit::{ACTION_ID, BATCH_ACTION_ID};
use rsa::pkcs8::DecodePublicKey;
use secrecy::SecretSlice;
use sha2::Sha256;
use x509_cert::der::{Decode, Encode};
use zbus::Connection;

use crate::bus::{Answer, Fixture, TestResult, call, error_name};
use crate::common::{CKM_ECDSA, CKM_RSA_PKCS, EC_P12, PASSWORD, RSA_P12, import_with, uid};

pub const CKM_RSA_PKCS_PSS: u32 = 0x000D;
pub const CKM_SHA256: u32 = 0x0250;
pub const SALT: u32 = 32;

/// The credential service the service decrypts with: counts every decrypt (one per signature attempt), fails at the
/// chosen attempt, or holds there until released.
pub struct Spy {
    inner: MemoryCreds,
    attempts: AtomicUsize,
    fail: Mutex<Option<(usize, CredsError)>>,
    park: Mutex<Option<usize>>,
    state: Mutex<(bool, bool)>, // (parked, released)
    changed: Condvar,
}

impl Spy {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryCreds::host(),
            attempts: AtomicUsize::new(0),
            fail: Mutex::new(None),
            park: Mutex::new(None),
            state: Mutex::new((false, false)),
            changed: Condvar::new(),
        })
    }

    /// How many signatures were attempted.
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    /// The `n`th attempt (from 0) fails with `error`.
    pub fn fail_at(&self, n: usize, error: CredsError) {
        *self.fail.lock().unwrap_or_else(PoisonError::into_inner) = Some((n, error));
    }

    /// The `n`th attempt (from 0) waits for [`Spy::release`].
    pub fn park_at(&self, n: usize) {
        *self.park.lock().unwrap_or_else(PoisonError::into_inner) = Some(n);
    }

    pub fn parked(&self) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    pub fn release(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.changed.notify_all();
    }
}

impl Credentials for Spy {
    fn encrypt(&self, name: &str, plaintext: &SecretSlice<u8>) -> Result<Vec<u8>, CredsError> {
        self.inner.encrypt(name, plaintext)
    }

    fn decrypt(&self, name: &str, credential: &[u8]) -> Result<SecretSlice<u8>, CredsError> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        let parked = *self.park.lock().unwrap_or_else(PoisonError::into_inner) == Some(n);
        if parked {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0 = true;
            while !state.1 {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
        if let Some((at, error)) = *self.fail.lock().unwrap_or_else(PoisonError::into_inner)
            && at == n
        {
            return Err(error);
        }
        self.inner.decrypt(name, credential)
    }
}

pub struct Rig {
    pub f: Fixture,
    pub sink: Arc<MemorySink>,
    pub spy: Arc<Spy>,
}

/// Keys `ec` and `rsa`, both `always`; the polkit answers yes.
pub async fn start() -> Result<Rig, Box<dyn std::error::Error>> {
    start_with(Arc::<MemorySink>::default()).await
}

/// As [`start`], with the journal the test gives (`seen` is what the rig reports).
pub async fn start_with(sink: Arc<MemorySink>) -> Result<Rig, Box<dyn std::error::Error>> {
    start_journal(sink.clone(), sink).await
}

pub async fn start_journal(
    journal: Arc<dyn custodiod::audit::AuditSink>,
    seen: Arc<MemorySink>,
) -> Result<Rig, Box<dyn std::error::Error>> {
    start_as(
        |c: &Connection| BusCredentials::new(c.clone()),
        journal,
        seen,
    )
    .await
}

/// As [`start_journal`], with the caller credentials the test gives.
pub async fn start_as<C>(
    credentials: impl FnOnce(&Connection) -> C,
    journal: Arc<dyn custodiod::audit::AuditSink>,
    seen: Arc<MemorySink>,
) -> Result<Rig, Box<dyn std::error::Error>>
where
    C: custodiod::credentials::CallerCredentials + Send + Sync + 'static,
{
    let spy = Spy::new();
    let f = Fixture::start_keyed(
        Answer::Yes,
        credentials,
        journal,
        None,
        (None, None, None),
        Some(spy.clone()),
    )
    .await?;
    import_with(&f, "ec", EC_P12, PASSWORD).await?;
    import_with(&f, "rsa", RSA_P12, PASSWORD).await?;
    Ok(Rig { f, sink: seen, spy })
}

/// The item `i` of a batch for `mechanism`: distinct per index, of the length the mechanism signs.
pub fn item(mechanism: u32, i: usize) -> Vec<u8> {
    let len = match mechanism {
        CKM_RSA_PKCS => 40,
        _ => 32,
    };
    let i = u8::try_from(i).unwrap() + 1;
    (0..len)
        .map(|b| i.wrapping_mul(17).wrapping_add(b))
        .collect()
}

/// `(mechanism, hash, salt)` and the key id that signs with it.
pub fn params(mechanism: u32) -> (&'static str, (u32, u32, u32)) {
    match mechanism {
        CKM_ECDSA => ("ec", (CKM_ECDSA, 0, 0)),
        CKM_RSA_PKCS => ("rsa", (CKM_RSA_PKCS, 0, 0)),
        _ => ("rsa", (CKM_RSA_PKCS_PSS, CKM_SHA256, SALT)),
    }
}

impl Rig {
    /// `SignBatch` on `client`.
    pub async fn batch_on(
        &self,
        client: &Connection,
        id: &str,
        (mechanism, hash, salt): (u32, u32, u32),
        items: &[Vec<u8>],
        title: &str,
    ) -> Result<Vec<Vec<u8>>, String> {
        let body = (id, mechanism, hash, salt, items.to_vec(), title);
        match call(client, "SignBatch", &body).await {
            Ok(reply) => Ok(reply.body().deserialize().map_err(|e| e.to_string())?),
            Err(e) => Err(error_name(&e)),
        }
    }

    pub async fn batch(
        &self,
        id: &str,
        p: (u32, u32, u32),
        items: &[Vec<u8>],
        title: &str,
    ) -> Result<Vec<Vec<u8>>, String> {
        self.batch_on(&self.f.client, id, p, items, title).await
    }

    /// A batch of `n` items of `mechanism` on its key.
    pub async fn batch_of(&self, mechanism: u32, n: usize) -> Result<Vec<Vec<u8>>, String> {
        let (id, p) = params(mechanism);
        let items: Vec<_> = (0..n).map(|i| item(mechanism, i)).collect();
        self.batch(id, p, &items, "").await
    }

    pub fn questions(&self) -> usize {
        self.f.asked().len()
    }

    /// The action ids polkit saw, in order.
    pub fn actions(&self) -> Vec<String> {
        let requests = self
            .f
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        requests.iter().map(|(a, _)| a.clone()).collect()
    }

    pub fn nothing_happened(&self) {
        assert_eq!(self.questions(), 0, "polkit was asked");
        assert_eq!(self.sink.entries().len(), 0, "a sign entry was recorded");
        assert_eq!(
            self.sink.operation_entries().len(),
            0,
            "an entry was recorded"
        );
        assert_eq!(self.spy.attempts(), 0, "a signature was attempted");
    }
}

/// Checks that `signature` signs `data` for `mechanism` with the key `id` of the rig, against its certificate.
pub fn verify(rig: &Rig, id: &str, mechanism: u32, data: &[u8], signature: &[u8]) {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let record = rig.f.store.get(uid(), id).unwrap();
    let cert = x509_cert::Certificate::from_der(record.certificate()).unwrap();
    let spki = cert.tbs_certificate().subject_public_key_info();
    match mechanism {
        CKM_ECDSA => {
            let key =
                p256::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.raw_bytes())
                    .unwrap();
            let signature = p256::ecdsa::Signature::from_slice(signature).unwrap();
            key.verify_prehash(data, &signature).unwrap();
        }
        CKM_RSA_PKCS => {
            let public = rsa::PublicKey::from_public_key_der(&spki.to_der().unwrap()).unwrap();
            public
                .verify(rsa::Pkcs1v15Sign::new_unprefixed(), data, signature)
                .unwrap();
        }
        _ => {
            let public = rsa::PublicKey::from_public_key_der(&spki.to_der().unwrap()).unwrap();
            public
                .verify(rsa::Pss::<Sha256>::new_with_salt(32), data, signature)
                .unwrap();
        }
    }
}

/// Waits, bounded, for `condition`, while the service (which runs on this thread) keeps being polled.
pub async fn wait_for(what: &str, condition: impl Fn() -> bool) {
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

/// N from 1 to the maximum, 8 (`docs/findings/F228.md`), written here and not read from the code.
async fn sweep(mechanism: u32) -> TestResult {
    let rig = start().await?;
    let (id, _) = params(mechanism);
    for n in 1..=8 {
        let signatures = rig.batch_of(mechanism, n).await?;
        assert_eq!(signatures.len(), n);
        assert_eq!(rig.questions(), n, "one question per batch");
        for (i, signature) in signatures.iter().enumerate() {
            verify(&rig, id, mechanism, &item(mechanism, i), signature);
        }
    }
    assert_eq!(rig.actions(), vec![BATCH_ACTION_ID; 8]);
    assert_eq!(rig.spy.attempts(), (1..=8).sum::<usize>());
    Ok(())
}

#[test]
fn n_items_of_ecdsa_are_signed_in_order_for_one_question_each() -> TestResult {
    zbus::block_on(sweep(CKM_ECDSA))
}

#[test]
fn n_items_of_rsa_pkcs_are_signed_in_order_for_one_question_each() -> TestResult {
    zbus::block_on(sweep(CKM_RSA_PKCS))
}

#[test]
fn n_items_of_rsa_pss_are_signed_in_order_for_one_question_each() -> TestResult {
    zbus::block_on(sweep(CKM_RSA_PKCS_PSS))
}

#[test]
fn the_question_is_under_the_batch_action_with_interaction_and_names_key_count_and_title()
-> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        let (id, p) = params(CKM_ECDSA);
        let items: Vec<_> = (0..3).map(|i| item(CKM_ECDSA, i)).collect();
        rig.batch(id, p, &items, "Contrato Peñíscola.pdf").await?;
        rig.batch(id, p, &items, "").await?;
        let requests = rig.f.requests.lock().unwrap().clone();
        assert_eq!(
            requests,
            vec![
                (BATCH_ACTION_ID.to_owned(), 1),
                (BATCH_ACTION_ID.to_owned(), 1)
            ]
        );
        assert_ne!(BATCH_ACTION_ID, ACTION_ID);
        let details = rig.f.details.lock().unwrap().clone();
        assert_eq!(details[0]["key"], "ec");
        assert_eq!(details[0]["count"], "3");
        assert_eq!(details[0]["title"], "Contrato Peñíscola.pdf");
        assert!(details[0]["polkit.message"].contains("$(count)"));
        assert_eq!(details[1]["count"], "3");
        assert!(!details[1].contains_key("title"));
        Ok(())
    })
}

#[test]
fn two_batches_ask_twice() -> TestResult {
    zbus::block_on(async {
        let rig = start().await?;
        rig.batch_of(CKM_ECDSA, 2).await?;
        assert_eq!(rig.questions(), 1);
        rig.batch_of(CKM_ECDSA, 2).await?;
        assert_eq!(rig.questions(), 2);
        Ok(())
    })
}

#[path = "sign_batch/failures.rs"]
mod failures;
#[path = "sign_batch/fifteen.rs"]
mod fifteen;
#[path = "sign_batch/rejections.rs"]
mod rejections;
#[path = "sign_batch/socket.rs"]
mod socket;
