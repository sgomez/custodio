//! The same remembered approval on the snap socket: the peer's pidfd is the identity and the table is the bus's.
//! What the shared wiring already proves on the bus (the ending events, the concurrency) is not repeated here.

use std::process::Child;
use std::sync::Arc;
use std::time::{Duration, Instant};

use custodiod::dialog::clean;
use custodiod::dialog::message::{Operation, Program, details};
use custodiod::program::snap_program;
use custodiod::remembered::Remembered;

use super::Manual;
use crate::bus::TestResult;
use crate::common::digest;
use crate::snap_polkit::Answer;
use crate::snap_socket_sign::{Options, Rig, UID, pidfd_of, sleeper};

const CKM_ECDSA: u32 = custodiod::dbus::CKM_ECDSA;
const LABEL: &[u8] = b"snap.firefox.firefox (enforce)";

fn start() -> Result<(Rig, Manual, Arc<Remembered>), Box<dyn std::error::Error>> {
    let clock = Manual(Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)));
    let remembered = Remembered::with_clock(Arc::new(clock.clone()));
    let mut options = Options::default();
    options.remembered = Some(Arc::clone(&remembered));
    let rig = Rig::start(&options)?;
    Ok((rig, clock, remembered))
}

fn sign(rig: &Rig, id: &str) -> Result<Vec<u8>, String> {
    let c = rig.client().map_err(|e| e.to_string())?;
    rig.sign(&c, id, CKM_ECDSA, &digest())
}

#[test]
fn the_same_peer_signs_again_without_asking_for_six_signatures_then_asks() -> TestResult {
    let (rig, _clock, _) = start()?;
    rig.answers(&[Answer::Yes, Answer::Yes]);
    for _ in 0..6 {
        sign(&rig, "ec")?;
    }
    assert_eq!(rig.calls().len(), 1);
    sign(&rig, "ec")?;
    assert_eq!(rig.calls().len(), 2);
    // The approving signature is an ordinary entry, the five after it are marked, the 7th asked again.
    let marks: Vec<_> = rig
        .sink
        .entries()
        .iter()
        .map(custodiod::audit::Entry::remembered)
        .collect();
    assert_eq!(marks, [false, true, true, true, true, true, false]);
    Ok(())
}

#[test]
fn the_window_ends_at_fifteen_seconds_and_another_key_asks() -> TestResult {
    let (rig, clock, _) = start()?;
    rig.answers(&[Answer::Yes, Answer::Yes, Answer::Yes]);
    sign(&rig, "ec")?;
    clock.advance(Duration::from_millis(14_999));
    sign(&rig, "ec")?;
    assert_eq!(rig.calls().len(), 1);
    sign(&rig, "ec2")?;
    assert_eq!(rig.calls().len(), 2);
    clock.advance(Duration::from_millis(1));
    sign(&rig, "ec")?;
    assert_eq!(rig.calls().len(), 3);
    Ok(())
}

#[test]
fn another_peer_process_asks_and_the_exit_of_the_peer_ends_its_approval() -> TestResult {
    let (rig, _clock, remembered) = start()?;
    rig.answers(&[Answer::Yes, Answer::Yes]);
    let mut child: Child = sleeper()?;
    rig.peer_is(UID, child.id(), pidfd_of(child.id())?);
    sign(&rig, "ec")?;
    assert_eq!(remembered.held(), 1);
    // Another process of the same uid asks for itself.
    rig.peer_is(UID, std::process::id(), pidfd_of(std::process::id())?);
    sign(&rig, "ec")?;
    assert_eq!(rig.calls().len(), 2);
    child.kill()?;
    child.wait()?;
    let end = Instant::now() + Duration::from_secs(10);
    while remembered.held() > 1 {
        assert!(
            Instant::now() < end,
            "the approval of the exited peer is still held"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

#[test]
fn the_dialog_of_a_fifteen_second_key_differs_from_an_always_keys() -> TestResult {
    let (rig, _clock, _) = start()?;
    rig.answers(&[Answer::Yes, Answer::Yes]);
    sign(&rig, "ec")?;
    let c = rig.client()?;
    rig.sign(&c, "rsa", custodiod::dbus::CKM_RSA_PKCS, &[3u8; 40])?;
    let program = snap_program(Some(LABEL)).unwrap_or(Program::Unknown);
    let want = |op| details(&program, &op);
    let calls = rig.calls();
    let got = |i: usize| -> Vec<(String, String)> {
        let mut v: Vec<_> = calls[i]
            .details
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        v.sort();
        v
    };
    let expect = |d: custodiod::dialog::message::Details| {
        let mut v: Vec<_> =
            d.0.iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect();
        v.sort();
        v
    };
    assert_eq!(
        got(0),
        expect(want(Operation::SignRemembered(clean::key_id("ec"))))
    );
    assert_eq!(got(1), expect(want(Operation::Sign(clean::key_id("rsa")))));
    assert_ne!(got(0), got(1));
    Ok(())
}
