//! Several `Sign` calls at once: one dialog at a time, the denied one fails, a held dialog delays no one else.

use super::*;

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
        // B signed after its own question (no mark); C was served by B's approval (marked); A's denial has none.
        let entries = rig.sink.entries();
        let marks = |signed: bool| {
            let mut m: Vec<_> = entries
                .iter()
                .filter(|e| (e.outcome() == custodiod::audit::Outcome::Signed) == signed)
                .map(custodiod::audit::Entry::remembered)
                .collect();
            m.sort_unstable();
            m
        };
        assert_eq!(marks(true), [false, true]);
        assert_eq!(marks(false), [false]);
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
        assert!(
            rig.sink
                .entries()
                .iter()
                .all(|e| e.outcome() != custodiod::audit::Outcome::Signed),
            "no signature was made yet"
        );
        rig.f.hold.store(0, Ordering::SeqCst);
        wait_for("all calls done", || finished.load(Ordering::SeqCst) == 2).await;
        let _ = third.join();
        let results: Vec<_> = calls.into_iter().map(|c| c.join().unwrap()).collect();
        let failed = results.iter().filter(|r| r.is_err()).count();
        assert_eq!(failed, 1, "the waiting call failed: {results:?}");
        Ok(())
    })
}

#[test]
fn a_delete_runs_to_completion_while_a_dialog_is_held() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        // The first question is held until a second one arrives; the delete is that second question and is not held.
        rig.f.hold.store(2, Ordering::SeqCst);
        let c = rig.f.bus.connect().await?;
        let held = std::thread::spawn(move || {
            zbus::block_on(sign(&c, "k", CKM_ECDSA, &digest())).map_err(|e| error_name(&e))
        });
        wait_for("the dialog of k", || rig.questions() == 1).await;
        assert_eq!(rig.remembered.open_dialogs(), 1);
        call(&rig.f.client, "DeleteKey", &("other",)).await?;
        assert_eq!(rig.questions(), 2);
        wait_for("the held call to end", || held.is_finished()).await;
        assert!(held.join().unwrap().is_ok());
        Ok(())
    })
}
