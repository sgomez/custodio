//! The end of a watch and calls dropped while they wait: nothing stays held.

use std::pin::Pin;
use std::sync::atomic::AtomicBool;

use super::*;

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

#[test]
fn the_watch_stays_while_a_dialog_is_open() -> TestResult {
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
        assert!(!poll_once(&mut a).await);
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(1_300) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(rig.remembered.watching(), 1, "an open dialog is held");
        drop(a);
        wait_for("the watch to end", || rig.remembered.watching() == 0).await;
        Ok(())
    })
}
