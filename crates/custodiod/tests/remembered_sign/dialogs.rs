//! Restart, the held clock, a polkit error and a dropped call: the memory of the approvals and its dialogs.

use super::*;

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
