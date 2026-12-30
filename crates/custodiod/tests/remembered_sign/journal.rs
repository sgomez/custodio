//! The journal entries and the dialog details of a `15s` key's `Sign` on the bus.

use super::*;

#[test]
fn only_the_signatures_made_without_asking_are_marked() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        for _ in 0..3 {
            rig.sign_on_new_connection("k").await?;
        }
        let marks: Vec<_> = rig
            .sink
            .entries()
            .iter()
            .map(custodiod::audit::Entry::remembered)
            .collect();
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
        assert_eq!(a, &wire(details(&program, &Operation::Sign(key()))));
        assert_eq!(
            b,
            &wire(details(&program, &Operation::SignRemembered(key())))
        );
        assert_ne!(a, b);
        Ok(())
    })
}

#[test]
fn a_failed_first_signature_opens_no_approval() -> TestResult {
    use custodiod::creds::{memory::MemoryCreds, seal};
    use custodiod::import::{credential_name, parse_p12};
    use custodiod::store::{Kind, Protected, Record};
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        // A key sealed under another key's credential name: it is read but cannot be decrypted.
        let parsed = parse_p12(EC_P12, &secrecy::SecretString::from(PASSWORD.to_owned()))?;
        let sealed = seal(
            &MemoryCreds::host(),
            &credential_name(uid(), "elsewhere"),
            &parsed.key,
        )?;
        let record = Record::new(
            uid(),
            "bad",
            Kind::EncryptedHost,
            &parsed.certificate,
            Protected::from_sealed(&sealed),
        )?
        .with_policy(Policy::Fifteen);
        rig.f.store.put(&record)?;
        assert!(rig.sign_on_new_connection("bad").await.is_err());
        assert!(rig.sign_on_new_connection("bad").await.is_err());
        // Nothing was remembered: the second call asked again, and neither entry is marked.
        assert_eq!(rig.questions(), 2);
        let entries = rig.sink.entries();
        let marks: Vec<_> = entries
            .iter()
            .map(custodiod::audit::Entry::remembered)
            .collect();
        assert_eq!(marks, [false, false]);
        assert!(
            entries
                .iter()
                .all(|e| e.outcome() == custodiod::audit::Outcome::SigningFailed)
        );
        Ok(())
    })
}
