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

/// A record of key `id` sealed under another key's credential name: it is read but cannot be decrypted.
fn broken(id: &str) -> Result<custodiod::store::Record, Box<dyn std::error::Error>> {
    use custodiod::creds::{memory::MemoryCreds, seal};
    use custodiod::import::{credential_name, parse_p12};
    use custodiod::store::{Kind, Protected, Record};
    let parsed = parse_p12(EC_P12, &secrecy::SecretString::from(PASSWORD.to_owned()))?;
    let sealed = seal(
        &MemoryCreds::host(),
        &credential_name(uid(), "elsewhere"),
        &parsed.key,
    )?;
    Ok(Record::new(
        uid(),
        id,
        Kind::EncryptedHost,
        &parsed.certificate,
        Protected::from_sealed(&sealed),
    )?
    .with_policy(Policy::Fifteen))
}

#[test]
fn a_failed_signature_under_an_approval_is_marked_and_still_counts() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        approved(&rig).await?; // signatures 1 and 2
        let good = rig.f.store.get(uid(), "k")?;
        rig.f.store.remove(uid(), "k")?;
        rig.f.store.put(&broken("k")?)?;
        assert!(rig.sign_on_new_connection("k").await.is_err()); // signature 3, fails
        assert_eq!(rig.questions(), 1);
        let entry = rig.sink.entries().pop().unwrap();
        assert_eq!(entry.outcome(), custodiod::audit::Outcome::SigningFailed);
        assert!(entry.remembered());
        rig.f.store.remove(uid(), "k")?;
        rig.f.store.put(&good)?;
        // Signatures 4, 5 and 6 are still covered; the failed one used a place, so the 7th asks.
        for _ in 0..3 {
            does_not_ask_next(&rig).await;
        }
        asks_next(&rig).await;
        Ok(())
    })
}

#[test]
fn a_failed_first_signature_opens_no_approval() -> TestResult {
    zbus::block_on(async {
        let rig = start(Policy::Fifteen).await?;
        rig.f.store.put(&broken("bad")?)?;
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
