//! The constants `custodio-client` gives the clients against the live service and the policy file.

use std::error::Error;

use custodio_client::{
    MAX_BATCH_ITEMS, MAX_BATCH_TITLE_LEN, METHOD_KEY_POLICY, METHOD_SET_KEY_POLICY,
    METHOD_SIGN_BATCH, POLICIES,
};

use super::sources;

/// `SignBatch` against the live service and the policy file: the method, its arguments and result as the document
/// gives them, the client's constant for its name, the action, and the two bounds read from the code.
#[test]
fn the_batch_method_matches_the_live_service_the_clients_constants_and_the_policy_file()
-> Result<(), Box<dyn Error>> {
    let sources = sources()?;
    assert_eq!(METHOD_SIGN_BATCH, "SignBatch");
    for item in [
        "method SignBatch",
        "method SignBatch in id s",
        "method SignBatch in mechanism u",
        "method SignBatch in hash u",
        "method SignBatch in salt_len u",
        "method SignBatch in items aay",
        "method SignBatch in title s",
        "method SignBatch out #1 aay",
    ] {
        assert!(
            sources.introspection.contains(item),
            "the service lacks {item:?}"
        );
    }
    assert!(sources.actions.contains(custodiod::polkit::BATCH_ACTION_ID));
    // The service enforces what the client states: the maximum and the longest title.
    assert_eq!(custodiod::dbus::MAX_BATCH_ITEMS, MAX_BATCH_ITEMS);
    assert_eq!(custodiod::dialog::clean::MAX_TITLE_LEN, MAX_BATCH_TITLE_LEN);
    Ok(())
}

#[test]
fn the_clients_policy_constants_match_the_live_service() -> Result<(), Box<dyn Error>> {
    let live = sources()?.introspection;
    for (method, args) in [
        (METHOD_SET_KEY_POLICY, ["in id s", "in policy s"].as_slice()),
        (METHOD_KEY_POLICY, ["in id s", "out #1 s"].as_slice()),
    ] {
        assert!(
            live.contains(&format!("method {method}")),
            "no method {method}"
        );
        for arg in args {
            let (dir, rest) = arg.split_once(' ').ok_or("bad arg")?;
            let (name, sig) = rest.split_once(' ').ok_or("bad arg")?;
            let item = if dir == "out" {
                format!("method {method} out {name} {sig}")
            } else {
                format!("method {method} in {name} {sig}")
            };
            assert!(live.contains(&item), "missing {item:?} in {live:?}");
        }
    }
    // Every value the client lists is a policy the service takes, and it reads back as itself.
    for value in POLICIES {
        let policy = custodiod::store::Policy::from_wire(value).ok_or("value not accepted")?;
        assert_eq!(policy.wire(), value);
    }
    assert_eq!(POLICIES.len(), 2);
    Ok(())
}
