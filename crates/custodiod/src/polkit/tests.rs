use super::*;
use std::os::fd::AsFd;

use crate::dialog::message::{Operation, Program, details};

fn sample() -> Details {
    details(&Program::Unknown, &Operation::ImportP12)
}

#[test]
fn request_uses_system_bus_name_subject_and_interaction() -> Result<(), AuthError> {
    let sample = sample();
    let ((kind, details), action, extra, flags, cancel) = request(":1.42", ACTION_ID, &sample)?;
    assert_eq!(kind, "system-bus-name");
    assert_eq!(details.len(), 1);
    assert_eq!(details.get("name"), Some(&Variant::from(":1.42")));
    assert_eq!(action, "com.rfirma.custodio.sign");
    // every detail goes into the question, with nothing added
    let wanted: HashMap<&str, &str> = sample.0.iter().map(|(k, v)| (*k, v.as_str())).collect();
    assert_eq!(extra, wanted);
    assert_eq!(flags, 1);
    assert_eq!(cancel, "");
    Ok(())
}

#[test]
fn request_carries_the_given_action() -> Result<(), AuthError> {
    let sample = sample();
    let (_, action, _, flags, _) = request(":1.42", IMPORT_ACTION_ID, &sample)?;
    assert_eq!(action, "com.rfirma.custodio.import-certificate");
    assert_eq!(flags, 1);
    Ok(())
}

#[test]
fn non_unique_senders_are_rejected() {
    for bad in [
        "",
        "com.rfirma.Custodio1",
        "org.freedesktop.DBus",
        "1.42",
        ":",
    ] {
        assert!(
            matches!(
                request(bad, ACTION_ID, &sample()),
                Err(AuthError::BadSender)
            ),
            "{bad}"
        );
    }
}

#[test]
fn auth_errors_display() {
    assert_eq!(
        AuthError::BadSender.to_string(),
        "sender is not a unique bus name"
    );
    assert_eq!(AuthError::Denied.to_string(), "not authorized");
    assert_eq!(
        AuthError::Unavailable("why".into()).to_string(),
        "polkit unavailable: why"
    );
}

#[test]
fn process_subject_carries_the_uid_as_int32_the_way_polkit_reads_it() -> std::io::Result<()> {
    let file = std::fs::File::open("/dev/null")?;
    let sample = sample();
    let ((kind, details), action, extra, flags, _) =
        process_request(file.as_fd(), 1001_i32, ACTION_ID, &sample);
    assert_eq!(extra.get("polkit.gettext_domain"), Some(&"custodio"));
    assert_eq!(kind, "unix-process");
    // polkit reads `uid` as an int32; any other type is ignored and ends in "'pidfd' specified withtout 'uid'"
    assert_eq!(details.get("uid"), Some(&Variant::from(1001_i32)));
    assert!(details.contains_key("pidfd"));
    assert_eq!(action, ACTION_ID);
    assert_eq!(flags, 1);
    Ok(())
}
