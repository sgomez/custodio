//! `custodio confirm`, `custodio import --confirm=15s` and the policy in `custodio list`, against
//! in-process fakes of the service (SPEC Design 5, acceptance 9).

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::PathBuf;
use std::rc::Rc;

use custodio_cli::confirm::COST;
use custodio_cli::{
    ArgError, CliError, Command, ImportArgs, Importer, KeyEntry, KeyLister, ListArgs, Look,
    PasswordPrompt, Policy, PolicySetter, ServiceFailure, StateStorage, StorageReader, Wrong,
    finish, import_confirm_command, list_command, parse_command, set_policy,
};
use custodio_client::Kind;
use secrecy::SecretString;

const CERT: &[u8] = include_bytes!("../../custodio-it/tests/fixtures/cert-p256-other.der");

fn parse(args: &[&str]) -> Result<Command, ArgError> {
    parse_command(args.iter().map(|a| (*a).to_owned()))
}

/// The exit status and the message of a failed run.
fn failed(error: CliError) -> (u8, String) {
    let mut err = Vec::new();
    let status = finish(&Err(error), &mut err, false);
    (status, String::from_utf8_lossy(&err).into_owned())
}

// ---- the command line ----

#[test]
fn confirm_takes_a_key_id_and_a_policy_word() {
    assert_eq!(
        parse(&["confirm", "work", "15s"]),
        Ok(Command::Confirm("work".into(), Policy::FifteenSeconds))
    );
    assert_eq!(
        parse(&["confirm", "work", "always"]),
        Ok(Command::Confirm("work".into(), Policy::Always))
    );
    assert_eq!(
        parse(&["confirm", "--", "-odd-id", "always"]),
        Ok(Command::Confirm("-odd-id".into(), Policy::Always))
    );
}

#[test]
fn a_wrong_confirm_line_is_a_usage_error_with_status_2() {
    let wrong: [&[&str]; 7] = [
        &["confirm", "work"],
        &["confirm", "work", "15s", "always"],
        &["confirm", "work", "sometimes"],
        &["confirm", "work", "15S"],
        &["confirm", "-odd-id", "15s"],
        &["confirm", "--"],
        &["confirm", "--", "work"],
    ];
    for line in wrong {
        let error = parse(line).expect_err("a usage error");
        assert_eq!(failed(CliError::Args(error)).0, 2, "{line:?}");
    }
    assert_eq!(parse(&["confirm"]), Err(ArgError::Bare("confirm")));
    assert!(matches!(
        parse(&["confirm", "work", "sometimes"]),
        Err(ArgError::CommandUsage("confirm", Wrong::BadValue(..)))
    ));
}

#[test]
fn import_takes_only_confirm_15s() {
    let Ok(Command::Import(args)) = parse(&["import", "--confirm=15s", "--id", "k", "a.p12"])
    else {
        panic!("not accepted");
    };
    assert!(args.confirm);
    let Ok(Command::Import(args)) = parse(&["import", "a.p12"]) else {
        panic!("not accepted");
    };
    assert!(!args.confirm);
    for value in [
        "--confirm=always",
        "--confirm=",
        "--confirm",
        "--confirm=1s",
        "--confirm=15S",
    ] {
        let error = parse(&["import", value, "a.p12"]).expect_err(value);
        assert_eq!(failed(CliError::Args(error)).0, 2, "{value}");
    }
    assert!(parse(&["import", "--confirm=15s", "--confirm=15s", "a.p12"]).is_err());
}

// ---- the fake service ----

/// A writer that the fake service can also read, to see what was printed when it was called.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Shared {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow()).into_owned()
    }
}

struct Svc {
    out: Shared,
    /// Every call, in order: `import <id>` or `policy <id> <word>`.
    calls: RefCell<Vec<String>>,
    /// What had been printed when each policy call came.
    seen: RefCell<Vec<String>>,
    import: Option<ServiceFailure>,
    policy: Option<ServiceFailure>,
}

impl Svc {
    fn new(out: &Shared) -> Self {
        Self {
            out: out.clone(),
            calls: RefCell::default(),
            seen: RefCell::default(),
            import: None,
            policy: None,
        }
    }
}

impl PolicySetter for Svc {
    fn set_key_policy(&self, id: &str, policy: &str) -> Result<(), ServiceFailure> {
        self.calls
            .borrow_mut()
            .push(format!("policy {id} {policy}"));
        self.seen.borrow_mut().push(self.out.text());
        self.policy.clone().map_or(Ok(()), Err)
    }
}

impl Importer for Svc {
    fn import_p12(
        &self,
        id: &str,
        _: &[u8],
        _: &SecretString,
    ) -> Result<(String, Kind), ServiceFailure> {
        self.calls.borrow_mut().push(format!("import {id}"));
        self.import
            .clone()
            .map_or_else(|| Ok(("ecdsa-p256".to_owned(), Kind::Tpm)), Err)
    }
}

struct Storage;

impl StorageReader for Storage {
    fn state_storage(&self) -> Option<StateStorage> {
        None
    }
}

struct Prompt;

impl PasswordPrompt for Prompt {
    fn password(&mut self, _: &str) -> io::Result<SecretString> {
        Ok(SecretString::from("pw".to_owned()))
    }
}

fn assert_cost(text: &str) {
    for phrase in [
        "For 15 seconds",
        "any code in the same process",
        "sign anything with this key, unseen",
        "A Flatpak's processes share that approval",
        "A polkit rule added meanwhile applies only from the next dialog",
    ] {
        assert!(text.contains(phrase), "missing {phrase:?} in {text:?}");
    }
    for point in COST {
        assert!(text.contains(point), "{point}");
    }
}

// ---- confirm ----

fn confirm(svc: &Svc, out: &mut Shared, id: &str, policy: Policy) -> Result<(), CliError> {
    set_policy(id, policy, svc, out, false).map_err(CliError::Confirm)
}

#[test]
fn always_sends_the_word_and_prints_no_cost() {
    let mut out = Shared::default();
    let svc = Svc::new(&out);
    assert!(confirm(&svc, &mut out, "work", Policy::Always).is_ok());
    assert_eq!(*svc.calls.borrow(), ["policy work always"]);
    let text = out.text();
    assert!(
        text.contains("work") && text.contains("asks every time"),
        "{text}"
    );
    assert!(
        !text.contains("15 seconds") && !text.contains("Flatpak"),
        "{text}"
    );
}

#[test]
fn fifteen_seconds_says_its_cost_before_the_call_and_names_the_key() {
    let mut out = Shared::default();
    let svc = Svc::new(&out);
    assert!(confirm(&svc, &mut out, "work", Policy::FifteenSeconds).is_ok());
    assert_eq!(*svc.calls.borrow(), ["policy work 15s"]);
    assert_cost(&svc.seen.borrow()[0]);
    let text = out.text();
    assert!(
        text.contains("work") && text.contains("15 seconds"),
        "{text}"
    );
}

#[test]
fn the_cost_is_shown_even_when_the_call_then_fails() {
    let mut out = Shared::default();
    let mut svc = Svc::new(&out);
    svc.policy = Some(ServiceFailure::PolkitDenied);
    assert!(confirm(&svc, &mut out, "work", Policy::FifteenSeconds).is_err());
    assert_cost(&out.text());
    assert!(!out.text().contains("approval remembered"));
}

#[test]
fn each_failure_is_its_fixed_message_with_status_1() {
    for failure in [
        ServiceFailure::NoSuchKey,
        ServiceFailure::PolkitDenied,
        ServiceFailure::AuthorizationUnavailable,
        ServiceFailure::AuditUnavailable,
        ServiceFailure::ServiceAbsent,
    ] {
        let mut out = Shared::default();
        let mut svc = Svc::new(&out);
        svc.policy = Some(failure.clone());
        let error = confirm(&svc, &mut out, "work", Policy::Always).expect_err("fails");
        let (status, message) = failed(error);
        assert_eq!(status, 1, "{failure:?}");
        assert!(message.contains(&failure.message()), "{message}");
        assert!(message.contains(failure.next_step()), "{message}");
    }
}

#[test]
fn a_denial_says_the_policy_is_unchanged() {
    let mut out = Shared::default();
    let mut svc = Svc::new(&out);
    svc.policy = Some(ServiceFailure::PolkitDenied);
    let error = confirm(&svc, &mut out, "work", Policy::Always).expect_err("denied");
    let (_, message) = failed(error);
    assert!(message.contains("'work' was not changed"), "{message}");
}

// ---- import --confirm=15s ----

fn import(svc: &Svc, out: &mut Shared, confirm: bool) -> Result<(), CliError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let file: PathBuf = dir.path().join("other.p12");
    std::fs::write(&file, b"p12").expect("write");
    let args = ImportArgs {
        confirm,
        file,
        id: "work".into(),
    };
    import_confirm_command(
        &args,
        &mut Prompt,
        svc,
        &Storage,
        out,
        &mut Vec::new(),
        false,
    )
    .map_err(CliError::Import)
}

#[test]
fn import_then_policy_for_the_key_that_was_imported() {
    let mut out = Shared::default();
    let svc = Svc::new(&out);
    assert!(import(&svc, &mut out, true).is_ok());
    // The id of the policy call is the one the import call was given, not a constant of the code.
    assert_eq!(*svc.calls.borrow(), ["import work", "policy work 15s"]);
    let text = out.text();
    assert!(text.contains("ecdsa-p256"), "the import's outcome: {text}");
    assert!(
        text.contains("approval remembered for 15 seconds"),
        "{text}"
    );
}

#[test]
fn the_cost_comes_before_the_second_call() {
    let mut out = Shared::default();
    let svc = Svc::new(&out);
    assert!(import(&svc, &mut out, true).is_ok());
    assert_cost(&svc.seen.borrow()[0]);
}

#[test]
fn without_the_option_the_policy_is_not_called() {
    let mut out = Shared::default();
    let svc = Svc::new(&out);
    assert!(import(&svc, &mut out, false).is_ok());
    assert_eq!(*svc.calls.borrow(), ["import work"]);
    assert!(!out.text().contains("15 seconds"));
}

#[test]
fn a_failed_import_makes_no_policy_call_and_keeps_its_own_message() {
    let mut out = Shared::default();
    let mut svc = Svc::new(&out);
    svc.import = Some(ServiceFailure::KeyIdTaken);
    let (status, message) = failed(import(&svc, &mut out, true).expect_err("fails"));
    assert_eq!(*svc.calls.borrow(), ["import work"]);
    assert_eq!(status, 1);
    assert!(
        message.contains(&ServiceFailure::KeyIdTaken.message()),
        "{message}"
    );
    assert!(!message.contains("imported"), "{message}");
}

#[test]
fn a_denied_second_dialog_keeps_the_key_as_always_and_says_how_to_retry() {
    let mut out = Shared::default();
    let mut svc = Svc::new(&out);
    svc.policy = Some(ServiceFailure::PolkitDenied);
    let (status, message) = failed(import(&svc, &mut out, true).expect_err("denied"));
    assert_eq!(status, 1);
    assert!(
        message.contains("'work' is imported and still asks every time"),
        "{message}"
    );
    assert!(
        message.contains(&ServiceFailure::PolkitDenied.message()),
        "{message}"
    );
    let command = "custodio confirm work 15s";
    assert!(message.contains(&format!("Run '{command}'")), "{message}");
    assert_eq!(
        parse(&command.split(' ').skip(1).collect::<Vec<_>>()),
        Ok(Command::Confirm("work".into(), Policy::FifteenSeconds))
    );
}

#[test]
fn another_failure_of_the_second_call_says_the_same() {
    let mut out = Shared::default();
    let mut svc = Svc::new(&out);
    svc.policy = Some(ServiceFailure::AuditUnavailable);
    let (status, message) = failed(import(&svc, &mut out, true).expect_err("fails"));
    assert_eq!(status, 1);
    assert!(message.contains("still asks every time"), "{message}");
    assert!(
        message.contains(&ServiceFailure::AuditUnavailable.message()),
        "{message}"
    );
}

#[test]
fn the_retry_command_for_an_id_with_a_leading_dash_parses() {
    let command = custodio_cli::confirm::retry_command("-odd-id");
    let words: Vec<&str> = command.split(' ').skip(1).collect();
    assert_eq!(
        parse(&words),
        Ok(Command::Confirm("-odd-id".into(), Policy::FifteenSeconds))
    );
}

// ---- list ----

struct Keys {
    /// `(id, what KeyPolicy answers)`.
    keys: Vec<(&'static str, Result<&'static str, ServiceFailure>)>,
    policy_calls: RefCell<Vec<String>>,
}

impl Keys {
    fn new(keys: Vec<(&'static str, Result<&'static str, ServiceFailure>)>) -> Self {
        Self {
            keys,
            policy_calls: RefCell::default(),
        }
    }
}

impl KeyLister for Keys {
    fn list_keys(&self) -> Result<Vec<KeyEntry>, ServiceFailure> {
        Ok(self
            .keys
            .iter()
            .map(|(id, _)| KeyEntry {
                id: (*id).into(),
                key_type: "ecdsa-p256".into(),
                kind: Kind::Tpm,
                certificate: CERT.to_vec(),
            })
            .collect())
    }

    fn key_policy(&self, id: &str) -> Result<String, ServiceFailure> {
        self.policy_calls.borrow_mut().push(id.to_owned());
        self.keys
            .iter()
            .find(|(k, _)| *k == id)
            .map_or(Err(ServiceFailure::NoSuchKey), |(_, r)| {
                r.clone().map(str::to_owned)
            })
    }
}

fn list(keys: &Keys, args: &ListArgs, colour: bool) -> (Result<(), CliError>, String) {
    let mut out = Vec::new();
    let look = Look {
        terminal: false,
        colour,
        now: std::time::UNIX_EPOCH,
    };
    let result =
        list_command(keys, &Storage, args, look, &mut out, &mut Vec::new()).map_err(CliError::List);
    (result, String::from_utf8_lossy(&out).into_owned())
}

fn row_of<'a>(out: &'a str, id: &str) -> Vec<&'a str> {
    out.lines()
        .find(|l| l.starts_with(id))
        .map(|l| l.split_whitespace().collect())
        .unwrap_or_default()
}

fn two_keys() -> Keys {
    Keys::new(vec![("alpha", Ok("always")), ("beta", Ok("15s"))])
}

#[test]
fn the_table_shows_each_keys_own_policy_with_one_read_per_key() {
    let keys = two_keys();
    let (result, out) = list(&keys, &ListArgs::default(), false);
    assert!(result.is_ok());
    assert_eq!(row_of(&out, "alpha")[3], "always", "{out}");
    assert_eq!(row_of(&out, "beta")[3], "15s", "{out}");
    assert_eq!(*keys.policy_calls.borrow(), ["alpha", "beta"]);
}

#[test]
fn the_full_view_shows_the_policy_and_reads_only_that_key() {
    let keys = two_keys();
    let args = ListArgs {
        id: Some("beta".into()),
        verbose: false,
    };
    let (result, out) = list(&keys, &args, false);
    assert!(result.is_ok());
    assert!(
        out.lines()
            .any(|l| l.split_whitespace().eq(["policy", "15s"])),
        "{out}"
    );
    assert_eq!(*keys.policy_calls.borrow(), ["beta"]);
}

#[test]
fn a_pipe_gets_no_colour_codes_and_a_terminal_none_in_the_policy_cell() {
    let (_, plain) = list(&two_keys(), &ListArgs::default(), false);
    assert!(!plain.contains('\x1b'), "{plain:?}");
    let (_, coloured) = list(&two_keys(), &ListArgs::default(), true);
    assert!(coloured.contains("always") && coloured.contains("15s"));
    assert!(!coloured.contains("\x1b[32malways") && !coloured.contains("\x1b[31m15s"));
}

#[test]
fn a_policy_that_cannot_be_read_is_unknown_never_always() {
    let keys = Keys::new(vec![
        ("alpha", Err(ServiceFailure::Transport)),
        ("beta", Ok("15s")),
        ("gamma", Ok("sometimes")),
    ]);
    let (result, out) = list(&keys, &ListArgs::default(), false);
    assert!(
        result.is_ok(),
        "one unreadable policy does not fail the list"
    );
    assert_eq!(row_of(&out, "alpha")[3], "unknown", "{out}");
    assert_eq!(row_of(&out, "beta")[3], "15s", "{out}");
    assert_eq!(row_of(&out, "gamma")[3], "unknown", "{out}");
    assert!(
        out.contains("the policy of 2 key(s) could not be read"),
        "{out}"
    );
    let args = ListArgs {
        id: Some("alpha".into()),
        verbose: false,
    };
    let (_, view) = list(&keys, &args, false);
    assert!(
        view.lines()
            .any(|l| l.split_whitespace().eq(["policy", "unknown"])),
        "{view}"
    );
}

#[test]
fn a_failure_reads_as_a_sentence_naming_the_key_with_its_id_escaped() {
    let failure = custodio_cli::ConfirmFailure {
        id: "a\nb".into(),
        failure: ServiceFailure::PolkitDenied,
    };
    assert_eq!(
        failure.to_string(),
        format!(
            "the policy of 'a\\x0ab' was not changed: {}",
            ServiceFailure::PolkitDenied
        )
    );
    assert_eq!(
        CliError::Confirm(failure).to_string(),
        "custodio: the policy of 'a\\x0ab' was not changed: not authorized"
    );
}

#[test]
fn each_failure_of_a_run_reads_with_the_program_name_and_exits_one() {
    use custodio_cli::{DeleteFailure, ListFailure};
    for (error, text) in [
        (
            CliError::SystemBus("no socket".to_owned()),
            "custodio: cannot reach the system bus: no socket",
        ),
        (
            CliError::List(ListFailure::UnknownId("zz".to_owned())),
            "custodio: ",
        ),
        (CliError::Delete(DeleteFailure::Declined), "custodio: "),
    ] {
        let (status, message) = failed(error);
        assert_eq!(status, 1, "{text}");
        assert!(message.starts_with(text), "{message:?}");
    }
}
