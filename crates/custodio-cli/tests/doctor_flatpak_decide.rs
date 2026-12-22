//! The decision for a profile of the Flatpak Firefox (F220), over facts: no process, no file.

// The helpers build an `Override` each, the type the facts carry; their `Result` is that type, not a choice.
#![allow(clippy::unnecessary_wraps)]

use custodio_cli::doctor_decide::{Copy, Entry, Firefox, ProfileFact, State};
use custodio_cli::doctor_flatpak::{FIX, Flatpak, Override, state};
use custodio_cli::doctor_later::firefox as decide_firefox;

fn talk() -> Override {
    Ok(Some("talk".into()))
}
fn val(v: &str) -> Override {
    Ok(Some(v.into()))
}
fn absent() -> Override {
    Ok(None)
}
fn present() -> Entry {
    Entry::Present("Custodio".into())
}
fn flat(copy: Copy, user: Override, system: Override) -> Flatpak {
    Flatpak { copy, user, system }
}

fn fail_with(entry: &Entry, f: &Flatpak, words: &[&str]) {
    let (s, text, fix) = state(entry, f);
    assert_eq!(s, State::NotOk, "{text}");
    for w in words {
        assert!(text.contains(w), "{text} lacks {w}");
    }
    assert_eq!(fix, Some(FIX));
}

#[test]
fn registered_fresh_and_talk_is_ok() {
    let (s, text, fix) = state(&present(), &flat(Copy::UpToDate, talk(), absent()));
    assert_eq!((s, text.as_str(), fix), (State::Ok, "", None));
}

#[test]
fn not_registered_fails_and_a_gone_path_is_told_apart() {
    let f = flat(Copy::UpToDate, talk(), absent());
    fail_with(&Entry::Missing, &f, &["not registered"]);
    fail_with(
        &Entry::PresentElsewhere("x".into()),
        &f,
        &["not registered"],
    );
    fail_with(&Entry::Stale, &f, &["registered at a path that is gone"]);
    // the system proxy is not read by the sandbox
    fail_with(&Entry::P11Kit, &f, &["not registered"]);
}

#[test]
fn the_copy_missing_stale_or_fresh() {
    fail_with(
        &present(),
        &flat(Copy::Missing, talk(), absent()),
        &["copy of the module is missing"],
    );
    fail_with(
        &present(),
        &flat(Copy::Stale, talk(), absent()),
        &["copy of the module is old"],
    );
    assert_eq!(
        state(&present(), &flat(Copy::UpToDate, talk(), absent())).0,
        State::Ok
    );
}

#[test]
fn the_effective_permission_is_the_users_else_the_systems() {
    let ok =
        |u: Override, s: Override| state(&present(), &flat(Copy::UpToDate, u, s)).0 == State::Ok;
    for (u, s, want) in [
        (talk(), talk(), true),
        (talk(), val("none"), true),
        (talk(), absent(), true),
        (absent(), talk(), true),
        (val("none"), talk(), false),
        (val("none"), val("none"), false),
        (val("none"), absent(), false),
        (val("see"), talk(), false),
        (val("own"), talk(), false),
        (absent(), val("none"), false),
        (absent(), val("see"), false),
        (absent(), absent(), false),
    ] {
        assert_eq!(ok(u.clone(), s.clone()), want, "user {u:?} system {s:?}");
    }
    fail_with(
        &present(),
        &flat(Copy::UpToDate, absent(), absent()),
        &["permission"],
    );
}

#[test]
fn several_causes_are_all_named_and_the_fix_is_printed_once() {
    let (s, text, _) = state(&Entry::Missing, &flat(Copy::Stale, absent(), absent()));
    assert_eq!(s, State::NotOk);
    for w in ["not registered", "copy of the module is old", "permission"] {
        assert!(text.contains(w), "{text}");
    }
    let p = |path: &str| ProfileFact {
        browser: "Firefox (Flatpak)",
        path: path.into(),
        copy: None,
        entry: Entry::Missing,
        flatpak: Some(flat(Copy::Stale, absent(), absent())),
    };
    let checks = decide_firefox(&Firefox::Profiles(vec![p("~/a"), p("~/b")]));
    assert_eq!(checks.iter().filter(|c| c.fix.is_some()).count(), 1);
    assert_eq!(checks[1].fix.as_deref(), Some(FIX));
    assert_eq!(checks[0].name, "Firefox (Flatpak)");
}

#[test]
fn an_unreadable_override_is_could_not_check_never_a_guess() {
    let bad: Override = Err("it is a link".into());
    for (u, s) in [(bad.clone(), talk()), (absent(), bad.clone())] {
        let (st, text, fix) = state(&present(), &flat(Copy::UpToDate, u, s));
        assert_eq!(st, State::CouldNotCheck);
        assert!(text.contains("it is a link"), "{text}");
        assert!(fix.unwrap().contains("run 'custodio doctor' again"));
    }
    // a user value decides before the system file is looked at
    assert_eq!(
        state(&present(), &flat(Copy::UpToDate, val("none"), bad.clone())).0,
        State::NotOk
    );
    assert_eq!(
        state(&present(), &flat(Copy::UpToDate, talk(), bad)).0,
        State::Ok
    );
    let (st, text, _) = state(
        &Entry::CouldNot("pkcs11.txt: nope".into()),
        &flat(Copy::UpToDate, talk(), absent()),
    );
    assert_eq!(st, State::CouldNotCheck);
    assert!(text.contains("nope"));
    let (st, text, _) = state(
        &present(),
        &flat(Copy::CouldNot("denied".into()), talk(), absent()),
    );
    assert_eq!(st, State::CouldNotCheck);
    assert!(text.contains("denied"));
}
