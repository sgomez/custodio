//! `custodio doctor`, check 4, the Flatpak Firefox (F220): the real command on fixture homes. Every run proves,
//! through `Case::run`, that the tree (root and home: contents, modes, mtimes) is the same afterwards and that
//! `modutil` ran on no profile.

mod doctor_case;
mod fprint_fixture;
mod lines;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use doctor_case::Case;
use fprint_fixture::{Bus, Fake, Fingers, Line, report, serve_all};

const APP: &str = ".var/app/org.mozilla.firefox";
const NATIVE_OF: &str = "usr/lib/custodio/libcustodio_pkcs11.so";
const TALK: &str = "[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
const NONE: &str = "[System Bus Policy]\ncom.rfirma.Custodio1=none\n";

fn install(c: &Case, root_rel: &str) {
    let app = c.fx.path(root_rel).join("app/org.mozilla.firefox");
    fs::create_dir_all(app.join("x86_64/stable/active")).unwrap();
    symlink("x86_64/stable", app.join("current")).unwrap();
}

fn system_install(c: &Case) {
    install(c, "var/lib/flatpak");
}

fn copy_of(c: &Case) -> PathBuf {
    c.fx.home().join(APP).join("custodio/libcustodio_pkcs11.so")
}

fn fresh_copy(c: &Case) {
    let copy = copy_of(c);
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    fs::copy(c.module(), copy).unwrap();
}

fn user_override(c: &Case, text: &str) {
    c.fx.put(
        "home/person/.local/share/flatpak/overrides/org.mozilla.firefox",
        text,
    );
}

fn system_override(c: &Case, text: &str) {
    c.fx.put("var/lib/flatpak/overrides/org.mozilla.firefox", text);
}

/// A Flatpak profile `name` under `.mozilla/firefox` registered at the copy.
fn registered(c: &Case, rel: &str, name: &str) {
    let e = Case::entry("Custodio", &copy_of(c));
    c.root(&format!("{APP}/{rel}"), &[name], &e);
}

/// The good state: installed, registered, fresh copy, user `talk`.
fn good() -> Case {
    let c = Case::new(false);
    system_install(&c);
    registered(&c, ".mozilla/firefox", "a.default");
    fresh_copy(&c);
    user_override(&c, TALK);
    c
}

/// Runs doctor with a reader and a finger enrolled, so that nothing but check 4 can fail.
fn served(c: &Case) -> (std::process::Output, String, Vec<String>) {
    let bus = Bus::new();
    serve_all(
        &bus.address,
        Fake {
            fingers: Fingers::List(&["left-thumb"]),
            ..Fake::new(1)
        },
    );
    c.run(&bus.address)
}

fn flatpak_lines(text: &str) -> Vec<Line> {
    report(text)
        .into_iter()
        .filter(|l| l.section == "Browsers" && l.name.contains("Flatpak"))
        .collect()
}

fn only(text: &str) -> Line {
    let l = flatpak_lines(text);
    assert_eq!(l.len(), 1, "{text}");
    l.into_iter().next().unwrap()
}

fn fails(c: &Case, words: &[&str]) {
    let (o, text, _) = c.doctor();
    let l = only(&text);
    assert_eq!(l.state, "not ok", "{text}");
    for w in words {
        assert!(l.text.contains(w), "{text} lacks {w}");
    }
    assert!(
        l.fixes
            .iter()
            .any(|f| f.contains("custodio setup browsers enable") && f.contains("Flatpak Firefox")),
        "{text}"
    );
    assert_eq!(o.status.code(), Some(1), "{text}");
}

#[test]
fn registered_fresh_and_talk_in_both_roots_is_ok_and_labelled() {
    let c = good();
    registered(&c, "config/mozilla/firefox", "b.default");
    let (o, text, runs) = served(&c);
    let l = flatpak_lines(&text);
    assert_eq!(l.len(), 2, "{text}");
    for line in &l {
        assert_eq!(
            (line.state, line.name.as_str()),
            ("ok", "Firefox (Flatpak)"),
            "{text}"
        );
    }
    assert!(
        l[0].text.starts_with("a.default") && l[1].text.starts_with("b.default"),
        "{text}"
    );
    assert_eq!(o.status.code(), Some(0), "{text}");
    assert!(runs.is_empty(), "{runs:?}");
}

#[test]
fn a_user_installation_counts_and_a_system_talk_alone_is_ok() {
    let c = Case::new(false);
    install(&c, "home/person/.local/share/flatpak");
    registered(&c, ".mozilla/firefox", "a.default");
    fresh_copy(&c);
    system_override(&c, TALK);
    let (o, text, _) = served(&c);
    assert_eq!(only(&text).state, "ok", "{text}");
    assert_eq!(o.status.code(), Some(0), "{text}");
}

#[test]
fn not_registered_fails_and_names_it() {
    let c = Case::new(false);
    system_install(&c);
    c.root(&format!("{APP}/.mozilla/firefox"), &["a.default"], "");
    fresh_copy(&c);
    user_override(&c, TALK);
    fails(&c, &["not registered"]);
}

#[test]
fn an_entry_at_the_copy_with_the_copy_missing_names_the_copy_only() {
    let c = good();
    fs::remove_file(copy_of(&c)).unwrap();
    // registered (the entry names the copy's path) and the copy is gone: one cause
    let (_, text, _) = c.doctor();
    let l = only(&text);
    assert!(l.text.contains("copy of the module is missing"), "{text}");
    assert!(
        !l.text.contains("not registered") && !l.text.contains("gone"),
        "{text}"
    );
    fails(&c, &["missing"]);
}

#[test]
fn an_entry_at_a_path_that_is_gone_fails_as_such() {
    let c = Case::new(false);
    system_install(&c);
    let gone = c.fx.path("usr/lib/old/libcustodio_pkcs11.so");
    c.root(
        &format!("{APP}/.mozilla/firefox"),
        &["a.default"],
        &Case::entry("Custodio", &gone),
    );
    fresh_copy(&c);
    user_override(&c, TALK);
    fails(&c, &["registered at a path that is gone"]);
}

#[test]
fn a_stale_copy_fails() {
    let c = good();
    fs::write(copy_of(&c), "the module, version 0").unwrap();
    fails(&c, &["copy of the module is old"]);
}

#[test]
fn a_link_at_the_copy_is_not_fresh() {
    let c = good();
    fs::remove_file(copy_of(&c)).unwrap();
    symlink(c.module(), copy_of(&c)).unwrap();
    fails(&c, &["copy of the module is old"]);
}

#[test]
fn a_user_value_that_is_not_talk_fails_whatever_the_system_says() {
    for v in ["none", "see", "own"] {
        let c = good();
        user_override(
            &c,
            &format!("[System Bus Policy]\ncom.rfirma.Custodio1={v}\n"),
        );
        system_override(&c, TALK);
        fails(&c, &["permission"]);
    }
}

#[test]
fn no_override_at_all_or_a_user_file_without_the_key_and_no_system_talk_fails() {
    let c = good();
    fs::remove_file(c.fx.path("home/person/.local/share/flatpak/overrides/org.mozilla.firefox"))
        .unwrap();
    fails(&c, &["permission"]);
    let c = good();
    user_override(&c, "[Context]\nshared=network;\n");
    system_override(&c, NONE);
    fails(&c, &["permission"]);
    let c = good();
    user_override(&c, "[Context]\nshared=network;\n");
    system_override(&c, TALK);
    assert_eq!(only(&c.doctor().1).state, "ok");
}

#[test]
fn an_unreadable_override_is_could_not_check_for_either_file() {
    let again = |c: &Case| {
        let (o, text, _) = c.doctor();
        let l = only(&text);
        assert_eq!(l.state, "could not check", "{text}");
        assert!(
            l.fixes
                .iter()
                .any(|f| f.contains("run 'custodio doctor' again")),
            "{text}"
        );
        assert_eq!(o.status.code(), Some(1), "{text}");
    };
    let user = "home/person/.local/share/flatpak/overrides/org.mozilla.firefox";
    // a malformed user file, a directory and a link
    let c = good();
    user_override(&c, "not a key file\n");
    again(&c);
    let c = good();
    fs::remove_file(c.fx.path(user)).unwrap();
    fs::create_dir(c.fx.path(user)).unwrap();
    again(&c);
    let c = good();
    fs::remove_file(c.fx.path(user)).unwrap();
    c.fx.put("elsewhere", TALK);
    symlink(c.fx.path("elsewhere"), c.fx.path(user)).unwrap();
    again(&c);
    // the system file counts when the user has no key
    let c = good();
    user_override(&c, "[Context]\nshared=network;\n");
    fs::create_dir_all(c.fx.path("var/lib/flatpak/overrides/org.mozilla.firefox")).unwrap();
    again(&c);
}

#[test]
fn with_the_app_absent_nothing_flatpak_is_listed() {
    let c = Case::new(false);
    registered(&c, ".mozilla/firefox", "a.default");
    fresh_copy(&c);
    user_override(&c, TALK);
    let (_, text, runs) = c.doctor();
    assert!(flatpak_lines(&text).is_empty(), "{text}");
    assert!(
        report(&text).iter().any(|l| l.text.contains("none found")),
        "{text}"
    );
    assert!(runs.is_empty(), "{runs:?}");
}

#[test]
fn a_native_profile_and_a_flatpak_one_are_both_listed_with_the_native_one_first() {
    let c = good();
    c.root(
        ".mozilla/firefox",
        &["n.default"],
        &Case::entry("Custodio", &c.module()),
    );
    let (_, text, _) = c.doctor();
    let lines: Vec<Line> = report(&text)
        .into_iter()
        .filter(|l| l.section == "Browsers")
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0].name, "Firefox", "{text}");
    assert_eq!(lines[1].name, "Firefox (Flatpak)", "{text}");
}

#[test]
fn a_flatpak_profile_never_reads_through_p11_kit_and_modutil_is_not_run_on_it() {
    let c = Case::new(true);
    system_install(&c);
    c.root(&format!("{APP}/.mozilla/firefox"), &["a.default"], "");
    fresh_copy(&c);
    user_override(&c, TALK);
    let (_, text, runs) = c.doctor();
    let l = only(&text);
    assert_eq!(l.state, "not ok", "{text}");
    assert!(
        l.text.contains("not registered") && !l.text.contains("p11-kit"),
        "{text}"
    );
    assert!(runs.is_empty(), "{runs:?}");
}

#[test]
fn planted_links_are_not_followed() {
    // a profile root that is a link to a directory outside the app
    let c = Case::new(false);
    system_install(&c);
    let outside = c.fx.path("outside");
    fs::create_dir_all(outside.join("x.default")).unwrap();
    fs::write(
        outside.join("profiles.ini"),
        "[Profile0]\nName=x\nIsRelative=1\nPath=x.default\n",
    )
    .unwrap();
    fs::create_dir_all(c.fx.home().join(APP)).unwrap();
    symlink(&outside, c.fx.home().join(APP).join(".mozilla")).unwrap();
    symlink(&outside, c.fx.home().join(APP).join("config")).unwrap();
    user_override(&c, TALK);
    let (_, text, _) = c.doctor();
    assert!(
        flatpak_lines(&text)
            .iter()
            .all(|l| !l.text.contains("x.default")),
        "{text}"
    );
    // a link as profiles.ini and as a profile directory
    let c = Case::new(false);
    system_install(&c);
    let root = c.fx.home().join(APP).join(".mozilla/firefox");
    fs::create_dir_all(&root).unwrap();
    symlink(c.fx.path("outside/profiles.ini"), root.join("profiles.ini")).unwrap();
    let (_, text, _) = c.doctor();
    assert!(flatpak_lines(&text).is_empty(), "{text}");
    let c = Case::new(false);
    system_install(&c);
    let root = c.root(&format!("{APP}/.mozilla/firefox"), &["l.default"], "");
    fs::remove_dir_all(root.join("l.default")).unwrap();
    fs::create_dir_all(c.fx.path("outside/l.default")).unwrap();
    symlink(c.fx.path("outside/l.default"), root.join("l.default")).unwrap();
    let (_, text, _) = c.doctor();
    assert!(flatpak_lines(&text).is_empty(), "{text}");
}

#[test]
fn the_native_module_path_is_not_taken_for_the_copy() {
    // an entry at the installed module is not the copy the sandbox sees
    let c = good();
    let e = Case::entry("Custodio", &c.fx.path(NATIVE_OF));
    fs::write(
        c.fx.home()
            .join(APP)
            .join(".mozilla/firefox/a.default/pkcs11.txt"),
        e,
    )
    .unwrap();
    fails(&c, &["not registered"]);
}

#[test]
fn a_malformed_flatpak_profiles_ini_is_could_not_check_not_none_found() {
    let broken = |c: &Case| {
        let root = c.fx.home().join(APP).join("config/mozilla/firefox");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("profiles.ini"), "[Profile0\nPath=a").unwrap();
    };
    // alone
    let c = Case::new(false);
    system_install(&c);
    user_override(&c, TALK);
    broken(&c);
    let (o, text, _) = c.doctor();
    let l = only(&text);
    assert_eq!(l.state, "could not check", "{text}");
    assert!(
        l.fixes
            .iter()
            .any(|f| f.contains("run 'custodio doctor' again")),
        "{text}"
    );
    assert!(!text.contains("none found"), "{text}");
    assert_eq!(o.status.code(), Some(1), "{text}");
    // next to a good profile in the other root
    let c = good();
    fresh_copy(&c);
    broken(&c);
    let (o, text, _) = c.doctor();
    let states: Vec<&str> = flatpak_lines(&text).into_iter().map(|l| l.state).collect();
    assert_eq!(states, ["ok", "could not check"], "{text}");
    assert_eq!(o.status.code(), Some(1), "{text}");
}
