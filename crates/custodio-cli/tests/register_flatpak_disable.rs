//! `custodio setup browsers disable` for the Flathub Firefox (F218): what `enable` changed is put back and nothing else
//! is touched, on fixture homes with the real `modutil`.

mod fixture;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use custodio_cli::flatpak_record::{self, Record};
use custodio_cli::register_flatpak::{APP_DIR, COPY_REL, FlatpakEnv, OVERRIDE_REL};
use custodio_cli::register_native::{RegisterArgs, RegisterError, register_command_flatpak};
use fixture::{Fixture, listed, modutil_list};

const ROOT_A: &str = ".var/app/org.mozilla.firefox/.mozilla/firefox";
const ROOT_B: &str = ".var/app/org.mozilla.firefox/config/mozilla/firefox";
const KEY: &[u8] = b"com.rfirma.Custodio1=talk\n";

struct Fx {
    f: Fixture,
    module: PathBuf,
    flatpak: FlatpakEnv,
}

fn fx() -> Fx {
    let f = Fixture::new();
    let module = f.module("a");
    let flatpak = FlatpakEnv {
        system_root: f.dir.path().join("sys"),
        xdg_state_home: Some(f.dir.path().join("state").into_os_string()),
    };
    let x = Fx { f, module, flatpak };
    let app =
        x.f.dir
            .path()
            .join("home/.local/share/flatpak/app/org.mozilla.firefox");
    fs::create_dir_all(app.join("x86_64/stable/abc")).unwrap();
    symlink("abc", app.join("x86_64/stable/active")).unwrap();
    symlink("x86_64/stable", app.join("current")).unwrap();
    x
}

fn mkfifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// Kind, mode and bytes of every entry under `dir` (a link by its target); a missing `dir` is empty.
fn snap(dir: &Path) -> BTreeMap<PathBuf, (String, u32, Vec<u8>)> {
    let mut all = BTreeMap::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(d) = todo.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            let t = m.file_type();
            let (kind, bytes) = if t.is_symlink() {
                (
                    "link",
                    fs::read_link(&p)
                        .unwrap()
                        .into_os_string()
                        .into_encoded_bytes(),
                )
            } else if t.is_dir() {
                todo.push(p.clone());
                ("dir", Vec::new())
            } else if t.is_file() {
                ("file", fs::read(&p).unwrap())
            } else {
                ("special", Vec::new())
            };
            all.insert(p, (kind.to_owned(), m.mode(), bytes));
        }
    }
    all
}

impl Fx {
    fn home(&self) -> PathBuf {
        self.f.home()
    }
    fn state(&self) -> PathBuf {
        self.f.dir.path().join("state/custodio")
    }
    fn app(&self) -> PathBuf {
        self.home().join(APP_DIR)
    }
    fn copy(&self) -> PathBuf {
        self.app().join(COPY_REL)
    }
    fn ov(&self) -> PathBuf {
        self.home().join(OVERRIDE_REL)
    }
    fn profile(&self, root: &str, name: &str) -> PathBuf {
        self.f.root(root, &[name]).join(name)
    }
    fn set_override(&self, bytes: &[u8]) {
        fs::create_dir_all(self.ov().parent().unwrap()).unwrap();
        fs::write(self.ov(), bytes).unwrap();
    }
    /// The command, in a thread: a run that hangs (on a FIFO `modutil` opens) fails the test instead of the suite.
    fn go(&self, remove: bool) -> (Result<(), RegisterError>, String) {
        let args = RegisterArgs {
            module: Some(self.module.clone()),
            remove,
            refresh_only: false,
        };
        let (env, flatpak) = (self.f.env(), self.flatpak.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let r = register_command_flatpak(
                &args,
                &env,
                Some(&flatpak),
                1000,
                |_| None,
                &mut out,
                false,
            );
            let _ = tx.send((r, String::from_utf8(out).unwrap()));
        });
        rx.recv_timeout(std::time::Duration::from_secs(40))
            .expect("the command did not return")
    }
    fn enable(&self) -> String {
        let (r, out) = self.go(false);
        r.unwrap_or_else(|e| panic!("{e}\n{out}"));
        out
    }
    fn disable(&self) -> String {
        let (r, out) = self.go(true);
        r.unwrap_or_else(|e| panic!("{e}\n{out}"));
        out
    }
    fn disable_fails(&self) -> String {
        let (r, out) = self.go(true);
        assert!(r.is_err(), "{out}");
        out
    }
    /// Everything of the home outside the app's data directory, and the app's other files.
    fn home_snap(&self) -> BTreeMap<PathBuf, (String, u32, Vec<u8>)> {
        snap(&self.home())
    }
}

/// enable, then disable: the override is `after` (`None`: the file is gone), the entries and the copy are gone.
fn round_trip(before: Option<&[u8]>, after: Option<&[u8]>) {
    let x = fx();
    let a = x.profile(ROOT_A, "a.default");
    let b = x.profile(ROOT_B, "b.default");
    if let Some(b) = before {
        x.set_override(b);
    }
    let (la, lb) = (modutil_list(&a), modutil_list(&b));
    let (ta, tb) = (
        fs::read(a.join("pkcs11.txt")).unwrap(),
        fs::read(b.join("pkcs11.txt")).unwrap(),
    );
    x.enable();
    assert_eq!(listed(&a, &x.copy()), 1);
    let out = x.disable();
    assert_eq!(fs::read(x.ov()).ok().as_deref(), after, "{out}");
    assert_eq!((modutil_list(&a), modutil_list(&b)), (la, lb));
    assert_eq!(
        (
            fs::read(a.join("pkcs11.txt")).unwrap(),
            fs::read(b.join("pkcs11.txt")).unwrap()
        ),
        (ta, tb)
    );
    assert!(!x.app().join("custodio").exists(), "{out}");
    assert!(!x.state().exists(), "the state directory stays: {out}");
    assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
}

#[test]
fn round_trip_absent_override_leaves_no_file_and_keeps_the_directory() {
    round_trip(None, None);
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    x.disable();
    assert!(x.ov().parent().unwrap().is_dir());
}

#[test]
fn round_trip_empty_override() {
    round_trip(Some(b""), Some(b""));
}

#[test]
fn round_trip_other_groups_comments_and_blank_lines() {
    let t: &[u8] = b"# mine\n[Context]\nshared=network;\n\n[Environment]\nA=b\n";
    round_trip(Some(t), Some(t));
}

#[test]
fn round_trip_file_without_our_group_and_with_it_empty() {
    // The group is created by `enable` and goes, the file stays.
    let t: &[u8] = b"[Context]\nshared=network;\n";
    round_trip(Some(t), Some(t));
    // An existing empty group stays.
    let g: &[u8] = b"[System Bus Policy]\n";
    round_trip(Some(g), Some(g));
}

#[test]
fn a_key_held_before_enable_survives() {
    let t: &[u8] = b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.set_override(t);
    x.enable();
    x.disable();
    assert_eq!(fs::read(x.ov()).unwrap(), t);
    assert!(!x.state().exists());
    assert!(!x.copy().exists());
}

#[test]
fn what_the_person_changed_in_between_survives() {
    let cases: [(&str, &[u8], &[u8], &str); 5] = [
        (
            "none",
            b"[System Bus Policy]\ncom.rfirma.Custodio1=none\n",
            b"[System Bus Policy]\ncom.rfirma.Custodio1=none\n",
            "your value was kept",
        ),
        (
            "removed",
            b"[Context]\nshared=network;\n",
            b"[Context]\nshared=network;\n",
            "not in it any more",
        ),
        (
            "key",
            b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\nx.Y=talk\n",
            b"[System Bus Policy]\nx.Y=talk\n",
            "removed",
        ),
        (
            "group",
            b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\n\n[Context]\nshared=ipc;\n",
            b"[Context]\nshared=ipc;\n",
            "removed",
        ),
        (
            "added-key-to-created-group",
            b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\nz.W=own\n",
            b"[System Bus Policy]\nz.W=own\n",
            "removed",
        ),
    ];
    for (name, mid, want, text) in cases {
        let x = fx();
        x.profile(ROOT_A, "a.default");
        x.set_override(b"[Context]\nshared=network;\n");
        x.enable();
        let _ = want;
        // The person edits the file after `enable`.
        fs::write(x.ov(), mid).unwrap();
        let out = x.disable();
        let expect: &[u8] = match name {
            "none" | "removed" => mid,
            "key" => b"[System Bus Policy]\nx.Y=talk\n",
            "group" => b"\n[Context]\nshared=ipc;\n",
            _ => b"[System Bus Policy]\nz.W=own\n",
        };
        assert_eq!(fs::read(x.ov()).unwrap(), expect, "{name}\n{out}");
        assert!(out.contains(text), "{name}: {out}");
        assert!(!x.state().exists(), "{name}");
    }
}

#[test]
fn a_file_enable_created_is_deleted_unless_the_person_added_to_it() {
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    assert!(x.ov().exists());
    x.disable();
    assert!(!x.ov().exists());
    let y = fx();
    y.profile(ROOT_A, "a.default");
    y.enable();
    let mut mine = fs::read(y.ov()).unwrap();
    mine.extend_from_slice(b"\n[Context]\nshared=ipc;\n");
    fs::write(y.ov(), &mine).unwrap();
    y.disable();
    assert_eq!(fs::read(y.ov()).unwrap(), b"\n[Context]\nshared=ipc;\n");
    assert!(y.ov().parent().unwrap().is_dir());
}

#[test]
fn only_custodio_entries_go_and_the_home_is_as_before_enable() {
    let x = fx();
    let a = x.profile(ROOT_A, "a.default");
    let other = x.f.module("other");
    let b2 = x.profile(ROOT_B, "b.default");
    fixture::write_entry(
        &b2,
        "Other",
        other
            .parent()
            .unwrap()
            .join("libother.so")
            .to_str()
            .unwrap(),
    );
    let before = x.home_snap();
    x.enable();
    x.disable();
    let after = x.home_snap();
    assert!(
        fs::read_to_string(b2.join("pkcs11.txt"))
            .unwrap()
            .contains("libother.so")
    );
    assert_eq!(listed(&a, &x.copy()), 0);
    assert!(
        after
            .keys()
            .all(|p| !p.to_string_lossy().contains("custodio"))
    );
    // Everything else is as before `enable`, bytes and modes (the empty overrides directory may stay).
    for (p, v) in &before {
        assert_eq!(after.get(p), Some(v), "{p:?}");
    }
}

#[test]
fn custodio_dir_holding_another_file_stays_with_it() {
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    fs::write(x.app().join("custodio/mine.txt"), b"mine").unwrap();
    fs::create_dir(x.app().join("custodio/sub")).unwrap();
    x.disable();
    assert!(!x.copy().exists());
    assert_eq!(
        fs::read(x.app().join("custodio/mine.txt")).unwrap(),
        b"mine"
    );
    assert!(x.app().join("custodio/sub").is_dir());
}

#[test]
fn no_record_means_the_override_is_left_alone_and_the_output_says_so() {
    let x = fx();
    let a = x.profile(ROOT_A, "a.default");
    x.enable();
    fs::remove_dir_all(x.state()).unwrap();
    let before = fs::metadata(x.ov()).unwrap().modified().unwrap();
    let bytes = fs::read(x.ov()).unwrap();
    let out = x.disable();
    assert_eq!(fs::read(x.ov()).unwrap(), bytes);
    assert_eq!(fs::metadata(x.ov()).unwrap().modified().unwrap(), before);
    assert!(out.contains("no record"), "{out}");
    assert_eq!(listed(&a, &x.copy()), 0);
    assert!(!x.copy().exists());
}

#[test]
fn a_locked_profile_is_not_edited_and_the_rest_is() {
    let x = fx();
    let held = x.profile(ROOT_A, "held.default");
    let free = x.profile(ROOT_B, "free.default");
    x.set_override(b"[Context]\nshared=network;\n");
    x.enable();
    symlink(
        format!("{}:+{}", fixture::LOCAL, std::process::id()),
        held.join("lock"),
    )
    .unwrap();
    let before = fs::read(held.join("pkcs11.txt")).unwrap();
    let out = x.disable_fails();
    assert_eq!(fs::read(held.join("pkcs11.txt")).unwrap(), before);
    assert_eq!(listed(&free, &x.copy()), 0);
    assert_eq!(fs::read(x.ov()).unwrap(), b"[Context]\nshared=network;\n");
    assert!(!x.state().exists());
    // The copy stays: the held profile still lists it.
    assert!(x.copy().exists(), "{out}");
    assert!(out.contains("close the browser"), "{out}");
    assert!(out.contains("kept"), "{out}");
}

#[test]
fn the_app_uninstalled_first_is_cleaned_and_nothing_at_all_is_silent() {
    let x = fx();
    let a = x.profile(ROOT_A, "a.default");
    x.enable();
    fs::remove_dir_all(x.home().join(".local/share/flatpak/app")).unwrap();
    x.disable();
    assert_eq!(listed(&a, &x.copy()), 0);
    assert!(!x.ov().exists());
    assert!(!x.state().exists());
    // Nothing at all.
    let n = fx();
    let before = n.home_snap();
    let out = n.disable();
    assert!(!out.contains("Flatpak"), "{out}");
    assert_eq!(n.home_snap(), before);
    assert!(!n.state().exists() && !n.app().exists());
}

#[test]
fn a_second_disable_changes_nothing_and_native_and_snap_are_cleaned_too() {
    let x = fx();
    let a = x.profile(ROOT_A, "a.default");
    let nat =
        x.f.root(".mozilla/firefox", &["n.default"])
            .join("n.default");
    let snap_p =
        x.f.root("snap/firefox/common/.mozilla/firefox", &["s.default"])
            .join("s.default");
    let out = x.enable();
    assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
    let first = x.disable();
    assert!(first.contains("Restart the Flatpak Firefox"), "{first}");
    assert!(first.contains("Restart the browsers"), "{first}");
    for p in [&a, &nat, &snap_p] {
        assert_eq!(listed(p, &x.module), 0);
    }
    assert_eq!(listed(&a, &x.copy()), 0);
    let after = x.home_snap();
    let second = x.disable();
    assert_eq!(x.home_snap(), after);
    assert!(!second.contains("Restart"), "{second}");
    assert!(!second.contains("removed"), "{second}");
}

#[test]
fn the_record_type_is_what_enable_writes() {
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    assert_eq!(
        flatpak_record::read(&x.state()),
        Some(Record {
            added_key: true,
            created_group: true,
            created_file: true
        })
    );
}

#[path = "flatpak_disable/more.rs"]
mod more;

#[test]
fn without_modutil_the_entries_and_the_copy_stay_and_it_is_said() {
    for profiles in [false, true] {
        let x = fx();
        let p = x.profile(ROOT_A, "a.default");
        x.enable();
        if !profiles {
            fs::remove_dir_all(&p).unwrap();
            fs::remove_file(p.parent().unwrap().join("profiles.ini")).unwrap();
        }
        let empty = x.f.dir.path().join("emptypath");
        fs::create_dir_all(&empty).unwrap();
        let state = x.f.dir.path().join("state");
        let out = x.f.binary(
            &["setup", "browsers", "disable"],
            &empty,
            &[("XDG_STATE_HOME", state.to_str().unwrap())],
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(text.contains("was not found"), profiles, "{text}");
        assert_eq!(out.status.success(), !profiles, "{text}");
        assert_eq!(x.copy().exists(), profiles, "{text}");
    }
}
