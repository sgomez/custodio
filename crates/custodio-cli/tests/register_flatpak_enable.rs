//! `custodio setup browsers enable` for the Flathub Firefox (F217): the copy, the profiles, the user override and the
//! record, on fixture homes with the real `modutil`.

mod fixture;
#[path = "lines/mod.rs"]
mod lines;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use custodio_cli::flatpak_override::{KEY, parse};
use custodio_cli::flatpak_record::{self, Record};
use custodio_cli::register_flatpak::{APP_DIR, COPY_REL, FlatpakEnv, OVERRIDE_REL};
use custodio_cli::register_native::{RegisterArgs, RegisterError, register_command_flatpak};
use fixture::{Fixture, listed, modutil_list};

const ROOT_A: &str = ".var/app/org.mozilla.firefox/.mozilla/firefox";
const ROOT_B: &str = ".var/app/org.mozilla.firefox/config/mozilla/firefox";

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
    Fx { f, module, flatpak }
}

fn install(root: &Path) {
    let app = root.join("app/org.mozilla.firefox");
    fs::create_dir_all(app.join("x86_64/stable/abc")).unwrap();
    symlink("abc", app.join("x86_64/stable/active")).unwrap();
    symlink("x86_64/stable", app.join("current")).unwrap();
}

fn mkfifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// Kind, mode and bytes of every entry under `dir` (a link by its target, a special file by its kind).
fn snap(dir: &Path) -> BTreeMap<PathBuf, (String, u32, Vec<u8>)> {
    let mut all = BTreeMap::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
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
    fn override_file(&self) -> PathBuf {
        self.home().join(OVERRIDE_REL)
    }
    fn install_user(&self) {
        install(&self.home().join(".local/share/flatpak"));
    }
    fn profile(&self, root: &str, name: &str) -> PathBuf {
        self.f.root(root, &[name]).join(name)
    }
    fn set_override(&self, bytes: &[u8]) {
        let p = self.override_file();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
    fn run(&self) -> (Result<(), RegisterError>, String) {
        let args = RegisterArgs {
            module: Some(self.module.clone()),
            remove: false,
            refresh_only: false,
        };
        let mut out = Vec::new();
        let r = register_command_flatpak(
            &args,
            &self.f.env(),
            Some(&self.flatpak),
            1000,
            |_| None,
            &mut out,
            false,
        );
        (r, String::from_utf8(out).unwrap())
    }
    fn ok(&self) -> String {
        let (r, out) = self.run();
        r.unwrap_or_else(|e| panic!("{e}\n{out}"));
        out
    }
}

#[test]
fn copy_and_both_roots_are_registered_and_a_second_run_changes_nothing() {
    for (user, system) in [(true, false), (false, true), (true, true)] {
        let x = fx();
        if user {
            x.install_user();
        }
        if system {
            install(&x.flatpak.system_root);
        }
        let a = x.profile(ROOT_A, "a.default");
        let b = x.profile(ROOT_B, "b.default");
        let out = x.ok();
        let module = fs::read(&x.module).unwrap();
        assert_eq!(fs::read(x.copy()).unwrap(), module);
        assert_eq!(fs::metadata(x.copy()).unwrap().mode() & 0o777, 0o755);
        assert!(
            !x.copy()
                .with_file_name("libcustodio_pkcs11.so.tmp")
                .exists()
        );
        for p in [&a, &b] {
            assert!(modutil_list(p).contains(&format!("library name: {}", x.copy().display())));
        }
        assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
        let rows = lines::rows(&out);
        assert!(rows.iter().any(|r| r.name == "Firefox (Flatpak)"), "{out}");
        let before = snap(&x.home());
        let mtimes = [x.copy(), x.override_file()].map(|p| fs::metadata(p).unwrap().mtime_nsec());
        let again = x.ok();
        assert_eq!(snap(&x.home()), before);
        assert_eq!(
            mtimes,
            [x.copy(), x.override_file()].map(|p| fs::metadata(p).unwrap().mtime_nsec())
        );
        assert!(!again.contains("Restart"), "{again}");
        assert_eq!(listed(&a, &x.copy()), 1);
    }
}

#[test]
fn the_app_absent_creates_nothing() {
    for dangling in [false, true] {
        let x = fx();
        if dangling {
            let app = x
                .home()
                .join(".local/share/flatpak/app/org.mozilla.firefox");
            fs::create_dir_all(app.join("x86_64/stable")).unwrap();
            symlink("gone", app.join("x86_64/stable/active")).unwrap();
            symlink("x86_64/stable", app.join("current")).unwrap();
        }
        let out = x.ok();
        assert!(!x.home().join(".var").exists());
        assert!(!x.home().join(".local/share/flatpak/overrides").exists());
        assert!(!x.state().exists() && !x.state().parent().unwrap().exists());
        assert!(!out.contains("Flatpak"), "{out}");
    }
}

/// Old bytes (None: no file), new bytes, created group, created file.
type Case = (Option<&'static [u8]>, &'static [u8], bool, bool);

#[test]
fn the_override_keeps_every_byte_and_the_record_says_what_was_added() {
    // (old bytes, new bytes, created group, created file)
    let cases: [Case; 5] = [
        (None, b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\n", true, true),
        (Some(b""), b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\n", true, false),
        (
            Some(b"# note\n[Context]\nshared=network;\n\n[Environment]\nA=b\n"),
            b"# note\n[Context]\nshared=network;\n\n[Environment]\nA=b\n[System Bus Policy]\ncom.rfirma.Custodio1=talk\n",
            true,
            false,
        ),
        (
            Some(b"[System Bus Policy]\norg.x=see\n[Context]\nA=b\n"),
            b"[System Bus Policy]\norg.x=see\ncom.rfirma.Custodio1=talk\n[Context]\nA=b\n",
            false,
            false,
        ),
        (
            Some(b"[System Bus Policy]\r\norg.x=see"),
            b"[System Bus Policy]\r\norg.x=see\ncom.rfirma.Custodio1=talk",
            false,
            false,
        ),
    ];
    for (old, new, created_group, created_file) in cases {
        let x = fx();
        x.install_user();
        if let Some(old) = old {
            x.set_override(old);
        }
        x.ok();
        let got = fs::read(x.override_file()).unwrap();
        assert_eq!(parse(&got).unwrap().as_deref(), Some("talk"));
        assert_eq!(got, new, "{}", String::from_utf8_lossy(&got));
        assert_eq!(
            flatpak_record::read(&x.state()),
            Some(Record {
                added_key: true,
                created_group,
                created_file
            })
        );
        assert_eq!(fs::metadata(x.state()).unwrap().mode() & 0o777, 0o700);
        let names: Vec<_> = fs::read_dir(x.override_file().parent().unwrap())
            .unwrap()
            .collect();
        assert_eq!(names.len(), 1, "no temporary file stays");
    }
}

#[test]
fn a_key_set_to_another_value_registers_nothing_for_the_app() {
    for value in ["none", "see", "own"] {
        let x = fx();
        x.install_user();
        let old = format!("[System Bus Policy]\n{KEY}={value}\n");
        x.set_override(old.as_bytes());
        let native =
            x.f.root(".mozilla/firefox", &["n.default"])
                .join("n.default");
        let profile = x.profile(ROOT_A, "a.default");
        let before = fs::read(profile.join("pkcs11.txt")).unwrap();
        let out = x.ok();
        assert_eq!(fs::read(x.override_file()).unwrap(), old.as_bytes());
        assert!(!x.copy().exists() && !x.app().join("custodio").exists());
        assert_eq!(fs::read(profile.join("pkcs11.txt")).unwrap(), before);
        assert!(!x.state().exists());
        assert!(
            out.contains("cannot reach Custodio until you change"),
            "{out}"
        );
        assert_eq!(listed(&native, &x.module), 1, "native still registered");
    }
}

#[test]
fn a_key_already_talk_is_recorded_as_not_added_and_a_first_runs_record_is_kept() {
    let x = fx();
    x.install_user();
    let old = format!("[System Bus Policy]\n{KEY}=talk\n");
    x.set_override(old.as_bytes());
    let p = x.profile(ROOT_A, "a.default");
    x.ok();
    assert_eq!(fs::read(x.override_file()).unwrap(), old.as_bytes());
    assert_eq!(
        flatpak_record::read(&x.state()),
        Some(Record {
            added_key: false,
            created_group: false,
            created_file: false
        })
    );
    assert_eq!(listed(&p, &x.copy()), 1);

    let y = fx();
    y.install_user();
    y.ok();
    let first = fs::read(y.state().join("flatpak-firefox")).unwrap();
    y.ok();
    assert_eq!(fs::read(y.state().join("flatpak-firefox")).unwrap(), first);
}

#[test]
fn a_malformed_override_is_left_alone_and_nothing_is_registered() {
    let x = fx();
    x.install_user();
    x.set_override(b"this is not a key file\n");
    let p = x.profile(ROOT_A, "a.default");
    let before = fs::read(p.join("pkcs11.txt")).unwrap();
    let (r, out) = x.run();
    assert!(r.is_err());
    assert_eq!(
        fs::read(x.override_file()).unwrap(),
        b"this is not a key file\n"
    );
    assert!(!x.copy().exists() && !x.state().exists());
    assert_eq!(fs::read(p.join("pkcs11.txt")).unwrap(), before);
    assert!(out.contains("org.mozilla.firefox"), "{out}");
}

#[test]
fn a_state_directory_that_cannot_be_written_stops_before_the_key_is_added() {
    let x = fx();
    x.install_user();
    x.set_override(b"[Context]\nshared=network;\n");
    fs::create_dir_all(x.state().parent().unwrap()).unwrap();
    fs::write(x.state(), b"in the way").unwrap();
    let (r, out) = x.run();
    assert!(r.is_err());
    assert_eq!(
        fs::read(x.override_file()).unwrap(),
        b"[Context]\nshared=network;\n"
    );
    assert!(out.contains("state"), "{out}");
}

#[test]
fn links_and_fifos_in_the_apps_directory_are_never_written_through() {
    for (name, plant) in plants() {
        let x = fx();
        x.install_user();
        let outside = x.f.dir.path().join("outside");
        fs::create_dir_all(outside.join("root")).unwrap();
        fs::write(outside.join("victim"), b"v").unwrap();
        fixture::new_profile(&outside.join("root/p"));
        fs::write(
            outside.join("root/profiles.ini"),
            "[Profile0]\nName=p\nIsRelative=1\nPath=p\n",
        )
        .unwrap();
        plant(&x, &outside);
        let before = snap(&outside);
        let _ = x.run();
        assert_eq!(
            snap(&outside),
            before,
            "{name}: wrote outside the app's directory"
        );
    }
}

/// Plants something in the app's data directory (or in the override's); the second argument is an outside directory.
type Plant = fn(&Fx, &Path);

fn plants() -> Vec<(&'static str, Plant)> {
    vec![
        ("custodio dir link", |x, out| {
            fs::create_dir_all(x.app()).unwrap();
            symlink(out, x.app().join("custodio")).unwrap();
        }),
        ("custodio dir fifo", |x, _| {
            fs::create_dir_all(x.app()).unwrap();
            mkfifo(&x.app().join("custodio"));
        }),
        ("copy link", |x, out| {
            fs::create_dir_all(x.app().join("custodio")).unwrap();
            symlink(out.join("victim"), x.copy()).unwrap();
        }),
        ("copy fifo", |x, _| {
            fs::create_dir_all(x.app().join("custodio")).unwrap();
            mkfifo(&x.copy());
        }),
        ("temp link", |x, out| {
            fs::create_dir_all(x.app().join("custodio")).unwrap();
            symlink(
                out.join("victim"),
                x.copy().with_file_name("libcustodio_pkcs11.so.tmp"),
            )
            .unwrap();
        }),
        ("root a link", |x, out| {
            fs::create_dir_all(x.app().join(".mozilla")).unwrap();
            symlink(out.join("root"), x.home().join(ROOT_A)).unwrap();
        }),
        ("root b link", |x, out| {
            fs::create_dir_all(x.app().join("config/mozilla")).unwrap();
            symlink(out.join("root"), x.home().join(ROOT_B)).unwrap();
        }),
        ("root a fifo", |x, _| {
            fs::create_dir_all(x.app().join(".mozilla")).unwrap();
            mkfifo(&x.home().join(ROOT_A));
        }),
        ("profiles.ini fifo", |x, _| {
            fs::create_dir_all(x.home().join(ROOT_A)).unwrap();
            mkfifo(&x.home().join(ROOT_A).join("profiles.ini"));
        }),
        ("profiles.ini link", |x, out| {
            fs::create_dir_all(x.home().join(ROOT_A)).unwrap();
            symlink(
                out.join("root/profiles.ini"),
                x.home().join(ROOT_A).join("profiles.ini"),
            )
            .unwrap();
        }),
        ("profile dir link", |x, out| {
            let root = x.f.root(ROOT_A, &["real"]);
            fs::rename(root.join("real"), out.join("p")).unwrap();
            symlink(out.join("p"), root.join("real")).unwrap();
        }),
        ("pkcs11.txt link", |x, out| {
            let p = x.profile(ROOT_A, "a.default");
            fs::remove_file(p.join("pkcs11.txt")).ok();
            symlink(out.join("victim"), p.join("pkcs11.txt")).unwrap();
        }),
        ("pkcs11.txt fifo", |x, _| {
            let p = x.profile(ROOT_A, "a.default");
            fs::remove_file(p.join("pkcs11.txt")).ok();
            mkfifo(&p.join("pkcs11.txt"));
        }),
        ("profile path escapes", |x, out| {
            let root = x.home().join(ROOT_A);
            fs::create_dir_all(&root).unwrap();
            fixture::new_profile(&out.join("esc"));
            fs::write(
                root.join("profiles.ini"),
                format!(
                    "[Profile0]\nName=e\nIsRelative=0\nPath={}\n",
                    out.join("esc").display()
                ),
            )
            .unwrap();
        }),
        ("overrides dir link", |x, out| {
            let d = x.override_file().parent().unwrap().to_owned();
            fs::create_dir_all(d.parent().unwrap()).unwrap();
            symlink(out, d).unwrap();
        }),
        ("override fifo", |x, _| {
            let d = x.override_file().parent().unwrap().to_owned();
            fs::create_dir_all(&d).unwrap();
            mkfifo(&x.override_file());
        }),
        ("override link", |x, out| {
            let d = x.override_file().parent().unwrap().to_owned();
            fs::create_dir_all(&d).unwrap();
            symlink(out.join("victim"), x.override_file()).unwrap();
        }),
    ]
}

#[test]
fn a_link_at_the_copy_is_replaced_and_a_stale_copy_refreshed() {
    let x = fx();
    x.install_user();
    x.profile(ROOT_A, "a.default");
    fs::create_dir_all(x.app().join("custodio")).unwrap();
    let victim = x.f.dir.path().join("victim");
    fs::write(&victim, b"v").unwrap();
    symlink(&victim, x.copy()).unwrap();
    x.ok();
    assert_eq!(fs::read(&victim).unwrap(), b"v");
    assert_eq!(fs::read(x.copy()).unwrap(), fs::read(&x.module).unwrap());
    fs::write(x.copy(), b"old").unwrap();
    x.ok();
    assert_eq!(fs::read(x.copy()).unwrap(), fs::read(&x.module).unwrap());
}

#[test]
fn a_profile_held_by_a_running_firefox_is_not_edited_and_the_other_is() {
    let x = fx();
    x.install_user();
    let held = x.profile(ROOT_A, "held.default");
    let free = x.profile(ROOT_B, "free.default");
    symlink(
        format!("{}:+{}", fixture::LOCAL, std::process::id()),
        held.join("lock"),
    )
    .unwrap();
    let before = fs::read(held.join("pkcs11.txt")).unwrap();
    let (r, out) = x.run();
    assert!(matches!(r, Err(RegisterError::Skipped { count: 1, .. })));
    assert_eq!(fs::read(held.join("pkcs11.txt")).unwrap(), before);
    assert_eq!(listed(&free, &x.copy()), 1);
    assert!(out.contains("close the browser"), "{out}");
}

#[test]
fn the_binary_reads_the_fixture_system_root_and_the_state_home() {
    let x = fx();
    let root = x.f.dir.path().join("fixroot");
    install(&root.join("var/lib/flatpak"));
    let p = x.profile(ROOT_A, "a.default");
    let path = std::env::var_os("PATH").unwrap();
    let state = x.f.dir.path().join("st");
    let out = x.f.binary(
        &[
            "setup",
            "browsers",
            "enable",
            "--module",
            x.module.to_str().unwrap(),
        ],
        Path::new(&path),
        &[
            ("CUSTODIO_FIXTURE_ROOT", root.to_str().unwrap()),
            ("XDG_STATE_HOME", state.to_str().unwrap()),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(listed(&p, &x.copy()), 1);
    assert!(state.join("custodio/flatpak-firefox").exists());
    assert_eq!(
        fs::metadata(x.override_file())
            .unwrap()
            .permissions()
            .mode()
            & 0o444,
        0o444
    );
}

fn native_root(x: &Fx) -> PathBuf {
    x.f.root(".mozilla/firefox", &["n.default"])
        .join("n.default")
}

#[test]
fn the_restart_lines_name_what_changed() {
    // Flatpak only.
    let x = fx();
    x.install_user();
    x.profile(ROOT_A, "a.default");
    let out = x.ok();
    assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
    assert!(!out.contains("Restart the browsers"), "{out}");
    // Native only: the Flatpak is already registered.
    let n = native_root(&x);
    let out = x.ok();
    assert!(out.contains("Restart the browsers"), "{out}");
    assert!(!out.contains("Restart the Flatpak"), "{out}");
    assert_eq!(listed(&n, &x.copy()), 0);
    // Both change.
    let y = fx();
    y.install_user();
    y.profile(ROOT_A, "a.default");
    native_root(&y);
    let out = y.ok();
    assert!(out.contains("Restart the browsers"), "{out}");
    assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
    // A copy placed with no profile is a change of the Flatpak.
    let z = fx();
    z.install_user();
    let out = z.ok();
    assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
    assert!(z.copy().exists());
}

#[test]
fn a_missing_module_is_an_error_and_remove_does_no_flatpak_work() {
    let mut x = fx();
    x.install_user();
    x.profile(ROOT_A, "a.default");
    let args = |module: &Path, remove| RegisterArgs {
        module: Some(module.to_owned()),
        remove,
        refresh_only: false,
    };
    let mut out = Vec::new();
    let r = register_command_flatpak(
        &args(&x.f.dir.path().join("none.so"), false),
        &x.f.env(),
        Some(&x.flatpak),
        1000,
        |_| None,
        &mut out,
        false,
    );
    assert!(r.is_err());
    assert!(!x.app().join("custodio").exists() && !x.override_file().exists());
    x.module = x.f.module("a");
    let r = register_command_flatpak(
        &args(&x.module, true),
        &x.f.env(),
        Some(&x.flatpak),
        1000,
        |_| None,
        &mut out,
        false,
    );
    let _ = r;
    assert!(
        !x.app().join("custodio").exists() && !x.override_file().exists() && !x.state().exists()
    );
}

#[test]
fn skipped_roots_are_named_and_absent_ones_are_silent() {
    let x = fx();
    x.install_user();
    // Neither root exists, and the first has no profiles.ini: silent.
    fs::create_dir_all(x.app().join(".mozilla/firefox")).unwrap();
    let out = x.ok();
    assert!(
        !out.contains("skipped") && !out.contains("not a plain"),
        "{out}"
    );
    // A file at the first root and a file where the second root's parent belongs.
    let y = fx();
    y.install_user();
    fs::create_dir_all(y.app().join(".mozilla")).unwrap();
    fs::write(y.app().join(".mozilla/firefox"), b"x").unwrap();
    fs::write(y.app().join("config"), b"x").unwrap();
    let out = y.ok();
    assert!(
        out.contains(".mozilla/firefox: not a plain directory, skipped"),
        "{out}"
    );
    assert!(
        out.contains("config/mozilla/firefox: not a plain directory, skipped"),
        "{out}"
    );
    // A FIFO profiles.ini does not block and is named.
    let z = fx();
    z.install_user();
    let root = z.app().join(".mozilla/firefox");
    fs::create_dir_all(&root).unwrap();
    mkfifo(&root.join("profiles.ini"));
    let out = z.ok();
    assert!(
        out.contains(".mozilla/firefox: profiles.ini is not a plain file, skipped"),
        "{out}"
    );
    // A FIFO pkcs11.txt in a profile is named.
    let w = fx();
    w.install_user();
    let p = w.profile(ROOT_A, "a.default");
    fs::remove_file(p.join("pkcs11.txt")).unwrap();
    mkfifo(&p.join("pkcs11.txt"));
    let out = w.ok();
    assert!(
        out.contains("pkcs11.txt is not a plain file, skipped"),
        "{out}"
    );
}

#[test]
fn only_held_profiles_leave_the_copy_alone() {
    let x = fx();
    x.install_user();
    let held = x.profile(ROOT_A, "held.default");
    symlink(
        format!("{}:+{}", fixture::LOCAL, std::process::id()),
        held.join("lock"),
    )
    .unwrap();
    let (r, _) = x.run();
    assert!(r.is_err());
    assert!(!x.copy().exists());
}

#[test]
fn a_failed_override_write_puts_the_record_back() {
    for before in [
        None,
        Some(Record {
            added_key: true,
            created_group: false,
            created_file: false,
        }),
    ] {
        let x = fx();
        x.install_user();
        x.set_override(b"[Context]\nshared=network;\n");
        let tmp = x
            .override_file()
            .with_file_name(".org.mozilla.firefox.custodio.tmp");
        fs::create_dir(&tmp).unwrap();
        let state = x.state();
        if let Some(r) = before {
            flatpak_record::write(&state, r).unwrap();
        }
        let (r, out) = x.run();
        assert!(r.is_err(), "{out}");
        assert!(out.contains("is a directory"), "{out}");
        assert_eq!(flatpak_record::read(&state), before);
        assert_eq!(
            fs::read(x.override_file()).unwrap(),
            b"[Context]\nshared=network;\n"
        );
    }
}

#[test]
fn a_leftover_temp_file_is_replaced_and_the_override_size_limit_is_exact() {
    let x = fx();
    x.install_user();
    x.set_override(b"[Context]\nshared=network;\n");
    fs::write(
        x.override_file()
            .with_file_name(".org.mozilla.firefox.custodio.tmp"),
        b"junk",
    )
    .unwrap();
    x.ok();
    assert!(parse(&fs::read(x.override_file()).unwrap()).is_ok());
    assert!(
        !x.override_file()
            .with_file_name(".org.mozilla.firefox.custodio.tmp")
            .exists()
    );
    for (extra, ok) in [(0, true), (1, false)] {
        let y = fx();
        y.install_user();
        let mut bytes = b"[Context]\nshared=network;\n".to_vec();
        let total = custodio_cli::flatpak_override::MAX_FILE_LEN + extra;
        while bytes.len() < total {
            let n = (total - bytes.len()).min(1000);
            bytes.push(b'#');
            bytes.resize(bytes.len() + n - 2, b'x');
            bytes.push(b'\n');
            if n < 2 {
                break;
            }
        }
        assert_eq!(bytes.len(), total);
        y.set_override(&bytes);
        let (r, out) = y.run();
        if ok {
            assert!(r.is_ok(), "{out}");
        } else {
            assert!(r.is_err(), "{out}");
            assert_eq!(fs::read(y.override_file()).unwrap(), bytes);
            assert!(!y.copy().exists());
        }
    }
}

#[test]
fn failure_lines_carry_the_reason() {
    let x = fx();
    x.install_user();
    fs::create_dir_all(x.state().parent().unwrap()).unwrap();
    fs::write(x.state(), b"in the way").unwrap();
    let (_, out) = x.run();
    assert!(out.contains("cannot write the record in"), "{out}");
    assert!(
        out.contains(": the state directory is not a plain directory;"),
        "{out}"
    );
}

#[test]
fn the_system_root_is_the_real_one_unless_the_fixture_names_another() {
    if std::env::var_os("CUSTODIO_FIXTURE_ROOT").is_none() {
        assert_eq!(
            FlatpakEnv::new(None).system_root,
            Path::new("/var/lib/flatpak")
        );
    }
}
