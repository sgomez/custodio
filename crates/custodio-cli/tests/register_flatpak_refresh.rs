//! `custodio setup browsers refresh` for the Flathub Firefox's copy (F219, SPEC acceptance 5): a stale copy is renewed,
//! an up-to-date one is left alone, a home without a copy is left byte-identical, and a link is never written through.

mod fixture;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use custodio_cli::register_cli::refresh_only_command;
use custodio_cli::register_native::{RegisterArgs, RegisterError};
use fixture::Fixture;

const APP: &str = ".var/app/org.mozilla.firefox";
const COPY: &str = ".var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so";
const SNAP_COPY: &str = "snap/firefox/common/libcustodio_pkcs11.so";
/// A blocking open of a FIFO would hang here; the test then fails instead of the suite hanging.
const TIMEOUT: Duration = Duration::from_secs(30);

struct Fx {
    f: Fixture,
    module: PathBuf,
}

fn fx() -> Fx {
    let f = Fixture::new();
    let module = f.module("a");
    Fx { f, module }
}

impl Fx {
    fn copy(&self) -> PathBuf {
        self.f.home().join(COPY)
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(&self.module).unwrap()
    }

    /// A regular file with `bytes` and `mode` at `rel` under the home, parents made.
    fn plant(&self, rel: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = self.f.home().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    /// The real binary on this home; fails the test if it does not end within `TIMEOUT`.
    fn refresh(&self) -> (Option<i32>, String) {
        let ms = self.module.to_str().unwrap();
        let mut child = self
            .f
            .command(
                &["setup", "browsers", "refresh", "--module", ms],
                Path::new("/nonexistent"),
                &[],
                false,
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > TIMEOUT {
                child.kill().unwrap();
                panic!("refresh did not end within {TIMEOUT:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }
}

/// Kind, mode and bytes of every entry under `dir` (a link by its target).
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

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn a_stale_copy_is_renewed_with_no_installation_tree_and_no_leftover() {
    let x = fx();
    let copy = x.plant(COPY, b"stale", 0o600);
    let (code, out) = x.refresh();
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(fs::read(&copy).unwrap(), x.bytes());
    assert_eq!(fs::metadata(&copy).unwrap().mode() & 0o7777, 0o755);
    assert_eq!(names(copy.parent().unwrap()), ["libcustodio_pkcs11.so"]);
    assert!(
        out.contains("flatpak copy") && out.contains("~/.var/app/org.mozilla.firefox/custodio/"),
        "{out}"
    );
    assert!(out.contains("replaced, it differed"), "{out}");
}

#[test]
fn an_up_to_date_copy_keeps_its_inode_and_mtime() {
    let x = fx();
    let copy = x.plant(COPY, &x.bytes(), 0o755);
    let before = fs::metadata(&copy).unwrap();
    let (code, out) = x.refresh();
    let after = fs::metadata(&copy).unwrap();
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        (before.ino(), before.mtime(), before.mtime_nsec()),
        (after.ino(), after.mtime(), after.mtime_nsec())
    );
    assert_eq!(after.mode() & 0o7777, 0o755);
    assert_eq!(fs::read(&copy).unwrap(), x.bytes());
    assert!(
        out.contains("flatpak copy") && out.contains("up to date"),
        "{out}"
    );
}

#[test]
fn a_home_without_a_copy_is_left_byte_identical_and_prints_no_flatpak_line() {
    let homes: [&dyn Fn(&Fx); 5] = [
        &|_| {},
        &|x| fs::create_dir_all(x.f.home().join(APP)).unwrap(),
        &|x| fs::create_dir_all(x.f.home().join(APP).join("custodio")).unwrap(),
        &|x| {
            x.plant(SNAP_COPY, b"stale", 0o755);
        },
        &|x| {
            fs::create_dir_all(x.f.home().join(APP).join("custodio")).unwrap();
            x.f.root(&format!("{APP}/.mozilla/firefox"), &["a.default"]);
            x.plant(
                ".local/share/flatpak/overrides/org.mozilla.firefox",
                b"[Context]\nshared=network;\n",
                0o644,
            );
            x.plant(
                ".local/state/custodio/flatpak-firefox",
                b"added_key=true\n",
                0o600,
            );
        },
    ];
    for (i, make) in homes.iter().enumerate() {
        let x = fx();
        make(&x);
        let snap_copy = x.f.home().join(SNAP_COPY);
        let tracked = |x: &Fx| {
            let mut s = snap(&x.f.home());
            s.remove(&snap_copy);
            s
        };
        let before = tracked(&x);
        let (code, out) = x.refresh();
        assert_eq!(code, Some(0), "home {i}: {out}");
        assert_eq!(tracked(&x), before, "home {i}");
        assert!(
            !out.contains("flatpak") && !out.contains(".var"),
            "home {i}: {out}"
        );
        if snap_copy.exists() {
            assert_eq!(fs::read(&snap_copy).unwrap(), x.bytes(), "home {i}");
        }
    }
}

#[test]
fn a_link_at_the_copy_is_replaced_and_nothing_is_written_through_it() {
    for dangling in [false, true] {
        let x = fx();
        let outside = x.f.dir.path().join("outside");
        if !dangling {
            fs::write(&outside, b"outside").unwrap();
        }
        fs::create_dir_all(x.copy().parent().unwrap()).unwrap();
        symlink(&outside, x.copy()).unwrap();
        let (code, out) = x.refresh();
        assert_eq!(code, Some(0), "{out}");
        assert!(
            fs::symlink_metadata(x.copy())
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(fs::read(x.copy()).unwrap(), x.bytes());
        if dangling {
            assert!(!outside.exists());
        } else {
            assert_eq!(fs::read(&outside).unwrap(), b"outside");
        }
        assert_eq!(names(x.copy().parent().unwrap()), ["libcustodio_pkcs11.so"]);
    }
}

#[test]
fn a_link_at_custodio_or_at_the_app_directory_is_refused_and_the_target_untouched() {
    for at_app in [false, true] {
        let x = fx();
        let outside = x.f.dir.path().join("outside");
        let stale = outside.join(if at_app {
            "custodio/libcustodio_pkcs11.so"
        } else {
            "libcustodio_pkcs11.so"
        });
        fs::create_dir_all(stale.parent().unwrap()).unwrap();
        fs::write(&stale, b"stale").unwrap();
        let link = if at_app {
            x.f.home().join(APP)
        } else {
            x.f.home().join(APP).join("custodio")
        };
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&outside, &link).unwrap();
        let before = snap(&outside);
        let (code, out) = x.refresh();
        assert_eq!(code, Some(1), "at_app {at_app}: {out}");
        assert!(
            out.contains("flatpak copy") && out.contains("nothing was written"),
            "{out}"
        );
        assert_eq!(snap(&outside), before, "no write, no temp file, outside");
    }
}

#[test]
fn a_fifo_at_the_copy_is_replaced_without_blocking() {
    let x = fx();
    fs::create_dir_all(x.copy().parent().unwrap()).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(x.copy())
            .status()
            .unwrap()
            .success()
    );
    let (code, out) = x.refresh();
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(fs::read(x.copy()).unwrap(), x.bytes());
}

#[test]
fn a_directory_at_the_copy_is_refused_and_keeps_its_contents() {
    let x = fx();
    fs::create_dir_all(x.copy()).unwrap();
    fs::write(x.copy().join("keep"), b"kept").unwrap();
    let before = snap(&x.f.home().join(APP));
    let (code, out) = x.refresh();
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("it is a directory"), "{out}");
    assert_eq!(snap(&x.f.home().join(APP)), before);
}

#[test]
fn both_copies_are_processed_when_one_fails() {
    // the Flatpak copy is a directory: the snap copy is still renewed
    let x = fx();
    fs::create_dir_all(x.copy()).unwrap();
    let snap_copy = x.plant(SNAP_COPY, b"stale", 0o755);
    let (code, out) = x.refresh();
    assert_eq!(code, Some(1), "{out}");
    assert_eq!(fs::read(&snap_copy).unwrap(), x.bytes());
    assert!(
        out.contains("snap copy") && out.contains("flatpak copy"),
        "{out}"
    );
    // and the other way round
    let x = fx();
    fs::create_dir_all(x.f.home().join(SNAP_COPY)).unwrap();
    let copy = x.plant(COPY, b"stale", 0o755);
    let (code, out) = x.refresh();
    assert_eq!(code, Some(1), "{out}");
    assert_eq!(fs::read(&copy).unwrap(), x.bytes());
    assert!(
        out.contains("snap copy") && out.contains("flatpak copy"),
        "{out}"
    );
}

#[test]
fn a_missing_module_leaves_both_copies_and_exits_zero() {
    let mut x = fx();
    let copy = x.plant(COPY, b"stale", 0o755);
    let snap_copy = x.plant(SNAP_COPY, b"stale", 0o755);
    x.module = x.f.dir.path().join("gone").join("libcustodio_pkcs11.so");
    let (code, out) = x.refresh();
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(fs::read(&copy).unwrap(), b"stale");
    assert_eq!(fs::read(&snap_copy).unwrap(), b"stale");
    assert!(out.contains("no installed module"), "{out}");
}

/// The library call with a temp socket standing for journald: the entries it received, and the result.
fn journal_run(x: &Fx) -> (Result<(), RegisterError>, Vec<String>) {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = x.f.dir.path().join(format!("journal{n}.sock"));
    let socket = UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let args = RegisterArgs {
        module: Some(x.module.clone()),
        remove: false,
        refresh_only: true,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = refresh_only_command(
        &args,
        &x.f.env(),
        1000,
        |_| None,
        &path,
        &mut out,
        &mut err,
        false,
    );
    let mut entries = Vec::new();
    let mut buf = vec![0u8; 8192];
    while let Ok(n) = socket.recv(&mut buf) {
        entries.push(String::from_utf8(buf[..n].to_vec()).unwrap());
    }
    (result, entries)
}

#[test]
fn each_copy_gets_one_journal_entry_in_the_snaps_format() {
    let x = fx();
    let snap_path = x.f.home().join(SNAP_COPY);
    // no Flatpak copy: exactly the snap's entry
    let (result, entries) = journal_run(&x);
    assert!(result.is_ok());
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].contains(&format!("CUSTODIO_COPY={}\n", snap_path.display())));
    // both copies: one entry each, the snap's first
    let copy = x.plant(COPY, b"stale", 0o755);
    x.plant(SNAP_COPY, &x.bytes(), 0o755);
    let (result, entries) = journal_run(&x);
    assert!(result.is_ok());
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert!(entries[0].contains(&format!("CUSTODIO_COPY={}\n", snap_path.display())));
    let e = &entries[1];
    assert!(e.contains("SYSLOG_IDENTIFIER=custodio-register\n"), "{e}");
    assert!(e.contains("PRIORITY=6\n"), "{e}");
    assert!(
        e.contains(&format!("CUSTODIO_COPY={}\n", copy.display())),
        "{e}"
    );
    assert!(
        e.contains("MESSAGE=custodio setup browsers refresh: ") && e.contains("refreshed"),
        "{e}"
    );
    // up to date
    let (_, entries) = journal_run(&x);
    assert!(
        entries[1].contains("PRIORITY=6\n") && entries[1].contains("up to date"),
        "{entries:?}"
    );
    // a failure: priority 3 and an error
    fs::remove_file(&copy).unwrap();
    fs::create_dir(&copy).unwrap();
    let (result, entries) = journal_run(&x);
    assert!(result.is_err());
    assert!(
        entries[1].contains("PRIORITY=3\n") && entries[1].contains("failed"),
        "{entries:?}"
    );
}

#[test]
fn a_directory_that_cannot_be_searched_is_a_failure_not_an_absent_copy() {
    for rel in [".var/app", ".var/app/org.mozilla.firefox/custodio"] {
        let x = fx();
        x.plant(COPY, b"stale", 0o755);
        let dir = x.f.home().join(rel);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let (code, out) = x.refresh();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code, Some(1), "{rel}: {out}");
        assert!(
            out.contains("flatpak copy") && out.contains("cannot look at"),
            "{rel}: {out}"
        );
        assert_eq!(fs::read(x.copy()).unwrap(), b"stale", "{rel}");
    }
}
