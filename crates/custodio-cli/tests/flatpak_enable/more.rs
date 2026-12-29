//! More cases of `enable` for the Flathub Firefox: restart lines, skipped roots, failures and limits.

use super::*;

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
    let silent = fx();
    silent.install_user();
    // Neither root exists, and the first has no profiles.ini: silent.
    fs::create_dir_all(silent.app().join(".mozilla/firefox")).unwrap();
    let out = silent.ok();
    assert!(
        !out.contains("skipped") && !out.contains("not a plain"),
        "{out}"
    );
    // A file at the first root and a file where the second root's parent belongs.
    let files = fx();
    files.install_user();
    fs::create_dir_all(files.app().join(".mozilla")).unwrap();
    fs::write(files.app().join(".mozilla/firefox"), b"x").unwrap();
    fs::write(files.app().join("config"), b"x").unwrap();
    let out = files.ok();
    assert!(
        out.contains(".mozilla/firefox: not a plain directory, skipped"),
        "{out}"
    );
    assert!(
        out.contains("config/mozilla/firefox: not a plain directory, skipped"),
        "{out}"
    );
    // A FIFO profiles.ini does not block and is named.
    let fifo_ini = fx();
    fifo_ini.install_user();
    let root = fifo_ini.app().join(".mozilla/firefox");
    fs::create_dir_all(&root).unwrap();
    mkfifo(&root.join("profiles.ini"));
    let out = fifo_ini.ok();
    assert!(
        out.contains(".mozilla/firefox: profiles.ini is not a plain file, skipped"),
        "{out}"
    );
    // A FIFO pkcs11.txt in a profile is named.
    let fifo_db = fx();
    fifo_db.install_user();
    let prof = fifo_db.profile(ROOT_A, "a.default");
    fs::remove_file(prof.join("pkcs11.txt")).unwrap();
    mkfifo(&prof.join("pkcs11.txt"));
    let out = fifo_db.ok();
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

#[test]
fn a_copy_put_back_is_a_change_of_the_flatpak() {
    let x = fx();
    x.install_user();
    x.profile(ROOT_A, "a.default");
    x.ok();
    for stale in [false, true] {
        if stale {
            fs::write(x.copy(), b"old").unwrap();
        } else {
            fs::remove_file(x.copy()).unwrap();
        }
        let out = x.ok();
        assert!(out.contains("Restart the Flatpak Firefox"), "{out}");
    }
}

#[test]
fn a_profile_that_is_a_link_inside_the_app_is_not_edited() {
    let x = fx();
    x.install_user();
    let real = x.profile(ROOT_A, "real.default");
    let root = real.parent().unwrap().to_owned();
    symlink("real.default", root.join("link.default")).unwrap();
    let mut ini = fs::read_to_string(root.join("profiles.ini")).unwrap();
    ini.push_str("[Profile9]\nName=l\nIsRelative=1\nPath=link.default\n");
    fs::write(root.join("profiles.ini"), ini).unwrap();
    let out = x.ok();
    assert!(
        out.contains("link.default: not a plain directory of the app, skipped"),
        "{out}"
    );
    assert_eq!(listed(&real, &x.copy()), 1);
}

#[test]
fn an_override_that_is_a_link_or_unreadable_is_named_and_kept() {
    for kind in ["dangling", "to a file", "fifo", "unreadable"] {
        let x = fx();
        x.install_user();
        let file = x.override_file();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let elsewhere = x.f.dir.path().join("elsewhere");
        match kind {
            "dangling" => symlink(&elsewhere, &file).unwrap(),
            "to a file" => {
                fs::write(&elsewhere, b"[Context]\n").unwrap();
                symlink(&elsewhere, &file).unwrap();
            }
            "fifo" => mkfifo(&file),
            _ => {
                fs::write(&file, b"[Context]\n").unwrap();
                fs::set_permissions(&file, fs::Permissions::from_mode(0o0)).unwrap();
                if fs::File::open(&file).is_ok() {
                    continue; // running as a user that can read anything
                }
            }
        }
        let (r, out) = x.run();
        assert!(r.is_err(), "{kind}: {out}");
        let want = if kind == "unreadable" {
            "cannot read it"
        } else {
            "it is a link or not a regular file"
        };
        assert!(out.contains(want), "{kind}: {out}");
        assert!(!x.copy().exists(), "{kind}");
        assert!(!elsewhere.exists() || fs::read(&elsewhere).unwrap() == b"[Context]\n");
    }
}

#[test]
fn without_profiles_the_copy_needs_no_modutil_and_with_profiles_it_does() {
    for profiles in [false, true] {
        let x = fx();
        x.install_user();
        if profiles {
            x.profile(ROOT_A, "a.default");
        }
        let empty = x.f.dir.path().join("emptypath");
        fs::create_dir_all(&empty).unwrap();
        let out = x.f.binary(
            &[
                "setup",
                "browsers",
                "enable",
                "--module",
                x.module.to_str().unwrap(),
            ],
            &empty,
            &[
                (
                    "CUSTODIO_FIXTURE_ROOT",
                    x.f.dir.path().join("nofix").to_str().unwrap(),
                ),
                (
                    "XDG_STATE_HOME",
                    x.f.dir.path().join("state").to_str().unwrap(),
                ),
            ],
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(x.copy().exists(), !profiles, "{text}");
        assert_eq!(text.contains("was not found"), profiles, "{text}");
    }
}
