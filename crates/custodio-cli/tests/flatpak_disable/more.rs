//! More cases of `disable` for the Flathub Firefox: links, special files, records and bad overrides.

use super::*;

#[test]
fn links_and_special_files_at_the_copy_and_custodio_are_not_followed() {
    // A link at the copy path is deleted, its target stays.
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    let outside = x.f.dir.path().join("outside");
    fs::write(&outside, b"keep").unwrap();
    fs::remove_file(x.copy()).unwrap();
    symlink(&outside, x.copy()).unwrap();
    x.disable();
    assert!(fs::symlink_metadata(x.copy()).is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"keep");
    // A link at `custodio/`.
    let y = fx();
    y.profile(ROOT_A, "a.default");
    y.enable();
    let dir = y.f.dir.path().join("outdir");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("libcustodio_pkcs11.so"), b"keep").unwrap();
    fs::remove_dir_all(y.app().join("custodio")).unwrap();
    symlink(&dir, y.app().join("custodio")).unwrap();
    let before = snap(&dir);
    let out = y.disable_fails();
    assert_eq!(snap(&dir), before, "{out}");
    assert!(
        fs::symlink_metadata(y.app().join("custodio"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // A FIFO at the copy path does not block and is deleted.
    let z = fx();
    z.profile(ROOT_A, "a.default");
    z.enable();
    fs::remove_file(z.copy()).unwrap();
    mkfifo(&z.copy());
    z.disable();
    assert!(!z.copy().exists());
    // A directory at the copy path is refused with a line and left.
    let w = fx();
    w.profile(ROOT_A, "a.default");
    w.enable();
    fs::remove_file(w.copy()).unwrap();
    fs::create_dir(w.copy()).unwrap();
    let out = w.disable_fails();
    assert!(w.copy().is_dir(), "{out}");
    assert!(out.contains("directory"), "{out}");
}

#[test]
fn an_unreadable_record_is_left_where_it_is() {
    for kind in ["malformed", "link", "fifo", "dir", "file-at-state"] {
        let x = fx();
        x.profile(ROOT_A, "a.default");
        x.enable();
        let bytes = fs::read(x.ov()).unwrap();
        let rec = x.state().join(flatpak_record::RECORD_FILE);
        let outside = x.f.dir.path().join("outside");
        let planted: &[u8] = b"added_key=true\ncreated_group=true\ncreated_file=true\n";
        fs::write(&outside, planted).unwrap();
        fs::remove_file(&rec).unwrap();
        match kind {
            "malformed" => fs::write(&rec, b"junk").unwrap(),
            "link" => symlink(&outside, &rec).unwrap(),
            "fifo" => mkfifo(&rec),
            "dir" => fs::create_dir(&rec).unwrap(),
            _ => {
                fs::remove_dir_all(x.state()).unwrap();
                fs::write(x.state(), b"x").unwrap();
            }
        }
        let out = x.disable();
        assert_eq!(fs::read(x.ov()).unwrap(), bytes, "{kind}\n{out}");
        assert!(out.contains("no record"), "{kind}: {out}");
        assert!(
            fs::symlink_metadata(if kind == "file-at-state" {
                x.state()
            } else {
                rec
            })
            .is_ok(),
            "{kind}"
        );
        assert_eq!(fs::read(&outside).unwrap(), planted, "{kind}");
        assert!(!x.copy().exists(), "{kind}");
    }
}

#[test]
fn a_failed_override_write_keeps_the_record_and_the_key() {
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.set_override(b"[Context]\nshared=network;\n");
    x.enable();
    let rec = x.state().join(flatpak_record::RECORD_FILE);
    let (rb, ob) = (fs::read(&rec).unwrap(), fs::read(x.ov()).unwrap());
    // A directory at the writer's temp name: the write fails whoever runs the test.
    fs::create_dir(
        x.ov()
            .parent()
            .unwrap()
            .join(".org.mozilla.firefox.custodio.tmp"),
    )
    .unwrap();
    let out = x.disable_fails();
    assert!(out.contains("org.mozilla.firefox"), "{out}");
    assert_eq!(fs::read(&rec).unwrap(), rb);
    assert_eq!(fs::read(x.ov()).unwrap(), ob);
    assert!(ob.windows(KEY.len()).any(|w| w == KEY));
}

#[test]
fn a_malformed_or_oversized_override_is_left_and_the_record_kept() {
    for bytes in [
        b"[System Bus Policy\nx".to_vec(),
        vec![b'#'; 2_000_000],
        b"\xff\xfe".to_vec(),
    ] {
        let x = fx();
        let a = x.profile(ROOT_A, "a.default");
        x.enable();
        fs::write(x.ov(), &bytes).unwrap();
        let rec = x.state().join(flatpak_record::RECORD_FILE);
        let out = x.disable_fails();
        assert_eq!(fs::read(x.ov()).unwrap(), bytes);
        assert!(rec.exists());
        assert!(out.contains("left as it is"), "{out}");
        // The entries and the copy are still removed.
        assert_eq!(listed(&a, &x.copy()), 0);
        assert!(!x.copy().exists());
    }
}

#[test]
fn links_at_the_override_and_its_directory_are_not_followed() {
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    let outside = x.f.dir.path().join("outside");
    let planted_ov: &[u8] = b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\n";
    fs::write(&outside, planted_ov).unwrap();
    fs::remove_file(x.ov()).unwrap();
    symlink(&outside, x.ov()).unwrap();
    let out = x.disable_fails();
    assert_eq!(fs::read(&outside).unwrap(), planted_ov, "{out}");
    assert!(x.state().join(flatpak_record::RECORD_FILE).exists());
    let y = fx();
    y.profile(ROOT_A, "a.default");
    y.enable();
    let od = y.f.dir.path().join("outdir");
    fs::create_dir(&od).unwrap();
    fs::write(
        od.join("org.mozilla.firefox"),
        b"[System Bus Policy]\ncom.rfirma.Custodio1=talk\n",
    )
    .unwrap();
    let dir = y.ov().parent().unwrap().to_owned();
    fs::remove_dir_all(&dir).unwrap();
    symlink(&od, &dir).unwrap();
    let before = snap(&od);
    y.disable_fails();
    assert_eq!(snap(&od), before);
    let z = fx();
    z.profile(ROOT_A, "a.default");
    z.enable();
    fs::remove_file(z.ov()).unwrap();
    mkfifo(&z.ov());
    z.disable_fails();
    assert!(z.state().join(flatpak_record::RECORD_FILE).exists());
    // A FIFO at `overrides/`: the run returns and the record is kept.
    let w = fx();
    w.profile(ROOT_A, "a.default");
    w.enable();
    let dir = w.ov().parent().unwrap().to_owned();
    fs::remove_dir_all(&dir).unwrap();
    mkfifo(&dir);
    w.disable_fails();
    assert!(w.state().join(flatpak_record::RECORD_FILE).exists());
    assert!(fs::symlink_metadata(&dir).is_ok());
}

#[test]
fn a_link_at_the_state_directory_is_not_followed() {
    let x = fx();
    x.profile(ROOT_A, "a.default");
    x.enable();
    let bytes = fs::read(x.ov()).unwrap();
    let outdir = x.f.dir.path().join("outstate");
    fs::rename(x.state(), &outdir).unwrap();
    symlink(&outdir, x.state()).unwrap();
    let before = snap(&outdir);
    let out = x.disable();
    assert_eq!(snap(&outdir), before, "{out}");
    assert_eq!(fs::read(x.ov()).unwrap(), bytes, "{out}");
    assert!(out.contains("no record"), "{out}");
    assert!(
        fs::symlink_metadata(x.state())
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn planted_links_and_fifos_under_the_profile_roots_never_reach_outside() {
    for root in [ROOT_A, ROOT_B] {
        for what in ["ini", "dir", "db"] {
            for fifo in [false, true] {
                let x = fx();
                let outside = x.f.dir.path().join("out");
                x.f.root("../out", &["o.default"]);
                fixture::add_by_hand(&outside.join("o.default"), "Custodio", &x.module);
                let real = x.profile(root, "a.default");
                x.enable();
                let before = snap(&outside);
                let (path, target) = match what {
                    "ini" => (real.parent().unwrap().join("profiles.ini"), "profiles.ini"),
                    "dir" => (real.clone(), "o.default"),
                    _ => (real.join("pkcs11.txt"), "o.default/pkcs11.txt"),
                };
                if what == "dir" {
                    fs::rename(&path, x.f.dir.path().join("moved")).unwrap();
                } else {
                    fs::remove_file(&path).unwrap();
                }
                if fifo {
                    mkfifo(&path);
                } else {
                    symlink(outside.join(target), &path).unwrap();
                }
                let (_, out) = x.go(true);
                assert_eq!(snap(&outside), before, "{root} {what} {fifo}\n{out}");
            }
        }
    }
}

#[test]
fn a_root_that_is_a_link_to_an_outside_profile_is_not_edited() {
    for root in [".mozilla/firefox", "config/mozilla/firefox"] {
        let x = fx();
        let outside = x.f.dir.path().join("out");
        x.f.root("../out", &["o.default"]);
        let entry = outside.join("o.default");
        fixture::add_by_hand(&entry, "Custodio", &x.module);
        let before = snap(&outside);
        let link = x.app().join(root);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&outside, &link).unwrap();
        let out = x.disable();
        assert_eq!(snap(&outside), before, "{root}\n{out}");
    }
}
