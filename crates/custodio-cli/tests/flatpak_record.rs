//! The record of what `enable` changed: path rules, atomic writer, bounded reader.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use custodio_cli::flatpak_record::{MAX_RECORD_LEN, RECORD_FILE, Record, read, state_dir, write};

const HOME: &str = "/home/u";

fn dir_for(xdg: Option<&str>) -> PathBuf {
    state_dir(xdg.map(OsStr::new), Path::new(HOME))
}

fn default_dir() -> PathBuf {
    PathBuf::from("/home/u/.local/state/custodio")
}

fn rec(added_key: bool, created_group: bool, created_file: bool) -> Record {
    Record {
        added_key,
        created_group,
        created_file,
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn path_follows_an_absolute_variable() {
    assert_eq!(
        dir_for(Some("/x/state")),
        PathBuf::from("/x/state/custodio")
    );
}

#[test]
fn path_defaults_when_unset_empty_or_relative() {
    assert_eq!(dir_for(None), default_dir());
    assert_eq!(dir_for(Some("")), default_dir());
    assert_eq!(dir_for(Some("state")), default_dir());
    assert_eq!(dir_for(Some("./state")), default_dir());
}

#[test]
fn path_never_goes_under_the_sandbox_directory() {
    for xdg in [
        "/home/u/.var/app",
        "/home/u/.var/app/org.mozilla.firefox/data",
        "/home/u/.var/app/",
        "/home/u/./.var/app/x",
        "/home/u/x/../.var/app/x",
        "/home/u/.var/app/../app/x",
        "/a/..",
    ] {
        let d = dir_for(Some(xdg));
        assert_eq!(d, default_dir(), "{xdg}");
        assert!(!d.starts_with("/home/u/.var/app"));
    }
}

#[test]
fn path_beside_the_sandbox_directory_is_kept() {
    assert_eq!(
        dir_for(Some("/home/u/.var/application")),
        PathBuf::from("/home/u/.var/application/custodio")
    );
    assert_eq!(
        dir_for(Some("/home/u/.var")),
        PathBuf::from("/home/u/.var/custodio")
    );
}

#[test]
fn round_trip_of_all_eight_combinations() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    for bits in 0..8u8 {
        let r = rec(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        write(&dir, r).unwrap();
        assert_eq!(read(&dir), Some(r));
    }
}

#[test]
fn write_sets_modes_creates_parents_and_leaves_no_temp_file() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("a/b/custodio");
    write(&dir, rec(true, true, false)).unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(RECORD_FILE)), 0o600);
    assert_eq!(names(&dir), vec![RECORD_FILE.to_string()]);
}

#[test]
fn write_replaces_the_record_and_leaves_an_existing_directory_mode() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    write(&dir, rec(true, false, false)).unwrap();
    write(&dir, rec(false, true, true)).unwrap();
    assert_eq!(read(&dir), Some(rec(false, true, true)));
    assert_eq!(mode(&dir), 0o750);
    assert_eq!(names(&dir), vec![RECORD_FILE.to_string()]);
}

#[test]
fn write_replaces_a_stale_temp_file() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    write(&dir, rec(true, true, true)).unwrap();
    let temp = names(&dir);
    assert_eq!(temp.len(), 1);
    fs::write(dir.join(".flatpak-firefox.tmp"), "junk").unwrap();
    write(&dir, rec(false, false, true)).unwrap();
    assert_eq!(read(&dir), Some(rec(false, false, true)));
    assert_eq!(names(&dir), temp);
}

#[test]
fn failed_write_keeps_the_old_record_and_leaves_no_temp_file() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    write(&dir, rec(true, false, true)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let result = write(&dir, rec(false, true, false));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err());
    assert_eq!(read(&dir), Some(rec(true, false, true)));
    assert_eq!(names(&dir), vec![RECORD_FILE.to_string()]);
}

#[test]
fn failed_rename_removes_the_temp_file() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    fs::create_dir_all(dir.join(RECORD_FILE)).unwrap(); // a directory cannot be replaced by a file
    assert!(write(&dir, rec(true, true, true)).is_err());
    assert_eq!(names(&dir), vec![RECORD_FILE.to_string()]);
}

#[test]
fn a_link_at_the_record_path_is_replaced_not_written_through() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    fs::create_dir(&dir).unwrap();
    let target = t.path().join("target");
    fs::write(&target, "keep").unwrap();
    symlink(&target, dir.join(RECORD_FILE)).unwrap();
    write(&dir, rec(true, true, true)).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    assert_eq!(read(&dir), Some(rec(true, true, true)));
}

#[test]
fn a_link_at_the_state_directory_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let elsewhere = t.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let dir = t.path().join("custodio");
    symlink(&elsewhere, &dir).unwrap();
    assert!(write(&dir, rec(true, true, true)).is_err());
    assert_eq!(names(&elsewhere), Vec::<String>::new());
}

#[test]
fn a_record_behind_a_linked_directory_is_not_read() {
    let t = tempfile::tempdir().unwrap();
    let real = t.path().join("real");
    write(&real, rec(true, true, true)).unwrap();
    let dir = t.path().join("custodio");
    symlink(&real, &dir).unwrap();
    assert_eq!(read(&dir), None);
}

fn put(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join(RECORD_FILE), bytes).unwrap();
    (t, dir)
}

#[test]
fn well_formed_text_is_read_in_any_key_order() {
    let (_t, dir) = put(b"created_file=true\nadded_key=false\ncreated_group=true\n");
    assert_eq!(read(&dir), Some(rec(false, true, true)));
}

#[test]
fn malformed_records_are_no_record() {
    let ok = "added_key=true\ncreated_group=true\ncreated_file=true\n";
    assert!(read(&put(ok.as_bytes()).1).is_some());
    for bad in [
        "",
        "\n",
        "garbage\n",
        "added_key=true\ncreated_group=true\ncreated_file=true", // no final newline
        "added_key=true\ncreated_group=true\n",                  // missing key
        "added_key=true\ncreated_group=true\ncreated_file=yes\n",
        "added_key=True\ncreated_group=true\ncreated_file=true\n",
        "added_key=true\ncreated_group=true\ncreated_file=true\nextra=true\n",
        "added_key=true\nadded_key=true\ncreated_group=true\ncreated_file=true\n",
        "added_key=true\ncreated_group=true\ncreated_file=true\n\n",
        "added_key=true\r\ncreated_group=true\r\ncreated_file=true\r\n",
        "added_key = true\ncreated_group=true\ncreated_file=true\n",
        "added_key=true\ncreated_group=true\ncreated_file=\n",
        "added_key=true\ncreated_group=true\ncreated_file\n",
    ] {
        assert_eq!(read(&put(bad.as_bytes()).1), None, "{bad:?}");
    }
}

#[test]
fn non_utf8_is_no_record() {
    let mut bytes = b"added_key=true\ncreated_group=true\ncreated_file=true\n".to_vec();
    bytes[0] = 0xff;
    assert_eq!(read(&put(&bytes).1), None);
}

#[test]
fn size_limit_is_the_longest_valid_record() {
    let longest = "added_key=false\ncreated_group=false\ncreated_file=false\n";
    assert_eq!(longest.len() as u64, MAX_RECORD_LEN);
    assert_eq!(
        read(&put(longest.as_bytes()).1),
        Some(rec(false, false, false))
    );
    // One byte over the limit is refused even though its first MAX_RECORD_LEN bytes are valid.
    let over = format!("{longest}x");
    assert_eq!(read(&put(over.as_bytes()).1), None);
}

#[test]
fn a_symlink_a_directory_and_a_fifo_are_no_record() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("custodio");
    fs::create_dir(&dir).unwrap();
    assert_eq!(read(&dir), None); // missing
    let valid = t.path().join("valid");
    fs::write(
        &valid,
        "added_key=true\ncreated_group=true\ncreated_file=true\n",
    )
    .unwrap();
    symlink(&valid, dir.join(RECORD_FILE)).unwrap();
    assert_eq!(read(&dir), None);
    fs::remove_file(dir.join(RECORD_FILE)).unwrap();
    fs::create_dir(dir.join(RECORD_FILE)).unwrap();
    assert_eq!(read(&dir), None);
    fs::remove_dir(dir.join(RECORD_FILE)).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.join(RECORD_FILE),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(read(&dir), None);
}
