//! The record of what `enable` changed for the Flatpak Firefox (SPEC Design 1.4, Threat model
//! "Where the record lives").
//!
//! It lives in `$XDG_STATE_HOME/custodio/`, never under `~/.var/app/` (the sandbox can write
//! there). Writing is atomic (temporary file beside it, then rename); reading is bounded and
//! treats anything unexpected as "no record".
//!
//! Decision: a state directory that already exists keeps its mode, even when wider than 0700;
//! only a directory this code creates is 0700.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use rustix::fs::OFlags;

pub use crate::flatpak_override::Record;

/// File name of the record inside the state directory.
pub const RECORD_FILE: &str = "flatpak-firefox";
/// A record longer than this many bytes is refused: the longest valid one (all three `false`).
pub const MAX_RECORD_LEN: u64 = 55;

const TEMP_FILE: &str = ".flatpak-firefox.tmp";

/// The state directory: `<xdg_state_home>/custodio` when the value is set, absolute, free of
/// `..` and not under `<home>/.var/app`; otherwise `<home>/.local/state/custodio`.
#[must_use]
pub fn state_dir(xdg_state_home: Option<&OsStr>, home: &Path) -> PathBuf {
    let sandboxed = home.join(".var").join("app");
    let usable = xdg_state_home
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .filter(|p| !p.components().any(|c| c == Component::ParentDir))
        .filter(|p| !p.starts_with(&sandboxed));
    match usable {
        Some(p) => p.join("custodio"),
        None => home.join(".local/state/custodio"),
    }
}

fn render(record: Record) -> String {
    format!(
        "added_key={}\ncreated_group={}\ncreated_file={}\n",
        record.added_key, record.created_group, record.created_file
    )
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse(text: &str) -> Option<Record> {
    let body = text.strip_suffix('\n')?;
    let (mut added_key, mut created_group, mut created_file) = (None, None, None);
    for line in body.split('\n') {
        let (key, value) = line.split_once('=')?;
        let slot = match key {
            "added_key" => &mut added_key,
            "created_group" => &mut created_group,
            "created_file" => &mut created_file,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(parse_bool(value)?);
    }
    Some(Record {
        added_key: added_key?,
        created_group: created_group?,
        created_file: created_file?,
    })
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Reads the record in `dir`. Anything but a small regular file of valid text (missing, link,
/// directory, FIFO, oversized, non-UTF-8, malformed) is `None`.
#[must_use]
pub fn read(dir: &Path) -> Option<Record> {
    if !is_real_dir(dir) {
        return None;
    }
    let flags = i32::try_from(OFlags::NOFOLLOW.union(OFlags::NONBLOCK).bits()).ok()?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(dir.join(RECORD_FILE))
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_LEN + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_RECORD_LEN {
        return None;
    }
    parse(std::str::from_utf8(&bytes).ok()?)
}

/// Writes the record into `dir` atomically: the directory is created 0700 if missing (never
/// through a link), the content goes to a 0600 temporary file beside the record, then it is
/// renamed over it. On failure the old record is untouched and no temporary file stays.
///
/// # Errors
/// `dir` is a link or not a directory, or any file system step fails.
pub fn write(dir: &Path, record: Record) -> io::Result<()> {
    if fs::symlink_metadata(dir).is_err() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    if !is_real_dir(dir) {
        return Err(io::Error::other(
            "the state directory is not a plain directory",
        ));
    }
    let temp = dir.join(TEMP_FILE);
    // A stale temporary file is removed; if that fails, creating the new one fails below.
    let _ = fs::remove_file(&temp);
    let result = write_temp(&temp, record).and_then(|()| fs::rename(&temp, dir.join(RECORD_FILE)));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_temp(temp: &Path, record: Record) -> io::Result<()> {
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)?;
    file.write_all(render(record).as_bytes())?;
    file.sync_all()
}

/// Deletes the record in `dir` when it is a readable record file (never a link, directory or special file), then the
/// state directory if it is a plain directory and empty. `Ok(false)`: there was no readable record, nothing was
/// touched.
///
/// # Errors
/// The record could not be deleted.
pub fn delete(dir: &Path) -> io::Result<bool> {
    if read(dir).is_none() {
        return Ok(false);
    }
    fs::remove_file(dir.join(RECORD_FILE))?;
    // Fails, and is left, when anything else is in it.
    let _ = fs::remove_dir(dir);
    Ok(true)
}
