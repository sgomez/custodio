//! The Flatpak half of `custodio setup browsers enable` (SPEC Design 1): the Flathub Firefox gets a copy of the module
//! under its own data directory, an entry in its profiles, and the permission to talk to Custodio in its user override.
//!
//! Everything under `~/.var/app/org.mozilla.firefox/` is writable by the sandbox, so nothing there is followed: a link or
//! a special file where a directory or a regular file belongs is reported and left alone, never written through.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;

use crate::browser_files::{
    FileError, LockState, MAX_FILE_LEN, lock_state_sandboxed, parse_profiles_ini,
};
use crate::cert_text::escape;
use crate::flatpak_detect::{SYSTEM_ROOT, firefox_installed};
use crate::flatpak_override::{self as ov, AddOutcome, Record};
use crate::flatpak_record;
use crate::register_discover::Profile;
use crate::register_native::{Line, Options, Outcome, handle, program_exists};
use crate::register_snap::{CopyState, place_copy, refresh_copy};
use crate::report::{State, tilde};

/// The name the Flatpak's lines are listed under.
pub const FLATPAK_NAME: &str = "Firefox (Flatpak)";
/// The app's data directory, relative to the home.
pub const APP_DIR: &str = ".var/app/org.mozilla.firefox";
/// The copy, relative to the app's data directory.
pub const COPY_REL: &str = "custodio/libcustodio_pkcs11.so";
/// The profile roots, relative to the app's data directory.
pub const PROFILE_ROOTS: [&str; 2] = [".mozilla/firefox", "config/mozilla/firefox"];
/// The user override file, relative to the home.
pub const OVERRIDE_REL: &str = ".local/share/flatpak/overrides/org.mozilla.firefox";
/// Under the last line when the Flatpak changed.
pub const RESTART: &str = "Restart the Flatpak Firefox to see the change.";

/// What the Flatpak half reads from outside: passed in, never taken from the process.
#[derive(Debug, Clone)]
pub struct FlatpakEnv {
    /// The system installation (`/var/lib/flatpak`).
    pub system_root: PathBuf,
    /// `$XDG_STATE_HOME`, if set.
    pub xdg_state_home: Option<OsString>,
}

impl FlatpakEnv {
    /// The real system installation and the given state home.
    #[must_use]
    pub fn new(xdg_state_home: Option<OsString>) -> Self {
        Self {
            system_root: system_root(),
            xdg_state_home,
        }
    }
}

/// The system installation root: a constant; under the test-only `fixture-root` feature, below the fixture root.
#[must_use]
pub fn system_root() -> PathBuf {
    #[cfg(feature = "fixture-root")]
    if let Some(r) = std::env::var_os("CUSTODIO_FIXTURE_ROOT") {
        return PathBuf::from(r).join(SYSTEM_ROOT.trim_start_matches('/'));
    }
    PathBuf::from(SYSTEM_ROOT)
}

pub(crate) fn note(state: State, path: &Path, text: String) -> Line {
    Line {
        browser: FLATPAK_NAME,
        path: path.to_owned(),
        outcome: Outcome::Note(state, text),
    }
}

pub(crate) fn why(e: &io::Error) -> String {
    escape(&e.to_string())
}

pub(crate) fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// `Ok(None)`: missing.
pub(crate) fn kind_of(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Run the Flatpak half. `None`: the app is not installed (nothing was looked at beyond the installation trees and
/// nothing was created). `remove` is left to `disable`.
///
/// # Errors
/// The module to register is missing.
pub fn enable(
    home: &Path,
    local: Ipv4Addr,
    flatpak: &FlatpakEnv,
    options: &Options,
) -> Result<Option<Vec<Line>>, PathBuf> {
    if options.remove || !firefox_installed(home, &flatpak.system_root) {
        return Ok(None);
    }
    if !options.module.exists() {
        return Err(options.module.clone());
    }
    let state = flatpak_record::state_dir(flatpak.xdg_state_home.as_deref(), home);
    let mut lines = Vec::new();
    if !register_override(home, &state, &mut lines) {
        return Ok(Some(lines));
    }
    let app = home.join(APP_DIR);
    let (profiles, mut skipped) = profiles(&app, local);
    lines.append(&mut skipped);
    if !profiles.is_empty() && !program_exists(&options.modutil) {
        lines.push(note(
            State::NotOk,
            &app,
            format!(
                "{} was not found; install NSS's tools (libnss3-tools or nss-tools) and run this again",
                escape(&options.modutil.to_string_lossy())
            ),
        ));
        return Ok(Some(lines));
    }
    lines.extend(copy_and_profiles(&app, &profiles, options));
    Ok(Some(lines))
}

/// Add the key to the override and write the record. `false`: the app must get nothing.
fn register_override(home: &Path, state: &Path, lines: &mut Vec<Line>) -> bool {
    let file = home.join(OVERRIDE_REL);
    let shown = escape(&tilde(&file, Some(home)));
    let bad = |text: String| note(State::NotOk, &file, format!("override {shown}: {text}"));
    let current = match read_override(&file) {
        Ok(c) => c,
        Err(text) => {
            lines.push(bad(text));
            return false;
        }
    };
    let added = match ov::add(current.as_deref()) {
        Ok(a) => a,
        Err(e) => {
            lines.push(bad(format!("{e}; left as it is, nothing registered")));
            return false;
        }
    };
    match added.outcome {
        AddOutcome::SetByPerson(value) => {
            lines.push(note(
                State::Warn,
                &file,
                format!(
                    "override {shown}: {} is set to \"{}\"; the Flatpak cannot reach Custodio until you change it to \"{}\"",
                    ov::KEY,
                    escape(&value),
                    ov::TALK
                ),
            ));
            false
        }
        AddOutcome::AlreadyTalk => {
            if flatpak_record::read(state).is_none() {
                let none = Record {
                    added_key: false,
                    created_group: false,
                    created_file: false,
                };
                if let Err(e) = flatpak_record::write(state, none) {
                    lines.push(bad_state(&file, state, &e));
                    return false;
                }
            }
            lines.push(note(
                State::Ok,
                &file,
                format!("override {shown}: already allows Custodio"),
            ));
            true
        }
        AddOutcome::Added => {
            let record = Record {
                added_key: true,
                created_group: added.created_group,
                created_file: current.is_none(),
            };
            let before = flatpak_record::read(state);
            if let Err(e) = flatpak_record::write(state, record) {
                lines.push(bad_state(&file, state, &e));
                return false;
            }
            if let Err(text) = write_override(&file, &added.bytes) {
                restore_record(state, before);
                lines.push(bad(text));
                return false;
            }
            lines.push(Line {
                browser: FLATPAK_NAME,
                path: file.clone(),
                outcome: Outcome::Done(format!(
                    "override {shown}: allowed Custodio ({}={})",
                    ov::KEY,
                    ov::TALK
                )),
            });
            true
        }
    }
}

fn bad_state(file: &Path, state: &Path, e: &io::Error) -> Line {
    note(
        State::NotOk,
        file,
        format!(
            "cannot write the record in {}: {}; the override was left as it is and nothing was registered",
            escape(&state.display().to_string()),
            why(e)
        ),
    )
}

/// Put the record back as it was before this run tried to change it.
fn restore_record(state: &Path, before: Option<Record>) {
    match before {
        Some(r) => {
            let _ = flatpak_record::write(state, r);
        }
        None => {
            let _ = fs::remove_file(state.join(flatpak_record::RECORD_FILE));
        }
    }
}

/// The bytes of the override: `None` when there is no file; a link or special file is refused.
pub(crate) fn read_override(file: &Path) -> Result<Option<Vec<u8>>, String> {
    if let Some(dir) = file.parent()
        && let Some(m) =
            kind_of(dir).map_err(|e| format!("cannot look at its directory: {}", why(&e)))?
        && !m.is_dir()
    {
        return Err("its directory is a link or not a directory; left as it is".to_owned());
    }
    read_plain(file, ov::MAX_FILE_LEN)
}

/// Up to `max + 1` bytes of a regular file, opened without following a link or blocking on a FIFO.
pub(crate) fn read_plain(file: &Path, max: usize) -> Result<Option<Vec<u8>>, String> {
    // Open first and look at the open file: a link is refused by the kernel, a FIFO does not block the open.
    let flags = i32::try_from(OFlags::NOFOLLOW.union(OFlags::NONBLOCK).bits()).unwrap_or(0);
    let f = match OpenOptions::new().read(true).custom_flags(flags).open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err("it is a link or not a regular file; left as it is".to_owned());
        }
        Err(e) => return Err(format!("cannot read it: {}", why(&e))),
    };
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot look at it: {}", why(&e)))?;
    if !meta.file_type().is_file() {
        return Err("it is a link or not a regular file; left as it is".to_owned());
    }
    let mut bytes = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read it: {}", why(&e)))?;
    Ok(Some(bytes))
}

/// Replace the override with `bytes`: a temporary file beside it, then `rename(2)`.
pub(crate) fn write_override(file: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = file.parent().ok_or("it has no directory")?;
    if kind_of(dir)
        .map_err(|e| format!("cannot look at its directory: {}", why(&e)))?
        .is_none()
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .map_err(|e| format!("cannot create its directory: {}", why(&e)))?;
    }
    if !is_real_dir(dir) {
        return Err("its directory is a link or not a directory; left as it is".to_owned());
    }
    let tmp = dir.join(".org.mozilla.firefox.custodio.tmp");
    match kind_of(&tmp).map_err(|e| format!("cannot look at {}: {}", tmp.display(), why(&e)))? {
        Some(m) if m.is_dir() => {
            return Err(format!("{} is a directory; remove it", tmp.display()));
        }
        Some(_) => fs::remove_file(&tmp)
            .map_err(|e| format!("cannot remove {}: {}", tmp.display(), why(&e)))?,
        None => {}
    }
    let done = (|| -> io::Result<()> {
        let mut f: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(i32::try_from(OFlags::NOFOLLOW.bits()).unwrap_or(0))
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, file)
    })();
    done.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot write it: {}", why(&e))
    })
}

/// The profiles of both roots that may be edited, and the lines for what was skipped.
pub(crate) fn profiles(app: &Path, local: Ipv4Addr) -> (Vec<Profile>, Vec<Line>) {
    let mut found: Vec<Profile> = Vec::new();
    let mut lines = Vec::new();
    let real_app = fs::canonicalize(app).unwrap_or_else(|_| app.to_owned());
    for rel in PROFILE_ROOTS {
        let root = app.join(rel);
        let skip = |text: &str| note(State::Warn, &root, format!("{}: {text}", label(&root, app)));
        match kind_of(&root) {
            Ok(None) => continue,
            Ok(Some(m)) if m.is_dir() => {}
            _ => {
                lines.push(skip("not a plain directory, skipped"));
                continue;
            }
        }
        let ini = root.join("profiles.ini");
        match kind_of(&ini) {
            Ok(None) => continue,
            Ok(Some(m)) if m.file_type().is_file() => {}
            _ => {
                lines.push(skip("profiles.ini is not a plain file, skipped"));
                continue;
            }
        }
        let dirs = match read_index(&ini, &root) {
            Ok(d) => d,
            Err(e) => {
                lines.push(note(State::NotOk, &root, escape(&e.to_string())));
                continue;
            }
        };
        for dir in dirs {
            let Some(path) = editable(&dir, &real_app) else {
                if kind_of(&dir).is_ok_and(|m| m.is_some()) {
                    lines.push(note(
                        State::Warn,
                        &dir,
                        format!(
                            "{}: not a plain directory of the app, skipped",
                            label(&dir, app)
                        ),
                    ));
                }
                continue;
            };
            if found.iter().any(|p| p.path == path) {
                continue;
            }
            if let Some(bad) = ["cert9.db", "key4.db", "pkcs11.txt"].into_iter().find(|f| {
                kind_of(&path.join(f)).is_ok_and(|m| m.is_some_and(|m| !m.file_type().is_file()))
            }) {
                lines.push(note(
                    State::Warn,
                    &path,
                    format!("{}: {bad} is not a plain file, skipped", label(&path, app)),
                ));
                continue;
            }
            let lock = lock_state_sandboxed(&path, local);
            found.push(Profile {
                browser: FLATPAK_NAME,
                snap: false,
                root: root.clone(),
                path,
                lock,
            });
        }
    }
    (found, lines)
}

fn label(path: &Path, app: &Path) -> String {
    escape(&path.strip_prefix(app).unwrap_or(path).display().to_string())
}

fn read_index(ini: &Path, root: &Path) -> Result<Vec<PathBuf>, FileError> {
    let name = ini.display().to_string();
    let Some(bytes) = read_plain(ini, MAX_FILE_LEN).map_err(|e| FileError::new(&name, e))? else {
        return Ok(Vec::new());
    };
    Ok(parse_profiles_ini(&ini.display().to_string(), &bytes)?.directories(root))
}

/// A profile directory that is a plain directory (not a link) whose real path is inside the app's data directory.
fn editable(dir: &Path, real_app: &Path) -> Option<PathBuf> {
    if !is_real_dir(dir) {
        return None;
    }
    let real = fs::canonicalize(dir).ok()?;
    real.starts_with(real_app).then_some(real)
}

fn copy_and_profiles(app: &Path, profiles: &[Profile], options: &Options) -> Vec<Line> {
    let copy = app.join(COPY_REL);
    let held = |p: &Profile| matches!(p.lock, LockState::Held(_));
    let line = |outcome| Line {
        browser: FLATPAK_NAME,
        path: copy.clone(),
        outcome,
    };
    let mut lines = Vec::new();
    let placed = prepare_dir(&copy).and_then(|()| {
        if profiles.iter().all(held) && !profiles.is_empty() {
            refresh_copy(&copy, &options.module)
        } else {
            place_copy(&copy, &options.module)
        }
    });
    let usable = match placed {
        Ok(CopyState::Placed) => {
            lines.push(line(Outcome::CopyPlaced));
            true
        }
        Ok(CopyState::Refreshed) => {
            lines.push(line(Outcome::CopyRefreshed));
            true
        }
        Ok(CopyState::UpToDate) => {
            lines.push(line(Outcome::CopyUpToDate));
            true
        }
        Ok(CopyState::Absent) => false,
        Err(why) => {
            lines.push(line(Outcome::CopyFailed(why)));
            false
        }
    };
    let usable_copy = usable;
    for p in profiles {
        let outcome = if !usable_copy && !held(p) {
            Outcome::Skipped(
                "the copy of the module is not there, so there is nothing to register".to_owned(),
            )
        } else {
            handle(p, options, &copy, None)
        };
        lines.push(Line {
            browser: FLATPAK_NAME,
            path: p.path.clone(),
            outcome,
        });
    }
    lines
}

/// `custodio/` is a plain directory, made when there is none; a link or special file there is refused.
fn prepare_dir(copy: &Path) -> Result<(), String> {
    let dir = copy.parent().ok_or("the copy has no directory")?;
    match kind_of(dir).map_err(|e| format!("cannot look at {}: {}", dir.display(), why(&e)))? {
        Some(m) if m.is_dir() => Ok(()),
        Some(_) => Err(format!(
            "{} is a link or not a directory, which is not followed; remove it and run this again",
            dir.display()
        )),
        None => DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {}", dir.display(), why(&e))),
    }
}
