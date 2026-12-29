//! The Flatpak half of `custodio setup browsers disable` (SPEC Design 2): what `enable` changed for the Flathub
//! Firefox is put back, and nothing else is touched.
//!
//! Decisions (the same ones `doctor` reports):
//! - A profile a browser holds is not edited; the copy then stays, as the snap's does, because that profile still
//!   lists it. The override and the record are handled anyway.
//! - A malformed, over-limit or linked override is left as it is, with an error line; the record is kept.
//! - Without a readable record nothing is removed from the override, and a line says so when the key is there.
//! - Nothing is created: a missing file, directory or record stays missing.

use std::net::Ipv4Addr;
use std::path::Path;

use crate::cert_text::escape;
use crate::flatpak_override::{self as ov, Edit, RemoveOutcome};
use crate::flatpak_record;
use crate::register_flatpak::{
    APP_DIR, COPY_REL, FLATPAK_NAME, FlatpakEnv, OVERRIDE_REL, is_real_dir, kind_of, note,
    profiles, read_override, why, write_override,
};
use crate::register_native::{Line, Options, Outcome, handle, program_exists};
use crate::register_snap::remove_copy;
use crate::report::{State, tilde};

/// Put back what `enable` changed. Lines only for what exists or was done; none when nothing of ours is there.
#[must_use]
pub fn disable(home: &Path, local: Ipv4Addr, flatpak: &FlatpakEnv, options: &Options) -> Vec<Line> {
    let app = home.join(APP_DIR);
    let state = flatpak_record::state_dir(flatpak.xdg_state_home.as_deref(), home);
    let (profiles, mut lines) = profiles(&app, local);
    let copy = app.join(COPY_REL);
    // A link or special file at the copy path is not ours and `modutil` would open it: it goes first, never followed.
    let mut planted = planted_copy(&copy);
    lines.append(&mut planted);
    if !profiles.is_empty() && !program_exists(&options.modutil) {
        lines.push(note(
            State::NotOk,
            &app,
            format!(
                "{} was not found; install NSS's tools (libnss3-tools or nss-tools) and run this again",
                escape(&options.modutil.to_string_lossy())
            ),
        ));
    } else {
        for p in &profiles {
            lines.push(Line {
                browser: FLATPAK_NAME,
                path: p.path.clone(),
                outcome: handle(p, options, &copy, None),
            });
        }
    }
    let held = lines.iter().any(|l| l.outcome.is_fixable_skip());
    lines.extend(copy_lines(&copy, held));
    lines.extend(override_lines(home, &state));
    lines
}

fn planted_copy(copy: &Path) -> Vec<Line> {
    let planted = std::fs::symlink_metadata(copy).is_ok_and(|m| !m.is_dir() && !m.is_file());
    if !planted {
        return Vec::new();
    }
    copy_lines(copy, false)
}

fn copy_lines(copy: &Path, keep: bool) -> Vec<Line> {
    let line = |outcome| {
        vec![Line {
            browser: FLATPAK_NAME,
            path: copy.to_owned(),
            outcome,
        }]
    };
    let Some(dir) = copy.parent() else {
        return Vec::new();
    };
    match kind_of(dir) {
        Ok(None) => return Vec::new(),
        Ok(Some(m)) if m.is_dir() => {}
        Ok(Some(_)) => {
            return line(Outcome::CopyFailed(format!(
                "{} is a link or not a directory, which is not followed; remove it yourself",
                dir.display()
            )));
        }
        Err(e) => {
            return line(Outcome::CopyFailed(format!(
                "cannot look at {}: {}",
                dir.display(),
                why(&e)
            )));
        }
    }
    if keep {
        return if kind_of(copy).is_ok_and(|m| m.is_some()) {
            line(Outcome::CopyKept)
        } else {
            Vec::new()
        };
    }
    let lines = match remove_copy(copy) {
        Ok(true) => line(Outcome::CopyRemoved),
        Ok(false) => Vec::new(),
        Err(text) => line(Outcome::CopyFailed(text)),
    };
    // Only an empty directory goes: `remove_dir` fails on anything else.
    if is_real_dir(dir) {
        let _ = std::fs::remove_dir(dir);
    }
    lines
}

fn override_lines(home: &Path, state: &Path) -> Vec<Line> {
    let file = home.join(OVERRIDE_REL);
    let shown = escape(&tilde(&file, Some(home)));
    let line = |s, text: String| vec![note(s, &file, format!("override {shown}: {text}"))];
    let bytes = match read_override(&file) {
        Ok(b) => b,
        Err(text) => return line(State::NotOk, format!("{text}; the record is kept")),
    };
    let record = flatpak_record::read(state);
    let mut lines = Vec::new();
    if let Some(bytes) = bytes {
        let removal = match ov::remove(&bytes, record) {
            Ok(r) => r,
            Err(e) => {
                return line(
                    State::NotOk,
                    format!("{e}; left as it is, the record is kept"),
                );
            }
        };
        match removal.outcome {
            RemoveOutcome::NoRecord => {
                if matches!(ov::parse(&bytes), Ok(Some(_))) {
                    lines = line(
                        State::Warn,
                        format!(
                            "{} stays: there is no record of Custodio having added it, nothing was removed from the override",
                            ov::KEY
                        ),
                    );
                }
            }
            RemoveOutcome::NotAdded => {
                lines = line(State::Ok, format!("{} was yours before, kept", ov::KEY));
            }
            RemoveOutcome::KeyAbsent => {
                lines = line(
                    State::Ok,
                    format!("{} is not in it any more, nothing to remove", ov::KEY),
                );
            }
            RemoveOutcome::ChangedByPerson(v) => {
                lines = line(
                    State::Warn,
                    format!("{} is \"{}\" now, your value was kept", ov::KEY, escape(&v)),
                );
            }
            RemoveOutcome::Removed { .. } => {
                let done = match removal.edit {
                    Edit::DeleteFile => std::fs::remove_file(&file)
                        .map_err(|e| format!("cannot delete it: {}", why(&e))),
                    Edit::Write(b) => write_override(&file, &b),
                };
                if let Err(text) = done {
                    return line(State::NotOk, format!("{text}; the record is kept"));
                }
                lines = vec![Line {
                    browser: FLATPAK_NAME,
                    path: file.clone(),
                    outcome: Outcome::Done(format!(
                        "override {shown}: removed {} for Custodio",
                        ov::KEY
                    )),
                }];
            }
        }
    }
    if let Err(e) = flatpak_record::delete(state) {
        lines.extend(line(
            State::NotOk,
            format!(
                "cannot delete the record in {}: {}",
                escape(&state.display().to_string()),
                why(&e)
            ),
        ));
    }
    lines
}
