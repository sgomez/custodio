//! The Flatpak half of `custodio setup browsers refresh` (SPEC Design 3): the copy of the module in the Flathub
//! Firefox's directory is renewed when it exists. Nothing is created, and no link is followed on the way to it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::cert_text::escape;
use crate::register_flatpak::{APP_DIR, COPY_REL};
use crate::register_snap::{CopyState, Refresh, refresh_copy};

/// The copy's path under a home directory.
#[must_use]
pub fn copy_path(home: &Path) -> PathBuf {
    home.join(APP_DIR).join(COPY_REL)
}

/// Whether `dir` is a real directory: `Ok(None)` when it is missing, `Err` with the reason when it is a link,
/// something else, or cannot be looked at.
fn real_dir(dir: &Path) -> Result<Option<()>, String> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => Ok(Some(())),
        Ok(_) => Err(format!(
            "{} is a link or not a directory; nothing was written there",
            dir.display()
        )),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(format!(
            "cannot look at {}: {}",
            dir.display(),
            escape(&e.to_string())
        )),
    }
}

/// Whether the copy is there, going through the app directory and `custodio/` without following a link.
fn present(home: &Path) -> Result<bool, String> {
    let app = home.join(APP_DIR);
    let custodio = copy_path(home);
    let custodio = custodio.parent().unwrap_or(&app);
    for dir in [&app, custodio] {
        if real_dir(dir)?.is_none() {
            return Ok(false);
        }
    }
    match fs::symlink_metadata(copy_path(home)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot look at it: {}", escape(&e.to_string()))),
    }
}

/// Renew the Flatpak copy when there is one. `None`: there is none, and nothing was created or touched.
#[must_use]
pub fn refresh_flatpak(home: &Path, module: &Path) -> Option<Refresh> {
    match present(home) {
        Ok(false) => None,
        Err(why) => Some(Refresh::Failed(why)),
        Ok(true) if !module.exists() => Some(Refresh::NoModule(module.to_owned())),
        Ok(true) => Some(match refresh_copy(&copy_path(home), module) {
            Ok(CopyState::Refreshed | CopyState::Placed) => Refresh::Refreshed,
            Ok(CopyState::UpToDate) => Refresh::UpToDate,
            Ok(CopyState::Absent) => Refresh::NoCopy,
            Err(why) => Refresh::Failed(why),
        }),
    }
}
