//! Is the Flatpak Firefox (`org.mozilla.firefox`, branch `stable`) installed?
//!
//! SPEC Design 1. This only looks at paths: it takes no command and never runs `flatpak`.

use std::fs;
use std::path::Path;

/// The system installation root of Flatpak.
pub const SYSTEM_ROOT: &str = "/var/lib/flatpak";

const APP_ID: &str = "org.mozilla.firefox";
const BRANCH: &str = "stable";

/// True when the system installation (`system_root`) or the user installation under `home`
/// (`<home>/.local/share/flatpak`) has the app.
#[must_use]
pub fn firefox_installed(home: &Path, system_root: &Path) -> bool {
    installed_in(system_root) || installed_in(&home.join(".local/share/flatpak"))
}

/// `<root>/app/org.mozilla.firefox/current` is a link to `<arch>/stable` and its `active`
/// (a link to the deployed commit) resolves to a directory. A dangling `active`, a file at
/// `active` or another branch are "not installed" (the conservative reading).
fn installed_in(root: &Path) -> bool {
    let app = root.join("app").join(APP_ID);
    let current = app.join("current");
    let Ok(target) = fs::read_link(&current) else {
        return false;
    };
    if target.file_name().is_none_or(|n| n != BRANCH) {
        return false;
    }
    fs::metadata(current.join("active")).is_ok_and(|m| m.is_dir())
}
