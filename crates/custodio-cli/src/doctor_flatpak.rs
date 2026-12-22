//! The Flatpak Firefox in check 4 of `custodio doctor` (F220): what is observed about its profiles, read-only, and the
//! pure decision over those facts. Nothing is written and neither `flatpak` nor `modutil` is run.

use std::path::Path;

use crate::browser_files::local_address;
use crate::cert_text::escape;
use crate::doctor_decide::State;
use crate::doctor_later::{Copy, Entry, ProfileFact};
use crate::flatpak_detect::firefox_installed;
use crate::flatpak_override as ov;
use crate::register_flatpak::{
    APP_DIR, COPY_REL, FLATPAK_NAME, OVERRIDE_REL, profiles, read_plain,
};
use crate::register_native::Outcome;
use crate::report::tilde;

/// Where the system installation keeps the app's overrides, under its root.
const SYSTEM_OVERRIDE_REL: &str = "overrides/org.mozilla.firefox";

pub const FIX: &str = "custodio setup browsers enable, then restart the Flatpak Firefox";
const AGAIN: &str = "fix what is named, then run 'custodio doctor' again";

/// What one override file says about the Custodio bus name: `Ok(None)` for a missing file or a file without the key,
/// `Err` with the reason when it cannot be read or parsed.
pub type Override = Result<Option<String>, String>;

/// What is observed about one Flatpak profile besides its `pkcs11.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flatpak {
    /// The copy of the module in the app's directory, against the installed module.
    pub copy: Copy,
    pub user: Override,
    pub system: Override,
}

/// The state of one Flatpak profile, what it says and what to do. `entry` is the reading of its `pkcs11.txt` against
/// the copy's path.
#[must_use]
pub fn state(entry: &Entry, f: &Flatpak) -> (State, String, Option<&'static str>) {
    let mut could_not: Vec<String> = Vec::new();
    let mut causes: Vec<&str> = Vec::new();
    match &f.copy {
        Copy::CouldNot(why) => could_not.push(format!(
            "cannot read the copy of the module: {}",
            escape(why)
        )),
        Copy::Missing => causes.push("the copy of the module is missing"),
        Copy::Stale => causes.push("the copy of the module is old"),
        Copy::UpToDate => {}
    }
    match entry {
        Entry::CouldNot(why) => could_not.push(escape(why)),
        Entry::Present(_) => {}
        Entry::Stale => causes.push("registered at a path that is gone"),
        Entry::Missing | Entry::PresentElsewhere(_) | Entry::P11Kit => {
            causes.push("not registered");
        }
    }
    match (&f.user, &f.system) {
        (Err(why), _) | (Ok(None), Err(why)) => {
            could_not.push(format!(
                "cannot read the override of the app: {}",
                escape(why)
            ));
        }
        (Ok(Some(v)), _) | (Ok(None), Ok(Some(v))) if v == ov::TALK => {}
        _ => causes.push("the app has no permission to talk to Custodio"),
    }
    if !could_not.is_empty() {
        return (State::CouldNotCheck, could_not.join("; "), Some(AGAIN));
    }
    if causes.is_empty() {
        return (State::Ok, String::new(), None);
    }
    (State::NotOk, causes.join("; "), Some(FIX))
}

/// `Entry::Present` only when it is the copy's own entry: another path is not what the sandbox loads.
fn entry_of_copy(profile: &crate::register_discover::Profile, copy: &Path) -> Entry {
    crate::doctor_cmd::entry_of(profile, copy)
}

fn read_override(file: &Path) -> Override {
    match read_plain(file, ov::MAX_FILE_LEN) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => ov::parse(&bytes).map_err(|e| format!("{}: {e}", file.display())),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

/// The Flatpak profiles of the person at `home`, empty when the app is not installed.
#[must_use]
pub fn observe(home: &Path, system_root: &Path, installed: &Path) -> Vec<ProfileFact> {
    if !firefox_installed(home, system_root) {
        return Vec::new();
    }
    let app = home.join(APP_DIR);
    let copy = app.join(COPY_REL);
    let (found, lines) = profiles(&app, local_address());
    // A `profiles.ini` that cannot be read or parsed is not "no profile": it is a check that could not be made.
    let broken: Vec<(String, String)> = lines
        .into_iter()
        .filter_map(|l| match l.outcome {
            Outcome::Note(State::NotOk, text) => Some((tilde(&l.path, Some(home)), text)),
            _ => None,
        })
        .collect();
    if found.is_empty() && broken.is_empty() {
        return Vec::new();
    }
    let user = read_override(&home.join(OVERRIDE_REL));
    let system = read_override(&system_root.join(SYSTEM_OVERRIDE_REL));
    let copy_state = crate::doctor_cmd::copy_state(&copy, installed);
    let unreadable = broken.into_iter().map(|(path, text)| ProfileFact {
        browser: FLATPAK_NAME,
        path,
        copy: None,
        entry: Entry::CouldNot(text),
        flatpak: Some(Flatpak {
            copy: copy_state.clone(),
            user: user.clone(),
            system: system.clone(),
        }),
    });
    found
        .iter()
        .map(|p| ProfileFact {
            browser: FLATPAK_NAME,
            path: tilde(&p.path, Some(home)),
            copy: None,
            entry: entry_of_copy(p, &copy),
            flatpak: Some(Flatpak {
                copy: copy_state.clone(),
                user: user.clone(),
                system: system.clone(),
            }),
        })
        .chain(unreadable)
        .collect()
}
