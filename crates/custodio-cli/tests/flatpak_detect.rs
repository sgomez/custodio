//! Detection of the Flatpak Firefox from paths only (SPEC Design 1).

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use custodio_cli::flatpak_detect::firefox_installed;

const APP: &str = "app/org.mozilla.firefox";

/// Lays out `<root>/app/org.mozilla.firefox` with `current -> x86_64/<branch>` and an active
/// commit link.
fn install(root: &Path, branch: &str) {
    let app = root.join(APP);
    let commit = app.join("x86_64").join(branch).join("abc123");
    fs::create_dir_all(&commit).unwrap();
    symlink("abc123", app.join("x86_64").join(branch).join("active")).unwrap();
    symlink(format!("x86_64/{branch}"), app.join("current")).unwrap();
}

struct Env {
    home: tempfile::TempDir,
    system: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            system: tempfile::tempdir().unwrap(),
        }
    }
    fn user_root(&self) -> std::path::PathBuf {
        self.home.path().join(".local/share/flatpak")
    }
    fn installed(&self) -> bool {
        firefox_installed(self.home.path(), self.system.path())
    }
}

#[test]
fn neither() {
    assert!(!Env::new().installed());
}

#[test]
fn system_only() {
    let e = Env::new();
    install(e.system.path(), "stable");
    assert!(e.installed());
}

#[test]
fn user_only() {
    let e = Env::new();
    install(&e.user_root(), "stable");
    assert!(e.installed());
}

#[test]
fn both() {
    let e = Env::new();
    install(e.system.path(), "stable");
    install(&e.user_root(), "stable");
    assert!(e.installed());
}

#[test]
fn dangling_active() {
    let e = Env::new();
    for root in [e.system.path().to_path_buf(), e.user_root()] {
        let stable = root.join(APP).join("x86_64/stable");
        fs::create_dir_all(&stable).unwrap();
        symlink("gone", stable.join("active")).unwrap();
        symlink("x86_64/stable", root.join(APP).join("current")).unwrap();
    }
    assert!(!e.installed());
}

#[test]
fn active_is_a_regular_file() {
    let e = Env::new();
    let stable = e.system.path().join(APP).join("x86_64/stable");
    fs::create_dir_all(&stable).unwrap();
    fs::write(stable.join("active"), "x").unwrap();
    symlink("x86_64/stable", e.system.path().join(APP).join("current")).unwrap();
    assert!(!e.installed());
}

#[test]
fn other_branch_is_not_installed() {
    let e = Env::new();
    install(e.system.path(), "beta");
    assert!(!e.installed());
    install(&e.user_root(), "esr");
    assert!(!e.installed());
}

#[test]
fn current_that_is_a_directory_is_not_installed() {
    let e = Env::new();
    let current = e.system.path().join(APP).join("current");
    fs::create_dir_all(current.join("active")).unwrap();
    assert!(!e.installed());
}
