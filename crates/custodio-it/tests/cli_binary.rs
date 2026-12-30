//! The real `custodio` binary's `confirm` and `import --confirm=15s` against the service on a private
//! `dbus-daemon`: `main.rs` wires them to the policy method.

use custodio_client::OBJECT_PATH;

mod completions_rig;
mod list_rig;
use list_rig::{P256_P12, Rig, TestResult};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn the_binary_confirm_sets_the_policy_and_says_the_cost_first() -> TestResult {
    let rig = Rig::start(true)?;
    rig.import("ec", P256_P12)?;
    let imports = rig.calls(1).len();
    let out = completions_rig::run(&rig.bus.address, &["confirm", "ec", "15s"])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("Flatpak"),
        "{}",
        text(&out.stdout)
    );
    let seen = rig.calls(imports + 1);
    let set: Vec<_> = seen[imports..]
        .iter()
        .filter(|c| c.3 == "SetKeyPolicy")
        .map(|c| (c.1.as_str(), c.4.as_str()))
        .collect();
    assert_eq!(set, [(OBJECT_PATH, "(ss)")]);
    assert_eq!(rows_of(&rig)[0][3], "15s");
    let out = completions_rig::run(&rig.bus.address, &["confirm", "ec", "always"])?;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!text(&out.stdout).contains("Flatpak"));
    assert_eq!(rows_of(&rig)[0][3], "always");
    Ok(())
}

fn rows_of(rig: &Rig) -> Vec<Vec<String>> {
    list_rig::rows(&rig.list().stdout)
}

#[test]
fn the_binary_confirm_denied_leaves_the_key_as_it_was() -> TestResult {
    let rig = Rig::start(true)?;
    rig.import("ec", P256_P12)?;
    rig.polkit.deny("change-policy");
    let out = completions_rig::run(&rig.bus.address, &["confirm", "ec", "15s"])?;
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains("was not changed"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(rows_of(&rig)[0][3], "always");
    Ok(())
}

fn fixture_path() -> String {
    format!("{}/tests/fixtures/p256.p12", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_binary_import_confirm_imports_then_sets_the_policy() -> TestResult {
    let rig = Rig::start(true)?;
    let (status, shown) = completions_rig::run_typing(
        &rig.bus.address,
        &["import", "--confirm=15s", "--id", "ec", &fixture_path()],
        list_rig::PASSWORD,
    )?;
    assert_eq!(status, 0, "{shown}");
    let seen = rig.calls(2);
    let members: Vec<_> = seen
        .iter()
        .map(|c| c.3.as_str())
        .filter(|m| ["ImportP12", "SetKeyPolicy"].contains(m))
        .collect();
    assert_eq!(members, ["ImportP12", "SetKeyPolicy"], "{shown}");
    assert_eq!(rows_of(&rig)[0][3], "15s");
    Ok(())
}

#[test]
fn the_binary_import_confirm_denied_second_dialog_keeps_the_key_as_always() -> TestResult {
    let rig = Rig::start(true)?;
    rig.polkit.deny("change-policy");
    let (status, shown) = completions_rig::run_typing(
        &rig.bus.address,
        &["import", "--confirm=15s", "--id", "ec", &fixture_path()],
        list_rig::PASSWORD,
    )?;
    assert_eq!(status, 1, "{shown}");
    assert!(shown.contains("custodio confirm ec 15s"), "{shown}");
    assert_eq!(rows_of(&rig)[0][3], "always");
    Ok(())
}
