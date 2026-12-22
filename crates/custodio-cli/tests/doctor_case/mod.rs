//! The fixture of the `doctor_firefox` and `doctor_flatpak` tests: a fixture system, a `modutil` stub, and a run that
//! proves the tree (root and home: contents, modes, mtimes) is the same afterwards.

#![allow(dead_code)] // each test binary uses a part of it

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use super::fprint_fixture::{Fx, out};

pub const MODULE_REL: &str = "usr/lib/custodio/libcustodio_pkcs11.so";

/// The fixture system, with the installed module, and a directory outside it for the `modutil` stub and its record.
pub struct Case {
    pub fx: Fx,
    pub outside: tempfile::TempDir,
}

impl Case {
    pub fn new(p11_kit: bool) -> Self {
        let fx = Fx::new();
        fx.put(MODULE_REL, "the module, version 1");
        let outside = tempfile::tempdir().unwrap();
        let stub = outside.path().join("bin");
        fs::create_dir(&stub).unwrap();
        fs::create_dir(outside.path().join("tmp")).unwrap();
        let listing = if p11_kit { "  2. p11-kit-proxy\\n" } else { "" };
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> {}\ncase \"$*\" in *-list*) printf '{listing}';; esac\n",
            outside.path().join("record").display()
        );
        let file = stub.join("modutil");
        fs::write(&file, script).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        Self { fx, outside }
    }

    pub fn module(&self) -> PathBuf {
        self.fx.path(MODULE_REL)
    }

    /// A `profiles.ini` under the home naming `names`, each a directory with a `pkcs11.txt` of `entries` lines.
    pub fn root(&self, rel: &str, names: &[&str], entries: &str) -> PathBuf {
        let root = self.fx.home().join(rel);
        let mut ini = String::from("[General]\nVersion=2\n");
        for (i, n) in names.iter().enumerate() {
            fs::create_dir_all(root.join(n)).unwrap();
            fs::write(root.join(n).join("pkcs11.txt"), entries).unwrap();
            writeln!(ini, "[Profile{i}]\nName=n{i}\nIsRelative=1\nPath={n}\n").unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("profiles.ini"), ini).unwrap();
        root
    }

    pub fn entry(name: &str, library: &Path) -> String {
        format!("library={}\nname={name}\n\n", library.display())
    }

    /// Runs doctor as the person, on `bus`; checks the tree is the same afterwards and that `modutil` was run only
    /// in a scratch directory. Returns the output and what `modutil` was asked.
    pub fn run(&self, bus: &str) -> (Output, String, Vec<String>) {
        self.run_with(bus, true)
    }

    pub fn run_with(&self, bus: &str, home: bool) -> (Output, String, Vec<String>) {
        let before = (self.fx.tree(), self.fx.mtimes());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_custodio-cli"));
        cmd.arg("doctor")
            .env_clear()
            // Under cargo llvm-cov the instrumented binary writes its profile where this says.
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|v| ("LLVM_PROFILE_FILE", v)))
            .env("PATH", self.outside.path().join("bin"))
            .env("TMPDIR", self.outside.path().join("tmp"))
            .env("CUSTODIO_FIXTURE_ROOT", self.fx.root())
            .env("CUSTODIO_FIXTURE_EUID", "1000")
            .env("DBUS_SYSTEM_BUS_ADDRESS", bus)
            .stdin(Stdio::null());
        if home {
            cmd.env("HOME", self.fx.home());
        }
        let o = cmd.output().unwrap();
        assert_eq!(
            (self.fx.tree(), self.fx.mtimes()),
            before,
            "doctor changed the tree"
        );
        let record = fs::read_to_string(self.outside.path().join("record")).unwrap_or_default();
        let runs: Vec<String> = record.lines().map(str::to_owned).collect();
        for r in &runs {
            assert!(
                r.contains("custodio-nss-probe") && !r.contains(self.fx.root().to_str().unwrap()),
                "modutil ran on something but a scratch database: {r}"
            );
        }
        (o.clone(), out(&o), runs)
    }

    pub fn doctor(&self) -> (Output, String, Vec<String>) {
        self.run(&self.fx.no_bus())
    }
}
