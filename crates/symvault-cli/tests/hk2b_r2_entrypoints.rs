//! Decision A: the shipped CLI runs the shared preflight before opening a
//! store. Debug fixture replays keep the defined no-op unless the test opts in
//! with `SYMVAULT_HK2B_PREFLIGHT=memory` (never the real keychain).

#![cfg(target_os = "macos")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

struct Sandbox {
    _root: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
}

impl Sandbox {
    fn new(state: &str) -> Self {
        let root = tempfile::tempdir().expect("temp root");
        let home = root.path().join("home");
        let vault = root.path().join("vault");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(vault.join("entries")).expect("vault");
        fs::write(
            vault.join("config.yaml"),
            "security:\n  value_approval: required\n",
        )
        .expect("config");
        fs::write(
            vault.join(".hk-migration.json"),
            format!("{{\"schema_version\":3,\"vault_kind\":\"main\",\"state\":\"{state}\"}}"),
        )
        .expect("state");
        Self {
            _root: root,
            home,
            vault,
        }
    }

    fn run(&self, enforce: bool) -> Output {
        let mut command = Command::new(binary());
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("TMPDIR", self.home.join("tmp"))
            .env("NO_COLOR", "1")
            .env("LC_ALL", "C")
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory");
        if enforce {
            command.env("SYMVAULT_HK2B_PREFLIGHT", "memory");
        }
        command
            .arg("--vault")
            .arg(&self.vault)
            .args(["get", "fixture/item"])
            .current_dir(&self.home);
        command.output().expect("run symvault")
    }
}

#[test]
fn a_product_command_is_refused_before_the_store_opens() {
    let sandbox = Sandbox::new("prepared");
    let enforced = sandbox.run(true);
    let stderr = String::from_utf8_lossy(&enforced.stderr);
    assert_eq!(enforced.status.code(), Some(5), "stderr: {stderr}");
    assert!(stderr.contains("hardening_migration_required"), "{stderr}");
}

#[test]
fn a_fixture_replay_keeps_the_defined_no_op() {
    let sandbox = Sandbox::new("prepared");
    let plain = sandbox.run(false);
    let stderr = String::from_utf8_lossy(&plain.stderr);
    assert_ne!(plain.status.code(), Some(5), "stderr: {stderr}");
    assert!(!stderr.contains("hardening_migration_required"), "{stderr}");
}

#[test]
fn a_completed_vault_passes_the_preflight() {
    let sandbox = Sandbox::new("complete");
    let enforced = sandbox.run(true);
    let stderr = String::from_utf8_lossy(&enforced.stderr);
    assert!(!stderr.contains("hardening_migration_required"), "{stderr}");
}
