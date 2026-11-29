//! I-1: `__complete` must not load the legacy session or list entries before
//! the shared preflight.

#![cfg(target_os = "macos")]

use std::fs;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::{Command, Output};

use rustix::fd::AsFd;
use rustix::fs::FlockOperation;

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

    fn run(&self) -> Output {
        Command::new(binary())
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("TMPDIR", self.home.join("tmp"))
            .env("NO_COLOR", "1")
            .env("LC_ALL", "C")
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("SYMVAULT_HK2B_PREFLIGHT", "memory")
            .args(["--vault"])
            .arg(&self.vault)
            .args(["__complete", "get", "fi"])
            .current_dir(&self.home)
            .output()
            .expect("run symvault")
    }
}

#[test]
fn completion_is_refused_before_entries_are_listed_pre_cutover() {
    let sandbox = Sandbox::new("prepared");
    let output = sandbox.run();
    assert_eq!(
        output.status.code(),
        Some(5),
        "{:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "no candidates on refusal");
}

#[test]
fn completion_is_refused_while_a_rotation_owns_the_vault() {
    let sandbox = Sandbox::new("complete");
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(sandbox.vault.join(".rotation.lock"))
        .expect("rotation lock");
    rustix::fs::flock(held.as_fd(), FlockOperation::LockExclusive).expect("hold lock");
    let output = sandbox.run();
    assert_eq!(
        output.status.code(),
        Some(5),
        "{:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "no candidates on refusal");
    drop(held);
}

#[test]
fn completion_still_works_on_a_completed_vault() {
    let sandbox = Sandbox::new("complete");
    let output = sandbox.run();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn static_profile_completion_is_not_blocked_by_the_vault_decision() {
    // N-M10: only entry lookups read the vault. A static profile flag list is
    // still offered on a pre-cutover vault.
    let sandbox = Sandbox::new("prepared");
    let output = Command::new(binary())
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", &sandbox.home)
        .env("XDG_CONFIG_HOME", sandbox.home.join("config"))
        .env("XDG_DATA_HOME", sandbox.home.join("data"))
        .env("TMPDIR", sandbox.home.join("tmp"))
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C")
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("SYMVAULT_HK2B_PREFLIGHT", "memory")
        .arg("--vault")
        .arg(&sandbox.vault)
        .args(["__complete", "--profile", ""])
        .current_dir(&sandbox.home)
        .output()
        .expect("run symvault");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "static completion: {stderr}");
    assert!(
        !stderr.contains("hardening_migration_required"),
        "static completion was refused: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(':') && !stdout.contains("hardening_migration_required"),
        "expected a completion directive, got: {stdout}"
    );
    // Positive control: a dynamic entry lookup on this same vault IS refused.
    assert_eq!(
        sandbox.run().status.code(),
        Some(5),
        "entry lookup was not preflighted"
    );
}
