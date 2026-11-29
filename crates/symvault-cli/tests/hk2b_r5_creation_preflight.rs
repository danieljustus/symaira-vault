//! R4-I1: `init`, `setup` and `restore` must reach the shared preflight through
//! the real `main` dispatch. The round-4 helper-only test passed while the
//! command-level exemption bypassed `preflight_exempt` entirely. These tests
//! spawn the debug binary with the in-memory preflight backend, so no login
//! keychain, helper, launchd or ~/.symvault is involved.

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
    fn new(state: &str, extra: &str) -> Self {
        let root = tempfile::tempdir().expect("temp root");
        let home = root.path().join("home");
        let vault = root.path().join("vault");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(home.join("tmp")).expect("tmp");
        fs::create_dir_all(vault.join("entries")).expect("vault");
        fs::write(
            vault.join(".hk-migration.json"),
            format!(
                "{{\"schema_version\":3,\"vault_kind\":\"main\",\"state\":\"{state}\"{extra}}}"
            ),
        )
        .expect("state");
        Self {
            _root: root,
            home,
            vault,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with_explicit_vault(None, args)
    }

    /// M2: the root `--vault` can point at a different vault than the
    /// positional `init <dir>` argument; both must be distinguishable.
    fn run_with_explicit_vault(&self, explicit: Option<&std::path::Path>, args: &[&str]) -> Output {
        let mut command = Command::new(binary());
        command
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
            .env("SYMVAULT_PASSPHRASE", "a-long-synthetic-passphrase")
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .arg("--vault")
            .arg(explicit.unwrap_or(&self.vault))
            .args(args)
            .current_dir(&self.home);
        command.output().expect("run symvault")
    }
}

fn creation_commands() -> [Vec<&'static str>; 3] {
    [
        vec!["init"],
        vec!["setup"],
        vec!["restore", "/tmp/hk2b-r5-nonexistent.tar.gz"],
    ]
}

fn assert_preflight_refusal(output: &Output, code: &str, exit: i32, args: &[&str]) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{args:?}: {stderr}\n{stdout}"
    );
    assert!(
        stderr.contains(code),
        "{args:?}: expected {code}, got {stderr}\n{stdout}"
    );
}

#[test]
fn creation_commands_refuse_a_prepared_vault_through_main() {
    let sandbox = Sandbox::new("prepared", "");
    for args in creation_commands() {
        assert_preflight_refusal(
            &sandbox.run(&args),
            "hardening_migration_required",
            5,
            &args,
        );
    }
}

#[test]
fn creation_commands_refuse_a_rotation_held_vault_through_main() {
    let sandbox = Sandbox::new("complete", "");
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(sandbox.vault.join(".rotation.lock"))
        .expect("rotation lock");
    rustix::fs::flock(held.as_fd(), FlockOperation::LockExclusive).expect("hold lock");
    for args in creation_commands() {
        assert_preflight_refusal(&sandbox.run(&args), "rotation_in_progress", 5, &args);
    }
    drop(held);
}

#[test]
fn init_positional_dir_preflight_uses_the_positional_target() {
    // M2: `--vault` points at a fresh default vault while `init <dir>` targets
    // a prepared one. Preflighting the resolved default would let it through.
    let target = Sandbox::new("prepared", "");
    let default_root = tempfile::tempdir().expect("default root");
    let default_vault = default_root.path().join("default-vault");
    fs::create_dir_all(&default_vault).expect("fresh default vault");
    let positional = target.vault.to_str().expect("positional path").to_owned();
    let args = ["init", positional.as_str()];
    assert_preflight_refusal(
        &target.run_with_explicit_vault(Some(&default_vault), &args),
        "hardening_migration_required",
        5,
        &args,
    );
}

#[test]
fn creation_commands_refuse_incomplete_migration_states() {
    for state in ["written", "verified"] {
        let sandbox = Sandbox::new(state, "");
        for args in creation_commands() {
            assert_preflight_refusal(
                &sandbox.run(&args),
                "hardening_migration_required",
                5,
                &args,
            );
        }
    }
}

#[test]
fn creation_commands_refuse_an_in_progress_rotation_marker() {
    let sandbox = Sandbox::new(
        "complete",
        ",\"rotation\":{\"state\":\"in_progress\",\"phase\":\"P4\"}",
    );
    // The record alone is recoverable; an owned rotation lock is the state in
    // which no creation command may proceed (same class as R4-I1's test).
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(sandbox.vault.join(".rotation.lock"))
        .expect("rotation lock");
    rustix::fs::flock(held.as_fd(), FlockOperation::LockExclusive).expect("hold lock");
    for args in creation_commands() {
        assert_preflight_refusal(&sandbox.run(&args), "rotation_in_progress", 5, &args);
    }
    drop(held);
}

#[test]
fn init_refuses_a_complete_vault_after_the_preflight_allows_it() {
    // A `complete` record has no preflight refusal; the creation guard is the
    // backstop and must report a non-success exit with no vault overwrite.
    let sandbox = Sandbox::new("complete", "");
    fs::write(
        sandbox.vault.join("config.yaml"),
        b"vault:\n    format_version: 2\n",
    )
    .expect("config");
    let args = ["init"];
    let output = sandbox.run(&args);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("vault already initialized at"),
        "{args:?}: {stderr}"
    );
}
