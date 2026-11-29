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
            .env("SYMVAULT_PASSPHRASE", "a-long-synthetic-passphrase")
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .current_dir(&self.home)
            .output()
            .expect("run symvault")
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
