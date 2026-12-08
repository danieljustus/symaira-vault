#![cfg(target_os = "macos")]
//! Issue #1690: `symvault lock` must not report success when the helper could
//! not end its session. A cached identity in the helper would otherwise outlive
//! the lock with no signal to the user or to a script.
//!
//! Process tests over the shipped binary and the debug helper seam
//! (`SYMVAULT_HK2B_SESSION`, compiled out of a release build): `memory` answers
//! `lock` like the signed helper, `unreachable` behaves like a registered but
//! unloaded helper, whose every operation fails closed.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const PASSPHRASE: &str = "synthetic-issue-1690-passphrase";

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
}

impl Sandbox {
    /// A hardened main vault whose state record says `complete` with no
    /// rotation in progress, so `lock` takes the helper branch.
    fn hardened() -> Self {
        let guard = tempfile::Builder::new()
            .prefix("symvault-1690-")
            .tempdir()
            .expect("sandbox");
        let home = guard.path().join("home");
        fs::create_dir_all(home.join("tmp")).expect("home");
        let vault = guard.path().join("vault");
        let sandbox = Self {
            _guard: guard,
            home,
            vault,
        };
        let init = sandbox
            .command("memory")
            .arg("--vault")
            .arg(&sandbox.vault)
            .args(["init", "--auth", "passphrase"])
            .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .output()
            .expect("init");
        assert!(
            init.status.success(),
            "init: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        fs::write(
            sandbox.vault.join(".hk-migration.json"),
            r#"{"schema_version":3,"vault_kind":"main","state":"complete","passphrase_presence":"migrated","presence_slots":1,"active_slot":1}"#,
        )
        .expect("state record");
        sandbox
    }

    fn command(&self, session: &str) -> Command {
        let mut command = Command::new(binary());
        command
            .current_dir(&self.home)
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
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("SYMVAULT_HK2B_SESSION", session)
            .stdin(Stdio::null());
        command
    }

    fn lock(&self, session: &str) -> Output {
        self.command(session)
            .arg("--vault")
            .arg(&self.vault)
            .arg("lock")
            .output()
            .expect("run symvault lock")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_failed_helper_lock_fails_the_command_instead_of_claiming_a_locked_vault() {
    let sandbox = Sandbox::hardened();
    let output = sandbox.lock("unreachable");
    let text = stderr(&output);
    assert!(
        !output.status.success(),
        "a helper that could not end its session must not look like success: {text}"
    );
    assert!(
        text.contains("cannot end the helper session"),
        "the failure names the session that outlived the lock: {text}"
    );
    assert!(
        !text.contains("Vault locked"),
        "the command must not claim the vault is locked: {text}"
    );
}

#[test]
fn a_reachable_helper_keeps_the_lock_output_unchanged() {
    let sandbox = Sandbox::hardened();
    let output = sandbox.lock("memory");
    assert!(
        output.status.success(),
        "lock with a reachable helper: {}",
        stderr(&output)
    );
    assert_eq!(stderr(&output), "Vault locked\n");
}
