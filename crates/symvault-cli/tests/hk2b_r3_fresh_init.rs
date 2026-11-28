//! I-3: a fresh install can create a vault; help/completion/version never need
//! a migration decision. The preflight exemption is explicit and checks the
//! target vault's state record.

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
    fn new(state: Option<&str>) -> Self {
        let root = tempfile::tempdir().expect("temp root");
        let home = root.path().join("home");
        let vault = root.path().join("vault");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(home.join("tmp")).expect("tmp");
        fs::create_dir_all(&vault).expect("vault");
        if let Some(state) = state {
            fs::write(
                vault.join(".hk-migration.json"),
                format!("{{\"schema_version\":3,\"vault_kind\":\"main\",\"state\":\"{state}\"}}"),
            )
            .expect("state");
        }
        Self {
            _root: root,
            home,
            vault,
        }
    }

    fn run(&self, args: &[&str], init: bool) -> Output {
        let mut command = Command::new(binary());
        command
            .env_clear()
            .env(
                "PATH",
                format!(
                    "{}:/usr/bin:/bin",
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("TMPDIR", self.home.join("tmp"))
            .env("NO_COLOR", "1")
            .env("LC_ALL", "C")
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("SYMVAULT_HK2B_PREFLIGHT", "memory");
        if init {
            command
                .env("SYMVAULT_PASSPHRASE", "a-long-fresh-passphrase")
                .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1");
        }
        command
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .current_dir(&self.home)
            .output()
            .expect("run symvault")
    }
}

#[test]
fn a_fresh_vault_can_be_initialized_with_the_preflight_enforced() {
    let sandbox = Sandbox::new(None);
    let output = sandbox.run(&["init"], true);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stderr}\n{stdout}");
    assert!(sandbox.vault.join("config.yaml").is_file());
    assert!(sandbox.vault.join("identity.age").is_file());
}

#[test]
fn help_completion_and_version_are_exempt_on_an_unmigrated_vault() {
    let sandbox = Sandbox::new(Some("prepared"));
    for args in [vec!["--help"], vec!["version"], vec!["completion", "bash"]] {
        let output = sandbox.run(&args, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        assert!(
            !stderr.contains("hardening_migration_required"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn init_is_not_exempt_when_the_target_already_has_a_state_record() {
    let sandbox = Sandbox::new(Some("complete"));
    let output = sandbox.run(&["init"], true);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Vault initialized"),
        "an existing state record must not be bypassed: {stderr}"
    );
}
