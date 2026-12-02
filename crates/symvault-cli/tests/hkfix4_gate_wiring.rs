//! HK4-fix I3: the shipped CLI wiring for gate material, the seal verdict and
//! status/doctor labels. Every case runs the real binary with the isolation
//! pair (`CI=1`, `SYMVAULT_TEST_KEYRING=memory`), a disposable vault and no
//! real Keychain access.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

struct Sandbox {
    _root: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
}

impl Sandbox {
    fn new(config: &str) -> Self {
        let root = tempfile::tempdir().expect("temp root");
        let home = root.path().join("home");
        let vault = root.path().join("vault");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(vault.join("entries")).expect("vault");
        fs::write(vault.join("config.yaml"), config).expect("config");
        Self {
            _root: root,
            home,
            vault,
        }
    }

    fn cutover(&self) {
        fs::write(
            self.vault.join(".hk-migration.json"),
            r#"{"schema_version":3,"vault_kind":"main","state":"complete"}"#,
        )
        .expect("state record");
    }

    fn run(&self, args: &[&str]) -> Output {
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
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .current_dir(&self.home);
        command.output().expect("run symvault")
    }

    fn doctor(&self) -> Value {
        let output = self.run(&["doctor", "--only", "security.*", "--json", "--no-network"]);
        assert_eq!(output.status.code(), Some(0), "doctor failed");
        serde_json::from_slice(&output.stdout).expect("doctor JSON")
    }

    fn status(&self) -> Value {
        let output = self.run(&["access", "status", "--json"]);
        assert_eq!(output.status.code(), Some(0), "status failed");
        serde_json::from_slice(&output.stdout).expect("status JSON")
    }

    fn status_text(&self) -> String {
        let output = self.run(&["access", "status"]);
        assert_eq!(output.status.code(), Some(0), "status failed");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
}

fn row<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["results"]
        .as_array()
        .expect("results array")
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("no {id} row"))
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS seal semantics: Linux honours an unsealed off (D7)"
)]
fn before_cutover_an_unsealed_off_keeps_the_s4_label_and_policy() {
    let sandbox = Sandbox::new("security:\n  value_approval: off\n");
    let doctor = sandbox.doctor();
    assert_eq!(row(&doctor, "security.value_gate")["status"], "warn");
    assert_eq!(
        row(&doctor, "security.value_gate")["message"],
        "off (unauthenticated)"
    );
    assert_eq!(sandbox.status()["value_gate"], "off");
    assert!(
        sandbox
            .status_text()
            .contains("value_gate_label\toff (unauthenticated)")
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS seal semantics: Linux honours an unsealed off (D7)"
)]
fn after_cutover_a_missing_or_invalid_mac_fails_closed_but_keeps_the_label() {
    for config in [
        "security:\n  value_approval: off\n",
        "security:\n  value_approval: off\n  gate:\n    counter: 3\n    mac: \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
    ] {
        let sandbox = Sandbox::new(config);
        sandbox.cutover();
        let doctor = sandbox.doctor();
        // The label stays honest, but the effective JSON state is required.
        assert_eq!(
            row(&doctor, "security.value_gate")["message"],
            "off (unauthenticated)"
        );
        assert_eq!(
            row(&doctor, "security.value_approval")["message"],
            "required (the configured off state could not be authenticated)"
        );
        assert_eq!(sandbox.status()["value_gate"], "required");
        assert!(
            sandbox
                .status_text()
                .contains("value_gate_label\toff (unauthenticated)")
        );
    }
}

#[test]
fn after_cutover_a_required_config_is_unchanged() {
    let sandbox = Sandbox::new("security:\n  value_approval: required\n");
    sandbox.cutover();
    assert_eq!(sandbox.status()["value_gate"], "required");
    assert_eq!(
        row(&sandbox.doctor(), "security.value_gate")["message"],
        "required"
    );
}
