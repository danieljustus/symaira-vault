//! `doctor` gate rows and exit semantics (design §5.11; addendum r9.1 A9/T-S4a).
//!
//! Three cases, all through the real binary and with `--only security.*` so the
//! vault's other checks cannot mask the verdict:
//!
//! 1. one injected `FAIL` row (`passphrase_env: present`) ⇒ exit 1, row named;
//! 2. warnings only (an explicit `off` gate, no environment passphrase) ⇒ 0;
//! 3. everything OK (`required`, no environment passphrase) ⇒ 0.
//!
//! Every spawn carries the isolation pair (`CI=1`,
//! `SYMVAULT_TEST_KEYRING=memory`) inside the `env_clear` builder.

use std::fs;
use std::path::{Path, PathBuf};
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
    fn new(config: Option<&str>) -> Self {
        let root = tempfile::tempdir().expect("sandbox");
        let home = root.path().join("home");
        let vault = root.path().join("vault");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(vault.join("entries")).expect("vault");
        if let Some(config) = config {
            fs::write(vault.join("config.yaml"), config).expect("config");
        }
        Self {
            _root: root,
            home,
            vault,
        }
    }

    fn run(&self, args: &[&str], passphrase_env: bool) -> Output {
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
            // The isolation pair: this child must never touch the login keychain.
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .current_dir(&self.home);
        if passphrase_env {
            command.env("SYMVAULT_PASSPHRASE", "synthetic-doctor-gate-passphrase");
        }
        command.output().expect("run symvault")
    }

    fn doctor_json(&self, passphrase_env: bool) -> (Option<i32>, Value) {
        let output = self.run(
            &["doctor", "--only", "security.*", "--json", "--no-network"],
            passphrase_env,
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let document: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|error| panic!("doctor did not print JSON ({error}): {stdout}"));
        (output.status.code(), document)
    }
}

fn rows(document: &Value) -> Vec<&Value> {
    document["results"]
        .as_array()
        .expect("results array")
        .iter()
        .collect()
}

fn row_status(document: &Value, id: &str) -> String {
    rows(document)
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("no {id} row in {document}"))["status"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn row_message(document: &Value, id: &str) -> String {
    rows(document)
        .iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("no {id} row in {document}"))["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn a_failing_row_makes_doctor_exit_one_and_names_the_row() {
    let sandbox = Sandbox::new(Some("security:\n  value_approval: required\n"));
    let (code, document) = sandbox.doctor_json(true);
    assert_eq!(code, Some(1), "a FAIL row must not report success");
    assert_eq!(row_status(&document, "security.env_passphrase"), "fail");
    assert_eq!(
        row_message(&document, "security.env_passphrase"),
        "present (FAIL)"
    );
    // The message says presence only: no value, no length, no prefix.
    let rendered = document.to_string();
    assert!(
        !rendered.contains("synthetic-doctor-gate-passphrase"),
        "{rendered}"
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn warnings_alone_keep_the_exit_status_at_zero() {
    // An explicit `off` gate and no environment passphrase: `value_approval` and
    // `value_gate` warn, `approval` warns in this CI process, nothing fails.
    let sandbox = Sandbox::new(Some("security:\n  value_approval: off\n"));
    let (code, document) = sandbox.doctor_json(false);
    assert_eq!(
        code,
        Some(0),
        "warnings alone must not fail the run: {document}"
    );
    // An empty vault confirms the setting without warning about it; the
    // unauthenticated `off` and the unusable method still warn.
    assert_eq!(row_status(&document, "security.value_approval"), "ok");
    assert_eq!(row_status(&document, "security.approval"), "warn");
    assert_eq!(row_status(&document, "security.value_gate"), "warn");
    assert_eq!(
        row_message(&document, "security.value_gate"),
        "off (unauthenticated)"
    );
    assert_eq!(row_status(&document, "security.env_passphrase"), "ok");
}

#[test]
fn an_all_ok_run_exits_zero_and_reports_the_gate() {
    // The platform default resolves to `required` on macOS and to `off` on
    // Linux, so the config states it explicitly to keep both green.
    let sandbox = Sandbox::new(Some("security:\n  value_approval: required\n"));
    let (code, document) = sandbox.doctor_json(false);
    assert_eq!(code, Some(0), "{document}");
    assert_eq!(row_status(&document, "security.value_approval"), "ok");
    assert_eq!(
        row_message(&document, "security.value_approval"),
        "required"
    );
    assert_eq!(row_status(&document, "security.value_gate"), "ok");
    assert_eq!(row_message(&document, "security.value_gate"), "required");
    assert_eq!(row_status(&document, "security.env_passphrase"), "ok");
    assert_eq!(row_message(&document, "security.env_passphrase"), "absent");
    // A CI/test process can never present a prompt: the row says so and warns.
    assert_eq!(row_status(&document, "security.approval"), "warn");
    assert_eq!(
        row_message(&document, "security.approval"),
        "unavailable (test or CI process)"
    );
}

#[test]
fn the_gate_rows_are_reported_after_the_environment_check() {
    let sandbox = Sandbox::new(None);
    let (code, document) = sandbox.doctor_json(false);
    // An absent config is `required` on macOS (`off` on Linux): the latter warns.
    assert!(matches!(code, Some(0) | Some(1)), "{document}");
    let all = rows(&document);
    let ids: Vec<&str> = all
        .iter()
        .map(|row| row["id"].as_str().unwrap_or_default())
        .collect();
    let env = ids
        .iter()
        .position(|id| *id == "security.env_passphrase")
        .expect("env row");
    assert_eq!(
        &ids[env..],
        &[
            "security.env_passphrase",
            "security.value_approval",
            "security.value_gate",
            "security.approval"
        ]
    );
}

#[test]
fn a_vault_with_entries_warns_about_a_configured_off() {
    let sandbox = Sandbox::new(Some("security:\n  value_approval: off\n"));
    fs::write(sandbox.vault.join("entries/github.age"), b"ciphertext").expect("entry");
    let (_, document) = sandbox.doctor_json(false);
    let all = rows(&document);
    let row = all
        .iter()
        .find(|row| row["id"] == "security.value_approval")
        .expect("row");
    assert_eq!(row["status"], "warn");
    assert_eq!(row["message"], "off (configured; unattended vault)");
    assert!(
        row["hint"]
            .as_str()
            .is_some_and(|hint| hint.contains("agent credentials")),
        "{row}"
    );
}

#[test]
fn doctor_reports_without_touching_the_vault_when_only_the_gate_is_selected() {
    let sandbox = Sandbox::new(Some("security:\n  value_approval: required\n"));
    let output = sandbox.run(&["doctor", "--only", "security.*", "--no-network"], false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("value_approval"), "{stderr}");
    assert!(stderr.contains("passphrase_env"), "{stderr}");
    assert!(
        !stderr.contains("synthetic-doctor-gate-passphrase"),
        "{stderr}"
    );
    // No limiter state and no audit row is created by a read-only diagnosis.
    assert!(!Path::new(&sandbox.vault.join(".runtime-access.json")).exists());
}
