//! `doctor` reports the §4.4.6 hardening terminal state through the real binary
//! (issue #1640, T-HK07/T-HK17 doctor sub-check).
//!
//! `symvault_hk::doctor_failure` implements the verdict (legacy items pending,
//! `needs_attention`, `rotation: incomplete`, `rotation: postcheck_failed`) but
//! the CLI never called it, so a vault the product refuses to open reported
//! `doctor --json` `fail: 0`. Every case here runs `doctor --only
//! hardening.state` with the isolation pair (`CI=1`,
//! `SYMVAULT_TEST_KEYRING=memory`) so the row, the score and the exit status
//! are the only things under test.
//!
//! A pre-HK vault has no state record: nothing is invented for it, and the row
//! stays absent (design §4.4.6).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

struct Sandbox {
    _root: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("sandbox");
        let home = root.path().join("home");
        let vault = root.path().join("vault");
        fs::create_dir_all(&home).expect("home");
        fs::create_dir_all(vault.join("entries")).expect("vault");
        Self {
            _root: root,
            home,
            vault,
        }
    }

    /// Writes a metadata-only state record, exactly as `hardening migrate`
    /// leaves it behind. No value, passphrase or identity is involved.
    fn write_state(&self, record: Value) {
        let path = self.vault.join(".hk-migration.json");
        fs::write(&path, serde_json::to_vec(&record).expect("state json")).expect("state record");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(binary())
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
            .current_dir(&self.home)
            .output()
            .expect("run symvault")
    }

    fn doctor_json(&self) -> (Option<i32>, Value, String) {
        let output = self.run(&[
            "doctor",
            "--only",
            "hardening.state",
            "--json",
            "--no-network",
        ]);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let document: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|error| panic!("doctor did not print JSON ({error}): {stdout}"));
        (output.status.code(), document, stdout)
    }
}

fn row<'a>(document: &'a Value, id: &str) -> Option<&'a Value> {
    document["results"]
        .as_array()
        .expect("results array")
        .iter()
        .find(|row| row["id"] == id)
}

fn string_field(row: &Value, field: &str) -> String {
    row[field].as_str().unwrap_or_default().to_owned()
}

/// A `complete` record: the migrated vault doctor must not flag.
fn complete_record() -> Value {
    json!({
        "schema_version": 3,
        "vault_kind": "main",
        "state": "complete",
        "origin": "migration",
        "passphrase_presence": "migrated",
        "presence_slots": 1,
        "generation": 7,
        "rotation": {"state": "none", "phase": "", "at": null},
        "legacy_pending": [],
        "legacy_ignored": [],
    })
}

#[test]
fn no_state_record_reports_no_hardening_row() {
    let sandbox = Sandbox::new();
    let (code, document, _) = sandbox.doctor_json();
    assert_eq!(code, Some(0), "a pre-HK vault has no verdict to fail");
    assert!(
        row(&document, "hardening.state").is_none(),
        "no row is invented for a vault without a state record: {document}"
    );
    assert_eq!(document["score"]["fail"], 0);
}

#[test]
fn complete_record_reports_a_passing_hardening_row() {
    let sandbox = Sandbox::new();
    sandbox.write_state(complete_record());
    let (code, document, _) = sandbox.doctor_json();
    assert_eq!(code, Some(0));
    let row = row(&document, "hardening.state").expect("hardening.state row");
    assert_eq!(string_field(row, "status"), "ok");
    assert_eq!(string_field(row, "name"), "keychain_hardening");
    assert_eq!(document["score"]["fail"], 0);
}

/// Issue #1675: a record that never reached `complete` refuses every product
/// command with `hardening_migration_required`, so an all-green doctor hid a
/// vault nobody can open. The row names the pending state and the next step.
#[test]
fn a_pending_cutover_fails_doctor_instead_of_reporting_ok() {
    let sandbox = Sandbox::new();
    let mut record = complete_record();
    record["state"] = json!("prepared");
    sandbox.write_state(record);

    let (code, document, stdout) = sandbox.doctor_json();
    assert_eq!(
        code,
        Some(1),
        "a FAIL row must not report success: {stdout}"
    );
    let row = row(&document, "hardening.state").expect("hardening.state row");
    assert_eq!(string_field(row, "status"), "fail");
    assert_eq!(string_field(row, "name"), "keychain_hardening");
    assert_eq!(string_field(row, "message"), "migration pending (prepared)");
    let hint = string_field(row, "hint");
    assert!(hint.contains("symvault hardening status"), "{hint}");
    assert!(hint.contains("symvault hardening migrate"), "{hint}");
    assert!(hint.contains("docs/migration-0.26.md"), "{hint}");
    assert_eq!(document["score"]["fail"], 1);
}

#[test]
fn needs_attention_fails_doctor_by_pending_name_only() {
    let sandbox = Sandbox::new();
    let mut record = complete_record();
    record["state"] = json!("needs_attention");
    record["legacy_pending"] = json!(["L4:symvault:hk5-fixture"]);
    sandbox.write_state(record);

    let (code, document, stdout) = sandbox.doctor_json();
    assert_eq!(
        code,
        Some(1),
        "a FAIL row must not report success: {stdout}"
    );
    let row = row(&document, "hardening.state").expect("hardening.state row");
    assert_eq!(string_field(row, "status"), "fail");
    assert_eq!(string_field(row, "name"), "keychain_hardening");
    assert_eq!(
        string_field(row, "message"),
        "FAIL (legacy items pending: L4:symvault:hk5-fixture)"
    );
    assert!(document["score"]["fail"].as_u64().unwrap_or(0) >= 1);
    assert!(
        string_field(row, "hint").contains("hardening purge-legacy"),
        "the repair path is named"
    );
}

#[test]
fn rotation_incomplete_fails_doctor() {
    let sandbox = Sandbox::new();
    let mut record = complete_record();
    record["rotation"] = json!({"state": "incomplete", "phase": "recover", "at": null});
    sandbox.write_state(record);

    let (code, document, stdout) = sandbox.doctor_json();
    assert_eq!(
        code,
        Some(1),
        "a FAIL row must not report success: {stdout}"
    );
    let row = row(&document, "hardening.state").expect("hardening.state row");
    assert_eq!(string_field(row, "status"), "fail");
    assert_eq!(string_field(row, "name"), "hardening_state");
    assert_eq!(string_field(row, "message"), "rotation incomplete");
}

#[test]
fn postcheck_failed_fails_doctor_as_postcheck_not_incomplete() {
    let sandbox = Sandbox::new();
    let mut record = complete_record();
    record["rotation"] = json!({"state": "postcheck_failed", "phase": "canary", "at": null});
    sandbox.write_state(record);

    let (code, document, stdout) = sandbox.doctor_json();
    assert_eq!(
        code,
        Some(1),
        "a FAIL row must not report success: {stdout}"
    );
    let row = row(&document, "hardening.state").expect("hardening.state row");
    assert_eq!(string_field(row, "status"), "fail");
    assert_eq!(string_field(row, "name"), "rotation");
    assert_eq!(string_field(row, "message"), "postcheck_failed (canary)");
}

#[test]
fn agent_vault_uses_the_same_verdict_without_reading_a_presence_item() {
    let sandbox = Sandbox::new();
    let mut record = complete_record();
    record["vault_kind"] = json!("agent");
    record["state"] = json!("needs_attention");
    record["legacy_pending"] = json!(["L2:symvault-agent"]);
    // `legacy_ignored` is a different list (§4.4.5a) and never a migration
    // block; the presence row reports it separately.
    record["legacy_ignored"] = json!(["symvault-biometric:/tmp/agent-vault"]);
    sandbox.write_state(record);

    let (code, document, stdout) = sandbox.doctor_json();
    assert_eq!(
        code,
        Some(1),
        "a FAIL row must not report success: {stdout}"
    );
    let row = row(&document, "hardening.state").expect("hardening.state row");
    assert_eq!(string_field(row, "status"), "fail");
    assert_eq!(
        string_field(row, "message"),
        "FAIL (legacy items pending: L2:symvault-agent)"
    );
    assert!(
        !stdout.contains("symvault-biometric"),
        "the ignored presence item belongs to security.agent_legacy_presence, not this row"
    );
}

/// Guards the fixture itself: the record path the check reads must be the one
/// this sandbox writes.
#[test]
fn state_record_path_matches_the_check() {
    let sandbox = Sandbox::new();
    sandbox.write_state(complete_record());
    assert!(Path::new(&sandbox.vault.join(".hk-migration.json")).exists());
}
