//! C-1: the hidden `access` group is the primary value-release surface and
//! must run the shared preflight before touching a session, store or value.

#![cfg(target_os = "macos")]

use std::fs;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use rustix::fd::AsFd;
use rustix::fs::FlockOperation;

const VERBS: [&str; 7] = [
    "status", "fields", "reveal", "copy", "totp", "set", "create",
];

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
        fs::create_dir_all(vault.join("entries")).expect("vault");
        fs::write(
            vault.join("config.yaml"),
            "security:\n  value_approval: required\n",
        )
        .expect("config");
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
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("TMPDIR", self.home.join("tmp"))
            .env("NO_COLOR", "1")
            .env("LC_ALL", "C")
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("SYMVAULT_HK2B_PREFLIGHT", "memory")
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .stdin(Stdio::null())
            .current_dir(&self.home)
            .output()
            .expect("run symvault")
    }
}

fn verb_args(verb: &str) -> Vec<&'static str> {
    match verb {
        "status" => vec!["access", "status", "--json"],
        "fields" => vec!["access", "fields", "fixture/item", "--json"],
        "reveal" => vec![
            "access",
            "reveal",
            "fixture/item",
            "--field",
            "pw",
            "--expect-version",
            "0123456789abcdef",
            "--json",
        ],
        "copy" => vec![
            "access",
            "copy",
            "fixture/item",
            "--field",
            "pw",
            "--expect-version",
            "0123456789abcdef",
            "--json",
        ],
        "totp" => vec![
            "access",
            "totp",
            "fixture/item",
            "--expect-version",
            "0123456789abcdef",
            "--json",
        ],
        "set" => vec![
            "access",
            "set",
            "fixture/item",
            "--field",
            "pw",
            "--expect-version",
            "0123456789abcdef",
            "--json",
        ],
        "create" => vec!["access", "create", "fixture/new", "--json"],
        "clipboard-clear" => vec!["access", "clipboard-clear", "--json"],
        other => panic!("no argv for {other}"),
    }
}

fn assert_refused(output: &Output, code: &str, exit: i32, verb: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{verb}: {stderr}\n{stdout}"
    );
    assert!(stderr.is_empty(), "{verb}: unexpected stderr {stderr}");
    let json: serde_json::Value =
        serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{verb}: {e}: {stdout}"));
    assert_eq!(json["error"]["code"], code, "{verb}: {stdout}");
    assert_eq!(json["error"]["exit_code"], exit, "{verb}: {stdout}");
    assert_eq!(json["schema_version"], 1, "{verb}: {stdout}");
}

#[test]
fn clipboard_clear_is_exempt_because_it_reads_no_vault() {
    // N-M4: the detached clearer must not be blocked by a vault decision.
    let sandbox = Sandbox::new("prepared", "");
    let output = sandbox.run(&verb_args("clipboard-clear"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // With no config.yaml this is an uninitialised vault, not a preflight
    // refusal. A global preflight would return hardening_migration_required
    // (exit 5) instead, so the exact code and text matter here.
    assert_eq!(output.status.code(), Some(3), "{stderr}\n{stdout}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let json: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON document");
    assert_eq!(json["schema_version"], 1, "{stdout}");
    assert_eq!(json["error"]["code"], "not_initialized", "{stdout}");
    // Positive control: the same vault really is blocked for value verbs.
    assert_refused(
        &sandbox.run(&verb_args("status")),
        "hardening_migration_required",
        5,
        "status control",
    );
}

#[test]
fn every_access_verb_refuses_a_pre_cutover_vault_before_reading_values() {
    let sandbox = Sandbox::new("prepared", "");
    for verb in VERBS {
        assert_refused(
            &sandbox.run(&verb_args(verb)),
            "hardening_migration_required",
            5,
            verb,
        );
    }
}

#[test]
fn every_access_verb_refuses_while_a_rotation_owns_the_vault() {
    let sandbox = Sandbox::new("complete", "");
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(sandbox.vault.join(".rotation.lock"))
        .expect("rotation lock");
    rustix::fs::flock(held.as_fd(), FlockOperation::LockExclusive).expect("hold lock");
    for verb in VERBS {
        assert_refused(
            &sandbox.run(&verb_args(verb)),
            "rotation_in_progress",
            5,
            verb,
        );
    }
    drop(held);
}

#[test]
fn every_access_verb_refuses_a_cutover_vault_with_legacy_items_pending() {
    let sandbox = Sandbox::new("cutover", ",\"legacy_pending\":[\"L4\"]");
    for verb in VERBS {
        assert_refused(
            &sandbox.run(&verb_args(verb)),
            "legacy_items_pending",
            1,
            verb,
        );
    }
}

#[test]
fn access_help_stays_exempt_from_the_preflight() {
    let sandbox = Sandbox::new("prepared", "");
    let output = sandbox.run(&["access", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("symvault access"));
}

#[test]
fn a_completed_vault_reaches_the_command_body() {
    let sandbox = Sandbox::new("complete", "");
    let output = sandbox.run(&["access", "status", "--json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}\n{stdout}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    let json: serde_json::Value = serde_json::from_str(stdout.trim()).expect("one JSON document");
    assert_eq!(json["schema_version"], 1, "{stdout}");
    assert!(
        json.get("error").is_none(),
        "a clear must succeed: {stdout}"
    );
    // Positive control: the same vault really is blocked for value verbs.
    assert_refused(
        &sandbox.run(&verb_args("status")),
        "hardening_migration_required",
        5,
        "status control",
    );
}
