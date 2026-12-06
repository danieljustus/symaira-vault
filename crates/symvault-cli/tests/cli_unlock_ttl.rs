#![cfg(target_os = "macos")]
//! ADR 0037 R15 (CLI-003): the effective `unlock --ttl` against a persistent
//! session cache.
//!
//! With `CI` unset and no `SYMVAULT_TEST_KEYRING`, both implementations keep the
//! unlocked session in the macOS keychain (`/usr/bin/security`), the only
//! persistent backend. Every case therefore runs in a sandbox `HOME` with a
//! throw-away default keychain created by `security create-keychain`: the
//! search list is read from `$HOME/Library/Preferences`, so the user's login
//! keychain is neither read nor written (`sandbox` asserts that the sandbox
//! keychain is the default one before anything runs, and cleans up).
//!
//! An observation holds what `unlock` printed, and the TTL it stored: the
//! `ttl_ns` and `max_lifetime_ns` fields of the keychain items `session` and
//! `identity` (`go-keyring-base64:` JSON; timestamps and ciphertext only as
//! presence), plus `unlock --check` afterwards. Recorded from the Go oracle
//! (`legacy/go-oracle`, `ce2390d7`) into
//! `testdata/port/cli-observations/cli_unlock_ttl.json`. Recapture: see
//! docs/rust-port/go-oracle-archive.md ("Recapture").
//!
//! Issue #1647 / D8: the recording pins Go's 15-minute `sessionTimeout` idle
//! window. The product decision is an eight-hour maximum with no idle lock, so
//! the native session stores the maximum for both windows and prints the one
//! policy line. The recording is **not** edited: [`projected_d8`] asserts the
//! exact Go fields first (a liveness control) and replaces only those fields;
//! every other recorded byte — exit codes, stdout, the passphrase warning,
//! invalid-flag errors and `unlock --check` before/after — stays compared.
//! Declared in docs/rust-port/upstream-go-bugs.md and
//! docs/rust-port/cli-gap-inventory.md (D8-SESSION).

#[path = "common/go_oracle_ext.rs"]
mod go_oracle_ext;

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use go_oracle_ext::Observations;
use serde_json::{Map, Value, json};

const ORACLE: &str = "ce2390d748818a4beb413e97183b7795efa99411";
const PASSPHRASE: &str = "synthetic-r15-passphrase";
const SECURITY: &str = "/usr/bin/security";

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
    keychain: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = security(
            &self.home,
            &["delete-keychain", self.keychain.to_str().unwrap()],
        );
    }
}

fn security(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(SECURITY)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("security")
}

fn base_command(binary: &Path, sandbox: &Sandbox) -> Command {
    let home = &sandbox.home;
    let mut command = Command::new(binary);
    command
        .arg("--vault")
        .arg(&sandbox.vault)
        .current_dir(home)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("LANG", "C")
        .env("TZ", "UTC");
    command
}

/// A fresh `HOME` with its own default keychain and an initialized vault.
/// `config` is written to `config.yaml` after `init`.
fn sandbox(rust: &Path, config: Option<&str>) -> Sandbox {
    let guard = tempfile::Builder::new()
        .prefix("symvault-r15-")
        .tempdir()
        .expect("sandbox");
    let home = guard.path().join("home");
    let keychains = home.join("Library/Keychains");
    fs::create_dir_all(&keychains).expect("keychain dir");
    let keychain = keychains.join("login.keychain-db");
    let sandbox = Sandbox {
        _guard: guard,
        vault: home.join("vault"),
        home,
        keychain,
    };
    let keychain_text = sandbox.keychain.to_str().unwrap();
    for args in [
        &["create-keychain", "-p", "r15-keychain", keychain_text][..],
        &["default-keychain", "-s", keychain_text][..],
        &["set-keychain-settings", keychain_text][..],
    ] {
        let output = security(&sandbox.home, args);
        assert!(output.status.success(), "security {args:?}: {output:?}");
    }
    // The login keychain of the user must not be reachable from the sandbox.
    let listed =
        String::from_utf8_lossy(&security(&sandbox.home, &["list-keychains"]).stdout).into_owned();
    let default = String::from_utf8_lossy(&security(&sandbox.home, &["default-keychain"]).stdout)
        .into_owned();
    assert!(
        default.contains(keychain_text) && listed.contains(keychain_text),
        "sandbox keychain is not the default: {default:?} {listed:?}"
    );
    assert!(
        listed
            .lines()
            .filter(|line| line.contains("login.keychain"))
            .all(|line| line.contains(keychain_text)),
        "another login keychain is on the sandbox search list: {listed:?}"
    );
    let init = base_command(rust, &sandbox)
        .args(["init", "--auth", "passphrase"])
        .output()
        .expect("init");
    assert!(init.status.success(), "init: {init:?}");
    if let Some(config) = config {
        fs::write(sandbox.vault.join("config.yaml"), config).expect("config");
    }
    sandbox
}

fn text(bytes: &[u8], sandbox: &Sandbox) -> String {
    let mut out = String::from_utf8_lossy(bytes).into_owned();
    out = out.replace(&sandbox.home.to_string_lossy().into_owned(), "<HOME>");
    if let Ok(real) = fs::canonicalize(&sandbox.home) {
        out = out.replace(&real.to_string_lossy().into_owned(), "<HOME>");
    }
    out
}

fn outcome(output: &std::process::Output, sandbox: &Sandbox) -> Value {
    json!({
        "exit_code": output.status.code(),
        "stdout": text(&output.stdout, sandbox),
        "stderr": text(&output.stderr, sandbox),
    })
}

/// The stored session record of `account`, reduced to its TTL fields.
fn stored(sandbox: &Sandbox, account: &str) -> Value {
    let service = format!("symvault:{}", sandbox.vault.display());
    let found = security(
        &sandbox.home,
        &["find-generic-password", "-s", &service, "-a", account, "-w"],
    );
    if !found.status.success() {
        return Value::Null;
    }
    let raw = String::from_utf8_lossy(&found.stdout).trim().to_owned();
    let decoded = raw
        .strip_prefix("go-keyring-base64:")
        .map(|payload| B64.decode(payload).expect("keyring base64"))
        .unwrap_or_else(|| raw.clone().into_bytes());
    let record: Value = serde_json::from_slice(&decoded).expect("session record is JSON");
    let mut fields = Map::new();
    for (key, value) in record.as_object().expect("session record object") {
        let kept = if key == "ttl_ns" || key == "max_lifetime_ns" {
            value.clone()
        } else {
            Value::String(format!(
                "<{}>",
                if value.is_string() { "string" } else { "other" }
            ))
        };
        fields.insert(key.clone(), kept);
    }
    Value::Object(fields)
}

/// What `binary unlock <flags>` does in a fresh sandbox.
fn observe(binary: &Path, rust: &Path, case: &Case) -> Value {
    let (config, args) = (case.config, case.args);
    let sandbox = sandbox(rust, config);
    let before = base_command(binary, &sandbox)
        .args(["unlock", "--check"])
        .output()
        .expect("check before");
    let unlock = base_command(binary, &sandbox)
        .args(args)
        .output()
        .expect("unlock");
    // Issue #1647 / D8: a successful unlock leaves an eight-hour session, so
    // the answer is stable for every case and is always asked (the recorded
    // Go side asked only for TTLs longer than its own run time).
    let after = {
        let output = base_command(binary, &sandbox)
            .args(["unlock", "--check"])
            .output()
            .expect("check after");
        outcome(&output, &sandbox)
    };
    json!({
        "check_before": outcome(&before, &sandbox),
        "unlock": outcome(&unlock, &sandbox),
        "session": stored(&sandbox, "session"),
        "identity": stored(&sandbox, "identity"),
        "check_after": after,
    })
}

const NO_CONFIG: Option<&str> = None;

struct Case {
    name: &'static str,
    config: Option<&'static str>,
    args: &'static [&'static str],
}

const fn case(name: &'static str, args: &'static [&'static str]) -> Case {
    Case {
        name,
        config: NO_CONFIG,
        args,
    }
}

const fn with_config(
    name: &'static str,
    config: &'static str,
    args: &'static [&'static str],
) -> Case {
    Case {
        name,
        config: Some(config),
        args,
    }
}

const CASES: &[Case] = &[
    case("default", &["unlock"]),
    case("minutes", &["unlock", "--ttl", "7m"]),
    case("equals-form", &["unlock", "--ttl=45m"]),
    case(
        "repeated-last-wins",
        &["unlock", "--ttl", "1m", "--ttl", "2m"],
    ),
    case("quiet", &["--quiet", "unlock", "--ttl", "7m"]),
    case("nanosecond", &["unlock", "--ttl", "1ns"]),
    case("sub-second", &["unlock", "--ttl", "999ms"]),
    case("fraction", &["unlock", "--ttl", "1.5s"]),
    case("one-second", &["unlock", "--ttl", "1s"]),
    case("ninety-seconds", &["unlock", "--ttl", "90s"]),
    case("compound", &["unlock", "--ttl", "1h2m3.5s"]),
    case("zero-bare", &["unlock", "--ttl", "0"]),
    case("zero-seconds", &["unlock", "--ttl", "0s"]),
    case("negative", &["unlock", "--ttl", "-5m"]),
    case("negative-nano", &["unlock", "--ttl", "-1ns"]),
    case("above-max-lifetime", &["unlock", "--ttl", "9h"]),
    case("huge", &["unlock", "--ttl", "100000h"]),
    case("max-hours", &["unlock", "--ttl", "2562047h"]),
    case("max-nanos", &["unlock", "--ttl", "9223372036854775807ns"]),
    case("overflow", &["unlock", "--ttl", "2562048h"]),
    case("unitless", &["unlock", "--ttl", "5"]),
    case("empty", &["unlock", "--ttl", ""]),
    case("days", &["unlock", "--ttl", "1d"]),
    case("exponent", &["unlock", "--ttl", "1e3s"]),
    case("check-only", &["unlock", "--check", "--ttl", "9m"]),
    with_config("config-timeout", "sessionTimeout: 2h\n", &["unlock"]),
    with_config(
        "config-timeout-flag-wins",
        "sessionTimeout: 2h\n",
        &["unlock", "--ttl", "3m"],
    ),
    with_config(
        "config-timeout-zero-flag",
        "sessionTimeout: 2h\n",
        &["unlock", "--ttl", "0"],
    ),
    with_config(
        "config-timeout-fraction",
        "sessionTimeout: 1500ms\n",
        &["unlock"],
    ),
    with_config(
        "config-max-lifetime",
        "sessionMaxLifetime: 1h\n",
        &["unlock", "--ttl", "10m"],
    ),
    with_config(
        "config-max-lifetime-below-ttl",
        "sessionMaxLifetime: 5m\n",
        &["unlock", "--ttl", "10m"],
    ),
    with_config(
        "config-both",
        "sessionTimeout: 20m\nsessionMaxLifetime: 2h\n",
        &["unlock"],
    ),
];

/// D8's stored pair: eight hours for the idle window and the maximum
/// (issue #1647).
const D8_SESSION_NS: i64 = 28_800_000_000_000;
/// The one `unlock` line D8 prints (same text as the hardened path).
const D8_LINE: &str = "Vault unlocked (session TTL: 8h0m0s, idle lock: none)";
/// The note printed for a supplied `--ttl`.
const D8_NOTE: &str =
    "note: the session maximum is fixed at 8h0m0s with no idle lock (D8); --ttl is ignored";

/// `--ttl` values this suite passes that Go's `parse_ttl_override` also turns
/// into `None` (zero or negative), so no note is printed for them.
const NON_POSITIVE_TTL: &[&str] = &["0", "0s", "-5m", "-1ns"];

/// The last `--ttl` value of the case, mirroring pflag's last-wins.
fn ttl_flag(case: &Case) -> Option<&'static str> {
    let mut value = None;
    let mut arguments = case.args.iter();
    while let Some(argument) = arguments.next() {
        if *argument == "--ttl" {
            value = arguments.next().copied();
        } else if let Some(inline) = argument.strip_prefix("--ttl=") {
            value = Some(inline);
        }
    }
    value
}

/// The D8 expectation for one recorded observation (issue #1647).
///
/// Only the session policy is replaced. The recording is still the authority
/// for everything else, and the liveness assertions below fail the test if the
/// recording stops being Go's TTL answer (so the projection can never decay
/// into a no-op).
fn projected_d8(case: &Case, go: &Value) -> Value {
    let mut expected = go.clone();
    if expected["unlock"]["exit_code"].as_i64() != Some(0) {
        // Invalid `--ttl` and `--check` cases never store a session.
        return expected;
    }

    let session = &expected["session"];
    let identity = &expected["identity"];
    for (label, record) in [("session", session), ("identity", identity)] {
        assert!(
            record.is_object(),
            "{}: the recording must hold the {label} record",
            case.name
        );
        assert_ne!(
            record["ttl_ns"].as_i64(),
            Some(D8_SESSION_NS),
            "{}: the recording already stores the D8 windows; remove the projection",
            case.name
        );
    }
    let recorded = expected["unlock"]["stderr"]
        .as_str()
        .expect("unlock stderr is text");
    assert_eq!(
        recorded.matches("Vault unlocked (session TTL: ").count(),
        1,
        "{}: exactly one unlock line",
        case.name
    );
    assert!(
        !recorded.contains("idle lock:"),
        "{}: the recording already states the idle lock; remove the projection",
        case.name
    );

    if case.name == "default" {
        // Go's default idle window, the deviation this projection exists for.
        assert_eq!(
            session["ttl_ns"].as_i64(),
            Some(900_000_000_000),
            "Go's default 15-minute idle TTL"
        );
        assert_eq!(
            session["max_lifetime_ns"].as_i64(),
            Some(D8_SESSION_NS),
            "Go's eight-hour maximum"
        );
    }

    let note = ttl_flag(case).is_some_and(|value| !NON_POSITIVE_TTL.contains(&value));
    let mut lines: Vec<String> = recorded.lines().map(str::to_owned).collect();
    let position = lines
        .iter()
        .position(|line| line.starts_with("Vault unlocked (session TTL: "))
        .expect("the unlock line");
    lines[position] = D8_LINE.to_owned();
    if note {
        lines.insert(0, D8_NOTE.to_owned());
    }
    let mut rebuilt = lines.join("\n");
    rebuilt.push('\n');
    expected["unlock"]["stderr"] = Value::String(rebuilt);
    expected["session"]["ttl_ns"] = json!(D8_SESSION_NS);
    expected["session"]["max_lifetime_ns"] = json!(D8_SESSION_NS);
    expected["identity"]["ttl_ns"] = json!(D8_SESSION_NS);
    expected["identity"]["max_lifetime_ns"] = json!(D8_SESSION_NS);
    expected["check_after"] = json!({
        "exit_code": 0,
        "stderr": "Session active\n",
        "stdout": "",
    });
    expected
}

#[test]
fn unlock_ttl_matches_go_against_the_keychain() {
    let obs = Observations::begin(
        "cli_unlock_ttl",
        "unlock_ttl_matches_go_against_the_keychain",
        Some(ORACLE),
    );
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    for case in CASES {
        let go = obs.observe(case.name, |go_binary| observe(go_binary, &rust, case));
        let expected = projected_d8(case, &go);
        let native = observe(&rust, &rust, case);
        assert_eq!(native, expected, "unlock {}: {:?}", case.name, case.args);
    }
    assert_eq!(obs.count(), CASES.len());
}
