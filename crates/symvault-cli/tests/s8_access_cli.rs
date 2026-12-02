//! V1 slice S8: the hidden `access` group end to end (design §6, §10.1 row S8).
//!
//! What this file proves, through the real binary (design §6.1, §6.2, §6.6,
//! §5.10, §10.1 S8):
//!
//! * `access status` answers with the §6.6 document and never a value, on a
//!   `required` and on a `gate off` vault;
//! * `access fields` is the ungated metadata surface — names, kinds,
//!   `revealable`, `field_count` and the ciphertext version token from one
//!   snapshot — on a `required` vault too, so no approval exists for it;
//! * `access reveal` releases exactly one field, from the bytes the approval
//!   bound, and the text form prints the value and nothing else;
//! * `access totp` generates a code and never the seed, and an entry without a
//!   seed object is `field_not_found` (exit 2);
//! * a stale `--expect-version`, a missing entry and an unknown field are
//!   refused **before** any plaintext, with the §6.6 exit class;
//! * a `required` vault refuses `reveal` and `totp` with exit 5, one JSON
//!   document on stdout, an empty stderr and no `released` audit row;
//! * every parser-level refusal is JSON on stdout with exit 9 and an empty
//!   stderr (never clap's usage text);
//! * the group stays hidden from `--help`, the completion protocol and the
//!   `help` topic walk.
//!
//! No case reaches a real approval sheet: a `required` gate in a `CI=1` process
//! has no usable method by construction (`value_gate::availability`). Every
//! child carries the guard pair (`CI=1`, `SYMVAULT_TEST_KEYRING=memory`) and
//! uses the fixture's vault path for vault operations.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
const SECRET: &str = "S8-Canary-SECRET-8151";
const USERNAME: &str = "s8-user";
const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
const LOGIN: &str = "s8/login";
const TOTP: &str = "s8/totp";
const NOT_SEED: &str = "s8/notseed";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

impl Fixture {
    fn command(&self) -> Command {
        command(&self.root, &self.vault)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run symvault")
    }

    fn audit_log(&self) -> String {
        fs::read_to_string(self.vault.join("audit-symvault.log")).unwrap_or_default()
    }
}

fn command(root: &Path, vault: &Path) -> Command {
    let mut command = bare_command(root);
    // Before the command word: the group must honour a root flag in either
    // position, and every case here exercises the leading spelling.
    command.arg("--vault").arg(vault).current_dir(root);
    command
}

/// The same environment without a vault argument, for the completion protocol
/// (which cobra reads from the first argument).
fn bare_command(root: &Path) -> Command {
    let home = root.join("h");
    let mut command = Command::new(BIN);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".data"))
        .env("XDG_STATE_HOME", home.join(".state"))
        .env("TMPDIR", root)
        .env("TZ", "UTC")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_NO_ENV_WARNING", "1")
        // The guard pair: never the real login keychain, and a CI process that
        // can never present an approval sheet.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .current_dir(root);
    command
}

fn fixture(gate_off: bool) -> Fixture {
    let root = test_temp_root::TempRoot::existing("symvault-s8-");
    fs::create_dir_all(root.join("h")).expect("home");
    let vault = root.join("vault");
    let fixture = Fixture { root, vault };
    let init = fixture.run(&["init"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    if gate_off {
        // Design §8.1: the fixture owns the policy, there is no feature flag.
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
        assert!(
            !config.contains("value_approval"),
            "a fresh init must not write the gate key"
        );
        fs::write(
            fixture.vault.join("config.yaml"),
            format!("{config}security:\n  value_approval: off\n"),
        )
        .expect("gate-off config");
    } else if cfg!(not(target_os = "macos")) {
        // Linux keeps an absent config `off` (design D7). The required case
        // declares the gate there, so the refusal is proven on every CI
        // platform; macOS keeps the absent config and its `required` default.
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
        fs::write(
            fixture.vault.join("config.yaml"),
            format!("{config}security:\n  value_approval: required\n"),
        )
        .expect("required config");
    }
    let encrypted = fs::read(fixture.vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    let identity: Identity = decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
    write_entry(
        &fixture.vault,
        &identity,
        LOGIN,
        BTreeMap::from([
            ("password".to_owned(), serde_json::json!(SECRET)),
            ("username".to_owned(), serde_json::json!(USERNAME)),
            (
                "url".to_owned(),
                serde_json::json!("https://example.test/login"),
            ),
        ]),
    );
    write_entry(
        &fixture.vault,
        &identity,
        TOTP,
        BTreeMap::from([(
            "totp".to_owned(),
            serde_json::json!({
                "type": "totp",
                "secret": TOTP_SEED,
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
            }),
        )]),
    );
    write_entry(
        &fixture.vault,
        &identity,
        NOT_SEED,
        BTreeMap::from([("totp".to_owned(), serde_json::json!(TOTP_SEED))]),
    );
    fixture
}

fn write_entry(
    vault: &Path,
    identity: &Identity,
    path: &str,
    data: BTreeMap<String, serde_json::Value>,
) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    store
        .write_new_entry(
            path,
            &Entry {
                data: data.into(),
                metadata: EntryMetadata {
                    created: "2026-01-01T00:00:00Z".to_owned(),
                    updated: "2026-01-02T03:04:05Z".to_owned(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                secret_metadata: SecretMetadata {
                    secret_type: "login".to_owned(),
                    ..SecretMetadata::default()
                },
                ..Entry::default()
            },
            identity,
        )
        .expect("write entry");
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json_of(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout_of(output)).unwrap_or_else(|error| {
        panic!(
            "stdout is not one JSON document ({error}): {:?} (stderr {:?})",
            stdout_of(output),
            stderr_of(output)
        )
    })
}

/// The success document must not carry a value, and neither may the diagnostics.
fn assert_no_value(label: &str, output: &Output) {
    let stdout = stdout_of(output);
    let stderr = stderr_of(output);
    for value in [SECRET, USERNAME, "https://example.test/login", TOTP_SEED] {
        assert!(
            !stdout.contains(value),
            "{label}: stdout leaked a value: {stdout}"
        );
        assert!(
            !stderr.contains(value),
            "{label}: stderr leaked a value: {stderr}"
        );
    }
}

/// A §6.6 refusal: one JSON document on stdout, an empty stderr, the code and
/// the exit class.
fn assert_refusal(label: &str, output: &Output, code: &str, exit: i32) {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{label}: expected exit {exit}, stderr {:?}, stdout {:?}",
        stderr_of(output),
        stdout_of(output)
    );
    assert!(
        output.stderr.is_empty(),
        "{label}: a refusal must keep stderr empty, got {:?}",
        stderr_of(output)
    );
    let document = json_of(output);
    assert_eq!(document["schema_version"], 1, "{label}");
    assert_eq!(document["error"]["code"], code, "{label}: {document}");
    assert_eq!(document["error"]["exit_code"], exit, "{label}: {document}");
    assert_no_value(label, output);
}

fn version_token(output: &Output) -> String {
    let document = json_of(output);
    document["version"]
        .as_str()
        .unwrap_or_else(|| panic!("no version token in {document}"))
        .to_owned()
}

/// Flips one hex character: a token that is well formed and cannot match.
fn stale(token: &str) -> String {
    let first = if token.starts_with('0') { "1" } else { "0" };
    format!("{first}{}", &token[1..])
}

#[test]
fn status_is_a_value_free_document_on_both_gate_states() {
    for gate_off in [true, false] {
        let fixture = fixture(gate_off);
        let status = fixture.run(&["access", "status", "--json"]);
        assert_eq!(status.status.code(), Some(0), "{}", stderr_of(&status));
        let document = json_of(&status);
        assert_eq!(document["schema_version"], 1);
        assert_eq!(
            document["value_gate"],
            if gate_off { "off" } else { "required" }
        );
        assert_eq!(document["idle_lock"], "none");
        assert!(document["approval"].is_string());
        assert!(document["hardening_state"].is_string());
        assert!(document["keychain"]["hardening"].is_string());
        assert_no_value("status", &status);

        // The text form is the same state, one row per line.
        let text = fixture.run(&["access", "status"]);
        assert_eq!(text.status.code(), Some(0), "{}", stderr_of(&text));
        assert!(stdout_of(&text).contains("value_gate\t"));
        assert_no_value("status text", &text);
    }
}

#[test]
fn status_approval_matches_reveal_under_the_configured_policy() {
    let vault = test_temp_root::TempRoot::existing("symvault-s8-status-policy-");
    // A synthetic identity marker lets reveal reach the availability check.
    // The refusal must come before unlock could try to read this marker.
    fs::write(vault.join("identity.age"), "not a real identity").expect("identity marker");
    let path: &Path = vault.as_ref();
    let run = |args: &[&str]| {
        Command::new(BIN)
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .arg("--vault")
            .arg(path)
            .current_dir(path)
            .args(args)
            .output()
            .expect("run guarded symvault")
    };
    for (policy, approval) in [("required", "unavailable"), ("off", "none")] {
        fs::write(
            vault.join("config.yaml"),
            format!(
                "vault:\n  format_version: 1\nsecurity:\n  value_approval: {policy}\n  approval_fallback: none\n"
            ),
        )
        .expect("synthetic config");
        let status = run(&["access", "status", "--json"]);
        assert_eq!(status.status.code(), Some(0), "{}", stderr_of(&status));
        assert!(status.stderr.is_empty(), "{}", stderr_of(&status));
        let document = json_of(&status);
        assert_eq!(document["value_gate"], policy);
        assert_eq!(document["approval"], approval);
        if policy == "required" {
            let reveal = run(&[
                "access",
                "reveal",
                LOGIN,
                "--field",
                "password",
                "--expect-version",
                "0000000000000000",
                "--json",
            ]);
            assert_refusal("required CI gate", &reveal, "approval_unavailable", 5);
        }
    }
}

#[test]
fn status_reports_the_capabilities_the_desktop_handshake_reads() {
    // Design §7.4 D1: Desktop enables a value control only when the document
    // exits 0, parses, has a known `schema_version`, and names all six
    // capabilities as true. Verify both output modes against that contract.
    const CAPABILITIES: [&str; 6] = ["fields", "reveal", "copy", "totp", "set", "create"];
    let fixture = fixture(false);
    let status = fixture.run(&["access", "status", "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr_of(&status));
    assert_eq!(
        stderr_of(&status),
        "",
        "the JSON document owns stdout and stderr stays empty"
    );
    let document = json_of(&status);
    assert_eq!(document["schema_version"], 1);
    assert_eq!(
        document["features"],
        serde_json::json!(["clipboard_recovery_token"]),
        "Desktop must discover exact-attempt recovery before sending the flag"
    );
    let capabilities = document["capabilities"]
        .as_object()
        .expect("a capabilities object, the form D1 reads");
    assert_eq!(
        capabilities.keys().map(String::as_str).collect::<Vec<_>>(),
        ["copy", "create", "fields", "reveal", "set", "totp"],
        "all six names are present (serde_json orders object keys)"
    );
    for name in CAPABILITIES {
        assert_eq!(capabilities[name], true, "capability {name}");
    }
    // One line: the document is the whole of stdout, so the 5 s handshake can
    // parse it without trimming prose.
    assert_eq!(stdout_of(&status).lines().count(), 1);
    assert_no_value("status capabilities", &status);

    // The text form reports the same six booleans as rows.
    let text = fixture.run(&["access", "status"]);
    assert_eq!(text.status.code(), Some(0), "{}", stderr_of(&text));
    let printed = stdout_of(&text);
    for name in CAPABILITIES {
        assert!(
            printed
                .lines()
                .any(|line| line == format!("capabilities.{name}\ttrue")),
            "the text form is missing capabilities.{name}: {printed}"
        );
    }
    assert!(
        printed
            .lines()
            .any(|line| line == "features.clipboard_recovery_token\ttrue"),
        "the text form must advertise the recovery-token feature: {printed}"
    );
    assert_no_value("status capabilities text", &text);
}

#[test]
fn fields_is_ungated_metadata_with_the_ciphertext_version_token() {
    // A `required` vault must answer `fields` without any approval: names,
    // kinds and `field_count` are structural (D10, §5.10).
    for gate_off in [true, false] {
        let fixture = fixture(gate_off);
        let fields = fixture.run(&["access", "fields", LOGIN, "--json"]);
        assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));
        let document = json_of(&fields);
        assert_eq!(document["schema_version"], 1);
        assert_eq!(document["path"], LOGIN);
        assert_eq!(document["field_count"], 3);
        assert_eq!(document["fields"].as_array().map(Vec::len), Some(3));
        let names: Vec<&str> = document["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .map(|field| field["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, ["password", "url", "username"]);
        for field in document["fields"].as_array().expect("fields") {
            assert_eq!(field["kind"], "string");
            assert_eq!(field["revealable"], true);
            assert!(field.get("value").is_none());
        }
        let token = version_token(&fields);
        assert_eq!(token.len(), 16, "the version token is 16 hex characters");
        assert!(token.chars().all(|character| character.is_ascii_hexdigit()));

        // The text form names the same fields and carries no value.
        let text = fixture.run(&["access", "fields", LOGIN]);
        assert_eq!(text.status.code(), Some(0), "{}", stderr_of(&text));
        assert!(stdout_of(&text).contains("field_count\t3"));
        assert_no_value("fields text", &text);
        assert_no_value("fields", &fields);

        // A missing entry is exit 2 with the JSON envelope, not a value error.
        let missing = fixture.run(&["access", "fields", "s8/absent", "--json"]);
        assert_refusal("fields missing", &missing, "entry_not_found", 2);
    }
}

#[test]
fn reveal_releases_exactly_the_requested_field() {
    let fixture = fixture(true);
    let token = version_token(&fixture.run(&["access", "fields", LOGIN, "--json"]));

    let value = fixture.run(&[
        "access",
        "reveal",
        LOGIN,
        "--field",
        "password",
        "--expect-version",
        &token,
        "--json",
    ]);
    assert_eq!(value.status.code(), Some(0), "{}", stderr_of(&value));
    let document = json_of(&value);
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["path"], LOGIN);
    assert_eq!(document["field"], "password");
    assert_eq!(document["value"], SECRET);
    assert_eq!(document["version"], token);
    assert!(
        document["req_id"].as_str().is_some_and(|id| !id.is_empty()),
        "the document shares the operation's request id: {document}"
    );
    assert!(
        !stdout_of(&value).contains(USERNAME),
        "one approval releases one field"
    );

    // Every value is gated, `username` included — the same command asks again.
    let username = fixture.run(&[
        "access",
        "reveal",
        LOGIN,
        "--field",
        "username",
        "--expect-version",
        &token,
    ]);
    assert_eq!(username.status.code(), Some(0), "{}", stderr_of(&username));
    assert_eq!(stdout_of(&username), format!("{USERNAME}\n"));

    // The gate's own audit rows name the operation, never the value. A gate-off
    // vault issues the capability with `ApprovalMethod::None` and therefore
    // writes no `requested`/`granted` row: nothing was asked, so nothing is
    // claimed (S4 audit decision). The release row is still required.
    let audit = fixture.audit_log();
    assert!(!audit.contains("approval.reveal.requested"), "{audit}");
    assert!(audit.contains("reveal.released"), "{audit}");
    assert!(!audit.contains(SECRET), "{audit}");
}

#[test]
fn a_stale_expect_version_is_refused_before_any_plaintext() {
    let fixture = fixture(true);
    let token = version_token(&fixture.run(&["access", "fields", LOGIN, "--json"]));
    let drifted = stale(&token);

    let reveal = fixture.run(&[
        "access",
        "reveal",
        LOGIN,
        "--field",
        "password",
        "--expect-version",
        &drifted,
        "--json",
    ]);
    assert_refusal("stale reveal", &reveal, "entry_changed", 1);

    let totp = fixture.run(&[
        "access",
        "totp",
        TOTP,
        "--expect-version",
        &stale(&version_token(
            &fixture.run(&["access", "fields", TOTP, "--json"]),
        )),
        "--json",
    ]);
    assert_refusal("stale totp", &totp, "entry_changed", 1);
}

#[test]
fn an_unknown_or_unrevealable_field_is_refused() {
    let fixture = fixture(true);
    let token = version_token(&fixture.run(&["access", "fields", LOGIN, "--json"]));

    let unknown = fixture.run(&[
        "access",
        "reveal",
        LOGIN,
        "--field",
        "absent",
        "--expect-version",
        &token,
        "--json",
    ]);
    assert_refusal("unknown field", &unknown, "field_not_found", 2);

    // The TOTP field holds a seed object: it is never a scalar reveal.
    let token = version_token(&fixture.run(&["access", "fields", TOTP, "--json"]));
    let seed = fixture.run(&[
        "access",
        "reveal",
        TOTP,
        "--field",
        "totp",
        "--expect-version",
        &token,
        "--json",
    ]);
    assert_refusal("seed reveal", &seed, "field_not_scalar", 9);
}

#[test]
fn totp_releases_a_code_and_never_the_seed() {
    let fixture = fixture(true);
    let token = version_token(&fixture.run(&["access", "fields", TOTP, "--json"]));

    let code = fixture.run(&["access", "totp", TOTP, "--expect-version", &token, "--json"]);
    assert_eq!(code.status.code(), Some(0), "{}", stderr_of(&code));
    let document = json_of(&code);
    assert_eq!(document["field"], "totp");
    assert_eq!(document["version"], token);
    let generated = document["code"].as_str().expect("code");
    assert_eq!(generated.len(), 6, "{generated}");
    assert!(
        generated
            .chars()
            .all(|character| character.is_ascii_digit()),
        "{generated}"
    );
    assert_eq!(document["period"], 30);
    let remaining = document["remaining"].as_i64().expect("remaining");
    assert!((1..=30).contains(&remaining), "{remaining}");
    assert!(!stdout_of(&code).contains(TOTP_SEED), "the seed is a value");

    // The text form prints the code alone.
    let text = fixture.run(&["access", "totp", TOTP, "--expect-version", &token]);
    assert_eq!(text.status.code(), Some(0), "{}", stderr_of(&text));
    let printed = stdout_of(&text);
    assert_eq!(printed.trim().len(), 6, "{printed}");
    assert!(!printed.contains(TOTP_SEED));
}

#[test]
fn an_entry_without_a_seed_object_has_no_totp_field() {
    let fixture = fixture(true);
    let token = version_token(&fixture.run(&["access", "fields", NOT_SEED, "--json"]));
    let code = fixture.run(&[
        "access",
        "totp",
        NOT_SEED,
        "--expect-version",
        &token,
        "--json",
    ]);
    assert_refusal("no seed", &code, "field_not_found", 2);
    assert!(
        stdout_of(&code).contains("holds no TOTP seed"),
        "{}",
        stdout_of(&code)
    );
}

#[test]
fn a_required_vault_refuses_every_release_with_exit_five() {
    let fixture = fixture(false);
    let login_token = version_token(&fixture.run(&["access", "fields", LOGIN, "--json"]));
    let totp_token = version_token(&fixture.run(&["access", "fields", TOTP, "--json"]));

    for (label, args) in [
        (
            "reveal",
            vec![
                "access",
                "reveal",
                LOGIN,
                "--field",
                "password",
                "--expect-version",
                login_token.as_str(),
                "--json",
            ],
        ),
        (
            "totp",
            vec![
                "access",
                "totp",
                TOTP,
                "--expect-version",
                totp_token.as_str(),
                "--json",
            ],
        ),
    ] {
        let output = fixture.run(&args);
        assert_refusal(label, &output, "approval_unavailable", 5);
        let message = json_of(&output)["error"]["message"]
            .as_str()
            .expect("message")
            .to_owned();
        assert!(
            message.contains("needs approval at this Mac"),
            "{label}: missing the §5.3 sentence: {message}"
        );
        assert!(
            message.contains("security.value_approval: off"),
            "{label}: missing the agent-vault pointer: {message}"
        );
    }

    // Nothing was approved, so nothing was released and nothing was recorded.
    let audit = fixture.audit_log();
    assert!(!audit.contains("reveal.released"), "{audit}");
    assert!(!audit.contains("totp.released"), "{audit}");
    assert!(!audit.contains(SECRET), "{audit}");
}

#[test]
fn parser_refusals_are_json_on_stdout_with_exit_nine() {
    let fixture = fixture(true);

    for (label, args, code) in [
        (
            "no field",
            vec![
                "access",
                "reveal",
                LOGIN,
                "--expect-version",
                "0123456789abcdef",
            ],
            "invalid_value",
        ),
        (
            "no token",
            vec!["access", "reveal", LOGIN, "--field", "password"],
            "invalid_value",
        ),
        (
            "bad token",
            vec![
                "access",
                "reveal",
                LOGIN,
                "--field",
                "password",
                "--expect-version",
                "nothex",
            ],
            "invalid_version",
        ),
        (
            "totp with field",
            vec!["access", "totp", TOTP, "--field", "totp"],
            "invalid_value",
        ),
        (
            "unknown verb",
            vec!["access", "reveal-all", LOGIN],
            "invalid_value",
        ),
        (
            "unknown flag",
            vec!["access", "status", "--all"],
            "invalid_value",
        ),
        (
            "fields with field",
            vec!["access", "fields", LOGIN, "--field", "password"],
            "invalid_value",
        ),
    ] {
        let output = fixture.run(&args);
        assert_refusal(label, &output, code, 9);
    }

    // `--help` and a bare group are the documented escape hatch, exit 0.
    for args in [vec!["access"], vec!["access", "--help"]] {
        let usage = fixture.run(&args);
        assert_eq!(usage.status.code(), Some(0), "{}", stderr_of(&usage));
        assert!(stdout_of(&usage).contains("symvault access status"));
        // S9 and S10 extend the same block: the four S8 verbs are still named,
        // and the hidden group is still absent from the frozen artifacts
        // (asserted by `the_group_stays_hidden_from_help_and_completion`).
        assert!(stdout_of(&usage).contains("symvault access reveal"));
        assert!(stdout_of(&usage).contains("symvault access copy"));
        assert!(stdout_of(&usage).contains("symvault access set"));
    }
}

#[test]
fn the_group_stays_hidden_from_help_and_completion() {
    let fixture = fixture(true);

    let root_help = fixture.run(&["--help"]);
    assert_eq!(
        root_help.status.code(),
        Some(0),
        "{}",
        stderr_of(&root_help)
    );
    // The word "access" appears in prose ("Auth & Access:"); a hidden command
    // would appear as a command row, which is what must not exist.
    assert!(
        !stdout_of(&root_help).lines().any(|line| {
            let row = line.trim_start();
            row == "access" || row.starts_with("access ")
        }),
        "the frozen root help must name no hidden command:\n{}",
        stdout_of(&root_help)
    );
    assert!(!stdout_of(&root_help).contains("symvault access"));

    let complete = bare_command(&fixture.root)
        .args(["__complete", ""])
        .output()
        .expect("run symvault");
    assert_eq!(complete.status.code(), Some(0), "{}", stderr_of(&complete));
    assert!(
        !stdout_of(&complete)
            .lines()
            .any(|line| line.starts_with("access\t")),
        "the completion protocol must not offer the hidden group: {}",
        stdout_of(&complete)
    );

    // The `help` topic walk does not know the group either: Go's cobra prints
    // the unknown topic it walked to stderr and still exits 0.
    let topic = fixture.run(&["help", "access"]);
    assert_eq!(topic.status.code(), Some(0), "{}", stderr_of(&topic));
    assert!(
        stderr_of(&topic).contains("Unknown help topic"),
        "{}",
        stderr_of(&topic)
    );
}

#[test]
fn a_leading_vault_flag_selects_the_vault_the_operation_reads() {
    // The same command without the flag would resolve `~/.symvault`; the entry
    // exists only in the fixture, so a success proves the flag was honoured.
    let fixture = fixture(true);
    let fields = fixture.run(&["access", "fields", LOGIN, "--json"]);
    assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));
    assert_eq!(json_of(&fields)["path"], LOGIN);
}
