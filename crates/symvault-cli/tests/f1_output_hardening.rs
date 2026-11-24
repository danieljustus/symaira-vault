//! V1 slice S1: F1 output hardening and the ungated metadata allow-list.
//!
//! T-F2 — F1 regressions: a nested `totp.secret` never reaches stdout or stderr
//! in text, json or yaml; `pin`, `cvv`, `otp`, `mnemonic` and
//! `private_key_b64_0000` are masked; arrays and objects are masked; every
//! branch that releases plaintext writes one `expose_plaintext` audit row.
//! T-F3 — absence tests check keys, not only values: no `has_value`/
//! `hasvalue`, no `secret`, no generated `code`, no field outside the
//! allow-list.
//! T-M9 (CLI half) — `list` emits only `path`, `auto_rotate` and `field_count`.
//!
//! Every case runs the real binary against a disposable vault created under a
//! temporary HOME; no login keychain, no operator vault.

#[path = "support/gate_off.rs"]
mod gate_off;

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;
use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DP";
const SECRET: &str = "Val-Alpha-SECRET-9001";
const PIN: &str = "246810";
const CVV: &str = "911";
const OTP: &str = "otp-SECRET-777";
const MNEMONIC: &str = "abandon ability able";
const KEY_CHUNK: &str = "QUJDREVGR0hJSktMTU5PUA";
const NESTED: &str = "nested-SECRET-42";
const ARRAY_ITEM: &str = "array-SECRET-43";

/// Every canary string a `get` must never print without `--print`, plus the
/// TOTP seed/issuer/account, which no format may print at all.
fn canaries() -> Vec<&'static str> {
    vec![
        SECRET,
        PIN,
        CVV,
        OTP,
        MNEMONIC,
        KEY_CHUNK,
        NESTED,
        ARRAY_ITEM,
        TOTP_SECRET,
        "Iss-SECRET-88",
        "acct-SECRET-89",
    ]
}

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

    fn audit_log(&self) -> Option<String> {
        fs::read_to_string(self.vault.join("audit-symvault.log")).ok()
    }
}

fn command(root: &Path, vault: &Path) -> Command {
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
        // Never the real login keychain: CI plus the in-memory keyring keep the
        // session cache, the audit HMAC key and the audit log in process.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("--vault")
        .arg(vault)
        .current_dir(root);
    command
}

fn totp_object() -> Value {
    serde_json::json!({
        "type": "totp",
        "secret": TOTP_SECRET,
        "issuer": "Iss-SECRET-88",
        "account": "acct-SECRET-89",
        "digits": 6,
        "period": 30,
        "algorithm": "SHA1",
    })
}

fn rich_fields() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("username".to_owned(), serde_json::json!("alice")),
        (
            "url".to_owned(),
            serde_json::json!("https://example.test/login"),
        ),
        ("notes".to_owned(), serde_json::json!("line one\nline two")),
        ("password".to_owned(), serde_json::json!(SECRET)),
        ("pin".to_owned(), serde_json::json!(PIN)),
        ("cvv".to_owned(), serde_json::json!(CVV)),
        ("otp".to_owned(), serde_json::json!(OTP)),
        ("mnemonic".to_owned(), serde_json::json!(MNEMONIC)),
        (
            "private_key_b64_0000".to_owned(),
            serde_json::json!(KEY_CHUNK),
        ),
        (
            "list_field".to_owned(),
            serde_json::json!([ARRAY_ITEM, "second"]),
        ),
        (
            "object_field".to_owned(),
            serde_json::json!({"inner": NESTED}),
        ),
        ("totp".to_owned(), totp_object()),
    ])
}

fn fixture() -> Fixture {
    let root = test_temp_root::TempRoot::existing("symvault-f1-");
    fs::create_dir_all(root.join("h")).expect("home");
    let vault = root.join("vault");
    let fixture = Fixture { root, vault };
    let init = fixture.run(&["init"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    // Gate-off fixture vault (design §8.1): these tests assert what a release
    // branch prints, which a `required` gate would refuse before the read.
    assert!(gate_off::apply(&fixture.vault));
    gate_off::assert_gate_off(&fixture.vault);
    let encrypted = fs::read(fixture.vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    let identity: Identity = decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
    write_entry(&fixture.vault, &identity, "vault/rich", rich_fields());
    write_entry(
        &fixture.vault,
        &identity,
        "vault/simple",
        BTreeMap::from([
            ("username".to_owned(), serde_json::json!("bob")),
            ("password".to_owned(), serde_json::json!("simple-SECRET-1")),
        ]),
    );
    fixture
}

fn write_entry(vault: &Path, identity: &Identity, path: &str, data: BTreeMap<String, Value>) {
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
                    usage_hint: "Use for authentication. Consider using a password manager or secret injection.".to_owned(),
                    auto_rotate: true,
                    ..SecretMetadata::default()
                },
                ..Entry::default()
            },
            identity,
        )
        .expect("write entry");
}

fn text_of(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_no_canary(label: &str, text: &str) {
    for canary in canaries() {
        assert!(!text.contains(canary), "{label} leaked {canary:?}:\n{text}");
    }
}

/// The decoded stable fields of every audit line.
/// The exposure rows of the log (F1 item e): the gate's own `approval.*` and
/// `<op>.released` rows share the file and are counted separately.
fn exposure_rows(fixture: &Fixture) -> Vec<Value> {
    fixture.audit_log().map_or_else(Vec::new, |log| {
        audit_rows(&log)
            .into_iter()
            .filter(|row| row["action"] == "expose_plaintext")
            .collect()
    })
}

/// The fail-closed `<op>.released` rows of the log (design §6.5).
fn released_rows(fixture: &Fixture) -> Vec<Value> {
    fixture.audit_log().map_or_else(Vec::new, |log| {
        audit_rows(&log)
            .into_iter()
            .filter(|row| {
                row["action"]
                    .as_str()
                    .is_some_and(|action| action.ends_with(".released"))
            })
            .collect()
    })
}

fn audit_rows(log: &str) -> Vec<Value> {
    log.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line JSON"))
        .collect()
}

// ---------------------------------------------------------------------------
// T-F2
// ---------------------------------------------------------------------------

#[test]
fn masked_json_and_yaml_carry_no_value_and_no_totp_seed() {
    let fixture = fixture();
    for args in [
        vec!["get", "vault/rich", "--json"],
        vec!["get", "vault/rich", "--output", "yaml"],
        vec!["get", "vault/rich", "--output", "json"],
    ] {
        let output = fixture.run(&args);
        assert!(output.status.success(), "{args:?}: {:?}", output.status);
        let text = text_of(&output);
        assert_no_canary(&format!("{args:?}"), &text);
        assert!(text.contains("***"), "{args:?} masks every value: {text}");
    }
}

#[test]
fn masked_json_masks_arrays_and_objects_and_keeps_field_names() {
    let fixture = fixture();
    let output = fixture.run(&["get", "vault/rich", "--json"]);
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).expect("json output");
    let fields = value["Fields"].as_object().expect("Fields object");
    // Field names are structural metadata: every stored name is still listed.
    assert_eq!(
        fields.keys().cloned().collect::<BTreeSet<_>>(),
        rich_fields().keys().cloned().collect::<BTreeSet<_>>()
    );
    for (name, field) in fields {
        if name == "totp" {
            continue;
        }
        assert_eq!(field, "***", "{name} must be masked");
    }
    let totp = fields["totp"].as_object().expect("structural totp object");
    assert_eq!(
        totp.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "algorithm".to_owned(),
            "digits".to_owned(),
            "period".to_owned()
        ])
    );
    // T-F3: the generated code is not in masked structured output either.
    assert_eq!(value["TOTP"], Value::Null);
    assert!(value.get("has_value").is_none());
}

#[test]
fn text_output_prints_values_but_never_the_totp_seed() {
    let fixture = fixture();
    let output = fixture.run(&["get", "vault/rich"]);
    assert!(output.status.success(), "{}", text_of(&output));
    let text = text_of(&output);
    // The text renderer is the reveal path for the entry's values …
    assert!(text.contains(SECRET), "{text}");
    assert!(text.contains("alice"), "{text}");
    // … but the seed, the issuer and the account never leave the vault.
    for forbidden in [TOTP_SECRET, "Iss-SECRET-88", "acct-SECRET-89"] {
        assert!(!text.contains(forbidden), "text output leaked {forbidden}");
    }
    assert!(text.contains("digits"), "structural totp: {text}");
    // A generated code is still available on the diagnostics line.
    assert!(text.contains("TOTP Code: "), "{text}");
}

#[test]
fn quiet_text_releases_nothing_and_prints_no_totp_code() {
    let fixture = fixture();
    let output = fixture.run(&["get", "vault/rich", "--quiet"]);
    assert!(output.status.success(), "{}", text_of(&output));
    let text = text_of(&output);
    assert!(
        output.stdout.is_empty() && output.stderr.is_empty(),
        "`get --quiet` must write nothing, got {text:?}"
    );
    assert!(
        !text.contains("TOTP Code: "),
        "a quiet run must not print a generated code: {text}"
    );
    assert_no_canary("get --quiet", &text);
    // Quiet is a non-release path: nothing was released, so nothing may be
    // recorded — and a code printed here would have been an unaudited release.
    assert!(
        fixture.audit_log().is_none(),
        "`get --quiet` wrote an exposure row"
    );
}

#[test]
fn widened_sensitive_names_guard_the_empty_value_refusal() {
    let fixture = fixture();
    for field in [
        "pin",
        "cvv",
        "otp",
        "mnemonic",
        "seed",
        "recovery_phrase",
        "auth",
    ] {
        let target = format!("vault/simple.{field}");
        let output = fixture.run(&["set", &target, "--value", ""]);
        let text = text_of(&output);
        assert!(
            !output.status.success(),
            "{field} accepted an empty value: {text}"
        );
        assert!(
            text.contains("cannot set empty value for sensitive field"),
            "{field} did not hit the sensitive-name refusal: {text}"
        );
    }
    // A non-sensitive field still accepts an explicit empty value, so the
    // widened list is a classification and not a blanket refusal.
    let output = fixture.run(&["set", "vault/simple.display_name", "--value", ""]);
    assert!(output.status.success(), "{}", text_of(&output));
}

#[test]
fn print_reveals_values_and_still_hides_the_totp_seed() {
    let fixture = fixture();
    let output = fixture.run(&["get", "vault/rich", "--json", "--print"]);
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).expect("json output");
    assert_eq!(value["Fields"]["username"], "alice");
    assert_eq!(value["Fields"]["password"], SECRET);
    let totp = value["Fields"]["totp"].as_object().expect("totp object");
    assert_eq!(
        totp.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "algorithm".to_owned(),
            "digits".to_owned(),
            "period".to_owned()
        ])
    );
    let text = text_of(&output);
    for forbidden in [TOTP_SECRET, "Iss-SECRET-88", "acct-SECRET-89"] {
        assert!(!text.contains(forbidden), "--print leaked {forbidden}");
    }
}

#[test]
fn a_field_read_is_masked_without_print() {
    let fixture = fixture();
    let output = fixture.run(&["get", "vault/rich.username", "--json"]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "\"***\"\n");
    let printed = fixture.run(&["get", "vault/rich.username", "--json", "--print"]);
    assert_eq!(String::from_utf8_lossy(&printed.stdout), "\"alice\"\n");
}

#[test]
fn every_release_branch_writes_one_exposure_row_and_masked_reads_write_none() {
    let fixture = fixture();
    // A masked structured read releases nothing.
    assert!(
        fixture
            .run(&["get", "vault/rich", "--json"])
            .status
            .success()
    );
    assert!(
        fixture.audit_log().is_none(),
        "a masked read must not record an exposure"
    );

    // The text renderer releases the values.
    assert!(fixture.run(&["get", "vault/rich"]).status.success());
    let rows = exposure_rows(&fixture);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["action"], "expose_plaintext");
    assert_eq!(rows[0]["path"], "vault/rich");
    assert_eq!(rows[0]["ok"], true);
    // The same release also wrote the fail-closed gate row, once (S5-I1).
    let released = released_rows(&fixture);
    assert_eq!(released.len(), 1, "{released:?}");
    assert_eq!(released[0]["action"], "reveal_entry.released");
    assert_eq!(released[0]["ok"], true);

    // `--print` releases them too.
    assert!(
        fixture
            .run(&["get", "vault/rich.password", "--json", "--print"])
            .status
            .success()
    );
    let rows = exposure_rows(&fixture);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1]["field"], "password");
    assert_eq!(released_rows(&fixture).len(), 2);

    // `--print --quiet` writes nothing, so it records nothing.
    assert!(
        fixture
            .run(&["get", "vault/rich", "--json", "--print", "--quiet"])
            .status
            .success()
    );
    assert_eq!(exposure_rows(&fixture).len(), 2);
    assert_eq!(
        released_rows(&fixture).len(),
        2,
        "a quiet read releases nothing and records no released row"
    );
}

#[test]
fn template_generate_and_run_record_their_releases() {
    let fixture = fixture();
    let templated = fixture.run(&[
        "template",
        "generate",
        "--type",
        "env",
        "DB_PASS=vault/rich.password",
    ]);
    assert!(templated.status.success(), "{}", text_of(&templated));
    assert!(String::from_utf8_lossy(&templated.stdout).contains(SECRET));
    let rows = exposure_rows(&fixture);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["action"], "expose_plaintext");

    let ran = fixture.run(&[
        "run",
        "--env",
        "TOKEN=vault/rich.password",
        "--",
        "/bin/sh",
        "-c",
        "test -n \"$TOKEN\"",
    ]);
    assert!(ran.status.success(), "{}", text_of(&ran));
    let rows = exposure_rows(&fixture);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1]["path"], "vault/rich.password");
    // `template generate` (S6) and `run` (S5) each append their own fail-closed
    // `released` row before the bytes leave (design §6.5, S5-I1).
    let released = released_rows(&fixture);
    assert_eq!(released.len(), 2, "{released:?}");
    assert_eq!(released[0]["action"], "template_render.released");
    assert_eq!(released[0]["ok"], true);
    assert_eq!(released[0]["path"], "vault/rich");
    assert_eq!(released[1]["action"], "run.released");
    assert_eq!(released[1]["ok"], true);
}

// ---------------------------------------------------------------------------
// T-F3 and T-M9 (CLI)
// ---------------------------------------------------------------------------

#[test]
fn list_json_emits_only_the_metadata_allow_list() {
    let fixture = fixture();
    let output = fixture.run(&["list", "--json"]);
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).expect("list json");
    let entries = value.as_array().expect("array of entries");
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let object = entry.as_object().expect("entry object");
        assert_eq!(
            object.keys().cloned().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "path".to_owned(),
                "auto_rotate".to_owned(),
                "field_count".to_owned()
            ]),
            "{entry}"
        );
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    for forbidden in [
        "has_value",
        "hasvalue",
        "usage_hint",
        "usagehint",
        "\"type\"",
    ] {
        assert!(!text.contains(forbidden), "list leaked {forbidden}: {text}");
    }
    assert_no_canary("list --json", &text);
}

#[test]
fn list_yaml_keys_are_the_allow_list_too() {
    let fixture = fixture();
    let output = fixture.run(&["list", "--output", "yaml"]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    for forbidden in ["hasvalue", "usagehint", "type:"] {
        assert!(!text.contains(forbidden), "list yaml leaked {forbidden}");
    }
    assert!(text.contains("fieldcount:"), "{text}");
    assert_no_canary("list yaml", &text);
}

#[test]
fn no_output_surface_carries_a_value_derived_key() {
    let fixture = fixture();
    for args in [
        vec!["get", "vault/rich", "--json"],
        vec!["get", "vault/rich", "--output", "yaml"],
        vec!["find", "rich", "--json"],
        vec!["list", "--json"],
    ] {
        let output = fixture.run(&args);
        assert!(output.status.success(), "{args:?}: {}", text_of(&output));
        let text = text_of(&output);
        for forbidden in [
            "\"has_value\"",
            "hasvalue:",
            "\"secret\"",
            "secret:",
            "\"code\"",
            TOTP_SECRET,
        ] {
            assert!(
                !text.contains(forbidden),
                "{args:?} emitted {forbidden}: {text}"
            );
        }
    }
}
