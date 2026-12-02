//! V1 slices S9 and S10: `access copy`, `clipboard-clear`, `set` and `create`
//! end to end (design §6.4, §6.7, §10.1 rows S9 and S10).
//!
//! What this file proves, through the real binary:
//!
//! * a `copy` on a gate-`required` vault is refused with `approval_unavailable`
//!   (exit 5), one JSON document on stdout and an empty stderr, **before** any
//!   pasteboard write: no copy record and no `copy.released` audit row exist
//!   afterwards;
//! * `clipboard-clear` refuses an unknown, absent or malformed copy id with the
//!   §6.6 envelope and touches no pasteboard (there is no record to clear, and
//!   the guard rule is "clear only what this vault wrote");
//! * `set` writes one field with compare-and-set on the ciphertext token, needs
//!   **no** approval (a write releases nothing) and answers with the §6.7
//!   receipt `{ok, path, field, version, verified, field_count, req_id}` — the
//!   contract that replaces the Desktop's `***` comparison (§7.2);
//! * a stale `--expect-version` is `entry_changed` (exit 1) and changes nothing;
//! * `set --clear` removes an ordinary field, refuses the type's own primary
//!   field (`required_field`, exit 9) and refuses a field the entry does not
//!   have (`field_not_found`, exit 2);
//! * an empty stdin is never a clear (`invalid_value`, exit 9);
//! * `create` writes a new entry from a JSON object, refuses an existing path
//!   (`entry_exists`, exit 9) and refuses the reserved `_config/` prefix — for
//!   `create` **and** for `set`;
//! * no receipt and no refusal carries a value.
//!
//! No case reaches a real pasteboard or a real approval sheet. The copy tail
//! itself — audit row, single concealed write, ledger record, clearer, guarded
//! clear — is covered with fakes in `crates/symvault-cli/src/access_commands.rs`
//! (unit tests), and the real pasteboard stays with the `#[ignore]`d attended
//! test at the bottom of this file. Every child is spawned with `env_clear()`
//! and therefore carries the guard pair (`CI=1`, `SYMVAULT_TEST_KEYRING=memory`)
//! explicitly, plus the fixture's own vault path — never the real vault, never
//! the login keychain.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
const SECRET: &str = "S9-Canary-SECRET-4417";
const USERNAME: &str = "s9-user";
const LOGIN: &str = "s9/login";
const TYPED: &str = "s9/typed";
const TYPED_NO_PASSWORD: &str = "s9/typed-no-password";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

impl Fixture {
    fn command(&self) -> Command {
        let mut command = bare_command(&self.root);
        command.arg("--vault").arg(&self.vault);
        command
    }

    /// Runs one `access` verb, feeding `stdin` when it is given.
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut command = self.command();
        command
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn symvault");
        if let Some(stdin) = stdin {
            // A bounded reader refuses `limit + 1` without draining the rest,
            // so the write side can see EPIPE for an oversized document. That
            // is the behaviour under test, not a harness failure.
            match child
                .stdin
                .take()
                .expect("stdin pipe")
                .write_all(stdin.as_bytes())
            {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(error) => panic!("write stdin: {error}"),
            }
        }
        child.wait_with_output().expect("run symvault")
    }

    fn audit_log(&self) -> String {
        fs::read_to_string(self.vault.join("audit-symvault.log")).unwrap_or_default()
    }

    /// Reads one entry in this process, with the fixture's own identity: the
    /// test can see what a write stored without asking for an approval.
    fn entry(&self, path: &str) -> Entry {
        let encrypted = fs::read(self.vault.join("identity.age")).expect("identity.age");
        let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
        let identity: Identity =
            decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&self.vault),
            &identity,
        )
        .expect("open vault");
        store.get(path, &identity).expect("read entry")
    }

    fn ledger_exists(&self) -> bool {
        self.vault.join(".runtime-access.clipboard.json").exists()
    }
}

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
    let root = test_temp_root::TempRoot::existing("symvault-s9-");
    fs::create_dir_all(root.join("h")).expect("home");
    let vault = root.join("vault");
    let fixture = Fixture { root, vault };
    let init = fixture.run(&["init"], None);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    if gate_off {
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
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
        "login",
        BTreeMap::from([
            ("password".to_owned(), serde_json::json!(SECRET)),
            ("username".to_owned(), serde_json::json!(USERNAME)),
        ]),
    );
    // A `password`-typed entry that has no `password` field: the existence
    // check must come before the type's own requirement (review M1).
    write_entry(
        &fixture.vault,
        &identity,
        TYPED_NO_PASSWORD,
        "password",
        BTreeMap::from([("notes".to_owned(), serde_json::json!("only a note"))]),
    );
    // A typed entry: `password` is the primary field of type `password`, so
    // `set --clear` must refuse to remove it.
    write_entry(
        &fixture.vault,
        &identity,
        TYPED,
        "password",
        BTreeMap::from([
            ("password".to_owned(), serde_json::json!("typed-canary")),
            ("notes".to_owned(), serde_json::json!("second field")),
        ]),
    );
    fixture
}

fn write_entry(
    vault: &Path,
    identity: &Identity,
    path: &str,
    secret_type: &str,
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
                    secret_type: secret_type.to_owned(),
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

fn assert_no_value(label: &str, output: &Output) {
    for value in [SECRET, USERNAME, "typed-canary"] {
        assert!(
            !stdout_of(output).contains(value),
            "{label}: stdout leaked a value: {}",
            stdout_of(output)
        );
        assert!(
            !stderr_of(output).contains(value),
            "{label}: stderr leaked a value: {}",
            stderr_of(output)
        );
    }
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

fn token_of(fixture: &Fixture, path: &str) -> String {
    let fields = fixture.run(&["access", "fields", path, "--json"], None);
    assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));
    version_token(&fields)
}

/// The receipt must be exactly the §6.7 shape and must not carry a value.
fn assert_write_receipt(label: &str, output: &Output, path: &str, field: Option<&str>) -> String {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{label}: {}",
        stderr_of(output)
    );
    let document = json_of(output);
    let object = document.as_object().expect("an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut expected = vec![
        "field_count",
        "ok",
        "path",
        "req_id",
        "schema_version",
        "verified",
        "version",
    ];
    if field.is_some() {
        expected.push("field");
    }
    expected.sort_unstable();
    assert_eq!(keys, expected, "{label}: the receipt shape is the contract");
    assert_eq!(document["schema_version"], 1, "{label}");
    assert_eq!(document["path"], path, "{label}");
    assert_eq!(document["ok"], true, "{label}");
    assert_eq!(document["verified"], true, "{label}");
    if let Some(field) = field {
        assert_eq!(document["field"], field, "{label}");
    }
    let token = document["version"].as_str().expect("version").to_owned();
    assert_eq!(
        token.len(),
        16,
        "{label}: a version token is 16 hex characters"
    );
    assert!(
        document["req_id"].as_str().is_some_and(|id| id.len() == 32),
        "{label}: the receipt shares one request id: {document}"
    );
    assert_no_value(label, output);
    token
}

#[test]
fn copy_is_refused_without_approval_before_any_pasteboard_write() {
    let fixture = fixture(false);
    let token = token_of(&fixture, LOGIN);

    for (label, args) in [
        (
            "copy",
            vec![
                "access",
                "copy",
                LOGIN,
                "--field",
                "password",
                "--expect-version",
                token.as_str(),
                "--json",
            ],
        ),
        (
            "totp --copy",
            vec![
                "access",
                "totp",
                LOGIN,
                "--expect-version",
                token.as_str(),
                "--copy",
                "--json",
            ],
        ),
    ] {
        let output = fixture.run(&args, None);
        assert_refusal(label, &output, "approval_unavailable", 5);
        let message = json_of(&output)["error"]["message"]
            .as_str()
            .expect("message")
            .to_owned();
        assert!(
            message.contains("needs approval at this Mac"),
            "{label}: missing the §5.3 sentence: {message}"
        );
    }

    // Nothing was approved, so nothing was written to the pasteboard and no
    // copy record exists (design §6.5 fail-closed, §6.4).
    assert!(
        !fixture.ledger_exists(),
        "a refused copy must not record a pasteboard write"
    );
    let audit = fixture.audit_log();
    assert!(!audit.contains("copy.released"), "{audit}");
    assert!(!audit.contains("totp.released"), "{audit}");
    assert!(!audit.contains(SECRET), "{audit}");
}

#[test]
fn clipboard_clear_refuses_an_unknown_or_malformed_copy_id() {
    let fixture = fixture(true);

    // No record at all: the group cannot know what to clear and does not clear
    // "whatever is on the clipboard" (design §6.4: only a recorded write).
    let none = fixture.run(&["access", "clipboard-clear", "--json"], None);
    assert_refusal("no copy", &none, "copy_not_found", 2);

    let unknown = fixture.run(
        &[
            "access",
            "clipboard-clear",
            "--copy-id",
            "0011223344556677",
            "--json",
        ],
        None,
    );
    assert_refusal("unknown copy", &unknown, "copy_not_found", 2);

    let malformed = fixture.run(
        &["access", "clipboard-clear", "--copy-id", "nope", "--json"],
        None,
    );
    assert_refusal("malformed copy id", &malformed, "invalid_value", 9);
}

#[test]
fn recovery_token_not_found_never_falls_back_to_a_retained_copy() {
    let fixture = fixture(false);
    let ledger_path = fixture.vault.join(".runtime-access.clipboard.json");
    // Already settled so even an erroneous fallback cannot touch a pasteboard.
    let ledger = r#"{"schema_version":1,"records":[{"copy_id":"0011223344556677","expires_at":9999999999,"path":"s9/login","field":"password","cleared":true}]}"#;
    fs::write(&ledger_path, ledger).expect("synthetic copy ledger");
    let token = "0123456789abcdef0123456789abcdef";
    let output = fixture.run(
        &[
            "access",
            "clipboard-clear",
            "--recovery-token",
            token,
            "--json",
        ],
        None,
    );
    assert_refusal("unknown recovery token", &output, "copy_not_found", 2);
    assert!(!stdout_of(&output).contains(token));
    assert_eq!(fs::read_to_string(&ledger_path).expect("ledger"), ledger);

    fs::write(&ledger_path, "corrupt ledger").expect("corrupt ledger fixture");
    let unavailable = fixture.run(
        &[
            "access",
            "clipboard-clear",
            "--recovery-token",
            token,
            "--json",
        ],
        None,
    );
    assert_refusal(
        "cannot prove a match or its absence",
        &unavailable,
        "write_failed",
        1,
    );
    assert_eq!(
        fs::read_to_string(ledger_path).expect("ledger"),
        "corrupt ledger"
    );
}

#[test]
fn recovery_token_returns_the_selected_result_without_unlock_or_approval() {
    use sha2::{Digest, Sha256};

    let fixture = fixture(false);
    let token = "0123456789abcdef0123456789abcdef";
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let ledger_path = fixture.vault.join(".runtime-access.clipboard.json");
    let copy_id = "0011223344556677";
    for cleared in [true, false] {
        let ledger = serde_json::json!({"schema_version":1,"records":[
            {"copy_id":copy_id,"recovery_token_hash":hash,"expires_at":9_999_999_999_i64,
                "path":"s9/login","field":"password","cleared":cleared},
            {"copy_id":"8877665544332211","expires_at":9_999_999_999_i64,
                "path":"s9/login","field":"password","cleared":!cleared}
        ]})
        .to_string();
        fs::write(&ledger_path, &ledger).expect("synthetic copy ledger");
        // Settled records let the real binary exercise exact dispatch and the
        // output contract without using a pasteboard. CI has no approval UI.
        let result = fixture
            .command()
            .env_remove("SYMVAULT_PASSPHRASE")
            .args([
                "access",
                "clipboard-clear",
                "--recovery-token",
                token,
                "--json",
            ])
            .output()
            .expect("run locked clipboard-clear");
        assert_eq!(result.status.code(), Some(i32::from(!cleared)));
        assert!(result.stderr.is_empty());
        let mut expected =
            serde_json::json!({"schema_version":1,"copy_id":copy_id,"cleared":cleared});
        if !cleared {
            expected["code"] = serde_json::json!("clipboard_not_ours");
        }
        assert_eq!(json_of(&result), expected);
        assert_eq!(fs::read_to_string(&ledger_path).expect("ledger"), ledger);
    }
}

#[test]
fn recovery_token_validation_and_conflicts_are_value_free() {
    let fixture = fixture(false);
    let version = token_of(&fixture, LOGIN);
    for malformed in [
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789abcdef0123456789abcdeg",
        "--version",
        "--help",
    ] {
        for args in [
            vec![
                "access",
                "clipboard-clear",
                "--recovery-token",
                malformed,
                "--json",
            ],
            vec![
                "access",
                "copy",
                LOGIN,
                "--field",
                "password",
                "--expect-version",
                &version,
                "--recovery-token",
                malformed,
                "--json",
            ],
        ] {
            let output = fixture.run(&args, None);
            assert_refusal("malformed recovery token", &output, "invalid_value", 2);
            assert!(!stdout_of(&output).contains(malformed));
        }
    }

    let token = "0123456789abcdef0123456789abcdef";
    for conflict in [
        vec!["--copy-id", "0011223344556677"],
        vec!["--clearer"],
        vec!["--clearer=false"],
    ] {
        let mut args = vec![
            "access",
            "clipboard-clear",
            "--recovery-token",
            token,
            "--json",
        ];
        args.extend(conflict);
        let output = fixture.run(&args, None);
        assert_refusal("conflicting clear selectors", &output, "invalid_value", 9);
        assert!(
            json_of(&output)["error"]["message"]
                .as_str()
                .expect("message")
                .contains("cannot be combined")
        );
        assert!(!stdout_of(&output).contains(token));
    }
    assert!(!fixture.ledger_exists());
}

#[test]
fn set_writes_one_field_with_a_verified_receipt_and_no_approval() {
    // A `required` gate must not block a write: nothing is released (design
    // §6.7 lists no approval for `set`).
    let fixture = fixture(false);
    let before = token_of(&fixture, LOGIN);

    let output = fixture.run(
        &[
            "access",
            "set",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &before,
            "--json",
        ],
        Some("set-by-slice-nine\n"),
    );
    let after = assert_write_receipt("set", &output, LOGIN, Some("password"));
    assert_ne!(after, before, "the ciphertext token moved");
    assert_eq!(json_of(&output)["field_count"], 2);

    // The stored value is exactly the bytes on stdin, minus the one trailing
    // newline the shell added — and only that field moved. The read happens in
    // this process against the fixture's own vault: the `required` gate still
    // refuses a `reveal` (that is S8's contract), and a test must not fake one.
    let stored = fixture.entry(LOGIN);
    assert_eq!(
        stored
            .data
            .get("password")
            .map(|value| value.expose_secret()),
        Some(&serde_json::json!("set-by-slice-nine"))
    );
    assert_eq!(
        stored
            .data
            .get("username")
            .map(|value| value.expose_secret()),
        Some(&serde_json::json!(USERNAME))
    );

    // No approval ran, so no approval row exists; a write is recorded as a
    // write, not as a release.
    let audit = fixture.audit_log();
    for marker in ["approval.set", "approval.create", "set.released"] {
        assert!(!audit.contains(marker), "{marker}: {audit}");
    }
}

#[test]
fn a_stale_expect_version_is_entry_changed_and_changes_nothing() {
    let fixture = fixture(true);
    let token = token_of(&fixture, LOGIN);
    let drifted = stale(&token);

    let output = fixture.run(
        &[
            "access",
            "set",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &drifted,
            "--json",
        ],
        Some("must-not-land\n"),
    );
    assert_refusal("stale set", &output, "entry_changed", 1);
    // A refused write leaves the value alone…
    let reveal = fixture.run(
        &[
            "access",
            "reveal",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &token,
        ],
        None,
    );
    assert_eq!(stdout_of(&reveal), format!("{SECRET}\n"));
    // …and the token is unchanged.
    assert_eq!(token_of(&fixture, LOGIN), token);
}

#[test]
fn set_clear_removes_an_ordinary_field_and_refuses_a_required_one() {
    let fixture = fixture(true);
    let token = token_of(&fixture, LOGIN);
    let output = fixture.run(
        &[
            "access",
            "set",
            LOGIN,
            "--field",
            "username",
            "--clear",
            "--expect-version",
            &token,
            "--json",
        ],
        None,
    );
    let after = assert_write_receipt("clear", &output, LOGIN, Some("username"));
    assert_eq!(json_of(&output)["field_count"], 1);

    // The type's own primary field is not removable.
    let typed = token_of(&fixture, TYPED);
    let refused = fixture.run(
        &[
            "access",
            "set",
            TYPED,
            "--field",
            "password",
            "--clear",
            "--expect-version",
            &typed,
            "--json",
        ],
        None,
    );
    assert_refusal("required field", &refused, "required_field", 9);
    assert_eq!(token_of(&fixture, TYPED), typed, "nothing was written");

    // A field the entry does not have is a miss, not a silent success: a caller
    // whose token names a different entry must learn that.
    let absent = fixture.run(
        &[
            "access",
            "set",
            TYPED,
            "--field",
            "no-such-field",
            "--clear",
            "--expect-version",
            &typed,
            "--json",
        ],
        None,
    );
    assert_refusal("absent field", &absent, "field_not_found", 2);

    // The other field of the typed entry is still clearable.
    let notes = fixture.run(
        &[
            "access",
            "set",
            TYPED,
            "--field",
            "notes",
            "--clear",
            "--expect-version",
            &typed,
            "--json",
        ],
        None,
    );
    assert_write_receipt("clear notes", &notes, TYPED, Some("notes"));
    let _ = after;
}

#[test]
fn an_empty_stdin_is_never_a_clear() {
    let fixture = fixture(true);
    let token = token_of(&fixture, LOGIN);
    let output = fixture.run(
        &[
            "access",
            "set",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &token,
            "--json",
        ],
        Some(""),
    );
    assert_refusal("empty stdin", &output, "invalid_value", 9);
    assert_eq!(token_of(&fixture, LOGIN), token);

    // A NUL byte is refused before the vault is opened, too.
    let nul = fixture.run(
        &[
            "access",
            "set",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &token,
            "--json",
        ],
        Some("a\0b"),
    );
    assert_refusal("nul byte", &nul, "invalid_value", 9);
}

#[test]
fn create_writes_a_new_entry_and_refuses_an_existing_path() {
    let fixture = fixture(false);
    let path = "s9/created";

    let output = fixture.run(
        &[
            "access", "create", path, "--type", "api_key", "--tags", "work,ops", "--json",
        ],
        Some(r#"{"api_key":"created-canary","note":"hello"}"#),
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let document = json_of(&output);
    assert_eq!(document["path"], path);
    assert_eq!(document["schema_version"], 1);
    assert_eq!(document["field_count"], 2);
    assert_eq!(document["verified"], true);
    assert!(document.get("field").is_none(), "a create has no one field");
    let token = document["version"].as_str().expect("version").to_owned();
    assert_eq!(
        token_of(&fixture, path),
        token,
        "the receipt names the new token"
    );

    // The stored bytes, the type and the tags are what the receipt claims. The
    // read happens in this process against the fixture's own vault, so the
    // `required` gate is not bypassed: no approval is asked and none is faked.
    let stored = fixture.entry(path);
    assert_eq!(
        stored
            .data
            .get("api_key")
            .map(|value| value.expose_secret()),
        Some(&serde_json::json!("created-canary"))
    );
    assert_eq!(
        stored.secret_metadata.secret_type, "api_key",
        "the type flag reached the entry"
    );
    assert_eq!(stored.metadata.tags, ["work", "ops"]);
    assert_eq!(stored.metadata.write_history.len(), 1);
    assert_eq!(stored.metadata.write_history[0].action, "create");

    // A second create of the same path never overwrites.
    let again = fixture.run(
        &["access", "create", path, "--json"],
        Some(r#"{"api_key":"other"}"#),
    );
    assert_refusal("existing path", &again, "entry_exists", 9);

    // Shape refusals never reach the vault.
    for (label, stdin) in [
        ("not json", "api_key=value"),
        ("not an object", r#"["a"]"#),
        ("not a string", r#"{"api_key":42}"#),
        ("empty object", "{}"),
    ] {
        let refused = fixture.run(&["access", "create", "s9/never", "--json"], Some(stdin));
        assert_refusal(label, &refused, "invalid_value", 9);
    }
    let missing = fixture.run(&["access", "fields", "s9/never", "--json"], None);
    assert_refusal("nothing was created", &missing, "entry_not_found", 2);
}

#[test]
fn the_reserved_config_prefix_is_never_written() {
    let fixture = fixture(true);
    // The S18 migration keeps config secrets under `_config/`; a user write
    // there could silently replace the value `config.yaml` resolves.
    let created = fixture.run(
        &["access", "create", "_config/mcp.example.api_key", "--json"],
        Some(r#"{"api_key":"nope"}"#),
    );
    assert_refusal("create under _config/", &created, "invalid_value", 9);

    let token = token_of(&fixture, LOGIN);
    let set = fixture.run(
        &[
            "access",
            "set",
            "_config/mcp.example.api_key",
            "--field",
            "api_key",
            "--expect-version",
            &token,
            "--json",
        ],
        Some("nope"),
    );
    assert_refusal("set under _config/", &set, "invalid_value", 9);

    let clear = fixture.run(
        &[
            "access",
            "set",
            "_config/mcp.example.api_key",
            "--field",
            "api_key",
            "--clear",
            "--expect-version",
            &token,
            "--json",
        ],
        None,
    );
    assert_refusal("clear under _config/", &clear, "invalid_value", 9);

    let missing = fixture.run(
        &["access", "fields", "_config/mcp.example.api_key", "--json"],
        None,
    );
    assert_refusal("nothing exists there", &missing, "entry_not_found", 2);

    // Review I4: one storage location on a case-insensitive volume, many
    // spellings. Every one of them is refused before the vault is opened, so
    // the token is deliberately stale: a write that got as far as the store
    // would answer `entry_changed` instead.
    for spelling in [
        "_CONFIG/mcp.example.api_key",
        "_Config/mcp.example.api_key",
        "./_config/mcp.example.api_key",
        "_config//mcp.example.api_key",
        "_config\\mcp.example.api_key",
    ] {
        let created = fixture.run(
            &["access", "create", spelling, "--json"],
            Some(r#"{"api_key":"nope"}"#),
        );
        assert_refusal(spelling, &created, "invalid_value", 9);
        let set = fixture.run(
            &[
                "access",
                "set",
                spelling,
                "--field",
                "api_key",
                "--expect-version",
                &token,
                "--json",
            ],
            Some("nope"),
        );
        assert_refusal(spelling, &set, "invalid_value", 9);
        let clear = fixture.run(
            &[
                "access",
                "set",
                spelling,
                "--field",
                "api_key",
                "--clear",
                "--expect-version",
                &token,
                "--json",
            ],
            None,
        );
        assert_refusal(spelling, &clear, "invalid_value", 9);
    }
}

/// Review S9/S10 I7: `set` and `create` read stdin through explicit ceilings,
/// so an unbounded document cannot be buffered before the vault is opened.
#[test]
fn an_oversized_stdin_is_refused_before_the_vault_is_opened() {
    let fixture = fixture(true);
    let token = token_of(&fixture, LOGIN);

    let oversized_value = "a".repeat(5_000);
    let set = fixture.run(
        &[
            "access",
            "set",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &token,
            "--json",
        ],
        Some(&oversized_value),
    );
    assert_refusal("oversized set", &set, "invalid_value", 9);
    assert_eq!(
        token_of(&fixture, LOGIN),
        token,
        "nothing was written by the refused set"
    );

    let huge_document = format!(r#"{{"notes":"{}"}}"#, "b".repeat(70 * 1024));
    let create = fixture.run(
        &["access", "create", "s9/oversized", "--json"],
        Some(&huge_document),
    );
    assert_refusal("oversized create", &create, "invalid_value", 9);
    let missing = fixture.run(&["access", "fields", "s9/oversized", "--json"], None);
    assert_refusal("nothing was created", &missing, "entry_not_found", 2);
}

/// Review S9/S10 M3: a typed create must carry its own primary field, and a
/// TOTP seed is not a scalar create target.
#[test]
fn a_typed_create_needs_its_primary_field_and_refuses_a_totp_seed() {
    let fixture = fixture(true);

    let missing_primary = fixture.run(
        &[
            "access",
            "create",
            "s9/api-typed",
            "--type",
            "api_key",
            "--json",
        ],
        Some(r#"{"note":"no api key here"}"#),
    );
    assert_refusal(
        "typed create without its field",
        &missing_primary,
        "required_field",
        9,
    );
    let absent = fixture.run(&["access", "fields", "s9/api-typed", "--json"], None);
    assert_refusal("nothing was created", &absent, "entry_not_found", 2);

    let totp = fixture.run(
        &[
            "access",
            "create",
            "s9/totp-by-create",
            "--type",
            "totp_seed",
            "--json",
        ],
        Some(r#"{"seed":"JBSWY3DPEHPK3PXP"}"#),
    );
    assert_refusal("totp seed on the scalar surface", &totp, "invalid_value", 9);
    let message = json_of(&totp)["error"]["message"]
        .as_str()
        .expect("message")
        .to_owned();
    assert!(
        message.contains("add --totp-secret"),
        "the refusal names the surface that enrolls a seed: {message}"
    );

    // A typed create that carries its field still passes.
    let valid = fixture.run(
        &[
            "access",
            "create",
            "s9/api-typed",
            "--type",
            "api_key",
            "--json",
        ],
        Some(r#"{"api_key":"typed-canary-2"}"#),
    );
    assert_eq!(valid.status.code(), Some(0), "{}", stderr_of(&valid));
    assert_eq!(json_of(&valid)["field_count"], 1);
}

/// Review S9/S10 M1: an absent field is a miss, whatever the type requires;
/// `custom` declares no required field, so its `password` is clearable.
#[test]
fn an_absent_primary_field_is_a_miss_and_a_custom_entry_is_clearable() {
    let fixture = fixture(true);
    let token = token_of(&fixture, TYPED_NO_PASSWORD);

    let absent = fixture.run(
        &[
            "access",
            "set",
            TYPED_NO_PASSWORD,
            "--field",
            "password",
            "--clear",
            "--expect-version",
            &token,
            "--json",
        ],
        None,
    );
    assert_refusal(
        "absent password on a password-typed entry",
        &absent,
        "field_not_found",
        2,
    );
    assert_eq!(
        token_of(&fixture, TYPED_NO_PASSWORD),
        token,
        "nothing was written"
    );

    // An untyped `create` is `custom`: no field is required, so the password it
    // was given can be cleared.
    let created = fixture.run(
        &["access", "create", "s9/custom-clear", "--json"],
        Some(r#"{"password":"custom-canary","note":"kept"}"#),
    );
    assert_eq!(created.status.code(), Some(0), "{}", stderr_of(&created));
    let custom_token = json_of(&created)["version"]
        .as_str()
        .expect("version")
        .to_owned();
    let cleared = fixture.run(
        &[
            "access",
            "set",
            "s9/custom-clear",
            "--field",
            "password",
            "--clear",
            "--expect-version",
            &custom_token,
            "--json",
        ],
        None,
    );
    assert_write_receipt(
        "custom clear",
        &cleared,
        "s9/custom-clear",
        Some("password"),
    );
    assert_eq!(json_of(&cleared)["field_count"], 1);
}

#[test]
fn the_new_verbs_stay_hidden_from_help_and_completion() {
    let fixture = fixture(true);
    let root_help = fixture.run(&["--help"], None);
    assert_eq!(
        root_help.status.code(),
        Some(0),
        "{}",
        stderr_of(&root_help)
    );
    assert!(
        !stdout_of(&root_help).contains("symvault access"),
        "the frozen root help must not name the group:\n{}",
        stdout_of(&root_help)
    );
    let complete = bare_command(&fixture.root)
        .args(["__complete", ""])
        .output()
        .expect("run symvault");
    assert!(
        !stdout_of(&complete)
            .lines()
            .any(|line| line.starts_with("access\t")),
        "the completion protocol must not offer the hidden group: {}",
        stdout_of(&complete)
    );
}

/// The one attended test: the real concealed pasteboard, the real clearer and
/// the real guarded clear.
///
/// It is `#[ignore]`d because an automated run must never touch the pasteboard
/// of the machine it runs on (design §6.4; the automated coverage of the same
/// code path is the unit suite with a scripted pasteboard). Run it by hand, on a
/// throw-away vault, with:
///
/// ```text
/// CI= SYMVAULT_TEST_KEYRING=memory cargo test -p symvault-cli \
///     --test s9_s10_access_write -- --ignored --nocapture
/// ```
#[test]
#[ignore = "touches the real pasteboard; attended run only"]
fn the_real_pasteboard_copies_and_clears_with_the_change_count_guard() {
    let fixture = fixture(true);
    let token = token_of(&fixture, LOGIN);

    let copied = fixture.run(
        &[
            "access",
            "copy",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &token,
            "--ttl",
            "2s",
            "--json",
        ],
        None,
    );
    assert_eq!(copied.status.code(), Some(0), "{}", stderr_of(&copied));
    let document = json_of(&copied);
    let copy_id = document["copy_id"].as_str().expect("copy id").to_owned();
    assert_eq!(document["ttl"], 2);
    assert_eq!(document["clearer"], true);
    assert_no_value("copy", &copied);

    let cleared = fixture.run(
        &["access", "clipboard-clear", "--copy-id", &copy_id, "--json"],
        None,
    );
    assert_eq!(cleared.status.code(), Some(0), "{}", stderr_of(&cleared));
    assert_eq!(json_of(&cleared)["copy_id"], copy_id);
    // Either this process cleared it or the detached clearer already did; both
    // answers are honest and neither destroys a newer clipboard.
    assert!(json_of(&cleared)["cleared"].is_boolean());
}
