//! V1 slice S6: the second half of the CLI asks the gate before it decrypts.
//!
//! What this file proves, one case per command (design §5.3, §5.6, §5.8, §6.8,
//! §10.1 S6):
//!
//! * `find --scope values` refuses in a `required` vault **before** the first
//!   decrypt: exit 5, empty stdout, the §5.3 sentence, no value in stderr and no
//!   `released` row;
//! * `find --scope paths` (the default) and `find --url` in that scope stay
//!   ungated and never read a value — `--url` in the path scope is refused with
//!   the one-line pointer to `--scope values`, not with a decrypt;
//! * `template generate` refuses before resolving a reference, while
//!   `--dry-run` renders `***` and asks nothing;
//! * `token new` and `token rotate` refuse, and in particular a rotation prints
//!   no raw token when the approval is unavailable;
//! * `recipients add` refuses and leaves `recipients.txt` untouched;
//! * `broker` refuses before its listener exists (§5.8: the human-started CLI
//!   broker is still an approval, not an exception from the gate);
//! * a gate-off vault releases the same values through `find --scope values`
//!   and `template generate`, so the approved path still works end to end.
//!
//! No case reaches a real approval sheet: a `required` gate in a `CI=1` process
//! has no usable method by construction (`value_gate::availability`).
//!
//! Every child is spawned with `env_clear()` and therefore carries the guard
//! pair (`CI=1`, `SYMVAULT_TEST_KEYRING=memory`) explicitly.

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
const SECRET: &str = "S6-Canary-SECRET-5911";
const USERNAME: &str = "s6-user";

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
        .env("EDITOR", "/usr/bin/true")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_NO_ENV_WARNING", "1")
        // The guard pair: never the real login keychain, and a CI process that
        // can never present an approval sheet.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("--vault")
        .arg(vault)
        .current_dir(root);
    command
}

fn fixture(gate_off: bool) -> Fixture {
    let root = test_temp_root::TempRoot::existing("symvault-s6-");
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
    }
    let encrypted = fs::read(fixture.vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    let identity: Identity = decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
    write_entry(&fixture.vault, &identity, "s6/login", rich_fields());
    write_entry(&fixture.vault, &identity, "s6/mail", mail_fields());
    fixture
}

fn rich_fields() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([
        ("password".to_owned(), serde_json::json!(SECRET)),
        ("username".to_owned(), serde_json::json!(USERNAME)),
        (
            "url".to_owned(),
            serde_json::json!("https://example.test/login"),
        ),
    ])
}

fn mail_fields() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([
        ("password".to_owned(), serde_json::json!("second-value")),
        (
            "url".to_owned(),
            serde_json::json!("https://mail.example.test/"),
        ),
    ])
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

/// The fixture vault's identity, read the way the fixture built it.
fn identity_of(vault: &Path) -> Identity {
    let encrypted = fs::read(vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    decrypt_identity(&encrypted, &passphrase).expect("decrypt identity")
}

/// An entry whose *decryption* is observable: the plaintext exceeds the
/// structural nesting budget, so any read of it aborts with a resource failure.
/// A test that expects a gate refusal can therefore prove that nothing
/// decrypted the vault before the approval.
fn write_decrypt_canary(vault: &Path, identity: &Identity, path: &str) {
    let mut data = serde_json::json!({"note": "canary"});
    for _ in 0..symvault_store::MAX_ENTRY_DEPTH + 4 {
        data = serde_json::json!({"a": data});
    }
    let plaintext = serde_json::json!({"data": data}).to_string();
    let recipient = symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(identity))
        .expect("canary recipient");
    let ciphertext =
        symvault_crypto::encrypt(plaintext.as_bytes(), &[recipient]).expect("canary ciphertext");
    fs::write(
        vault.join("entries").join(format!("{path}.age")),
        ciphertext,
    )
    .expect("canary entry");
}

/// The refusal every gated S6 command must produce in a `required` vault: exit
/// 5, nothing on stdout, the §5.3 sentence, and no value in stderr.
fn assert_refused(label: &str, output: &Output) {
    let stderr = stderr_of(output);
    assert_eq!(
        output.status.code(),
        Some(5),
        "{label}: expected approval_unavailable (5), stderr: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: a refusal must not write stdout, got {:?}",
        stdout_of(output)
    );
    assert!(
        stderr.contains("needs approval at this Mac"),
        "{label}: missing the §5.3 sentence: {stderr}"
    );
    assert!(
        stderr.contains("security.value_approval: off"),
        "{label}: missing the agent-vault pointer: {stderr}"
    );
    assert!(
        !stderr.contains(SECRET) && !stderr.contains(USERNAME),
        "{label}: refusal leaked a value: {stderr}"
    );
}

/// The gate audit trail (`audit-symvault.log`) contains no `released` row.
///
/// A refusal never asks, so it never releases; an `off` gate issues the
/// capability with `ApprovalMethod::None` and appends no row either
/// (`ApprovedCall::record_release`, design §5.3).
fn assert_no_release_row(vault: &Path) {
    let audit = vault.join("audit-symvault.log");
    if !audit.exists() {
        return;
    }
    let rows = fs::read_to_string(&audit).expect("audit");
    for row in rows.lines() {
        assert!(
            !row.contains(".released\""),
            "a refused release must not be audited as released: {row}"
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn find_in_the_value_scope_refuses_before_the_first_decrypt() {
    let fixture = fixture(false);
    let refused = fixture.run(&["find", "--scope", "values", "S6-Canary"]);
    assert_refused("find --scope values", &refused);
    assert_no_release_row(&fixture.vault);
}

#[test]
fn find_in_the_path_scope_needs_no_approval_and_reads_no_value() {
    let fixture = fixture(false);
    let paths = fixture.run(&["find", "s6/"]);
    assert_eq!(
        paths.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&paths)
    );
    let listed = stdout_of(&paths);
    assert!(listed.contains("s6/login"), "{listed}");
    assert!(
        !listed.contains(SECRET) && !listed.contains(USERNAME),
        "the path scope must not print a value: {listed}"
    );

    // The default scope is the path scope: a value can never be matched.
    let by_value = fixture.run(&["find", SECRET]);
    assert_eq!(
        by_value.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&by_value)
    );
    assert!(
        !stdout_of(&by_value).contains("s6/"),
        "the path scope matched a value: {}",
        stdout_of(&by_value)
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn find_by_url_in_the_path_scope_points_at_the_value_scope() {
    let fixture = fixture(false);
    let output = fixture.run(&["find", "--url", "example.test"]);
    let stderr = stderr_of(&output);
    assert_ne!(output.status.code(), Some(0), "must not succeed: {stderr}");
    assert!(
        stderr.contains("--scope values"),
        "missing the value-scope pointer: {stderr}"
    );
    assert!(!stderr.contains(SECRET), "leaked a value: {stderr}");
    assert!(output.stdout.is_empty(), "{}", stdout_of(&output));

    let refused = fixture.run(&["find", "--url", "example.test", "--scope", "values"]);
    assert_refused("find --url --scope values", &refused);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn find_by_url_refuses_before_the_url_filter_decrypts_anything() {
    let fixture = fixture(false);
    // Review S6-I1: the `--url` filter compares the stored `url` value, so it
    // must be answered *inside* the gated value pass. A canary entry that
    // aborts on decryption makes a pre-grant read visible: had the filter
    // decrypted the vault first, the search would fail with the canary's
    // structural error instead of the §5.3 refusal.
    write_decrypt_canary(&fixture.vault, &identity_of(&fixture.vault), "canary");

    let refused = fixture.run(&["find", "--url", "example.test", "--scope", "values"]);
    assert_refused("find --url --scope values", &refused);
    let stderr = stderr_of(&refused);
    assert!(
        !stderr.contains("nesting depth") && !stderr.contains("canary"),
        "the url filter decrypted before the approval: {stderr}"
    );
    assert_no_release_row(&fixture.vault);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn find_by_url_with_a_query_refuses_before_the_url_filter_decrypts_anything() {
    let fixture = fixture(false);
    write_decrypt_canary(&fixture.vault, &identity_of(&fixture.vault), "canary");
    let refused = fixture.run(&[
        "find",
        "S6-Canary",
        "--url",
        "example.test",
        "--scope",
        "values",
    ]);
    assert_refused("find <query> --url --scope values", &refused);
    let stderr = stderr_of(&refused);
    assert!(
        !stderr.contains("nesting depth") && !stderr.contains("canary"),
        "the url filter decrypted before the approval: {stderr}"
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn template_generate_refuses_before_resolving_a_reference() {
    let fixture = fixture(false);
    let refused = fixture.run(&["template", "generate", "--type", "env", "--prefix", "s6/"]);
    assert_refused("template generate", &refused);
    assert_no_release_row(&fixture.vault);
}

#[test]
fn template_generate_dry_run_asks_nothing_and_prints_only_masks() {
    let fixture = fixture(false);
    let output = fixture.run(&[
        "template",
        "generate",
        "--type",
        "env",
        "--prefix",
        "s6/",
        "--dry-run",
    ]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "dry run must not need an approval, stderr: {}",
        stderr_of(&output)
    );
    let rendered = stdout_of(&output);
    assert!(rendered.contains("***"), "{rendered}");
    assert!(
        !rendered.contains(SECRET) && !rendered.contains(USERNAME),
        "a dry run must not print a value: {rendered}"
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn token_new_and_rotate_print_no_raw_token_without_the_approval() {
    let fixture = fixture(false);
    let created = fixture.run(&["agent", "token", "new", "s6-agent", "--tools", "*"]);
    assert_refused("token new", &created);

    let rotated = fixture.run(&["agent", "token", "rotate", "s6-agent", "--tools", "*"]);
    assert_refused("token rotate", &rotated);
    // The raw token is the entry the gate protects; no part of it may appear.
    let stderr = stderr_of(&rotated);
    assert!(
        !stderr.to_lowercase().contains("token:"),
        "a refused rotation printed a token line: {stderr}"
    );
    assert_no_release_row(&fixture.vault);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn recipients_add_refuses_and_leaves_the_registry_alone() {
    let fixture = fixture(false);
    let registry = fixture.vault.join("recipients.txt");
    let before = fs::read_to_string(&registry).unwrap_or_default();
    // A real recipient: an unparsable key is refused before any approval (exit
    // 9, Go's answer), so the grant case needs a key the registry would accept.
    let other = symvault_crypto::recipient_string(&symvault_crypto::generate_identity());
    let refused = fixture.run(&["recipients", "add", &other]);
    assert_refused("recipients add", &refused);
    let after = fs::read_to_string(&registry).unwrap_or_default();
    assert_eq!(before, after, "a refused grant must not touch the registry");
    assert!(!after.contains(&other), "the recipient was added: {after}");
}

#[test]
fn a_required_vault_refuses_device_pair_and_accept() {
    let fixture = fixture(false);
    let config_path = fixture.vault.join("config.yaml");
    let config = fs::read_to_string(&config_path).unwrap();
    fs::write(
        config_path,
        format!("{config}security:\n  value_approval: required\n"),
    )
    .unwrap();
    let pairing = fixture.vault.join(".symvault/pairing");
    assert_refused("device pair", &fixture.run(&["device", "pair"]));
    assert!(!pairing.exists());

    let recipient = symvault_crypto::recipient_string(&symvault_crypto::generate_identity());
    let token = symvault_sync::pairing::generate_token().unwrap();
    let response = symvault_sync::pairing::JoinResponse {
        token: token.clone(),
        public_key: recipient,
        name: "inventory-fixture".to_owned(),
        ..Default::default()
    };
    fs::create_dir_all(&pairing).unwrap();
    let artifact = pairing.join(format!("{token}-response.json"));
    fs::write(
        &artifact,
        symvault_sync::pairing::marshal_join_response(&response).unwrap(),
    )
    .unwrap();
    let recipients = fixture.vault.join("recipients.txt");
    let read_registry = || match fs::read(&recipients) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("read recipients: {error}"),
    };
    let before = read_registry();
    let ciphertext = fixture.vault.join("entries/s6/login.age");
    let encrypted = fs::read(&ciphertext).unwrap();
    let output = fixture.run(&["device", "accept", &token]);
    assert_eq!(output.status.code(), Some(5), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("needs approval"));
    for value in [SECRET, USERNAME] {
        assert!(!stdout_of(&output).contains(value));
        assert!(!stderr_of(&output).contains(value));
    }
    assert_eq!(read_registry(), before);
    assert_eq!(fs::read(ciphertext).unwrap(), encrypted);
    assert!(artifact.exists());
    assert_no_release_row(&fixture.vault);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn broker_refuses_before_its_listener_exists() {
    let fixture = fixture(false);
    let refused = fixture.run(&["broker"]);
    assert_refused("broker", &refused);
    // Nothing is listening: the refusal comes from the approval, not from a
    // running broker that then found nothing to inject.
    let stderr = stderr_of(&refused);
    assert!(
        !stderr.contains("listening"),
        "the broker started a listener before the approval: {stderr}"
    );
}

#[test]
fn a_gate_off_vault_releases_values_through_find_and_template() {
    let fixture = fixture(true);
    let found = fixture.run(&["find", "--scope", "values", "S6-Canary"]);
    assert_eq!(
        found.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&found)
    );
    assert!(
        stdout_of(&found).contains("s6/login"),
        "{}",
        stdout_of(&found)
    );

    let rendered = fixture.run(&["template", "generate", "--type", "env", "--prefix", "s6/"]);
    assert_eq!(
        rendered.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&rendered)
    );
    let text = stdout_of(&rendered);
    assert!(
        text.contains(SECRET),
        "the approved render is empty: {text}"
    );

    // The released row is the fail-closed record of the release itself (design
    // §6.5): an `off` gate still appends it, which is what makes the audit
    // trail show every value that left the vault, approved by a sheet or not.
    let audit = fs::read_to_string(fixture.vault.join("audit-symvault.log")).unwrap_or_default();
    assert!(
        audit.contains(".released\""),
        "a release must be audited even under an off gate: {audit}"
    );
}
