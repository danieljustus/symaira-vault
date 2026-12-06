//! Issue #1638 and #1678: the `access` verbs that cannot prompt.
//!
//! * `access set` and `access create` carry their payload on stdin, so a vault
//!   without a session is `locked` (exit 4) with the §6.6 envelope, an empty
//!   stderr and no write. The pipe is read once — as the value/JSON document —
//!   and never as a passphrase answer (the old path read it a second time and
//!   answered EOF, exit 1 `unlock_failed`).
//! * `access migrate --to <agent-vault>` opens the target **before** it asks
//!   for the source approval: a locked target is `locked` (exit 4) with a hint
//!   naming `symvault --vault <agent-dir> unlock`, and no
//!   `approval.migrate.requested`/`granted` row or `migrate.released` row is
//!   written, so the main vault's approval is never spent on a migration that
//!   cannot complete.
//!
//! Every child runs with `env_clear()` and the guard pair (`CI=1`,
//! `SYMVAULT_TEST_KEYRING=memory`), against throwaway vaults under a temp root
//! — never the real vault, never the login keychain. A child gets no
//! `SYMVAULT_PASSPHRASE` unless the case is a control; those unlock through the
//! vault's own `config.yaml`, exactly as an interactive shell would.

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
const SECRET: &str = "locked-canary-SECRET-7702";
const LOGIN: &str = "locked/login";

/// A temp root, its home directory and the vault paths created inside it.
struct Sandbox {
    root: test_temp_root::TempRoot,
}

impl Sandbox {
    fn new() -> Self {
        let root = test_temp_root::TempRoot::existing("symvault-access-locked-");
        fs::create_dir_all(root.join("h")).expect("home");
        Self { root }
    }

    fn vault(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Runs one child against `vault`. `unlocked` supplies the environment
    /// passphrase; without it the child has no passphrase source at all and the
    /// memory test keyring holds no session.
    fn run(&self, vault: &Path, args: &[&str], stdin: Option<&str>, unlocked: bool) -> Output {
        let home = self.root.join("h");
        let mut command = Command::new(BIN);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".data"))
            .env("XDG_STATE_HOME", home.join(".state"))
            .env("TMPDIR", &*self.root)
            .env("TZ", "UTC")
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            // Penetration-test style opt-in for the *control* commands only:
            // without `SYMVAULT_PASSPHRASE` this variable selects nothing.
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .current_dir(&*self.root);
        if unlocked {
            command.env("SYMVAULT_PASSPHRASE", PASSPHRASE);
        }
        command
            .arg("--vault")
            .arg(vault)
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
            child
                .stdin
                .take()
                .expect("stdin pipe")
                .write_all(stdin.as_bytes())
                .expect("write stdin");
        }
        child.wait_with_output().expect("run symvault")
    }

    fn init(&self, vault: &Path) {
        let out = self.run(vault, &["init"], None, true);
        assert!(out.status.success(), "init {vault:?}: {}", stderr_of(&out));
    }
}

#[test]
fn access_set_and_create_without_a_session_are_locked_and_write_nothing() {
    let sandbox = Sandbox::new();
    let vault = sandbox.vault("vault");
    sandbox.init(&vault);
    // The control commands unlock through the vault's own config, so the
    // refusal below is the missing **session**, not a missing passphrase.
    append_config(
        &vault,
        "  allow_env_passphrase: true\n  value_approval: off\n",
    );
    let identity = identity_at(&vault);
    write_entry(&vault, &identity, LOGIN, "password", SECRET);

    let fields = sandbox.run(&vault, &["access", "fields", LOGIN, "--json"], None, true);
    assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));
    let token = json_of(&fields)["version"]
        .as_str()
        .expect("version token")
        .to_owned();
    let before = ciphertext_at(&vault, LOGIN).expect("stored ciphertext");

    // `access set`: the value is on stdin and the vault has no session.
    let set = sandbox.run(
        &vault,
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
        Some("replacement-value"),
        false,
    );
    assert_locked(&set);
    assert_eq!(
        ciphertext_at(&vault, LOGIN).as_deref(),
        Some(before.as_slice()),
        "a locked set must not write"
    );

    // `access create`: a JSON document on stdin, still no session.
    let create = sandbox.run(
        &vault,
        &["access", "create", "locked/never", "--json"],
        Some(r#"{"api_key":"never-stored"}"#),
        false,
    );
    assert_locked(&create);
    assert!(
        ciphertext_at(&vault, "locked/never").is_none(),
        "a locked create must not write"
    );
    let audit = fs::read_to_string(vault.join("audit-symvault.log")).unwrap_or_default();
    assert!(
        !audit.contains("never-stored") && !audit.contains("replacement-value"),
        "no value may reach the audit log: {audit}"
    );
}

#[test]
fn a_locked_migration_target_is_refused_before_the_source_approval() {
    let sandbox = Sandbox::new();
    let main = sandbox.vault("main");
    let agent = sandbox.vault("agent");
    sandbox.init(&main);
    sandbox.init(&agent);
    // The source vault is fully available (its own config allows the
    // environment passphrase, so the source unlock and its approval would both
    // succeed); only the target's session is unusable, because its config
    // explicitly refuses every environment passphrase and no session exists.
    append_config(
        &main,
        "  allow_env_passphrase: true\n  value_approval: off\n",
    );
    append_config(
        &agent,
        "  value_approval: off\n  disable_env_passphrase: true\n",
    );
    let identity = identity_at(&main);
    write_entry(&main, &identity, LOGIN, "password", SECRET);

    let fields = sandbox.run(&main, &["access", "fields", LOGIN, "--json"], None, true);
    assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));
    let token = json_of(&fields)["version"]
        .as_str()
        .expect("version token")
        .to_owned();

    let migrate = sandbox.run(
        &main,
        &[
            "access",
            "migrate",
            LOGIN,
            "--field",
            "password",
            "--expect-version",
            &token,
            "--to",
            agent.to_str().expect("utf-8 path"),
            "--to-path",
            "agent/login",
            "--json",
        ],
        None,
        true,
    );
    assert_locked(&migrate);
    let message = json_of(&migrate)["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        message.contains(&format!("symvault --vault {} unlock", agent.display())),
        "the refusal must name the target unlock: {message}"
    );
    // Nothing was approved, granted or released, and the target stayed empty.
    let audit = fs::read_to_string(main.join("audit-symvault.log")).unwrap_or_default();
    for action in [
        "approval.migrate.requested",
        "approval.migrate.granted",
        "migrate.released",
    ] {
        assert!(
            !audit.contains(action),
            "{action} was written for a locked target: {audit}"
        );
    }
    assert!(
        ciphertext_at(&agent, "agent/login").is_none(),
        "a refused migration must not write the target"
    );
}

/// Appends one `security:` block to a freshly `init`ed vault's `config.yaml`.
fn append_config(vault: &Path, block: &str) {
    let config = fs::read_to_string(vault.join("config.yaml")).expect("config");
    assert!(
        !config.contains("security:"),
        "the default config already has a security block: {config}"
    );
    fs::write(
        vault.join("config.yaml"),
        format!("{config}security:\n{block}"),
    )
    .expect("security config");
}

fn identity_at(vault: &Path) -> Identity {
    let encrypted = fs::read(vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    decrypt_identity(&encrypted, &passphrase).expect("decrypt identity")
}

fn ciphertext_at(vault: &Path, path: &str) -> Option<Vec<u8>> {
    let identity = identity_at(vault);
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        &identity,
    )
    .expect("open vault");
    store.ciphertext(path, &identity).expect("read ciphertext")
}

fn write_entry(vault: &Path, identity: &Identity, path: &str, field: &str, value: &str) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    store
        .write_new_entry(
            path,
            &Entry {
                data: BTreeMap::from([(field.to_owned(), serde_json::json!(value))]).into(),
                metadata: EntryMetadata {
                    created: "2026-01-01T00:00:00Z".to_owned(),
                    updated: "2026-01-02T03:04:05Z".to_owned(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                secret_metadata: SecretMetadata {
                    secret_type: "password".to_owned(),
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

/// A `locked` refusal: exit 4, one JSON document, an empty stderr.
fn assert_locked(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(4),
        "expected the locked exit class, stderr {:?}, stdout {:?}",
        stderr_of(output),
        stdout_of(output)
    );
    assert!(
        output.stderr.is_empty(),
        "a locked refusal must keep stderr empty, got {:?}",
        stderr_of(output)
    );
    let document = json_of(output);
    assert_eq!(document["schema_version"], 1, "{document}");
    assert_eq!(document["error"]["code"], "locked", "{document}");
    assert_eq!(document["error"]["exit_code"], 4, "{document}");
    assert!(
        !stdout_of(output).contains(SECRET),
        "a refusal must not carry the value"
    );
}
