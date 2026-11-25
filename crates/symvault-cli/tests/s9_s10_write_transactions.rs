//! Review fix-2 N4: every command that reads, decides and then writes does so
//! inside one vault write lock transaction.
//!
//! Each test holds the vault write lock from the test process (the same
//! `<vault>/.lock` every writer takes) and lets the command under test reach
//! its write. While the command waits, the test publishes a competing write
//! through the store's *unlocked* writer — exactly what a real client does
//! inside its own transaction. The command's decision must then be made from
//! the state it sees under the lock:
//!
//! * `add` refuses instead of overwriting the entry that appeared,
//! * `file add` merges onto the new entry instead of restoring the old one,
//! * `edit` refuses with `entry_changed` instead of writing the old document,
//! * `import review promote` skips the destination instead of replacing it,
//! * `intake` stages inside the lock and never replaces a staged entry.
//!
//! Before the fix the check ran before the lock was taken, so each of these
//! tests ends with the competing write lost.
#![cfg(unix)]

#[path = "support/gate_off.rs"]
mod gate_off;

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;
use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::{
    Entry, EntryMetadata, SecretMetadata, Store, VaultWriteLock,
    data_safety::test_support_pre_marked,
};

const BINARY: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "synthetic-fix2-transaction-passphrase";
const LOGIN: &str = "tx/login";
const ORIGINAL: &str = "tx-original-password";
/// What the competing writer publishes while the command waits for the lock.
const CONCURRENT: &str = "tx-concurrent-password";

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
}

impl Sandbox {
    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .arg("--vault")
            .arg(&self.vault)
            .current_dir(&self.home)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .env("SYMVAULT_NO_ENV_WARNING", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("LANG", "C")
            .env("NO_COLOR", "1")
            .env("CI", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self.command().args(args).spawn().expect("spawn symvault");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait")
    }

    fn spawn(&self, args: &[&str], stdin: &str) -> Child {
        let mut child = self.command().args(args).spawn().expect("spawn symvault");
        let mut pipe = child.stdin.take().expect("stdin");
        pipe.write_all(stdin.as_bytes()).expect("write stdin");
        drop(pipe);
        child
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.home.join(relative)
    }
}

fn sandbox() -> Sandbox {
    let guard = tempfile::Builder::new()
        .prefix("symvault-fix2-tx-")
        .tempdir()
        .expect("sandbox");
    let home = guard.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let vault = home.join("vault");
    let sandbox = Sandbox {
        _guard: guard,
        home,
        vault,
    };
    let init = sandbox.run(&["init", "--auth", "passphrase"], "");
    assert!(init.status.success(), "init: {}", text(&init.stderr));
    assert!(gate_off::apply(&sandbox.vault), "gate-off fixture");
    let identity = identity(&sandbox.vault);
    write_new(&sandbox.vault, &identity, LOGIN, ORIGINAL);
    sandbox
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn identity(vault: &Path) -> Identity {
    let encrypted = fs::read(vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    decrypt_identity(&encrypted, &passphrase).expect("decrypt identity")
}

fn store(vault: &Path, identity: &Identity) -> Store {
    Store::open(test_support_pre_marked(vault), identity).expect("open vault")
}

fn entry_with(password: &str) -> Entry {
    let mut data = std::collections::BTreeMap::new();
    data.insert("password".to_owned(), Value::String(password.to_owned()));
    Entry {
        data: data.into(),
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
    }
}

fn write_new(vault: &Path, identity: &Identity, path: &str, password: &str) {
    store(vault, identity)
        .write_new_entry(path, &entry_with(password), identity)
        .expect("write entry");
}

/// The competing write: the test already holds the vault write lock, so it
/// publishes through the store's unlocked writer, like any client inside its own
/// transaction.
fn publish_while_holding(vault: &Path, identity: &Identity, path: &str, password: &str) {
    let store = store(vault, identity);
    let mut entry = match store.get(path, identity) {
        Ok(entry) => entry,
        Err(symvault_store::StoreError::EntryNotFound(_)) => entry_with(password),
        Err(error) => panic!("read {path}: {error}"),
    };
    entry
        .data
        .insert("password".to_owned(), Value::String(password.to_owned()));
    store
        .write_entry_with_recipients_locked(path, &entry, identity, "2026-02-03T04:05:06Z", None)
        .expect("publish under the held lock");
}

fn read_entry(vault: &Path, identity: &Identity, path: &str) -> Entry {
    store(vault, identity)
        .get(path, identity)
        .expect("read entry")
}

fn password_of(entry: &Entry) -> String {
    entry
        .data
        .get("password")
        .and_then(|value| match value.expose_secret() {
            Value::String(value) => Some(value.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

/// The command must still be waiting for the vault lock: it has not decided yet.
fn assert_still_waiting(child: &mut Child, label: &str) {
    thread::sleep(Duration::from_millis(1500));
    assert!(
        child.try_wait().expect("poll child").is_none(),
        "{label} finished although the vault lock was held"
    );
}

fn wait_for_marker(path: &Path, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("{label} did not start within 20s");
}

fn write_editor(path: &Path, started: &Path, proceed: &Path) {
    let script = format!(
        "#!/bin/sh\n: > {started}\nwhile [ ! -e {proceed} ]; do sleep 0.05; done\n",
        started = started.display(),
        proceed = proceed.display()
    );
    fs::write(path, script).expect("write editor");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod editor");
}

#[test]
fn add_refuses_an_entry_created_while_it_waited_for_the_lock() {
    let sandbox = sandbox();
    let identity = identity(&sandbox.vault);
    let target = "tx/added";
    let lock = VaultWriteLock::acquire(&sandbox.vault).expect("hold the vault lock");
    let mut child = sandbox.spawn(&["add", target, "--value", CONCURRENT, "--force"], "");
    assert_still_waiting(&mut child, "add");
    publish_while_holding(&sandbox.vault, &identity, target, CONCURRENT);
    drop(lock);

    let output = child.wait_with_output().expect("wait");
    assert!(
        !output.status.success(),
        "add overwrote an entry that appeared under the lock: {}",
        text(&output.stdout)
    );
    assert!(
        text(&output.stderr).contains("already exists"),
        "expected the duplicate refusal, got {:?}",
        text(&output.stderr)
    );
    assert_eq!(
        password_of(&read_entry(&sandbox.vault, &identity, target)),
        CONCURRENT,
        "the competing write must survive"
    );
}

#[test]
fn file_add_keeps_the_password_written_while_it_waited_for_the_lock() {
    let sandbox = sandbox();
    let identity = identity(&sandbox.vault);
    let source = sandbox.path("source.bin");
    fs::write(&source, b"synthetic attachment body").expect("source");
    let lock = VaultWriteLock::acquire(&sandbox.vault).expect("hold the vault lock");
    let mut child = sandbox.spawn(
        &[
            "file",
            "add",
            LOGIN,
            "--field",
            "attachment",
            "--from",
            source.to_str().expect("utf-8 path"),
        ],
        "",
    );
    assert_still_waiting(&mut child, "file add");
    publish_while_holding(&sandbox.vault, &identity, LOGIN, CONCURRENT);
    drop(lock);

    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "file add failed: {}",
        text(&output.stderr)
    );
    let entry = read_entry(&sandbox.vault, &identity, LOGIN);
    assert_eq!(
        password_of(&entry),
        CONCURRENT,
        "file add restored the snapshot it read before the lock"
    );
    assert!(
        entry.secret_metadata.attachments.contains_key("attachment"),
        "the attachment must still be stored"
    );
}

#[test]
fn edit_refuses_when_the_entry_changed_while_the_editor_was_open() {
    let sandbox = sandbox();
    let identity = identity(&sandbox.vault);
    let started = sandbox.path("editor-started");
    let proceed = sandbox.path("editor-proceed");
    let editor = sandbox.path("editor.sh");
    write_editor(&editor, &started, &proceed);

    let child = sandbox.spawn(
        &[
            "edit",
            LOGIN,
            "--editor",
            editor.to_str().expect("utf-8 path"),
        ],
        "",
    );
    wait_for_marker(&started, "edit's editor");
    // The editor is open and the command holds no vault lock: exactly the
    // window the save has to re-check.
    let lock = VaultWriteLock::acquire(&sandbox.vault).expect("hold the vault lock");
    publish_while_holding(&sandbox.vault, &identity, LOGIN, CONCURRENT);
    drop(lock);
    fs::write(&proceed, b"").expect("let the editor finish");

    let output = child.wait_with_output().expect("wait");
    assert!(
        !output.status.success(),
        "edit saved a stale document: {}",
        text(&output.stdout)
    );
    assert!(
        text(&output.stderr).contains("entry_changed"),
        "expected the entry_changed refusal, got {:?}",
        text(&output.stderr)
    );
    assert_eq!(
        password_of(&read_entry(&sandbox.vault, &identity, LOGIN)),
        CONCURRENT,
        "the write that landed during the editor session must survive"
    );
}

#[test]
fn promote_skips_a_destination_created_while_it_waited_for_the_lock() {
    let sandbox = sandbox();
    let identity = identity(&sandbox.vault);
    let batch = "intake-20260101-0a0b0c0d";
    let staged = format!("quarantine/{batch}/tx/promoted");
    write_new(
        &sandbox.vault,
        &identity,
        &staged,
        "tx-quarantined-password",
    );
    let destination = "tx/promoted";

    let lock = VaultWriteLock::acquire(&sandbox.vault).expect("hold the vault lock");
    let mut child = sandbox.spawn(&["import", "review", "promote", batch], "");
    assert_still_waiting(&mut child, "import review promote");
    publish_while_holding(&sandbox.vault, &identity, destination, CONCURRENT);
    drop(lock);

    let output = child.wait_with_output().expect("wait");
    assert!(
        !output.status.success(),
        "promote reported success although the destination existed"
    );
    assert!(
        text(&output.stdout).contains("destination already exists"),
        "expected the skip warning, got {:?}",
        text(&output.stdout)
    );
    assert_eq!(
        password_of(&read_entry(&sandbox.vault, &identity, destination)),
        CONCURRENT,
        "the promotion must not replace the destination it found under the lock"
    );
    assert_eq!(
        password_of(&read_entry(&sandbox.vault, &identity, &staged)),
        "tx-quarantined-password",
        "a skipped destination keeps its quarantine entry"
    );
}

#[test]
fn intake_stages_inside_the_vault_lock_and_never_replaces_a_staged_entry() {
    let sandbox = sandbox();
    let target = "tx/staged";

    let lock = VaultWriteLock::acquire(&sandbox.vault).expect("hold the vault lock");
    let mut child = sandbox.spawn(
        &["intake", "--stdin-as", target, "--json"],
        "Benutzername: staged-user\nPasswort: staged-password\n",
    );
    assert_still_waiting(&mut child, "intake");
    drop(lock);

    let output = child.wait_with_output().expect("wait");
    assert!(
        output.status.success(),
        "intake failed: {}",
        text(&output.stderr)
    );
    let staged: Value = serde_json::from_slice(&output.stdout).expect("intake json");
    let import_id = staged["import_id"].as_str().expect("import id").to_owned();
    let quarantined = format!("quarantine/{import_id}/{target}");
    let listed = sandbox.run(&["list"], "");
    assert!(
        text(&listed.stdout).contains(&quarantined),
        "the staged entry is missing: {}",
        text(&listed.stdout)
    );

    // Promote it, so the target exists, and a second staging run must refuse
    // that path instead of staging over it.
    let promoted = sandbox.run(&["import", "review", "promote", &import_id], "");
    assert!(
        promoted.status.success(),
        "promote failed: {}",
        text(&promoted.stderr)
    );
    let again = sandbox.run(
        &["intake", "--stdin-as", target, "--json"],
        "Benutzername: staged-user\nPasswort: staged-password\n",
    );
    assert!(
        !again.status.success(),
        "intake staged over an existing entry: {}",
        text(&again.stdout)
    );
    assert!(
        text(&again.stderr).contains("already exists"),
        "expected the existing-entry refusal, got {:?}",
        text(&again.stderr)
    );
}
