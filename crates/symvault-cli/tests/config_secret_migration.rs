#![deny(unsafe_code)]

//! V1 slice S18 at the CLI boundary (design §5.9.2, §5.9.2a; T-K8, T-K9, T-K10,
//! T-K14).
//!
//! What this file proves, case by case:
//!
//! * **T-K8** — a config with `mcp.perplexity.api_key` and an unknown
//!   `*.token` leaf migrates on the first command of any kind: entries under
//!   `_config/`, references only in `config.yaml`, byte-identical resolution, a
//!   second run a no-op, the pre-migration copy 0600 while it exists; an
//!   injected G3 and G4 failure roll back, delete only the journaled entries and
//!   leave exactly one plaintext copy at every step; a different pre-existing
//!   value is `config_secret_conflict` without overwriting the target or config
//!   (any earlier attributable journaled work stays in place);
//! * **T-K10** — real `kill -9` at every named step, then an unrelated command:
//!   the journal trigger resumes to `complete`, the values are byte-identical,
//!   the copy is gone, and no state holds two plaintext copies; a terminal
//!   journal (`complete`, `rolled_back`) is evidence-checked and removed by the
//!   next command, and `rolled_back` may start a fresh migration in that same
//!   startup; a hand-edited `config.yaml` under a pending journal is
//!   `config_migration_conflict` with nothing written or deleted;
//! * **T-K9** — `config list` prints references and `***`, never a value;
//!   `config get` prints the reference, resolves only with `--reveal` (and the
//!   gate), and an unresolvable reference is `config_reference_unresolved`
//!   (exit 1) with empty stdout;
//! * **T-K14** (addendum r9.1 A10) — `config` honours `--vault` before and after
//!   the subcommand and never reads `$HOME/.symvault/config.yaml` when another
//!   vault is selected;
//! * **the review-S18 findings** — S18-C1 (a forged journal never mutates),
//!   S18-C2 (a tampered rollback copy never replaces the config), S18-C3
//!   (sequence-nested secrets are masked, migrated and resolved),
//!   S18-I1 (a kill after the entry write keeps rollback ownership),
//!   S18-I2 (a journal without `config.yaml` is a conflict),
//!   S18-I3 (a legacy tracked `config.yaml` is untracked, history reported),
//!   S18-I4 (`config_rewritten` without the copy reaches resolution-only G4).
//!
//! Every vault is a throwaway directory under the test temp root; the child is
//! always spawned with `env_clear()` plus the guard pair (`CI=1`,
//! `SYMVAULT_TEST_KEYRING=memory`), so nothing touches a real vault, the real
//! login keychain or Daniel's `~/.symvault`.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
const API_KEY: &str = "p-S18-live-api-key-0001";
const ACME_TOKEN: &str = "t-S18-live-acme-token-0002";
const JOURNAL: &str = ".config-secret-migration.json";
const COPY: &str = "config.yaml.pre-migration";
const MARKER: &str = ".config-secret-crash-point";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

impl Fixture {
    /// A fresh vault with the passphrase set for `init`.
    fn new(label: &str) -> Self {
        let root = test_temp_root::TempRoot::existing(&format!("symvault-s18-{label}-"));
        fs::create_dir_all(root.join("h")).expect("home");
        let vault = root.join("vault");
        let fixture = Self { root, vault };
        let init = fixture.run(&["init"]);
        assert!(init.status.success(), "init failed: {}", stderr_of(&init));
        fixture
    }

    /// A vault whose `config.yaml` carries one known and one unknown secret key.
    fn with_plaintext_secrets(label: &str) -> Self {
        let fixture = Self::new(label);
        fixture.append_config(&format!(
            "mcp:\n  perplexity:\n    api_key: {API_KEY}\n    base_url: https://api.example.invalid\n  acme:\n    token: {ACME_TOKEN}\n"
        ));
        fixture
    }

    fn command(&self) -> Command {
        self.base_command(true)
    }

    fn base_command(&self, passphrase: bool) -> Command {
        self.base_command_for(&self.vault, passphrase)
    }

    /// [`base_command`] against an arbitrary `--vault` (used for a path that is
    /// not a vault directory at all).
    fn base_command_for(&self, vault: &Path, passphrase: bool) -> Command {
        let mut command = self.bare_command(passphrase);
        command.arg("--vault").arg(vault);
        command
    }

    /// A command with no `--vault`: `--file` names the document, so no vault is
    /// resolved and the automatic migration cannot run — the shape of the frozen
    /// `get_multidoc_*` contract.
    fn bare_command(&self, passphrase: bool) -> Command {
        let mut command = Command::new(BIN);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.join("h"))
            .env("XDG_CONFIG_HOME", self.root.join("h/.config"))
            .env("XDG_DATA_HOME", self.root.join("h/.data"))
            .env("XDG_STATE_HOME", self.root.join("h/.state"))
            .env("TMPDIR", &*self.root)
            .env("TZ", "UTC")
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .env("EDITOR", "/usr/bin/true")
            // The guard pair travels with every child: a `required` gate in a
            // `CI=1` process can never present a sheet, and no real keychain
            // item is read or written.
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("SYMVAULT_NO_ENV_WARNING", "1")
            .current_dir(&*self.root);
        if passphrase {
            command
                .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
                .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1");
        }
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run symvault")
    }

    /// A command that resolves no vault at all (`--file` only).
    fn run_bare(&self, args: &[&str]) -> Output {
        self.bare_command(false)
            .args(args)
            .output()
            .expect("run bare symvault")
    }

    /// A command that cannot unlock: the migration must defer and the command
    /// itself still sees the plaintext document.
    fn run_locked(&self, args: &[&str]) -> Output {
        self.base_command(false)
            .args(args)
            .output()
            .expect("run locked symvault")
    }

    fn run_with(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = self.command();
        for (name, value) in env {
            command.env(name, value);
        }
        command.args(args).output().expect("run symvault")
    }

    fn spawn_with(&self, args: &[&str], env: &[(&str, &str)]) -> Child {
        let mut command = self.command();
        for (name, value) in env {
            command.env(name, value);
        }
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn symvault")
    }

    fn config_path(&self) -> PathBuf {
        self.vault.join("config.yaml")
    }

    fn config_bytes(&self) -> Vec<u8> {
        fs::read(self.config_path()).expect("config.yaml")
    }

    fn config_text(&self) -> String {
        String::from_utf8(self.config_bytes()).expect("config is UTF-8")
    }

    fn append_config(&self, text: &str) {
        let mut config = self.config_text();
        config.push_str(text);
        fs::write(self.config_path(), config).expect("write config");
    }

    fn write_config(&self, text: &str) {
        fs::write(self.config_path(), text).expect("write config");
    }

    fn gate_off(&self) {
        self.append_config("security:\n  value_approval: off\n");
    }

    fn journal(&self) -> Option<serde_json::Value> {
        let bytes = fs::read(self.vault.join(JOURNAL)).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn journal_bytes(&self) -> Option<Vec<u8>> {
        fs::read(self.vault.join(JOURNAL)).ok()
    }

    fn write_journal(&self, journal: &serde_json::Value) {
        let rendered = serde_json::to_vec_pretty(journal).expect("render journal");
        fs::write(self.vault.join(JOURNAL), rendered).expect("write journal");
    }

    fn journal_phase(&self) -> Option<String> {
        self.journal()
            .and_then(|journal| journal["phase"].as_str().map(str::to_owned))
    }

    fn copy_present(&self) -> bool {
        self.vault.join(COPY).is_file()
    }

    fn copy_bytes(&self) -> Vec<u8> {
        fs::read(self.vault.join(COPY)).expect("pre-migration copy")
    }

    fn entry_value(&self, path: &str, field: &str) -> Option<String> {
        let identity = identity(&self.vault);
        read_field(&self.vault, &identity, path, field)
    }

    /// How many of the two plaintext-capable files still carry `secret`.
    fn plaintext_copies(&self, secret: &str) -> usize {
        [self.config_path(), self.vault.join(COPY)]
            .iter()
            .filter(|path| {
                fs::read(path)
                    .map(|bytes| String::from_utf8_lossy(&bytes).contains(secret))
                    .unwrap_or(false)
            })
            .count()
    }

    /// Waits for the crash marker, then `SIGKILL`s the child (a real kill, not
    /// a handled error).
    ///
    /// `crash_point` creates the marker and then writes the step into it, so an
    /// empty read is the file's intermediate state and not the step name: the
    /// wait continues until the marker carries a step.
    fn kill_at(&self, child: &mut Child) -> String {
        let marker = self.vault.join(MARKER);
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Ok(step) = fs::read_to_string(&marker)
                && !step.is_empty()
            {
                child.kill().expect("kill -9");
                child.wait().expect("reap");
                return step;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("the crash marker never appeared: {}", self.vault.display());
    }

    /// Kills a fresh `list` at `step` and returns the phase it left behind.
    fn kill_startup_at(&self, step: &str) -> Option<String> {
        let mut child = self.spawn_with(&["list"], &[("SYMVAULT_TEST_CRASH_AT", step)]);
        assert_eq!(self.kill_at(&mut child), step);
        self.journal_phase()
    }

    /// Runs `git` inside the vault directory.
    fn git(&self, args: &[&str]) -> Output {
        Command::new("/usr/bin/git")
            .args([
                "-c",
                "user.name=Sym Vault Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(&self.vault)
            .output()
            .expect("run git")
    }

    fn tracked(&self) -> Vec<String> {
        let out = self.git(&["ls-files"]);
        assert!(out.status.success(), "{}", stderr_of(&out));
        stdout_of(&out)
            .lines()
            .map(str::to_owned)
            .filter(|line| !line.is_empty())
            .collect()
    }
}

fn identity(vault: &Path) -> Identity {
    let encrypted = fs::read(vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    decrypt_identity(&encrypted, &passphrase).expect("decrypt identity")
}

fn read_field(vault: &Path, identity: &Identity, path: &str, field: &str) -> Option<String> {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    match store.get(path, identity) {
        Ok(entry) => entry
            .data
            .get(field)
            .map(|value| match value.expose_secret() {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            }),
        Err(symvault_store::StoreError::EntryNotFound(_)) => None,
        Err(error) => panic!("read {path}: {error}"),
    }
}

fn write_field(vault: &Path, identity: &Identity, path: &str, field: &str, value: &str) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    let entry = Entry {
        data: BTreeMap::from([(field.to_owned(), serde_json::json!(value))]).into(),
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
    };
    store
        .write_new_entry(path, &entry, identity)
        .expect("write entry");
}

fn delete_entry(vault: &Path, identity: &Identity, path: &str) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    store
        .delete_entry_with_identity(path, identity)
        .expect("delete entry");
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_no_values(label: &str, output: &Output) {
    let stdout = stdout_of(output);
    let stderr = stderr_of(output);
    for secret in [API_KEY, ACME_TOKEN] {
        assert!(
            !stdout.contains(secret),
            "{label}: stdout leaked a value: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "{label}: stderr leaked a value: {stderr}"
        );
    }
}

/// T-K8: the first command of any kind migrates, and the second is a no-op.
#[test]
fn t_k8_first_command_migrates_and_the_second_is_a_no_op() {
    let fixture = Fixture::with_plaintext_secrets("first-run");

    let first = fixture.run(&["list"]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr_of(&first));
    assert_no_values("first run", &first);

    let config = fixture.config_text();
    assert!(
        config.contains("api_key: symvault://_config/perplexity/api_key#credential"),
        "{config}"
    );
    assert!(
        config.contains("token: symvault://_config/acme/token#credential"),
        "{config}"
    );
    assert!(!config.contains(API_KEY), "the value stayed in config.yaml");
    assert!(
        config.contains("base_url: https://api.example.invalid"),
        "a non-secret leaf must survive: {config}"
    );

    // Byte-identical resolution out of the vault.
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );
    assert_eq!(
        fixture.entry_value("_config/acme/token", "credential"),
        Some(ACME_TOKEN.to_owned())
    );

    // G6 ran: the copy is gone and the journal is terminal; the next command
    // removes it (rule 1b) and changes nothing else.
    assert!(!fixture.copy_present());
    assert_eq!(fixture.journal_phase().as_deref(), Some("complete"));
    let settled = fixture.config_bytes();
    let second = fixture.run(&["list"]);
    assert_eq!(second.status.code(), Some(0), "{}", stderr_of(&second));
    assert!(fixture.journal().is_none(), "the terminal journal must go");
    assert_eq!(fixture.config_bytes(), settled, "a second run is a no-op");
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );

    // The explicit command reports the settled state and migrates nothing.
    let explicit = fixture.run(&["config", "migrate-secrets", "--json"]);
    assert_eq!(explicit.status.code(), Some(0), "{}", stderr_of(&explicit));
    let report: serde_json::Value =
        serde_json::from_slice(&explicit.stdout).expect("migrate-secrets json");
    assert_eq!(report["phase"], serde_json::Value::Null);
    assert_eq!(report["migrated"], serde_json::json!([]));
    assert_no_values("migrate-secrets", &explicit);
}

/// T-K8: the explicit command migrates a plaintext document it is pointed at.
#[test]
fn t_k8_migrate_secrets_command_migrates_explicitly() {
    let fixture = Fixture::with_plaintext_secrets("explicit");
    let out = fixture.run(&["config", "migrate-secrets"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("migrated: mcp.perplexity.api_key"),
        "{stdout}"
    );
    assert!(stdout.contains("migrated: mcp.acme.token"), "{stdout}");
    assert!(stdout.contains("phase: complete"), "{stdout}");
    assert_no_values("migrate-secrets text", &out);
    assert!(!fixture.config_text().contains(API_KEY));
}

/// T-K8: a different value stops G2 without overwriting the target or config.
/// The journal and any earlier writes may remain.
#[test]
fn t_k8_a_different_existing_value_is_a_conflict() {
    let fixture = Fixture::with_plaintext_secrets("conflict");
    let identity = identity(&fixture.vault);
    write_field(
        &fixture.vault,
        &identity,
        "_config/perplexity/api_key",
        "credential",
        "p-other-value-9999",
    );
    let before = fixture.config_bytes();

    let out = fixture.run(&["list"]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("config_secret_conflict"), "{stderr}");
    assert!(stderr.contains("mcp.perplexity.api_key"), "{stderr}");
    assert!(!stderr.contains(API_KEY), "{stderr}");
    assert_eq!(fixture.config_bytes(), before, "the config must not change");
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some("p-other-value-9999".to_owned()),
        "an existing value is never overwritten"
    );
}

fn s11c_collision_fixture(label: &str, target_value: &str) -> Fixture {
    let fixture = Fixture::with_plaintext_secrets(label);
    write_field(
        &fixture.vault,
        &identity(&fixture.vault),
        "_config/perplexity/api_key",
        "credential",
        target_value,
    );
    fixture
}

/// The detached clearer is a spawned timer, not a user command: a migration
/// conflict must not stop it from settling its own copy record (int7 M-5).
#[test]
fn the_detached_clearer_does_not_reenter_the_migration_hook() {
    let fixture = s11c_collision_fixture("clearer-no-hook", "s11c-existing-target-value");
    let out = fixture.run(&[
        "access",
        "clipboard-clear",
        "--clearer=true",
        "--copy-id",
        "0000000000000000",
        "--json",
    ]);
    assert_ne!(
        out.status.code(),
        Some(9),
        "a conflict must not abort the clearer: {}",
        stdout_of(&out)
    );
    assert!(
        !stdout_of(&out).contains("config_secret_conflict"),
        "{}",
        stdout_of(&out)
    );
}

#[test]
fn s11c_access_distinguishes_target_collision_from_journal_hash_drift() {
    let other = "s11c-existing-target-value";
    let fixture = s11c_collision_fixture("access-conflict", other);
    let before = fixture.config_bytes();
    let out = fixture
        .command()
        .env_remove("SYMVAULT_NO_ENV_WARNING")
        .args(["access", "status"])
        .output()
        .expect("access collision with the default env warning policy");
    assert_eq!(out.status.code(), Some(9));
    assert!(out.stderr.is_empty(), "{}", stderr_of(&out));
    assert_no_values("access collision", &out);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["error"]["exit_code"], 9);
    assert_eq!(json["error"]["code"], "config_secret_conflict");
    assert!(!stdout_of(&out).contains(other));
    let ordinary = fixture
        .command()
        .env_remove("SYMVAULT_NO_ENV_WARNING")
        .arg("list")
        .output()
        .expect("ordinary CLI collision");
    assert_eq!(ordinary.status.code(), Some(9));
    assert!(stderr_of(&ordinary).contains("SYMVAULT_PASSPHRASE is active"));
    assert_eq!(fixture.config_bytes(), before);
    assert_eq!(
        fixture
            .entry_value("_config/perplexity/api_key", "credential")
            .as_deref(),
        Some(other)
    );

    // Produce a real pending journal on a separate vault so this case cannot
    // be mistaken for another target collision or depend on G2 key order.
    let fixture = Fixture::with_plaintext_secrets("access-hash-drift");
    let mut child = fixture.spawn_with(&["list"], &[("SYMVAULT_TEST_CRASH_AT", "after_g1")]);
    assert_eq!(fixture.kill_at(&mut child), "after_g1");
    assert_eq!(fixture.journal_phase().as_deref(), Some("journaled"));
    fixture.append_config("# change the journal-bound hash\n");
    let changed = fixture.config_bytes();
    let journal = fixture.journal_bytes();
    let out = fixture.run(&["access", "status"]);
    assert_eq!(out.status.code(), Some(9));
    assert!(out.stderr.is_empty());
    assert_no_values("access hash drift", &out);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["error"]["exit_code"], 9);
    assert_eq!(json["error"]["code"], "config_migration_conflict");
    assert!(!stdout_of(&out).contains(other));
    assert_eq!(fixture.config_bytes(), changed);
    assert_eq!(fixture.journal_bytes(), journal);
}

#[test]
fn s11c_access_fields_keeps_env_unlock_off_stderr() {
    let fixture = Fixture::with_plaintext_secrets("access-env-unlock");
    assert_eq!(fixture.run(&["list"]).status.code(), Some(0));
    let out = fixture
        .command()
        .env_remove("SYMVAULT_NO_ENV_WARNING")
        .args(["--json", "access", "fields", "_config/perplexity/api_key"])
        .output()
        .expect("access fields with headless unlock");
    assert_eq!(out.status.code(), Some(0), "{}", stdout_of(&out));
    assert!(out.stderr.is_empty(), "{}", stderr_of(&out));
    assert_no_values("access metadata", &out);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["path"], "_config/perplexity/api_key");
}

#[test]
fn s11c_access_reports_rollback_unavailable() {
    let fixture = Fixture::with_plaintext_secrets("access-rollback-unavailable");
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    fs::remove_file(fixture.vault.join(COPY)).expect("remove the rollback copy");
    delete_entry(
        &fixture.vault,
        &identity(&fixture.vault),
        "_config/perplexity/api_key",
    );
    let rewritten = fixture.config_bytes();
    let journal = fixture.journal_bytes();
    let out = fixture.run(&["access", "status"]);
    assert_eq!(out.status.code(), Some(9));
    assert!(out.stderr.is_empty());
    assert_no_values("access rollback unavailable", &out);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["error"]["exit_code"], 9);
    assert_eq!(json["error"]["code"], "config_secret_rollback_unavailable");
    assert_eq!(fixture.config_bytes(), rewritten);
    assert_eq!(fixture.journal_bytes(), journal);
    assert_eq!(
        fixture
            .entry_value("_config/acme/token", "credential")
            .as_deref(),
        Some(ACME_TOKEN)
    );
}

#[test]
fn s11c_doctor_detects_target_collision_read_only_when_promptless() {
    fn snapshot(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut files = Vec::new();
        for entry in fs::read_dir(dir).expect("vault directory") {
            let entry = entry.expect("vault member");
            let path = entry.path();
            if entry.file_type().expect("file type").is_dir() {
                files.push((path.clone(), None));
                files.extend(snapshot(&path));
            } else {
                files.push((path.clone(), Some(fs::read(&path).expect("vault file"))));
            }
        }
        files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        files
    }

    fn doctor_row(out: &Output, other: &str) -> serde_json::Value {
        assert_no_values("doctor collision", out);
        assert!(!stdout_of(out).contains(other));
        assert!(!stderr_of(out).contains(other));
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("doctor JSON");
        let rows = json["results"].as_array().expect("doctor rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "config.secrets");
        rows[0].clone()
    }

    let args = [
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ];
    let other = "s11c-existing-target-value";
    let fixture = s11c_collision_fixture("doctor-conflict", other);
    for journaled in [false, true] {
        if journaled {
            assert_eq!(fixture.run(&["list"]).status.code(), Some(9));
            assert_eq!(fixture.journal_phase().as_deref(), Some("journaled"));
        }
        let before = snapshot(&fixture.vault);
        let out = fixture.run(&args);
        let row = doctor_row(&out, other);
        assert_eq!(row["status"], "fail", "{row}");
        assert!(
            snapshot(&fixture.vault) == before,
            "doctor changed vault files"
        );
        assert_eq!(out.status.code(), Some(1));
        let message = row["message"].as_str().expect("diagnosis");
        assert!(message.contains("config_secret_conflict"), "{message}");
        assert!(message.contains("mcp.perplexity.api_key"), "{message}");
        assert!(!message.contains("mcp.acme.token"), "{message}");

        let out = fixture.run_locked(&args);
        let row = doctor_row(&out, other);
        assert_eq!(snapshot(&fixture.vault), before);
        assert_eq!(row["status"], "warn", "{row}");
        assert_eq!(out.status.code(), Some(0));
        let message = row["message"].as_str().expect("diagnosis");
        assert!(message.contains("vault locked"), "{message}");
        assert!(!message.contains("config_secret_conflict"), "{message}");
    }

    // With no equality oracle, an existing target is a conflict even when its
    // value happens to match the config: doctor reports presence, never content.
    let identical = s11c_collision_fixture("doctor-identical", API_KEY);
    let before = snapshot(&identical.vault);
    let out = identical.run(&args);
    let row = doctor_row(&out, API_KEY);
    assert_eq!(row["status"], "fail", "{row}");
    assert!(
        row["message"]
            .as_str()
            .is_some_and(|message| message.contains("config_secret_conflict"))
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(snapshot(&identical.vault), before);
}

/// T-K8: injected G3 and G4 failures roll back — the plaintext document is
/// restored, only the journaled entries are deleted, nothing is left behind.
#[test]
fn t_k8_injected_g3_and_g4_failures_roll_back() {
    for step in ["g3", "g4"] {
        let fixture = Fixture::with_plaintext_secrets(&format!("fail-{step}"));
        let before = fixture.config_bytes();
        let out = fixture.run_with(&["list"], &[("SYMVAULT_TEST_FAIL_AT", step)]);
        assert_eq!(out.status.code(), Some(1), "{step}: {}", stderr_of(&out));
        let stderr = stderr_of(&out);
        assert!(stderr.contains("rolled back"), "{step}: {stderr}");
        assert!(!stderr.contains(API_KEY), "{step}: {stderr}");

        assert_eq!(
            fixture.config_bytes(),
            before,
            "{step}: the plaintext document must be byte-identical again"
        );
        assert!(!fixture.copy_present(), "{step}: the copy must be gone");
        assert!(fixture.journal().is_none(), "{step}: journal must be gone");
        assert_eq!(
            fixture.entry_value("_config/perplexity/api_key", "credential"),
            None,
            "{step}: the journaled entry must be deleted"
        );
        assert_eq!(
            fixture.entry_value("_config/acme/token", "credential"),
            None,
            "{step}: the journaled entry must be deleted"
        );
        // Exactly one readable plaintext copy: the restored config.yaml.
        assert_eq!(fixture.plaintext_copies(API_KEY), 1, "{step}");
    }
}

/// T-K10: `kill -9` at every named step, then an unrelated command.
#[test]
fn t_k10_a_kill_at_every_step_resumes_to_complete() {
    // (step, expected phase of the journal when the kill lands, whether the
    // plaintext copy is on disk in that state, whether the value is already
    // resolvable from the vault)
    let cases = [
        ("after_g0", None, false, false),
        ("after_g1", Some("journaled"), false, false),
        ("after_entry_write", Some("journaled"), false, true),
        ("after_entry", Some("journaled"), false, true),
        ("after_g2", Some("entries_created"), false, true),
        // The one non-atomic step: the rename landed, the phase write did not.
        // The journal already names the rewritten document's hash, so the resume
        // decides by hash instead of reporting an edit (T-K10).
        ("after_rename", Some("entries_created"), true, true),
        ("after_g3", Some("config_rewritten"), true, true),
        ("after_g4", Some("verified"), true, true),
        ("after_complete_phase", Some("complete"), false, true),
    ];
    for (step, phase, copy, resolvable) in cases {
        let fixture = Fixture::with_plaintext_secrets(&format!("kill-{step}"));
        let mut child = fixture.spawn_with(&["list"], &[("SYMVAULT_TEST_CRASH_AT", step)]);
        let reported = fixture.kill_at(&mut child);
        assert_eq!(reported, step, "{step}: the marker names the step");
        assert_eq!(
            fixture.journal_phase().as_deref(),
            phase,
            "{step}: journal phase after the kill"
        );
        assert_eq!(fixture.copy_present(), copy, "{step}: copy present");
        assert!(
            fixture.plaintext_copies(API_KEY) <= 1,
            "{step}: two readable plaintext copies exist"
        );
        if copy {
            // 0600 while it exists (design G3).
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(fixture.vault.join(COPY))
                    .expect("copy")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{step}: the copy must be 0600");
            }
        }
        assert_eq!(
            fixture.entry_value("_config/perplexity/api_key", "credential"),
            resolvable.then(|| API_KEY.to_owned()),
            "{step}: the entry is written once G2 recorded it"
        );

        // The resume: an unrelated command, exactly as the design names it.
        let resumed = fixture.run(&["list"]);
        assert_eq!(
            resumed.status.code(),
            Some(0),
            "{step}: {}",
            stderr_of(&resumed)
        );
        assert_no_values(step, &resumed);
        assert!(!fixture.copy_present(), "{step}: the copy must be gone");
        // A resume that writes `complete` leaves the terminal journal for the
        // next startup (rule 1b); that startup must remove it and touch nothing.
        if fixture.journal().is_some() {
            assert_eq!(
                fixture.journal_phase().as_deref(),
                Some("complete"),
                "{step}: only a terminal journal may survive a resume"
            );
            let settled = fixture.run(&["list"]);
            assert_eq!(
                settled.status.code(),
                Some(0),
                "{step}: rule 1b startup: {}",
                stderr_of(&settled)
            );
        }
        assert!(
            fixture.journal().is_none(),
            "{step}: the journal must be gone after the resume (phase {:?})",
            fixture.journal_phase()
        );
        let config = fixture.config_text();
        assert!(
            config.contains("symvault://_config/perplexity/api_key#credential"),
            "{step}: {config}"
        );
        assert!(
            config.contains("symvault://_config/acme/token#credential"),
            "{step}: {config}"
        );
        assert_eq!(
            fixture.entry_value("_config/perplexity/api_key", "credential"),
            Some(API_KEY.to_owned()),
            "{step}: byte-identical after the resume"
        );
        assert_eq!(
            fixture.entry_value("_config/acme/token", "credential"),
            Some(ACME_TOKEN.to_owned()),
            "{step}: byte-identical after the resume"
        );
        assert_eq!(fixture.plaintext_copies(API_KEY), 0, "{step}");
    }
}

/// T-K10: a kill between the G3 rename and its phase write leaves the rewritten
/// document under the old phase. The journal already names both hashes, so the
/// resume decides by hash and completes; it must not report an edit nobody made.
#[test]
fn t_k10_a_kill_between_the_rename_and_the_phase_write_resumes_by_hash() {
    use symvault_core::config_secrets::sha256_hex;

    let fixture = Fixture::with_plaintext_secrets("rename-window");
    let old_hash = sha256_hex(&fixture.config_bytes());
    let mut child = fixture.spawn_with(&["list"], &[("SYMVAULT_TEST_CRASH_AT", "after_rename")]);
    assert_eq!(fixture.kill_at(&mut child), "after_rename");

    // The rename landed; the phase write did not.
    let rewritten = fixture.config_bytes();
    let new_hash = sha256_hex(&rewritten);
    assert!(
        !fixture.config_text().contains(API_KEY),
        "the rename must have landed before the crash point"
    );
    assert_eq!(fixture.journal_phase().as_deref(), Some("entries_created"));
    let journal = fixture.journal().expect("journal");
    assert_eq!(journal["old_hash"].as_str(), Some(old_hash.as_str()));
    assert_eq!(
        journal["new_hash"].as_str(),
        Some(new_hash.as_str()),
        "the journal must name the rewritten document's hash before the rename"
    );
    assert_eq!(journal["plaintext_source"].as_str(), Some(COPY));
    // The copy is the only plaintext, and it is 0600.
    assert_eq!(fixture.plaintext_copies(API_KEY), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(fixture.vault.join(COPY))
            .expect("copy")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // `doctor` names the pending phase, not a conflict.
    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ]);
    let report: serde_json::Value = serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
    let row = &report["results"][0];
    assert_ne!(
        row["status"], "fail",
        "a known hash is not a conflict: {report}"
    );
    assert!(
        row["message"]
            .as_str()
            .is_some_and(|message| message.contains("journal phase entries_created")),
        "{report}"
    );
    assert!(!stdout_of(&doctor).contains(API_KEY));

    // The next command resumes by hash and finishes the migration.
    let resumed = fixture.run(&["list"]);
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_no_values("rename-window resume", &resumed);
    assert!(!fixture.copy_present());
    assert_eq!(fixture.plaintext_copies(API_KEY), 0);
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );
    let settled = fixture.run(&["list"]);
    assert_eq!(settled.status.code(), Some(0), "{}", stderr_of(&settled));
    assert!(
        fixture.journal().is_none(),
        "the terminal journal is removed"
    );
}

/// T-K10: the design's second restart is an MCP `initialize` — the resume runs
/// before the server answers, so a protocol client never sees a half-migrated
/// vault. `--allow-locked` is the headless read-only server (addendum A7), the
/// only MCP mode that starts without a session in a `CI=1` process.
#[test]
fn t_k10_an_mcp_initialize_resumes_the_journal() {
    use std::io::Write;

    let fixture = Fixture::with_plaintext_secrets("mcp-resume");
    let mut child = fixture.spawn_with(&["list"], &[("SYMVAULT_TEST_CRASH_AT", "after_g3")]);
    fixture.kill_at(&mut child);
    assert_eq!(fixture.journal_phase().as_deref(), Some("config_rewritten"));

    let mut command = fixture.command();
    command
        .args(["mcp", "--stdio", "--allow-locked", "--agent", "cli"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut server = command.spawn().expect("spawn mcp stdio");
    if let Some(mut stdin) = server.stdin.take() {
        stdin
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n\
                  {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            )
            .expect("write frames");
    }
    let out = server.wait_with_output().expect("mcp stdio exits on EOF");
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("protocolVersion"),
        "the server did not answer initialize: stdout={stdout} stderr={}",
        stderr_of(&out)
    );
    assert_no_values("mcp initialize", &out);

    // The resume ran inside the server's startup: it verified, cleaned up and
    // wrote the terminal phase. The next startup removes that journal (rule 1b).
    assert_eq!(fixture.journal_phase().as_deref(), Some("complete"));
    assert!(!fixture.copy_present(), "the copy is cleaned up");
    let settled = fixture.run(&["list"]);
    assert_eq!(settled.status.code(), Some(0), "{}", stderr_of(&settled));
    assert!(
        fixture.journal().is_none(),
        "the next startup removes the terminal journal"
    );
    assert!(
        fixture
            .config_text()
            .contains("api_key: symvault://_config/perplexity/api_key#credential")
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );
}

/// T-K10 (rereview7 M2): a kill after the `rolled_back` phase write leaves a
/// terminal journal; the next command removes it after the evidence check and
/// may start a fresh migration in the same startup.
#[test]
fn t_k10_a_rolled_back_journal_never_blocks_a_retry() {
    let fixture = Fixture::with_plaintext_secrets("rolled-back");
    let mut child = fixture.spawn_with(
        &["list"],
        &[
            ("SYMVAULT_TEST_FAIL_AT", "g4"),
            ("SYMVAULT_TEST_CRASH_AT", "after_rolled_back_phase"),
        ],
    );
    let reported = fixture.kill_at(&mut child);
    assert_eq!(reported, "after_rolled_back_phase");
    assert_eq!(fixture.journal_phase().as_deref(), Some("rolled_back"));
    assert!(
        fixture.config_text().contains(API_KEY),
        "plaintext restored"
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        None,
        "the rollback deleted the journaled entry"
    );

    // The next command removes the stale terminal journal and migrates again in
    // the same startup (rule 1b).
    let next = fixture.run(&["list"]);
    assert_eq!(next.status.code(), Some(0), "{}", stderr_of(&next));
    assert!(!fixture.config_text().contains(API_KEY));
    assert!(
        fixture
            .config_text()
            .contains("api_key: symvault://_config/perplexity/api_key#credential")
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );
    // The fresh migration's own terminal journal is removed by the next startup.
    let settled = fixture.run(&["list"]);
    assert_eq!(settled.status.code(), Some(0), "{}", stderr_of(&settled));
    assert!(fixture.journal().is_none(), "no journal is left behind");
}

/// T-K10: a hand edit under a pending journal is a conflict; nothing is
/// written or deleted, and `doctor` reports it as a FAIL row (addendum A9).
#[test]
fn t_k10_a_hand_edited_config_is_a_conflict() {
    let fixture = Fixture::with_plaintext_secrets("edited");
    let mut child = fixture.spawn_with(&["list"], &[("SYMVAULT_TEST_CRASH_AT", "after_g3")]);
    fixture.kill_at(&mut child);
    assert_eq!(fixture.journal_phase().as_deref(), Some("config_rewritten"));

    // Somebody edits the rewritten document by hand.
    let edited = format!("{}# a hand edit\n", fixture.config_text());
    fixture.write_config(&edited);
    let copy_before = fs::read(fixture.vault.join(COPY)).expect("copy");

    let out = fixture.run(&["list"]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("config_migration_conflict"), "{stderr}");
    assert!(stderr.contains("mcp.perplexity.api_key"), "{stderr}");
    assert_eq!(fixture.config_text(), edited, "nothing was written");
    assert_eq!(
        fs::read(fixture.vault.join(COPY)).expect("copy"),
        copy_before,
        "nothing was deleted"
    );
    assert_eq!(
        fixture.journal_phase().as_deref(),
        Some("config_rewritten"),
        "the journal is unchanged"
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned()),
        "the entries are kept"
    );

    // `doctor` reports the same state as a FAIL row and exits 1 (A9).
    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ]);
    assert_eq!(doctor.status.code(), Some(1), "{}", stderr_of(&doctor));
    let stdout = stdout_of(&doctor);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("doctor json");
    let rows = report["results"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "{stdout}");
    assert_eq!(rows[0]["id"], "config.secrets");
    assert_eq!(rows[0]["status"], "fail");
    assert!(
        rows[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("config_migration_conflict")),
        "{stdout}"
    );
    assert!(!stdout.contains(API_KEY), "{stdout}");
}

/// T-K9: `config list` prints references and `***`, never a value; `config get`
/// prints the reference and resolves only with `--reveal`; an unresolvable
/// reference is exit 1 with empty stdout.
#[test]
fn t_k9_list_and_get_never_print_a_value() {
    let fixture = Fixture::with_plaintext_secrets("redaction");
    // A locked vault cannot migrate: the plaintext document stays, and the
    // document-level redaction contract is observable (S5).
    let locked_list = fixture.run_locked(&["config", "list"]);
    assert_eq!(
        locked_list.status.code(),
        Some(0),
        "{}",
        stderr_of(&locked_list)
    );
    let locked = stdout_of(&locked_list);
    assert!(locked.contains("api_key: '***'"), "{locked}");
    assert!(!locked.contains(API_KEY), "config list leaked a value");

    // Gate off so the reveal path needs no sheet; the vault migrates first.
    let fixture = Fixture::with_plaintext_secrets("redaction-off");
    fixture.gate_off();
    let migrate = fixture.run(&["list"]);
    assert_eq!(migrate.status.code(), Some(0), "{}", stderr_of(&migrate));

    let list = fixture.run(&["config", "list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr_of(&list));
    let list_text = stdout_of(&list);
    assert!(
        list_text.contains("api_key: symvault://_config/perplexity/api_key#credential"),
        "{list_text}"
    );
    assert!(
        !list_text.contains(API_KEY),
        "config list resolved a reference"
    );

    let get = fixture.run(&["config", "get", "mcp.perplexity.api_key"]);
    assert_eq!(get.status.code(), Some(0), "{}", stderr_of(&get));
    assert_eq!(
        stdout_of(&get),
        "symvault://_config/perplexity/api_key#credential\n"
    );

    let reveal = fixture
        .command()
        .env_remove("SYMVAULT_NO_ENV_WARNING")
        .args(["config", "get", "mcp.perplexity.api_key", "--reveal"])
        .output()
        .expect("ordinary config reveal");
    assert_eq!(reveal.status.code(), Some(0), "{}", stderr_of(&reveal));
    assert_eq!(stdout_of(&reveal), format!("{API_KEY}\n"));
    assert!(stderr_of(&reveal).contains("SYMVAULT_PASSPHRASE is active"));

    // A locked process cannot resolve a reference; that is the locked class
    // (exit 4), not a broken reference.
    let locked = fixture.run_locked(&["config", "get", "mcp.perplexity.api_key", "--reveal"]);
    assert_eq!(locked.status.code(), Some(4), "{}", stderr_of(&locked));
    assert!(locked.stdout.is_empty(), "{}", stdout_of(&locked));
    assert!(
        stderr_of(&locked).contains("vault locked"),
        "{}",
        stderr_of(&locked)
    );

    // An unresolvable reference is a refusal, never an empty value.
    fixture.write_config(&fixture.config_text().replace(
        "_config/perplexity/api_key#credential",
        "_config/perplexity/missing#credential",
    ));
    let unresolved = fixture.run(&["config", "get", "mcp.perplexity.api_key", "--reveal"]);
    assert_eq!(
        unresolved.status.code(),
        Some(1),
        "{}",
        stderr_of(&unresolved)
    );
    assert!(
        unresolved.stdout.is_empty(),
        "an unresolved reference must not print: {}",
        stdout_of(&unresolved)
    );
    assert!(
        stderr_of(&unresolved).contains("config_reference_unresolved"),
        "{}",
        stderr_of(&unresolved)
    );
}

/// int8 re-review I2-R: a failed `config_reveal` resolve must not leave a
/// `released` audit row. The grant happened, but no value reached the caller.
#[test]
fn i2r_a_failed_config_reference_resolve_writes_no_released_audit_row() {
    let fixture = Fixture::with_plaintext_secrets("i2r-audit");
    fixture.gate_off();
    let migrate = fixture.run(&["list"]);
    assert_eq!(migrate.status.code(), Some(0), "{}", stderr_of(&migrate));
    // A second command records/clears the terminal migration journal; editing
    // under a pending journal would be a conflict, not a reference failure.
    let settle = fixture.run(&["config", "list"]);
    assert_eq!(settle.status.code(), Some(0), "{}", stderr_of(&settle));
    fixture.write_config(&fixture.config_text().replace(
        "_config/perplexity/api_key#credential",
        "_config/perplexity/missing#credential",
    ));
    let refused = fixture.run(&["config", "get", "mcp.perplexity.api_key", "--reveal"]);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr_of(&refused));
    assert!(refused.stdout.is_empty(), "{}", stdout_of(&refused));
    let audit = fs::read_to_string(fixture.vault.join("audit-symvault.log")).unwrap_or_default();
    for row in audit.lines() {
        assert!(
            !row.contains(".released\""),
            "a failed resolve must not be audited as released: {row}"
        );
    }
}

/// T-K9: a `symvault://` reference is a value read wherever it sits. A hand edit
/// that places one under a key the classifier does not call secret-bearing must
/// not resolve without the same `config_reveal` approval — otherwise renaming the
/// key would launder the gate.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn t_k9_a_reference_under_a_non_secret_key_still_needs_the_approval() {
    let fixture = Fixture::with_plaintext_secrets("reference-alias");
    // `mcp.acme.base_url` is not secret-bearing by name; the value points at the
    // entry the migration is about to create.
    fixture.append_config(
        "  alias:\n    base_url: symvault://_config/perplexity/api_key#credential\n",
    );
    let migrate = fixture.run(&["list"]);
    assert_eq!(migrate.status.code(), Some(0), "{}", stderr_of(&migrate));

    // Without `--reveal` the reference is printed; that is structure, not a value.
    let plain = fixture.run(&["config", "get", "mcp.alias.base_url"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr_of(&plain));
    assert_eq!(
        stdout_of(&plain),
        "symvault://_config/perplexity/api_key#credential\n"
    );

    // With `--reveal` the required gate refuses in a `CI=1` process: no sheet,
    // no value on stdout.
    let refused = fixture.run(&["config", "get", "mcp.alias.base_url", "--reveal"]);
    assert_eq!(refused.status.code(), Some(5), "{}", stderr_of(&refused));
    assert!(refused.stdout.is_empty(), "{}", stdout_of(&refused));
    assert!(
        stderr_of(&refused).contains("needs approval at this Mac"),
        "{}",
        stderr_of(&refused)
    );

    // The gate-off projection then resolves it, so the refusal above was the
    // approval and not a broken reference.
    fixture.gate_off();
    let resolved = fixture.run(&["config", "get", "mcp.alias.base_url", "--reveal"]);
    assert_eq!(resolved.status.code(), Some(0), "{}", stderr_of(&resolved));
    assert_eq!(stdout_of(&resolved), format!("{API_KEY}\n"));
}

/// T-K14 (addendum A10): `--vault` selects the config file, before and after
/// the subcommand, and no other vault's config is read.
#[test]
fn t_k14_config_honours_the_selected_vault() {
    let off = Fixture::new("vault-a");
    off.gate_off();
    let required = Fixture::new("vault-b");
    let set = required.run(&["config", "set", "security.value_approval", "required"]);
    assert_eq!(set.status.code(), Some(0), "{}", stderr_of(&set));

    let before = off.run(&["config", "get", "security.value_approval"]);
    assert_eq!(before.status.code(), Some(0), "{}", stderr_of(&before));
    assert_eq!(stdout_of(&before), "off\n");

    let after = required.run(&["config", "get", "security.value_approval"]);
    assert_eq!(after.status.code(), Some(0), "{}", stderr_of(&after));
    assert_eq!(stdout_of(&after), "required\n");

    // The spy: the default vault's config is unreadable, so a read of it would
    // fail the command. `--vault` must not touch it.
    let default_dir = off.root.join("h/.symvault");
    fs::create_dir_all(&default_dir).expect("default vault dir");
    let spy = default_dir.join("config.yaml");
    fs::write(&spy, "vaultDir: /nonexistent\n").expect("spy config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&spy, fs::Permissions::from_mode(0o000)).expect("spy mode");
    }
    let spied = off.run(&["config", "get", "vault.authMethod"]);
    assert_eq!(
        spied.status.code(),
        Some(0),
        "a read of $HOME/.symvault/config.yaml would have failed: {}",
        stderr_of(&spied)
    );
    assert_eq!(stdout_of(&spied), "passphrase\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&spy, fs::Permissions::from_mode(0o600)).expect("restore mode");
    }
}

/// A `--vault` path that is a regular file has no journal: the startup hook
/// stays out of the way and the command reports its own error. This is the
/// journal reader's `NotADirectory` branch — without it the hook would turn the
/// command's "vault not initialized" into a migration conflict.
#[test]
fn a_vault_path_that_is_a_file_defers_to_the_command() {
    let fixture = Fixture::new("file-vault");
    let file = fixture.root.join("not-a-directory");
    fs::write(&file, b"not a vault\n").expect("write file");

    let list = fixture
        .base_command_for(&file, false)
        .args(["list"])
        .output()
        .expect("run list");
    assert_eq!(list.status.code(), Some(3), "{}", stderr_of(&list));
    let stderr = stderr_of(&list);
    assert!(
        stderr.contains("vault not initialized"),
        "the command owns the error: {stderr}"
    );
    assert!(
        !stderr.contains("config_migration_conflict")
            && !stderr.contains("config secret migration"),
        "the hook must not claim a migration state: {stderr}"
    );

    let explicit = fixture
        .base_command_for(&file, false)
        .args(["config", "migrate-secrets"])
        .output()
        .expect("run migrate-secrets");
    assert_eq!(explicit.status.code(), Some(0), "{}", stderr_of(&explicit));
    let stdout = stdout_of(&explicit);
    assert!(stdout.contains("phase: none"), "{stdout}");
    assert!(
        stdout.contains("deferred: config.yaml cannot be read"),
        "{stdout}"
    );

    // Nothing was written beside it.
    assert_eq!(
        fs::read(&file).expect("file is untouched"),
        b"not a vault\n".to_vec()
    );
    let mut siblings: Vec<String> = fs::read_dir(&*fixture.root)
        .expect("root")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    siblings.sort();
    assert!(
        !siblings
            .iter()
            .any(|name| name.contains("config-secret-migration") || name.contains("pre-migration")),
        "{siblings:?}"
    );
}

/// `_config/` is reserved: the user-facing writer refuses it (design §5.9.2).
///
/// `set` and `import`/`replace` share `write_fields`, which is where the refusal
/// lives; the CLI has no `create` subcommand.
#[test]
fn reserved_prefix_is_refused_by_the_user_writers() {
    let fixture = Fixture::new("reserved");
    let set = fixture.run(&[
        "set",
        "_config/perplexity/api_key.credential",
        "--value",
        "x",
    ]);
    assert_eq!(set.status.code(), Some(1), "{}", stderr_of(&set));
    assert!(
        stderr_of(&set).contains("reserved for config secrets"),
        "{}",
        stderr_of(&set)
    );

    // `set` refused before the vault was opened; nothing was written.
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        None
    );
}

// ---------------------------------------------------------------------------
// Review S18-C1: the journal is untrusted input.
// ---------------------------------------------------------------------------

/// One hostile rewrite of a journal document, applied to a JSON copy.
type JournalMutation = Box<dyn Fn(&mut serde_json::Value)>;

/// S18-C1: every field of the journal is validated before any mutation, so a
/// forged journal — from a restored archive or a compromised vault directory —
/// cannot name files outside the vault as plaintext input, nor entries the
/// config does not own, nor entries for deletion.
#[test]
fn s18_c1_a_forged_journal_never_mutates() {
    // Each case starts from the same interrupted state — a fresh plaintext
    // vault, killed at G3, with the copy and the entries on disk — and rewrites
    // exactly one field of its journal.
    let cases: Vec<(&str, JournalMutation)> = vec![
        (
            "absolute plaintext source",
            Box::new(|journal| journal["plaintext_source"] = "/etc/passwd".into()),
        ),
        (
            "traversing plaintext source",
            Box::new(|journal| journal["plaintext_source"] = "../../config.yaml".into()),
        ),
        (
            "rollback copy named by a non-rewritten phase",
            Box::new(|journal| {
                journal["plaintext_source"] = COPY.into();
                journal["phase"] = "journaled".into();
            }),
        ),
        (
            "old_hash that is not a digest",
            Box::new(|journal| journal["old_hash"] = "not-a-hash".into()),
        ),
        (
            "entry path that leaves the vault",
            Box::new(|journal| journal["entries"][0]["path"] = "_config/../../identity.age".into()),
        ),
        (
            "entry path the key does not derive",
            Box::new(|journal| journal["entries"][0]["path"] = "_config/somebody/else".into()),
        ),
        (
            "foreign entry path",
            Box::new(|journal| journal["entries"][0]["path"] = "identity.age".into()),
        ),
        (
            "field other than credential",
            Box::new(|journal| journal["entries"][0]["field"] = "password".into()),
        ),
        (
            "key the config does not carry",
            Box::new(|journal| {
                journal["entries"][0]["key"] = "mcp.other.api_key".into();
                journal["entries"][0]["path"] = "_config/other/api_key".into();
            }),
        ),
        (
            "duplicate key",
            Box::new(|journal| {
                let first = journal["entries"][0].clone();
                journal["entries"]
                    .as_array_mut()
                    .expect("entries")
                    .push(first);
            }),
        ),
        (
            "rewritten phase without entries",
            Box::new(|journal| journal["entries"] = serde_json::json!([])),
        ),
        (
            "completed phase without new_hash",
            Box::new(|journal| {
                journal["phase"] = "complete".into();
                journal["new_hash"] = serde_json::Value::Null;
            }),
        ),
    ];
    for (label, mutate) in cases {
        // Rebuild the interrupted state: a fresh plaintext vault, killed at G3.
        let fixture = Fixture::with_plaintext_secrets("forged-case");
        assert_eq!(
            fixture.kill_startup_at("after_g3").as_deref(),
            Some("config_rewritten"),
            "{label}"
        );
        let config_before = fixture.config_bytes();
        let copy_before = fixture.copy_bytes();
        let entries_before = (
            fixture.entry_value("_config/perplexity/api_key", "credential"),
            fixture.entry_value("_config/acme/token", "credential"),
        );
        let mut journal = fixture.journal().expect("journal");
        mutate(&mut journal);
        fixture.write_journal(&journal);
        let hostile_bytes = fixture.journal_bytes().expect("journal bytes");

        let out = fixture.run(&["list"]);
        assert_eq!(out.status.code(), Some(9), "{label}: {}", stderr_of(&out));
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("config_migration_conflict")
                || stderr.contains("config secret migration conflict"),
            "{label}: {stderr}"
        );
        assert!(!stderr.contains(API_KEY), "{label}: {stderr}");
        assert!(!stdout_of(&out).contains(API_KEY), "{label}");

        assert_eq!(fixture.config_bytes(), config_before, "{label}");
        assert_eq!(fixture.copy_bytes(), copy_before, "{label}");
        assert_eq!(
            (
                fixture.entry_value("_config/perplexity/api_key", "credential"),
                fixture.entry_value("_config/acme/token", "credential"),
            ),
            entries_before,
            "{label}: the entries must be untouched"
        );
        assert_eq!(
            fixture.journal_bytes().expect("journal bytes"),
            hostile_bytes,
            "{label}: the journal must not be rewritten"
        );

        // `doctor` reports the same state as a FAIL row.
        let doctor = fixture.run(&[
            "doctor",
            "--no-network",
            "--only",
            "config.secrets",
            "--json",
        ]);
        assert_eq!(
            doctor.status.code(),
            Some(1),
            "{label}: {}",
            stderr_of(&doctor)
        );
        let report: serde_json::Value =
            serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
        assert_eq!(report["results"][0]["status"], "fail", "{label}");
    }

    // The control: an untouched journal of the same shape resumes and completes,
    // so the refusals above were the forged fields and not a wedged vault.
    let fixture = Fixture::with_plaintext_secrets("forged-control");
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    let resumed = fixture.run(&["list"]);
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );
    assert!(!fixture.copy_present());
}

/// S18-C1: the journal and the rollback copy are read through their fixed names
/// and refused when they are not regular files, so a symlink cannot point the
/// migration at another file.
#[test]
#[cfg(unix)]
fn s18_c1_a_symlinked_journal_or_copy_is_refused() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::with_plaintext_secrets("symlinked-artifacts");
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    let config_before = fixture.config_bytes();
    let journal_path = fixture.vault.join(JOURNAL);

    // A journal that is a symlink to a copy of itself.
    let real_journal = fixture.vault.join("journal.real");
    fs::rename(&journal_path, &real_journal).expect("move journal");
    symlink(&real_journal, &journal_path).expect("symlink journal");
    let out = fixture.run(&["list"]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("not a regular file"),
        "the journal symlink must be named: {stderr}"
    );
    assert_eq!(fixture.config_bytes(), config_before, "nothing was written");
    fs::remove_file(&journal_path).expect("remove symlink");
    fs::rename(&real_journal, &journal_path).expect("restore journal");

    // A rollback copy that is a symlink, even to the exact content.
    let copy_path = fixture.vault.join(COPY);
    let copy_bytes = fixture.copy_bytes();
    let elsewhere = fixture.root.join("elsewhere-copy");
    fs::write(&elsewhere, &copy_bytes).expect("write elsewhere");
    fs::remove_file(&copy_path).expect("remove copy");
    symlink(&elsewhere, &copy_path).expect("symlink copy");
    let out = fixture.run(&["list"]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("not a regular file"),
        "the copy symlink must be named: {}",
        stderr_of(&out)
    );
    assert_eq!(fixture.config_bytes(), config_before, "nothing was written");
    assert!(
        fixture.vault.join(JOURNAL).symlink_metadata().is_ok(),
        "the journal is kept"
    );

    // Restored, the resume works: the refusals were the symlinks, and no entry
    // was deleted. (The store itself refuses to open a vault holding a symlinked
    // artefact, so the entries are read only after the copy is restored.)
    fs::remove_file(&copy_path).expect("remove symlink");
    fs::write(&copy_path, &copy_bytes).expect("restore copy");
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned()),
        "the entries are kept"
    );
    let resumed = fixture.run(&["list"]);
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert!(!fixture.copy_present());
    assert_eq!(fixture.plaintext_copies(API_KEY), 0);
}

// ---------------------------------------------------------------------------
// Review S18-C2: the rollback copy is verified before it replaces the config.
// ---------------------------------------------------------------------------

/// S18-C2: a tampered rollback copy must not overwrite the reference-only
/// document. The hash is checked *before* any write, so nothing changes.
#[test]
fn s18_c2_a_tampered_rollback_copy_leaves_everything_unchanged() {
    let fixture = Fixture::with_plaintext_secrets("tampered-copy");
    let plaintext_before = fixture.config_bytes();
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    let rewritten_before = fixture.config_bytes();
    assert!(!String::from_utf8_lossy(&rewritten_before).contains(API_KEY));

    // Still parses, still holds the plaintext, but is not the recorded document.
    let mut tampered = plaintext_before.clone();
    tampered.extend_from_slice(b"# tampered after G3\n");
    fs::write(fixture.vault.join(COPY), &tampered).expect("tamper copy");
    let journal_before = fixture.journal_bytes().expect("journal");

    let out = fixture.run_with(&["list"], &[("SYMVAULT_TEST_FAIL_AT", "g4")]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("config_secret_rollback_unavailable"),
        "{stderr}"
    );
    assert_eq!(
        fixture.config_bytes(),
        rewritten_before,
        "the reference-only document must not be replaced"
    );
    assert_eq!(
        fixture.copy_bytes(),
        tampered,
        "the tampered copy is left for the operator"
    );
    assert_eq!(
        fixture.journal_bytes().expect("journal"),
        journal_before,
        "the journal is unchanged"
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned()),
        "no entry may be deleted when the rollback is refused"
    );

    // Restored, the same injected failure rolls back byte-identically: the
    // refusal above was the copy's hash, not a broken rollback.
    fs::write(fixture.vault.join(COPY), &plaintext_before).expect("restore copy");
    let rolled_back = fixture.run_with(&["list"], &[("SYMVAULT_TEST_FAIL_AT", "g4")]);
    assert_eq!(
        rolled_back.status.code(),
        Some(1),
        "{}",
        stderr_of(&rolled_back)
    );
    assert!(
        stderr_of(&rolled_back).contains("rolled back"),
        "{}",
        stderr_of(&rolled_back)
    );
    assert_eq!(fixture.config_bytes(), plaintext_before);
    assert!(!fixture.copy_present());
    assert!(fixture.journal().is_none());
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        None
    );
}

// ---------------------------------------------------------------------------
// Review S18-C3: one sequence-aware classifier for every consumer.
// ---------------------------------------------------------------------------

/// S18-C3: a secret nested in a sequence is masked by `config list`, moved by
/// the migration and resolved afterwards — one traversal, no consumer that can
/// see what another cannot.
#[test]
fn s18_c3_sequence_nested_secrets_are_masked_and_migrated() {
    const FIRST: &str = "p-sequence-first-0003";
    const SECOND: &str = "p-sequence-second-0004";
    const LIST_ONE: &str = "p-list-value-0005";
    const LIST_TWO: &str = "p-list-value-0006";

    let fixture = Fixture::new("sequences");
    fixture.append_config(&format!(
        "mcp:\n  providers:\n    - name: first\n      api_key: {FIRST}\n    - name: second\n      api_key: {SECOND}\n  rotation:\n    secret:\n      - {LIST_ONE}\n      - {LIST_TWO}\n"
    ));

    // Locked: the document stays plaintext and `config list` must mask every
    // secret-bearing leaf, including the ones inside sequences.
    let locked = fixture.run_locked(&["config", "list"]);
    assert_eq!(locked.status.code(), Some(0), "{}", stderr_of(&locked));
    let listed = stdout_of(&locked);
    for secret in [FIRST, SECOND, LIST_ONE, LIST_TWO] {
        assert!(
            !listed.contains(secret),
            "config list leaked a sequence-nested value: {listed}"
        );
    }
    assert_eq!(
        listed.matches("***").count(),
        4,
        "every sequence-nested secret is masked once: {listed}"
    );
    assert!(
        listed.contains("- name: first"),
        "the non-secret leaf survives: {listed}"
    );

    // The migration moves the same leaves, and the values stay byte-identical.
    let migrated = fixture.run(&["list"]);
    assert_eq!(migrated.status.code(), Some(0), "{}", stderr_of(&migrated));
    assert_no_values("sequence migration", &migrated);
    let config = fixture.config_text();
    assert!(
        config.contains("api_key: symvault://_config/providers/0/api_key#credential"),
        "{config}"
    );
    assert!(
        config.contains("api_key: symvault://_config/providers/1/api_key#credential"),
        "{config}"
    );
    assert!(
        config.contains("- symvault://_config/rotation/secret/0#credential"),
        "{config}"
    );
    assert!(
        config.contains("- symvault://_config/rotation/secret/1#credential"),
        "{config}"
    );
    assert_eq!(
        fixture.entry_value("_config/providers/0/api_key", "credential"),
        Some(FIRST.to_owned())
    );
    assert_eq!(
        fixture.entry_value("_config/providers/1/api_key", "credential"),
        Some(SECOND.to_owned())
    );
    assert_eq!(
        fixture.entry_value("_config/rotation/secret/0", "credential"),
        Some(LIST_ONE.to_owned())
    );
    assert_eq!(
        fixture.entry_value("_config/rotation/secret/1", "credential"),
        Some(LIST_TWO.to_owned())
    );

    // `config list` now prints the references and no value.
    let after = fixture.run(&["config", "list"]);
    assert_eq!(after.status.code(), Some(0), "{}", stderr_of(&after));
    let text = stdout_of(&after);
    for secret in [FIRST, SECOND, LIST_ONE, LIST_TWO] {
        assert!(!text.contains(secret), "config list leaked: {text}");
    }
    assert!(
        text.contains("symvault://_config/providers/0/api_key#credential"),
        "{text}"
    );
}

// ---------------------------------------------------------------------------
// Review S18-I1: ownership survives a crash after the entry write.
// ---------------------------------------------------------------------------

/// S18-I1: a kill after the entry write must not turn the migration's own entry
/// into a "preexisting" one. The later rollback deletes what this run created
/// and keeps the entry that really was there before.
#[test]
fn s18_i1_a_kill_after_the_entry_write_keeps_rollback_ownership() {
    let fixture = Fixture::with_plaintext_secrets("ownership");
    let identity = identity(&fixture.vault);
    // A byte-identical entry that really is somebody else's: G2 adopts it as
    // `preexisting`, and a rollback must keep it.
    write_field(
        &fixture.vault,
        &identity,
        "_config/acme/token",
        "credential",
        ACME_TOKEN,
    );
    let before = fixture.config_bytes();

    assert_eq!(
        fixture.kill_startup_at("after_entry_write").as_deref(),
        Some("journaled")
    );
    // The journal names `_config/perplexity/api_key` without `preexisting`: the
    // write happened, the bookkeeping did not.
    let journal = fixture.journal().expect("journal");
    let entry = journal["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["key"] == "mcp.perplexity.api_key")
        .expect("the written key is journaled");
    assert_eq!(entry["created"], false, "{journal}");
    assert_eq!(entry["preexisting"], false, "{journal}");
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned()),
        "the entry write landed before the crash point"
    );

    // Resume, then fail at G4: the rollback deletes only what this run owns.
    let out = fixture.run_with(&["list"], &[("SYMVAULT_TEST_FAIL_AT", "g4")]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("rolled back"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        None,
        "the migration's own entry must be deleted by the rollback"
    );
    assert_eq!(
        fixture.entry_value("_config/acme/token", "credential"),
        Some(ACME_TOKEN.to_owned()),
        "an entry that was there before must survive the rollback"
    );
    assert_eq!(fixture.config_bytes(), before, "the plaintext is restored");
    assert!(!fixture.copy_present());
    assert!(fixture.journal().is_none());
}

// ---------------------------------------------------------------------------
// Review S18-I2: a journal without its evidence is a conflict.
// ---------------------------------------------------------------------------

/// S18-I2: a pending journal plus a missing `config.yaml` is never "clear". The
/// startup reports a conflict, writes nothing, and `doctor` fails.
#[test]
fn s18_i2_a_pending_journal_without_config_is_a_conflict() {
    // (kill step, phase, whether the pre-migration copy exists in that state)
    let cases = [
        ("after_g1", "journaled", false),
        ("after_g2", "entries_created", false),
        ("after_g3", "config_rewritten", true),
        ("after_g4", "verified", true),
        ("after_complete_phase", "complete", false),
    ];
    for (step, phase, copy) in cases {
        let fixture = Fixture::with_plaintext_secrets(&format!("no-config-{step}"));
        assert_eq!(
            fixture.kill_startup_at(step).as_deref(),
            Some(phase),
            "{step}"
        );
        let journal_before = fixture.journal_bytes().expect("journal");
        let copy_before = fixture.copy_present().then(|| fixture.copy_bytes());
        assert_eq!(copy_before.is_some(), copy, "{step}");
        fs::remove_file(fixture.config_path()).expect("remove the document");

        let out = fixture.run(&["list"]);
        assert_eq!(out.status.code(), Some(9), "{step}: {}", stderr_of(&out));
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("config_migration_conflict"),
            "{step}: {stderr}"
        );
        assert!(
            stderr.contains("config.yaml is missing"),
            "{step}: {stderr}"
        );
        assert!(
            !fixture.config_path().exists(),
            "{step}: nothing was written"
        );
        assert_eq!(
            fixture.journal_bytes().expect("journal"),
            journal_before,
            "{step}: the journal is kept for recovery"
        );
        assert_eq!(
            fixture.copy_present().then(|| fixture.copy_bytes()),
            copy_before,
            "{step}: the copy is kept for recovery"
        );

        let doctor = fixture.run(&[
            "doctor",
            "--no-network",
            "--only",
            "config.secrets",
            "--json",
        ]);
        assert_eq!(
            doctor.status.code(),
            Some(1),
            "{step}: {}",
            stderr_of(&doctor)
        );
        let report: serde_json::Value =
            serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
        assert_eq!(report["results"][0]["status"], "fail", "{step}: {report}");
        assert!(
            report["results"][0]["message"]
                .as_str()
                .is_some_and(|message| message.contains("config.yaml is missing")),
            "{step}: {report}"
        );
    }
}

// ---------------------------------------------------------------------------
// Review S18-I3: a legacy tracked config.yaml is untracked, history reported.
// ---------------------------------------------------------------------------

/// S18-I3: a legacy vault that tracks `config.yaml` is untracked by the
/// migration (through the sync layer's `git rm --cached` flow), so the copy is
/// only deleted once the index no longer publishes the document. `doctor` then
/// reports the plaintext that remains in history, with remediation, and the
/// migration never rewrites history.
#[test]
fn s18_i3_a_legacy_tracked_config_is_untracked_and_history_reported() {
    let fixture = Fixture::with_plaintext_secrets("tracked-config");
    let init = fixture.git(&["init", "-q"]);
    assert!(init.status.success(), "{}", stderr_of(&init));
    // A legacy vault predates the ignore rules: `config.yaml` is in the index
    // even though `init` writes a `.gitignore` that lists it.
    let force = fixture.git(&["add", "-f", "config.yaml", "identity.age"]);
    assert!(force.status.success(), "{}", stderr_of(&force));
    let add = fixture.git(&["add", "-A"]);
    assert!(add.status.success(), "{}", stderr_of(&add));
    let commit = fixture.git(&["commit", "-q", "-m", "legacy vault"]);
    assert!(commit.status.success(), "{}", stderr_of(&commit));
    assert!(
        fixture.tracked().iter().any(|path| path == "config.yaml"),
        "the legacy state is a tracked plaintext config: {:?}",
        fixture.tracked()
    );

    let migrated = fixture.run(&["list"]);
    assert_eq!(migrated.status.code(), Some(0), "{}", stderr_of(&migrated));
    assert_no_values("tracked-config migration", &migrated);

    let tracked = fixture.tracked();
    for path in ["config.yaml", COPY, JOURNAL] {
        assert!(
            !tracked.iter().any(|entry| entry == path),
            "{path} must be untracked after the migration: {tracked:?}"
        );
    }
    // The worktree file is kept, with references only, and the copy is gone
    // because the index no longer publishes it.
    assert_eq!(
        fixture.config_text().matches("symvault://").count(),
        2,
        "{}",
        fixture.config_text()
    );
    assert!(!fixture.copy_present(), "the copy is cleaned up");
    let staged = fixture.git(&["diff", "--cached", "--name-only"]);
    assert!(
        stdout_of(&staged).trim().is_empty(),
        "the untrack commit must leave nothing staged: {}",
        stdout_of(&staged)
    );

    // History still holds the old plaintext: `doctor` names it and says what to
    // do, and nothing rewrote history.
    let log = fixture.git(&["log", "--all", "--format=%H", "--name-only"]);
    assert!(
        stdout_of(&log).contains("config.yaml"),
        "the legacy commit is still in history: {}",
        stdout_of(&log)
    );
    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ]);
    assert_eq!(doctor.status.code(), Some(0), "{}", stderr_of(&doctor));
    let report: serde_json::Value = serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
    let row = &report["results"][0];
    assert_ne!(row["status"], "fail", "{report}");
    assert!(
        row["message"]
            .as_str()
            .is_some_and(|message| message.contains("history")),
        "doctor must report the history exposure: {report}"
    );
    assert!(!stdout_of(&doctor).contains(API_KEY), "{report}");

    // S15's allow-list keeps the file out of later commits.
    fs::write(fixture.config_path(), fixture.config_bytes()).expect("touch config");
    let add_again = fixture.git(&["add", "-A"]);
    assert!(add_again.status.success(), "{}", stderr_of(&add_again));
    let staged = fixture.git(&["diff", "--cached", "--name-only"]);
    assert!(
        !stdout_of(&staged).contains("config.yaml"),
        "config.yaml must not be stageable again: {}",
        stdout_of(&staged)
    );
}

// ---------------------------------------------------------------------------
// Review S18-I4: G4 without the rollback copy is reachable.
// ---------------------------------------------------------------------------

/// S18-I4: `config_rewritten` without the pre-migration copy is the documented
/// G4-without-rollback row (design.md:441). Verification passes ⇒ the migration
/// completes; a reference that no longer resolves ⇒
/// `config_secret_rollback_unavailable`, entries kept, no write.
#[test]
fn s18_i4_resume_without_the_rollback_copy_completes_or_reports_unavailable() {
    // (a) All references resolve: resolution alone is the evidence.
    let fixture = Fixture::with_plaintext_secrets("no-copy-complete");
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    fs::remove_file(fixture.vault.join(COPY)).expect("remove the copy");
    let resumed = fixture.run(&["list"]);
    assert_eq!(resumed.status.code(), Some(0), "{}", stderr_of(&resumed));
    assert_no_values("no-copy resume", &resumed);
    assert_eq!(fixture.journal_phase().as_deref(), Some("complete"));
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned())
    );
    let settled = fixture.run(&["list"]);
    assert_eq!(settled.status.code(), Some(0), "{}", stderr_of(&settled));
    assert!(
        fixture.journal().is_none(),
        "the terminal journal is removed"
    );

    // (b) A reference that no longer resolves: no rollback is possible, so the
    // conflict is the documented reason code and nothing is deleted.
    let fixture = Fixture::with_plaintext_secrets("no-copy-conflict");
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    fs::remove_file(fixture.vault.join(COPY)).expect("remove the copy");
    let rewritten = fixture.config_bytes();
    let identity = identity(&fixture.vault);
    delete_entry(&fixture.vault, &identity, "_config/perplexity/api_key");

    let out = fixture.run(&["list"]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("config_secret_rollback_unavailable"),
        "{stderr}"
    );
    assert_eq!(
        fixture.config_bytes(),
        rewritten,
        "the reference-only document must not be replaced"
    );
    assert_eq!(
        fixture.entry_value("_config/acme/token", "credential"),
        Some(ACME_TOKEN.to_owned()),
        "the other entry is kept"
    );
    assert_eq!(
        fixture.journal_phase().as_deref(),
        Some("config_rewritten"),
        "the journal stays for the operator"
    );
}

// ---------------------------------------------------------------------------
// Review S18-F1: the Git history (and therefore `doctor`) uses the one
// sequence-aware classifier, not a second mapping-only walker.
// ---------------------------------------------------------------------------

/// S18-F1: a committed `config.yaml` whose only plaintext values sit in a
/// provider-object sequence and a secret-valued list is the same exposure the
/// migration and `config list` see. `doctor` must name it after the migration,
/// exactly as it does for a single scalar.
#[test]
fn s18_f1_a_sequence_only_git_exposure_is_reported_by_doctor() {
    const PROVIDER: &str = "p-seq-provider-1001";
    const LISTED: &str = "p-seq-list-1002";

    let fixture = Fixture::new("sequence-history");
    fixture.append_config(&format!(
        "mcp:\n  providers:\n    - name: first\n      api_key: {PROVIDER}\n  rotation:\n    secret:\n      - {LISTED}\n"
    ));
    // A legacy vault that published the plaintext document.
    assert!(
        fixture.git(&["add", "-f", "config.yaml"]).status.success(),
        "stage config.yaml"
    );
    assert!(
        fixture
            .git(&["commit", "--quiet", "-m", "sequence config"])
            .status
            .success(),
        "commit config.yaml"
    );

    let migrated = fixture.run(&["list"]);
    assert_eq!(migrated.status.code(), Some(0), "{}", stderr_of(&migrated));
    assert_eq!(fixture.journal_phase().as_deref(), Some("complete"));
    let config = fixture.config_text();
    assert!(
        !config.contains(PROVIDER) && !config.contains(LISTED),
        "{config}"
    );

    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ]);
    assert_eq!(doctor.status.code(), Some(0), "{}", stderr_of(&doctor));
    let stdout = stdout_of(&doctor);
    assert!(
        !stdout.contains(PROVIDER) && !stdout.contains(LISTED),
        "doctor leaked a value: {stdout}"
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("doctor json");
    let rows = report["results"].as_array().expect("doctor rows");
    assert!(
        !rows.is_empty(),
        "doctor reported nothing for a sequence-only history exposure: {report}"
    );
    assert_ne!(rows[0]["status"], "fail", "{report}");
    assert!(
        rows[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("history")),
        "doctor must report the sequence-only history exposure: {report}"
    );
}

// ---------------------------------------------------------------------------
// Review S18-F2: plural secret leaves are the same values as their singular
// forms — masked, migrated and never printed.
// ---------------------------------------------------------------------------

/// S18-F2: `api_keys`, `credentials`, `webhooks`, `tokens` and `secrets` are
/// secret-bearing exactly as `api_key`, `credential`, `webhook`, `token` and
/// `secret` are: `config list` masks each leaf (never the document), the
/// migration moves it, and a non-secret plural (`hosts`) is untouched.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn s18_f2_plural_secret_leaves_are_masked_and_migrated() {
    const KEY_ONE: &str = "p-plural-key-2001";
    const KEY_TWO: &str = "p-plural-key-2002";
    const CREDENTIAL: &str = "p-plural-credential-2003";
    const WEBHOOK: &str = "https://hooks.example.invalid/T000/p-plural-webhook-2004";
    const TOKEN: &str = "t-plural-token-2005";
    const SECRET: &str = "s-plural-secret-2006";
    const HOST_ONE: &str = "host-one.example.invalid";

    let fixture = Fixture::new("plural-leaves");
    fixture.append_config(&format!(
        "mcp:\n  perplexity:\n    api_keys:\n      - {KEY_ONE}\n      - {KEY_TWO}\n    credentials: {CREDENTIAL}\n  hooks:\n    webhooks:\n      - {WEBHOOK}\n  tokens:\n    - {TOKEN}\n  rotation:\n    secrets:\n      - {SECRET}\nhosts:\n  - {HOST_ONE}\n  - host-two.example.invalid\n"
    ));
    let secrets = [KEY_ONE, KEY_TWO, CREDENTIAL, WEBHOOK, TOKEN, SECRET];

    // Locked: the plaintext document stays, and every plural leaf is masked.
    let locked = fixture.run_locked(&["config", "list"]);
    assert_eq!(locked.status.code(), Some(0), "{}", stderr_of(&locked));
    let listed = stdout_of(&locked);
    for secret in secrets {
        assert!(
            !listed.contains(secret),
            "config list leaked a plural secret: {listed}"
        );
    }
    assert_eq!(
        listed.matches("***").count(),
        6,
        "every plural leaf is masked once: {listed}"
    );
    // A non-secret plural is configuration, not a value.
    assert!(
        listed.contains(HOST_ONE) && listed.contains("host-two.example.invalid"),
        "a non-secret plural stays printable: {listed}"
    );

    // The JSON output of one plural key discloses nothing either.
    let json = fixture.run_locked(&["config", "get", "mcp.perplexity.credentials", "--json"]);
    assert!(
        !stdout_of(&json).contains(CREDENTIAL),
        "{}",
        stdout_of(&json)
    );
    assert!(
        !stderr_of(&json).contains(CREDENTIAL),
        "{}",
        stderr_of(&json)
    );

    // The migration moves the same leaves; the values stay byte-identical.
    let migrated = fixture.run(&["list"]);
    assert_eq!(migrated.status.code(), Some(0), "{}", stderr_of(&migrated));
    assert_no_values("plural migration", &migrated);
    let config = fixture.config_text();
    for reference in [
        "symvault://_config/perplexity/api_keys/0#credential",
        "symvault://_config/perplexity/api_keys/1#credential",
        "symvault://_config/perplexity/credentials#credential",
        "symvault://_config/hooks/webhooks/0#credential",
        "symvault://_config/tokens/0#credential",
        "symvault://_config/rotation/secrets/0#credential",
    ] {
        assert!(config.contains(reference), "missing {reference}: {config}");
    }
    // The non-secret plural is neither masked nor moved.
    assert!(
        config.contains(&format!("- {HOST_ONE}")),
        "the non-secret plural must stay in the document: {config}"
    );
    assert!(
        fixture
            .entry_value("_config/hosts/0", "credential")
            .is_none(),
        "a non-secret plural must not be migrated"
    );
    for (path, value) in [
        ("_config/perplexity/api_keys/0", KEY_ONE),
        ("_config/perplexity/api_keys/1", KEY_TWO),
        ("_config/perplexity/credentials", CREDENTIAL),
        ("_config/hooks/webhooks/0", WEBHOOK),
        ("_config/tokens/0", TOKEN),
        ("_config/rotation/secrets/0", SECRET),
    ] {
        assert_eq!(
            fixture.entry_value(path, "credential"),
            Some(value.to_owned()),
            "{path} must hold the migrated value"
        );
    }
    assert_eq!(fixture.journal_phase().as_deref(), Some("complete"));
    assert!(!fixture.copy_present(), "the copy is cleaned up");

    // `config list` and the JSON output now print references, never a value.
    let after = fixture.run(&["config", "list"]);
    assert_eq!(after.status.code(), Some(0), "{}", stderr_of(&after));
    let text = stdout_of(&after);
    for secret in secrets {
        assert!(!text.contains(secret), "config list leaked: {text}");
    }
    assert!(
        text.contains("symvault://_config/tokens/0#credential"),
        "{text}"
    );
    let json = fixture.run(&["config", "get", "mcp.perplexity.credentials", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr_of(&json));
    assert!(
        !stdout_of(&json).contains(CREDENTIAL),
        "{}",
        stdout_of(&json)
    );
    assert!(
        stdout_of(&json).contains("symvault://_config/perplexity/credentials#credential"),
        "{}",
        stdout_of(&json)
    );
}

// ---------------------------------------------------------------------------
// Review S18-F4: `config get` classifies the resolved leaf, not the final
// segment — a sequence index is a position, not a key name.
// ---------------------------------------------------------------------------

/// S18-F4: `config get mcp.perplexity.api_keys.0` used to look at the last
/// dotted segment (`0`), decide it was not secret-bearing, and print the value
/// in text and JSON. The classifier now answers from the shared leaf set, so a
/// sequence element, a leaf inside a sequence of mappings and a path that
/// selects a whole secret-bearing subtree are gated exactly like the singular
/// leaf; a non-secret plural (`hosts.0`) and a numeric **mapping** key stay
/// printable.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn s18_f4_a_sequence_index_does_not_bypass_the_reveal_gate() {
    const KEY_ONE: &str = "p-f4-index-key-3001";
    const KEY_TWO: &str = "p-f4-index-key-3002";
    const CREDENTIAL: &str = "c-f4-nested-credential-3003";
    const ROTATION: &str = "s-f4-rotation-secret-3004";
    const HOST: &str = "host-f4.example.invalid";
    const CANARIES: [&str; 4] = [KEY_ONE, KEY_TWO, CREDENTIAL, ROTATION];

    let document = format!(
        "mcp:\n  perplexity:\n    api_keys:\n      - {KEY_ONE}\n      - {KEY_TWO}\n    base_url: https://api.example.invalid\n  credentials:\n    - token: {CREDENTIAL}\n  rotation:\n    secret:\n      - {ROTATION}\nhosts:\n  - {HOST}\ncounters:\n  \"0\": 42\n"
    );

    // A locked vault defers the migration, so `config get` sees the plaintext
    // document — exactly the state in which the gate has to hold.
    let fixture = Fixture::new("f4-index");
    fixture.append_config(&document);
    let gated: [(&str, &[&str]); 8] = [
        (
            "sequence index (text)",
            &["config", "get", "mcp.perplexity.api_keys.0"],
        ),
        (
            "sequence index (json)",
            &["config", "get", "mcp.perplexity.api_keys.0", "--json"],
        ),
        (
            "sequence-of-mapping leaf",
            &["config", "get", "mcp.credentials.0.token"],
        ),
        (
            "sequence-of-mapping leaf (json)",
            &["config", "get", "mcp.credentials.0.token", "--json"],
        ),
        (
            "singular list index",
            &["config", "get", "mcp.rotation.secret.0"],
        ),
        (
            "secret-bearing subtree",
            &["config", "get", "mcp.perplexity.api_keys"],
        ),
        (
            "secret-bearing subtree (json)",
            &["config", "get", "mcp.perplexity.api_keys", "--json"],
        ),
        ("whole mcp subtree", &["config", "get", "mcp"]),
    ];
    for (label, args) in gated {
        let out = fixture.run_locked(args);
        assert_eq!(out.status.code(), Some(5), "{label}: {}", stderr_of(&out));
        assert!(out.stdout.is_empty(), "{label}: {}", stdout_of(&out));
        assert!(
            stderr_of(&out).contains("needs approval at this Mac"),
            "{label}: {}",
            stderr_of(&out)
        );
        let everything = format!("{}{}", stdout_of(&out), stderr_of(&out));
        for canary in CANARIES {
            assert!(
                !everything.contains(canary),
                "{label} leaked {canary}: {everything}"
            );
        }
    }

    // Nothing in the document is secret-bearing by position: a non-secret
    // plural and an ordinary scalar still print.
    let printable: [(&str, &[&str], &str); 2] = [
        ("non-secret plural", &["config", "get", "hosts.0"], HOST),
        (
            "sibling scalar",
            &["config", "get", "mcp.perplexity.base_url"],
            "https://api.example.invalid",
        ),
    ];
    for (label, args, expected) in printable {
        let out = fixture.run_locked(args);
        assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr_of(&out));
        assert_eq!(stdout_of(&out), format!("{expected}\n"), "{label}");
    }
    // A numeric segment is never assumed to be a sequence index: `counters.0`
    // addresses the *quoted* mapping key `"0"`, so it is not secret-bearing by
    // position (the classifier's answer is pinned by the `config_secrets` unit
    // test `path_disclosure_follows_the_leaf_not_the_final_segment`). A typed
    // key (`0: 42`) is outside the allow-list and therefore opaque.
    let numeric = fixture.run_locked(&["config", "get", "counters.0"]);
    assert!(
        !stderr_of(&numeric).contains("needs approval at this Mac"),
        "a numeric mapping key must not be gated by position: {}",
        stderr_of(&numeric)
    );

    // The approved path: `value_approval: off` is the documented unattended
    // fixture, and the same indexed paths then print the value.
    let open = Fixture::new("f4-index-off");
    open.append_config(&document);
    open.gate_off();
    let approved: [(&str, &[&str], &str); 3] = [
        (
            "approved sequence index",
            &["config", "get", "mcp.perplexity.api_keys.0"],
            KEY_ONE,
        ),
        (
            "approved nested leaf",
            &["config", "get", "mcp.credentials.0.token"],
            CREDENTIAL,
        ),
        (
            "approved singular list index",
            &["config", "get", "mcp.rotation.secret.0"],
            ROTATION,
        ),
    ];
    for (label, args, expected) in approved {
        let out = open.run_locked(args);
        assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr_of(&out));
        assert_eq!(stdout_of(&out), format!("{expected}\n"), "{label}");
    }
    let json = open.run_locked(&["config", "get", "mcp.perplexity.api_keys.1", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr_of(&json));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_of(&json)).expect("get json");
    assert_eq!(parsed["mcp.perplexity.api_keys.1"], KEY_TWO);

    // After the migration every indexed value is a reference: it prints
    // structurally without a reveal and resolves only behind the gate.
    let migrated = open.run(&["list"]);
    assert_eq!(migrated.status.code(), Some(0), "{}", stderr_of(&migrated));
    let config = open.config_text();
    for reference in [
        "symvault://_config/perplexity/api_keys/0#credential",
        "symvault://_config/perplexity/api_keys/1#credential",
        "symvault://_config/credentials/0/token#credential",
        "symvault://_config/rotation/secret/0#credential",
    ] {
        assert!(config.contains(reference), "missing {reference}: {config}");
    }
    let indexed = open.run(&["config", "get", "mcp.perplexity.api_keys.0"]);
    assert_eq!(indexed.status.code(), Some(0), "{}", stderr_of(&indexed));
    assert_eq!(
        stdout_of(&indexed),
        "symvault://_config/perplexity/api_keys/0#credential\n"
    );
    let subtree = open.run(&["config", "get", "mcp.perplexity.api_keys"]);
    assert_eq!(subtree.status.code(), Some(0), "{}", stderr_of(&subtree));
    let subtree_text = stdout_of(&subtree);
    for canary in CANARIES {
        assert!(
            !subtree_text.contains(canary),
            "a reference-only subtree resolved a value: {subtree_text}"
        );
    }
    assert!(
        subtree_text.contains("symvault://_config/perplexity/api_keys/1#credential"),
        "{subtree_text}"
    );
    let reveal = open.run(&["config", "get", "mcp.perplexity.api_keys.1", "--reveal"]);
    assert_eq!(reveal.status.code(), Some(0), "{}", stderr_of(&reveal));
    assert_eq!(stdout_of(&reveal), format!("{KEY_TWO}\n"));

    // A multi-document file is unclassifiable as a whole (S18-F9), so **in a
    // vault** the automatic migration rule refuses the first command with
    // `config_migration_conflict` (exit 9) before either document is read: the
    // later document is not disclosed, and nothing is written.
    let multi = Fixture::new("f4-multidoc");
    multi.append_config(&format!(
        "mcp:\n  perplexity:\n    api_keys:\n      - {KEY_ONE}\n---\nmcp:\n  perplexity:\n    api_key: {KEY_TWO}\n"
    ));
    let before = multi.config_bytes();
    let reads: [(&str, &[&str]); 2] = [
        (
            "first document",
            &["config", "get", "mcp.perplexity.api_keys.0"],
        ),
        (
            "later document",
            &["config", "get", "mcp.perplexity.api_key"],
        ),
    ];
    for (label, args) in reads {
        let out = multi.run_locked(args);
        assert_eq!(out.status.code(), Some(9), "{label}: {}", stderr_of(&out));
        assert!(
            stderr_of(&out).contains("config_migration_conflict"),
            "{label}: {}",
            stderr_of(&out)
        );
        assert!(out.stdout.is_empty(), "{label}: {}", stdout_of(&out));
        let printed = format!("{}{}", stdout_of(&out), stderr_of(&out));
        for canary in [KEY_ONE, KEY_TWO] {
            assert!(
                !printed.contains(canary),
                "{label} disclosed a value: {printed}"
            );
        }
    }
    assert_eq!(before, multi.config_bytes(), "a refused stream was written");

    // The frozen contract (`get_multidoc_first`, `get_multidoc_second_missing`)
    // is about the **file**, not the vault: `--file` resolves no vault, so the
    // first-command rule cannot run and `config get` reads the first document
    // exactly as Go did (ADR 0047 row 38).
    let file = multi.root.join("multidoc.yaml");
    fs::write(&file, "first: one\n---\nsecond: two\n").expect("write multidoc file");
    let path = file.to_str().expect("utf-8 path");
    let first = multi.run_bare(&["config", "get", "first", "--file", path]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr_of(&first));
    assert_eq!(stdout_of(&first), "one\n");
    let second = multi.run_bare(&["config", "get", "second", "--file", path]);
    assert_eq!(second.status.code(), Some(6), "{}", stderr_of(&second));
    let printed = format!("{}{}", stdout_of(&second), stderr_of(&second));
    assert!(
        !printed.contains("two"),
        "a later document was disclosed: {printed}"
    );
}

// ---------------------------------------------------------------------------
// Review S18-F5: a tagged collection is not a way past the reveal gate.
// ---------------------------------------------------------------------------

/// S18-F5: `api_keys: !!seq [p-canary]` used to print in text and JSON without
/// `config_reveal`, because the read-side classifier handled a tag only when it
/// wrapped a scalar while `lookup_scalar` renders the tagged collection. A tag
/// is not a shape: `!!seq`, `!!map` and an application tag are now classified as
/// the collection they wrap, the same leaf set masks, migrates and appears in the
/// Git scans, and the indexed lookup reads through the tag. The gate holds for
/// the collection, its parent and its elements; with the approval off the paths
/// print; the migration turns each leaf into a reference; `config list` masks.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn s18_f5_a_tagged_collection_does_not_bypass_the_reveal_gate() {
    const FLOW_SEQUENCE: &str = "p-f5-tagged-seq-4001";
    const FLOW_MAPPING: &str = "p-f5-tagged-map-4002";
    const CUSTOM_SEQUENCE: &str = "p-f5-custom-seq-4003";
    const TAGGED_SCALAR: &str = "p-f5-tagged-scalar-4004";
    const HOST: &str = "host-f5.example.invalid";
    const CANARIES: [&str; 4] = [FLOW_SEQUENCE, FLOW_MAPPING, CUSTOM_SEQUENCE, TAGGED_SCALAR];

    let document = format!(
        "mcp:\n  perplexity:\n    api_keys: !!seq [{FLOW_SEQUENCE}]\n  credentials: !!map {{token: {FLOW_MAPPING}}}\n  tagged:\n    secrets: !custom [{CUSTOM_SEQUENCE}]\n  providers:\n    - api_key: !!str {TAGGED_SCALAR}\nhosts:\n  - {HOST}\n"
    );

    // A locked vault defers the migration, so `config get` sees the plaintext
    // document — exactly the state in which the gate has to hold.
    let fixture = Fixture::new("f5-tagged");
    fixture.append_config(&document);

    // The mask: `config list` never prints a value, whatever tag it sits under.
    let listed = fixture.run_locked(&["config", "list"]);
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_of(&listed));
    let mask = stdout_of(&listed);
    for canary in CANARIES {
        assert!(
            !mask.contains(canary),
            "config list leaked {canary}: {mask}"
        );
    }
    assert!(mask.contains("***"), "config list masked nothing: {mask}");

    let gated: [(&str, &[&str]); 10] = [
        (
            "tagged flow sequence",
            &["config", "get", "mcp.perplexity.api_keys"],
        ),
        (
            "tagged flow sequence (json)",
            &["config", "get", "mcp.perplexity.api_keys", "--json"],
        ),
        (
            "tagged sequence element",
            &["config", "get", "mcp.perplexity.api_keys.0"],
        ),
        ("tagged flow mapping", &["config", "get", "mcp.credentials"]),
        (
            "tagged mapping leaf",
            &["config", "get", "mcp.credentials.token"],
        ),
        (
            "custom-tagged sequence",
            &["config", "get", "mcp.tagged.secrets"],
        ),
        (
            "custom-tagged element",
            &["config", "get", "mcp.tagged.secrets.0"],
        ),
        (
            "tagged scalar",
            &["config", "get", "mcp.providers.0.api_key"],
        ),
        ("whole mcp subtree", &["config", "get", "mcp"]),
        (
            "whole mcp subtree (json)",
            &["config", "get", "mcp", "--json"],
        ),
    ];
    for (label, args) in gated {
        let out = fixture.run_locked(args);
        assert_eq!(out.status.code(), Some(5), "{label}: {}", stderr_of(&out));
        assert!(out.stdout.is_empty(), "{label}: {}", stdout_of(&out));
        assert!(
            stderr_of(&out).contains("needs approval at this Mac"),
            "{label}: {}",
            stderr_of(&out)
        );
        let everything = format!("{}{}", stdout_of(&out), stderr_of(&out));
        for canary in CANARIES {
            assert!(
                !everything.contains(canary),
                "{label} leaked {canary}: {everything}"
            );
        }
    }

    // Nothing here is secret-bearing by name: a non-secret plural still prints.
    let printable = fixture.run_locked(&["config", "get", "hosts.0"]);
    assert_eq!(
        printable.status.code(),
        Some(0),
        "{}",
        stderr_of(&printable)
    );
    assert_eq!(stdout_of(&printable), format!("{HOST}\n"));

    // The approved path: `value_approval: off` is the documented unattended
    // fixture, and every tagged path then prints its value.
    let open = Fixture::new("f5-tagged-off");
    open.append_config(&document);
    open.gate_off();
    let approved: [(&str, &[&str], &str); 4] = [
        (
            "approved tagged element",
            &["config", "get", "mcp.perplexity.api_keys.0"],
            FLOW_SEQUENCE,
        ),
        (
            "approved tagged mapping leaf",
            &["config", "get", "mcp.credentials.token"],
            FLOW_MAPPING,
        ),
        (
            "approved custom-tagged element",
            &["config", "get", "mcp.tagged.secrets.0"],
            CUSTOM_SEQUENCE,
        ),
        (
            "approved tagged scalar",
            &["config", "get", "mcp.providers.0.api_key"],
            TAGGED_SCALAR,
        ),
    ];
    for (label, args, expected) in approved {
        let out = open.run_locked(args);
        assert_eq!(out.status.code(), Some(0), "{label}: {}", stderr_of(&out));
        assert_eq!(stdout_of(&out), format!("{expected}\n"), "{label}");
    }
    let json = open.run_locked(&["config", "get", "mcp.perplexity.api_keys.0", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr_of(&json));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_of(&json)).expect("get json");
    assert_eq!(parsed["mcp.perplexity.api_keys.0"], FLOW_SEQUENCE);

    // The migration rewrites the tagged leaves like the untagged ones: each
    // becomes a reference, the tag stays, and no canary survives.
    let migrated = open.run(&["list"]);
    assert_eq!(migrated.status.code(), Some(0), "{}", stderr_of(&migrated));
    let config = open.config_text();
    for reference in [
        "symvault://_config/perplexity/api_keys/0#credential",
        "symvault://_config/credentials/token#credential",
        "symvault://_config/tagged/secrets/0#credential",
        "symvault://_config/providers/0/api_key#credential",
    ] {
        assert!(config.contains(reference), "missing {reference}: {config}");
    }
    for canary in CANARIES {
        assert!(!config.contains(canary), "migrated config holds {canary}");
    }
    let reference = open.run_locked(&["config", "get", "mcp.perplexity.api_keys.0"]);
    assert_eq!(
        reference.status.code(),
        Some(0),
        "{}",
        stderr_of(&reference)
    );
    assert_eq!(
        stdout_of(&reference),
        "symvault://_config/perplexity/api_keys/0#credential\n"
    );
    // The mask still holds on the migrated document (references are structure).
    let listed = open.run_locked(&["config", "list"]);
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_of(&listed));
    assert!(!stdout_of(&listed).contains(FLOW_SEQUENCE));
}

/// S18-F6/F7/F8: the classifier is an allow-list, so a shape it does not
/// positively understand is opaque. Opaque means fail-closed on every surface:
/// `config get` masks it (text and JSON, whatever the enclosing name is
/// called), `config list` masks the whole node, and the migration refuses
/// (`config_migration_conflict`, nothing written) instead of reporting that it
/// found nothing to do.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn s18_f6_f7_f8_unclassifiable_shapes_are_opaque_on_every_surface() {
    const HOST: &str = "opaque-control.example.invalid";

    struct Case {
        label: &'static str,
        document: String,
        /// The path `config get` must gate.
        path: &'static str,
        canary: &'static str,
    }

    let cases = [
        // S18-F6: mapping keys that are not plain or quoted string scalars.
        Case {
            label: "f6-complex-key-block",
            document: "mcp:\n  ? [provider, primary]\n  : {token: p-f6-complex-block}\n".to_owned(),
            path: "mcp",
            canary: "p-f6-complex-block",
        },
        Case {
            label: "f6-complex-key-flow",
            document: "mcp: {? [provider, primary]: {token: p-f6-complex-flow}}\n".to_owned(),
            path: "mcp",
            canary: "p-f6-complex-flow",
        },
        Case {
            label: "f6-tagged-key",
            document: "mcp:\n  !custom token: p-f6-tagged-key\n".to_owned(),
            path: "mcp",
            canary: "p-f6-tagged-key",
        },
        Case {
            label: "f6-typed-key",
            document: "mcp:\n  !!int 1: p-f6-typed-key\n".to_owned(),
            path: "mcp",
            canary: "p-f6-typed-key",
        },
        Case {
            label: "f6-alias-key",
            document: "anchor: &k shared\nmcp:\n  ? *k\n  : p-f6-alias-key\n".to_owned(),
            path: "mcp",
            canary: "p-f6-alias-key",
        },
        // S18-F7: the standard collections that carry data in keys.
        Case {
            label: "f7-set",
            document: "api_keys: !!set\n  p-f7-set:\n".to_owned(),
            path: "api_keys",
            canary: "p-f7-set",
        },
        Case {
            label: "f7-set-nested",
            document: "mcp:\n  tokens: !!set\n    p-f7-set-nested:\n".to_owned(),
            path: "mcp",
            canary: "p-f7-set-nested",
        },
        Case {
            label: "f7-pairs",
            document: "api_keys: !!pairs\n  - p-f7-pairs: null\n".to_owned(),
            path: "api_keys",
            canary: "p-f7-pairs",
        },
        Case {
            label: "f7-omap",
            document: "api_keys: !!omap\n  - p-f7-omap: null\n".to_owned(),
            path: "api_keys",
            canary: "p-f7-omap",
        },
        Case {
            label: "f7-binary",
            document: "api_keys: !!binary cC1mNy1iaW5hcnk=\n".to_owned(),
            path: "api_keys",
            canary: "cC1mNy1iaW5hcnk=",
        },
        // S18-F8: a standard tag that does not match its node.
        Case {
            label: "f8-str-on-flow-mapping",
            document: "api_key: !!str {nested: p-f8-str-flow}\n".to_owned(),
            path: "api_key",
            canary: "p-f8-str-flow",
        },
        Case {
            label: "f8-str-on-block-mapping",
            document: "api_key: !!str\n  nested: p-f8-str-block\n".to_owned(),
            path: "api_key",
            canary: "p-f8-str-block",
        },
        Case {
            label: "f8-seq-on-mapping",
            document: "api_key: !!seq {nested: p-f8-seq-mapping}\n".to_owned(),
            path: "api_key",
            canary: "p-f8-seq-mapping",
        },
        Case {
            label: "f8-map-on-sequence",
            document: "api_key: !!map [p-f8-map-sequence]\n".to_owned(),
            path: "api_key",
            canary: "p-f8-map-sequence",
        },
        // A merge key is not resolved by this traversal, so it is opaque.
        Case {
            label: "f6-merge-key",
            document: "mcp:\n  <<: {token: p-f6-merge}\n".to_owned(),
            path: "mcp",
            canary: "p-f6-merge",
        },
        // The same construct under a name no classifier calls secret.
        Case {
            label: "f7-set-under-non-secret-name",
            document: "hosts_names: !!set\n  p-f7-non-secret:\n".to_owned(),
            path: "hosts_names",
            canary: "p-f7-non-secret",
        },
    ];

    for case in cases {
        let fixture = Fixture::new(case.label);
        fixture.append_config(&case.document);
        fixture.append_config(&format!("hosts:\n  - {HOST}\n"));
        let original = fixture.config_bytes();

        // The mask: the whole opaque node, and nothing of its subtree.
        let listed = fixture.run_locked(&["config", "list"]);
        assert_eq!(
            listed.status.code(),
            Some(0),
            "{}: {}",
            case.label,
            stderr_of(&listed)
        );
        let mask = stdout_of(&listed);
        assert!(
            mask.contains("***"),
            "{}: config list masked nothing: {mask}",
            case.label
        );
        assert!(
            !mask.contains(case.canary),
            "{}: config list leaked {}: {mask}",
            case.label,
            case.canary
        );

        // The gate: text and JSON both refuse without printing.
        for json in [false, true] {
            let mut args = vec!["config", "get", case.path];
            if json {
                args.push("--json");
            }
            let out = fixture.run_locked(&args);
            let label = format!("{} ({})", case.label, if json { "json" } else { "text" });
            assert_eq!(out.status.code(), Some(5), "{label}: {}", stderr_of(&out));
            assert!(out.stdout.is_empty(), "{label}: {}", stdout_of(&out));
            assert!(
                stderr_of(&out).contains("needs approval at this Mac"),
                "{label}: {}",
                stderr_of(&out)
            );
            let everything = format!("{}{}", stdout_of(&out), stderr_of(&out));
            assert!(
                !everything.contains(case.canary),
                "{label} leaked {}: {everything}",
                case.canary
            );
        }

        // A non-secret key beside it stays readable: the gate is the shape, not
        // the whole document.
        let control = fixture.run_locked(&["config", "get", "hosts.0"]);
        assert_eq!(
            control.status.code(),
            Some(0),
            "{}: {}",
            case.label,
            stderr_of(&control)
        );
        assert_eq!(stdout_of(&control), format!("{HOST}\n"), "{}", case.label);

        // The migration refuses the write path: no journal, no rewrite, no
        // value in the report.
        let migrated = fixture.run(&["config", "migrate-secrets"]);
        assert_eq!(
            migrated.status.code(),
            Some(9),
            "{}: {}",
            case.label,
            stderr_of(&migrated)
        );
        let stderr = stderr_of(&migrated);
        assert!(
            stderr.contains("config_migration_conflict"),
            "{}: {stderr}",
            case.label
        );
        assert!(
            stderr.contains("does not understand"),
            "{}: {stderr}",
            case.label
        );
        assert!(
            !format!("{}{}", stdout_of(&migrated), stderr).contains(case.canary),
            "{}: the refusal leaked {}",
            case.label,
            case.canary
        );
        assert!(
            fixture.journal().is_none(),
            "{}: a journal was written",
            case.label
        );
        assert_eq!(
            fixture.config_bytes(),
            original,
            "{}: the refusal rewrote config.yaml",
            case.label
        );
    }

    // The approved path prints the subtree: the gate above is a gate, not a
    // parse failure. (`hosts_names` is a name no classifier calls secret and a
    // key the typed config ignores, so only the classification can hold it.)
    let open = Fixture::new("f678-approved");
    open.append_config("hosts_names: !!set\n  p-f6-approved:\n");
    open.gate_off();
    let printed = open.run_locked(&["config", "get", "hosts_names"]);
    assert_eq!(printed.status.code(), Some(0), "{}", stderr_of(&printed));
    assert!(
        stdout_of(&printed).contains("p-f6-approved"),
        "{}",
        stdout_of(&printed)
    );
}

// ---------------------------------------------------------------------------
// Review S18-F3: G4 compares against the plaintext source the journal names.
// ---------------------------------------------------------------------------

/// S18-F3: only the documented `config_rewritten`-without-copy row may verify
/// without a plaintext source. A copy that parses but no longer carries the
/// journaled values, and one that cannot be read at all, must fail closed: no
/// `verified`, no `complete`, no copy deletion, and `doctor` reports the
/// conflict.
#[test]
fn s18_f3_g4_requires_the_plaintext_source_it_was_given() {
    // (a) The copy parses but holds none of the journaled plaintext: the old
    // path compared nothing and completed.
    let fixture = Fixture::with_plaintext_secrets("g4-corrupt-copy");
    assert_eq!(
        fixture.kill_startup_at("after_g3").as_deref(),
        Some("config_rewritten")
    );
    let rewritten = fixture.config_bytes();
    fs::write(fixture.vault.join(COPY), b"vault: {}\n").expect("corrupt the copy");

    let out = fixture.run(&["list"]);
    assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("config_migration_conflict"), "{stderr}");
    assert!(!stderr.contains(API_KEY), "{stderr}");
    assert_eq!(
        fixture.journal_phase().as_deref(),
        Some("config_rewritten"),
        "a source without the journaled values never completes"
    );
    assert_eq!(
        fixture.config_bytes(),
        rewritten,
        "the reference-only document is kept"
    );
    assert_eq!(
        fixture.copy_bytes(),
        b"vault: {}\n",
        "the copy is left for the operator"
    );
    assert_eq!(
        fixture.entry_value("_config/perplexity/api_key", "credential"),
        Some(API_KEY.to_owned()),
        "the entries are kept"
    );

    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ]);
    // A failing check is a non-zero doctor (A9): the row is a FAIL, not the
    // pending WARN the state would carry with usable evidence.
    assert_eq!(doctor.status.code(), Some(1), "{}", stderr_of(&doctor));
    let report: serde_json::Value = serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
    let rows = report["results"].as_array().expect("doctor rows");
    assert_eq!(
        rows.first().map(|row| &row["status"]),
        Some(&serde_json::Value::String("fail".to_owned())),
        "doctor must fail on the unusable source: {report}"
    );

    // (b) An unreadable copy: the read error is never a "no copy" state.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let fixture = Fixture::with_plaintext_secrets("g4-unreadable-copy");
        assert_eq!(
            fixture.kill_startup_at("after_g3").as_deref(),
            Some("config_rewritten")
        );
        let rewritten = fixture.config_bytes();
        fs::set_permissions(fixture.vault.join(COPY), fs::Permissions::from_mode(0o000))
            .expect("make the copy unreadable");
        if fs::read(fixture.vault.join(COPY)).is_ok() {
            // A privileged runner can read mode 000; the case needs an
            // unreadable file, not a different code path.
            eprintln!("skipped: this user can read a 0000 copy");
        } else {
            let out = fixture.run(&["list"]);
            assert_eq!(out.status.code(), Some(9), "{}", stderr_of(&out));
            assert!(
                stderr_of(&out).contains("pre-migration"),
                "{}",
                stderr_of(&out)
            );
            assert_eq!(
                fixture.journal_phase().as_deref(),
                Some("config_rewritten"),
                "an unreadable source never completes"
            );
            assert_eq!(fixture.config_bytes(), rewritten);
            let doctor = fixture.run(&[
                "doctor",
                "--no-network",
                "--only",
                "config.secrets",
                "--json",
            ]);
            assert_eq!(doctor.status.code(), Some(1), "{}", stderr_of(&doctor));
            let report: serde_json::Value =
                serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
            let rows = report["results"].as_array().expect("doctor rows");
            assert_eq!(
                rows.first().map(|row| &row["status"]),
                Some(&serde_json::Value::String("fail".to_owned())),
                "doctor must fail on the unreadable copy: {report}"
            );
        }
        let _ = fs::set_permissions(fixture.vault.join(COPY), fs::Permissions::from_mode(0o600));
    }
}

// ---------------------------------------------------------------------------
// Review round 6 — S18-F9/F10/F11: a stream, or a name, the classifier cannot
// address as a whole fails closed on every surface.
// ---------------------------------------------------------------------------

/// The `config.secrets` row of one `doctor --only config.secrets --json` run.
fn config_secrets_row(fixture: &Fixture) -> (Option<i32>, serde_json::Value) {
    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "config.secrets",
        "--json",
    ]);
    let report: serde_json::Value =
        serde_json::from_str(&stdout_of(&doctor)).unwrap_or(serde_json::Value::Null);
    let row = report["results"]
        .as_array()
        .and_then(|rows| rows.first())
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    (doctor.status.code(), row)
}

/// S18-F9 (Critical): `config list` and the migration analysed only the first
/// YAML document, so a later secret or opaque document was printed verbatim and
/// "migrated": `masked_document` returned `Ok(None)` — "print the original
/// bytes" — for a stream whose first document held nothing to mask.
///
/// A config with more than one document is unclassifiable **as a whole**:
/// `config list` refuses it, the automatic rule and the explicit command refuse
/// it with `config_migration_conflict` (exit 9, nothing written), and `doctor`
/// reports a FAIL row (exit 1) that names no value.
#[test]
fn s18_f9_a_multi_document_config_is_refused_whole() {
    const LATER: &str = "p-f9-later-canary-5001";

    struct Case {
        label: &'static str,
        document: String,
    }

    let cases = [
        // A secret in a later document after a benign first one.
        Case {
            label: "f9-secret-later",
            document: format!("hosts: [one]\n---\napi_keys: [{LATER}]\n"),
        },
        // A later document the allow-list cannot read at all.
        Case {
            label: "f9-opaque-later",
            document: format!("hosts: [one]\n---\napi_keys: !!set\n  {LATER}:\n"),
        },
        // An empty or comment-only first document (the `Ok(None)` fast path).
        // A leading `---` opens the first document, so each needs its own
        // marker pair to be a *second* document.
        Case {
            label: "f9-empty-first",
            document: format!("---\n---\napi_keys: [{LATER}]\n"),
        },
        Case {
            label: "f9-comment-first",
            document: format!("---\n# nothing to mask here\n---\napi_keys: [{LATER}]\n"),
        },
        // A second document that carries nothing: still two documents.
        Case {
            label: "f9-empty-later",
            document: "hosts: [one]\n---\n".to_owned(),
        },
    ];

    for case in cases {
        let fixture = Fixture::new(case.label);
        fixture.write_config(&case.document);
        let original = fixture.config_bytes();

        // `config list` never prints a later document.
        let listed = fixture.run_locked(&["config", "list"]);
        let listing = format!("{}{}", stdout_of(&listed), stderr_of(&listed));
        assert!(
            !listing.contains(LATER),
            "{}: config list leaked a later document: {listing}",
            case.label
        );
        assert_ne!(
            listed.status.code(),
            Some(0),
            "{}: config list accepted a multi-document config: {listing}",
            case.label
        );

        // The automatic rule refuses the first command of any kind.
        let first = fixture.run(&["list"]);
        assert_eq!(
            first.status.code(),
            Some(9),
            "{}: {}",
            case.label,
            stderr_of(&first)
        );
        assert!(
            stderr_of(&first).contains("config_migration_conflict"),
            "{}: {}",
            case.label,
            stderr_of(&first)
        );
        let everything = format!("{}{}", stdout_of(&first), stderr_of(&first));
        assert!(
            !everything.contains(LATER),
            "{}: the refusal leaked a value: {everything}",
            case.label
        );

        // The explicit command refuses too — not a `deferred` success.
        let explicit = fixture.run(&["config", "migrate-secrets"]);
        assert_eq!(
            explicit.status.code(),
            Some(9),
            "{}: {}",
            case.label,
            stderr_of(&explicit)
        );
        let stderr = stderr_of(&explicit);
        assert!(
            stderr.contains("config_migration_conflict"),
            "{}: {stderr}",
            case.label
        );
        assert!(
            !format!("{}{}", stdout_of(&explicit), stderr).contains(LATER),
            "{}: the refusal leaked a value",
            case.label
        );
        assert_eq!(
            fixture.config_bytes(),
            original,
            "{}: the refusal rewrote config.yaml",
            case.label
        );
        assert!(
            fixture.journal().is_none(),
            "{}: a journal was written",
            case.label
        );
        assert!(
            !fixture.copy_present(),
            "{}: a pre-migration copy was written",
            case.label
        );
        // G1 writes the journal before G2 writes any entry, so "no journal"
        // is also "no `_config/` entry" — and the store layer refuses this
        // document on its own (`serde_yaml_ng` rejects a multi-document
        // stream), which is the same fail-closed answer from below.

        // `doctor` explains the state: a FAIL row, exit 1, no value.
        let (code, row) = config_secrets_row(&fixture);
        assert_eq!(code, Some(1), "{}: doctor must fail: {row}", case.label);
        assert_eq!(row["id"], "config.secrets", "{}", case.label);
        assert_eq!(row["status"], "fail", "{}: {row}", case.label);
        let message = row["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("unclassifiable config"),
            "{}: doctor must name the classification: {message}",
            case.label
        );
        assert!(
            !row.to_string().contains(LATER),
            "{}: the doctor row leaked a value: {row}",
            case.label
        );
    }

    // The frozen contract is untouched where it applies: `config get --file`
    // reads the first document of a multi-document *file* (`get_multidoc_first`)
    // and no other command sees the file because no vault resolves.
    let fixture = Fixture::new("f9-frozen-get");
    let file = fixture.root.join("multidoc.yaml");
    fs::write(
        &file,
        format!("first: one\nsecond: {LATER}\n---\nfirst: two\nsecond: three\n"),
    )
    .expect("write the multi-document file");
    let get = fixture
        .command()
        .args(["config", "get", "first", "--file"])
        .arg(&file)
        .output()
        .expect("run config get --file");
    assert_eq!(get.status.code(), Some(0), "{}", stderr_of(&get));
    assert_eq!(stdout_of(&get), "one\n");
}

/// S18-F10 (Critical): a literal dotted mapping key (`"a.api_key": p`,
/// `"mcp.retry.token": t`) was flattened into an unescaped path, so masking and
/// the migration wrote a **nested** path and left the literal plaintext in
/// place. Such a name is now opaque under the allow-list: `config list` masks
/// the whole node or refuses, `config get` gates the enclosing path, the
/// migration refuses with exit 9 and writes nothing, and `doctor` fails.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn s18_f10_a_literal_dotted_key_is_opaque_on_every_surface() {
    const CANARY: &str = "p-f10-dotted-canary-5002";
    const NESTED: &str = "p-f10-nested-canary-5003";

    struct Case {
        label: &'static str,
        document: String,
        /// The `config get` path that would render the literal key.
        path: &'static str,
    }

    let cases = [
        Case {
            label: "f10-dotted-provider",
            document: format!("\"mcp.perplexity\": {{api_key: {CANARY}}}\n"),
            path: "mcp.perplexity",
        },
        Case {
            label: "f10-dotted-leaf",
            document: format!("mcp:\n  \"perplexity.api_key\": {CANARY}\n"),
            path: "mcp",
        },
        Case {
            label: "f10-dotted-secret-map",
            document: format!("mcp:\n  \"retry.token\": {CANARY}\n"),
            path: "mcp",
        },
        // The literal/nested collision: both branches collapsed to one path.
        Case {
            label: "f10-literal-nested-collision",
            document: format!("\"a.b\": {{api_key: {CANARY}}}\na: {{b: {{api_key: {NESTED}}}}}\n"),
            path: "a",
        },
        Case {
            label: "f10-bracket-name",
            document: format!("\"api[key]\": {CANARY}\n"),
            path: "api[key]",
        },
        Case {
            label: "a-m2-del-name",
            document: format!("mcp:\n  \"a\\x7Fb\": {CANARY}\n"),
            path: "mcp",
        },
        Case {
            label: "a-m2-c1-nel-name",
            document: format!("mcp:\n  \"a\\u0085b\": {CANARY}\n"),
            path: "mcp",
        },
    ];

    for case in cases {
        let fixture = Fixture::new(case.label);
        fixture.write_config(&case.document);
        let original = fixture.config_bytes();

        // The mask: nothing of the literal key survives, whichever form the
        // masker chose (whole-node mask or a refusal of the whole document).
        let listed = fixture.run_locked(&["config", "list"]);
        let listing = format!("{}{}", stdout_of(&listed), stderr_of(&listed));
        for canary in [CANARY, NESTED] {
            assert!(
                !listing.contains(canary),
                "{}: config list leaked {canary}: {listing}",
                case.label
            );
        }
        assert!(
            listed.status.code() != Some(0) || stdout_of(&listed).contains("***"),
            "{}: config list printed the document unmasked: {listing}",
            case.label
        );

        // The gate: the enclosing path needs the approval, text and JSON.
        for json in [false, true] {
            let mut args = vec!["config", "get", case.path];
            if json {
                args.push("--json");
            }
            let out = fixture.run_locked(&args);
            let label = format!("{} ({})", case.label, if json { "json" } else { "text" });
            let printed = format!("{}{}", stdout_of(&out), stderr_of(&out));
            for canary in [CANARY, NESTED] {
                assert!(
                    !printed.contains(canary),
                    "{label}: config get leaked {canary}: {printed}"
                );
            }
        }

        // The migration refuses the write path and writes nothing.
        let migrated = fixture.run(&["config", "migrate-secrets"]);
        assert_eq!(
            migrated.status.code(),
            Some(9),
            "{}: {}",
            case.label,
            stderr_of(&migrated)
        );
        assert!(
            stderr_of(&migrated).contains("config_migration_conflict"),
            "{}: {}",
            case.label,
            stderr_of(&migrated)
        );
        assert_eq!(
            fixture.config_bytes(),
            original,
            "{}: the refusal rewrote config.yaml",
            case.label
        );
        assert!(
            fixture.journal().is_none(),
            "{}: a journal was written",
            case.label
        );

        // `doctor` fails instead of reporting a clean config.
        let (code, row) = config_secrets_row(&fixture);
        assert_eq!(code, Some(1), "{}: doctor must fail: {row}", case.label);
        assert_eq!(row["status"], "fail", "{}: {row}", case.label);
        let text = row.to_string();
        for canary in [CANARY, NESTED] {
            assert!(
                !text.contains(canary),
                "{}: the doctor row leaked {canary}: {text}",
                case.label
            );
        }
    }
}

/// S18-F11 (Important): `inspect` turned the classifier's error into
/// `config.secrets: none`/OK (`unwrap_or_default`), a false health result for
/// exactly the documents every other surface refuses. A classifier error is now
/// a FAIL with a value-free reason and doctor's non-zero exit (A9).
#[test]
fn s18_f11_doctor_reports_an_unclassifiable_config_as_failing() {
    // (a) A shape outside the allow-list.
    let opaque = Fixture::new("f11-opaque");
    opaque.write_config("api_keys: !!set\n  p-f11-canary-5004:\n");
    let (code, row) = config_secrets_row(&opaque);
    assert_eq!(code, Some(1), "doctor must exit 1: {row}");
    assert_eq!(row["status"], "fail", "{row}");
    let message = row["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("unclassifiable config"),
        "doctor must name the classification: {message}"
    );
    assert!(
        !message.contains("p-f11-canary-5004"),
        "the reason must be value-free: {message}"
    );
    assert_ne!(message, "none", "doctor must not report a clean config");

    // (b) A multi-document stream.
    let multi = Fixture::new("f11-multidoc");
    multi.write_config("hosts: [one]\n---\napi_keys: [p-f11-canary-5005]\n");
    let (code, row) = config_secrets_row(&multi);
    assert_eq!(code, Some(1), "doctor must exit 1: {row}");
    assert_eq!(row["status"], "fail", "{row}");
    assert!(
        row["message"]
            .as_str()
            .unwrap_or_default()
            .contains("unclassifiable config"),
        "{row}"
    );

    // (c) The controls: an ordinary config is still OK — the row is
    // `omit_when_ok`, so `none` is the absence of a row, not a FAIL — and a
    // config with a plaintext secret is the pending WARN it was.
    let clean = Fixture::new("f11-clean");
    clean.append_config("hosts:\n  - host-f11.example.invalid\n");
    let (code, row) = config_secrets_row(&clean);
    assert_eq!(code, Some(0), "{row}");
    assert_eq!(
        row,
        serde_json::Value::Null,
        "a clean config prints no row: {row}"
    );

    let pending = Fixture::with_plaintext_secrets("f11-pending");
    let (code, row) = config_secrets_row(&pending);
    assert_eq!(code, Some(0), "{row}");
    assert_eq!(row["status"], "warn", "{row}");
    assert!(
        row["message"]
            .as_str()
            .unwrap_or_default()
            .contains("plaintext key(s) pending"),
        "{row}"
    );
}
