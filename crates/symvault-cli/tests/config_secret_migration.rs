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
//!   value is `config_secret_conflict` with no write and no overwrite;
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
//!   vault is selected.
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
            .arg("--vault")
            .arg(vault)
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

    fn journal_phase(&self) -> Option<String> {
        self.journal()
            .and_then(|journal| journal["phase"].as_str().map(str::to_owned))
    }

    fn copy_present(&self) -> bool {
        self.vault.join(COPY).is_file()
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
    fn kill_at(&self, child: &mut Child) -> String {
        let marker = self.vault.join(MARKER);
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Ok(step) = fs::read_to_string(&marker) {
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

/// T-K8: an entry that already holds a different value stops the run with a
/// conflict that names the key, and nothing is written or overwritten.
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

    let reveal = fixture.run(&["config", "get", "mcp.perplexity.api_key", "--reveal"]);
    assert_eq!(reveal.status.code(), Some(0), "{}", stderr_of(&reveal));
    assert_eq!(stdout_of(&reveal), format!("{API_KEY}\n"));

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

/// T-K9: a `symvault://` reference is a value read wherever it sits. A hand edit
/// that places one under a key the classifier does not call secret-bearing must
/// not resolve without the same `config_reveal` approval — otherwise renaming the
/// key would launder the gate.
#[test]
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
