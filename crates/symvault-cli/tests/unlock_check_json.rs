#![cfg(target_os = "macos")]
//! `symvault unlock --check --json`: the machine-readable session document.
//!
//! One line on stdout —
//! `{"unlocked":<bool>,"expires_in_s":<u64|null>,"idle_lock":"none","session":"helper"|"agent"|"legacy"}`
//! — for every vault kind that can answer `--check`, with the shipped exit code
//! and stderr of that kind unchanged. Text mode keeps its frozen bytes: the
//! `Session active` line and the doubled `no active session: vault locked`
//! refusal.
//!
//! Isolation follows the sibling hardened tests:
//!
//! * a hardened main vault uses the debug helper seam `SYMVAULT_HK2B_SESSION`
//!   (`memory` = live session, `locked` = none) and the seam log proves the
//!   `--check` request is `status`, never `begin_unlock`;
//! * a hardened agent vault uses the debug DP double `SYMVAULT_HK2B_DP` seeded
//!   like the agent bootstrap's B4 writes do;
//! * the legacy session cache needs a persistent keyring, so those cases run in
//!   a sandbox `HOME` whose default keychain is a throw-away one created with
//!   `security create-keychain` (the pattern of `cli_unlock_ttl.rs`). The
//!   developer's login keychain is never read or written.
//!
//! No case touches `~/.symvault`, `~/.symvault-agent` or a real helper.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use symvault_hk::{FakeKeychain, ItemClass, ItemRef, KeychainContext, PresenceStore};

const PASSPHRASE: &str = "synthetic-unlock-check-json-passphrase";
const ENTRY: &str = "work/session-check";
const SECURITY: &str = "/usr/bin/security";
const WRAP: [u8; 32] = [0x5a; 32];
/// D8's fixed maximum: eight hours, no idle lock.
const SESSION_TTL_S: u64 = 8 * 60 * 60;

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
    dp: PathBuf,
    log: PathBuf,
    keychain: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = security(
            &self.home,
            &["delete-keychain", self.keychain.to_str().expect("utf-8")],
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

impl Sandbox {
    /// A fresh vault created by the shipped `init`, a throw-away default
    /// keychain in `HOME`, and — for `helper`/`agent` — the `.hk-migration.json`
    /// record that makes the vault hardened.
    fn new(kind: &str) -> Self {
        let guard = tempfile::Builder::new()
            .prefix("symvault-check-json-")
            .tempdir()
            .expect("sandbox");
        let home = guard.path().join("home");
        // TMPDIR must exist: `git init` allocates its output through it.
        fs::create_dir_all(home.join("tmp")).expect("home");
        let keychains = home.join("Library/Keychains");
        fs::create_dir_all(&keychains).expect("keychain dir");
        let keychain = keychains.join("login.keychain-db");
        let vault = guard.path().join("vault");
        let sandbox = Self {
            dp: guard.path().join("dp.json"),
            log: guard.path().join("session.log"),
            _guard: guard,
            home,
            vault,
            keychain,
        };
        sandbox.create_keychain();
        let init = sandbox
            .command(&[])
            .arg("--vault")
            .arg(&sandbox.vault)
            .args(["init", "--auth", "passphrase"])
            .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .output()
            .expect("init");
        assert!(init.status.success(), "init: {init:?}");
        match kind {
            "helper" => sandbox.harden("main"),
            "agent" => {
                let add = sandbox
                    .command(&[])
                    .arg("--vault")
                    .arg(&sandbox.vault)
                    .args(["add", ENTRY, "--value", "agent-value", "--force"])
                    .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
                    .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
                    .output()
                    .expect("add");
                assert!(add.status.success(), "add: {add:?}");
                sandbox.harden("agent");
                // The agent bootstrap writes the wrap key and the identity cache;
                // the session window is written by `unlock` itself.
                let items = sandbox.agent_items();
                fs::write(&sandbox.dp, serde_json::to_string(&items).expect("dp json"))
                    .expect("seed dp");
            }
            "legacy" => {}
            other => panic!("unknown vault kind {other}"),
        }
        sandbox
    }

    /// A default keychain that belongs to the sandbox `HOME` alone.
    fn create_keychain(&self) {
        let keychain_text = self.keychain.to_str().expect("utf-8");
        for args in [
            &[
                "create-keychain",
                "-p",
                "check-json-keychain",
                keychain_text,
            ][..],
            &["default-keychain", "-s", keychain_text][..],
            &["set-keychain-settings", keychain_text][..],
        ] {
            let output = security(&self.home, args);
            assert!(output.status.success(), "security {args:?}: {output:?}");
        }
    }

    fn harden(&self, vault_kind: &str) {
        let presence = if vault_kind == "agent" {
            "absent"
        } else {
            "migrated"
        };
        fs::write(
            self.vault.join(".hk-migration.json"),
            format!(
                r#"{{"schema_version":3,"vault_kind":"{vault_kind}","state":"complete","passphrase_presence":"{presence}","presence_slots":1,"active_slot":1}}"#
            ),
        )
        .expect("state record");
    }

    /// `agent-wrap-key` and `agent-identity-cache`, exactly as B4 writes them.
    fn agent_items(&self) -> BTreeMap<String, String> {
        let identity = identity_text(&self.vault, PASSPHRASE);
        let fake = FakeKeychain::new();
        let key_item = ItemRef::new(&self.vault, ItemClass::AgentWrapKey);
        fake.seed(&key_item, &WRAP);
        let cache = PresenceStore::new(&fake)
            .encrypt_under(&key_item, identity.as_slice(), KeychainContext::none())
            .expect("encrypt identity cache");
        let mut items = BTreeMap::new();
        for (class, value) in [
            (ItemClass::AgentWrapKey, WRAP.to_vec()),
            (ItemClass::AgentIdentityCache, cache),
        ] {
            let item = ItemRef::new(&self.vault, class);
            items.insert(
                format!("{}\u{1}{}", item.service, item.account),
                hex(&value),
            );
        }
        items
    }

    /// The base environment. `CI` and `SYMVAULT_TEST_KEYRING=memory` keep every
    /// case off the developer's keychain; [`Self::legacy_run`] removes both so
    /// the session cache persists in this sandbox's own keychain.
    fn command(&self, extra: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
        command
            .current_dir(&self.home)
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
            .stdin(std::process::Stdio::null());
        for (key, value) in extra {
            command.env(key, value);
        }
        command
    }

    /// One invocation against the debug helper seam of `mode`
    /// (`memory` = live session, `locked` = none).
    fn helper_run(&self, mode: &str, args: &[&str]) -> Output {
        let log = self.log.to_str().expect("log path");
        self.command(&[
            ("SYMVAULT_HK2B_SESSION", mode),
            ("SYMVAULT_HK2B_SESSION_PASSPHRASE", PASSPHRASE),
            ("SYMVAULT_HK2B_SESSION_LOG", log),
        ])
        .arg("--vault")
        .arg(&self.vault)
        .args(args)
        .output()
        .expect("run symvault")
    }

    /// One invocation against the file-backed DP double.
    fn dp_run(&self, args: &[&str]) -> Output {
        let seam = format!("dir:{}", self.dp.display());
        self.command(&[("SYMVAULT_HK2B_DP", &seam)])
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .output()
            .expect("run symvault")
    }

    /// The shipping legacy path: no `CI` switch and no in-memory keyring, so
    /// this sandbox's own default keychain is the session cache and a session
    /// survives into the next process.
    fn legacy_command(&self, extra: &[(&str, &str)]) -> Command {
        let mut command = self.command(extra);
        command.env_remove("CI").env_remove("SYMVAULT_TEST_KEYRING");
        command
    }

    /// One invocation on the legacy path.
    fn legacy_run(&self, args: &[&str]) -> Output {
        self.legacy_command(&[])
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .output()
            .expect("run symvault")
    }

    /// The helper operations a seam run saw, in order, without the vault path.
    fn session_ops(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        log.lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }
}

fn identity_text(vault: &Path, passphrase: &str) -> Vec<u8> {
    let envelope = fs::read(vault.join("identity.age")).expect("identity.age");
    let identity = symvault_crypto::decrypt_identity(
        &envelope,
        &symvault_crypto::SecretBytes::new(passphrase.as_bytes()),
    )
    .expect("decrypt identity");
    symvault_crypto::identity_string(&identity)
        .as_bytes()
        .to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The one document `--check --json` is allowed to print, byte for byte.
fn document(unlocked: bool, expires_in_s: Option<u64>, session: &str) -> String {
    let expires = expires_in_s.map_or_else(|| "null".to_owned(), |value| value.to_string());
    format!(
        "{{\"unlocked\":{unlocked},\"expires_in_s\":{expires},\"idle_lock\":\"none\",\"session\":\"{session}\"}}\n"
    )
}

/// Issue #1648: an active helper session reports the seconds left of the fixed
/// eight-hour maximum, and `--check` asks the helper's `status` request — the
/// one operation that never prompts.
#[test]
fn an_active_helper_session_reports_its_remaining_window() {
    let sandbox = Sandbox::new("helper");

    let text = sandbox.helper_run("memory", &["unlock", "--check"]);
    assert_eq!(text.status.code(), Some(0), "{}", stderr(&text));
    assert_eq!(
        stdout(&text),
        "",
        "text mode prints no stdout document: {}",
        stdout(&text)
    );
    assert_eq!(stderr(&text), "Session active\n");

    let json = sandbox.helper_run("memory", &["unlock", "--check", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    assert_eq!(
        stdout(&json),
        document(true, Some(SESSION_TTL_S), "helper"),
        "one JSON line with the fixed maximum"
    );
    assert_eq!(
        stderr(&json),
        "Session active\n",
        "the stderr line is unchanged"
    );
    assert_eq!(
        sandbox.session_ops(),
        vec!["status", "status"],
        "--check uses the typed status request and never prompts"
    );
}

/// A locked helper session keeps the shipping refusal (exit 4, the doubled
/// `no active session: vault locked` line plus the hint) and adds the document.
#[test]
fn a_locked_helper_session_keeps_the_refusal_and_reports_locked() {
    let sandbox = Sandbox::new("helper");

    let json = sandbox.helper_run("locked", &["unlock", "--check", "--json"]);
    assert_eq!(json.status.code(), Some(4), "{}", stderr(&json));
    assert_eq!(stdout(&json), document(false, None, "helper"));
    assert!(
        stderr(&json).contains("no active session: vault locked"),
        "{}",
        stderr(&json)
    );
    assert!(
        stderr(&json).contains("Enable Touch ID with 'symvault auth set touchid'"),
        "{}",
        stderr(&json)
    );

    // Text mode is byte-identical to it: the document is additive.
    let text = sandbox.helper_run("locked", &["unlock", "--check"]);
    assert_eq!(text.status.code(), Some(4), "{}", stderr(&text));
    assert_eq!(stdout(&text), "");
    assert_eq!(stderr(&text), stderr(&json));
    assert_eq!(
        sandbox.session_ops(),
        vec!["status", "status"],
        "a locked check asks status, never begin_unlock"
    );
}

/// An active agent vault reports its presence-free window.
#[test]
fn an_active_agent_session_reports_its_remaining_window() {
    let sandbox = Sandbox::new("agent");
    let unlock = sandbox.dp_run(&["unlock", "--ttl", "8h"]);
    assert_eq!(unlock.status.code(), Some(0), "{}", stderr(&unlock));

    let json = sandbox.dp_run(&["unlock", "--check", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let printed = stdout(&json);
    let value: serde_json::Value = serde_json::from_str(printed.trim()).expect("one JSON object");
    assert_eq!(value["unlocked"], true);
    assert_eq!(value["idle_lock"], "none");
    assert_eq!(value["session"], "agent");
    let expires = value["expires_in_s"].as_u64().expect("a countdown");
    assert!(
        expires <= SESSION_TTL_S && expires + 5 >= SESSION_TTL_S,
        "the fresh window is the fixed maximum: {expires}"
    );
    assert_eq!(stderr(&json), "Session active\n");
    // Exactly one line, one trailing newline.
    assert_eq!(printed.lines().count(), 1, "{printed}");
    assert!(printed.ends_with("}\n"), "{printed}");
}

/// A closed agent window keeps the shipping refusal and adds the document.
#[test]
fn a_locked_agent_session_keeps_the_refusal_and_reports_locked() {
    let sandbox = Sandbox::new("agent");

    let json = sandbox.dp_run(&["unlock", "--check", "--json"]);
    assert_eq!(json.status.code(), Some(4), "{}", stderr(&json));
    assert_eq!(stdout(&json), document(false, None, "agent"));
    assert!(
        stderr(&json).contains("no active session: vault locked"),
        "{}",
        stderr(&json)
    );

    let text = sandbox.dp_run(&["unlock", "--check"]);
    assert_eq!(text.status.code(), Some(4), "{}", stderr(&text));
    assert_eq!(stdout(&text), "");
    assert_eq!(stderr(&text), stderr(&json));
}

/// The legacy `symvault:<vault>` cache answers both states; it knows presence,
/// not a remaining lifetime, so `expires_in_s` is `null` rather than invented.
#[test]
fn a_legacy_session_reports_presence_without_a_countdown() {
    let sandbox = Sandbox::new("legacy");

    let locked_text = sandbox.legacy_run(&["unlock", "--check"]);
    assert_eq!(
        locked_text.status.code(),
        Some(4),
        "{}",
        stderr(&locked_text)
    );
    assert_eq!(stdout(&locked_text), "");
    let locked_json = sandbox.legacy_run(&["unlock", "--check", "--json"]);
    assert_eq!(
        locked_json.status.code(),
        Some(4),
        "{}",
        stderr(&locked_json)
    );
    assert_eq!(stdout(&locked_json), document(false, None, "legacy"));
    assert_eq!(
        stderr(&locked_json),
        stderr(&locked_text),
        "the locked stderr is the frozen one"
    );

    // A real unlock through the shipped path, in the sandbox keychain.
    let unlock = sandbox
        .legacy_command(&[
            ("SYMVAULT_PASSPHRASE", PASSPHRASE),
            ("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1"),
        ])
        .arg("--vault")
        .arg(&sandbox.vault)
        .arg("unlock")
        .output()
        .expect("run symvault");
    assert_eq!(unlock.status.code(), Some(0), "{}", stderr(&unlock));

    let active_text = sandbox.legacy_run(&["unlock", "--check"]);
    assert_eq!(
        active_text.status.code(),
        Some(0),
        "{}",
        stderr(&active_text)
    );
    assert_eq!(stdout(&active_text), "");
    assert_eq!(stderr(&active_text), "Session active\n");

    let active_json = sandbox.legacy_run(&["unlock", "--check", "--json"]);
    assert_eq!(
        active_json.status.code(),
        Some(0),
        "{}",
        stderr(&active_json)
    );
    assert_eq!(stdout(&active_json), document(true, None, "legacy"));
    assert_eq!(stderr(&active_json), "Session active\n");
}

/// The gate stays narrow: `--output json` reaches `unlock` only with `--check`,
/// and every other form keeps the frozen Go refusal (exit 9).
#[test]
fn only_the_check_form_is_machine_readable() {
    let sandbox = Sandbox::new("helper");

    let refused = sandbox.helper_run("memory", &["unlock", "--json"]);
    assert_eq!(refused.status.code(), Some(9), "{}", stderr(&refused));
    assert_eq!(stdout(&refused), "");
    assert!(
        stderr(&refused).contains(
            "output format \"json\" is not supported by 'symvault unlock' (supported commands:"
        ),
        "the frozen Go refusal is unchanged: {}",
        stderr(&refused)
    );

    let yaml = sandbox.helper_run("memory", &["unlock", "--check", "--output", "yaml"]);
    assert_eq!(yaml.status.code(), Some(9), "{}", stderr(&yaml));
    assert_eq!(stdout(&yaml), "");
    assert!(
        stderr(&yaml).contains("output format \"yaml\" is not supported by 'symvault unlock'"),
        "{}",
        stderr(&yaml)
    );

    // `--check=false` is the unlock command again, so the gate refuses it.
    let false_check = sandbox.helper_run("memory", &["unlock", "--check=false", "--json"]);
    assert_eq!(
        false_check.status.code(),
        Some(9),
        "{}",
        stderr(&false_check)
    );
    assert_eq!(stdout(&false_check), "");

    // The documented spelling is `--output json`.
    let output_json = sandbox.helper_run("memory", &["unlock", "--check", "--output", "json"]);
    assert_eq!(
        output_json.status.code(),
        Some(0),
        "{}",
        stderr(&output_json)
    );
    assert_eq!(
        stdout(&output_json),
        document(true, Some(SESSION_TTL_S), "helper")
    );
}
