#![cfg(target_os = "macos")]
//! Issue #1648 (round 2), design r9 §4.5 / C-2 / §10.3 step 5: a hardened
//! **agent** vault is headless and presence-free.
//!
//! The session lives in the data-protection items `agent-wrap-key`,
//! `agent-identity-cache` and `agent-session`; a headless CLI process reads
//! them directly. A debug binary never reaches a real DP item, so these tests
//! select the debug DP double with `SYMVAULT_HK2B_DP`:
//!
//! * `dir:<path>` — one JSON file `{"<service>\u{1}<account>": "<hex>"}`;
//! * `locked` — every read answers `locked`, nothing is written.
//!
//! The double and the format are compiled out of a release build. Every case
//! runs with a sandbox `HOME` and the in-memory session keyring, so neither the
//! developer's login keychain nor its legacy items are touched.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use symvault_hk::{FakeKeychain, ItemClass, ItemRef, KeychainContext, PresenceStore};

const PASSPHRASE: &str = "synthetic-agent-1648-passphrase";
const ENTRY: &str = "work/agent-token";
const WRAP: [u8; 32] = [0x5a; 32];

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
    dp: PathBuf,
}

impl Sandbox {
    /// A real vault created by the shipped `init`, one entry added through the
    /// shipped `add`, then marked `complete` as an agent vault. The DP items are
    /// seeded exactly like the agent bootstrap's B4 writes them.
    fn new() -> Self {
        let guard = tempfile::Builder::new()
            .prefix("symvault-agent-1648-")
            .tempdir()
            .expect("sandbox");
        let home = guard.path().join("home");
        // TMPDIR must exist: `git init` allocates its output through it.
        fs::create_dir_all(home.join("tmp")).expect("home");
        let vault = guard.path().join("vault");
        let sandbox = Self {
            dp: guard.path().join("dp.json"),
            _guard: guard,
            home,
            vault,
        };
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
        fs::write(
            sandbox.vault.join(".hk-migration.json"),
            r#"{"schema_version":3,"vault_kind":"agent","state":"complete","passphrase_presence":"absent"}"#,
        )
        .expect("state record");
        // The agent bootstrap writes wrap key and identity cache, nothing else.
        let items = sandbox.agent_items();
        fs::write(&sandbox.dp, serde_json::to_string(&items).expect("dp json")).expect("seed dp");
        sandbox
    }

    /// `agent-wrap-key` and `agent-identity-cache`, exactly as B4 writes them:
    /// the identity string encrypted under the presence-free wrap key.
    fn agent_items(&self) -> std::collections::BTreeMap<String, String> {
        let identity = identity_text(&self.vault, PASSPHRASE);
        let fake = FakeKeychain::new();
        let key_item = ItemRef::new(&self.vault, ItemClass::AgentWrapKey);
        fake.seed(&key_item, &WRAP);
        let cache = PresenceStore::new(&fake)
            .encrypt_under(&key_item, identity.as_slice(), KeychainContext::none())
            .expect("encrypt identity cache");
        let mut items = std::collections::BTreeMap::new();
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

    /// The DP items as the double stores them.
    fn dp_items(&self) -> std::collections::BTreeMap<String, String> {
        serde_json::from_str(&fs::read_to_string(&self.dp).unwrap_or_default()).unwrap_or_default()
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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// §10.3 step 5 in CLI form: `unlock` starts the presence-free window and a
/// value command decrypts through the agent items — headless, no prompt, and
/// nothing in the legacy session classes. `lock` ends the window and the next
/// command is typed `locked`.
#[test]
fn an_agent_vault_unlocks_lists_and_locks_headlessly_without_a_prompt() {
    let sandbox = Sandbox::new();

    // A session that does not exist yet is `locked`, not an error and not a
    // prompt (§4.5: outside the window, exit 4).
    let locked = sandbox.dp_run(&["list"]);
    assert_eq!(locked.status.code(), Some(4), "{}", stderr(&locked));
    assert!(
        stderr(&locked).contains("agent vault session locked"),
        "{}",
        stderr(&locked)
    );

    let unlock = sandbox.dp_run(&["unlock", "--ttl", "8h"]);
    let err = stderr(&unlock);
    assert_eq!(unlock.status.code(), Some(0), "{err}");
    assert!(
        err.contains("agent vault session TTL: 8h0m0s, idle lock: none"),
        "{err}"
    );
    // Point 2 of the review: `--ttl` is accepted with one note, never refused.
    assert!(err.contains("--ttl is ignored"), "{err}");
    assert!(!err.contains("Passphrase:"), "no prompt: {err}");

    let list = sandbox.dp_run(&["list"]);
    let out = String::from_utf8_lossy(&list.stdout).into_owned();
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    assert!(out.contains(ENTRY), "the value store opened: {out}");
    assert!(!stderr(&list).contains("Passphrase:"), "{}", stderr(&list));

    let check = sandbox.dp_run(&["unlock", "--check"]);
    assert_eq!(check.status.code(), Some(0), "{}", stderr(&check));
    assert!(
        stderr(&check).contains("Session active"),
        "{}",
        stderr(&check)
    );

    // The window is the only new DP item; no legacy item was written.
    let items = sandbox.dp_items();
    assert!(
        items.keys().any(|key| key.ends_with("|agent-session")),
        "the window lives in agent-session: {:?}",
        items.keys().collect::<Vec<_>>()
    );
    assert!(
        items
            .keys()
            .all(|key| key.contains("agent-") || key.contains("|probe")),
        "only agent items exist: {:?}",
        items.keys().collect::<Vec<_>>()
    );

    let lock = sandbox.dp_run(&["lock"]);
    assert_eq!(lock.status.code(), Some(0), "{}", stderr(&lock));
    let after = sandbox.dp_run(&["list"]);
    assert_eq!(after.status.code(), Some(4), "{}", stderr(&after));
}

/// A DP store that answers `locked` (no items at all) is the same typed
/// `locked` (exit 4), never a prompt and never a legacy fallback.
#[test]
fn an_agent_vault_without_dp_items_is_locked_and_does_not_prompt() {
    let sandbox = Sandbox::new();
    let out = sandbox
        .command(&[("SYMVAULT_HK2B_DP", "locked")])
        .arg("--vault")
        .arg(&sandbox.vault)
        .arg("list")
        .output()
        .expect("run symvault");
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(4), "{err}");
    assert!(err.contains("agent vault session locked"), "{err}");
    assert!(!err.contains("Passphrase:"), "no prompt: {err}");
}

/// Issue #1648 round 2, point 3: `auth set touchid` must refuse on a hardened
/// vault instead of recreating the legacy `symvault-biometric:` item.
#[test]
fn auth_set_touchid_refuses_on_a_hardened_agent_vault() {
    let sandbox = Sandbox::new();
    let out = sandbox.dp_run(&["auth", "set", "touchid"]);
    let err = stderr(&out);
    assert_ne!(out.status.code(), Some(0), "{err}");
    assert!(
        err.contains("auth set touchid does not apply to a hardened vault"),
        "{err}"
    );
    // Nothing was written: the config still says passphrase and no legacy item
    // can exist (the sandbox keyring is in memory and no DP item was added).
    let config = fs::read_to_string(sandbox.vault.join("config.yaml")).expect("config");
    assert!(
        !config.contains("auth_method: touchid"),
        "the auth method must not change: {config}"
    );
}

/// Design §10.3 step 5: the MCP server must keep serving a hardened agent vault
/// headless. `initialize` and `tools/list` answer over stdio with no presence
/// prompt and no legacy session item — the identity comes from the DP items.
#[test]
fn an_agent_vault_serves_mcp_initialize_headlessly() {
    use std::io::Write;

    let sandbox = Sandbox::new();
    let unlock = sandbox.dp_run(&["unlock"]);
    assert_eq!(unlock.status.code(), Some(0), "{}", stderr(&unlock));

    let seam = format!("dir:{}", sandbox.dp.display());
    let mut child = sandbox
        .command(&[("SYMVAULT_HK2B_DP", &seam)])
        .arg("--vault")
        .arg(&sandbox.vault)
        .args(["mcp", "serve", "--stdio", "--agent", "hermes"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for request in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"probe","version":"1.0"},"capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        ] {
            writeln!(stdin, "{request}").expect("write request");
        }
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("mcp output");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stdout.contains("\"serverInfo\"") || stdout.contains("\"capabilities\""),
        "initialize answered: {stdout} / {err}"
    );
    assert!(
        stdout.contains("\"tools\""),
        "tools/list answered: {stdout}"
    );
    assert!(!err.contains("Passphrase:"), "no prompt: {err}");
    assert!(
        !err.contains("cannot hold a hardened vault session"),
        "the agent vault is not the main-vault MCP refusal: {err}"
    );
}

/// `mcp serve --stdio --allow-locked` keeps working for a locked hardened agent
/// vault: the read-only server starts instead of exiting 4, and no identity is
/// needed (the mode is identity-free).
#[test]
fn a_locked_agent_vault_serves_the_read_only_mcp_mode() {
    use std::io::Write;

    let sandbox = Sandbox::new();
    let mut child = sandbox
        .command(&[("SYMVAULT_HK2B_DP", &format!("dir:{}", sandbox.dp.display()))])
        .arg("--vault")
        .arg(&sandbox.vault)
        .args([
            "mcp",
            "serve",
            "--stdio",
            "--agent",
            "hermes",
            "--allow-locked",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","clientInfo":{{"name":"probe","version":"1.0"}},"capabilities":{{}}}}}}"#
        )
        .expect("write request");
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("mcp output");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("starting MCP server in read-only mode"),
        "{err}"
    );
    assert!(
        stdout.contains("\"serverInfo\"") || stdout.contains("\"capabilities\""),
        "initialize answered: {stdout} / {err}"
    );
}
