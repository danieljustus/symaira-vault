#![cfg(target_os = "macos")]
//! Issue #1649: the MCP server on a hardened main vault keeps **no** identity in
//! memory. Every tool call that needs one asks the helper `identity(vault)`,
//! drops the answer when the call returns, and answers a typed `locked` tool
//! error while no session is active — without prompting and without a restart.
//!
//! These are process tests over the shipped binary and the debug helper seam
//! (`SYMVAULT_HK2B_SESSION`, compiled out of a release build): `memory` grants
//! and answers from `identity.age` like the presence slot would, `locked`
//! behaves like a helper without a session, and `SYMVAULT_HK2B_SESSION_LOCK`
//! records the end of a session so `symvault lock` and a fresh `symvault unlock`
//! are visible to a server that is already running. Each case runs in a sandbox
//! `HOME` with a memory session keyring.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};

use serde_json::{Value, json};

const PASSPHRASE: &str = "synthetic-issue-1649-passphrase";
const AGENT: &str = "probe";

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
    log: PathBuf,
    lock: PathBuf,
}

impl Sandbox {
    /// A fresh vault created by the shipped `init`, so `identity.age` holds a
    /// real scrypt envelope that the seam can decrypt.
    fn new(hardened: bool) -> Self {
        let guard = tempfile::Builder::new()
            .prefix("symvault-1649-")
            .tempdir()
            .expect("sandbox");
        let home = guard.path().join("home");
        fs::create_dir_all(home.join("tmp")).expect("home");
        let vault = guard.path().join("vault");
        let sandbox = Self {
            log: guard.path().join("session.log"),
            lock: guard.path().join("session.lock"),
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
        if hardened {
            fs::write(
                sandbox.vault.join(".hk-migration.json"),
                r#"{"schema_version":3,"vault_kind":"main","state":"complete","passphrase_presence":"migrated","presence_slots":1,"active_slot":1}"#,
            )
            .expect("state record");
        }
        sandbox.grant_agent_scope();
        sandbox
    }

    /// One agent that may read and write every path (the shipped profiles scope
    /// their tools narrowly, which is not what these cases exercise).
    fn grant_agent_scope(&self) {
        let path = self.vault.join("config.yaml");
        let mut config: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&fs::read_to_string(&path).expect("config")).expect("yaml");
        let agent: serde_yaml_ng::Value = serde_yaml_ng::from_str(&format!(
            "{AGENT}:\n  tier: admin\n  allowedPaths: ['*']\n  canWrite: true\n  approvalMode: none\n"
        ))
        .expect("agent fragment");
        let mapping = config.as_mapping_mut().expect("mapping");
        mapping.insert(
            serde_yaml_ng::Value::String("agents".into()),
            serde_yaml_ng::Value::Mapping(
                agent
                    .as_mapping()
                    .expect("fragment mapping")
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            ),
        );
        fs::write(&path, serde_yaml_ng::to_string(&config).expect("encode")).expect("write config");
    }

    fn command(&self, extra: &[(&str, &str)]) -> Command {
        let mut command = Command::new(binary());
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
            .stdin(Stdio::null());
        // The seam environment every invocation of this sandbox shares, so a
        // `lock` or `unlock` in one process is visible to the server in another.
        command
            .env("SYMVAULT_HK2B_SESSION_PASSPHRASE", PASSPHRASE)
            .env("SYMVAULT_HK2B_SESSION_LOG", &self.log)
            .env("SYMVAULT_HK2B_SESSION_LOCK", &self.lock);
        for (key, value) in extra {
            command.env(key, value);
        }
        command
    }

    /// One CLI invocation with the helper seam of `mode` (`memory` or `locked`).
    fn run(&self, mode: &str, args: &[&str]) -> Output {
        self.command(&[("SYMVAULT_HK2B_SESSION", mode)])
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .output()
            .expect("run symvault")
    }

    /// The vault's one entry, written through the hardened helper session.
    fn seed_entry(&self) {
        let out = self
            .command(&[
                ("SYMVAULT_HK2B_SESSION", "memory"),
                ("SYMVAULT_PASSPHRASE", PASSPHRASE),
                ("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1"),
            ])
            .arg("--vault")
            .arg(&self.vault)
            .args(["set", "github.password", "--value", "synthetic-1649-value"])
            .output()
            .expect("seed entry");
        assert!(
            out.status.success(),
            "seed entry: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The operations the helper saw, in order, and forgets them.
    fn take_session_ops(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        let _ = fs::write(&self.log, b"");
        log.lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }

    fn start_mcp(&self, mode: &str, args: &[&str], extra: &[(&str, &str)]) -> Served {
        let mut command = self.command(&[("SYMVAULT_HK2B_SESSION", mode)]);
        for (key, value) in extra {
            command.env(key, value);
        }
        command
            .arg("--vault")
            .arg(&self.vault)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child: Child = command.spawn().expect("spawn mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let mut served = Served {
            child,
            stdin,
            stdout,
        };
        served.request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "probe", "version": "1.0"},
                "capabilities": {}
            }
        }));
        served.notification(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        served
    }
}

/// A running `symvault mcp` stdio server whose responses are read one line at a
/// time, so a test can act between two tool calls of the same process.
struct Served {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Served {
    fn write_frame(&mut self, frame: &Value) {
        writeln!(self.stdin, "{frame}").expect("write frame");
        self.stdin.flush().expect("flush frame");
    }

    fn notification(&mut self, frame: Value) {
        self.write_frame(&frame);
    }

    fn request(&mut self, frame: Value) -> Value {
        self.write_frame(&frame);
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line).expect("read response");
        assert!(read > 0, "the server closed stdout before answering");
        serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("response is not JSON ({error}): {line}"))
    }

    fn call(&mut self, id: u64, tool: &str, arguments: Value) -> Value {
        self.request(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}
        }))
    }

    /// The text of one tool result, whatever its error class.
    fn result_text(response: &Value) -> String {
        response["result"]["content"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }

    fn finish(mut self) -> String {
        drop(self.stdin);
        let mut stderr = String::new();
        if let Some(mut handle) = self.child.stderr.take() {
            std::io::Read::read_to_string(&mut handle, &mut stderr).expect("read stderr");
        }
        let status = self.child.wait().expect("wait for mcp");
        assert!(status.success(), "mcp exited {status:?}: {stderr}");
        stderr
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Issue #1649 point 1: a hardened main vault serves MCP again (no exit-5
/// refusal), each tool call asks the helper once, and nothing is kept between
/// calls. The value-free metadata read proves the call reached the store.
#[test]
fn a_hardened_main_vault_serves_mcp_with_one_helper_ask_per_call() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "memory",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    let first = served.call(2, "get_entry_metadata", json!({"path": "github"}));
    let second = served.call(3, "get_entry_metadata", json!({"path": "github"}));
    let stderr = served.finish();

    assert_eq!(
        first["result"]["isError"],
        json!(false),
        "the first call reads metadata: {first}"
    );
    assert_eq!(
        second["result"]["isError"],
        json!(false),
        "the second call reads metadata: {second}"
    );
    assert!(
        Served::result_text(&second).contains("github"),
        "the metadata names the entry: {second}"
    );
    assert!(
        !stderr.contains("cannot hold a hardened vault session"),
        "the 0.26.0 refusal is gone: {stderr}"
    );
    assert_eq!(
        sandbox.take_session_ops(),
        vec!["identity", "identity"],
        "exactly one helper ask per tool call, never cached across calls"
    );
}

/// Issue #1649 point 1: with no active session every call that needs the
/// identity answers a `locked` tool error, asks the helper once, and never
/// prompts for presence.
#[test]
fn a_locked_hardened_vault_answers_locked_tool_errors_without_prompting() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "locked",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    let first = served.call(2, "get_entry_metadata", json!({"path": "github"}));
    let second = served.call(3, "get_entry_metadata", json!({"path": "github"}));
    let stderr = served.finish();

    for response in [&first, &second] {
        assert_eq!(
            response["result"]["isError"],
            json!(true),
            "a locked call is a tool error: {response}"
        );
        let text = Served::result_text(response);
        assert!(text.contains("vault locked"), "{text}");
        assert!(text.contains("symvault unlock"), "{text}");
    }
    assert!(
        !stderr.contains("Passphrase:") && !stderr.contains("Touch ID"),
        "a locked tool call never prompts: {stderr}"
    );
    assert_eq!(
        sandbox.take_session_ops(),
        vec!["identity", "identity"],
        "one ask per call: the failure is not cached across calls"
    );
}

/// Issue #1649 point 1: the same server answers `locked` after `symvault lock`
/// and works again after `symvault unlock` — no restart, no copied identity.
#[test]
fn a_running_server_follows_lock_and_a_fresh_unlock() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "memory",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    let before = served.call(2, "get_entry_metadata", json!({"path": "github"}));
    assert_eq!(before["result"]["isError"], json!(false), "{before}");

    let locked = sandbox.run("memory", &["lock"]);
    assert_eq!(locked.status.code(), Some(0), "lock: {}", stderr(&locked));

    let after_lock = served.call(3, "get_entry_metadata", json!({"path": "github"}));
    assert_eq!(
        after_lock["result"]["isError"],
        json!(true),
        "the ended session answers locked: {after_lock}"
    );
    assert!(
        Served::result_text(&after_lock).contains("vault locked"),
        "{after_lock}"
    );

    let unlocked = sandbox.run("memory", &["unlock"]);
    assert_eq!(
        unlocked.status.code(),
        Some(0),
        "unlock: {}",
        stderr(&unlocked)
    );

    let after_unlock = served.call(4, "get_entry_metadata", json!({"path": "github"}));
    assert_eq!(
        after_unlock["result"]["isError"],
        json!(false),
        "a fresh session serves the same process again: {after_unlock}"
    );
    served.finish();
}

/// Issue #1649 constraint: a value tool on a hardened main vault still needs its
/// per-call value-gate approval. Without an approver the call never yields the
/// stored value, and the identity it needs is fetched for that call only.
#[test]
fn a_value_tool_still_needs_its_per_call_approval() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "memory",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    let response = served.call(
        2,
        "get_entry_value",
        json!({"path": "github", "field": "password"}),
    );
    let stderr = served.finish();

    let text = Served::result_text(&response);
    assert_eq!(
        response["result"]["isError"],
        json!(true),
        "the value gate refuses instead of releasing: {response}"
    );
    assert!(text.contains("needs approval"), "{text}");
    assert!(
        !text.contains("synthetic-1649-value"),
        "a value tool must not release the value without its approval: {text}"
    );
    assert!(
        !stderr.contains("Passphrase:") && !stderr.contains("Touch ID sheet"),
        "no prompt for a gated call without an approver: {stderr}"
    );
    assert_eq!(
        sandbox.take_session_ops(),
        vec!["identity"],
        "the gate's manifest asked the helper once for this one call"
    );
}

/// Issue #1649 scope rule: a pre-migration vault keeps the shipped path byte for
/// byte. The helper is never contacted by its MCP server.
#[test]
fn a_pre_migration_vault_never_contacts_the_helper() {
    let sandbox = Sandbox::new(false);
    sandbox.seed_entry();

    let mut served = sandbox.start_mcp(
        "memory",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[
            ("SYMVAULT_PASSPHRASE", PASSPHRASE),
            ("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1"),
        ],
    );
    let response = served.call(2, "get_entry_metadata", json!({"path": "github"}));
    served.finish();

    assert_eq!(response["result"]["isError"], json!(false), "{response}");
    assert!(
        sandbox.take_session_ops().is_empty(),
        "a pre-migration vault's server never reaches the helper"
    );
}

/// `mcp serve --stdio --allow-locked` stays accepted on a hardened main vault;
/// the flag is no longer what makes the server usable, because the server now
/// keeps no identity at all.
#[test]
fn allow_locked_is_accepted_on_a_hardened_main_vault() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "locked",
        &[
            "mcp",
            "serve",
            "--stdio",
            "--agent",
            AGENT,
            "--allow-locked",
        ],
        &[],
    );
    let response = served.call(2, "get_entry_metadata", json!({"path": "github"}));
    let stderr = served.finish();

    assert_eq!(response["result"]["isError"], json!(true), "{response}");
    assert!(
        Served::result_text(&response).contains("vault locked"),
        "{response}"
    );
    assert!(
        !stderr.contains("starting MCP server in read-only mode"),
        "the hardened server is no longer reduced to the read-only mode: {stderr}"
    );
    assert_eq!(
        sandbox.take_session_ops(),
        vec!["identity"],
        "one ask for the one call"
    );
}

/// The helper asks of one hardened server are all keyed by this vault.
#[test]
fn every_helper_ask_names_the_served_vault() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    let _ = fs::write(&sandbox.log, b"");

    let mut served = sandbox.start_mcp(
        "memory",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    served.call(2, "get_entry_metadata", json!({"path": "github"}));
    served.finish();

    let log = fs::read_to_string(&sandbox.log).unwrap_or_default();
    let vault = sandbox.vault.to_str().expect("utf-8 vault path");
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        vec![format!("identity {vault}")],
        "the server asks the helper for its own vault: {log}"
    );
}

/// Issue #1649 review M1: a gated tool the adapter plans itself (a command over
/// a vault reference, a share approval) must not reach an approval prompt under
/// a locked session. Its identity ask already failed, so it answers `locked`
/// like every other identity-needing call.
#[test]
fn a_locked_session_never_prompts_for_an_adapter_gated_call() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    // A pending grant another agent requested: `approve_share` binds it and, on
    // an unlocked session, would ask for its approval.
    fs::write(
        sandbox.vault.join("mcp-shares.json"),
        json!({"version": 1, "grants": [{
            "id": "g-1649-pending",
            "from_agent": "carol",
            "to_agent": AGENT,
            "secret_path": "github",
            "status": "pending",
            "created_at": "2026-01-02T03:04:05Z"
        }]})
        .to_string(),
    )
    .expect("seed pending share grant");
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "locked",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    let run = served.call(
        2,
        "run_command",
        json!({
            "command": ["sh", "-c", "echo ok"],
            "env": {"TOKEN": "op://vault/github/password"}
        }),
    );
    let share = served.call(3, "approve_share", json!({"grant_id": "g-1649-pending"}));
    let stderr = served.finish();

    for (name, response) in [("run_command", &run), ("approve_share", &share)] {
        assert_eq!(
            response["result"]["isError"],
            json!(true),
            "{name} is a locked tool error: {response}"
        );
        let text = Served::result_text(response);
        assert_eq!(
            text,
            symvault_mcp::LOCKED_TOOL_TEXT,
            "{name} answers the canonical locked text, not a gate refusal: {text}"
        );
        assert!(
            !text.contains("approval"),
            "{name} must not ask for an approval under a locked session: {text}"
        );
    }
    assert!(
        !stderr.contains("Passphrase:") && !stderr.contains("Touch ID sheet"),
        "a locked gated call never prompts: {stderr}"
    );
    assert_eq!(
        sandbox.take_session_ops(),
        vec!["identity", "identity"],
        "one identity ask per call, and the failure is not repeated within a call"
    );
}

/// Issue #1649 review M4: the `locked` answer is keyed on the failure this call
/// recorded, never on the text it carries. A path that spells the internal
/// marker is an ordinary invalid path, so its own error reaches the agent.
#[test]
fn a_path_that_spells_the_internal_marker_is_not_a_locked_answer() {
    let sandbox = Sandbox::new(true);
    sandbox.seed_entry();
    sandbox.take_session_ops();

    let mut served = sandbox.start_mcp(
        "memory",
        &["mcp", "serve", "--stdio", "--agent", AGENT],
        &[],
    );
    // The marker the previous implementation scanned for, spelled by the caller.
    // The store renders a refused path with `{:?}`, so this vector did not reach
    // the old scan as a raw control byte; the recorded-failure decision is what
    // closes the class instead of relying on that escaping.
    let forged = "\u{1}mcp-locked:forged-path";
    let response = served.call(2, "get_entry_metadata", json!({"path": forged}));
    let stderr = served.finish();

    assert!(
        response["result"].is_null(),
        "the call is the handler's own error, not a tool result: {response}"
    );
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("is not valid"),
        "the store's invalid-path error reaches the agent: {message}"
    );
    assert!(
        message.contains("mcp-locked:forged-path"),
        "the caller's own text is passed through: {message}"
    );
    assert!(
        !message.contains("no active helper session"),
        "the answer is never the canonical locked text: {message}"
    );
    assert!(
        !stderr.contains("Passphrase:") && !stderr.contains("Touch ID"),
        "the call never prompts: {stderr}"
    );
}
