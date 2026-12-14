#![cfg(target_os = "macos")]
//! Issue #1648: on a macOS release build a hardened vault (`state: complete`)
//! unlocks through the signed helper session (design §4.2.2, D8) and never
//! touches the legacy `symvault:<vault>` session items.
//!
//! A debug binary never launches or contacts the helper, so the presence sheet
//! is replaced by an injected session seam (`SYMVAULT_HK2B_SESSION`): `memory`
//! grants and answers from `identity.age` like the presence slot would,
//! `locked` behaves like a helper without a session. Every seam is compiled out
//! of a release build. Each case runs in a sandbox `HOME` with a memory
//! session keyring, so the developer's login keychain is never read or written.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const PASSPHRASE: &str = "synthetic-issue-1648-passphrase";

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
    log: PathBuf,
}

impl Sandbox {
    /// A fresh vault created by the shipped `init`, so `identity.age` holds a
    /// real scrypt envelope that the seam can decrypt.
    fn new(hardened: bool) -> Self {
        let guard = tempfile::Builder::new()
            .prefix("symvault-1648-")
            .tempdir()
            .expect("sandbox");
        let home = guard.path().join("home");
        // TMPDIR must exist: `git init` allocates its output through it.
        fs::create_dir_all(home.join("tmp")).expect("home");
        let vault = guard.path().join("vault");
        let sandbox = Self {
            log: guard.path().join("session.log"),
            _guard: guard,
            home,
            vault,
        };
        let init = sandbox
            .command(&[])
            .args(["--vault"])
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
        sandbox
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
            .stdin(std::process::Stdio::null());
        for (key, value) in extra {
            command.env(key, value);
        }
        command
    }

    /// One invocation with the helper seam of `mode` (`memory` or `locked`).
    fn run(&self, mode: &str, args: &[&str]) -> Output {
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

    /// The operations the helper saw, in order, without the vault path.
    fn session_ops(&self) -> Vec<String> {
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        log.lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Issue #1648 point 1: `unlock` on a hardened vault is exactly one
/// `begin_unlock` plus one `identity`, and it reports the D8 session shape
/// instead of the legacy 15-minute cache.
#[test]
fn a_hardened_unlock_uses_the_helper_and_reports_the_eight_hour_maximum() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run("memory", &["unlock"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "unlock: {err}");
    assert!(
        err.contains("session TTL: 8h0m0s"),
        "an 8 h maximum is reported: {err}"
    );
    assert!(err.contains("idle lock: none"), "{err}");
    assert!(
        !err.contains("15m0s"),
        "the legacy 15-minute TTL is gone: {err}"
    );
    assert_eq!(
        sandbox.session_ops(),
        vec!["begin_unlock", "identity"],
        "exactly one presence prompt per unlock"
    );
}

/// Issue #1648 point 1: an `unlock --check` without a helper session is the
/// shipping `locked` answer (exit 4) and does not prompt. The check reads the
/// helper's typed `status` reply — the one operation that answers with the
/// session window and never asks for presence.
#[test]
fn a_hardened_check_without_a_session_is_locked_and_does_not_prompt() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run("locked", &["unlock", "--check"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(4), "{err}");
    assert!(err.contains("no active session"), "{err}");
    assert_eq!(
        sandbox.session_ops(),
        vec!["status"],
        "--check asks the helper for its status and never prompts"
    );
}

/// Issue #1648 point 1: a value/metadata command on a hardened vault with no
/// helper session exits 4 (`locked`) without asking for presence.
#[test]
fn a_hardened_command_without_a_helper_session_exits_locked() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run("locked", &["list"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(4), "list: {err}");
    assert!(err.contains("locked"), "{err}");
    assert_eq!(
        sandbox.session_ops(),
        vec!["identity"],
        "a locked read asks the helper for the identity only"
    );
}

/// Issue #1648 (scope rule): a pre-migration vault keeps the shipping path
/// byte-for-byte. The helper seam changes nothing and is never contacted.
#[test]
fn a_pre_migration_vault_keeps_the_shipping_path() {
    let sandbox = Sandbox::new(false);
    let with_seam = sandbox.run("memory", &["unlock"]);
    let log_after_seam = sandbox.session_ops();
    // The same invocation without any seam environment.
    let without_seam = sandbox
        .command(&[])
        .arg("--vault")
        .arg(&sandbox.vault)
        .arg("unlock")
        .output()
        .expect("run symvault");
    assert_eq!(
        with_seam.status.code(),
        without_seam.status.code(),
        "exit class: {} / {}",
        stderr(&with_seam),
        stderr(&without_seam)
    );
    assert_eq!(with_seam.stdout, without_seam.stdout);
    assert_eq!(with_seam.stderr, without_seam.stderr);
    assert!(
        log_after_seam.is_empty(),
        "a pre-migration vault never reaches the helper: {log_after_seam:?}"
    );
}

/// D8 + review point 2: `--ttl` is accepted (design §10.3 step 6a runs
/// `unlock --ttl 8h`), one note explains the fixed maximum, and the unlock
/// still happens exactly once.
#[test]
fn a_hardened_unlock_accepts_a_ttl_override_with_one_note() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run("memory", &["unlock", "--ttl", "5m"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(
        err.contains("--ttl is ignored")
            && err.contains("fixed at 8h0m0s")
            && err.contains("no idle lock"),
        "{err}"
    );
    assert!(err.contains("session TTL: 8h0m0s"), "{err}");
    assert_eq!(
        sandbox.session_ops(),
        vec!["begin_unlock", "identity"],
        "the flag changes nothing: one presence prompt"
    );
}

/// Issue #1648 round 2, point 3: `auth set touchid` must refuse on a hardened
/// main vault before writing the legacy `symvault-biometric:` item.
#[test]
fn auth_set_touchid_refuses_on_a_hardened_main_vault() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run("memory", &["auth", "set", "touchid"]);
    let err = stderr(&out);
    assert_ne!(out.status.code(), Some(0), "{err}");
    assert!(
        err.contains("auth set touchid does not apply to a hardened vault"),
        "{err}"
    );
    assert!(
        sandbox.session_ops().is_empty(),
        "the refusal must not touch the helper: {:?}",
        sandbox.session_ops()
    );
}

/// Issue #1649: `mcp serve --stdio --allow-locked` stays accepted on a hardened
/// main vault, but the flag no longer reduces the server to the read-only mode.
/// The server keeps no identity, so it starts without asking the helper
/// anything; that ask happens per tool call.
#[test]
fn a_locked_hardened_vault_serves_the_mcp_without_a_startup_identity() {
    use std::io::Write;

    let sandbox = Sandbox::new(true);
    let log = sandbox.log.to_str().expect("log path");
    let mut child = sandbox
        .command(&[
            ("SYMVAULT_HK2B_SESSION", "locked"),
            ("SYMVAULT_HK2B_SESSION_LOG", log),
        ])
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
        stdout.contains("\"serverInfo\"") || stdout.contains("\"capabilities\""),
        "initialize answered: {stdout} / {err}"
    );
    assert!(
        !err.contains("starting MCP server in read-only mode"),
        "the hardened server no longer falls back to the read-only mode: {err}"
    );
    assert!(
        !err.contains("cannot hold a hardened vault session"),
        "the 0.26.0 refusal is gone: {err}"
    );
    // Nothing asks for an identity before a tool call needs one.
    assert!(
        sandbox.session_ops().is_empty(),
        "no startup identity: {:?}",
        sandbox.session_ops()
    );
}

/// Issue #1654: a helper that is registered but not loaded answers nothing.
/// `unlock` must name the helper and the recovery command, not print a bare
/// `io`; the exit class is the helper-unavailable one.
#[test]
fn an_unreachable_helper_is_a_typed_refusal_with_the_recovery_command() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run("unreachable", &["unlock"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(5), "{err}");
    assert!(
        !err.contains("Error: io"),
        "a bare io is not an answer: {err}"
    );
    assert!(err.contains("helper_unavailable"), "{err}");
    assert!(err.contains("registered but not loaded"), "{err}");
    assert!(err.contains("symvault helper status"), "{err}");
    assert!(err.contains("symvault helper register --confirm"), "{err}");
    assert_eq!(
        sandbox.session_ops(),
        vec!["begin_unlock"],
        "the refusal comes from the failing session request, not a prompt"
    );
}

/// Issue #1654: `doctor` reports the same state as a failing check, so an
/// all-green score cannot hide a hardened vault nobody can open.
#[test]
fn doctor_fails_when_the_registered_helper_is_not_loaded() {
    let sandbox = Sandbox::new(true);
    let out = sandbox.run(
        "unreachable",
        &[
            "doctor",
            "--only",
            "hardening.state",
            "--json",
            "--no-network",
        ],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{err}");
    let document: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("doctor did not print JSON ({error}): {stdout}\n{err}"));
    let row = &document["results"][0];
    assert_eq!(row["id"], "hardening.state");
    assert_eq!(row["status"], "fail");
    assert!(
        row["message"]
            .as_str()
            .unwrap_or_default()
            .contains("helper registered but not loaded"),
        "{row}"
    );
    assert!(
        row["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("symvault helper register --confirm"),
        "{row}"
    );
}
