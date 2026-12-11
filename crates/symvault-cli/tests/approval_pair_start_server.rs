//! `device approval-pair --start-server` (danieljustus/symaira-vault#1739).
//!
//! The iPhone shows exactly one command — `symvault device approval-pair
//! --start-server` — so that command's CLI surface is part of the product
//! contract: the flag exists, `--help` and the manual page document it, and on
//! a Mac with no server running it starts one instead of refusing.
//!
//! The decision it feeds (reuse a reachable server, start a missing or stale
//! one, keep the loopback refusal) is unit-tested with injected seams in
//! `src/approval_commands/serve_start.rs`. This file covers the real binary.
#![cfg(unix)]

use std::{
    fs,
    io::Read,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const BINARY: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "synthetic-1739-passphrase";
const START_SERVER_USAGE: &str = "Start 'symvault serve' in the background when none is running for this vault, then pair against it";

struct Sandbox {
    _guard: tempfile::TempDir,
    home: PathBuf,
    vault: PathBuf,
}

fn sandbox() -> Sandbox {
    let guard = tempfile::Builder::new()
        .prefix("symvault-1739-")
        .tempdir()
        .expect("sandbox");
    let home = guard.path().join("home");
    fs::create_dir_all(&home).expect("home");
    let vault = home.join("vault");
    Sandbox {
        _guard: guard,
        home,
        vault,
    }
}

fn command(home: &Path) -> Command {
    let mut command = Command::new(BINARY);
    command
        .current_dir(home)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("LANG", "C")
        .env("CI", "1");
    command
}

fn run(sandbox: &Sandbox, args: &[&str]) -> Output {
    let mut command = command(&sandbox.home);
    command.arg("--vault").arg(&sandbox.vault).args(args);
    command.output().expect("run symvault")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn init(sandbox: &Sandbox) {
    let output = run(sandbox, &["init", "--auth", "passphrase"]);
    assert!(output.status.success(), "init: {output:?}");
}

/// `--help` documents the flag exactly as the iPhone shows it, aligned the way
/// pflag aligns a wider flag block.
#[test]
fn help_documents_the_one_command_the_iphone_shows() {
    let sandbox = sandbox();
    let output = run(&sandbox, &["device", "approval-pair", "--help"]);
    assert!(output.status.success(), "--help: {output:?}");
    let help = text(&output.stdout);

    let line = format!("      --start-server   {START_SERVER_USAGE}\n");
    assert_eq!(help.matches(&line).count(), 1, "{help}");
    // The wider flag moves the whole block three spaces past the widest label,
    // exactly as pflag would; a one-column drift fails here.
    assert!(
        help.contains("  -h, --help           help for approval-pair\n"),
        "{help}"
    );
    assert!(
        help.contains("      --host string    LAN address the phone should connect to"),
        "{help}"
    );
}

/// The generated manual page carries the flag too (#1739 is a documented
/// single step, not a hidden switch).
#[test]
fn the_manual_page_documents_the_flag_after_host() {
    let sandbox = sandbox();
    let output = run(&sandbox, &["generate", "manpages", "man"]);
    assert!(output.status.success(), "generate manpages: {output:?}");
    let page = fs::read_to_string(
        sandbox
            .home
            .join("man")
            .join("symvault-device-approval-pair.1"),
    )
    .expect("approval-pair page");

    let block = format!(".PP\n\\fB--start-server\\fP[=false]\n\t{START_SERVER_USAGE}\n");
    assert_eq!(page.matches(&block).count(), 1, "{page}");
    let options = page
        .split(".SH OPTIONS\n")
        .nth(1)
        .and_then(|rest| rest.split(".SH OPTIONS INHERITED").next())
        .expect("OPTIONS section");
    assert!(
        options.find("--host").expect("host option")
            < options.find("--start-server").expect("flag"),
        "{options}"
    );
}

/// A Mac with no server running: the one command starts one, tells the user how
/// to stop it, and only then continues toward the pairing code.
///
/// Loopback only on purpose: the started server is bound to `127.0.0.1` so no
/// LAN interface is needed, and the command's own loopback-only refusal (the
/// unchanged trust rule) ends the run before any approval dialog.
#[test]
fn no_running_server_starts_one_in_the_background() {
    // The started server takes serve's default port; a machine already using it
    // cannot run this test, and the pairing command reports the bind failure.
    let Ok(port_probe) = TcpListener::bind("127.0.0.1:8080") else {
        eprintln!("skip: port 8080 is in use on this host");
        return;
    };
    drop(port_probe);

    let sandbox = sandbox();
    init(&sandbox);
    assert!(
        !sandbox.vault.join(".runtime-port").exists(),
        "the vault must start without a running server"
    );

    let output = run(
        &sandbox,
        &[
            "device",
            "approval-pair",
            "--start-server",
            "--host",
            "127.0.0.1",
        ],
    );
    let stderr = text(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "a loopback-only server is still refused: {output:?}"
    );
    // Leave no server behind, even when an assertion below fails: the pid the
    // message names runs in its own process group and stops on SIGTERM.
    let _server = stderr
        .split("(pid ")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .map(|pid| KillOnDrop(pid.to_owned()));
    assert!(
        stderr.starts_with("Started 'symvault serve --bind 127.0.0.1' in the background (pid "),
        "{stderr}"
    );
    assert!(stderr.contains("log: "), "{stderr}");
    assert!(
        stderr.contains("Stop it with 'kill ") && stderr.contains("symvault mcp install"),
        "{stderr}"
    );
    assert!(stderr.contains("loopback-only"), "{stderr}");

    // The server really is up on the port it published, and its log says so.
    let record = fs::read_to_string(sandbox.vault.join(".runtime-port")).expect("runtime port");
    assert!(record.contains("\"bind\":\"127.0.0.1\""), "{record}");
    let port: u16 = {
        let start = record.find("\"port\":").expect("port field") + "\"port\":".len();
        record[start..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .expect("numeric port")
    };
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_ok(),
        "the started server does not accept connections"
    );
    let mut log = String::new();
    fs::File::open(sandbox.vault.join("logs").join("serve.log"))
        .expect("serve log")
        .read_to_string(&mut log)
        .expect("read serve log");
    assert!(log.contains("MCP server listening on"), "{log}");
}

/// Sends SIGTERM to the started server when the test ends, pass or fail.
struct KillOnDrop(String);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = Command::new("/bin/kill").arg(&self.0).status();
    }
}
