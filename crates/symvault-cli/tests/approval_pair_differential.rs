//! `symvault device approval-pair`.
//!
//! * `approval_pair_rejects_loopback_server_like_go_oracle`: the Go answer comes
//!   from `testdata/port/cli-transcripts/approval_pair_differential.json`
//!   (replay-or-fail).

#[path = "common/go_oracle.rs"]
mod go_oracle;

use std::{
    env, fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const ENROLL_SECRET: &str = "mcp-server.enroll-secret";
const CERTS: &str = "../../testdata/port/approval/certs";
const ORACLE_COMMIT: &str = go_oracle::CONFIG_CLI_ORACLE;

fn run(binary: &Path, root: &Path, home: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(binary);
    command
        .arg("--vault")
        .arg(root)
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("SYMVAULT_PASSPHRASE", "correct horse battery staple")
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("CI", "1");
    go_oracle::output(&mut command).expect("run CLI")
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn approval_pair_rejects_loopback_server_like_go_oracle() {
    let oracle = go_oracle::GoOracle::begin(
        "approval_pair_differential",
        "approval_pair_rejects_loopback_server_like_go_oracle",
        Some(ORACLE_COMMIT),
    );
    let rust_binary = PathBuf::from(env::var_os("CARGO_BIN_EXE_symvault").expect("Rust binary"));
    let go_binary = oracle.binary();
    let guard = tempfile::tempdir().expect("temporary directory");
    let go_root = guard.path().join("go-vault");
    let rust_root = guard.path().join("rust-vault");
    let home = guard.path().join("home");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&go_root).expect("Go vault root");
    fs::create_dir_all(&rust_root).expect("Rust vault root");

    let go_init = run(
        &go_binary,
        &go_root,
        &home,
        &["init", "--auth", "passphrase"],
    );
    assert!(go_init.status.success(), "Go init: {go_init:?}");
    let rust_init = run(
        &rust_binary,
        &rust_root,
        &home,
        &["init", "--auth", "passphrase"],
    );
    assert!(rust_init.status.success(), "Rust init: {rust_init:?}");

    for root in [&go_root, &rust_root] {
        fs::write(
            root.join(".runtime-port"),
            br#"{"port":18443,"bind":"127.0.0.1"}"#,
        )
        .expect("write runtime server metadata");
    }

    let go_pair = run(
        &go_binary,
        &go_root,
        &home,
        &["device", "approval-pair", "--host", "192.168.1.42"],
    );
    let rust_pair = run(
        &rust_binary,
        &rust_root,
        &home,
        &["device", "approval-pair", "--host", "192.168.1.42"],
    );
    assert!(
        !go_pair.status.success(),
        "Go unexpectedly paired: {go_pair:?}"
    );
    assert!(
        !rust_pair.status.success(),
        "Rust unexpectedly paired: {rust_pair:?}"
    );
    for (name, output) in [("Go", go_pair), ("Rust", rust_pair)] {
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(
            message.contains("127.0.0.1 (loopback-only)"),
            "{name} error did not explain loopback binding: {message}"
        );
        // Intentional divergence: Go advised `--bind 0.0.0.0`, which the Rust
        // server refuses (wildcard binds are unavailable), so Rust must point
        // at a concrete LAN IP instead.
        if name == "Rust" {
            assert!(
                !message.contains("--bind 0.0.0.0 (all"),
                "Rust must not advise a wildcard bind it refuses: {message}"
            );
            assert!(message.contains("--bind <lan-ip>"), "{message}");
        }
    }
    assert_eq!(oracle.calls(), 2);
}

/// Review S19-I3: `approval-pair` mints a credential, so it needs one
/// `access_grant` before the enroll-code request. A CI process cannot present
/// the OS dialog, so the command must stop at approval: exit 5, no connection
/// reaching the TCP listener, no code printed and no ownership proof minted.
#[test]
fn approval_pair_stops_at_the_grant_before_any_enroll_request() {
    let rust_binary = PathBuf::from(env::var_os("CARGO_BIN_EXE_symvault").expect("Rust binary"));
    let guard = tempfile::tempdir().expect("temporary directory");
    let vault = guard.path().join("vault");
    let home = guard.path().join("home");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&vault).expect("vault root");
    let init = run(
        &rust_binary,
        &vault,
        &home,
        &["init", "--auth", "passphrase"],
    );
    assert!(init.status.success(), "Rust init: {init:?}");
    if cfg!(not(target_os = "macos")) {
        // Linux keeps an absent config `off` (design D7): declare the gate so
        // the refusal is proven there too.
        let config = fs::read_to_string(vault.join("config.yaml")).expect("config");
        fs::write(
            vault.join("config.yaml"),
            format!("{config}security:\n  value_approval: required\n"),
        )
        .expect("required config");
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();
    let certs = Path::new(env!("CARGO_MANIFEST_DIR")).join(CERTS);
    fs::write(
        vault.join(".runtime-port"),
        format!(r#"{{"port":{port},"bind":"0.0.0.0"}}"#),
    )
    .expect("runtime port");
    fs::write(
        vault.join(".runtime-tls-cert"),
        serde_json::to_vec(&serde_json::json!({
            "certificate": certs.join("server.pem"),
        }))
        .expect("runtime tls"),
    )
    .expect("runtime tls record");

    let paired = run(
        &rust_binary,
        &vault,
        &home,
        &["device", "approval-pair", "--host", "192.168.1.42"],
    );
    assert_eq!(
        paired.status.code(),
        Some(5),
        "the approval is unavailable in a test process: {paired:?}"
    );
    let stdout = String::from_utf8_lossy(&paired.stdout);
    let stderr = String::from_utf8_lossy(&paired.stderr);
    assert!(
        !stdout.contains("Code:"),
        "a pairing code was printed: {stdout}"
    );
    assert!(
        !stderr.contains("/api/v1/devices/enroll-code"),
        "the enroll-code request was attempted: {stderr}"
    );
    assert!(
        !vault.join(ENROLL_SECRET).exists(),
        "the ownership proof was minted before any approval"
    );
    let error = listener
        .accept()
        .expect_err("connection attempted without a grant");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}
