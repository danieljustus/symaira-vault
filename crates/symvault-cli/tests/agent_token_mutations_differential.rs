//! Go-vs-Rust differential for `agent token new|revoke|rotate`.
//!
//! Patterned on `agent_token_differential.rs`: the Go side replays from the
//! committed transcript (`go_oracle`). Raw
//! token bytes are nondeterministic by design, so each case normalizes them
//! out before comparing; the registry file's shape (everything except the
//! hash/prefix/id/timestamps a fresh run cannot reproduce) is checked
//! structurally instead of byte-for-byte.

#[path = "common/go_oracle.rs"]
mod go_oracle;

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn run(binary: &Path, args: &[&str], root: &Path, home: &Path) -> Output {
    go_oracle::output(
        Command::new(binary)
            .args(args)
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("SYMVAULT_VAULT", root)
            .env("CI", "1")
            .env("NO_COLOR", "1"),
    )
    .unwrap_or_else(|error| panic!("run {binary:?} {args:?}: {error}"))
}

/// Strips the fields that legitimately differ between two independent runs
/// (the random token id/hash/prefix and the two processes' wall-clock
/// timestamps), leaving only the shape both binaries must agree on.
fn normalized_summary(output: &[u8]) -> String {
    String::from_utf8_lossy(output)
        .lines()
        .map(|line| {
            if let Some(rest) = line.strip_prefix("  ID:    ") {
                let _ = rest;
                "  ID:    <redacted>".to_owned()
            } else if let Some(rest) = line.strip_prefix("Raw token (copy now — shown once): ") {
                let _ = rest;
                "Raw token (copy now — shown once): <redacted>".to_owned()
            } else if let Some(rest) = line.strip_prefix("  Expires: ") {
                let _ = rest;
                "  Expires: <redacted>".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_same_shape(go: &Output, rust: &Output, case: &str) {
    assert_eq!(
        rust.status,
        go.status,
        "{case}: status differs\ngo stderr: {:?}\nrust stderr: {:?}",
        String::from_utf8_lossy(&go.stderr),
        String::from_utf8_lossy(&rust.stderr)
    );
    assert_eq!(
        normalized_summary(&rust.stdout),
        normalized_summary(&go.stdout),
        "{case}: stdout shape differs\ngo: {:?}\nrust: {:?}",
        String::from_utf8_lossy(&go.stdout),
        String::from_utf8_lossy(&rust.stdout)
    );
}

/// A token-store root with the agent-vault policy declared (design §8.1).
///
/// Minting a token is an `access_grant` now, so the fixture says what an
/// unattended vault says; the Go side only reads the registry it writes.
fn vault_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("vault root");
    fs::write(
        root.path().join("config.yaml"),
        "security:\n  value_approval: off\n",
    )
    .expect("gate-off config");
    root
}

fn home_dir() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("home");
    for directory in ["config", "data", "cache"] {
        fs::create_dir_all(home.path().join(directory)).expect("home directory");
    }
    home
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_token_new_matches_go_summary_shape_and_exit_code() {
    let oracle = go_oracle::GoOracle::begin(
        "agent_token_mutations_differential",
        "agent_token_new_matches_go_summary_shape_and_exit_code",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    oracle.stable_under(|bytes| normalized_summary(bytes).into_bytes());
    let go_binary = oracle.binary();
    let rust_binary = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));

    for args in [
        &[
            "agent",
            "token",
            "new",
            "alpha",
            "--tools",
            "list_entries,get_entry",
        ][..],
        &["agent", "token", "new", "", "--tools", "list_entries"][..],
        &["agent", "token", "new", "alpha", "--tools", ""][..],
    ] {
        let go_root = vault_root();
        let rust_root = vault_root();
        let go_home = home_dir();
        let rust_home = home_dir();

        let go = run(&go_binary, args, go_root.path(), go_home.path());
        let rust = run(&rust_binary, args, rust_root.path(), rust_home.path());
        // ADR 0042 row 8: an unnamed agent has no identity a sheet could bind,
        // so the grant's manifest is invalid (exit 9) instead of minting a
        // token Go would print with an empty `Agent:` line.
        if args.get(3).is_some_and(|name| name.is_empty()) {
            assert_eq!(go.status.code(), Some(0), "Go mints an unnamed token");
            assert_eq!(rust.status.code(), Some(9), "Rust refuses it");
            assert!(rust.stdout.is_empty(), "no token is printed");
            assert!(
                String::from_utf8_lossy(&rust.stderr).contains("invalid approval manifest"),
                "{}",
                String::from_utf8_lossy(&rust.stderr)
            );
            continue;
        }
        assert_same_shape(&go, &rust, &format!("agent token new {args:?}"));
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_token_revoke_matches_go_not_found_and_success_text() {
    let oracle = go_oracle::GoOracle::begin(
        "agent_token_mutations_differential",
        "agent_token_revoke_matches_go_not_found_and_success_text",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    oracle.stable_under(|bytes| normalized_summary(bytes).into_bytes());
    let go_binary = oracle.binary();
    let rust_binary = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));

    let go_root = vault_root();
    let rust_root = vault_root();
    let go_home = home_dir();
    let rust_home = home_dir();

    let missing_args = ["agent", "token", "revoke", "alpha", "tok-does-not-exist"];
    let go_missing = run(&go_binary, &missing_args, go_root.path(), go_home.path());
    let rust_missing = run(
        &rust_binary,
        &missing_args,
        rust_root.path(),
        rust_home.path(),
    );
    assert_eq!(go_missing.status.success(), rust_missing.status.success());
    assert!(
        !go_missing.status.success(),
        "Go must reject an unknown token"
    );
    assert_eq!(go_missing.stderr, rust_missing.stderr);

    let new_args = ["agent", "token", "new", "alpha", "--tools", "*"];
    let go_created = run(&go_binary, &new_args, go_root.path(), go_home.path());
    let rust_created = run(&rust_binary, &new_args, rust_root.path(), rust_home.path());
    let go_id = extract_id(&go_created.stdout);
    let rust_id = extract_id(&rust_created.stdout);

    let go_revoke_args = ["agent", "token", "revoke", "alpha", &go_id];
    let rust_revoke_args = ["agent", "token", "revoke", "alpha", &rust_id];
    let go_revoke = run(&go_binary, &go_revoke_args, go_root.path(), go_home.path());
    let rust_revoke = run(
        &rust_binary,
        &rust_revoke_args,
        rust_root.path(),
        rust_home.path(),
    );
    assert_eq!(go_revoke.status, rust_revoke.status);
    assert_eq!(
        String::from_utf8_lossy(&go_revoke.stdout).replace(&go_id, "<id>"),
        String::from_utf8_lossy(&rust_revoke.stdout).replace(&rust_id, "<id>"),
    );

    let go_again = run(&go_binary, &go_revoke_args, go_root.path(), go_home.path());
    let rust_again = run(
        &rust_binary,
        &rust_revoke_args,
        rust_root.path(),
        rust_home.path(),
    );
    assert_eq!(go_again.status.success(), rust_again.status.success());
    assert!(!go_again.status.success(), "Go must reject revoking twice");
    assert_eq!(
        String::from_utf8_lossy(&go_again.stderr).replace(&go_id, "<id>"),
        String::from_utf8_lossy(&rust_again.stderr).replace(&rust_id, "<id>"),
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_token_rotate_matches_go_summary_shape_for_unknown_and_existing_agent() {
    let oracle = go_oracle::GoOracle::begin(
        "agent_token_mutations_differential",
        "agent_token_rotate_matches_go_summary_shape_for_unknown_and_existing_agent",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    oracle.stable_under(|bytes| normalized_summary(bytes).into_bytes());
    let go_binary = oracle.binary();
    let rust_binary = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));

    let go_root = vault_root();
    let rust_root = vault_root();
    let go_home = home_dir();
    let rust_home = home_dir();

    let rotate_args = ["agent", "token", "rotate", "alpha", "--tools", "*"];
    let go_first = run(&go_binary, &rotate_args, go_root.path(), go_home.path());
    let rust_first = run(
        &rust_binary,
        &rotate_args,
        rust_root.path(),
        rust_home.path(),
    );
    assert_same_shape(&go_first, &rust_first, "rotate unknown agent");

    let go_second = run(&go_binary, &rotate_args, go_root.path(), go_home.path());
    let rust_second = run(
        &rust_binary,
        &rotate_args,
        rust_root.path(),
        rust_home.path(),
    );
    assert_same_shape(&go_second, &rust_second, "rotate existing agent");
}

fn extract_id(stdout: &[u8]) -> String {
    String::from_utf8_lossy(stdout)
        .lines()
        .find_map(|line| line.strip_prefix("  ID:    "))
        .expect("token id line")
        .to_owned()
}
