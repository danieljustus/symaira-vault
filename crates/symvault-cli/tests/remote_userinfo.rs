//! `remote init` / `remote status` against a userinfo URL (slice S16).
//!
//! S0-7 recorded the gap: git stored `https://user:secret@host/repo.git`, the
//! Go binary masked it in `remote status`, and nothing refused it. S16 refuses
//! a password-bearing target on write and reports it on read, while a username
//! in an SSH URL (what `remote init` itself writes) stays legal.
//!
//! The test drives the command functions directly with explicit `root`/`home`
//! arguments — no environment is redirected and no vault is unlocked, so
//! nothing here can reach a Keychain item or a real vault. The exit status of
//! the binary is the generic `Error: <message>` path (`finish_vault_result`,
//! exit 1) and is not re-implemented here.

#![deny(unsafe_code)]

#[path = "../src/remote_commands.rs"]
mod remote_commands;

use std::{
    fs,
    path::{Path, PathBuf},
};

use symvault_sync::GitRepository;

fn temporary_root(name: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let guard = tempfile::Builder::new()
        .prefix(&format!("symvault-remote-userinfo-{name}-"))
        .tempdir()
        .expect("temp dir");
    let root = guard.path().join("vault");
    fs::create_dir_all(&root).expect("vault dir");
    fs::write(root.join("identity.age"), b"synthetic identity marker").expect("identity");
    fs::write(root.join("config.yaml"), b"authMethod: passphrase\n").expect("config");
    let home = guard.path().join("home");
    fs::create_dir_all(home.join(".symvault")).expect("home");
    fs::write(
        home.join(".symvault/config.yaml"),
        b"git:\n  auto_push: false\n",
    )
    .expect("user config");
    (guard, root, home)
}

fn repository(root: &Path) -> GitRepository {
    // The fixture is a Rust-created vault: mark it so the data-safety gate (which
    // guards legacy vaults without a pre-migration backup) lets git write.
    symvault_store::data_safety::test_support_pre_marked(root);
    GitRepository::init(root).expect("git init")
}

fn set_url(root: &Path, url: &str) {
    let status = std::process::Command::new("git")
        .args([
            "-C",
            root.to_str().expect("path"),
            "remote",
            "set-url",
            "origin",
            url,
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("git set-url");
    assert!(status.success());
}

struct Status {
    outcome: Result<(), String>,
    stdout: String,
    stderr: String,
}

fn status(root: &Path, home: &Path, format: &str, quiet: bool) -> Status {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = remote_commands::status(root, home, format, quiet, &mut stdout, &mut stderr);
    Status {
        outcome,
        stdout: String::from_utf8(stdout).expect("utf-8 stdout"),
        stderr: String::from_utf8(stderr).expect("utf-8 stderr"),
    }
}

fn init_target(root: &Path, home: &Path, target: &str) -> (Result<(), String>, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = remote_commands::init(
        root,
        home,
        target,
        "origin",
        None,
        false,
        false,
        &mut stdout,
        &mut stderr,
    );
    (
        outcome,
        String::from_utf8(stdout).expect("utf-8 stdout"),
        String::from_utf8(stderr).expect("utf-8 stderr"),
    )
}

/// The password these fixtures use; assembled into a URL by [`secret_url`] so
/// this file carries no complete credential literal.
const SECRET: &str = "hunter2";
/// What `remote status` must render instead of the password.
const MASK: &str = "***";

fn secret_url() -> String {
    format!("https://s0user:{SECRET}@example.invalid/repo.git")
}

fn masked_url() -> String {
    format!("https://s0user:{MASK}@example.invalid/repo.git")
}

#[test]
fn status_masks_the_password_in_every_format_and_refuses_it() {
    let (_guard, root, home) = temporary_root("mask");
    let repo = repository(&root);
    repo.add_remote("origin", &secret_url()).expect("remote");

    let text = status(&root, &home, "text", false);
    assert!(
        text.stdout.contains(&format!("URL:      {}", masked_url())),
        "{:?}",
        text.stdout
    );
    assert!(!text.stdout.contains(SECRET), "{:?}", text.stdout);
    assert!(
        text.stdout.contains("AutoPush: disabled"),
        "{:?}",
        text.stdout
    );

    let json = status(&root, &home, "json", false);
    assert!(
        json.stdout
            .contains(&format!("\"url\":\"{}\"", masked_url())),
        "{:?}",
        json.stdout
    );
    assert!(!json.stdout.contains(SECRET), "{:?}", json.stdout);

    let yaml = status(&root, &home, "yaml", false);
    assert!(
        yaml.stdout.contains(&format!("url: {}", masked_url())),
        "{:?}",
        yaml.stdout
    );
    assert!(!yaml.stdout.contains(SECRET), "{:?}", yaml.stdout);

    // ... and the stored credential is a refusal, naming the host only.
    for run in [text, json, yaml] {
        let error = run.outcome.expect_err("refused");
        assert!(error.contains("example.invalid"), "{error}");
        for secret in [SECRET, "s0user", "repo.git"] {
            assert!(!error.contains(secret), "{error} leaks {secret}");
        }
    }
}

#[test]
fn a_username_without_a_password_is_not_a_refusal() {
    let (_guard, root, home) = temporary_root("username");
    let repo = repository(&root);
    let url = "ssh://alice@example.test/~symvault-remote.git";
    repo.add_remote("origin", url).expect("remote");

    let text = status(&root, &home, "text", false);
    text.outcome.expect("status succeeds");
    assert!(
        text.stdout.contains(&format!("URL:      {url}")),
        "{:?}",
        text.stdout
    );
}

#[test]
fn a_remote_without_userinfo_is_reported_byte_identically() {
    let (_guard, root, home) = temporary_root("plain");
    let repo = repository(&root);
    let urls = [
        "ssh://host/über<&>\u{2028}repo",
        "ssh://host/line\n  next",
        "/Users/daniel/remotes/vault.git",
    ];
    for (index, url) in urls.into_iter().enumerate() {
        if index == 0 {
            repo.add_remote("origin", url).expect("remote");
        } else {
            set_url(&root, url);
        }
        let json = status(&root, &home, "json", false);
        json.outcome.expect("status succeeds");
        assert!(json.stdout.contains("configured"), "{:?}", json.stdout);
        assert!(!json.stdout.contains("***"), "{:?}", json.stdout);
        assert_eq!(
            repo.remote_url("origin").expect("url").expect("present"),
            url
        );
    }
}

#[test]
fn quiet_mode_still_refuses_a_stored_password() {
    let (_guard, root, home) = temporary_root("quiet");
    let repo = repository(&root);
    repo.add_remote("origin", &secret_url()).expect("remote");

    let run = status(&root, &home, "text", true);
    assert_eq!(run.stdout, "", "quiet prints no status line");
    let refusal = run.outcome.expect_err("refused");
    assert!(refusal.contains("example.invalid"), "{refusal}");
    assert!(!refusal.contains(SECRET), "{refusal}");
}

#[test]
fn status_without_a_remote_is_unchanged() {
    let (_guard, root, home) = temporary_root("none");
    repository(&root);

    let text = status(&root, &home, "text", false);
    text.outcome.expect("status succeeds");
    assert_eq!(text.stdout, "No remote configured.\n");
    assert!(
        text.stderr
            .contains("Use 'symvault remote init <ssh-target>'"),
        "{:?}",
        text.stderr
    );
    let json = status(&root, &home, "json", false);
    json.outcome.expect("status succeeds");
    assert_eq!(
        json.stdout,
        "{\"configured\":false,\"message\":\"No remote configured\"}\n"
    );
}

#[test]
fn init_refuses_a_target_that_would_store_a_password() {
    let (_guard, root, home) = temporary_root("init-password");
    let repo = repository(&root);

    let targets = [
        format!("ssh://alice:{SECRET}@example.invalid/repo.git"),
        format!("alice:{SECRET}@example.invalid:/srv/vault.git"),
        format!("alice%3A{SECRET}@example.invalid"),
    ];
    for target in targets {
        let (outcome, stdout, stderr) = init_target(&root, &home, &target);
        let error = outcome.expect_err("refused");
        assert!(error.contains("example.invalid"), "{target}: {error}");
        for secret in [SECRET, "alice"] {
            assert!(!error.contains(secret), "{target}: {error} leaks {secret}");
        }
        assert!(stdout.is_empty(), "{target}: nothing printed");
        assert!(stderr.is_empty(), "{target}: nothing hinted");
        assert_eq!(repo.remote_url("origin").expect("url"), None);
    }
}

#[test]
fn init_never_echoes_an_existing_password_bearing_url() {
    let (_guard, root, home) = temporary_root("init-existing");
    let repo = repository(&root);
    repo.add_remote("origin", &secret_url()).expect("remote");

    let (outcome, stdout, _stderr) = init_target(&root, &home, "alice@example.test");
    let error = outcome.expect_err("remote already exists");
    assert!(error.contains("already exists"), "{error}");
    assert!(error.contains(&masked_url()), "{error}");
    assert!(!error.contains(SECRET), "{error} leaks the password");
    assert!(stdout.is_empty(), "{stdout}");
}

#[test]
fn init_still_accepts_a_username_only_target() {
    let (_guard, root, home) = temporary_root("init-username");
    let repo = repository(&root);

    let (outcome, stdout, _stderr) = init_target(&root, &home, "alice@example.test");
    outcome.expect("init succeeds");
    assert_eq!(
        repo.remote_url("origin").expect("url").expect("present"),
        "ssh://alice@example.test/~symvault-remote.git"
    );
    assert!(
        stdout.contains("Remote \"origin\" added successfully."),
        "{stdout}"
    );
}
