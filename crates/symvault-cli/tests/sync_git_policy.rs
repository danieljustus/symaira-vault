#![deny(unsafe_code)]

//! S15 at the CLI boundary (design §5.9.1; addendum r9.1 A1/A2/A4/A8): the
//! `sync migrate-config` migration, the rotation auto-commit, the pre-push
//! refusal the sync command prints, and the four doctor exposure rows.
//!
//! Every vault and every remote is a throwaway directory; nothing touches
//! `~/.symvault` or a real remote.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct TempDir(test_temp_root::TempRoot);

impl TempDir {
    fn new(label: &str) -> Self {
        Self(test_temp_root::TempRoot::existing(&format!(
            "symvault-s15-cli-{label}-"
        )))
    }
}

fn run_cli(vault: &Path, home: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_symvault"));
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("SYMVAULT_VAULT", vault)
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("NO_COLOR", "1")
        // Hermetic: an ambient passphrase in the developer's shell would make
        // `init` take the environment rather than the piped passphrase, and the
        // vault would then not open with the passphrase this file uses.
        .env_remove("SYMVAULT_PASSPHRASE")
        .env_remove("SYMVAULT_ALLOW_ENV_PASSPHRASE");
    if let Some(data) = input {
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn symvault CLI");
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data).expect("write to stdin");
        }
        child.wait_with_output().expect("wait for symvault CLI")
    } else {
        cmd.output().expect("run symvault CLI")
    }
}

fn run_with_passphrase(vault: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_symvault"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("SYMVAULT_VAULT", vault)
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("NO_COLOR", "1")
        .env("SYMVAULT_PASSPHRASE", "correct horse battery staple")
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .output()
        .expect("run symvault CLI")
}

fn init_vault(vault: &Path, home: &Path, passphrase: &str) {
    let input = format!("{passphrase}\n{passphrase}\n");
    let out = run_cli(vault, home, &["init"], Some(input.as_bytes()));
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git(dir: &Path, args: &[&str]) -> Output {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn git_text(dir: &Path, args: &[&str]) -> String {
    String::from_utf8(git(dir, args).stdout).expect("git output is UTF-8")
}

fn init_repository(vault: &Path) {
    git(vault, &["init", "--quiet"]);
    git(vault, &["symbolic-ref", "HEAD", "refs/heads/master"]);
    git(vault, &["config", "user.name", "S15 CLI Fixture"]);
    git(vault, &["config", "user.email", "s15-cli@example.invalid"]);
}

fn bare_remote(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::create_dir_all(&path).expect("bare parent");
    git(&path, &["init", "--bare", "--quiet"]);
    path
}

fn committed_paths(vault: &Path) -> Vec<String> {
    let text = git_text(vault, &["show", "--format=", "--name-only", "HEAD"]);
    let mut paths: Vec<String> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();
    paths.sort();
    paths
}

/// T-S15a (addendum A1): `sync migrate-config` untracks a legacy `config.yaml`
/// in one commit and keeps the file; a fresh vault never tracks one.
#[test]
fn sync_migrate_config_untracks_a_legacy_config() {
    let home = TempDir::new("migrate");
    let vault = home.0.join("vault");
    init_vault(&vault, &home.0, "correct horse battery staple");
    init_repository(&vault);
    let config = fs::read(vault.join("config.yaml")).expect("config");
    git(&vault, &["add", "-f", "config.yaml", ".gitignore"]);
    git(&vault, &["commit", "--quiet", "-m", "legacy config"]);
    assert!(
        git_text(&vault, &["ls-files"])
            .lines()
            .any(|line| line == "config.yaml"),
        "the fixture must track config.yaml"
    );
    let before = git_text(&vault, &["rev-list", "--count", "HEAD"])
        .trim()
        .parse::<u32>()
        .expect("commit count");

    let out = run_cli(&vault, &home.0, &["sync", "migrate-config"], None);
    assert!(
        out.status.success(),
        "migrate-config failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Untracked: config.yaml (file kept)"),
        "{stdout}"
    );
    assert!(stdout.contains("Untrack credential-path files"), "{stdout}");

    // One commit, config.yaml recorded as removed, and the file still there.
    assert_eq!(
        git_text(&vault, &["rev-list", "--count", "HEAD"])
            .trim()
            .parse::<u32>()
            .expect("commit count"),
        before + 1
    );
    assert_eq!(committed_paths(&vault), vec!["config.yaml".to_owned()]);
    assert!(
        !git_text(&vault, &["ls-files"])
            .lines()
            .any(|line| line == "config.yaml")
    );
    assert_eq!(
        fs::read(vault.join("config.yaml")).expect("config kept"),
        config
    );
    assert!(
        fs::read_to_string(vault.join(".gitignore"))
            .expect("gitignore")
            .lines()
            .any(|line| line == "config.yaml"),
        "the ignore rules must carry the deny-list"
    );
    // A denied push is not the point of this test, but the run must not have
    // published anything: no remote exists, so nothing left the machine.
    // A second run reports nothing to do.
    let again = run_cli(&vault, &home.0, &["sync", "migrate-config"], None);
    assert!(again.status.success());
    assert!(String::from_utf8_lossy(&again.stdout).contains("No tracked credential-path files."));
}

/// T-S15b (addendum A2): `auth rotate-passphrase` on a vault that holds a
/// secret-bearing config, a conflict copy and runtime state commits only the
/// allow-listed content.
#[test]
fn rotation_commits_only_the_allow_list() {
    let home = TempDir::new("rotation");
    let vault = home.0.join("vault");
    init_vault(&vault, &home.0, "correct horse battery staple");
    init_repository(&vault);

    // Two entries through the product's own write path.
    for path in ["demo.one", "demo.two"] {
        let set = run_with_passphrase(
            &vault,
            &home.0,
            &[
                "--vault",
                vault.to_str().expect("vault path"),
                "set",
                &format!("{path}.password"),
                "--value",
                "not-a-real-secret",
            ],
        );
        assert!(
            set.status.success(),
            "set {path} failed: {}",
            String::from_utf8_lossy(&set.stderr)
        );
    }

    fs::write(
        vault.join("config.yaml"),
        "mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    )
    .expect("secret config");
    fs::write(
        vault.join("config.conflict-unknown.yaml"),
        "api_key: p-old\n",
    )
    .expect("conflict copy");
    fs::write(vault.join(".lock"), b"").expect("lock");
    fs::create_dir_all(vault.join(".symvault")).expect("state dir");
    fs::write(vault.join(".symvault/device-sessions.json"), b"{}").expect("device sessions");

    let input = b"correct horse battery staple\nnew correct horse battery staple\nnew correct horse battery staple\n";
    let out = run_cli(
        &vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert!(
        out.status.success(),
        "rotate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let paths = committed_paths(&vault);
    assert!(
        paths.contains(&"identity.age".to_owned()),
        "the rotation commit must record identity.age: {paths:?}"
    );
    assert!(
        paths.contains(&"manifest.age".to_owned()),
        "the rotation commit must record manifest.age: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|path| path.starts_with("entries/") && path.ends_with(".age")),
        "the rotation commit must record the re-encrypted entries: {paths:?}"
    );
    for forbidden in [
        "config.yaml",
        "config.conflict-unknown.yaml",
        ".lock",
        ".symvault/device-sessions.json",
    ] {
        assert!(
            !paths.iter().any(|path| path == forbidden),
            "{forbidden} reached the rotation commit: {paths:?}"
        );
    }
}

/// §5.9.1: `sync --push` blocks a deny-list history and says why, and the
/// remote stays empty.
#[test]
fn sync_push_reports_the_refusal_and_publishes_nothing() {
    let home = TempDir::new("push");
    let vault = home.0.join("vault");
    let remote = bare_remote(&home.0, "remote.git");
    init_vault(&vault, &home.0, "correct horse battery staple");
    init_repository(&vault);
    // A first, clean commit and push so `origin/master` exists and the branch
    // has an upstream; the refusal must then come from the token store, not
    // from git's "did not specify a branch".
    git(&vault, &["add", "-f", "identity.age", ".gitignore"]);
    git(&vault, &["commit", "--quiet", "-m", "base"]);
    git(
        &vault,
        &[
            "remote",
            "add",
            "origin",
            remote.to_str().expect("remote path"),
        ],
    );
    git(
        &vault,
        &["push", "--quiet", "--set-upstream", "origin", "HEAD"],
    );
    assert_eq!(
        git_text(&vault, &["rev-list", "--count", "HEAD"]).trim(),
        "1"
    );
    fs::write(
        vault.join("mcp-tokens.json"),
        b"{\"version\":2,\"tokens\":{}}",
    )
    .expect("token store");
    git(&vault, &["add", "-f", "mcp-tokens.json"]);
    git(&vault, &["commit", "--quiet", "-m", "token store"]);

    let out = run_cli(&vault, &home.0, &["sync", "--push"], None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "sync keeps Go's exit contract: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("push blocked"), "{stderr}");
    assert!(stderr.contains("mcp-tokens.json"), "{stderr}");
    assert!(stderr.contains("deny-list"), "{stderr}");
    // Nothing reached the remote: its only ref is the base commit, and the
    // token store is not in it.
    let remote_paths = git_text(&remote, &["ls-tree", "-r", "--name-only", "HEAD"]);
    assert!(
        !remote_paths.lines().any(|path| path == "mcp-tokens.json"),
        "the token store reached the remote: {remote_paths}"
    );
}

/// The four doctor exposure rows (addendum A1/A4/A8; §5.9.1 history report).
#[test]
fn doctor_reports_the_four_exposure_rows() {
    let home = TempDir::new("doctor");
    let vault = home.0.join("vault");
    init_vault(&vault, &home.0, "correct horse battery staple");
    init_repository(&vault);

    // A clean vault prints none of the four rows.
    let clean = run_cli(
        &vault,
        &home.0,
        &[
            "doctor",
            "--no-network",
            "--json",
            "--only",
            "git.conflict_copies,git.remote.userinfo,git.tracked_config,git.history.denylist",
        ],
        None,
    );
    let clean_stdout = String::from_utf8_lossy(&clean.stdout);
    assert!(
        !clean_stdout.contains("git.conflict_copies")
            && !clean_stdout.contains("git.remote.userinfo")
            && !clean_stdout.contains("git.tracked_config")
            && !clean_stdout.contains("git.history.denylist"),
        "a clean vault must not claim the exposure rows: {clean_stdout}"
    );

    // A userinfo remote is a FAIL row and a non-zero exit (addendum A8).
    git(
        &vault,
        &[
            "remote",
            "add",
            "origin",
            "https://user:p-not-a-real-key@example.invalid/repo.git",
        ],
    );
    let userinfo = run_cli(
        &vault,
        &home.0,
        &[
            "doctor",
            "--no-network",
            "--json",
            "--only",
            "git.remote.userinfo",
        ],
        None,
    );
    assert_eq!(userinfo.status.code(), Some(1), "a FAIL row exits 1");
    let stdout = String::from_utf8_lossy(&userinfo.stdout);
    assert!(stdout.contains("git.remote.userinfo"), "{stdout}");
    assert!(stdout.contains("present (FAIL)"), "{stdout}");
    assert!(stdout.contains("example.invalid"), "{stdout}");
    assert!(!stdout.contains("p-not-a-real-key"), "{stdout}");
    git(&vault, &["remote", "remove", "origin"]);

    // A tracked config.yaml and a secret in history are reported.
    fs::write(
        vault.join("config.yaml"),
        "mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    )
    .expect("secret config");
    git(&vault, &["add", "-f", "config.yaml"]);
    git(&vault, &["commit", "--quiet", "-m", "secret config"]);
    let tracked = run_cli(
        &vault,
        &home.0,
        &[
            "doctor",
            "--no-network",
            "--json",
            "--only",
            "git.tracked_config,git.history.denylist",
        ],
        None,
    );
    let stdout = String::from_utf8_lossy(&tracked.stdout);
    assert!(stdout.contains("git.tracked_config"), "{stdout}");
    assert!(stdout.contains("config.yaml"), "{stdout}");
    assert!(stdout.contains("sync migrate-config"), "{stdout}");
    assert!(stdout.contains("git.history.denylist"), "{stdout}");
    assert!(stdout.contains("mcp.perplexity.api_key"), "{stdout}");
    assert!(!stdout.contains("p-not-a-real-key"), "{stdout}");

    // A quarantined conflict copy is counted, never listed as a tree file.
    fs::create_dir_all(vault.join(".quarantine")).expect("quarantine");
    fs::write(
        vault.join(".quarantine/config.conflict-test-device.yaml"),
        b"vault: {}\n",
    )
    .expect("quarantine copy");
    let copies = run_cli(
        &vault,
        &home.0,
        &[
            "doctor",
            "--no-network",
            "--json",
            "--only",
            "git.conflict_copies",
        ],
        None,
    );
    let stdout = String::from_utf8_lossy(&copies.stdout);
    assert!(stdout.contains("git.conflict_copies"), "{stdout}");
    assert!(stdout.contains("1 (.quarantine/)"), "{stdout}");
}

/// Review S15-I1 at the CLI boundary: `symvault init` leaves an unborn HEAD, and
/// `sync --force` from a legacy remote whose `config.yaml` holds a plaintext
/// value must scan it and refuse before the reset writes anything. Before the
/// fix this printed "Pulled from remote" and replaced the fresh vault's own
/// config with the remote document.
#[test]
fn sync_force_onto_a_fresh_vault_refuses_the_legacy_secret_config() {
    let home = TempDir::new("force-unborn");
    let vault = home.0.join("vault");
    let remote = bare_remote(&home.0, "remote.git");
    init_vault(&vault, &home.0, "correct horse battery staple");
    assert!(
        !head_exists(&vault),
        "a fresh init must have an unborn HEAD"
    );

    // A legacy vault's remote: a Go-era `config.yaml` with a plaintext key.
    let seed = home.0.join("seed");
    fs::create_dir_all(&seed).expect("seed directory");
    git(&seed, &["init", "--quiet"]);
    git(&seed, &["config", "user.name", "Legacy"]);
    git(&seed, &["config", "user.email", "legacy@example.invalid"]);
    fs::write(
        seed.join("config.yaml"),
        b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    )
    .expect("legacy config");
    git(&seed, &["add", "-A", "-f"]);
    git(&seed, &["commit", "--quiet", "-m", "legacy vault"]);
    git(
        &seed,
        &[
            "remote",
            "add",
            "origin",
            remote.to_str().expect("remote path"),
        ],
    );
    git(
        &seed,
        &["push", "--quiet", "origin", "HEAD:refs/heads/master"],
    );

    let local_config = fs::read(vault.join("config.yaml")).expect("local config");
    // `symvault` has no `remote add`; the vault's git remote is the git one.
    git(
        &vault,
        &[
            "remote",
            "add",
            "origin",
            remote.to_str().expect("remote path"),
        ],
    );

    let out = run_with_passphrase(&vault, &home.0, &["sync", "--force"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "the sync must fail: {stderr}");
    assert!(stderr.contains("pull blocked"), "{stderr}");
    assert!(stderr.contains("config.yaml"), "{stderr}");
    assert!(
        !stderr.contains("p-not-a-real-key"),
        "the refusal must never name the value: {stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("Pulled from remote"),
        "a refused pull must not report success: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Nothing was written: still unborn, local config byte-identical, and no
    // remote entry materialised.
    assert!(!head_exists(&vault), "the reset must not have run");
    assert_eq!(
        fs::read(vault.join("config.yaml")).expect("local config kept"),
        local_config
    );
    assert!(
        !vault.join("entries").join("login.age").exists(),
        "an incoming entry was materialised"
    );
}

fn head_exists(dir: &Path) -> bool {
    Command::new("git")
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git")
        .status
        .success()
}
