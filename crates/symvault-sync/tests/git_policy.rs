//! The S15 Git policy on throwaway vaults and throwaway local remotes
//! (design §5.9.1; addendum r9.1 A1/A2/A4/A8).
//!
//! Every fixture is created in a `tempfile` directory and pushed to a bare
//! repository beside it; nothing here touches a real vault or a real remote.
//! The tests assert path names and commit contents only — never a value.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use symvault_sync::{CommitOptions, GitRepository};
use tempfile::TempDir;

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

/// A vault-shaped directory with a repository whose `.gitignore` is already
/// committed, so a later commit only carries the content a caller changed.
struct Vault {
    dir: TempDir,
    repo: GitRepository,
}

impl Vault {
    fn new(name: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("symvault-s15-{name}-"))
            .tempdir()
            .expect("temporary vault");
        let repo = GitRepository::init(dir.path()).expect("init repository");
        symvault_store::data_safety::test_support_pre_marked(dir.path());
        git(dir.path(), &["config", "user.name", "S15 Fixture"]);
        git(dir.path(), &["config", "user.email", "s15@example.invalid"]);
        fs::write(dir.path().join("identity.age"), b"identity").expect("identity");
        fs::create_dir_all(dir.path().join("entries")).expect("entries");
        fs::write(dir.path().join("entries/login.age"), b"ciphertext").expect("entry");
        fs::write(dir.path().join("manifest.age"), b"manifest").expect("manifest");
        repo.commit(CommitOptions {
            message: "baseline".to_owned(),
            ..CommitOptions::default()
        })
        .expect("baseline commit");
        Self { dir, repo }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, bytes).expect("write fixture file");
    }

    fn committed_paths(&self) -> Vec<String> {
        let text = git_text(self.path(), &["show", "--format=", "--name-only", "HEAD"]);
        let mut paths: Vec<String> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect();
        paths.sort();
        paths
    }

    fn head(&self) -> String {
        git_text(self.path(), &["rev-parse", "HEAD"])
            .trim()
            .to_owned()
    }

    fn tracked(&self) -> Vec<String> {
        let text = git_text(self.path(), &["ls-files", "-z"]);
        text.split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

fn bare_remote(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::create_dir_all(&path).expect("bare parent");
    git(&path, &["init", "--bare", "--quiet"]);
    path
}

/// T-S15b (addendum A2, S0-1d): the rotation auto-commit carries the encrypted
/// content and nothing else, although the vault holds a secret-bearing config,
/// a conflict copy and runtime state.
#[test]
fn rotation_commit_carries_only_the_allow_list() {
    let vault = Vault::new("rotation");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    );
    vault.write("config.conflict-unknown.yaml", b"api_key: legacy\n");
    vault.write(".lock", b"");
    vault.write(".symvault/device-sessions.json", b"{}");
    fs::remove_file(vault.path().join("entries/login.age")).expect("delete entry");
    vault.write("entries/second.age", b"ciphertext-two");
    fs::write(vault.path().join("identity.age"), b"rotated-identity").expect("rotate identity");
    fs::write(vault.path().join("manifest.age"), b"rotated-manifest").expect("rotate manifest");

    let commit = vault
        .repo
        .commit(CommitOptions {
            message: "Rotate vault passphrase".to_owned(),
            ..CommitOptions::default()
        })
        .expect("rotation commit")
        .expect("a commit was created");

    assert_eq!(commit.message, "Rotate vault passphrase");
    assert_eq!(
        vault.committed_paths(),
        vec![
            "entries/login.age".to_owned(),
            "entries/second.age".to_owned(),
            "identity.age".to_owned(),
            "manifest.age".to_owned(),
        ],
        "the rotation commit must not carry config.yaml, a conflict copy or runtime state"
    );
    // The deleted entry and the new one are both recorded; nothing else.
    let status = git_text(vault.path(), &["status", "--porcelain"]);
    assert!(!status.contains("config.yaml"), "{status}");
    assert!(!status.contains(".lock"), "{status}");
}

/// A deny-list path someone staged by hand must not ride along: `git commit`
/// records the whole index, so the commit refuses instead.
#[test]
fn commit_refuses_a_preexisting_staged_deny_list_path() {
    let vault = Vault::new("staged");
    vault.write("config.yaml", b"vault:\n  format_version: 1\n");
    // gitignore already lists config.yaml, so staging needs -f.
    git(vault.path(), &["add", "-f", "config.yaml"]);
    fs::write(vault.path().join("manifest.age"), b"changed").expect("change manifest");

    let error = vault
        .repo
        .commit(CommitOptions {
            message: "Update".to_owned(),
            ..CommitOptions::default()
        })
        .expect_err("a staged deny-list path must block the commit");
    assert!(error.to_string().contains("config.yaml"), "{error}");
    assert!(error.to_string().contains("deny-list"), "{error}");
}

/// T-S15a (addendum A1): a legacy vault that tracks `config.yaml` is migrated
/// with `git rm --cached`; the file stays on disk and one commit records it.
#[test]
fn migrate_config_untracks_a_legacy_config_and_keeps_the_file() {
    let vault = Vault::new("migrate");
    let config = b"vault:\n  format_version: 1\n";
    vault.write("config.yaml", config);
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(vault.path(), &["commit", "--quiet", "-m", "legacy config"]);
    assert!(vault.tracked().iter().any(|path| path == "config.yaml"));

    let report = vault.repo.migrate_config().expect("migrate config");
    assert_eq!(report.untracked, vec!["config.yaml".to_owned()]);
    assert_eq!(
        report.commit.as_ref().map(|commit| commit.message.as_str()),
        Some("Untrack credential-path files")
    );
    assert!(
        !vault.tracked().iter().any(|path| path == "config.yaml"),
        "config.yaml is still tracked"
    );
    assert_eq!(
        fs::read(vault.path().join("config.yaml")).expect("config kept"),
        config,
        "the working file must stay byte-identical"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(vault.path().join("config.yaml"))
            .expect("config metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "the migration must not change the file mode");
    }
    // The migration is one commit and records the removal of that one path.
    assert_eq!(vault.committed_paths(), vec!["config.yaml".to_owned()]);
    // The ignore rules now carry the deny-list names (defence in depth).
    let gitignore = fs::read_to_string(vault.path().join(".gitignore")).expect("gitignore");
    assert!(gitignore.lines().any(|line| line == "config.yaml"));
    assert!(gitignore.lines().any(|line| line == ".quarantine/"));
    // A second run has nothing to do.
    let again = vault.repo.migrate_config().expect("idempotent migrate");
    assert!(again.untracked.is_empty());
    assert!(again.commit.is_none());
}

/// T-S15c / T-K7a (addendum A4): a diverged tracked config produces a copy
/// under `.quarantine/` only, `git status` does not see it, and a backup
/// archive never carries a quarantine member.
#[test]
fn a_diverged_config_is_quarantined_and_never_backed_up() {
    let root = tempfile::Builder::new()
        .prefix("symvault-s15-quarantine-")
        .tempdir()
        .expect("temporary root");
    let remote = bare_remote(root.path(), "remote.git");
    let vault = Vault::new("quarantine");
    vault.write("config.yaml", b"vault:\n  format_version: 1\nlocal: 1\n");
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(vault.path(), &["commit", "--quiet", "-m", "local config"]);
    vault
        .repo
        .add_remote("origin", remote.to_str().expect("remote path"))
        .expect("add remote");
    assert!(vault.repo.push("origin").success);

    let other = root.path().join("other");
    git(
        root.path(),
        &[
            "clone",
            "--quiet",
            remote.to_str().expect("remote path"),
            other.to_str().expect("clone path"),
        ],
    );
    git(&other, &["config", "user.name", "Other"]);
    git(&other, &["config", "user.email", "other@example.invalid"]);
    fs::write(
        other.join("config.yaml"),
        b"vault:\n  format_version: 1\nremote: 1\n",
    )
    .expect("remote config");
    git(&other, &["add", "-f", "config.yaml"]);
    git(&other, &["commit", "--quiet", "-m", "remote config"]);
    git(&other, &["push", "origin", "HEAD"]);

    fs::write(
        vault.path().join("config.yaml"),
        b"vault:\n  format_version: 1\nlocal: 2\n",
    )
    .expect("local config edit");
    fs::write(vault.path().join(".device-id"), b"test-device\n").expect("device id");

    let pull = vault.repo.pull("origin");
    assert!(
        !pull.success,
        "a diverged config must not fast-forward: {pull:?}"
    );

    let quarantined = vault
        .path()
        .join(".quarantine/config.conflict-test-device.yaml");
    assert!(
        quarantined.is_file(),
        "the conflict copy belongs in .quarantine/, found {:?}",
        fs::read_dir(vault.path())
            .map(|entries| entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name())
                .collect::<Vec<_>>())
            .unwrap_or_default()
    );
    assert_eq!(
        fs::read(&quarantined).expect("quarantined bytes"),
        b"vault:\n  format_version: 1\nlocal: 2\n"
    );
    // Nothing was written into the tree root, and git does not see the copy.
    assert!(
        !vault
            .path()
            .join("config.conflict-test-device.yaml")
            .exists()
    );
    let status = git_text(
        vault.path(),
        &["status", "--porcelain", "--untracked-files=all"],
    );
    assert!(
        !status.contains(".quarantine"),
        "quarantine members must be ignored: {status}"
    );

    // A backup archive is allow-list based, so it has no quarantine member.
    let archive = root.path().join("backup.tar.gz");
    symvault_sync::backup_writer::backup(vault.path(), &archive, true).expect("backup");
    let file = fs::File::open(&archive).expect("archive");
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let members: Vec<String> = tar
        .entries()
        .expect("archive entries")
        .map(|entry| {
            entry
                .expect("archive entry")
                .path()
                .expect("member path")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        !members
            .iter()
            .any(|member| member.starts_with(".quarantine")),
        "the archive carries a quarantine member: {members:?}"
    );
    assert!(
        !members.iter().any(|member| member == "config.yaml"),
        "the default archive carries config.yaml: {members:?}"
    );
}

/// §5.9.1: a pull that would write a secret-bearing config into the worktree is
/// refused before anything is materialised; the local file is untouched.
#[test]
fn a_pull_of_a_secret_bearing_config_is_refused() {
    let root = tempfile::Builder::new()
        .prefix("symvault-s15-pull-refusal-")
        .tempdir()
        .expect("temporary root");
    let remote = bare_remote(root.path(), "remote.git");
    let vault = Vault::new("pull-refusal");
    vault
        .repo
        .add_remote("origin", remote.to_str().expect("remote path"))
        .expect("add remote");
    assert!(vault.repo.push("origin").success);

    let other = root.path().join("other");
    git(
        root.path(),
        &[
            "clone",
            "--quiet",
            remote.to_str().expect("remote path"),
            other.to_str().expect("clone path"),
        ],
    );
    git(&other, &["config", "user.name", "Other"]);
    git(&other, &["config", "user.email", "other@example.invalid"]);
    fs::write(
        other.join("config.yaml"),
        b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    )
    .expect("remote config");
    git(&other, &["add", "-f", "config.yaml"]);
    git(&other, &["commit", "--quiet", "-m", "remote config"]);
    git(&other, &["push", "origin", "HEAD"]);

    fs::write(vault.path().join("config.yaml"), b"vault: {}\n").expect("local config");
    let pull = vault.repo.pull("origin");
    assert!(!pull.success, "{pull:?}");
    let error = pull.error.expect("a refusal message");
    assert!(error.contains("config.yaml"), "{error}");
    assert!(error.contains("deny-list"), "{error}");
    assert!(
        !error.contains("p-not-a-real-key"),
        "the refusal must never name the value: {error}"
    );
    assert!(
        !error.contains("api_key"),
        "the refusal names no key: {error}"
    );
    assert_eq!(
        fs::read(vault.path().join("config.yaml")).expect("local config kept"),
        b"vault: {}\n"
    );
}

/// The pre-push scan (§5.9.1; addendum A8) refuses a userinfo URL, a staged
/// deny-list path and an outgoing deny-list path — and pushes nothing.
#[test]
fn the_pre_push_scan_refuses_userinfo_staged_and_outgoing_paths() {
    let root = tempfile::Builder::new()
        .prefix("symvault-s15-prepush-")
        .tempdir()
        .expect("temporary root");
    let remote = bare_remote(root.path(), "remote.git");

    // 1. A remote URL with a password in its userinfo.
    let userinfo = Vault::new("prepush-userinfo");
    userinfo
        .repo
        .add_remote(
            "origin",
            "https://user:p-not-a-real-key@example.invalid/repo.git",
        )
        .expect("add remote");
    let push = userinfo.repo.push("origin");
    assert!(!push.success, "{push:?}");
    let error = push.error.expect("refusal");
    assert!(error.contains("userinfo"), "{error}");
    assert!(error.contains("example.invalid"), "{error}");
    assert!(!error.contains("p-not-a-real-key"), "{error}");

    // 2. A staged deny-list path.
    let staged = Vault::new("prepush-staged");
    staged
        .repo
        .add_remote("origin", remote.to_str().expect("remote path"))
        .expect("add remote");
    staged.write("config.yaml", b"vault:\n  format_version: 1\n");
    git(staged.path(), &["add", "-f", "config.yaml"]);
    let push = staged.repo.push("origin");
    assert!(!push.success, "{push:?}");
    let error = push.error.expect("refusal");
    assert!(error.contains("config.yaml"), "{error}");
    assert!(error.contains("index"), "{error}");
    git(staged.path(), &["restore", "--staged", "config.yaml"]);
    assert!(
        staged.repo.push("origin").success,
        "the same push now lands"
    );

    // 3. An outgoing commit that carries a token store.
    let outgoing = Vault::new("prepush-outgoing");
    outgoing
        .repo
        .add_remote("origin", remote.to_str().expect("remote path"))
        .expect("add remote");
    fs::write(
        outgoing.path().join("mcp-tokens.json"),
        b"{\"version\":2,\"tokens\":{}}",
    )
    .expect("token store");
    git(outgoing.path(), &["add", "-f", "mcp-tokens.json"]);
    git(outgoing.path(), &["commit", "--quiet", "-m", "token store"]);
    let push = outgoing.repo.push("origin");
    assert!(!push.success, "{push:?}");
    let error = push.error.expect("refusal");
    assert!(error.contains("mcp-tokens.json"), "{error}");
    assert!(error.contains("deny-list"), "{error}");
}

/// T-K7 (design §5.9.1, slice S17): the pre-push scan blocks every plaintext
/// config artefact a legacy vault can carry — the pre-migration copy, a hand-made
/// `*.bak` and the migration journal — and does not treat a `symvault://`
/// reference as a secret.
#[test]
fn the_pre_push_scan_blocks_every_plaintext_config_artefact() {
    let remotes = tempfile::Builder::new()
        .prefix("symvault-s17-remotes-")
        .tempdir()
        .expect("remote parent");
    let remote = bare_remote(remotes.path(), "t-k7.git");
    for (case, relative) in [
        ("pre-migration", "config.yaml.pre-migration"),
        ("config-backup", "config.yaml.bak"),
        ("migration-journal", ".config-secret-migration.json"),
    ] {
        let vault = Vault::new(&format!("t-k7-{case}"));
        vault
            .repo
            .add_remote("origin", remote.to_str().expect("remote path"))
            .expect("add remote");
        vault.write(
            relative,
            b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
        );

        // A staged artefact is refused by name, without a value.
        git(vault.path(), &["add", "-f", relative]);
        let staged = vault.repo.push("origin");
        assert!(!staged.success, "{case}: {staged:?}");
        let error = staged.error.expect("staged refusal");
        assert!(error.contains(relative), "{case}: {error}");
        assert!(!error.contains("p-not-a-real-key"), "{case}: {error}");
        git(vault.path(), &["restore", "--staged", relative]);

        // The same artefact in an outgoing commit is blocked as well.
        git(vault.path(), &["add", "-f", relative]);
        git(
            vault.path(),
            &["commit", "--quiet", "-m", "legacy artefact"],
        );
        let outgoing = vault.repo.push("origin");
        assert!(!outgoing.success, "{case}: {outgoing:?}");
        let error = outgoing.error.expect("outgoing refusal");
        assert!(error.contains(relative), "{case}: {error}");
    }

    // A reference-only config is configuration, not a secret: a staged
    // `config.yaml` is still a deny-list path, but nothing reports a value and
    // the pull scan does not refuse it.
    let reference = Vault::new("t-k7-reference");
    reference.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n",
    );
    let keys = symvault_sync::gitpolicy::secret_bearing_config_keys(
        &fs::read(reference.path().join("config.yaml")).unwrap(),
    )
    .expect("analysable config");
    assert!(keys.is_empty(), "{keys:?}");
    assert!(!symvault_sync::gitpolicy::refuses_incoming_change(
        "config.yaml",
        !keys.is_empty()
    ));
}

/// §5.9.1: the history report names the commit, the path and the key, and the
/// same hit blocks an outgoing push. Values never appear.
#[test]
fn history_hits_name_commit_path_and_key_only() {
    let vault = Vault::new("history");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(vault.path(), &["commit", "--quiet", "-m", "secret config"]);
    let head = vault.head();

    let hits = vault.repo.history_denied_paths(50).expect("history scan");
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].path, "config.yaml");
    assert_eq!(hits[0].commit, head);
    assert_eq!(hits[0].keys, vec!["mcp.perplexity.api_key".to_owned()]);
    assert!(
        !hits[0].message().contains("p-not-a-real-key"),
        "{}",
        hits[0].message()
    );

    // The same commit is what a first push would publish.
    let outgoing = vault.repo.outgoing_denied_paths("origin").expect("scan");
    assert_eq!(outgoing.len(), 1, "{outgoing:?}");
    assert_eq!(outgoing[0].path, "config.yaml");
}

/// A non-secret `config.yaml` (references only) is not a history hit and does
/// not block a pull: the design's exposure is a plaintext value, not the file.
#[test]
fn a_reference_only_config_is_not_an_exposure() {
    let vault = Vault::new("reference-config");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(
        vault.path(),
        &["commit", "--quiet", "-m", "reference config"],
    );
    assert!(
        vault
            .repo
            .history_denied_paths(50)
            .expect("history scan")
            .is_empty()
    );
}

/// The classifier keeps the documented non-secret leaves out.
#[test]
fn a_documented_non_secret_leaf_is_not_secret_bearing() {
    let vault = Vault::new("non-secret-leaf");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n    base_url: https://example.invalid\n    rate_limit_per_min: 30\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(
        vault.path(),
        &["commit", "--quiet", "-m", "non-secret leaves"],
    );
    assert!(
        vault
            .repo
            .history_denied_paths(50)
            .expect("history scan")
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Unborn HEAD (review S15-I1): a fresh `symvault init` never commits, so the
// incoming scan must not be gated on a local HEAD. The force path is the one
// that materialises a legacy remote into a fresh vault.
// ---------------------------------------------------------------------------

/// A fresh vault exactly as `symvault init` leaves it: `git init` plus a branch,
/// no commit at all.
fn unborn_vault(name: &str) -> (TempDir, GitRepository) {
    let dir = tempfile::Builder::new()
        .prefix(&format!("symvault-s15-{name}-"))
        .tempdir()
        .expect("temporary vault");
    let repo = GitRepository::init(dir.path()).expect("init repository");
    symvault_store::data_safety::test_support_pre_marked(dir.path());
    git(dir.path(), &["config", "user.name", "S15 Fixture"]);
    git(dir.path(), &["config", "user.email", "s15@example.invalid"]);
    (dir, repo)
}

/// Seeds a bare remote through a throwaway clone, so the remote carries exactly
/// the paths a legacy vault would have pushed.
fn seed_remote(root: &Path, remote: &Path, files: &[(&str, &[u8])]) {
    let seed = root.join("seed");
    fs::create_dir_all(&seed).expect("seed directory");
    git(&seed, &["init", "--quiet"]);
    git(&seed, &["config", "user.name", "Legacy"]);
    git(&seed, &["config", "user.email", "legacy@example.invalid"]);
    for (relative, bytes) in files {
        let path = seed.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("seed parent");
        }
        fs::write(path, bytes).expect("seed file");
    }
    git(&seed, &["add", "-A", "-f"]);
    git(&seed, &["commit", "--quiet", "-m", "legacy vault"]);
    git(
        &seed,
        &["remote", "add", "origin", remote.to_str().expect("remote")],
    );
    git(
        &seed,
        &["push", "--quiet", "origin", "HEAD:refs/heads/master"],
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

fn quarantine_members(dir: &Path) -> Vec<String> {
    fs::read_dir(dir.join(".quarantine"))
        .map(|entries| {
            entries
                .map(|entry| {
                    entry
                        .expect("quarantine entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The demonstrated finding: `sync --force` onto a fresh vault wrote a legacy
/// remote's secret-bearing `config.yaml` over the vault's own document. The
/// scan now runs before the reset and refuses, so nothing is written.
#[test]
fn a_force_pull_onto_an_unborn_head_refuses_the_secret_config() {
    let (dir, repo) = unborn_vault("unborn-force-refusal");
    let remote = bare_remote(dir.path(), "remote.git");
    let local = b"vault:\n  format_version: 2\n";
    seed_remote(
        dir.path(),
        &remote,
        &[
            (
                "config.yaml",
                b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
            ),
            ("entries/login.age", b"ciphertext"),
        ],
    );
    fs::write(dir.path().join("config.yaml"), local).expect("local config");
    repo.add_remote("origin", remote.to_str().expect("remote"))
        .expect("add remote");

    let pull = repo.force_pull("origin");
    assert!(!pull.success, "{pull:?}");
    let error = pull.error.expect("a refusal message");
    assert!(error.contains("pull blocked"), "{error}");
    assert!(error.contains("config.yaml"), "{error}");
    assert!(
        !error.contains("p-not-a-real-key"),
        "the refusal must never name the value: {error}"
    );

    // Nothing was written: no remote commit, the local document byte-identical,
    // and the remote entry never materialised.
    assert!(!head_exists(dir.path()), "the reset must not have run");
    assert_eq!(
        fs::read(dir.path().join("config.yaml")).expect("local config kept"),
        local
    );
    assert!(!dir.path().join("entries/login.age").exists());
}

/// The same vault and the same remote through the ordinary pull path: the scan
/// runs there too, instead of leaving only a git-level error behind.
#[test]
fn a_pull_onto_an_unborn_head_scans_the_remote_tree() {
    let (dir, repo) = unborn_vault("unborn-pull-refusal");
    let remote = bare_remote(dir.path(), "remote.git");
    let local = b"vault:\n  format_version: 2\n";
    seed_remote(
        dir.path(),
        &remote,
        &[("mcp-tokens.json", b"{\"tokens\":[]}")],
    );
    fs::write(dir.path().join("config.yaml"), local).expect("local config");
    repo.add_remote("origin", remote.to_str().expect("remote"))
        .expect("add remote");

    let pull = repo.pull("origin");
    assert!(!pull.success, "{pull:?}");
    let error = pull.error.expect("a refusal message");
    assert!(error.contains("pull blocked"), "{error}");
    assert!(error.contains("mcp-tokens.json"), "{error}");
    assert!(!head_exists(dir.path()), "the merge must not have run");
    assert_eq!(
        fs::read(dir.path().join("config.yaml")).expect("local config kept"),
        local
    );
}

/// A reference-only remote config is not refused, so the reset runs — but the
/// fresh vault's own `config.yaml` is preserved in `.quarantine/` instead of
/// being overwritten with nothing left behind.
#[test]
fn a_force_pull_onto_an_unborn_head_quarantines_the_local_config() {
    let (dir, repo) = unborn_vault("unborn-force-quarantine");
    let remote = bare_remote(dir.path(), "remote.git");
    let local = b"vault:\n  format_version: 2\nsecurity:\n  value_approval: required\n";
    let remote_config = b"vault:\n  format_version: 2\n";
    seed_remote(
        dir.path(),
        &remote,
        &[
            ("config.yaml", remote_config),
            ("entries/login.age", b"ciphertext"),
        ],
    );
    fs::write(dir.path().join("config.yaml"), local).expect("local config");
    repo.add_remote("origin", remote.to_str().expect("remote"))
        .expect("add remote");

    let pull = repo.force_pull("origin");
    assert!(pull.success, "{pull:?}");

    let copies = quarantine_members(dir.path());
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(
        copies[0].starts_with("config.conflict-") && copies[0].ends_with(".yaml"),
        "{copies:?}"
    );
    assert_eq!(
        fs::read(dir.path().join(".quarantine").join(&copies[0])).expect("quarantined copy"),
        local,
        "the local document must be preserved byte-for-byte"
    );
    assert_eq!(
        fs::read(dir.path().join("config.yaml")).expect("incoming config"),
        remote_config
    );
}

/// Review S15-M2: the log parse is positional, so a root file whose name is all
/// hex digits is a path and not a commit id; the config hit keeps its real
/// commit.
#[test]
fn a_hex_named_path_does_not_steal_the_commit_attribution() {
    let vault = Vault::new("hex-path");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_key: p-not-a-real-key\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(vault.path(), &["commit", "--quiet", "-m", "secret config"]);
    let secret_commit = vault.head();
    // A later commit that adds a path which looks like a short commit id.
    vault.write("cafebabe", b"not a commit id\n");
    vault.write("entries/later.age", b"ciphertext");
    git(vault.path(), &["add", "-A", "-f"]);
    git(vault.path(), &["commit", "--quiet", "-m", "hex path"]);

    let hits = vault.repo.history_denied_paths(50).expect("history scan");
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].path, "config.yaml");
    assert_eq!(hits[0].commit, secret_commit);
    assert_eq!(
        hits[0].keys,
        vec!["mcp.perplexity.api_key".to_owned()],
        "{hits:?}"
    );
}

// ---------------------------------------------------------------------------
// Review S18-F1: the history, outgoing and pre-push scans use the one
// sequence-aware classifier, not a second mapping-only walker.
// ---------------------------------------------------------------------------

/// S18-F1: a committed `config.yaml` whose only plaintext values sit in a
/// provider-object sequence and a plural secret-valued list is an exposure. The
/// history report names it, the outgoing scan finds it and the push is refused —
/// with key names only, never a value.
#[test]
fn sequence_only_plaintext_is_a_history_and_pre_push_exposure() {
    const PROVIDER: &str = "p-seq-provider-0001";
    const LISTED: &str = "p-seq-list-0002";

    let root = tempfile::Builder::new()
        .prefix("symvault-s18-sequence-")
        .tempdir()
        .expect("temporary root");
    let remote = bare_remote(root.path(), "remote.git");
    let vault = Vault::new("sequence-config");
    vault
        .repo
        .add_remote("origin", remote.to_str().expect("remote path"))
        .expect("add remote");
    vault.write(
        "config.yaml",
        b"mcp:\n  providers:\n    - name: first\n      api_key: p-seq-provider-0001\n  rotation:\n    secret:\n      - p-seq-list-0002\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(
        vault.path(),
        &["commit", "--quiet", "-m", "sequence config"],
    );
    let head = vault.head();

    let hits = vault.repo.history_denied_paths(50).expect("history scan");
    assert_eq!(
        hits.len(),
        1,
        "a sequence-only secret config is a history hit"
    );
    assert_eq!(hits[0].path, "config.yaml");
    assert_eq!(hits[0].commit, head);
    assert_eq!(
        hits[0].keys,
        vec![
            "mcp.providers.0.api_key".to_owned(),
            "mcp.rotation.secret.0".to_owned(),
        ],
        "the provider-object sequence and the secret-valued list are both named: {hits:?}"
    );
    let message = hits[0].message();
    assert!(
        !message.contains(PROVIDER) && !message.contains(LISTED),
        "{message}"
    );

    // The same commit is what a first push would publish, and the scan blocks it.
    let outgoing = vault.repo.outgoing_denied_paths("origin").expect("scan");
    assert_eq!(outgoing.len(), 1, "{outgoing:?}");
    assert_eq!(outgoing[0].path, "config.yaml");
    let push = vault.repo.push("origin");
    assert!(!push.success, "{push:?}");
    let error = push.error.expect("refusal");
    assert!(error.contains("config.yaml"), "{error}");
    assert!(
        !error.contains(PROVIDER) && !error.contains(LISTED),
        "the refusal must never name the value: {error}"
    );
}

/// The control for S18-F1: the same shapes holding references only are not an
/// exposure, so the wider traversal does not turn structure into a secret.
#[test]
fn a_reference_only_sequence_config_is_not_an_exposure() {
    let vault = Vault::new("reference-sequences");
    vault.write(
        "config.yaml",
        b"mcp:\n  providers:\n    - name: first\n      api_key: symvault://_config/providers/0/api_key#credential\n  api_keys:\n    - symvault://_config/api_keys/0#credential\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(
        vault.path(),
        &["commit", "--quiet", "-m", "reference sequences"],
    );
    assert!(
        vault
            .repo
            .history_denied_paths(50)
            .expect("history scan")
            .is_empty()
    );
}

/// S18-F2 in the Git consumer: a plural secret leaf's plaintext value is an
/// exposure too, so the history report names it and no value appears.
#[test]
fn plural_secret_values_are_a_git_exposure() {
    const KEY: &str = "p-plural-git-0003";
    const CREDENTIAL: &str = "p-plural-git-0004";

    let vault = Vault::new("plural-config");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_keys:\n      - p-plural-git-0003\n    credentials: p-plural-git-0004\nhosts:\n  - one.example.invalid\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(vault.path(), &["commit", "--quiet", "-m", "plural config"]);

    let hits = vault.repo.history_denied_paths(50).expect("history scan");
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].path, "config.yaml");
    assert_eq!(
        hits[0].keys,
        vec![
            "mcp.perplexity.api_keys.0".to_owned(),
            "mcp.perplexity.credentials".to_owned(),
        ],
        "a plural secret leaf is named: {hits:?}"
    );
    let message = hits[0].message();
    assert!(!message.contains(KEY), "{message}");
    assert!(!message.contains(CREDENTIAL), "{message}");
}

/// S18-F5: a tagged collection is not a way around the exposure scan. The Git
/// history, outgoing and pre-push scans read the same leaves `config list` masks
/// and the migration moves (`secret_bearing_config_keys` is a projection of
/// `config_secrets::plaintext_keys`), so `!!seq`, `!!map` and an application tag
/// are named exactly like the untagged collection — by key, never by value.
#[test]
fn a_tagged_collection_is_a_git_exposure() {
    const SEQUENCE: &str = "p-tagged-git-0005";
    const MAPPING: &str = "p-tagged-git-0006";
    const CUSTOM: &str = "p-tagged-git-0007";

    let vault = Vault::new("tagged-config");
    vault.write(
        "config.yaml",
        b"mcp:\n  perplexity:\n    api_keys: !!seq [p-tagged-git-0005]\n  credentials: !!map {token: p-tagged-git-0006}\n  secrets: !custom [p-tagged-git-0007]\nhosts:\n  - one.example.invalid\n",
    );
    git(vault.path(), &["add", "-f", "config.yaml"]);
    git(vault.path(), &["commit", "--quiet", "-m", "tagged config"]);

    let keys = symvault_sync::gitpolicy::secret_bearing_config_keys(
        &fs::read(vault.path().join("config.yaml")).expect("config"),
    )
    .expect("analysable config");
    assert_eq!(
        keys,
        vec![
            "mcp.credentials.token".to_owned(),
            "mcp.perplexity.api_keys.0".to_owned(),
            "mcp.secrets.0".to_owned(),
        ],
        "a tagged collection names its leaves"
    );
    assert!(symvault_sync::gitpolicy::refuses_incoming_change(
        "config.yaml",
        !keys.is_empty()
    ));

    let hits = vault.repo.history_denied_paths(50).expect("history scan");
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].path, "config.yaml");
    assert_eq!(hits[0].keys, keys, "the history scan names the same leaves");
    let message = hits[0].message();
    for canary in [SEQUENCE, MAPPING, CUSTOM] {
        assert!(!message.contains(canary), "{message}");
    }
}

/// S18-F6/F7/F8 in the Git consumer: a document whose shapes the classifier
/// does not understand cannot be proven clean. The history scan therefore
/// reports it as `<unanalysable>` (a deny-list hit, fail closed) instead of
/// finding no leaves and calling it a clean config — never by value.
///
/// S18-F9 rides the same rule for a stream: a second document makes the file
/// unclassifiable as a whole, so a secret (or an opaque node, or nothing at all)
/// behind the separator is still a Git exposure and the document is never
/// reported clean.
#[test]
fn an_unclassifiable_config_shape_is_a_git_exposure() {
    for (label, canary, document) in [
        (
            "complex key",
            "p-f6-git-complex",
            "mcp:\n  ? [provider, primary]\n  : {token: p-f6-git-complex}\n".to_owned(),
        ),
        (
            "tagged key",
            "p-f6-git-tagged",
            "mcp:\n  !custom token: p-f6-git-tagged\n".to_owned(),
        ),
        (
            "set",
            "p-f7-git-set",
            "api_keys: !!set\n  p-f7-git-set:\n".to_owned(),
        ),
        (
            "omap",
            "p-f7-git-omap",
            "api_keys: !!omap\n  - p-f7-git-omap: null\n".to_owned(),
        ),
        (
            "str on a mapping",
            "p-f8-git-str",
            "api_key: !!str {nested: p-f8-git-str}\n".to_owned(),
        ),
        (
            "DEL in mapping name",
            "p-control-git-del",
            "extra_map:\n  \"a\\x7Fb\": p-control-git-del\n".to_owned(),
        ),
        (
            "C1 NEL in mapping name",
            "p-control-git-nel",
            "extra_map:\n  \"a\\u0085b\": p-control-git-nel\n".to_owned(),
        ),
        // S18-F9: a stream with more than one document cannot be classified as
        // a whole, so a secret in the second document is never missed (the
        // classifier sees one document and would call the rest clean).
        (
            "secret in a second document",
            "p-f9-git-later",
            "hosts: [one.example.invalid]\n---\napi_keys: [p-f9-git-later]\n".to_owned(),
        ),
        (
            "opaque second document",
            "p-f9-git-opaque",
            "hosts: [one.example.invalid]\n---\napi_keys: !!set\n  p-f9-git-opaque:\n".to_owned(),
        ),
        (
            "empty second document",
            "p-f9-git-empty",
            "api_keys: [p-f9-git-empty]\n---\n".to_owned(),
        ),
    ] {
        let vault = Vault::new(&format!("opaque-{}", label.replace(' ', "-")));
        vault.write("config.yaml", document.as_bytes());
        assert_eq!(
            symvault_sync::gitpolicy::secret_bearing_config_keys(document.as_bytes()),
            None,
            "{label}: an opaque shape cannot be proven clean"
        );
        // Incoming, outgoing and pre-push all project the same classifier: the
        // `None` is a refusal, never "no secret arrived".
        assert!(symvault_sync::gitpolicy::refuses_incoming_change(
            "config.yaml",
            symvault_sync::gitpolicy::secret_bearing_config_keys(document.as_bytes())
                .map(|keys| !keys.is_empty())
                .unwrap_or(true)
        ));
        git(vault.path(), &["add", "-f", "config.yaml"]);
        git(vault.path(), &["commit", "--quiet", "-m", "opaque config"]);

        let hits = vault.repo.history_denied_paths(50).expect("history scan");
        assert_eq!(hits.len(), 1, "{label}: {hits:?}");
        assert_eq!(hits[0].path, "config.yaml", "{label}");
        assert_eq!(
            hits[0].keys,
            vec!["<unanalysable>".to_owned()],
            "{label}: the scan must not claim a clean config"
        );
        let message = hits[0].message();
        assert!(!message.contains(canary), "{label}: {message}");
    }
}

/// Review fix-2 N3: the worktree-mutating half of a pull runs under the same
/// vault write lock the entry writers take, so a compare-and-set writer cannot
/// publish between its own snapshot and the merge, and the merge cannot replace
/// an entry a writer just published. The fetch and the pre-pull scan run before
/// the lock, so a network round-trip never holds the vault.
#[test]
fn a_pull_holds_the_vault_write_lock_across_the_merge() {
    use std::sync::mpsc;
    use std::time::Duration;

    let root = tempfile::tempdir().expect("temporary root");
    let remote = bare_remote(root.path(), "remote.git");
    let vault = Vault::new("pull-lock");
    vault
        .repo
        .add_remote("origin", remote.to_str().expect("remote path"))
        .expect("add remote");
    assert!(vault.repo.push("origin").success);

    let other = root.path().join("other");
    git(
        root.path(),
        &[
            "clone",
            "--quiet",
            remote.to_str().expect("remote path"),
            other.to_str().expect("clone path"),
        ],
    );
    git(&other, &["config", "user.name", "Other"]);
    git(&other, &["config", "user.email", "other@example.invalid"]);
    fs::write(other.join("entries/login.age"), b"from-remote").expect("remote entry");
    git(&other, &["add", "-f", "entries/login.age"]);
    git(&other, &["commit", "--quiet", "-m", "remote entry"]);
    git(&other, &["push", "origin", "HEAD"]);

    let held = symvault_store::VaultWriteLock::acquire(vault.path()).expect("hold the vault lock");
    let path = vault.path().to_path_buf();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let repo = GitRepository::open(&path).expect("open repository");
            let _ = done_tx.send(repo.pull("origin"));
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the merge must wait for the vault write lock"
        );
        assert_eq!(
            fs::read(vault.path().join("entries/login.age")).expect("entry"),
            b"ciphertext",
            "nothing is written while the lock is held"
        );
        drop(held);
        let result = done_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the pull proceeds after the release");
        assert!(result.success, "{result:?}");
    });
    assert_eq!(
        fs::read(vault.path().join("entries/login.age")).expect("entry"),
        b"from-remote"
    );
}

#[cfg(unix)]
#[test]
fn a_pull_invokes_the_transport_only_once() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().expect("temporary root");
    let remote = bare_remote(root.path(), "remote.git");
    let vault = Vault::new("one-fetch");
    vault
        .repo
        .add_remote("origin", remote.to_str().expect("path"))
        .expect("remote");
    assert!(vault.repo.push("origin").success);

    let script = vault.path().join(".git/count-upload-pack");
    fs::write(
        &script,
        b"#!/bin/sh\nprintf 'fetch\\n' >> .git/transport-calls\nexec git-upload-pack \"$@\"\n",
    )
    .expect("wrapper");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("executable");
    // Git evaluates the configured upload-pack as a shell command in the caller's repo.
    // Run the wrapper through `sh` instead of exec'ing it: a sibling test that forks
    // while `fs::write` still holds the descriptor makes a direct exec fail with
    // ETXTBSY (#1688). `sh` only opens the file for reading.
    git(
        vault.path(),
        &[
            "config",
            "remote.origin.uploadpack",
            "sh ./.git/count-upload-pack",
        ],
    );
    let result = vault.repo.pull("origin");
    assert!(result.success, "{result:?}");
    assert_eq!(
        fs::read_to_string(vault.path().join(".git/transport-calls")).expect("transport calls"),
        "fetch\n"
    );
}
