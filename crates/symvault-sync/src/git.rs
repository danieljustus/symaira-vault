use crate::gitpolicy::{self, DenyClass};
use crate::offline::{NETWORK_MESSAGE, PushError, is_offline_error};

pub mod pairing;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use std::{thread, time::Instant};
use thiserror::Error;

/// The generated `.gitignore` of a vault (design §5.9.1; addendum r9.1 A1).
///
/// The deny-list block mirrors [`crate::gitpolicy::deny_class`]: every name here
/// is also refused by the staging, push and backup policy, so the ignore file is
/// defence in depth and never the only control. `create_gitignore` merges these
/// lines into an existing file, which is how a legacy vault gains them.
pub const DEFAULT_GITIGNORE: &str = "# Symaira Vault vault - ignore sensitive files\nidentity.age\n.device-id\n*.key\n*.pem\n# Credential-path deny-list (design §5.9.1): never staged, never pushed\nconfig.yaml\nconfig.yaml.pre-migration\nmcp-token\nmcp-token.*\nmcp-tokens.json\nmcp-tokens/\n*.token\n.runtime-access.*\n.runtime-port\n.hk-migration.json\n.config-secret-migration.json\n.rotation.*\n.oauth-pending/\nidentity.age.prev\nidentity.age.new\n*.new\n*.conflict-*\n.quarantine/\n.symvault/\n.symvault-migrated\n*.bak\n.lock\n# Ignore OS files\n.DS_Store\nThumbs.db\n# Ignore IDE files\n.idea/\n.vscode/\n*.swp\n*.swo\n*~\n";

#[derive(Debug, Error)]
pub enum GitError {
    #[error("git repository path is invalid: {0}")]
    InvalidPath(PathBuf),
    #[error("git command failed ({status}): {stderr}")]
    Command { status: String, stderr: String },
    #[error("git output was invalid: {0}")]
    Parse(String),
    #[error("git {operation} timed out after {timeout:?}")]
    Timeout {
        operation: String,
        timeout: Duration,
    },
    #[error("git I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The `git` executable could not be started because it is not on `PATH`.
    /// git is a hard runtime dependency of the Rust CLI (ADR 0033).
    #[error("git is required but was not found in PATH; install git and retry")]
    GitNotFound,
    /// The pre-migration backup of a vault without a Rust marker failed; the
    /// operation would have rewritten `.git` or the working tree.
    #[error("{0}")]
    DataSafety(String),
}

/// Map a failed `git` spawn to [`GitError`]. `NotFound` means the executable is
/// missing unless the requested working directory is the missing path.
fn spawn_error(program: &str, cwd: Option<&Path>, error: io::Error) -> GitError {
    let cwd_missing = cwd.is_some_and(|dir| !dir.exists());
    if program == "git" && error.kind() == io::ErrorKind::NotFound && !cwd_missing {
        GitError::GitNotFound
    } else {
        GitError::Io(error)
    }
}

const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommitOptions {
    pub message: String,
    pub author: Option<String>,
    pub email: Option<String>,
    pub affected_paths: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Commit {
    pub hash: String,
    pub author: String,
    pub date: String,
    pub message: String,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitStatus {
    pub path: String,
    pub index: char,
    pub worktree: char,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PushResult {
    pub success: bool,
    pub skipped: bool,
    pub remote_url: Option<String>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PullResult {
    pub success: bool,
    pub updated: bool,
    pub skipped: bool,
    pub remote_url: Option<String>,
    pub error: Option<String>,
}

/// One deny-list path the repository's history or index carries (§5.9.1).
///
/// Only the commit id, the path and the secret-bearing *key names* of a
/// `config.yaml` are recorded; never a value, a length or a digest.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HistoryHit {
    /// The full commit id, or `:index` for a staged path.
    pub commit: String,
    pub path: String,
    pub keys: Vec<String>,
}

impl HistoryHit {
    /// The short id used in messages and doctor rows.
    #[must_use]
    pub fn short_commit(&self) -> &str {
        let end = self.commit.len().min(9);
        &self.commit[..end]
    }

    /// The value-free sentence a refusal or a doctor row prints.
    #[must_use]
    pub fn message(&self) -> String {
        if self.keys.is_empty() {
            format!(
                "{} is a deny-list path (commit {}); remove it from history and rotate any value it carried",
                self.path,
                self.short_commit()
            )
        } else {
            format!(
                "{} holds a secret-bearing value ({}) in commit {}; rotate the value and remove the path from history",
                self.path,
                self.keys.join(", "),
                self.short_commit()
            )
        }
    }
}

/// What `sync migrate-config` changed (design §5.9.1; addendum r9.1 A1).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MigrateConfigReport {
    /// The vault-relative paths removed from the index; the files stay on disk.
    pub untracked: Vec<String>,
    pub commit: Option<Commit>,
}

#[derive(Clone, Debug)]
pub struct GitRepository {
    root: PathBuf,
}
impl GitRepository {
    pub fn init(root: impl AsRef<Path>) -> Result<Self, GitError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)
            .map_err(GitError::Io)
            .inspect_err(|error| {
                if let GitError::Io(error) = error {
                    report_process_io_error("init create directory", error);
                }
            })?;
        if !root.is_dir() {
            return Err(GitError::InvalidPath(root));
        }
        let repo = Self { root };
        if !repo.root.join(".git").exists() {
            for (operation, args) in [
                ("init git init", ["init", "--quiet"].as_slice()),
                (
                    "init symbolic-ref",
                    ["symbolic-ref", "HEAD", "refs/heads/master"].as_slice(),
                ),
                (
                    "init config user.name",
                    ["config", "user.name", "Symaira Vault"].as_slice(),
                ),
                (
                    "init config user.email",
                    ["config", "user.email", "symvault@example.com"].as_slice(),
                ),
            ] {
                repo.command(args).inspect_err(|error| {
                    if let GitError::Io(error) = error {
                        report_process_io_error(operation, error);
                    }
                })?;
            }
        }
        symvault_store::data_safety::exclude_marker_from_git(&repo.root);
        Ok(repo)
    }
    pub fn open(root: impl AsRef<Path>) -> Result<Self, GitError> {
        let root = root.as_ref().to_path_buf();
        if !root.is_dir() || !root.join(".git").exists() {
            return Err(GitError::InvalidPath(root));
        }
        Ok(Self { root })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    /// D1 gate for everything that rewrites the repository or the working tree
    /// of a vault (`.git/config` through `remote add` and `push --set-upstream`,
    /// the index and commits, `.gitignore`, a forced reset): a vault without a
    /// Rust marker is backed up (the backup includes `.git`) before the first
    /// such change. Read-only commands and `fetch` do not call it.
    fn gate(&self) -> Result<(), GitError> {
        symvault_store::data_safety::ensure_marker(&self.root)
            .map_err(|error| GitError::DataSafety(error.to_string()))
    }

    /// Takes the vault write lock for the worktree-mutating half of a pull.
    ///
    /// It is the same `<vault>/.lock` the store's entry writers take, so a pull
    /// cannot replace an entry between a compare-and-set writer's snapshot and
    /// its publication, and no writer can recreate a path the merge removed
    /// (review fix-2 N3). Callers take it **after** the fetch and the pre-pull
    /// scan, so a network round-trip never holds the vault.
    fn worktree_lock(&self) -> Result<symvault_store::VaultWriteLock, String> {
        symvault_store::VaultWriteLock::acquire(&self.root)
            .map_err(|error| format!("cannot lock the vault for the pull: {error}"))
    }
    pub fn create_gitignore(&self) -> Result<(), GitError> {
        let path = self.root.join(".gitignore");
        if !path.exists() {
            fs::write(&path, DEFAULT_GITIGNORE)?;
            return Ok(());
        }
        let old = fs::read_to_string(&path)?;
        let mut lines: Vec<String> = old.lines().map(str::to_owned).collect();
        for line in DEFAULT_GITIGNORE
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            if !lines.iter().any(|existing| existing.trim() == line) {
                lines.push(line.to_owned());
            }
        }
        let mut content = lines.join("\n");
        content.push('\n');
        if content != old {
            fs::write(path, content)?;
        }
        Ok(())
    }
    pub fn status(&self) -> Result<Vec<GitStatus>, GitError> {
        let out = self.command(&["status", "--porcelain=v1", "--untracked-files=all"])?;
        let text = String::from_utf8(out.stdout).map_err(|e| GitError::Parse(e.to_string()))?;
        text.lines()
            .map(|line| {
                if line.len() < 3 {
                    return Err(GitError::Parse(format!("short status line: {line:?}")));
                }
                Ok(GitStatus {
                    index: line.as_bytes()[0] as char,
                    worktree: line.as_bytes()[1] as char,
                    path: line[3..].to_owned(),
                })
            })
            .collect()
    }
    pub fn commit(&self, mut opts: CommitOptions) -> Result<Option<Commit>, GitError> {
        self.gate()?;
        self.create_gitignore()?;
        if opts.message.is_empty() {
            opts.message = "Update from Symaira Vault".to_owned();
        }
        // Staging is by allow-list (design §5.9.1; addendum r9.1 A2): the old
        // `git add --all -- .` is gone, so a rotation or a device auto-commit
        // cannot sweep `config.yaml`, a conflict copy or runtime state into
        // history when the caller passes no paths. `git commit` commits the
        // whole index, so a deny-list path someone staged by hand is refused
        // here instead of riding along.
        if let Some(path) = self.staged_denied_path()? {
            return Err(GitError::DataSafety(format!(
                "refusing to commit: {path} is a deny-list path in the index; \
                 unstage it with 'git restore --staged {path}'"
            )));
        }
        let paths = self.stageable_paths(&opts.affected_paths)?;
        if paths.is_empty() {
            return Ok(None);
        }
        // `-f` because the allow-list deliberately admits content the generated
        // `.gitignore` ignores (`identity.age` and a legacy root `*.age` entry):
        // forcing applies to the paths we computed, never to a pathspec like `.`
        // that would sweep a deny-list name in too.
        let mut add = vec!["add", "-A", "-f", "--"];
        add.extend(paths.iter().map(String::as_str));
        self.command(&add)?;
        let staged = self.command(&["diff", "--cached", "--quiet"]);
        if staged.is_ok() {
            return Ok(None);
        }
        // Go resolves the commit identity itself (options, then the vault's git
        // config, then its own defaults) and commits in-process, so a host
        // without a global git identity still commits. Shelling out to git needs
        // the same values, otherwise the commit fails on a host whose git has no
        // user.name/user.email — which is exactly how the rotate-passphrase
        // differential diverged between macOS and CI. `-c` must precede the
        // subcommand, so the identity options open the argument list.
        let (name, email) = self.commit_identity(&opts);
        let mut args = vec![
            "-c".to_owned(),
            format!("user.name={name}"),
            "-c".to_owned(),
            format!("user.email={email}"),
            "commit".to_owned(),
            "--quiet".to_owned(),
            "-m".to_owned(),
            opts.message,
        ];
        if let (Some(name), Some(email)) = (opts.author.as_deref(), opts.email.as_deref()) {
            args.extend(["--author".to_owned(), format!("{name} <{email}>")]);
        }
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        self.command(&refs)?;
        self.log(1).map(|mut v| v.pop())
    }

    /// The identity a commit is recorded with: the caller's options, then the
    /// repository's own configuration, then Go's defaults.
    fn commit_identity(&self, opts: &CommitOptions) -> (String, String) {
        let name = opts
            .author
            .clone()
            .or_else(|| self.config_string("user.name"))
            .unwrap_or_else(|| "Symaira Vault".to_owned());
        let email = opts
            .email
            .clone()
            .or_else(|| self.config_string("user.email"))
            .unwrap_or_else(|| "symvault@example.com".to_owned());
        (name, email)
    }

    /// The explicit commit allow-list, computed from the caller's paths or, when
    /// the caller names none, from the worktree status.
    ///
    /// Every returned path is a *file* path: a directory prefix would also stage
    /// a deny-list name below it (`entries/x.conflict-dev.age`), so the filter
    /// runs per path.
    fn stageable_paths(&self, affected: &[String]) -> Result<Vec<String>, GitError> {
        let candidates: Vec<String> = if affected.is_empty() {
            let mut paths: Vec<String> = self
                .force_status()?
                .into_iter()
                .filter(|entry| entry.index != ' ' || entry.worktree != ' ')
                .map(|entry| entry.path)
                .collect();
            // Ignored vault content (`identity.age`, a legacy root `*.age`
            // entry) never appears in `git status`; the allow-list is what makes
            // these paths admit-able, and the filter below still drops every
            // deny-list name.
            if let Ok(output) = self.command(&[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
            ]) {
                paths.extend(paths_from_z(&output.stdout));
            }
            paths
        } else {
            validate_paths(affected)?;
            // `git add` rejects a pathspec that matches neither the worktree
            // nor the index. A deleted entry that was never committed (a
            // promoted quarantine entry, #1606) is such a path, and must not
            // keep the manifest change next to it out of the commit.
            affected
                .iter()
                .filter(|path| {
                    self.root.join(path).symlink_metadata().is_ok()
                        || self
                            .command(&["ls-files", "--error-unmatch", "--", path.as_str()])
                            .is_ok()
                })
                .cloned()
                .collect()
        };
        let mut allowed: Vec<String> = candidates
            .into_iter()
            .filter(|path| gitpolicy::is_commit_allowed(path))
            .collect();
        allowed.sort();
        allowed.dedup();
        Ok(allowed)
    }

    /// The first deny-list path in the index, if any (§5.9.1 pre-push scan).
    fn staged_denied_path(&self) -> Result<Option<String>, GitError> {
        Ok(self
            .staged_paths()?
            .into_iter()
            .find(|path| gitpolicy::is_denied(path)))
    }

    /// Every path the index holds a not-yet-committed change for.
    fn staged_paths(&self) -> Result<Vec<String>, GitError> {
        let output = self.command(&["diff", "--cached", "--name-only", "-z"])?;
        Ok(paths_from_z(&output.stdout))
    }

    /// Refs whose commits a push of HEAD would publish: the upstream when git
    /// knows one, else the remote-tracking branch, else the whole history (a
    /// first push of a legacy vault is exactly the case the scan exists for).
    fn outgoing_revision_range(&self, name: &str) -> String {
        if let Ok(output) = self.command(&[
            "rev-parse",
            "--abbrev-ref",
            "--symbolic-full-name",
            "@{upstream}",
        ]) {
            let upstream = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !upstream.is_empty() {
                return format!("{upstream}..HEAD");
            }
        }
        if let Some(branch) = self.branch_name() {
            let remote_branch = format!("{name}/{branch}");
            if self
                .command(&["rev-parse", "--verify", "--quiet", &remote_branch])
                .is_ok()
            {
                return format!("{remote_branch}..HEAD");
            }
        }
        "HEAD".to_owned()
    }

    /// Every deny-list path the outgoing commits carry (§5.9.1 pre-push scan).
    ///
    /// A `config.yaml` without a plaintext secret is not a hit: it holds
    /// references only, and `symvault://` is not a secret.
    pub fn outgoing_denied_paths(&self, name: &str) -> Result<Vec<HistoryHit>, GitError> {
        let range = self.outgoing_revision_range(name);
        self.denied_paths_in_range(&range)
    }

    fn denied_paths_in_range(&self, range: &str) -> Result<Vec<HistoryHit>, GitError> {
        let output = self.command(&[
            "log",
            "--no-renames",
            "--name-only",
            "-z",
            "--format=%x00%H",
            range,
        ])?;
        Ok(self.collect_hits(&output.stdout))
    }

    /// The deny-list paths the repository's history carries, newest first
    /// (`doctor`, §5.9.1 legacy history reporting).
    pub fn history_denied_paths(&self, limit: usize) -> Result<Vec<HistoryHit>, GitError> {
        if self.head().is_err() {
            return Ok(Vec::new());
        }
        let limit = format!("-{limit}");
        let output = self.command(&[
            "log",
            "--no-renames",
            "--name-only",
            "-z",
            "--format=%x00%H",
            &limit,
        ])?;
        Ok(self.collect_hits(&output.stdout))
    }

    /// Parses `git log --name-only -z --format=%x00%H` into deny-list hits.
    ///
    /// The parse is positional, not shape-based (review S15-M2): every record
    /// opens with `%x00` (an empty token) followed by the commit id, and every
    /// following token up to the next empty one is a path. A directory named
    /// `cafebabe` is therefore a path, not a commit id.
    fn collect_hits(&self, stdout: &[u8]) -> Vec<HistoryHit> {
        let mut hits = Vec::new();
        let mut commit = String::new();
        let mut expect_commit = true;
        for token in stdout.split(|byte| *byte == 0) {
            let text = String::from_utf8_lossy(token);
            if expect_commit {
                let id = text.trim();
                if is_commit_id(id) {
                    commit = id.to_owned();
                    expect_commit = false;
                }
                continue;
            }
            if text.is_empty() {
                expect_commit = true;
                continue;
            }
            // The first path of a record carries the format string's newline.
            let text = text.trim_start_matches(['\n', '\r']);
            if text.is_empty() {
                continue;
            }
            let Some(class) = gitpolicy::deny_class(text) else {
                continue;
            };
            let keys = self.hit_keys(class, &commit, text);
            if class == DenyClass::Config && keys.is_empty() {
                // A config without a plaintext secret carries no exposure.
                continue;
            }
            hits.push(HistoryHit {
                commit: commit.clone(),
                path: text.to_owned(),
                keys,
            });
        }
        hits
    }

    /// The secret-bearing leaf keys of a committed (or staged) config document.
    ///
    /// An unreadable or unparsable document is reported as secret-bearing: the
    /// scan cannot prove it clean.
    fn hit_keys(&self, class: DenyClass, commit: &str, path: &str) -> Vec<String> {
        if class != DenyClass::Config {
            return Vec::new();
        }
        let spec = if commit.is_empty() {
            format!(":{path}")
        } else {
            format!("{commit}:{path}")
        };
        match self.command(&["show", &spec]) {
            Ok(output) => gitpolicy::secret_bearing_config_keys(&output.stdout)
                .unwrap_or_else(|| vec!["<unanalysable>".to_owned()]),
            Err(_) => vec!["<unreadable>".to_owned()],
        }
    }

    /// The pre-push scan of design §5.9.1, fail closed.
    ///
    /// Refuses a remote URL with a password in its userinfo (addendum A8), a
    /// staged deny-list path and an outgoing deny-list path. The message names
    /// the host, the path, the short commit and — for a config document — the
    /// key, never a value.
    pub fn pre_push_refusal(&self, name: &str) -> Result<Option<String>, GitError> {
        if let Some(url) = self.remote_url(name)?
            && let Some(host) = crate::remote_url::password_userinfo_host(&url)
        {
            let host = if host.is_empty() { "<none>" } else { host };
            return Ok(Some(format!(
                "push blocked: the remote URL stores a password in its userinfo (host {host}); \
                 remove it with 'git remote set-url' and use an SSH key or the git credential helper"
            )));
        }
        if let Some(path) = self.staged_denied_path()? {
            return Ok(Some(format!(
                "push blocked: {path} is a deny-list path in the index; \
                 unstage it with 'git restore --staged {path}'"
            )));
        }
        Ok(self
            .outgoing_denied_paths(name)?
            .first()
            .map(|hit| format!("push blocked: {}", hit.message())))
    }

    /// `doctor`: the deny-list paths still present in the index.
    pub fn staged_denied_paths(&self) -> Result<Vec<String>, GitError> {
        let output = self.command(&["diff", "--cached", "--name-only", "-z"])?;
        Ok(paths_from_z(&output.stdout)
            .into_iter()
            .filter(|path| gitpolicy::is_denied(path))
            .collect())
    }

    /// Every path the index tracks.
    pub fn tracked_paths(&self) -> Result<Vec<String>, GitError> {
        let output = self.command(&["ls-files", "-z"])?;
        Ok(paths_from_z(&output.stdout))
    }

    /// Whether the index tracks a given vault-relative path.
    pub fn is_tracked(&self, relative: &str) -> Result<bool, GitError> {
        Ok(self
            .command(&["ls-files", "--error-unmatch", "--", relative])
            .is_ok())
    }

    /// `symvault sync migrate-config` (design §5.9.1; addendum r9.1 A1).
    ///
    /// A legacy vault may track a deny-list path — most often `config.yaml`.
    /// This removes it from the index in one commit and keeps the working file
    /// byte-identical on disk, so nothing the user has is deleted: the file
    /// simply stops being committed, and the ignore rules added by
    /// `create_gitignore` keep it out afterwards.
    pub fn migrate_config(&self) -> Result<MigrateConfigReport, GitError> {
        self.gate()?;
        self.create_gitignore()?;
        let untracked: Vec<String> = self
            .tracked_paths()?
            .into_iter()
            .filter(|path| gitpolicy::is_denied(path))
            .collect();
        if untracked.is_empty() {
            return Ok(MigrateConfigReport::default());
        }
        // The removal is committed as an index-only deletion, and git cannot
        // express that as a pathspec commit while the file stays on disk
        // (`git commit -- config.yaml` would commit the worktree version). The
        // command therefore commits the index, and refuses when the index holds
        // a staged change that is not part of the migration.
        if let Some(other) = self
            .staged_paths()?
            .into_iter()
            .find(|path| !untracked.contains(path))
        {
            return Err(GitError::DataSafety(format!(
                "refusing to migrate: {other} is staged; commit or unstage it first"
            )));
        }
        let mut args = vec!["rm", "--cached", "--force", "--quiet", "--"];
        args.extend(untracked.iter().map(String::as_str));
        self.command(&args)?;
        let (name, email) = self.commit_identity(&CommitOptions::default());
        let commit_args = [
            "-c".to_owned(),
            format!("user.name={name}"),
            "-c".to_owned(),
            format!("user.email={email}"),
            "commit".to_owned(),
            "--quiet".to_owned(),
            "-m".to_owned(),
            "Untrack credential-path files".to_owned(),
        ];
        let refs: Vec<_> = commit_args.iter().map(String::as_str).collect();
        self.command(&refs)?;
        let commit = self.log(1).map(|mut v| v.pop())?;
        Ok(MigrateConfigReport { untracked, commit })
    }

    /// Reads one nonempty Git configuration value.
    fn config_string(&self, key: &str) -> Option<String> {
        let output = self.command(&["config", "--get", key]).ok()?;
        let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if value.is_empty() { None } else { Some(value) }
    }

    pub fn log(&self, limit: usize) -> Result<Vec<Commit>, GitError> {
        self.log_path(None, limit)
    }

    /// Returns commits, optionally restricted to a repository-relative path.
    ///
    /// The Go CLI's `git log [path]` passes the path to the Git history walk;
    /// retaining that filter here avoids loading unrelated vault history and
    /// keeps the command's path argument after `--`.
    pub fn log_path(&self, path: Option<&str>, limit: usize) -> Result<Vec<Commit>, GitError> {
        let limit_arg = format!("-{limit}");
        let mut args = vec!["log"];
        if limit > 0 {
            args.push(&limit_arg);
        }
        args.extend([
            "--date=iso-strict",
            "--format=%H%x1f%an%x1f%ae%x1f%aI%x1f%s%x1e",
        ]);
        if let Some(path) = path.filter(|path| !path.is_empty()) {
            validate_paths(&[path.to_owned()])?;
            args.extend(["--", path]);
        }
        let out = self.command(&args)?;
        let text = String::from_utf8(out.stdout).map_err(|e| GitError::Parse(e.to_string()))?;
        text.split('\x1e')
            .filter(|s| !s.trim().is_empty())
            .map(|record| {
                // `git log` separates records with a newline after %x1e.
                let f: Vec<_> = record.trim_matches('\n').split('\x1f').collect();
                if f.len() != 5 {
                    return Err(GitError::Parse(record.to_owned()));
                }
                Ok(Commit {
                    hash: f[0].into(),
                    // Go's `formatAuthor`: "Name <email>", or whichever is set.
                    author: match (f[1], f[2]) {
                        (name, "") => name.to_owned(),
                        ("", email) => email.to_owned(),
                        (name, email) => format!("{name} <{email}>"),
                    },
                    date: f[3].into(),
                    message: f[4].into(),
                })
            })
            .collect()
    }
    pub fn add_remote(&self, name: &str, url: &str) -> Result<(), GitError> {
        validate_name(name)?;
        self.gate()?;
        self.command(&["remote", "add", name, url]).map(|_| ())
    }
    pub fn remote_url(&self, name: &str) -> Result<Option<String>, GitError> {
        validate_name(name)?;
        let out = self.command(&["remote", "get-url", name]);
        match out {
            Ok(o) => Ok(Some(String::from_utf8_lossy(&o.stdout).trim().to_owned())),
            Err(GitError::Command { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn push(&self, name: &str) -> PushResult {
        self.transfer(name, true)
    }
    pub fn pull(&self, name: &str) -> PullResult {
        let remote_url = self.remote_url(name).ok().flatten();
        if remote_url.is_none() {
            return PullResult {
                skipped: true,
                ..Default::default()
            };
        }
        // A pull rewrites the working tree: D1 backup first for an unmarked vault.
        if let Err(error) = self.gate() {
            return PullResult {
                remote_url,
                error: Some(error.to_string()),
                ..Default::default()
            };
        }
        let Some(branch) = self.branch_name() else {
            return PullResult {
                remote_url,
                error: Some("pull failed: not currently on a branch".to_owned()),
                ..Default::default()
            };
        };
        let source = self.pull_source(name, &branch);
        let suffix = source
            .strip_prefix("refs/heads/")
            .expect("pull source is a branch ref");
        let tracking = format!("refs/remotes/{name}/{suffix}");
        let refspec = format!("+{source}:{tracking}");
        // Fetch exactly the branch we intend to merge. An explicit source
        // refuses a missing remote branch instead of merging a stale ref.
        let fetched = self
            .command(&["fetch", "--no-recurse-submodules", "--", name, &refspec])
            .and_then(|_| {
                self.command(&["rev-parse", "--verify", &format!("{tracking}^{{commit}}")])
            })
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());
        let incoming = match fetched {
            Ok(commit) => commit,
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(classify_pull_error(&error)),
                    ..Default::default()
                };
            }
        };
        // The only transport ran outside this lock. Scan and merge the same
        // pinned commit under it, against the local state we will mutate.
        let _lock = match self.worktree_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(error),
                    ..Default::default()
                };
            }
        };
        if self.branch_name().as_deref() != Some(branch.as_str()) {
            return PullResult {
                remote_url,
                error: Some("pull failed: current branch changed during fetch".to_owned()),
                ..Default::default()
            };
        }
        match self.incoming_refusal(&incoming) {
            Ok(None) => {}
            result => {
                return PullResult {
                    remote_url,
                    error: match result {
                        Ok(refusal) => refusal,
                        Err(error) => Some(classify_pull_error(&error)),
                    },
                    ..Default::default()
                };
            }
        }
        let before = self.head().ok();
        let had_merge_state = self.merge_state_exists();
        let snapshots = match self.snapshot_dirty_candidates() {
            Ok(snapshots) => snapshots,
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(format!("cannot snapshot local files before pull: {error}")),
                    ..Default::default()
                };
            }
        };
        let mut args = vec!["-c", "submodule.recurse=false", "merge", "--no-edit"];
        match self.config_string("pull.ff").as_deref() {
            Some("true") => args.push("--ff"),
            Some("false") => args.push("--no-ff"),
            Some("only") => args.push("--ff-only"),
            _ => {}
        }
        args.extend(["--", &incoming]);
        match self.command(&args) {
            Ok(out) => PullResult {
                success: true,
                updated: before != self.head().ok()
                    || String::from_utf8_lossy(&out.stdout).contains("files changed")
                    || String::from_utf8_lossy(&out.stderr).contains("files changed"),
                remote_url,
                ..Default::default()
            },
            Err(err) if is_up_to_date_error(&err) => PullResult {
                success: true,
                remote_url,
                ..Default::default()
            },
            Err(e) => {
                // `git pull --no-rebase` may leave conflict markers and an
                // in-progress merge behind. go-git returns the pull error
                // without rewriting the local tip, so abort the failed merge
                // before exposing the result to callers. Never abort a merge
                // that was already in progress when this invocation started:
                // that state belongs to the caller and may contain staged
                // conflict resolutions.
                let merge_aborted = if !had_merge_state && self.merge_state_exists() {
                    self.command(&["merge", "--abort"]).is_ok() && !self.merge_state_exists()
                } else {
                    true
                };
                let message = e.to_string();
                let should_resolve =
                    !is_offline_transport_error(&message) && !contains_auth_marker(&message);
                if merge_aborted && !had_merge_state && should_resolve {
                    let _ =
                        self.preserve_divergent_conflicts(&incoming, before.as_deref(), &snapshots);
                }
                PullResult {
                    remote_url,
                    error: Some(classify_pull_error(&e)),
                    ..Default::default()
                }
            }
        }
    }

    fn branch_name(&self) -> Option<String> {
        let output = self.command(&["symbolic-ref", "--short", "HEAD"]).ok()?;
        let branch = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!branch.is_empty()).then_some(branch)
    }

    fn pull_source(&self, remote: &str, branch: &str) -> String {
        if self
            .config_string(&format!("branch.{branch}.remote"))
            .as_deref()
            == Some(remote)
            && let Some(source) = self.config_string(&format!("branch.{branch}.merge"))
            && source.starts_with("refs/heads/")
        {
            return source;
        }
        format!("refs/heads/{branch}")
    }

    /// The refusal for an incoming change that would write a secret into the
    /// worktree (§5.9.1: "pulls of secret-bearing or token changes ... are
    /// quarantined"; addendum r9.1 A4: the local secret is kept and never
    /// written into the tree root).
    ///
    /// The caller has fetched, so `remote_branch` is current. An unborn HEAD has
    /// no local commit to diff against, and a fresh `symvault init` is exactly
    /// that state: the whole remote tree is incoming, so the scan reads the
    /// branch's own tree instead of skipping the check (review S15-I1). A
    /// `config.yaml` without a plaintext value is not refused — references are
    /// not secrets — and a document that cannot be parsed counts as
    /// secret-bearing.
    fn incoming_refusal(&self, remote_branch: &str) -> Result<Option<String>, GitError> {
        // An empty (or never-fetched) remote has no branch to compare against:
        // there is nothing to materialise, so there is nothing to refuse.
        if self
            .command(&["rev-parse", "--verify", "--quiet", remote_branch])
            .is_err()
        {
            return Ok(None);
        }
        // Three-dot: the paths the *remote* side changed since the merge base.
        // A local-only change is not something a pull materialises, and a
        // two-dot diff would report the local token store as an incoming one.
        // With an unborn HEAD every path of the remote tree arrives.
        let incoming: Vec<String> = if self.head().is_ok() {
            let spec = format!("HEAD...{remote_branch}");
            let output = self.command(&["diff", "--name-only", "-z", &spec])?;
            paths_from_z(&output.stdout)
        } else {
            let output = self.command(&["ls-tree", "-r", "--name-only", "-z", remote_branch])?;
            paths_from_z(&output.stdout)
        };
        for path in incoming {
            let Some(class) = gitpolicy::deny_class(&path) else {
                continue;
            };
            // A path the remote removes materialises nothing: the local file
            // stays as it is and no secret can arrive.
            if !self.exists_at(remote_branch, &path) {
                continue;
            }
            let secret_config =
                class == DenyClass::Config && self.config_at_is_secret(remote_branch, &path);
            if gitpolicy::refuses_incoming_change(&path, secret_config) {
                return Ok(Some(format!(
                    "pull blocked: {path} would be written into the vault and is a deny-list path; \
                     the local copy was kept, nothing was written"
                )));
            }
        }
        Ok(None)
    }

    /// Whether `revision:path` names an object.
    fn exists_at(&self, revision: &str, path: &str) -> bool {
        self.command(&["cat-file", "-e", &format!("{revision}:{path}")])
            .is_ok()
    }

    /// Whether the config document at `revision:path` holds a plaintext secret.
    /// An unreadable or unparsable document counts as secret-bearing.
    fn config_at_is_secret(&self, revision: &str, path: &str) -> bool {
        match self.file_at_ref(revision, path) {
            Ok(bytes) => gitpolicy::secret_bearing_config_keys(&bytes)
                .map(|keys| !keys.is_empty())
                .unwrap_or(true),
            Err(_) => true,
        }
    }

    fn snapshot_dirty_candidates(&self) -> Result<BTreeMap<String, Option<Vec<u8>>>, GitError> {
        // Status is metadata-only: ordinary pulls inspect encrypted contents
        // only for dirty tracked candidates, rather than scanning the vault.
        let status = self.force_status()?;
        let mut snapshots = BTreeMap::new();
        for entry in status
            .into_iter()
            .filter(|entry| entry.index != '?' && (entry.index != ' ' || entry.worktree != ' '))
        {
            if !is_conflict_candidate(&entry.path) {
                continue;
            }
            reject_symlinked_ancestors(&self.root, &entry.path)?;
            // Keep a tombstone for a tracked deletion.  It prevents the
            // pre-pull HEAD fallback from resurrecting a locally removed
            // candidate during divergent conflict preservation.
            let data = crate::safeio::read(&self.root.join(&entry.path))
                .map_err(|error| GitError::Parse(error.to_string()))?;
            snapshots.insert(entry.path, data);
        }
        Ok(snapshots)
    }

    fn preserve_divergent_conflicts(
        &self,
        remote_branch: &str,
        before: Option<&str>,
        snapshots: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Result<(), GitError> {
        let Some(before) = before else {
            return Ok(());
        };
        let output = self.command(&["merge-base", before, remote_branch])?;
        let ancestor = String::from_utf8(output.stdout)
            .map_err(|error| GitError::Parse(error.to_string()))?
            .trim()
            .to_owned();
        if ancestor.is_empty() {
            return Ok(());
        }
        let device = self.device_identity();
        for path in self.changed_paths(&ancestor, remote_branch)? {
            if !is_conflict_candidate(&path) {
                continue;
            }
            let clean_local;
            let local: &[u8] = match snapshots.get(&path) {
                Some(Some(local)) => local,
                Some(None) => continue,
                None => {
                    let Ok(data) = self.file_at_ref(before, &path) else {
                        continue;
                    };
                    // Keep this clean committed snapshot scoped to the
                    // remote-touched path; the common case remains lazy.
                    clean_local = data;
                    &clean_local
                }
            };
            if self
                .file_at_ref(&ancestor, &path)
                .is_ok_and(|base| base.as_slice() == local)
            {
                continue;
            }
            let conflict = conflict_copy_path(&path, &device);
            write_conflict_copy(&self.root, &conflict, local)?;
        }
        Ok(())
    }

    /// Fetches and hard-resets the worktree to the remote branch.
    ///
    /// Files changed locally and by the remote are captured as conflict copies
    /// before resetting, matching Go's `sync --force` data-preservation path.
    pub fn force_pull(&self, name: &str) -> PullResult {
        let remote_url = self.remote_url(name).ok().flatten();
        if remote_url.is_none() {
            return PullResult {
                skipped: true,
                ..Default::default()
            };
        }
        // A forced pull resets the working tree: D1 backup first.
        if let Err(error) = self.gate() {
            return PullResult {
                remote_url,
                error: Some(error.to_string()),
                ..Default::default()
            };
        }
        let before = self.head().ok();
        let status = match self.force_status() {
            Ok(status) => status,
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(format!(
                        "cannot inspect worktree before force pull: {error}"
                    )),
                    ..Default::default()
                };
            }
        };

        if let Err(error) = self.command(&["fetch", name]) {
            return PullResult {
                remote_url,
                error: Some(classify_pull_error(&error)),
                ..Default::default()
            };
        }
        let branch = match self.command(&["symbolic-ref", "--short", "HEAD"]) {
            Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(format!("could not resolve local branch: {error}")),
                    ..Default::default()
                };
            }
        };
        if branch.is_empty() {
            return PullResult {
                remote_url,
                error: Some("could not resolve local branch".to_owned()),
                ..Default::default()
            };
        }
        let remote_branch = format!("{name}/{branch}");
        // The same pre-materialisation scan as `pull`: a force reset must not
        // write a secret-bearing config or a token change into the worktree.
        // It runs for an unborn HEAD too — the fresh-vault restore of a legacy
        // remote is the case it exists for (review S15-I1).
        match self.incoming_refusal(&remote_branch) {
            Ok(None) => {}
            Ok(Some(refusal)) => {
                return PullResult {
                    remote_url,
                    error: Some(refusal),
                    ..Default::default()
                };
            }
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(classify_pull_error(&error)),
                    ..Default::default()
                };
            }
        }
        // Everything below rewrites the working tree (conflict copies, the
        // reset, the config preservation), so it runs under the vault lock the
        // entry writers take; the fetch and the scan above ran without it.
        let _lock = match self.worktree_lock() {
            Ok(lock) => lock,
            Err(error) => {
                return PullResult {
                    remote_url,
                    error: Some(error),
                    ..Default::default()
                };
            }
        };
        let mut paths = BTreeSet::new();
        paths.extend(
            status
                .into_iter()
                // go-git skips untracked and staged-only paths when
                // collecting force-reset backups. Remote tree differences
                // below cover tracked files changed by the incoming reset.
                .filter(|entry| {
                    entry.index == ' ' && entry.worktree != ' ' && entry.worktree != '?'
                })
                .map(|entry| entry.path),
        );
        if before.is_some() {
            match self.changed_paths("HEAD", &remote_branch) {
                Ok(changed) => paths.extend(changed),
                Err(error) => {
                    return PullResult {
                        remote_url,
                        error: Some(format!("cannot inspect force-pull changes: {error}")),
                        ..Default::default()
                    };
                }
            }
        }
        // `config.yaml` is never committed by a Rust vault, so no index entry
        // describes the local document and none of the sets above can hold it:
        // an incoming tree that carries one would replace the vault's own
        // configuration during the reset without a copy. Preserve it first
        // (§5.9.1, addendum A4: a local secret is never overwritten and the
        // copy lives in `.quarantine/`). An identical document is skipped by
        // the comparison below, and a drift copy that already exists is
        // reported rather than replaced.
        if self.exists_at(&remote_branch, "config.yaml") && self.root.join("config.yaml").is_file()
        {
            paths.insert("config.yaml".to_owned());
        }
        let device = self.device_identity();
        let mut backups = Vec::new();
        for path in paths {
            if !is_conflict_candidate(&path) {
                continue;
            }
            if let Err(error) = reject_symlinked_ancestors(&self.root, &path) {
                return PullResult {
                    remote_url,
                    error: Some(format!(
                        "cannot read local force-pull change {path}: {error}"
                    )),
                    ..Default::default()
                };
            }
            let full_path = self.root.join(&path);
            let data = match crate::safeio::read(&full_path) {
                Ok(Some(data)) => data,
                Ok(None) => continue,
                Err(error) => {
                    return PullResult {
                        remote_url,
                        error: Some(format!(
                            "cannot read local force-pull change {path}: {error}"
                        )),
                        ..Default::default()
                    };
                }
            };
            if self
                .file_at_ref(&remote_branch, &path)
                .is_ok_and(|remote| remote == data)
            {
                continue;
            }
            backups.push((path, data));
        }
        // Persist each snapshot before the destructive reset. A reset failure
        // or process interruption must not discard the only copy of local
        // encrypted data.
        for (path, data) in &backups {
            let conflict = conflict_copy_path(path, &device);
            // A remote commit containing the generated conflict path would
            // overwrite a pre-reset snapshot during reset --hard. Refuse
            // that ambiguous collision instead of silently losing data.
            let collision = match self.conflict_path_collision(&remote_branch, &conflict) {
                Ok(collision) => collision,
                Err(error) => {
                    return PullResult {
                        remote_url,
                        error: Some(format!("cannot inspect remote conflict path: {error}")),
                        ..Default::default()
                    };
                }
            };
            if collision {
                return PullResult {
                    remote_url,
                    error: Some(format!(
                        "cannot preserve local changes: remote already tracks {conflict}"
                    )),
                    ..Default::default()
                };
            }
            if let Err(error) = write_conflict_copy(&self.root, &conflict, data) {
                return PullResult {
                    remote_url,
                    error: Some(format!(
                        "could not preserve local changes before force reset: {error}"
                    )),
                    ..Default::default()
                };
            }
        }
        if let Err(error) = self.command(&["reset", "--hard", &remote_branch]) {
            return PullResult {
                remote_url,
                error: Some(format!("force reset failed: {error}")),
                ..Default::default()
            };
        }
        PullResult {
            success: true,
            updated: before != self.head().ok(),
            remote_url,
            ..Default::default()
        }
    }

    // A remote file or symlink replacing any parent would remove the backup
    // subtree during reset, even when the exact conflict path is absent.
    fn conflict_path_collision(&self, revision: &str, path: &str) -> Result<bool, GitError> {
        for (depth, ancestor) in Path::new(path).ancestors().enumerate() {
            let ancestor = ancestor
                .to_str()
                .ok_or_else(|| GitError::Parse("invalid conflict path".into()))?;
            if ancestor.is_empty() {
                break;
            }
            let output = self.command(&[
                "--literal-pathspecs",
                "ls-tree",
                "-z",
                revision,
                "--",
                ancestor,
            ])?;
            if !output.stdout.is_empty() && (depth == 0 || !output.stdout.starts_with(b"040000 ")) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn changed_paths(&self, left: &str, right: &str) -> Result<Vec<String>, GitError> {
        let output = self.command(&["diff", "--name-only", "-z", left, right])?;
        output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .map(|path| {
                String::from_utf8(path.to_vec()).map_err(|error| GitError::Parse(error.to_string()))
            })
            .collect()
    }

    fn force_status(&self) -> Result<Vec<GitStatus>, GitError> {
        let output = self.command(&["status", "--porcelain=v1", "-z", "--untracked-files=all"])?;
        let mut status = Vec::new();
        let mut skip_rename_source = false;
        for record in output.stdout.split(|byte| *byte == 0) {
            if record.is_empty() {
                continue;
            }
            if skip_rename_source {
                skip_rename_source = false;
                continue;
            }
            if record.len() < 3 {
                return Err(GitError::Parse(
                    "short NUL-delimited status record".to_owned(),
                ));
            }
            let index = record[0] as char;
            let worktree = record[1] as char;
            let path = String::from_utf8(record[3..].to_vec())
                .map_err(|error| GitError::Parse(error.to_string()))?;
            if matches!(index, 'R' | 'C') {
                skip_rename_source = true;
            }
            status.push(GitStatus {
                path,
                index,
                worktree,
            });
        }
        Ok(status)
    }

    fn file_at_ref(&self, revision: &str, path: &str) -> Result<Vec<u8>, GitError> {
        let spec = format!("{revision}:{path}");
        Ok(self.command(&["show", &spec])?.stdout)
    }

    fn device_identity(&self) -> String {
        let path = self.root.join(".device-id");
        if let Ok(Some(contents)) = crate::safeio::read(&path)
            && let Ok(contents) = String::from_utf8(contents)
        {
            let identity = normalize_device_name(&contents);
            if identity != "unknown" {
                return identity;
            }
        }
        let hostname = std::env::var_os("HOSTNAME")
            .or_else(|| std::env::var_os("COMPUTERNAME"))
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        let identity = normalize_device_name(&hostname);
        let identity = if identity.is_empty() {
            "unknown".to_owned()
        } else {
            identity
        };
        let _ = crate::safeio::write_atomic(&path, identity.as_bytes());
        identity
    }

    /// Records a successful sync in the repository's private git metadata.
    pub fn record_last_sync(&self) -> Result<(), GitError> {
        let timestamp = time::OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .map_err(|error| GitError::Parse(error.to_string()))?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|error| GitError::Parse(error.to_string()))?;
        fs::write(self.git_dir().join("symvault-last-sync"), timestamp)?;
        Ok(())
    }

    fn git_dir(&self) -> PathBuf {
        let git_path = self.root.join(".git");
        match fs::symlink_metadata(&git_path) {
            Ok(metadata) if metadata.is_dir() => git_path,
            Ok(_) => match fs::read_to_string(&git_path) {
                Ok(contents) => contents
                    .strip_prefix("gitdir:")
                    .map(str::trim)
                    .map(PathBuf::from)
                    .map(|path| {
                        if path.is_absolute() {
                            path
                        } else {
                            self.root.join(path)
                        }
                    })
                    .unwrap_or(git_path),
                Err(_) => git_path,
            },
            Err(_) => git_path,
        }
    }

    fn merge_state_exists(&self) -> bool {
        self.git_dir().join("MERGE_HEAD").exists()
    }
    fn transfer(&self, name: &str, push: bool) -> PushResult {
        let remote_url = self.remote_url(name).ok().flatten();
        if remote_url.is_none() {
            return PushResult {
                skipped: true,
                error: Some(format!("no '{name}' remote configured")),
                ..Default::default()
            };
        }
        if push {
            if let Err(error) = self.gate() {
                return PushResult {
                    remote_url,
                    error: Some(error.to_string()),
                    ..Default::default()
                };
            }
            // The pre-push scan (design §5.9.1) runs before the transport: a
            // staged or outgoing deny-list path, a secret-bearing `config.yaml`
            // value and a remote URL with userinfo all block the push.
            match self.pre_push_refusal(name) {
                Ok(None) => {}
                Ok(Some(refusal)) => {
                    return PushResult {
                        remote_url,
                        error: Some(refusal),
                        ..Default::default()
                    };
                }
                Err(error) => {
                    return PushResult {
                        remote_url,
                        error: Some(format!(
                            "push blocked: cannot inspect the push scope: {error}"
                        )),
                        ..Default::default()
                    };
                }
            }
        }
        let args = if push {
            vec!["push", "--set-upstream", name, "HEAD"]
        } else {
            vec!["fetch", name]
        };
        match self.command(&args) {
            Ok(out) => PushResult {
                success: true,
                skipped: is_up_to_date_output(&out),
                remote_url,
                ..Default::default()
            },
            Err(e) => PushResult {
                remote_url,
                error: Some(classify_push_error(&e)),
                ..Default::default()
            },
        }
    }
    fn head(&self) -> Result<String, GitError> {
        Ok(
            String::from_utf8(self.command(&["rev-parse", "HEAD"])?.stdout)
                .map_err(|e| GitError::Parse(e.to_string()))?
                .trim()
                .to_owned(),
        )
    }
    fn command(&self, args: &[&str]) -> Result<Output, GitError> {
        let out = run_process_with_timeout("git", args, Some(&self.root), GIT_COMMAND_TIMEOUT)?;
        if out.status.success() {
            Ok(out)
        } else {
            Err(GitError::Command {
                status: out.status.to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            })
        }
    }
}

fn is_conflict_candidate(path: &str) -> bool {
    (path == "config.yaml" || path.ends_with(".age"))
        && path != "identity.age"
        && !path.contains(".conflict-")
        && !is_protected_runtime_path(path)
}

fn reject_symlinked_ancestors(root: &Path, relative_path: &str) -> Result<(), GitError> {
    let components: Vec<_> = Path::new(relative_path).components().collect();
    if components.iter().any(|component| {
        !matches!(
            component,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    }) {
        return Err(GitError::Parse(format!(
            "unsafe relative conflict path: {relative_path}"
        )));
    }

    let mut ancestor_path = root.to_path_buf();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        if let std::path::Component::Normal(component) = component {
            ancestor_path.push(*component);
        }
        match fs::symlink_metadata(&ancestor_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(GitError::Parse(format!(
                    "refusing symlinked conflict path ancestor: {}",
                    ancestor_path.display()
                )));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(GitError::Parse(format!(
                    "refusing non-directory conflict path ancestor: {}",
                    ancestor_path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(GitError::Io(error)),
        }
    }
    Ok(())
}

fn is_protected_runtime_path(path: &str) -> bool {
    let path = path.replace('\\', "/");
    [
        ".device-id",
        "mcp-token",
        "mcp-tokens.json",
        ".runtime-port",
    ]
    .iter()
    .any(|protected| path == *protected || path.starts_with(&format!("{protected}.")))
}

/// The vault-relative path a preserved local copy is written to.
///
/// Addendum r9.1 A4: conflict copies live in `<vault>/.quarantine/` (0700,
/// files 0600), never in the tree root, so they are outside the commit
/// allow-list, outside the backup members and harmless to `git status` in the
/// tree itself.
fn conflict_copy_path(path: &str, device: &str) -> String {
    let path = Path::new(path);
    let extension = path
        .extension()
        .map(|extension| format!(".{}", extension.to_string_lossy()))
        .unwrap_or_default();
    let path_string = path.to_string_lossy();
    let base = path_string
        .strip_suffix(&extension)
        .unwrap_or(path_string.as_ref());
    gitpolicy::quarantine_relative(&format!("{base}.conflict-{device}{extension}"))
}

fn write_conflict_copy(root: &Path, relative_path: &str, data: &[u8]) -> Result<(), GitError> {
    reject_symlinked_ancestors(root, relative_path)?;
    let destination = root.join(relative_path);
    if let Some(parent) = destination.parent() {
        // `.quarantine/` and any entry subdirectory: 0700, owner only.
        crate::safeio::create_dir_all(parent)
            .map_err(|error| GitError::Parse(format!("{}: {error}", parent.display())))?;
    }
    match crate::safeio::read(&destination) {
        Ok(Some(existing)) if existing == data => return Ok(()),
        Ok(Some(_)) => {
            return Err(GitError::Parse(format!(
                "conflict copy already exists with different content: {}",
                destination.display()
            )));
        }
        Ok(None) => {}
        Err(error) => {
            return Err(GitError::Parse(format!(
                "{}: {error}",
                destination.display()
            )));
        }
    }
    crate::safeio::write_atomic(&destination, data)
        .map_err(|error| GitError::Parse(format!("{}: {error}", destination.display())))
}

/// Splits `git ... -z` output into path strings.
fn paths_from_z(stdout: &[u8]) -> Vec<String> {
    stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .collect()
}

/// Whether a `--format=%H` token is a commit id (SHA-1 or SHA-256 length).
fn is_commit_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn normalize_device_name(value: &str) -> String {
    let mut value = value.trim().to_ascii_lowercase();
    while value.ends_with('.') {
        value.pop();
    }
    for suffix in [".local", ".home", ".lan", ".internal", ".home.arpa"] {
        if let Some(stripped) = value.strip_suffix(suffix) {
            value = stripped.to_owned();
            break;
        }
    }
    if value.is_empty()
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        // The persisted value is untrusted input and is embedded into a path.
        return "unknown".to_owned();
    }
    value
}

fn is_up_to_date_output(output: &Output) -> bool {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    stdout.contains("Everything up-to-date")
        || stdout.contains("Already up to date")
        || stderr.contains("Everything up-to-date")
        || stderr.contains("Already up to date")
}

fn is_up_to_date_error(error: &GitError) -> bool {
    match error {
        GitError::Command { stderr, .. } => {
            stderr.contains("Everything up-to-date") || stderr.contains("Already up to date")
        }
        _ => false,
    }
}

fn classify_push_error(error: &GitError) -> String {
    let message = error.to_string();
    if message.contains("known_hosts")
        || message.contains("known hosts")
        || message.contains("SSH_KNOWN_HOSTS")
    {
        return PushError::with_cause(
            "SSH configuration error - please check known_hosts or SSH_KNOWN_HOSTS",
            message,
        )
        .to_string();
    }
    if contains_auth_marker(&message) {
        return PushError::with_cause(
            "authentication failed - please check your credentials",
            message,
        )
        .to_string();
    }
    if is_offline_transport_error(&message) {
        return PushError::with_cause(NETWORK_MESSAGE, message).to_string();
    }
    PushError::with_cause("push failed", message).to_string()
}

fn classify_pull_error(error: &GitError) -> String {
    let message = error.to_string();
    if is_offline_transport_error(&message) {
        return PushError::with_cause(NETWORK_MESSAGE, message).to_string();
    }
    if contains_auth_marker(&message) {
        return PushError::with_cause(
            "authentication failed - please check your credentials",
            message,
        )
        .to_string();
    }
    PushError::with_cause("pull failed", message).to_string()
}

fn contains_auth_marker(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    lowered.contains("authentication")
        || lowered.contains("credentials")
        || lowered.contains("error: 401")
        || lowered.contains("error: 403")
        || lowered.contains("could not read username")
        || lowered.contains("terminal prompts disabled")
}

fn is_offline_transport_error(message: &str) -> bool {
    if is_offline_error(message) {
        return true;
    }
    let lowered = message.to_ascii_lowercase();
    lowered.contains("couldn't connect") || lowered.contains("unable to access")
}

/// Pins a spawned `git` to the C locale (#1555).
///
/// Git and libcurl localize their errors (`Schwerwiegend: konnte nicht auf ...
/// zugreifen`), and `classify_pull_error`/`classify_push_error` match English
/// text, so a German or French session would stop recognising an unreachable
/// remote as offline. `LC_ALL=C` overrides every `LC_*`/`LANG` value, and
/// `LANGUAGE` is cleared because GNU gettext consults it ahead of the locale
/// name for any non-C locale. Every git call goes through this runner: commit
/// messages, porcelain output and object data do not depend on the locale, so
/// the only visible effect is that diagnostic text is English.
fn pin_stable_locale(command: &mut Command) {
    command.env("LC_ALL", "C").env_remove("LANGUAGE");
}

fn run_process_with_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<Output, GitError> {
    run_process_with_timeout_and_input(program, args, cwd, timeout, None)
}

fn run_process_with_timeout_and_input(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
    pairing_input: Option<Stdio>,
) -> Result<Output, GitError> {
    let (stdout_path, stdout_file) = temporary_output_file("stdout")?;
    let (stderr_path, stderr_file) = match temporary_output_file("stderr") {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_file(&stdout_path);
            return Err(GitError::Io(error));
        }
    };

    let mut command = Command::new(program);
    command.env_clear();
    // Preserve access to user configuration, configured credential helpers,
    // and an SSH agent, not caller-provided credentials or Git overrides.
    for name in [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "XDG_CONFIG_HOME",
        "LANG",
        "TMPDIR",
        "SSH_AUTH_SOCK",
        "LC_CTYPE",
        "LC_NUMERIC",
        "LC_TIME",
        "LC_COLLATE",
        "LC_MONETARY",
        "LC_MESSAGES",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    for name in ["SystemRoot", "WINDIR", "USERPROFILE", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    pin_stable_locale(&mut command);
    if let Some(input) = pairing_input {
        command.stdin(input);
    }
    command
        .args(args)
        // Never leave a vault operation waiting for an interactive password.
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Give the command its own process group so a timed-out git process
        // cannot leave an SSH/helper descendant running after its pipes close.
        command.process_group(0);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = fs::remove_file(&stdout_path);
            let _ = fs::remove_file(&stderr_path);
            return Err(spawn_error(program, cwd, error));
        }
    };
    let deadline = Instant::now() + timeout;
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) if Instant::now() >= deadline => break true,
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&stdout_path);
                let _ = fs::remove_file(&stderr_path);
                return Err(GitError::Io(error));
            }
        }
    };

    if timed_out {
        terminate_process_group(&mut child);
        let _ = child.wait();
        let _ = fs::remove_file(&stdout_path);
        let _ = fs::remove_file(&stderr_path);
        let operation = args.first().copied().unwrap_or("command").to_owned();
        return Err(GitError::Timeout { operation, timeout });
    }

    let status = child.wait()?;
    let stdout = read_and_remove(&stdout_path)?;
    let stderr = read_and_remove(&stderr_path)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn temporary_output_file(label: &str) -> Result<(PathBuf, std::fs::File), io::Error> {
    // Do not recycle names while another command still holds a deleted file.
    static NEXT_OUTPUT_ID: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..100 {
        let path = base.join(format!(
            "symvault-git-{}-{}-{label}.out",
            std::process::id(),
            NEXT_OUTPUT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                report_process_io_error("allocate output", &error);
                return Err(error);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique git command output file",
    ))
}

// Only fixed operation labels and error codes, never arguments, paths or output.
// Diagnostics must leave the original error and cleanup behavior unchanged.
fn report_process_io_error(operation: &str, error: &io::Error) {
    let _ = writeln!(
        io::stderr().lock(),
        "Git process {operation} failed: kind={:?}, os={:?}",
        error.kind(),
        error.raw_os_error()
    );
}

fn read_and_remove(path: &Path) -> Result<Vec<u8>, io::Error> {
    let mut file = std::fs::File::open(path)
        .inspect_err(|error| report_process_io_error("open output", error))?;
    let mut bytes = Vec::new();
    let result = file
        .read_to_end(&mut bytes)
        .inspect_err(|error| report_process_io_error("read output", error));
    let remove_result =
        fs::remove_file(path).inspect_err(|error| report_process_io_error("remove output", error));
    result?;
    remove_result?;
    Ok(bytes)
}

#[cfg(unix)]
fn terminate_process_group(child: &mut std::process::Child) {
    let group = format!("-{}", child.id());
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &group])
        .output();
    let _ = child.kill();
}

fn validate_name(name: &str) -> Result<(), GitError> {
    if name.is_empty()
        || name
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        Err(GitError::Parse(format!("invalid remote name: {name}")))
    } else {
        Ok(())
    }
}
fn validate_paths(paths: &[String]) -> Result<(), GitError> {
    for p in paths {
        let path = Path::new(p);
        if path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(GitError::InvalidPath(path.to_path_buf()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_runner_pins_a_stable_c_locale() {
        let mut command = Command::new("git");
        command
            .env("LC_ALL", "de_DE.UTF-8")
            .env("LANGUAGE", "de")
            .env("LANG", "de_DE.UTF-8");
        pin_stable_locale(&mut command);
        let envs: std::collections::BTreeMap<_, _> = command
            .get_envs()
            .map(|(key, value)| (key.to_owned(), value.map(|v| v.to_owned())))
            .collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new("LC_ALL")),
            Some(&Some("C".into()))
        );
        // `None` is an explicit removal; the key must not be inherited.
        assert_eq!(envs.get(std::ffi::OsStr::new("LANGUAGE")), Some(&None));
    }

    #[cfg(unix)]
    #[test]
    fn process_runner_hands_children_the_c_locale() {
        let output = run_process_with_timeout(
            "sh",
            &["-c", "printf '%s|%s' \"$LC_ALL\" \"${LANGUAGE-unset}\""],
            None,
            Duration::from_secs(10),
        )
        .expect("run sh through the git runner");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "C|unset");
    }

    #[test]
    fn temporary_output_names_are_not_reused_while_deleted_handles_are_open() {
        let label = "delete-pending-regression";
        let (first_path, first_file) = temporary_output_file(label).unwrap();
        fs::remove_file(&first_path).unwrap();
        let second = temporary_output_file(label);
        drop(first_file);
        let (second_path, second_file) = second.expect("allocate a fresh output name");
        let distinct = first_path != second_path;
        drop(second_file);
        fs::remove_file(second_path).unwrap();
        assert!(
            distinct,
            "allocator reused a deleted but still-open output name"
        );
    }

    #[test]
    fn init_directory_diagnostic_preserves_original_error() {
        let root = tempfile::tempdir().unwrap();
        let blocker = root.path().join("private-path-marker");
        fs::write(&blocker, b"not a directory").unwrap();
        let target = blocker.join("repository");
        let expected = fs::create_dir_all(&target).unwrap_err();
        let GitError::Io(actual) = GitRepository::init(&target).unwrap_err() else {
            panic!("init must retain the original I/O error");
        };
        assert_eq!(actual.kind(), expected.kind());
        assert_eq!(actual.raw_os_error(), expected.raw_os_error());
        assert_eq!(actual.to_string(), expected.to_string());
        assert_eq!(fs::read(&blocker).unwrap(), b"not a directory");
    }

    #[test]
    fn output_diagnostics_preserve_missing_file_error() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("missing.out");
        let expected = fs::File::open(&path).unwrap_err();
        let actual = read_and_remove(&path).unwrap_err();
        assert_eq!(actual.kind(), io::ErrorKind::NotFound);
        assert_eq!(actual.kind(), expected.kind());
        assert_eq!(actual.raw_os_error(), expected.raw_os_error());
        assert_eq!(actual.to_string(), expected.to_string());
        assert!(!path.exists());
    }

    /// git is a hard runtime dependency: a missing executable must surface a
    /// clear, actionable message instead of a bare `NotFound` I/O error.
    #[test]
    fn missing_git_executable_reports_clear_error() {
        let empty = tempfile::tempdir().unwrap();
        let cwd = tempfile::tempdir().unwrap();
        // A genuine spawn failure: `git` is not resolvable on an empty PATH.
        let spawn_failure = Command::new("git")
            .env("PATH", empty.path())
            .current_dir(cwd.path())
            .spawn()
            .unwrap_err();
        assert_eq!(spawn_failure.kind(), io::ErrorKind::NotFound);
        let mapped = spawn_error("git", Some(cwd.path()), spawn_failure);
        assert!(matches!(mapped, GitError::GitNotFound), "{mapped:?}");
        assert_eq!(
            mapped.to_string(),
            "git is required but was not found in PATH; install git and retry"
        );
    }

    #[test]
    fn missing_working_directory_is_not_reported_as_missing_git() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("absent");
        let error = io::Error::from(io::ErrorKind::NotFound);
        assert!(matches!(
            spawn_error("git", Some(&missing), error),
            GitError::Io(_)
        ));
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(matches!(
            spawn_error("git", Some(parent.path()), error),
            GitError::Io(_)
        ));
    }

    fn command_error(stderr: &str) -> GitError {
        GitError::Command {
            status: "exit status: 1".to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    /// Go commits in-process with its own identity (options, then the vault's
    /// git config, then `Symaira Vault <symvault@example.com>`), so it never
    /// depends on the host having a git identity. Shelling out to git does, so
    /// `commit` must supply the resolved values itself — without this, the
    /// rotate-passphrase differential failed on CI (no git identity there)
    /// while passing on a developer host.
    #[test]
    fn commit_supplies_go_identity_when_the_repository_has_none() {
        let root = tempfile::tempdir().unwrap();
        let repo = GitRepository::init(root.path()).unwrap();
        symvault_store::data_safety::test_support_pre_marked(root.path());
        // An explicitly empty identity stands in for a host without one; the
        // repository-local value wins over any ambient developer identity.
        repo.command(&["config", "user.name", ""]).unwrap();
        repo.command(&["config", "user.email", ""]).unwrap();
        fs::write(root.path().join("config.yaml"), b"base").unwrap();

        repo.commit(CommitOptions {
            message: "rotate".to_owned(),
            ..CommitOptions::default()
        })
        .unwrap()
        .expect("commit created");

        let head = repo.log(1).unwrap();
        assert_eq!(head.len(), 1);
        assert_eq!(head[0].author, "Symaira Vault <symvault@example.com>");
        assert_eq!(commit_email(&repo), "symvault@example.com");
    }

    /// Deleting an entry that was never committed leaves a path git does not
    /// know. The commit skips it and still records the manifest (#1606).
    #[test]
    fn commit_skips_affected_paths_unknown_to_worktree_and_index() {
        let root = tempfile::tempdir().unwrap();
        let repo = GitRepository::init(root.path()).unwrap();
        symvault_store::data_safety::test_support_pre_marked(root.path());
        fs::write(root.path().join("manifest.age"), b"manifest").unwrap();
        let commit = |paths: &[&str]| {
            repo.commit(CommitOptions {
                message: "Delete quarantine/batch/entry".to_owned(),
                affected_paths: paths.iter().map(|path| (*path).to_owned()).collect(),
                ..CommitOptions::default()
            })
            .unwrap()
        };

        assert!(commit(&["entries/quarantine/batch/entry.age", "manifest.age"]).is_some());
        let committed = repo.command(&["show", "--format=", "--name-only", "HEAD"]);
        assert_eq!(
            String::from_utf8_lossy(&committed.unwrap().stdout).trim(),
            "manifest.age"
        );
        // Nothing known is nothing to commit, not "add everything".
        fs::write(root.path().join("untracked.age"), b"other").unwrap();
        assert!(commit(&["entries/quarantine/batch/entry.age"]).is_none());
        assert!(
            repo.command(&["ls-files", "--error-unmatch", "untracked.age"])
                .is_err()
        );
    }

    /// The vault's own git config wins over the defaults, exactly as in Go.
    #[test]
    fn commit_prefers_the_repository_identity_over_go_defaults() {
        let root = tempfile::tempdir().unwrap();
        let repo = GitRepository::init(root.path()).unwrap();
        symvault_store::data_safety::test_support_pre_marked(root.path());
        repo.command(&["config", "user.name", "Vault Owner"])
            .unwrap();
        repo.command(&["config", "user.email", "owner@example.invalid"])
            .unwrap();
        fs::write(root.path().join("config.yaml"), b"base").unwrap();

        repo.commit(CommitOptions {
            message: "rotate".to_owned(),
            ..CommitOptions::default()
        })
        .unwrap()
        .expect("commit created");

        let head = repo.log(1).unwrap();
        assert_eq!(head[0].author, "Vault Owner <owner@example.invalid>");
        assert_eq!(commit_email(&repo), "owner@example.invalid");
    }

    /// The author email of the current HEAD, which the commit must carry for git
    /// to accept the commit at all on a host without an identity.
    fn commit_email(repo: &GitRepository) -> String {
        let out = repo.command(&["log", "-1", "--format=%ae"]).unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn dirty_snapshots_retain_staged_edits_and_deletion_tombstones() {
        let root = tempfile::tempdir().unwrap();
        let repo = GitRepository::init(root.path()).unwrap();
        let config = root.path().join("config.yaml");
        fs::write(&config, b"base").unwrap();
        repo.command(&["add", "config.yaml"]).unwrap();
        repo.command(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "base",
        ])
        .unwrap();
        fs::write(&config, b"staged").unwrap();
        repo.command(&["add", "config.yaml"]).unwrap();
        fs::write(&config, b"working").unwrap();
        assert_eq!(
            repo.snapshot_dirty_candidates().unwrap()["config.yaml"].as_deref(),
            Some(b"working".as_slice())
        );
        fs::remove_file(&config).unwrap();
        assert_eq!(
            repo.snapshot_dirty_candidates().unwrap()["config.yaml"],
            None
        );
    }

    #[test]
    fn push_precedence_matches_the_go_call_site() {
        let mixed = command_error("authentication failed: connection refused");
        let rendered = classify_push_error(&mixed);
        assert!(rendered.contains("authentication failed"));
        assert!(!rendered.contains(NETWORK_MESSAGE));

        let known_hosts = command_error("known_hosts: authentication failed: connection refused");
        assert!(classify_push_error(&known_hosts).contains("SSH configuration error"));
    }

    #[test]
    fn pull_precedence_keeps_connectivity_before_authentication() {
        let mixed = command_error("authentication failed: connection refused");
        let rendered = classify_pull_error(&mixed);
        assert!(rendered.contains(NETWORK_MESSAGE));
        assert!(!rendered.contains("authentication failed - please check"));
    }

    #[test]
    fn force_pull_preserves_unicode_space_file_when_conflict_destination_exists() {
        let local = tempfile::tempdir().expect("local repository");
        let bare = tempfile::tempdir().expect("bare repository");
        let remote = tempfile::tempdir().expect("remote checkout");
        let file_name = "über login\n.age";
        let relative_name = format!("entries/{file_name}");
        let path = local.path().join(&relative_name);
        let remote_path = remote.path().join(&relative_name);
        fs::create_dir_all(path.parent().expect("entries parent")).expect("entries directory");

        let run_git = |root: &Path, args: &[&str]| {
            let output = Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .expect("run git");
            assert!(
                output.status.success(),
                "git {args:?}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        };
        let repo = GitRepository::init(local.path()).expect("init local");
        run_git(local.path(), &["config", "user.name", "Sync Test"]);
        run_git(
            local.path(),
            &["config", "user.email", "sync-test@example.invalid"],
        );
        fs::write(local.path().join("config.yaml"), b"base\n").expect("base config");
        fs::write(&path, b"base-entry\n").expect("base entry");
        run_git(local.path(), &["add", "--all"]);
        run_git(local.path(), &["commit", "--quiet", "-m", "base"]);
        run_git(
            local.path(),
            &[
                "remote",
                "add",
                "origin",
                bare.path().to_str().expect("bare path"),
            ],
        );
        run_git(bare.path(), &["init", "--bare", "--quiet"]);
        run_git(
            local.path(),
            &["push", "--quiet", "--set-upstream", "origin", "HEAD"],
        );

        let clone = Command::new("git")
            .args(["clone", "--quiet", bare.path().to_str().expect("bare path")])
            .arg(remote.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("clone remote");
        assert!(clone.status.success(), "clone remote failed");
        run_git(remote.path(), &["config", "user.name", "Remote Sync Test"]);
        run_git(
            remote.path(),
            &["config", "user.email", "remote-sync@example.invalid"],
        );
        fs::write(&remote_path, b"remote-entry\n").expect("remote entry");
        run_git(remote.path(), &["add", "--all"]);
        run_git(remote.path(), &["commit", "--quiet", "-m", "remote"]);
        run_git(remote.path(), &["push", "--quiet", "origin", "HEAD"]);

        fs::write(&path, b"local-entry\n").expect("local edit");
        fs::write(local.path().join(".device-id"), b"test-device\n").expect("device id");
        let conflict = local
            .path()
            .join(conflict_copy_path(&relative_name, "test-device"));
        assert!(
            conflict.starts_with(local.path().join(".quarantine")),
            "a conflict copy belongs in the quarantine directory, not the tree"
        );
        fs::create_dir_all(conflict.parent().expect("quarantine parent"))
            .expect("quarantine directory");
        fs::write(&conflict, b"existing sentinel\n").expect("existing conflict");
        let before_head = repo.head().expect("head before reset");
        let result = repo.force_pull("origin");
        assert!(
            result.error.is_some(),
            "force pull should reject a different existing conflict copy"
        );
        assert_eq!(repo.head().expect("head after rejected reset"), before_head);
        assert_eq!(fs::read(&path).expect("local bytes"), b"local-entry\n");
        assert_eq!(
            fs::read(&conflict).expect("existing conflict bytes"),
            b"existing sentinel\n"
        );
        fs::remove_file(&conflict).expect("remove own sentinel");
        run_git(remote.path(), &["rm", "-r", "--", "entries"]);
        fs::write(remote.path().join("entries"), b"remote replaces directory").unwrap();
        run_git(remote.path(), &["add", "entries"]);
        run_git(
            remote.path(),
            &["commit", "--quiet", "-m", "replace ancestor"],
        );
        run_git(remote.path(), &["push", "--quiet", "origin", "HEAD"]);
        assert!(repo.force_pull("origin").error.is_some());
        assert_eq!(repo.head().unwrap(), before_head);
        assert_eq!(fs::read(&path).unwrap(), b"local-entry\n");
    }

    #[cfg(unix)]
    #[test]
    fn conflict_copy_refuses_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("repository directory");
        let outside = tempfile::tempdir().expect("outside directory");
        symlink(outside.path(), root.path().join("entries")).expect("symlink parent");

        let error = write_conflict_copy(root.path(), "entries/login.age", b"secret")
            .expect_err("symlinked parent must be rejected");
        assert!(
            error
                .to_string()
                .contains("symlinked conflict path ancestor")
        );
        assert!(!outside.path().join("login.age").exists());
    }

    #[test]
    fn command_runner_disables_terminal_prompts_without_disabling_askpass() {
        let output = run_process_with_timeout(
            "sh",
            &[
                "-c",
                "test \"$GIT_TERMINAL_PROMPT\" = 0 && test -z \"$SYMVAULT_PASSPHRASE\"",
            ],
            None,
            Duration::from_secs(30),
        )
        .expect("probe command succeeds");
        assert!(output.status.success());
    }

    #[cfg(unix)]
    #[test]
    fn temporary_output_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let (path, _file) = temporary_output_file("permissions").expect("temporary output file");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        let _ = fs::remove_file(path);
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn command_runner_times_out_and_reaps_the_process_group() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let marker = dir.path().join("descendant.pid");
        let script = dir.path().join("hang.sh");
        let script_body = format!(
            "#!/bin/sh\n(sleep 30) &\nprintf '%s\\n' \"$!\" > {}\nwait\n",
            marker.display()
        );
        fs::write(&script, script_body).expect("write timeout helper");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700))
                .expect("make timeout helper executable");
        }

        // The helper must record its descendant's pid before the deadline; a
        // 1 s deadline lost that race on a loaded host (no marker file). The
        // bound still proves the timeout fired long before `sleep 30` ended.
        let deadline = Duration::from_secs(5);
        let started = Instant::now();
        // Run the helper through `sh` instead of exec'ing it: a sibling test
        // that forks while `fs::write` still holds the descriptor makes a
        // direct exec fail with ETXTBSY, which is not a timeout. `sh` only
        // opens the file for reading, which that descriptor does not block.
        let error = run_process_with_timeout(
            "/bin/sh",
            &[script.to_str().expect("script path")],
            None,
            deadline,
        )
        .expect_err("helper must exceed the deadline");
        assert!(matches!(error, GitError::Timeout { .. }), "{error:?}");
        assert!(started.elapsed() < deadline + Duration::from_secs(5));

        let pid = fs::read_to_string(&marker)
            .expect("helper recorded descendant pid")
            .trim()
            .to_owned();
        let descendant_gone = (0..40).any(|_| {
            // Linux reports a child killed with its parent process group as
            // "alive" to kill(0) until the orphaned zombie is reaped by
            // init. The timeout runner is not that process's parent and
            // cannot reap it. Treat a zombie as stopped while retaining the
            // kill(0) probe for Unix platforms without /proc.
            let alive = {
                #[cfg(target_os = "linux")]
                {
                    match fs::read_to_string(format!("/proc/{pid}/stat")) {
                        Ok(stat) => {
                            // comm is parenthesized and may itself contain spaces.
                            let (_, tail) = stat.rsplit_once(')').expect("valid proc stat comm");
                            tail.split_whitespace().next().expect("proc state") != "Z"
                        }
                        // procfs may return ESRCH (Linux errno 3) if the
                        // process disappears between opening and reading stat.
                        Err(error)
                            if error.kind() == io::ErrorKind::NotFound
                                || error.raw_os_error() == Some(3) =>
                        {
                            false
                        }
                        Err(error) => panic!("cannot inspect descendant {pid}: {error}"),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Command::new("kill")
                        .args(["-0", &pid])
                        .output()
                        .map(|output| output.status.success())
                        .unwrap_or(false)
                }
            };
            if alive {
                thread::sleep(Duration::from_millis(25));
                false
            } else {
                true
            }
        });
        assert!(descendant_gone, "timed-out descendant {pid} is still alive");
    }
}
