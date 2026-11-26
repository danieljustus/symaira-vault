//! IO-002 "complete CLI" contract: byte-differential replay of the frozen Go
//! oracle corpus `testdata/port/cli/export-backup-restore.json` through the
//! real `symvault` binary for `export`, `backup ARCHIVE` and `restore ARCHIVE`
//! (argv, confirmation, output-file handling, stdout/stderr, exit status and the
//! complete resulting file tree).
//!
//! The corpus is produced by `scripts/rust-port/cmd/exportcligen` from the
//! pinned Go binary (see `scripts/rust-port/check_export_cli.sh`). Every case
//! runs in a disposable root (HOME/XDG/cwd/vault) with a fixed umask and test
//! passphrase; vault seeds are frozen Go-written vaults, so nothing depends on a
//! random identity. All differences are collected before the test fails.
//!
//! Approved divergences (docs/adr/0030-approved-restore-and-import-divergences.md)
//! are not special-cased here: the corpus avoids inputs on which they show.
//!
//! Normalization rules (identical to the generator's, documented in the
//! fixture's `normalization` block): sandbox root -> `$ROOT`; audit-log
//! Slice S5 divergence (ADR-A row "backup allow-list, gate-off replay vaults"):
//! the vault is materialized as a **gate-off fixture** (`security.value_approval:
//! off`, design §8.1) and the expected archive listing is projected through the
//! documented default allow-list (§5.9.1). Both are projections over the frozen
//! Go recording — the recording itself is not edited, and the projection is
//! asserted to be live (it must drop at least one recorded member).
//!
//! `ts`/`kid`/`hmac`/`argv_hash` placeholders; archives and manifests that a
//! command changed are compared by member list / "changed" state, not bytes.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/port/cli/export-backup-restore.json"
);
const PINNED_COMMIT: &str = "bf7f687bb8f57316e8333965635e733b8f567c72";
/// Exact number of recorded scenarios; a changed corpus must change this.
const CASE_COUNT: usize = 173;
const PASSPHRASE: &str = "correct horse battery staple";
const ROOT_MARKER: &str = "$ROOT";
/// Paths Go leaves behind and Rust deliberately does not: (case id, tree path,
/// reason). A cut-short member is written in place by Go and staged then
/// renamed by Rust, so no partial file appears
/// (docs/adr/0030-approved-restore-and-import-divergences.md, decision 1; the
/// restore-errors corpus pins the same class as `GO_PARTIAL_FILES`). The replay
/// requires the path to be absent in Rust, so a port that starts matching Go
/// here makes this entry stale and fails.
const APPROVED_GO_ONLY_PATHS: &[(&str, &str, &str)] = &[(
    "restore-archive-truncated-gzip",
    "vault/entries/unicode/ünï.age",
    "ADR 0030 decision 1: no partial file for a cut-short member",
)];
/// S5 steps whose exit class follows the new backup/restore contract rather
/// than the Go recording (design §5.9.1):
///
/// * `backup-unreadable-file`: the default archive is allow-list based, so a
///   file outside the allow-list is never opened and cannot fail the walk;
/// * `roundtrip-restore-over-original`: Go had to write `.git/` back out of the
///   archive and failed on a read-only object; the allow-list keeps `.git` out of
///   the archive, so the restore succeeds.
///
/// Each entry is `(case, step, rust exit)`, so the divergence is asserted, not
/// skipped: a different exit still fails the replay. `restore-missing-config`
/// used to be listed here (Go refused, Rust wrote a minimal config); its recorded
/// archive carries `.lock` and `.symvault-migrated`, so the S17 allow-list now
/// refuses the whole archive before the minimal-config path is reached. The
/// minimal-config behaviour stays covered by `s17_backup_optin.rs::probe_13_…`
/// and `restore_backup`'s own tests.
const S5_CONTRACT_STEPS: &[(&str, usize, i32)] = &[
    ("backup-unreadable-file", 0, 0),
    ("roundtrip-restore-over-original", 1, 0),
];

/// Restored vaults whose `config.yaml` the harness rewrote (a minimal config
/// after a restore, or the fixture's own gate-off block): the tree compares
/// presence and mode, never the recorded bytes.
fn is_restored_config(case: &Case, path: &str) -> bool {
    if !path.ends_with("config.yaml") {
        return false;
    }
    case.steps
        .iter()
        .any(|step| step.argv.iter().any(|arg| arg == "restore"))
}

/// A restored tree loses the deny-listed members the Go archive carried
/// (`.git/`, runtime state, tokens); their absence is the contract, not drift.
fn is_restored_deny_listed(case: &Case, path: &str) -> bool {
    if !case
        .steps
        .iter()
        .any(|step| step.argv.iter().any(|arg| arg == "restore"))
    {
        return false;
    }
    path.split_once('/')
        .is_some_and(|(_, relative)| !relative.is_empty())
        && path.starts_with("restored/")
        && !symvault_sync::backup_writer::is_default_backup_member(Path::new(
            path.trim_start_matches("restored/"),
        ))
}

/// The §5.9.1 restore warnings the Go recording predates: Go wrote an archived
/// `config.yaml` or `mcp-token*` store without a word, while D11 keeps both
/// unless the caller asks for them and says so on stderr. Exactly these two
/// lines are removed from the observed stderr before the comparison; the exit
/// class, stdout and the whole tree still come from the recording. A line that
/// names a value cannot start with one of these prefixes, so it stays in the
/// comparison and fails the case.
const RESTORE_POLICY_WARNING_PREFIXES: &[&str] = &[
    "Warning: the archive carries config.yaml; it was not written",
    "Warning: the archive carries agent tokens (",
];

fn project_restore_policy_warnings(stderr: &str) -> String {
    stderr
        .lines()
        .filter(|line| {
            !RESTORE_POLICY_WARNING_PREFIXES
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
        .map(|line| format!("{line}\n"))
        .collect()
}

#[path = "../src/backup_commands.rs"]
#[allow(dead_code)]
mod backup_commands;

/// The S17 restore contract a step must satisfy instead of the Go recording.
enum RestoreContract {
    /// The archive carries a member the allow-list refuses (review S17-C1).
    Refused(RefusalExpectation),
    /// The pre-pass cannot read the archive at all (a truncated member, a
    /// duplicate name): the scan's own error is the contract, and nothing is
    /// written because the scan runs before the extractor.
    ScanError(String),
}

/// A refused restore destination and the members that refused it.
struct RefusalExpectation {
    /// The refused destination as the recorded tree spells it (`restored`,
    /// `vault`), so the tree comparison can require it untouched.
    destination: String,
    /// The members the policy rejects, with the reason it gives.
    rejected: Vec<(String, String)>,
}

/// The archive a `restore` step reads, as the step's own argv spells it
/// (unexpanded).
fn restore_archive_argument(step: &Step) -> Option<&str> {
    let at = step.argv.iter().position(|arg| arg == "restore")?;
    let archive = step.argv.get(at + 1)?;
    if archive.starts_with('-') {
        return None;
    }
    Some(archive.as_str())
}

/// Whether this step restores an archive that carries a member outside the S17
/// allow-list.
///
/// The expectation is derived from the archive itself and the step's own
/// switches — never from what the binary did — so the case asserts the refusal
/// instead of accepting it. An archive the scan cannot read (a truncated or
/// malformed recording) is left to the recorded error text. `archive` and
/// `destination` are already expanded against the sandbox root.
fn refusal_expectation(
    root: &Path,
    archive: &Path,
    spelled: &str,
    destination: &Path,
    argv: &[String],
) -> Option<RestoreContract> {
    if !archive.exists() {
        return None;
    }
    let members = match symvault_sync::archive::scan(archive) {
        Ok(members) => members,
        Err(error) => {
            // The CLI echoes the archive name as the argv spells it, so the
            // expanded path in the scan's own message is rewritten to match.
            let text = error
                .to_string()
                .replace(archive.to_string_lossy().as_ref(), spelled);
            return Some(RestoreContract::ScanError(text));
        }
    };
    let with_secrets = argv.iter().any(|arg| arg == "--with-secrets");
    let with_config = with_secrets || argv.iter().any(|arg| arg == "--with-config");
    let options = backup_commands::RestoreOptions {
        with_config,
        with_secrets,
    };
    let rejected: Vec<(String, String)> = members
        .iter()
        .filter_map(|member| match options.decision(&member.path) {
            backup_commands::MemberDecision::Reject(reason) => Some((member.path.clone(), reason)),
            _ => None,
        })
        .collect();
    if rejected.is_empty() {
        return None;
    }
    let destination = destination.strip_prefix(root).map_or_else(
        |_| destination.to_string_lossy().into_owned(),
        |relative| relative.to_string_lossy().into_owned(),
    );
    Some(RestoreContract::Refused(RefusalExpectation {
        destination,
        rejected,
    }))
}

const PLACEHOLDER_ARCHIVE: &str = "<generated-archive>";
const PLACEHOLDER_REWRITE: &str = "<rewritten>";
#[derive(Debug, Deserialize)]
struct Oracle {
    commit: String,
    commit_sha: String,
    go_version: String,
    goos: String,
    source_files: Vec<String>,
    source_digest: String,
    generator_files: Vec<String>,
    generator_digest: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSpec {
    path: String,
    kind: String,
    #[serde(default)]
    mode: u32,
    #[serde(default)]
    data: String,
    #[serde(default)]
    b64: String,
    #[serde(default)]
    target: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    argv: Vec<String>,
    stdin: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    exit: i32,
    stdout: String,
    stderr: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Node {
    path: String,
    kind: String,
    mode: u32,
    size: i64,
    sha256: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    normalized: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    mode: i64,
    size: i64,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ArchiveListing {
    path: String,
    complete: bool,
    members: Vec<Member>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    desc: String,
    class: String,
    #[serde(default)]
    seed: String,
    #[serde(default)]
    pre: Vec<FileSpec>,
    #[serde(default)]
    env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    unset: Vec<String>,
    steps: Vec<Step>,
    #[serde(default)]
    stderr_tail_from: String,
    results: Vec<Expected>,
    tree: Vec<Node>,
    removed: Vec<String>,
    archives: Vec<ArchiveListing>,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u32,
    oracle: Oracle,
    seeds: std::collections::BTreeMap<String, Vec<FileSpec>>,
    cases: Vec<Case>,
}

fn load_fixture() -> Fixture {
    let raw = std::fs::read_to_string(FIXTURE).expect("read export/backup/restore fixture");
    // Repository rule: fixture loaders normalize CRLF to LF.
    serde_json::from_str(&raw.replace("\r\n", "\n")).expect("parse export/backup/restore fixture")
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `provenance.Digest`: sha256 over name NUL content NUL for each file in order.
fn provenance_digest(root: &Path, names: &[String]) -> String {
    let mut hasher = Sha256::new();
    for name in names {
        let content = std::fs::read(root.join(format!("{name}.txt")))
            .unwrap_or_else(|error| panic!("read {name}: {error}"));
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
        hasher.update(&content);
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

#[test]
fn fixture_is_bound_to_the_pinned_oracle_and_checkout() {
    let fixture = load_fixture();
    assert_eq!(fixture.schema_version, 1);
    let oracle = &fixture.oracle;
    assert_eq!(oracle.commit, PINNED_COMMIT, "pinned oracle commit");
    assert_eq!(oracle.commit_sha, PINNED_COMMIT, "resolved oracle commit");
    assert_eq!(oracle.commit_sha.len(), 40, "oracle commit is a full sha");
    assert_eq!(oracle.go_version, "go1.26.6");
    assert_eq!(oracle.goos, "darwin", "recording platform");
    for required in [
        "cmd/admin/backup.go",
        "cmd/admin/export.go",
        "internal/exporter/csv.go",
        "internal/exporter/json.go",
        "internal/fsutil/createsensitiveoutput.go",
    ] {
        assert!(
            oracle.source_files.iter().any(|name| name == required),
            "source_files must pin {required}"
        );
    }
    let mut sorted = oracle.source_files.clone();
    sorted.sort();
    assert_eq!(sorted, oracle.source_files, "source_files stored sorted");

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/port/go-snapshots");
    // Dependency manifests are recorded but never enforced (provenance.EnforcedSources).
    let enforced: Vec<String> = oracle
        .source_files
        .iter()
        .filter(|name| !matches!(name.as_str(), "go.mod" | "go.sum"))
        .cloned()
        .collect();
    assert_eq!(
        provenance_digest(&root, &enforced),
        oracle.source_digest,
        "Go contract source changed since fixture capture - re-freeze \
         testdata/port/cli/export-backup-restore.json (see scripts/rust-port/check_export_cli.sh)"
    );
    assert_eq!(
        provenance_digest(&root, &oracle.generator_files),
        oracle.generator_digest,
        "exportcligen changed since fixture capture - regenerate the fixture deliberately"
    );
}

#[test]
fn corpus_covers_every_command_and_flag_surface() {
    let fixture = load_fixture();
    assert_eq!(fixture.cases.len(), CASE_COUNT, "recorded case count");
    let mut ids = std::collections::BTreeSet::new();
    for case in &fixture.cases {
        assert!(ids.insert(case.id.clone()), "duplicate case id {}", case.id);
        assert_eq!(case.steps.len(), case.results.len(), "{}: results", case.id);
        assert!(!case.desc.is_empty(), "{}: description", case.id);
    }
    let argv_has = |token: &str| {
        fixture.cases.iter().any(|case| {
            case.steps
                .iter()
                .any(|step| step.argv.iter().any(|arg| arg == token))
        })
    };
    for command in ["export", "backup", "restore"] {
        assert!(argv_has(command), "no case runs {command}");
    }
    // Every flag of the three commands, each by at least one case.
    for flag in [
        "--format",
        "--mapping",
        "--output",
        "--yes",
        "-y",
        "--exclude-git",
        "--vault",
        "--quiet",
    ] {
        assert!(
            fixture
                .cases
                .iter()
                .any(|case| case.steps.iter().any(|step| {
                    step.argv
                        .iter()
                        .any(|arg| arg == flag || arg.starts_with(&format!("{flag}=")))
                })),
            "no case uses {flag}"
        );
    }
    // Negative controls must be a substantial share of the corpus.
    let failing = fixture
        .cases
        .iter()
        .filter(|case| case.results.iter().any(|result| result.exit != 0))
        .count();
    assert!(
        failing * 4 >= fixture.cases.len(),
        "too few failing cases: {failing}"
    );
}

#[cfg(unix)]
mod replay {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use base64::Engine as _;

    const STEP_TIMEOUT: Duration = Duration::from_secs(20);

    struct Sandbox {
        _dir: tempfile::TempDir,
        root: PathBuf,
    }

    impl Sandbox {
        fn new() -> Self {
            let dir = tempfile::TempDir::new().expect("sandbox root");
            let root = dir.path().to_path_buf();
            for name in ["home", "work", "tmp"] {
                let path = root.join(name);
                std::fs::create_dir(&path).unwrap();
                set_mode(&path, 0o700);
            }
            Self { _dir: dir, root }
        }

        fn expand(&self, text: &str) -> String {
            let root = self.root.to_string_lossy();
            text.replace("{ROOT}", &root)
                .replace("{HOME}", &self.root.join("home").to_string_lossy())
                .replace("{WORK}", &self.root.join("work").to_string_lossy())
                .replace("{VAULT}", &self.root.join("vault").to_string_lossy())
        }

        fn normalize(&self, text: &str) -> String {
            let mut roots = vec![self.root.to_string_lossy().into_owned()];
            if let Ok(resolved) = std::fs::canonicalize(&self.root) {
                let resolved = resolved.to_string_lossy().into_owned();
                if resolved != roots[0] {
                    roots.insert(0, resolved);
                }
            }
            roots.iter().fold(text.to_owned(), |text, root| {
                text.replace(root.as_str(), ROOT_MARKER)
            })
        }

        fn environment(&self, case: &Case) -> BTreeMap<String, String> {
            let root = self.root.to_string_lossy().into_owned();
            let home = self.root.join("home").to_string_lossy().into_owned();
            let mut env = BTreeMap::new();
            for (key, value) in [
                ("PATH", "/usr/bin:/bin".to_owned()),
                ("HOME", home.clone()),
                ("USERPROFILE", home),
                ("XDG_CONFIG_HOME", format!("{root}/xdg-config")),
                ("XDG_DATA_HOME", format!("{root}/xdg-data")),
                ("XDG_CACHE_HOME", format!("{root}/xdg-cache")),
                ("TMPDIR", format!("{root}/tmp")),
                ("NO_COLOR", "1".to_owned()),
                ("LC_ALL", "C".to_owned()),
                ("TZ", "UTC".to_owned()),
                ("CI", "1".to_owned()),
                ("SYMVAULT_TEST_KEYRING", "memory".to_owned()),
                ("SYMVAULT_VAULT", format!("{root}/vault")),
                ("SYMVAULT_PASSPHRASE", PASSPHRASE.to_owned()),
                ("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1".to_owned()),
            ] {
                env.insert(key.to_owned(), value);
            }
            for (key, value) in &case.env {
                env.insert(key.clone(), self.expand(value));
            }
            for key in &case.unset {
                env.remove(key);
            }
            env
        }

        /// Mirrors the generator: directories are created writable and get their
        /// final mode last, deepest first.
        fn materialize(&self, specs: &[FileSpec]) {
            let mut dirs: Vec<(PathBuf, u32)> = Vec::new();
            for spec in specs {
                let path = self.root.join(&spec.path);
                match spec.kind.as_str() {
                    "dir" => {
                        make_dirs(&path);
                        dirs.push((path, spec.mode));
                    }
                    "file" => {
                        if let Some(parent) = path.parent() {
                            make_dirs(parent);
                        }
                        let data = if spec.b64.is_empty() {
                            spec.data.clone().into_bytes()
                        } else {
                            base64::engine::general_purpose::STANDARD
                                .decode(&spec.b64)
                                .expect("fixture base64")
                        };
                        std::fs::write(&path, data).unwrap();
                        set_mode(&path, spec.mode);
                    }
                    "symlink" => {
                        if let Some(parent) = path.parent() {
                            make_dirs(parent);
                        }
                        symlink(self.expand(&spec.target), &path).unwrap();
                    }
                    other => panic!("unknown spec kind {other}"),
                }
            }
            for (path, mode) in dirs.into_iter().rev() {
                set_mode(&path, mode);
            }
        }

        fn run_step(&self, binary: &str, case: &Case, step: &Step) -> Result<Expected, String> {
            let mut command = Command::new("/bin/sh");
            command
                .arg("-c")
                .arg("umask 022; exec \"$0\" \"$@\"")
                .arg(binary);
            for arg in &step.argv {
                command.arg(self.expand(arg));
            }
            command
                .current_dir(self.root.join("work"))
                .env_clear()
                .envs(self.environment(case))
                // cargo-llvm-cov points instrumented binaries at an absolute
                // profile path; without it they drop `default_*.profraw` into
                // the compared working tree.
                .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|path| ("LLVM_PROFILE_FILE", path)))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(if step.stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                });
            let mut child = command.spawn().map_err(|error| format!("spawn: {error}"))?;
            let writer = step.stdin.clone().map(|input| {
                let mut stdin = child.stdin.take().expect("piped stdin");
                std::thread::spawn(move || {
                    // The process may exit without reading its input.
                    let _ = stdin.write_all(input.as_bytes());
                })
            });
            let mut stdout = child.stdout.take().expect("piped stdout");
            let mut stderr = child.stderr.take().expect("piped stderr");
            let out_reader = std::thread::spawn(move || {
                let mut buffer = Vec::new();
                let _ = stdout.read_to_end(&mut buffer);
                buffer
            });
            let err_reader = std::thread::spawn(move || {
                let mut buffer = Vec::new();
                let _ = stderr.read_to_end(&mut buffer);
                buffer
            });
            let deadline = Instant::now() + STEP_TIMEOUT;
            let status = loop {
                if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
                    break status;
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{:?} timed out", step.argv));
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            if let Some(writer) = writer {
                let _ = writer.join();
            }
            let decode = |bytes: Vec<u8>, what: &str| {
                String::from_utf8(bytes)
                    .map(|text| self.normalize(&text))
                    .map_err(|_| format!("{what} of {:?} is not valid UTF-8", step.argv))
            };
            Ok(Expected {
                exit: status.code().unwrap_or(-1),
                stdout: decode(out_reader.join().unwrap(), "stdout")?,
                stderr: decode(err_reader.join().unwrap(), "stderr")?,
            })
        }

        /// Records the whole root. `before` is the raw digest of every file in the
        /// pre-run snapshot; it decides the changed-archive/manifest rules.
        fn snapshot(
            &self,
            before: Option<&BTreeMap<String, String>>,
        ) -> (Vec<Node>, BTreeMap<String, String>) {
            let mut nodes = Vec::new();
            let mut raw = BTreeMap::new();
            self.visit(&self.root, before, &mut nodes, &mut raw);
            nodes.sort_by(|a, b| a.path.cmp(&b.path));
            (nodes, raw)
        }

        /// The bytes of one subtree, as `relative path → kind:digest`.
        ///
        /// Read-only: unlike [`Sandbox::snapshot`] it never widens a mode, so it
        /// can be taken around a step without changing what the final tree
        /// comparison sees. It is how a refused restore is proven to have
        /// written nothing (review S17-F3).
        fn bytes_of(&self, subtree: &Path) -> BTreeMap<String, String> {
            let mut out = BTreeMap::new();
            self.collect_bytes(subtree, subtree, &mut out);
            out
        }

        fn collect_bytes(&self, root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
            let key = |path: &Path| {
                path.strip_prefix(root)
                    .map_or_else(
                        |_| path.to_string_lossy().into_owned(),
                        |relative| relative.to_string_lossy().into_owned(),
                    )
                    .replace('\\', "/")
            };
            let Ok(entries) = std::fs::read_dir(dir) else {
                out.insert(
                    format!("{}/<unreadable>", key(dir)),
                    "unreadable".to_owned(),
                );
                return;
            };
            let mut names: Vec<_> = entries.flatten().map(|entry| entry.file_name()).collect();
            names.sort();
            for name in names {
                let path = dir.join(&name);
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    out.insert(key(&path), "vanished".to_owned());
                    continue;
                };
                if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(&path).unwrap_or_default();
                    out.insert(
                        key(&path),
                        format!("symlink:{}", self.normalize(&target.to_string_lossy())),
                    );
                } else if meta.is_dir() {
                    out.insert(key(&path), "dir".to_owned());
                    self.collect_bytes(root, &path, out);
                } else {
                    match std::fs::read(&path) {
                        Ok(bytes) => {
                            out.insert(key(&path), format!("file:{}", digest(&bytes)));
                        }
                        Err(_) => {
                            out.insert(key(&path), "unreadable-file".to_owned());
                        }
                    }
                }
            }
        }

        fn visit(
            &self,
            dir: &Path,
            before: Option<&BTreeMap<String, String>>,
            nodes: &mut Vec<Node>,
            raw: &mut BTreeMap<String, String>,
        ) {
            let meta = std::fs::symlink_metadata(dir).unwrap();
            let restore = meta.permissions().mode() & 0o777;
            let widened = restore & 0o500 != 0o500;
            if widened {
                set_mode(dir, 0o700);
            }
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            for name in names {
                let path = dir.join(&name);
                if super::d1_artifact(&path) {
                    continue;
                }
                let rel = path
                    .strip_prefix(&self.root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let meta = std::fs::symlink_metadata(&path).unwrap();
                let perm = meta.permissions().mode() & 0o777;
                let file_type = meta.file_type();
                if file_type.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    nodes.push(Node {
                        path: rel,
                        kind: "symlink".into(),
                        mode: 0,
                        size: 0,
                        sha256: String::new(),
                        target: self.normalize(&target.to_string_lossy()),
                        normalized: String::new(),
                    });
                } else if file_type.is_dir() {
                    nodes.push(Node {
                        path: rel,
                        kind: "dir".into(),
                        mode: perm,
                        size: 0,
                        sha256: String::new(),
                        target: String::new(),
                        normalized: String::new(),
                    });
                    self.visit(&path, before, nodes, raw);
                } else if file_type.is_file() {
                    let readable = perm & 0o400 != 0;
                    if !readable {
                        set_mode(&path, 0o600);
                    }
                    let content = std::fs::read(&path).unwrap();
                    if !readable {
                        set_mode(&path, perm);
                    }
                    let file_name = name.to_string_lossy();
                    let content_digest = digest(&content);
                    raw.insert(rel.clone(), content_digest.clone());
                    let changed = before.is_some_and(|before| {
                        before.get(&rel).map(String::as_str) != Some(content_digest.as_str())
                    });
                    if file_name == "audit-symvault.log" && normalize_audit_log(&content).is_empty()
                    {
                        // A log that holds nothing but `<op>.released` rows is
                        // projected away entirely: Go has no such stage, and a
                        // release that landed before a failing output write left
                        // Go with no log file at all (ADR 0040 row 10).
                        continue;
                    }
                    let (size, sha256, normalized) = if file_name == "audit-symvault.log" {
                        let normalized = normalize_audit_log(&content);
                        (
                            normalized.len() as i64,
                            digest(&normalized),
                            "audit-log".to_owned(),
                        )
                    } else if file_name == "manifest.age" && changed {
                        (
                            -1,
                            PLACEHOLDER_REWRITE.to_owned(),
                            "manifest-rewritten".to_owned(),
                        )
                    } else if is_archive_name(&file_name) && changed {
                        (
                            -1,
                            PLACEHOLDER_ARCHIVE.to_owned(),
                            "generated-archive".to_owned(),
                        )
                    } else {
                        (content.len() as i64, content_digest, String::new())
                    };
                    nodes.push(Node {
                        path: rel,
                        kind: "file".into(),
                        mode: perm,
                        size,
                        sha256,
                        target: String::new(),
                        normalized,
                    });
                } else {
                    nodes.push(Node {
                        path: rel,
                        kind: "other".into(),
                        mode: perm,
                        size: 0,
                        sha256: String::new(),
                        target: String::new(),
                        normalized: String::new(),
                    });
                }
            }
            if widened {
                set_mode(dir, restore);
            }
        }

        fn archive_listings(&self, nodes: &[Node]) -> Vec<ArchiveListing> {
            let mut listings = Vec::new();
            for node in nodes {
                if node.kind != "file" || !is_archive_name(&node.path) {
                    continue;
                }
                let path = self.root.join(&node.path);
                let perm = std::fs::symlink_metadata(&path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                if perm & 0o400 == 0 {
                    set_mode(&path, 0o600);
                }
                let content = std::fs::read(&path).unwrap();
                if perm & 0o400 == 0 {
                    set_mode(&path, perm);
                }
                let mut listing = list_archive(&content);
                listing.path = node.path.clone();
                listings.push(listing);
            }
            listings
        }
    }

    /// `os.MkdirAll(path, 0700)` as the generator's materializer does.
    fn make_dirs(path: &Path) {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .unwrap();
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn is_archive_name(name: &str) -> bool {
        name.ends_with(".tar.gz") || name.ends_with(".tgz")
    }

    /// The generator's audit-log rule: per-write values replaced, keys sorted.
    ///
    /// The `<op>.released` rows are projected away: the Go oracle has no such
    /// stage (design §6.5, ADR 0040 row 10). The projection is checked — every
    /// dropped line must be an `<op>.released` action with `ok: true` — so a
    /// malformed or renamed row still fails the replay. No recorded Go line is
    /// edited; the stage is a Rust-only addition.
    fn normalize_audit_log(content: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(content);
        let mut out = Vec::new();
        for line in text.split_inclusive('\n') {
            let line = line.trim_end_matches('\n');
            if line.is_empty() {
                continue;
            }
            let mut object: BTreeMap<String, serde_json::Value> = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("audit line {line:?}: {error}"));
            if object
                .get("action")
                .and_then(|action| action.as_str())
                .is_some_and(|action| action.ends_with(".released"))
            {
                assert_eq!(
                    object.get("ok").and_then(|ok| ok.as_bool()),
                    Some(true),
                    "the fail-closed released row records ok: true: {line:?}"
                );
                assert!(
                    object.contains_key("hmac") && object.contains_key("kid"),
                    "the released row is sealed: {line:?}"
                );
                continue;
            }
            for (key, placeholder) in [
                ("ts", "<ts>"),
                ("kid", "<kid>"),
                ("hmac", "<hmac>"),
                ("argv_hash", "<argv_hash>"),
            ] {
                if object.contains_key(key) {
                    object.insert(key.into(), serde_json::Value::String(placeholder.into()));
                }
            }
            out.push(b'{');
            for (index, (key, value)) in object.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(serde_json::to_string(key).unwrap().as_bytes());
                out.push(b':');
                out.extend_from_slice(serde_json::to_string(value).unwrap().as_bytes());
            }
            out.extend_from_slice(b"}\n");
        }
        out
    }

    /// Reads a gzip tar member list; `complete` is false when the stream ended
    /// in an error (the members read before it are kept).
    fn list_archive(content: &[u8]) -> ArchiveListing {
        let mut listing = ArchiveListing {
            path: String::new(),
            complete: false,
            members: Vec::new(),
        };
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(content));
        let Ok(entries) = archive.entries() else {
            return listing;
        };
        for entry in entries {
            let Ok(mut entry) = entry else {
                return listing;
            };
            let header = entry.header().clone();
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let kind = match header.entry_type() {
                tar::EntryType::Regular | tar::EntryType::Continuous => "file".to_owned(),
                tar::EntryType::Directory => "dir".to_owned(),
                tar::EntryType::Symlink => "symlink".to_owned(),
                other => format!("type-{}", other.as_byte()),
            };
            let mut body = Vec::new();
            // Go's reader fails a member whose data stops short of its size.
            if entry.read_to_end(&mut body).is_err()
                || body.len() as u64 != header.size().unwrap_or(0)
            {
                return listing;
            }
            // Declared D1 difference: a vault Rust mutated carries the marker and
            // the local git exclude that keeps it out of commits.
            if matches!(
                name.trim_end_matches('/'),
                ".symvault-rust" | ".git/info" | ".git/info/exclude"
            ) {
                continue;
            }
            let body = if name.rsplit('/').next() == Some("audit-symvault.log") {
                normalize_audit_log(&body)
            } else {
                body
            };
            listing.members.push(Member {
                name,
                kind,
                mode: i64::from(header.mode().unwrap_or(0)),
                size: body.len() as i64,
                sha256: digest(&body),
            });
        }
        listing.complete = true;
        listing
    }

    fn delta(before: &[Node], after: &[Node]) -> (Vec<Node>, Vec<String>) {
        let prior: BTreeMap<&str, &Node> = before
            .iter()
            .map(|node| (node.path.as_str(), node))
            .collect();
        let present: BTreeSet<&str> = after.iter().map(|node| node.path.as_str()).collect();
        let changed = after
            .iter()
            .filter(|node| {
                prior
                    .get(node.path.as_str())
                    .is_none_or(|old| *old != *node)
            })
            .cloned()
            .collect();
        let removed = before
            .iter()
            .filter(|node| !present.contains(node.path.as_str()))
            .map(|node| node.path.clone())
            .collect();
        (changed, removed)
    }

    /// Exact comparison, or - for a case with `stderr_tail_from` - comparison
    /// of everything before that marker (which both sides must contain).
    fn compare_stderr(marker: &str, actual: &str, expected: &str) -> Option<String> {
        let mismatch = || Some(format!("stderr {actual:?} want {expected:?}"));
        if marker.is_empty() {
            return (actual != expected).then(mismatch).flatten();
        }
        match (actual.find(marker), expected.find(marker)) {
            (Some(at), Some(want)) if actual[..at] == expected[..want] => None,
            _ => mismatch(),
        }
    }

    /// Names the first differing member (index, got, want) and any length or
    /// completeness difference, instead of dumping both member lists.
    fn describe_archive_diff(got: &ArchiveListing, want: &ArchiveListing) -> String {
        let render = |member: Option<&Member>| {
            member.map_or_else(
                || "<none>".to_owned(),
                |member| {
                    format!(
                        "{}:{}:{:o}:{}:{}",
                        member.name,
                        member.kind,
                        member.mode,
                        member.size,
                        &member.sha256[..member.sha256.len().min(8)]
                    )
                },
            )
        };
        let mut parts = vec![format!(
            "complete got {} want {}, members got {} want {}",
            got.complete,
            want.complete,
            got.members.len(),
            want.members.len()
        )];
        let longest = got.members.len().max(want.members.len());
        let mut shown = 0;
        for index in 0..longest {
            let (g, w) = (got.members.get(index), want.members.get(index));
            if g != w {
                parts.push(format!("[{index}] got {} want {}", render(g), render(w)));
                shown += 1;
                if shown == 3 {
                    break;
                }
            }
        }
        parts.join("; ")
    }

    fn describe_node(node: &Node) -> String {
        format!(
            "{} {} mode={:o} size={} sha={} target={:?} norm={:?}",
            node.path, node.kind, node.mode, node.size, node.sha256, node.target, node.normalized
        )
    }

    /// How many recorded archive members the allow-list projection dropped.
    /// The full run asserts it is non-zero, so the projection can never become
    /// a no-op that hides a regression.
    pub static PROJECTED_MEMBERS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// How many refused or failed restores had their destination compared byte
    /// for byte. The full run asserts it is non-zero, so the all-or-nothing
    /// claim cannot silently lose its guard (review S17-F3).
    pub static REFUSED_DESTINATIONS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// How many later steps were skipped because they read a destination a
    /// refused restore targeted. Every other step keeps its full comparison;
    /// the count makes the skip set visible instead of a blanket `cascaded`
    /// flag (review S17-F3).
    pub static DEPENDENT_SKIPS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Paths the restore *command* establishes before it reads the archive,
    /// not the restore itself: the Rust marker and its git exclusion
    /// (ADR 0030 decision 1) and the vault write lock the marker's store handle
    /// takes. They are documented D1 artifacts, so the destination guard ignores
    /// them — everything else in the destination must stay byte-identical.
    fn pre_restore_artifact(path: &str) -> bool {
        matches!(
            path,
            ".symvault-rust" | ".lock" | ".git/info" | ".git/info/exclude"
        )
    }

    /// A destination byte map without the pre-restore artifacts.
    fn guarded_bytes(bytes: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        bytes
            .iter()
            .filter(|(path, _)| !pre_restore_artifact(path))
            .map(|(path, value)| (path.clone(), value.clone()))
            .collect()
    }

    /// What a restore that wrote nothing changed in its destination, or `None`
    /// when every byte is unchanged.
    ///
    /// The round-1 replay only *removed* a destination from the tree comparison,
    /// which cannot tell "untouched" from "written and ignored". This is the
    /// guard that can, and `the_destination_guard_is_a_mutation_control` proves
    /// it reports a single written file.
    pub fn destination_drift(
        before: &BTreeMap<String, String>,
        after: &BTreeMap<String, String>,
    ) -> Option<String> {
        if before == after {
            return None;
        }
        let mut changes = Vec::new();
        for (path, digest) in after {
            match before.get(path) {
                Some(previous) if previous == digest => {}
                Some(_) => changes.push(format!("changed {path}")),
                None => changes.push(format!("created {path}")),
            }
        }
        for path in before.keys() {
            if !after.contains_key(path) {
                changes.push(format!("removed {path}"));
            }
        }
        changes.sort();
        Some(changes.join(", "))
    }

    /// Materializes the documented gate-off fixture on top of the frozen seed
    /// (design §8.1): the replay vault owns a config that says
    /// `security.value_approval: off`, so no case reaches a real approval sheet.
    pub fn write_gate_off(vault: &Path) {
        let config = vault.join("config.yaml");
        let Ok(text) = std::fs::read_to_string(&config) else {
            return;
        };
        if text.contains("value_approval") {
            return;
        }
        let mut updated = text;
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str("security:\n  value_approval: off\n");
        std::fs::write(&config, updated).expect("write gate-off config");
    }

    /// Whether a recorded tree node is the config the fixture rewrote; its
    /// content is not oracle-compared, its presence and mode are.
    fn is_fixture_config(path: &str) -> bool {
        path.ends_with("config.yaml")
    }

    /// The recorded archive restricted to the documented default members.
    fn project_listing(listing: &ArchiveListing) -> ArchiveListing {
        let mut kept = Vec::new();
        for member in &listing.members {
            if symvault_sync::backup_writer::is_default_backup_member(Path::new(&member.name)) {
                kept.push(member.clone());
            } else {
                PROJECTED_MEMBERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        ArchiveListing {
            path: listing.path.clone(),
            complete: listing.complete,
            members: kept,
        }
    }

    pub struct Difference {
        pub class: String,
        pub case: String,
        pub what: String,
    }

    /// The vault a `restore` step writes, by the CLI's own precedence:
    /// `--vault`, then `SYMVAULT_VAULT`, then the XDG data directory. The
    /// harness sets all three, so no profile lookup is involved.
    fn restore_destination(sandbox: &Sandbox, case: &Case, step: &Step) -> PathBuf {
        // `--vault` and `SYMVAULT_VAULT` are resolved against the step's working
        // directory, `{root}/work`, exactly as the command resolves them.
        let resolve = |value: &str| {
            let expanded = sandbox.expand(value);
            let path = Path::new(&expanded);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                sandbox.root.join("work").join(path)
            }
        };
        if let Some(pair) = step.argv.windows(2).find(|pair| pair[0] == "--vault") {
            return resolve(&pair[1]);
        }
        if !case.unset.iter().any(|key| key == "SYMVAULT_VAULT") {
            let value = case
                .env
                .get("SYMVAULT_VAULT")
                .map_or_else(|| "{ROOT}/vault".to_owned(), Clone::clone);
            return resolve(&value);
        }
        PathBuf::from(sandbox.expand("{ROOT}/xdg-data/symaira-vault"))
    }

    /// Whether this step is a restore that must have written nothing: the archive
    /// was refused or unreadable by the policy pass, or the restore failed once the
    /// policy had admitted it. Both cases owe an untouched destination.
    fn refused_step(contract: &Option<RestoreContract>, actual: &Expected, step: &Step) -> bool {
        match contract {
            Some(RestoreContract::Refused(_) | RestoreContract::ScanError(_)) => true,
            None => actual.exit != 0 && step.argv.iter().any(|arg| arg == "restore"),
        }
    }

    /// Whether a later step's stream can only match the recording if a restore that
    /// wrote nothing had succeeded: the step names a vault, an archive or any other
    /// path inside a destination such a restore targeted.
    ///
    /// This is the mechanical replacement for the round-1 `cascaded` flag (review
    /// S17-F3): a step that does not touch the failed destination keeps its full
    /// exit/stdout/stderr comparison, and every skip is counted.
    fn step_depends_on_failed_restore(
        sandbox: &Sandbox,
        case: &Case,
        step: &Step,
        failed: &[String],
    ) -> bool {
        if failed.is_empty() {
            return false;
        }
        let mut named: Vec<PathBuf> = vec![restore_destination(sandbox, case, step)];
        for value in step
            .argv
            .iter()
            .map(|arg| sandbox.expand(arg))
            .chain(sandbox.environment(case).into_values())
        {
            if value.starts_with('/') {
                named.push(PathBuf::from(value));
            }
        }
        failed.iter().any(|destination| {
            let root = sandbox.root.join(destination);
            named
                .iter()
                .any(|path| path == &root || path.starts_with(&root))
        })
    }

    // ADR 0056: following either link would write plaintext to a different
    // path. The native refusal must leave the entire recorded pre-state intact.
    pub const EXPORT_SYMLINK_REFUSALS: &[(&str, &str, &str)] = &[
        (
            "export-output-through-symlink",
            "link.json",
            "work/real.json",
        ),
        (
            "export-output-dangling-symlink",
            "dangling.json",
            "work/created-by-export.json",
        ),
    ];

    pub fn replay_case(
        binary: &str,
        seeds: &BTreeMap<String, Vec<FileSpec>>,
        case: &Case,
    ) -> Vec<Difference> {
        let mut found = Vec::new();
        let mut note = |what: String| {
            found.push(Difference {
                class: case.class.clone(),
                case: case.id.clone(),
                what,
            });
        };
        let sandbox = Sandbox::new();
        if !case.seed.is_empty() {
            sandbox.materialize(&seeds[&case.seed]);
        }
        sandbox.materialize(&case.pre);
        write_gate_off(&sandbox.root.join("vault"));
        let (before_nodes, before_raw) = sandbox.snapshot(None);
        if let Some((_, path, go_destination)) = EXPORT_SYMLINK_REFUSALS
            .iter()
            .find(|(id, _, _)| *id == case.id)
        {
            assert_eq!(case.steps.len(), 1);
            assert_eq!(case.steps[0].argv.last().map(String::as_str), Some(*path));
            assert_eq!(case.results[0].exit, 0);
            assert!(case.tree.iter().any(|node| node.path == *go_destination));
            let diagnostic = format!("Error: create output file: {path} is not a regular file\n");
            let expected = format!("{}{diagnostic}{diagnostic}", case.results[0].stderr);
            match sandbox.run_step(binary, case, &case.steps[0]) {
                Ok(actual)
                    if actual.exit == 1
                        && actual.stdout.is_empty()
                        && actual.stderr == expected => {}
                Ok(actual) => note(format!(
                    "expected exact symlink refusal: got exit {}, stdout {:?}, stderr {:?}",
                    actual.exit, actual.stdout, actual.stderr
                )),
                Err(error) => note(format!("symlink refusal: {error}")),
            }
            let (after_nodes, _) = sandbox.snapshot(Some(&before_raw));
            let (tree, removed) = delta(&before_nodes, &after_nodes);
            if !tree.is_empty() || !removed.is_empty() {
                note(format!(
                    "refused symlink export changed the tree: {tree:?}, removed {removed:?}"
                ));
            }
            return found;
        }
        // Destinations a restore step must leave byte-identical: a refused archive
        // (review S17-C1) and any restore that failed, because the contract is
        // all-or-nothing. The steps after such a step that read that destination
        // cannot be compared to the recording; every other step keeps its full
        // comparison (review S17-F3).
        let mut failed_destinations: Vec<String> = Vec::new();

        for (index, (step, expected)) in case.steps.iter().zip(&case.results).enumerate() {
            // A recording whose restore never reached the archive (a flag or argv
            // refusal, exit >= 2) keeps its own comparison; a restore Go actually
            // attempted is a step the allow-list can change, whether Go completed
            // it (exit 0) or failed on the target (exit 1).
            let contract = if expected.exit <= 1 {
                restore_archive_argument(step).and_then(|archive_argument| {
                    // The step runs with `{root}/work` as its working directory, so
                    // a relative archive name is resolved there.
                    let expanded = sandbox.expand(archive_argument);
                    let expanded = Path::new(&expanded);
                    let archive = if expanded.is_absolute() {
                        expanded.to_path_buf()
                    } else {
                        sandbox.root.join("work").join(expanded)
                    };
                    refusal_expectation(
                        &sandbox.root,
                        &archive,
                        archive_argument,
                        &restore_destination(&sandbox, case, step),
                        &step.argv,
                    )
                })
            } else {
                None
            };
            // The destination a restore step targets, and its bytes before the
            // step: a restore that refuses or fails must leave it byte-identical
            // (review S17-F3).
            let guard_destination = step
                .argv
                .iter()
                .any(|arg| arg == "restore")
                .then(|| restore_destination(&sandbox, case, step));
            let destination_before = guard_destination
                .as_ref()
                .map(|destination| sandbox.bytes_of(destination));
            // Borrowed so the destination guard below can still read the
            // outcome of the step.
            let outcome = sandbox.run_step(binary, case, step);
            match &outcome {
                Ok(actual) => {
                    let contract_planned = S5_CONTRACT_STEPS
                        .iter()
                        .find(|(id, at, _)| *id == case.id && *at == index);
                    match (&contract, contract_planned) {
                        // Review S17-C1: the archive carries a member outside the
                        // allow-list, so the whole archive is refused, every
                        // refused member is named, and nothing is written.
                        (Some(RestoreContract::Refused(refusal)), _) => {
                            if actual.exit != 1 {
                                note(format!(
                                    "step {index} {:?}: exit {} want the allow-list refusal 1",
                                    step.argv, actual.exit
                                ));
                            }
                            if !actual.stdout.is_empty() {
                                note(format!(
                                    "step {index} {:?}: a refused restore printed {:?}",
                                    step.argv, actual.stdout
                                ));
                            }
                            if !actual.stderr.contains("restore failed: refused archive: ") {
                                note(format!(
                                    "step {index} {:?}: no refusal report in {:?}",
                                    step.argv, actual.stderr
                                ));
                            }
                            if !actual.stderr.contains("No file was written.") {
                                note(format!(
                                    "step {index} {:?}: the refusal does not state that \
                                     nothing was written: {:?}",
                                    step.argv, actual.stderr
                                ));
                            }
                            for (path, _) in &refusal.rejected {
                                if !actual.stderr.contains(&format!("  - {path}: ")) {
                                    note(format!(
                                        "step {index} {:?}: refused member {path} is not reported",
                                        step.argv
                                    ));
                                }
                            }
                            failed_destinations.push(refusal.destination.clone());
                        }
                        // The archive cannot be read as a vault archive at all; the
                        // scan's error is the contract and nothing was written.
                        (Some(RestoreContract::ScanError(message)), _) => {
                            if actual.exit != 1 {
                                note(format!(
                                    "step {index} {:?}: exit {} want the scan refusal 1",
                                    step.argv, actual.exit
                                ));
                            }
                            if !actual.stderr.contains(message.as_str()) {
                                note(format!(
                                    "step {index} {:?}: want the scan error {message:?} in {:?}",
                                    step.argv, actual.stderr
                                ));
                            }
                            let destination = restore_destination(&sandbox, case, step);
                            failed_destinations.push(
                                destination.strip_prefix(&sandbox.root).map_or_else(
                                    |_| destination.to_string_lossy().into_owned(),
                                    |relative| relative.to_string_lossy().into_owned(),
                                ),
                            );
                        }
                        // The documented S5 divergence: assert the replacement
                        // exit class exactly and compare no stream.
                        (None, Some((_, _, rust_exit))) => {
                            if actual.exit != *rust_exit {
                                note(format!(
                                    "step {index} {:?}: exit {} want the S5 contract's {}",
                                    step.argv, actual.exit, rust_exit
                                ));
                            }
                        }
                        // Only a step that reads a destination a refused or
                        // failed restore targeted can depend on the content that
                        // was never restored; its skips are counted, not
                        // blanket-skipped (review S17-F3).
                        (None, None)
                            if step_depends_on_failed_restore(
                                &sandbox,
                                case,
                                step,
                                &failed_destinations,
                            ) =>
                        {
                            DEPENDENT_SKIPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        (None, None) => {
                            // A restore that fails leaves the destination
                            // untouched (all-or-nothing), while the recording may
                            // hold whatever Go had written before it failed.
                            if actual.exit != 0 && step.argv.iter().any(|arg| arg == "restore") {
                                let destination = restore_destination(&sandbox, case, step);
                                failed_destinations.push(
                                    destination.strip_prefix(&sandbox.root).map_or_else(
                                        |_| destination.to_string_lossy().into_owned(),
                                        |relative| relative.to_string_lossy().into_owned(),
                                    ),
                                );
                            }
                            if actual.exit != expected.exit {
                                note(format!(
                                    "step {index} {:?}: exit {} want {}",
                                    step.argv, actual.exit, expected.exit
                                ));
                            }
                            if actual.stdout != expected.stdout {
                                note(format!(
                                    "step {index} {:?}: stdout {:?} want {:?}",
                                    step.argv, actual.stdout, expected.stdout
                                ));
                            }
                            // A `restore` step gains the §5.9.1 policy notes;
                            // they are projected out here, nothing else is.
                            let actual_stderr = if step.argv.iter().any(|arg| arg == "restore") {
                                project_restore_policy_warnings(&actual.stderr)
                            } else {
                                actual.stderr.clone()
                            };
                            if let Some(message) = compare_stderr(
                                &case.stderr_tail_from,
                                &actual_stderr,
                                &expected.stderr,
                            ) {
                                note(format!("step {index} {:?}: {message}", step.argv));
                            }
                        }
                    }
                }
                Err(error) => note(format!("step {index}: {error}")),
            }
            match (&outcome, &destination_before, &guard_destination) {
                (Ok(actual), Some(before), Some(destination))
                    if refused_step(&contract, actual, step) =>
                {
                    REFUSED_DESTINATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let after = sandbox.bytes_of(destination);
                    if let Some(drift) =
                        destination_drift(&guarded_bytes(before), &guarded_bytes(&after))
                    {
                        note(format!(
                            "step {index} {:?}: a restore that wrote nothing changed its \
                             destination: {drift}",
                            step.argv
                        ));
                    }
                }
                _ => {}
            }
            // A restored vault is a fixture too: the harness owns its policy
            // (design §8.1), so the follow-up `get`/`export` steps of a
            // roundtrip run against a gate-off config as well. A refused restore
            // created no vault, so there is nothing to write a config into.
            if contract.is_none() && step.argv.iter().any(|arg| arg == "restore") {
                write_gate_off(&sandbox.root.join("restored"));
                for pair in step.argv.windows(2) {
                    if pair[0] == "--vault" {
                        write_gate_off(Path::new(&sandbox.expand(&pair[1])));
                    }
                }
            }
        }

        let (after_nodes, _) = sandbox.snapshot(Some(&before_raw));
        let (tree, removed) = delta(&before_nodes, &after_nodes);
        let want_tree: BTreeMap<&str, &Node> = case
            .tree
            .iter()
            .map(|node| (node.path.as_str(), node))
            .collect();
        let got_tree: BTreeMap<&str, &Node> =
            tree.iter().map(|node| (node.path.as_str(), node)).collect();
        // A destination a refused restore targeted keeps its pre-step state: the
        // recording's restored tree is the divergence, not drift (review S17-C1).
        let untouched = |path: &str| {
            failed_destinations.iter().any(|root| {
                path == root
                    || path.starts_with(&format!("{root}/"))
                    // An ancestor directory exists only because Go created the
                    // destination chain before it failed; a refused or failed
                    // restore creates none of it.
                    || root.starts_with(&format!("{path}/"))
            })
        };
        for (path, want) in &want_tree {
            if untouched(path) {
                continue;
            }
            let approved = APPROVED_GO_ONLY_PATHS
                .iter()
                .any(|(id, approved, _)| *id == case.id && approved == path);
            if is_restored_deny_listed(case, path) || is_restored_config(case, path) {
                // The S5 backup/restore contract (§5.9.1): a default archive
                // carries no deny-listed member, so a restored tree has none;
                // and a restored config is the harness' minimal one.
                continue;
            }
            match got_tree.get(path) {
                None if approved => {}
                Some(_) if approved => note(format!(
                    "tree: {path} exists although {} lists it as an approved Go-only path; \
                     remove the entry from APPROVED_GO_ONLY_PATHS",
                    case.id
                )),
                None => note(format!("tree: missing {}", describe_node(want))),
                Some(got) if got != want && is_fixture_config(path) => {
                    // The fixture's own gate-off config (§8.1): presence, kind
                    // and mode are compared, its bytes are not the oracle's.
                    if got.kind != want.kind || got.mode != want.mode {
                        note(format!(
                            "tree: {path}\n      got  {}\n      want {}",
                            describe_node(got),
                            describe_node(want)
                        ));
                    }
                }
                Some(got) if got != want => note(format!(
                    "tree: {path}\n      got  {}\n      want {}",
                    describe_node(got),
                    describe_node(want)
                )),
                Some(_) => {}
            }
        }
        for (path, got) in &got_tree {
            if !want_tree.contains_key(path) && !is_restored_config(case, path) && !untouched(path)
            {
                note(format!("tree: unexpected {}", describe_node(got)));
            }
        }
        let want_removed: BTreeSet<&String> = case
            .removed
            .iter()
            .filter(|path| !untouched(path))
            .collect();
        let got_removed: BTreeSet<&String> = removed.iter().collect();
        if want_removed != got_removed {
            note(format!(
                "removed: got {got_removed:?} want {want_removed:?}"
            ));
        }
        let listings = sandbox.archive_listings(&tree);
        let projected: Vec<ArchiveListing> = case.archives.iter().map(project_listing).collect();
        let want_listings: BTreeMap<&str, &ArchiveListing> = projected
            .iter()
            .map(|listing| (listing.path.as_str(), listing))
            .collect();
        let got_listings: BTreeMap<&str, &ArchiveListing> = listings
            .iter()
            .map(|listing| (listing.path.as_str(), listing))
            .collect();
        for (path, want) in &want_listings {
            match got_listings.get(path) {
                None => note(format!("archive {path}: not listed")),
                Some(got) if got != want => {
                    let contract_planned =
                        S5_CONTRACT_STEPS.iter().any(|(id, _, _)| *id == case.id);
                    // A walk that no longer opens the unreadable non-member
                    // completes, which is the point of the allow-list.
                    let only_completion = contract_planned
                        && got.members == want.members
                        && got.complete
                        && !want.complete;
                    if !only_completion {
                        note(format!(
                            "archive {path}: {}",
                            describe_archive_diff(got, want)
                        ));
                    }
                }
                Some(_) => {}
            }
        }
        for path in got_listings.keys() {
            if !want_listings.contains_key(path) {
                note(format!("archive {path}: unexpected listing"));
            }
        }
        found
    }
}

#[cfg(unix)]
#[test]
fn the_destination_guard_is_a_mutation_control() {
    // The refused-restore guard must fail if a restore writes *anything*: this
    // is the unit-level control for the replay's destination comparison
    // (review S17-F3). A single new file, a single changed byte and a single
    // removal are each reported; an identical tree is not.
    let mut before = std::collections::BTreeMap::new();
    before.insert("identity.age".to_owned(), "file:aa".to_owned());
    before.insert("entries".to_owned(), "dir".to_owned());
    before.insert("entries/login.age".to_owned(), "file:bb".to_owned());

    assert!(
        replay::destination_drift(&before, &before.clone()).is_none(),
        "an unchanged destination is not drift"
    );

    let mut planted = before.clone();
    planted.insert(
        ".config-secret-migration.json".to_owned(),
        "file:cc".to_owned(),
    );
    let drift = replay::destination_drift(&before, &planted).expect("a planted member is drift");
    assert!(
        drift.contains("created .config-secret-migration.json"),
        "{drift}"
    );

    let mut rewritten = before.clone();
    rewritten.insert("identity.age".to_owned(), "file:dd".to_owned());
    let drift = replay::destination_drift(&before, &rewritten).expect("a rewritten byte is drift");
    assert!(drift.contains("changed identity.age"), "{drift}");

    let mut emptied = before.clone();
    emptied.remove("entries/login.age");
    let drift = replay::destination_drift(&before, &emptied).expect("a removal is drift");
    assert!(drift.contains("removed entries/login.age"), "{drift}");
}

#[cfg(unix)]
#[test]
fn export_backup_restore_match_frozen_go_oracle() {
    let fixture = load_fixture();
    assert_eq!(fixture.cases.len(), CASE_COUNT, "recorded case count");
    // EXPORT_CLI_BINARY points the replay at another build (used to measure the
    // red state against the base revision); the gate itself uses the crate's binary.
    let binary = std::env::var("EXPORT_CLI_BINARY")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_symvault").to_owned());
    let binary = binary.as_str();
    // EXPORT_CLI_CASE=<id> narrows a debugging run; the full run is the gate.
    let only = std::env::var("EXPORT_CLI_CASE").ok();
    let mut differences = Vec::new();
    let mut executed = 0usize;
    for case in &fixture.cases {
        if only.as_deref().is_some_and(|id| id != case.id) {
            continue;
        }
        executed += 1;
        differences.extend(replay::replay_case(binary, &fixture.seeds, case));
    }
    if only.is_none() {
        assert_eq!(executed, CASE_COUNT, "every recorded case must execute");
        for (id, _, _) in replay::EXPORT_SYMLINK_REFUSALS {
            assert_eq!(
                fixture.cases.iter().filter(|case| case.id == *id).count(),
                1
            );
        }
        // The allow-list projection must actually have dropped recorded
        // members, otherwise it silences a real archive difference.
        assert!(
            replay::PROJECTED_MEMBERS.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "the backup allow-list projection dropped nothing"
        );
        // Every refused or failed restore in the corpus must have had its
        // destination compared byte for byte, and the later steps that were
        // skipped must be the dependent ones only (review S17-F3).
        assert!(
            replay::REFUSED_DESTINATIONS.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "no refused destination was compared"
        );
        assert!(
            replay::DEPENDENT_SKIPS.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "the corpus has refused restores with follow-up steps, so the dependent skip set \
             cannot be empty"
        );
    }
    if differences.is_empty() {
        return;
    }
    let mut by_class: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for difference in &differences {
        by_class
            .entry(difference.class.as_str())
            .or_default()
            .insert(difference.case.as_str());
    }
    let summary: Vec<String> = by_class
        .iter()
        .map(|(class, cases)| format!("{class}: {} case(s)", cases.len()))
        .collect();
    let differing: std::collections::BTreeSet<&str> = differences
        .iter()
        .map(|difference| difference.case.as_str())
        .collect();
    let mut report = format!(
        "{} difference(s) in {} of {} case(s)\nby class: {}\n",
        differences.len(),
        differing.len(),
        executed,
        summary.join("; ")
    );
    for difference in &differences {
        report.push_str(&format!(
            "- [{}] {}: {}\n",
            difference.class, difference.case, difference.what
        ));
    }
    panic!("{report}");
}

#[cfg(not(unix))]
#[test]
fn export_backup_restore_replay_is_unix_only() {
    // The corpus records Unix permission bits, errno wording and symlink
    // pre-state; the Windows restore variant left the supported scope with
    // #1550/#1551 (docs/adr/0030-approved-restore-and-import-divergences.md).
    eprintln!("SKIP export/backup/restore replay: fixture recorded on a Unix host");
}

/// Declared D1 difference (DIST-005): Rust takes a verified backup before the
/// first mutation of an unmarked vault, so a Rust run leaves the `.symvault-rust`
/// marker in the vault and the archive below `$HOME/.local/state/symvault`.
/// Go does neither; the data-safety contract
/// (`make data-safety-differential`) verifies them, so the Go-parity tree
/// comparisons look past exactly these paths.
fn d1_artifact(path: &std::path::Path) -> bool {
    if path
        .file_name()
        .is_some_and(|name| name == ".symvault-rust")
    {
        return true;
    }
    let text = path.to_string_lossy();
    // `.git/info/exclude` keeps the marker out of `git add --all`; Go-created
    // repositories have no `.git/info`.
    if text.ends_with("/.git/info/exclude") || text.ends_with("/.git/info") {
        return true;
    }
    if text.ends_with(".local/state/symvault") || text.contains(".local/state/symvault/") {
        return true;
    }
    // `.local` and `.local/state` exist only because the backup created them.
    let only = |dir: &std::path::Path, child: &str| {
        std::fs::read_dir(dir).is_ok_and(|entries| {
            let names: Vec<_> = entries.flatten().map(|e| e.file_name()).collect();
            names.len() == 1 && names[0] == child
        })
    };
    (text.ends_with("/.local") && only(path, "state") && only(&path.join("state"), "symvault"))
        || (text.ends_with("/.local/state") && only(path, "symvault"))
}
