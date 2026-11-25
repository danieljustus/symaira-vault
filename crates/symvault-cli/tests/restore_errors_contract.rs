//! IO-002: replay the Go-derived `restore-errors.json` corpus through the Rust
//! `restore` path. Each case compares the user-visible error text and the full
//! resulting file tree (including anything an escape would have created
//! outside the destination) with what production Go recorded.
#[path = "../src/backup_commands.rs"]
#[allow(dead_code)]
mod backup_commands;

use base64::Engine as _;
use flate2::{Compression, write::GzEncoder};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct TarPart {
    b64: String,
    repeat: usize,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    #[serde(default)]
    unix_only: bool,
    /// Why the Unix recording cannot be replayed on Windows (set with `unix_only`).
    #[serde(default)]
    unix_only_reason: String,
    wrap: String,
    #[serde(default)]
    tar_b64: String,
    /// Archives with long runs of one byte: `b64` decoded, `repeat` times.
    #[serde(default)]
    tar_parts: Vec<TarPart>,
    #[serde(default)]
    pre: Vec<Pre>,
    dest: String,
    #[serde(default)]
    missing: bool,
    error: String,
    #[serde(default)]
    error_prefix: String,
    #[serde(default)]
    os_error: bool,
    tree: Vec<Node>,
}

/// Go truncates and writes a restored file in place, so a member whose data
/// ends early leaves a partial file behind. Rust stages each member and
/// renames it into place, so it never publishes (or clobbers with) a partial
/// member. This is an unapproved divergence recorded in the contract matrix,
/// not a parity claim: the paths below exist in Go's tree and not in Rust's.
const GO_PARTIAL_FILES: &[(&str, &str)] = &[
    ("truncated-member-data", "vault/entries/cut"),
    ("exact-limit-member-truncated", "vault/entries/big"),
    // A sparse member whose data section ends before the map is satisfied:
    // Go has already written the bytes it could expand.
    (
        "header-resid/sparse/pax-0.1-data-too-short",
        "vault/entries/spfile",
    ),
    (
        "header-resid/sparse/pax-1.0-short-data",
        "vault/entries/spfile",
    ),
];

#[derive(Deserialize)]
struct Pre {
    path: String,
    kind: String,
    #[serde(default)]
    mode: u32,
    #[serde(default)]
    data: String,
    // Only the unix-only symlink seeds read it; Windows skips those cases.
    #[serde(default)]
    #[cfg_attr(not(unix), allow(dead_code))]
    target: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
struct Node {
    path: String,
    kind: String,
    #[serde(default)]
    mode: u32,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    target: String,
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn wrapped(wrap: &str, tar: &[u8]) -> Vec<u8> {
    match wrap {
        "gzip" => gzip(tar),
        "raw" => tar.to_vec(),
        "gzip-cut" => {
            let packed = gzip(tar);
            packed[..packed.len() / 2].to_vec()
        }
        "gzip-corrupt" => {
            let mut packed = gzip(tar);
            let middle = packed.len() / 2;
            packed[middle] ^= 0xff;
            packed
        }
        "empty" => Vec::new(),
        "gzip-short-header" => gzip(tar)[..6].to_vec(),
        other => panic!("unknown wrap {other}"),
    }
}

#[cfg(unix)]
fn perm(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn perm(_: &fs::Metadata) -> u32 {
    0
}

fn snapshot(root: &Path) -> Vec<Node> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<Node>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path).unwrap();
            // The vault lock file is Rust runtime state the Go recording cannot
            // contain: every first-party mutation of a Rust vault creates it,
            // and S15's deny-list keeps it out of git, backups and scans. It is
            // therefore projected out of the tree comparison, like the harness'
            // own input archive, while every content file still comes from the
            // recording.
            if rel == "input.tar.gz" || rel.ends_with("/.lock") {
                continue;
            }
            if meta.file_type().is_symlink() {
                out.push(Node {
                    path: rel,
                    kind: "symlink".into(),
                    mode: 0,
                    size: 0,
                    sha256: String::new(),
                    target: fs::read_link(&path)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                });
            } else if meta.is_dir() {
                out.push(Node {
                    path: rel,
                    kind: "dir".into(),
                    mode: perm(&meta),
                    size: 0,
                    sha256: String::new(),
                    target: String::new(),
                });
                // A header mode of 0 restores an unreadable directory; the
                // restored mode is recorded above, then the walk may enter it.
                set_mode(&path, perm(&meta) | 0o700);
                visit(root, &path, out);
            } else {
                // Likewise a header mode of 0 restores an unreadable file.
                set_mode(&path, perm(&meta) | 0o600);
                let data = fs::read(&path).unwrap();
                out.push(Node {
                    path: rel,
                    kind: "file".into(),
                    mode: perm(&meta),
                    size: data.len() as i64,
                    sha256: hex::encode(Sha256::digest(&data)),
                    target: String::new(),
                });
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn seed(root: &Path, items: &[Pre]) {
    for item in items {
        let path = root.join(&item.path);
        private_dirs(path.parent().unwrap());
        match item.kind.as_str() {
            "file" => {
                fs::write(&path, &item.data).unwrap();
                set_mode(&path, item.mode);
            }
            "dir" => {
                private_dirs(&path);
                set_mode(&path, item.mode);
            }
            #[cfg(unix)]
            "symlink" => std::os::unix::fs::symlink(&item.target, &path).unwrap(),
            other => panic!("unsupported pre kind {other}"),
        }
    }
}

/// `os.MkdirAll(path, 0700)`, the way the Go generator seeds its roots.
fn private_dirs(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).unwrap();
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

/// Read-only directories seeded by a case must not block cleaning up its root.
#[cfg(unix)]
fn make_writable(root: &Path) {
    if let Ok(entries) = fs::read_dir(root) {
        set_mode(root, 0o700);
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
                make_writable(&path);
            }
        }
    }
}

#[cfg(not(unix))]
fn make_writable(_: &Path) {}

/// What production Go prints for a case whose message ends in host-OS text,
/// when it runs on Windows instead of the Unix host that recorded the corpus.
/// Derived from Go 1.26.6 and corekit v0.18.2 source, not recorded by an
/// oracle run (there is no Windows generator host):
///   * path text is host-separated (`filepath.Join`), so `/` becomes `\\`
///     after `$ROOT` / `$DEST`;
///   * `os.Stat` of a missing path fails in `GetFileAttributesEx` with the
///     system message (`os/stat_windows.go`);
///   * the Windows `SafeMkdirAll` reports `errUnsafePath` ("path is not a
///     regular file") where Unix reports `ENOTDIR`;
///   * `EISDIR` keeps its text: Go maps a refused write-open of a directory to
///     it (`syscall/syscall_windows.go`).
fn windows_expected(unix_error: &str, missing: bool) -> String {
    let mut out = String::new();
    let mut rest = unix_error;
    while let Some(start) = rest.find('$') {
        let (head, tail) = rest.split_at(start);
        out.push_str(head);
        let end = tail.find(':').unwrap_or(tail.len());
        out.push_str(&tail[..end].replace('/', "\\"));
        rest = &tail[end..];
    }
    out.push_str(rest);
    if missing {
        out = out.replace(": stat ", ": GetFileAttributesEx ").replace(
            "no such file or directory",
            "The system cannot find the file specified.",
        );
    }
    if out.contains(": mkdir ") {
        out = out.replace(": not a directory", ": path is not a regular file");
    }
    out
}

/// The error text this host's Go produces for `case`.
fn host_expected_error(case: &Case) -> String {
    if cfg!(unix) || !case.os_error {
        case.error.clone()
    } else {
        windows_expected(&case.error, case.missing)
    }
}

/// Slice S5 (design §5.9.1): `restore` accepts an archive without
/// `config.yaml` and writes a minimal one. These recorded cases therefore gain
/// that node, and two of them no longer fail the way Go did; each expected
/// error is listed, so a different one still fails the replay.
const S5_MINIMAL_CONFIG_CASES: &[(&str, &str)] = &[
    ("missing-config", ""),
    (
        "tar-cut-after-first-header",
        "restore failed: missing entries directory",
    ),
];

fn run_case(case: &Case) -> Result<(), String> {
    let root = tempfile::tempdir().unwrap();
    let root_path: PathBuf = root.path().canonicalize().unwrap();
    fs::create_dir_all(root_path.join("outside")).unwrap();
    set_mode(&root_path.join("outside"), 0o700);
    seed(&root_path, &case.pre);
    let tar = case_tar(case);
    let archive = root_path.join("input.tar.gz");
    if !case.missing {
        fs::write(&archive, wrapped(&case.wrap, &tar)).unwrap();
    }
    let dest = root_path.join(&case.dest);

    // The corpus was recorded under Go's policy, which wrote every archived
    // member including `config.yaml`; D11 (§5.9.1) makes that an opt-in, so the
    // replay asks for the Go policy explicitly and the tree still compares
    // byte for byte. The narrowed default has its own tests
    // (`s17_backup_optin.rs`).
    let actual = match backup_commands::restore_with(
        &dest,
        &archive,
        backup_commands::RestoreOptions {
            with_config: true,
            with_secrets: true,
        },
    ) {
        Ok(_) => String::new(),
        Err(error) => error
            .replace(dest.to_string_lossy().as_ref(), "$DEST")
            .replace(root_path.to_string_lossy().as_ref(), "$ROOT"),
    };
    let mut problems = Vec::new();
    let s5_expected = S5_MINIMAL_CONFIG_CASES
        .iter()
        .find(|(name, _)| *name == case.name)
        .map(|(_, error)| (*error).to_owned());
    let matches = if let Some(expected) = &s5_expected {
        actual == *expected
    } else if !case.error_prefix.is_empty() {
        actual.starts_with(&case.error_prefix) && case.error.starts_with(&case.error_prefix)
    } else {
        actual == host_expected_error(case)
    };
    if !matches {
        problems.push(format!(
            "error differs\n    go:   {:?}\n    rust: {:?}",
            host_expected_error(case),
            actual
        ));
    }
    let mut tree = snapshot(&root_path);
    if s5_expected.is_some() {
        // The minimal config the restore wrote is the divergence itself.
        tree.retain(|node| node.path != "vault/config.yaml" && node.path != "dest/config.yaml");
    }
    make_writable(&root_path);
    let mut expected = case.tree.clone();
    for (name, path) in GO_PARTIAL_FILES {
        if *name == case.name {
            let before = expected.len();
            expected.retain(|node| node.path != *path);
            assert_eq!(
                before,
                expected.len() + 1,
                "{name}: Go partial file missing"
            );
        }
    }
    if !cfg!(unix) {
        for node in tree.iter_mut().chain(expected.iter_mut()) {
            node.mode = 0;
        }
    }
    if tree != expected {
        problems.push(format!(
            "tree differs\n    go:   {expected:?}\n    rust: {tree:?}"
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("{}: {}", case.name, problems.join("\n  ")))
    }
}

/// The recorded tar stream, expanding the run-length `tar_parts` form.
fn case_tar(case: &Case) -> Vec<u8> {
    let decode = |text: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap()
    };
    if case.tar_parts.is_empty() {
        return decode(&case.tar_b64);
    }
    assert!(case.tar_b64.is_empty(), "{}: both tar forms set", case.name);
    let mut tar = Vec::new();
    for part in &case.tar_parts {
        let unit = decode(&part.b64);
        for _ in 0..part.repeat {
            tar.extend_from_slice(&unit);
        }
    }
    tar
}

#[test]
fn restore_errors_and_side_effects_match_go_corpus() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../testdata/port/sync/restore-errors.json"
    ))
    .unwrap();
    assert_eq!(fixture.cases.len(), 290, "corpus size changed");
    let mut failures = Vec::new();
    let mut executed = 0;
    for case in &fixture.cases {
        if case.unix_only && !cfg!(unix) {
            assert!(
                !case.unix_only_reason.is_empty(),
                "{}: unix_only needs a recorded reason",
                case.name
            );
            eprintln!("SKIP {}: {}", case.name, case.unix_only_reason);
            continue;
        }
        executed += 1;
        if let Err(message) = run_case(case) {
            failures.push(message);
        }
    }
    // 290 recorded cases, 14 of them Unix-only: 276 run on Windows, all 290 on Unix.
    assert!(executed >= 276, "only {executed} cases executed");
    assert!(
        failures.is_empty(),
        "{} of {} cases diverge from Go:\n{}",
        failures.len(),
        executed,
        failures.join("\n")
    );
}

fn corpus_case(name: &str) -> Case {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../testdata/port/sync/restore-errors.json"
    ))
    .unwrap();
    fixture
        .cases
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("missing corpus case {name}"))
}

/// Negative controls: the comparator must fail when Go's recorded text or
/// side effects are changed, otherwise a green corpus proves nothing.
#[test]
fn comparator_rejects_a_changed_error_message() {
    let mut case = corpus_case("unsafe-name/a//b");
    run_case(&case).expect("unmodified case matches");
    case.error = case.error.replace("path traversal", "unsafe path");
    assert!(run_case(&case).unwrap_err().contains("error differs"));
}

#[test]
fn comparator_rejects_a_changed_file_tree() {
    let mut case = corpus_case("valid-modes-clamped");
    run_case(&case).expect("unmodified case matches");
    case.tree.retain(|node| node.path != "vault/identity.age");
    assert!(run_case(&case).unwrap_err().contains("tree differs"));
}

#[test]
fn partial_member_exception_is_bounded_to_the_recorded_paths() {
    let case = corpus_case("truncated-member-data");
    // Go left an empty file behind; the exception subtracts exactly that path.
    assert!(
        case.tree
            .iter()
            .any(|node| node.path == "vault/entries/cut")
    );
    let mut tampered = corpus_case("truncated-member-data");
    tampered
        .tree
        .retain(|node| node.path != "vault/entries/cut");
    // Without the Go-side partial file the exception assertion itself fails.
    let result = std::panic::catch_unwind(|| run_case(&tampered));
    assert!(result.is_err(), "exception must not hide an absent Go path");
}

#[test]
fn comparator_rejects_a_changed_os_reason() {
    let mut case = corpus_case("existing-dir-where-file-goes");
    run_case(&case).expect("unmodified case matches");
    case.error = case.error.replace("is a directory", "is a file");
    assert!(run_case(&case).unwrap_err().contains("error differs"));
}

/// The Windows expectation is a pure function of the Unix recording, so it is
/// checked on every host rather than only where the Windows branch runs.
#[test]
fn windows_expectation_is_derived_from_go_source_not_guessed() {
    assert_eq!(
        windows_expected(
            "archive not found: stat $ROOT/input.tar.gz: no such file or directory",
            true
        ),
        "archive not found: GetFileAttributesEx $ROOT\\input.tar.gz: The system cannot find the file specified."
    );
    assert_eq!(
        windows_expected(
            "restore failed: create parent directory: mkdir $DEST/nested: not a directory",
            false
        ),
        "restore failed: create parent directory: mkdir $DEST\\nested: path is not a regular file"
    );
    assert_eq!(
        windows_expected(
            "restore failed: create file: open $DEST/entries/slot: is a directory",
            false
        ),
        "restore failed: create file: open $DEST\\entries\\slot: is a directory"
    );
    assert_eq!(
        windows_expected(
            "restore failed: create vault directory: mkdir $DEST: not a directory",
            false
        ),
        "restore failed: create vault directory: mkdir $DEST: path is not a regular file"
    );
}
