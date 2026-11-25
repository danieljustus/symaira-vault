//! V1 slice S17, review finding S17-C1: a restore writes legitimate vault
//! content only.
//!
//! Every case builds a hand-made archive and drives `restore`, which used to be
//! deny-list-shaped: a crafted member such as `.config-secret-migration.json`,
//! `config.yaml.pre-migration`, `.rotation.json`, `.runtime-access.json`,
//! `.oauth-pending/flow.json`, `.quarantine/config.yaml`,
//! `.symvault/device-sessions.json` or an arbitrary root file was written into
//! the vault. A restored migration journal is a *steering* file: S18 treats a
//! non-terminal journal as a first-command trigger, so planting one can drive a
//! later migration, resume or rollback.
//!
//! What this file proves:
//!
//! * every denied state or steering member refuses the **whole** archive, is
//!   reported by name with its class, and leaves the target byte-identical (no
//!   partial application, no silently skipped member);
//! * duplicate members, path traversal, absolute paths and symlink, hardlink,
//!   device and other special entries are rejected before the first write;
//! * the positive control still restores the default archive's classes;
//! * the two opt-in switches admit exactly the root `config.yaml` and root
//!   `mcp-token*` stores — never a nested copy of either;
//! * an archive without `identity.age` is refused before it writes anything.
//!
//! The allow-list itself is `backup_commands::restore_backup`; the Go-parity
//! primitive (`restore_with`) stays the replay path of the recorded corpus.

#[path = "../src/backup_commands.rs"]
#[allow(dead_code)]
mod backup_commands;

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use flate2::{Compression, write::GzEncoder};
use tar::{Builder, EntryType, Header};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");

/// One archive member: a name, an entry type and its bytes.
struct Member {
    name: &'static str,
    kind: EntryType,
    bytes: &'static [u8],
}

fn file(name: &'static str, bytes: &'static [u8]) -> Member {
    Member {
        name,
        kind: EntryType::Regular,
        bytes,
    }
}

fn dir(name: &'static str) -> Member {
    Member {
        name,
        kind: EntryType::Directory,
        bytes: b"",
    }
}

/// A gzip tar archive of `members`, in the order given.
///
/// The name is written into the header field directly (and `Builder::append` is
/// used instead of `append_data`), because the tar crate refuses to *set* a
/// traversal or absolute path: those are exactly the entries a hostile archive
/// carries, and they have to reach the reader to be refused.
fn archive(destination: &Path, members: &[Member]) {
    let file = fs::File::create(destination).expect("create archive");
    let gzip = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(gzip);
    for member in members {
        let mut header = Header::new_gnu();
        header.set_size(member.bytes.len() as u64);
        header.set_mode(if member.kind == EntryType::Directory {
            0o700
        } else {
            0o600
        });
        header.set_entry_type(member.kind);
        let name = member.name.as_bytes();
        assert!(
            name.len() <= 100,
            "test member name too long: {}",
            member.name
        );
        header.as_gnu_mut().expect("a GNU header").name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        builder
            .append(&header, member.bytes)
            .expect("append member");
    }
    let gzip = builder.into_inner().expect("finish tar");
    let mut gzip = gzip;
    gzip.flush().expect("flush gzip");
}

/// A vault-shaped target: the files a restore must not disturb.
fn seeded_target(root: &Path) -> PathBuf {
    let vault = root.join("vault");
    fs::create_dir_all(vault.join("entries")).expect("entries");
    fs::write(vault.join("identity.age"), b"local-identity").expect("identity");
    fs::write(vault.join("config.yaml"), b"vault_dir: local\n").expect("config");
    fs::write(vault.join("entries/local.age"), b"local-entry").expect("entry");
    vault
}

/// Every path under `root` with its bytes, so "unchanged" is exact.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    collect(root, root, &mut out);
    out
}

fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .expect("relative")
            .to_string_lossy()
            .into_owned();
        let meta = fs::symlink_metadata(&path).expect("lstat");
        if meta.is_dir() {
            out.insert(format!("{relative}/"), Vec::new());
            collect(root, &path, out);
        } else {
            out.insert(relative, fs::read(&path).unwrap_or_default());
        }
    }
}

fn assert_refused(root: &Path, vault: &Path, archive: &Path) -> String {
    let before = tree(root);
    let error =
        backup_commands::restore_backup(vault, archive, backup_commands::RestoreOptions::default())
            .expect_err("a crafted archive must be refused");
    assert_eq!(
        before,
        tree(root),
        "a refused restore changed the target: {error}"
    );
    error
}

/// One archive carrying every denied state and steering member.
#[test]
fn every_denied_state_member_refuses_the_whole_archive_and_writes_nothing() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-");
    let vault = seeded_target(&root);
    let crafted = root.join("crafted.tar.gz");
    let state: &[(&'static str, &'static str)] = &[
        (".config-secret-migration.json", "migration-journal"),
        (
            ".config-secret-migration.json.rollback",
            "migration-journal",
        ),
        ("config.yaml.pre-migration", "config-pre-migration"),
        (".hk-migration.json", "migration-journal"),
        (".reencrypt.journal", "reencrypt-journal"),
        (".rotation.json", "rotation"),
        (".runtime-access.json", "runtime-access"),
        (".runtime-access.lock", "runtime-access"),
        (".quotas.json", "runtime-access"),
        (".symvault-migrated", "symvault-state"),
        (".migrated", "symvault-state"),
        (".oauth-pending/flow.json", "oauth-pending"),
        (".quarantine/config.yaml", "quarantine"),
        (".symvault/device-sessions.json", "symvault-state"),
        (
            "versions/.config-secret-migration.json",
            "migration-journal",
        ),
        ("entries/.reencrypt.journal", "reencrypt-journal"),
        ("entries/.quarantine/item.age", "quarantine"),
    ];
    let mut members = vec![
        file("identity.age", b"planted-identity"),
        dir("entries"),
        file("entries/planted.age", b"planted-entry"),
    ];
    for (name, _) in state {
        members.push(file(name, b"planted\n"));
    }
    archive(&crafted, &members);

    let error = assert_refused(&root, &vault, &crafted);
    assert!(error.contains("refused archive"), "{error}");
    assert!(error.contains("No file was written."), "{error}");
    for (name, class) in state {
        assert!(
            error.contains(&format!("  - {name}: denied state ({class})")),
            "{name} is not reported with its class: {error}"
        );
    }
    // The allowed members of the same archive must not be written either: the
    // archive is refused as a whole, not filtered.
    assert!(
        !vault.join("entries/planted.age").exists(),
        "a refused archive wrote its allowed members"
    );
    assert_eq!(
        fs::read(vault.join("identity.age")).expect("identity"),
        b"local-identity"
    );
}

/// A crafted archive can also plant a member that is not vault content at all.
///
/// A sparse `*.age` file outside `entries/` is a **legacy entry** the store
/// itself enumerates (review S17-F2), so it is content here: the round trip in
/// `s17_backup_round2.rs` proves it restores byte-identically. A plaintext
/// script is still refused.
#[test]
fn an_unknown_root_member_refuses_the_archive() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-unknown-");
    let vault = seeded_target(&root);
    let crafted = root.join("crafted.tar.gz");
    archive(
        &crafted,
        &[
            file("identity.age", b"planted-identity"),
            file("evil.sh", b"#!/bin/sh\n"),
            file("nested/notes.md", b"plaintext\n"),
        ],
    );
    let error = assert_refused(&root, &vault, &crafted);
    assert!(error.contains("  - evil.sh: not vault content"), "{error}");
    assert!(
        error.contains("  - nested/notes.md: not vault content"),
        "an archive member outside the allow-list is not reported: {error}"
    );
    assert!(
        !root.join("evil.sh").exists() && !root.join("nested/notes.md").exists(),
        "the archive escaped the vault"
    );
}

/// The last duplicate used to win; now the archive is refused.
#[test]
fn duplicate_members_are_refused() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-dupe-");
    let vault = seeded_target(&root);
    let crafted = root.join("crafted.tar.gz");
    archive(
        &crafted,
        &[
            file("identity.age", b"first"),
            file("entries/planted.age", b"ciphertext"),
            file("identity.age", b"second"),
        ],
    );
    let error = assert_refused(&root, &vault, &crafted);
    assert!(error.contains("duplicate member: identity.age"), "{error}");
    assert_eq!(
        fs::read(vault.join("identity.age")).expect("identity"),
        b"local-identity"
    );
}

/// Traversal, absolute names and special entry types are caught by the pre-pass,
/// so a rejected archive cannot be half-applied.
#[test]
fn traversal_absolute_and_special_entries_are_refused_before_the_first_write() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-types-");
    for (case, name, kind, expected) in [
        (
            "traversal",
            "../escaped",
            EntryType::Regular,
            "path traversal",
        ),
        (
            "absolute",
            "/abs/escaped",
            EntryType::Regular,
            "absolute path",
        ),
        (
            "dotdot",
            "entries/../escaped",
            EntryType::Regular,
            "path traversal",
        ),
        (
            "symlink",
            "entries/link.age",
            EntryType::Symlink,
            "unsupported archive entry type",
        ),
        (
            "hardlink",
            "entries/hard.age",
            EntryType::Link,
            "unsupported archive entry type",
        ),
        (
            "device",
            "entries/dev",
            EntryType::Block,
            "unsupported archive entry type",
        ),
        (
            "fifo",
            "entries/fifo",
            EntryType::Fifo,
            "unsupported archive entry type",
        ),
    ] {
        let vault = seeded_target(&root.join(case));
        let crafted = root.join(format!("{case}.tar.gz"));
        let link = if kind == EntryType::Symlink || kind == EntryType::Link {
            b"identity.age".as_slice()
        } else {
            b"ciphertext".as_slice()
        };
        archive(
            &crafted,
            &[
                file("identity.age", b"planted-identity"),
                Member {
                    name,
                    kind,
                    bytes: link,
                },
            ],
        );
        let before = tree(&root);
        let error = backup_commands::restore_backup(
            &vault,
            &crafted,
            backup_commands::RestoreOptions::default(),
        )
        .expect_err("a special archive must be refused");
        assert!(
            error.contains(expected),
            "{case}: expected {expected:?} in {error}"
        );
        assert_eq!(before, tree(&root), "{case}: the refused restore wrote");
        assert!(
            !vault.join("identity.age").exists()
                || fs::read(vault.join("identity.age")).expect("identity") == b"local-identity",
            "{case}"
        );
    }
}

/// The positive control: the default archive's own classes are restored.
#[test]
fn the_default_archive_classes_still_restore() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-ok-");
    let vault = seeded_target(&root);
    let crafted = root.join("default.tar.gz");
    archive(
        &crafted,
        &[
            file("identity.age", b"restored-identity"),
            file("manifest.age", b"manifest"),
            dir("entries"),
            file("entries/login.age", b"ciphertext"),
            dir("versions"),
            file("versions/0001.age", b"version"),
            dir("templates"),
            file("templates/meeting.age", b"template"),
        ],
    );
    let skipped = backup_commands::restore_backup(
        &vault,
        &crafted,
        backup_commands::RestoreOptions::default(),
    )
    .expect("a default archive restores");
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(
        fs::read(vault.join("entries/login.age")).expect("entry"),
        b"ciphertext"
    );
    assert!(vault.join("versions/0001.age").exists());
    assert!(vault.join("templates/meeting.age").exists());
    // The local config is kept, not replaced: no archived config was written.
    assert_eq!(
        fs::read(vault.join("config.yaml")).expect("config"),
        b"vault_dir: local\n"
    );
}

/// The switches admit the root classes and nothing nested.
#[test]
fn the_switches_admit_only_the_root_config_and_token_classes() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-switches-");
    let vault = seeded_target(&root);
    let crafted = root.join("opt-in.tar.gz");
    archive(
        &crafted,
        &[
            file("identity.age", b"restored-identity"),
            dir("entries"),
            file("entries/login.age", b"ciphertext"),
            file("config.yaml", b"vault_dir: archived\n"),
            file("mcp-token.work", b"tok-canary\n"),
        ],
    );
    // Without the switches both classes are left alone and reported.
    let skipped = backup_commands::restore_backup(
        &vault,
        &crafted,
        backup_commands::RestoreOptions::default(),
    )
    .expect("the default restore accepts the opt-in members it does not write");
    assert_eq!(
        skipped,
        vec!["config.yaml".to_owned(), "mcp-token.work".to_owned()]
    );
    assert_eq!(
        fs::read(vault.join("config.yaml")).expect("config"),
        b"vault_dir: local\n"
    );
    assert!(!vault.join("mcp-token.work").exists());

    // `--with-config` writes the config and still leaves the token alone.
    backup_commands::restore_backup(
        &vault,
        &crafted,
        backup_commands::RestoreOptions {
            with_config: true,
            with_secrets: false,
        },
    )
    .expect("--with-config restores the config");
    assert_eq!(
        fs::read(vault.join("config.yaml")).expect("config"),
        b"vault_dir: archived\n"
    );
    assert!(!vault.join("mcp-token.work").exists());

    // A *nested* config or token is not an opt-in member: it refuses the archive
    // even with the strongest switch.
    let nested = root.join("nested.tar.gz");
    archive(
        &nested,
        &[
            file("identity.age", b"restored-identity"),
            file("entries/config.yaml", b"api_key: canary\n"),
            file("templates/api.token", b"tok-canary\n"),
        ],
    );
    let error = backup_commands::restore_backup(
        &vault,
        &nested,
        backup_commands::RestoreOptions {
            with_config: true,
            with_secrets: true,
        },
    )
    .expect_err("a nested denied member must refuse the archive");
    assert!(
        error.contains("  - entries/config.yaml: denied state (config)"),
        "{error}"
    );
    assert!(
        error.contains("  - templates/api.token: denied state (token)"),
        "{error}"
    );
    assert!(!vault.join("entries/config.yaml").exists());
}

/// An archive without the identity is not a vault: refuse before writing it.
#[test]
fn an_archive_without_the_identity_is_refused_before_the_first_write() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-identity-");
    let vault = seeded_target(&root);
    let crafted = root.join("no-identity.tar.gz");
    archive(
        &crafted,
        &[dir("entries"), file("entries/login.age", b"ciphertext")],
    );
    let error = assert_refused(&root, &vault, &crafted);
    assert!(
        error.contains("missing required file: identity.age"),
        "{error}"
    );
    assert!(!vault.join("entries/login.age").exists());
}

/// The command surface: exit 1, the report on stderr, nothing written.
#[test]
fn the_restore_command_reports_the_refusal_and_writes_nothing() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-c1-cli-");
    let target = root.join("target");
    let crafted = root.join("crafted.tar.gz");
    archive(
        &crafted,
        &[
            file("identity.age", b"planted-identity"),
            file(".config-secret-migration.json", b"{}\n"),
            file("entries/login.age", b"ciphertext"),
        ],
    );
    let mut command = std::process::Command::new(BIN);
    let base = root.to_path_buf();
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base.join("h"))
        .env("XDG_CONFIG_HOME", base.join("h/.config"))
        .env("XDG_DATA_HOME", base.join("h/.data"))
        .env("XDG_STATE_HOME", base.join("h/.state"))
        .env("TMPDIR", &base)
        .env("TZ", "UTC")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        // The guard pair: never the real login keychain, never a real sheet.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("restore")
        .arg(&crafted)
        .arg("--vault")
        .arg(&target)
        .current_dir(&base);
    let output = command.output().expect("run symvault restore");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("refused archive"), "{stderr}");
    assert!(
        stderr.contains(".config-secret-migration.json: denied state (migration-journal)"),
        "{stderr}"
    );
    assert!(stderr.contains("No file was written."), "{stderr}");
    assert!(!target.join("identity.age").exists(), "{stderr}");
    assert!(!target.join("entries/login.age").exists(), "{stderr}");
}
