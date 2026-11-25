//! V1 slice S17, review finding S17-C2: the default backup is deny-checked
//! before it is allow-listed, at every path component.
//!
//! The default archive rule used to accept every path whose *first* component
//! was `identity.age`, `manifest.age`, `entries`, `versions` or `templates`, so
//! a deny-listed file inside an allowed subtree still reached the archive:
//! `entries/config.yaml`, `templates/api.token`, `entries/login.conflict-laptop.age`,
//! `versions/.config-secret-migration.json`. The shared `gitpolicy::deny_class`
//! already classifies those names, and this file proves the writer now applies
//! it first — and prunes a denied directory instead of walking into it.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::Path;

use symvault_sync::backup_writer::{
    BackupMembers, MemberSnapshot, MemberStat, backup_with_snapshot, is_default_backup_member,
};

const CONFIG_CANARY: &str = "api_key: nested-plaintext-canary-0042";
const NESTED_TOKEN_CANARY: &str = "tok-nested-only-canary-0042";

fn write(root: &Path, relative: &str, bytes: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write member");
}

/// A vault with every deny class planted below an allowed root, plus the state
/// files at the root itself.
fn vault(root: &Path) {
    // Vault content that must stay in the archive.
    write(root, "identity.age", "identity");
    write(root, "manifest.age", "manifest");
    write(root, "entries/login.age", "ciphertext");
    write(root, "entries/sub/nested.age", "ciphertext");
    write(root, "versions/0001.age", "version");
    write(root, "templates/meeting.age", "template");
    write(root, "templates/sub/deep.age", "template");

    // Denied names below an allowed root.
    write(root, "entries/config.yaml", CONFIG_CANARY);
    write(root, "entries/sub/config.yaml", CONFIG_CANARY);
    write(root, "templates/api.token", NESTED_TOKEN_CANARY);
    write(root, "entries/login.conflict-laptop.age", "conflict copy");
    write(root, "versions/.config-secret-migration.json", "{}");
    write(root, "entries/.reencrypt.journal", "{}");
    write(root, "entries/.symvault/device-sessions.json", "{}");
    write(root, "entries/.quarantine/item.age", "quarantined");
    write(root, "entries/.oauth-pending/flow.json", "{}");
    write(root, "entries/.runtime-access.json", "{}");
    write(root, "entries/.migrated", "done");

    // Root-level state and the two opt-in classes.
    write(root, "config.yaml", "vault_dir: .\n");
    write(root, "mcp-token.work", "tok-root-canary-0042\n");
    write(root, "mcp-tokens.json", "{\"tokens\":{}}");
    write(root, "mcp-tokens/secondary.json", "{\"tokens\":{}}");
    write(root, ".config-secret-migration.json", "{}");
    write(root, "config.yaml.pre-migration", CONFIG_CANARY);
    write(root, ".hk-migration.json", "{}");
    write(root, ".rotation.json", "{}");
    write(root, ".runtime-access.json", "{}");
    write(root, ".quotas.json", "{}");
    write(root, ".reencrypt.journal", "{}");
    write(root, ".migrated", "done");
    write(root, ".symvault-migrated", "done");
    write(
        root,
        ".quarantine/config.conflict-laptop.yaml",
        CONFIG_CANARY,
    );
    write(root, ".git/config", "[core]");
}

fn members(archive: &Path) -> Vec<String> {
    let file = fs::File::open(archive).expect("archive");
    let decoder = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(decoder);
    tar.entries()
        .expect("entries")
        .map(|entry| {
            entry
                .expect("entry")
                .path()
                .expect("path")
                .to_string_lossy()
                .trim_end_matches('/')
                .to_owned()
        })
        .collect()
}

/// The inflated tar stream, so a canary cannot hide in an unexpected member.
fn raw(archive: &Path) -> Vec<u8> {
    let file = fs::File::open(archive).expect("archive");
    let mut decoder = flate2::read::GzDecoder::new(file);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("inflate");
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The captured bytes of every opt-in member the rule admits — what `plan` and
/// `snapshot` hand the writer after the approval (review S17-F1). Without them a
/// switched archive is refused, which is the point of the closed member set.
fn snapshot_of(root: &Path, rule: BackupMembers) -> Vec<MemberSnapshot> {
    let mut captured = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory).expect("read dir").flatten() {
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("relative").to_path_buf();
            let meta = fs::symlink_metadata(&path).expect("lstat");
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if rule.opt_in_class(&relative).is_some() {
                captured.push(MemberSnapshot {
                    relative: relative.to_string_lossy().replace('\\', "/"),
                    bytes: fs::read(&path).expect("read opt-in member"),
                    stat: MemberStat::of(&meta),
                });
            }
        }
    }
    captured
}

fn backup(root: &Path, destination: &Path, members_rule: BackupMembers) -> Vec<String> {
    let snapshot = snapshot_of(root, members_rule);
    let archive =
        backup_with_snapshot(root, destination, true, members_rule, &snapshot).expect("backup");
    members(&archive.path)
}

/// Every flip of the switch combination: a denied name below an allowed root is
/// never a member, and the archive carries no plaintext canary at all.
#[test]
fn nested_denied_files_never_enter_any_archive() {
    let root = tempfile::tempdir().expect("temp");
    vault(root.path());

    let cases = [
        ("default", BackupMembers::default_allow_list()),
        (
            "config",
            BackupMembers::default_allow_list().with_config(true),
        ),
        (
            "secrets",
            BackupMembers::default_allow_list()
                .with_config(true)
                .with_agent_tokens(true),
        ),
    ];
    for (case, rule) in cases {
        let destination = root.path().join(format!("{case}.tar.gz"));
        let listed = backup(root.path(), &destination, rule);
        let set: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
        for denied in [
            "entries/config.yaml",
            "entries/sub/config.yaml",
            "templates/api.token",
            "entries/login.conflict-laptop.age",
            "versions/.config-secret-migration.json",
            "entries/.reencrypt.journal",
            "entries/.symvault/device-sessions.json",
            "entries/.quarantine/item.age",
            "entries/.oauth-pending/flow.json",
            "entries/.runtime-access.json",
            "entries/.migrated",
            ".config-secret-migration.json",
            "config.yaml.pre-migration",
            ".hk-migration.json",
            ".rotation.json",
            ".runtime-access.json",
            ".quotas.json",
            ".reencrypt.journal",
            ".migrated",
            ".symvault-migrated",
            ".quarantine/config.conflict-laptop.yaml",
            ".git/config",
        ] {
            assert!(
                !set.contains(denied),
                "{case}: denied member {denied} reached the archive: {listed:?}"
            );
        }
        // A denied directory is pruned: neither the directory nor anything below
        // it is walked.
        for pruned in [
            "entries/.quarantine",
            "entries/.symvault",
            "entries/.oauth-pending",
        ] {
            assert!(
                !listed.iter().any(|member| member == pruned),
                "{case}: denied directory {pruned} was archived: {listed:?}"
            );
        }
        // The plaintext canaries are nowhere in the inflated stream.
        let bytes = raw(&destination);
        assert!(
            !contains(&bytes, CONFIG_CANARY),
            "{case}: a nested config value is in the archive"
        );
        assert!(
            !contains(&bytes, NESTED_TOKEN_CANARY),
            "{case}: a nested token value is in the archive"
        );
        // Vault content is still there.
        for kept in [
            "identity.age",
            "manifest.age",
            "entries/login.age",
            "entries/sub/nested.age",
            "versions/0001.age",
            "templates/meeting.age",
            "templates/sub/deep.age",
        ] {
            assert!(
                set.contains(kept),
                "{case}: missing member {kept}: {listed:?}"
            );
        }
        // Every member of the default archive is still on the default
        // allow-list; the switched classes are the documented exception.
        if case == "default" {
            for member in &listed {
                assert!(
                    is_default_backup_member(Path::new(member)),
                    "{case}: member outside the allow-list: {member}"
                );
            }
        }
    }
}

/// The switches keep their documented reach: the root classes only.
#[test]
fn the_switches_add_only_the_root_classes() {
    let root = tempfile::tempdir().expect("temp");
    vault(root.path());

    let default = backup(
        root.path(),
        &root.path().join("plain.tar.gz"),
        BackupMembers::default_allow_list(),
    );
    assert!(!default.iter().any(|member| member == "config.yaml"));
    assert!(!default.iter().any(|member| member.starts_with("mcp-token")));

    let config = backup(
        root.path(),
        &root.path().join("config.tar.gz"),
        BackupMembers::default_allow_list().with_config(true),
    );
    assert!(config.iter().any(|member| member == "config.yaml"));
    assert!(!config.iter().any(|member| member.starts_with("mcp-token")));

    let secrets = backup(
        root.path(),
        &root.path().join("secrets.tar.gz"),
        BackupMembers::default_allow_list()
            .with_config(true)
            .with_agent_tokens(true),
    );
    for expected in [
        "config.yaml",
        "mcp-token.work",
        "mcp-tokens.json",
        "mcp-tokens/secondary.json",
    ] {
        assert!(
            secrets.iter().any(|member| member == expected),
            "missing opt-in member {expected}: {secrets:?}"
        );
    }
    // The plaintext canary is only reachable through the class the switch names:
    // it appears in the root config file, never from a nested copy.
    assert!(
        !secrets.iter().any(|member| member == "entries/config.yaml"),
        "{secrets:?}"
    );
}

/// The data-safety rollback copy is still every file: it exists to restore what
/// a mutation replaced, including `config.yaml`.
#[test]
fn the_rollback_copy_still_carries_every_file() {
    let root = tempfile::tempdir().expect("temp");
    vault(root.path());
    let listed = backup(
        root.path(),
        &root.path().join("safety.tar.gz"),
        BackupMembers::everything(),
    );
    for expected in [
        "config.yaml",
        ".config-secret-migration.json",
        "entries/config.yaml",
    ] {
        assert!(
            listed.iter().any(|member| member == expected),
            "the data-safety copy must carry {expected}: {listed:?}"
        );
    }
}
