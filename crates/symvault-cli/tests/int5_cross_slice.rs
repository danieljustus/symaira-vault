//! V1 integration branch `v1/int5`: the cross-slice regressions.
//!
//! Each case exists because two approved slices meet on this branch and neither
//! slice's own tests can see the seam:
//!
//! * **S18 × S17 (restore)** — a refused restore must write nothing, and the
//!   S18 first-command migration must not rewrite `config.yaml` before the
//!   restore gets to refuse. `restore` is therefore exempt from the startup hook
//!   (a restore replaces the vault's files wholesale; a restored archive's
//!   plaintext config is migrated by the next command). Both the refusal and the
//!   successful restore are asserted against the local `config.yaml`.
//! * **S18 × S17 (backup)** — the default and `--include-config` archives never
//!   carry `.config-secret-migration.json` or `config.yaml.pre-migration`
//!   (ADR 0047's fixed artefact names), and one backup/restore round trip keeps
//!   a migrated `symvault://` reference and the entry it names consistent.
//! * **S7-fix × S8 (limiter)** — the CLI limiter and the hidden `access` group
//!   share `<vault>/.runtime-access.lock`. The gate's availability check runs
//!   before the limiter (design §5.5 step (2) before step (4)), so a `CI=1`
//!   child can never observe `approval_busy` at the binary: it answers
//!   `approval_unavailable` even with the lock held. This file pins that
//!   ordering; the `approval_busy` half is a unit test beside the limiter
//!   (`crates/symvault-cli/src/value_gate.rs`,
//!   `the_access_group_shares_the_vault_limiter_lock`).
//!
//! Red-before is not available for these cases: the branch they live on is a
//! merge of the two slices, so neither parent had both halves. Every case was
//! instead checked against the pre-fix tree by reverting the one change it
//! covers (see the evidence log for the int5 run).
//!
//! Every vault is a throwaway directory under the test temp root and every child
//! is spawned with `env_clear()` plus the guard pair (`CI=1`,
//! `SYMVAULT_TEST_KEYRING=memory`): never Daniel's `~/.symvault`, never the real
//! login keychain, never an approval sheet.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use flate2::{Compression, write::GzEncoder};
use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::Store;
use symvault_sync::backup_writer::BackupMembers;
use tar::{Builder, EntryType, Header};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
/// A synthetic `mcp.perplexity.api_key`; never a real credential.
const API_KEY: &str = "p-int5-cross-api-key-0042";
const REFERENCE: &str = "symvault://_config/perplexity/api_key#credential";
const MIGRATED_ENTRY: &str = "_config/perplexity/api_key";
const JOURNAL: &str = ".config-secret-migration.json";
const COPY: &str = "config.yaml.pre-migration";
const CRASH_MARKER: &str = ".config-secret-crash-point";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

impl Fixture {
    /// An initialized vault whose `config.yaml` carries one plaintext secret, so
    /// the S18 first-command hook has real work to do on the next command.
    fn with_plaintext_secret(label: &str) -> Self {
        let root = test_temp_root::TempRoot::existing(&format!("symvault-int5-{label}-"));
        fs::create_dir_all(root.join("h")).expect("home");
        let vault = root.join("vault");
        let fixture = Self { root, vault };
        let init = fixture.run(&["init"]);
        assert!(init.status.success(), "init failed: {}", stderr_of(&init));
        fixture.append_config(&format!(
            "mcp:\n  perplexity:\n    api_key: {API_KEY}\n    base_url: https://api.example.invalid\n"
        ));
        fixture
    }

    /// The documented unattended fixture (design §8.1): the opt-in backup asks
    /// the gate, so a gate-off vault is the opt-in path in a non-interactive
    /// process.
    fn gate_off(&self) {
        self.append_config("security:\n  value_approval: off\n");
    }

    fn command(&self) -> Command {
        command(&self.root, &self.vault)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run symvault")
    }

    fn spawn(&self, args: &[&str], env: &[(&str, &str)]) -> std::process::Child {
        let mut command = self.command();
        for (name, value) in env {
            command.env(name, value);
        }
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn symvault")
    }

    fn config_path(&self) -> PathBuf {
        self.vault.join("config.yaml")
    }

    fn config_bytes(&self) -> Vec<u8> {
        fs::read(self.config_path()).expect("config.yaml")
    }

    fn config_text(&self) -> String {
        String::from_utf8(self.config_bytes()).expect("config is UTF-8")
    }

    fn append_config(&self, text: &str) {
        let mut config = self.config_text();
        config.push_str(text);
        fs::write(self.config_path(), config).expect("write config");
    }

    /// The journal phase of an open S18 migration journal, when one exists.
    fn journal_phase(&self) -> Option<String> {
        let bytes = fs::read(self.vault.join(JOURNAL)).ok()?;
        let journal: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        journal["phase"].as_str().map(ToOwned::to_owned)
    }

    /// Waits for the S18 crash marker, then `SIGKILL`s the child (a real kill of
    /// a process this fixture started, never a name- or pattern-based kill).
    fn kill_at(&self, child: &mut std::process::Child) -> String {
        let marker = self.vault.join(CRASH_MARKER);
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Ok(step) = fs::read_to_string(&marker)
                && !step.is_empty()
            {
                child.kill().expect("kill -9");
                child.wait().expect("reap");
                return step;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("the crash marker never appeared: {}", self.vault.display());
    }
}

fn command(root: &Path, vault: &Path) -> Command {
    let home = root.join("h");
    let mut command = Command::new(BIN);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".data"))
        .env("XDG_STATE_HOME", home.join(".state"))
        .env("TMPDIR", root)
        .env("TZ", "UTC")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_NO_ENV_WARNING", "1")
        // The guard pair travels with every child: a `required` gate in a
        // `CI=1` process can never present a sheet, and no real keychain item is
        // read or written.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("--vault")
        .arg(vault)
        .current_dir(root);
    command
}

fn identity(vault: &Path) -> Identity {
    let encrypted = fs::read(vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    decrypt_identity(&encrypted, &passphrase).expect("decrypt identity")
}

fn read_field(vault: &Path, identity: &Identity, path: &str, field: &str) -> Option<String> {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    match store.get(path, identity) {
        Ok(entry) => entry
            .data
            .get(field)
            .map(|value| match value.expose_secret() {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            }),
        Err(symvault_store::StoreError::EntryNotFound(_)) => None,
        Err(error) => panic!("read {path}: {error}"),
    }
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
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

/// The paths whose presence or bytes differ between two snapshots.
fn changed_paths(
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut changed = before
        .iter()
        .filter(|(path, bytes)| after.get(*path) != Some(*bytes))
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    changed.extend(
        after
            .keys()
            .filter(|path| !before.contains_key(*path))
            .cloned(),
    );
    changed.sort();
    changed
}

/// One archive member: a name, an entry type and its bytes.
struct Member {
    name: &'static str,
    kind: EntryType,
    bytes: Vec<u8>,
}

fn file(name: &'static str, bytes: Vec<u8>) -> Member {
    Member {
        name,
        kind: EntryType::Regular,
        bytes,
    }
}

/// A gzip tar archive of `members`, in the order given (the name is written into
/// the header field directly so a denied state member can reach the reader).
fn write_archive(destination: &Path, members: &[Member]) {
    let file = fs::File::create(destination).expect("create archive");
    let gzip = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(gzip);
    for member in members {
        let mut header = Header::new_gnu();
        header.set_size(member.bytes.len() as u64);
        header.set_mode(0o600);
        header.set_entry_type(member.kind);
        let name = member.name.as_bytes();
        assert!(name.len() <= 100, "test member name too long");
        header.as_gnu_mut().expect("a GNU header").name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        builder
            .append(&header, member.bytes.as_slice())
            .expect("append member");
    }
    let mut gzip = builder.into_inner().expect("finish tar");
    use std::io::Write as _;
    gzip.flush().expect("flush gzip");
}

fn archive_members(archive: &Path) -> Vec<String> {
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

// ---------------------------------------------------------------------------
// S18 x S17: restore must not be preceded by a migration
// ---------------------------------------------------------------------------

/// A crafted archive is refused as a whole, the target stays byte-identical, and
/// the refused member set is reported by name — including when the local
/// `config.yaml` holds a plaintext secret the next command would migrate.
///
/// This is the int5 ordering property: without the `restore` exemption the
/// startup hook rewrites `config.yaml` (and creates `_config/` entries) before
/// the restore refuses the archive, so "nothing was written" would be false.
#[test]
fn a_refused_restore_writes_nothing_and_does_not_migrate_first() {
    let fixture = Fixture::with_plaintext_secret("restore-refused");
    let before = tree(&fixture.vault);
    assert!(
        fixture.config_text().contains(API_KEY),
        "the fixture config is not pre-migration: {}",
        fixture.config_text()
    );
    let crafted = fixture.root.join("crafted.tar.gz");
    write_archive(
        &crafted,
        &[
            file("identity.age", b"planted-identity".to_vec()),
            file("entries/planted.age", b"planted-entry".to_vec()),
            file(
                JOURNAL,
                br#"{"schema_version":1,"marker":"planted-journal"}"#.to_vec(),
            ),
            file(COPY, b"planted-copy\n".to_vec()),
        ],
    );

    let restore = fixture.run(&["restore", crafted.to_str().expect("utf8")]);
    assert_eq!(
        restore.status.code(),
        Some(1),
        "a crafted archive must be refused: {}",
        stderr_of(&restore)
    );
    let error = stderr_of(&restore);
    assert!(error.contains("refused archive"), "{error}");
    assert!(error.contains("No file was written."), "{error}");
    assert!(
        error.contains(&format!("  - {JOURNAL}: denied state (migration-journal)")),
        "{error}"
    );
    assert!(
        error.contains(&format!("  - {COPY}: denied state (config-pre-migration)")),
        "{error}"
    );
    let after = tree(&fixture.vault);
    let changed = changed_paths(&before, &after);
    assert!(
        changed.is_empty(),
        "a refused restore changed the target (a migration ran before it): {changed:?}"
    );

    // The next normal command is the one that migrates this vault, and nothing
    // the archive carried steers it: no planted journal is activated (no
    // conflict, no planted member) and the legitimate migration still completes.
    let list = fixture.run(&["list"]);
    assert_eq!(
        list.status.code(),
        Some(0),
        "a planted journal was activated: {}",
        stderr_of(&list)
    );
    // A completed migration leaves a **terminal** journal as evidence; the next
    // command evidence-checks and removes it (design §5.9.2a). The planted one
    // never became that journal.
    let journal = fs::read_to_string(fixture.vault.join(JOURNAL)).expect("terminal journal");
    let phase = serde_json::from_str::<serde_json::Value>(&journal).expect("journal json")["phase"]
        .as_str()
        .expect("phase")
        .to_owned();
    assert_eq!(phase, "complete", "the journal is not terminal: {journal}");
    assert!(
        !journal.contains("planted-journal"),
        "the planted journal was activated: {journal}"
    );
    assert!(
        !fixture.vault.join(COPY).is_file(),
        "the pre-migration copy survived the completed run"
    );
    let list = fixture.run(&["list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr_of(&list));
    assert!(
        !fixture.vault.join(JOURNAL).is_file(),
        "the terminal journal survived the next command"
    );
    for (path, bytes) in tree(&fixture.vault) {
        assert!(
            !String::from_utf8_lossy(&bytes).contains("planted-journal"),
            "the planted journal reached {path}"
        );
    }
    assert!(
        fixture.config_text().contains(REFERENCE),
        "the legitimate migration did not rewrite the config: {}",
        fixture.config_text()
    );
    assert_eq!(
        read_field(
            &fixture.vault,
            &identity(&fixture.vault),
            MIGRATED_ENTRY,
            "credential"
        )
        .as_deref(),
        Some(API_KEY),
    );
}

/// A restore that succeeds also runs once the vault is in place, not before: the
/// local plaintext config is still plaintext when the archive lands, and the next
/// command is what migrates it.
#[test]
fn a_successful_restore_lands_before_the_migration_runs() {
    let fixture = Fixture::with_plaintext_secret("restore-order");
    let local_identity = fs::read(fixture.vault.join("identity.age")).expect("identity");
    let archive = fixture.root.join("round-trip.tar.gz");
    write_archive(
        &archive,
        &[
            file("identity.age", local_identity),
            file("entries/restored.age", b"planted-entry".to_vec()),
        ],
    );

    let restore = fixture.run(&["restore", archive.to_str().expect("utf8")]);
    assert_eq!(
        restore.status.code(),
        Some(0),
        "a valid archive restores: {}",
        stderr_of(&restore)
    );
    // No migration ran before the restore: the document is the one the fixture
    // wrote (plaintext) and no migrated entry exists yet.
    assert!(
        fixture.config_text().contains(API_KEY),
        "the startup hook migrated the config before the restore: {}",
        fixture.config_text()
    );
    assert_eq!(
        read_field(
            &fixture.vault,
            &identity(&fixture.vault),
            MIGRATED_ENTRY,
            "credential"
        ),
        None,
        "the startup hook created the migrated entry before the restore"
    );

    let list = fixture.run(&["list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr_of(&list));
    assert!(
        fixture.config_text().contains(REFERENCE),
        "the next command did not migrate the restored config: {}",
        fixture.config_text()
    );
}

// ---------------------------------------------------------------------------
// S18 x S17: backup never carries the migration artefacts; round trip keeps
// the reference and its entry
// ---------------------------------------------------------------------------

/// The member rule refuses both S18 artefact names directly, in every opt-in
/// combination (design §5.9.1's allow-list, ADR 0047 row 24's fixed names).
#[test]
fn the_backup_member_rule_excludes_both_migration_artefacts() {
    for members in [
        BackupMembers::default_allow_list(),
        BackupMembers::default_allow_list().with_config(true),
        BackupMembers::default_allow_list()
            .with_config(true)
            .with_agent_tokens(true),
    ] {
        for name in [JOURNAL, COPY] {
            assert!(
                !members.is_member(Path::new(name)),
                "{name} is a backup member under {members:?}"
            );
        }
    }
    assert!(
        BackupMembers::default_allow_list()
            .with_config(true)
            .is_member(Path::new("config.yaml")),
        "the opt-in config class stopped admitting config.yaml"
    );
}

/// The store-derived half of the allow-list cannot admit the S18 artefacts by
/// itself — and where the legacy layout *would* admit one by extension, the deny
/// list is what refuses it.
///
/// S17 derives the default content set from `symvault_store::is_entry_path`
/// (`*.age` at any depth, plus `recipients.txt`) instead of naming every member,
/// so the two slices now meet in the enumeration rather than in a list. Neither
/// artefact name carries a `.age` suffix and neither is content — but the legacy
/// rule matches by extension alone, so `config.yaml.pre-migration.age` *is* an
/// entry path. Both facts are pinned here, together with the member rule that
/// keeps the second one harmless in the default and in both opt-in archives.
#[test]
fn the_store_enumeration_does_not_admit_the_migration_artefacts() {
    use symvault_sync::gitpolicy;

    for name in [
        JOURNAL,
        COPY,
        "entries/.config-secret-migration.json",
        "entries/config.yaml.pre-migration",
        "nested/config.yaml.pre-migration",
    ] {
        assert!(
            !symvault_store::is_entry_path(Path::new(name)),
            "{name} is an entry path in the store's enumeration"
        );
        assert!(
            !symvault_store::is_enumerated_content(Path::new(name)),
            "{name} is enumerated content"
        );
    }
    // The enumeration kept both layouts and the recipient authority file.
    assert!(symvault_store::is_entry_path(Path::new("entries/real.age")));
    assert!(symvault_store::is_entry_path(Path::new("legacy.age")));
    assert!(symvault_store::is_enumerated_content(Path::new(
        "recipients.txt"
    )));

    // A legacy-shaped sibling of either artefact *is* content by extension
    // alone, so the deny list — not the enumeration — has to refuse it. This is
    // the seam: the derived set is an allow-list on top of a deny-list that must
    // stay complete.
    for hidden in [
        "config.yaml.pre-migration.age",
        ".config-secret-migration.json.age",
        "entries/config.yaml.pre-migration.age",
    ] {
        assert!(
            symvault_store::is_entry_path(Path::new(hidden)),
            "the legacy extension rule changed: {hidden}"
        );
        assert!(
            gitpolicy::deny_class_any_component(hidden).is_some(),
            "{hidden} has no deny class"
        );
        for members in [
            BackupMembers::default_allow_list(),
            BackupMembers::default_allow_list().with_config(true),
            BackupMembers::default_allow_list()
                .with_config(true)
                .with_agent_tokens(true),
        ] {
            assert!(
                !members.is_member(Path::new(hidden)),
                "{hidden} is a backup member under {members:?}"
            );
        }
    }
}

/// One interrupted migration, then the default and the opt-in archive, then a
/// restore: the artefacts never ride along and the reference plus the entry it
/// names survive the round trip.
#[test]
fn a_backup_and_restore_round_trip_keeps_a_migrated_reference_consistent() {
    let fixture = Fixture::with_plaintext_secret("backup-round-trip");
    fixture.gate_off();

    // A real kill at G3's end leaves exactly the state a backup could catch:
    // a non-terminal journal, the 0600 copy and a reference-only config.
    let mut child = fixture.spawn(&["list"], &[("SYMVAULT_TEST_CRASH_AT", "after_g3")]);
    let step = fixture.kill_at(&mut child);
    assert_eq!(step, "after_g3");
    assert!(
        fixture.vault.join(JOURNAL).is_file(),
        "the interrupted migration left no journal"
    );
    assert!(
        fixture.vault.join(COPY).is_file(),
        "the interrupted migration left no copy"
    );

    // The default backup does not resume the migration (branch int5 exempts
    // `backup`: it is a read-only snapshot, so it archives exactly the state it
    // finds). The journal and the 0600 copy therefore still exist after it and
    // the member rule is what keeps them out of the archive — the exclusion is
    // exercised, not vacuous.
    let archive = fixture.root.join("default");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    assert!(
        fixture.vault.join(JOURNAL).is_file() && fixture.vault.join(COPY).is_file(),
        "a backup resumed the migration instead of snapshotting the vault"
    );
    let archive = fixture.root.join("default.tar.gz");
    let members = archive_members(&archive);
    for denied in [JOURNAL, COPY, "config.yaml"] {
        assert!(
            !members.iter().any(|member| member == denied),
            "the archive carries {denied}: {members:?}"
        );
    }
    let migrated_member = format!("entries/{MIGRATED_ENTRY}.age");
    assert!(
        members.iter().any(|member| member == &migrated_member),
        "the archive does not carry the migrated entry: {members:?}"
    );

    // The opt-in config class adds the reference-only document and nothing else.
    let config_archive = fixture.root.join("with-config");
    let backup = fixture.run(&[
        "backup",
        config_archive.to_str().expect("utf8"),
        "--include-config",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let config_archive = fixture.root.join("with-config.tar.gz");
    let members = archive_members(&config_archive);
    assert!(
        members.iter().any(|member| member == "config.yaml"),
        "the opt-in archive has no config.yaml: {members:?}"
    );
    for denied in [JOURNAL, COPY] {
        assert!(
            !members.iter().any(|member| member == denied),
            "the opt-in archive carries {denied}: {members:?}"
        );
    }

    // Round trip into a fresh vault: the config holds the reference, the entry it
    // names holds the value, and the reference resolves to it.
    let target_root = test_temp_root::TempRoot::existing("symvault-int5-target-");
    fs::create_dir_all(target_root.join("h")).expect("home");
    let target = target_root.join("vault");
    let init = command(&target_root, &target)
        .arg("init")
        .output()
        .expect("init");
    assert!(init.status.success(), "{}", stderr_of(&init));

    let restore = command(&target_root, &target)
        .args([
            "restore",
            config_archive.to_str().expect("utf8"),
            "--with-config",
        ])
        .output()
        .expect("restore");
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    let restored = fs::read_to_string(target.join("config.yaml")).expect("restored config");
    assert!(
        restored.contains(REFERENCE),
        "the restored config lost the reference: {restored}"
    );
    assert!(
        !restored.contains(API_KEY),
        "the restored config carries a plaintext value: {restored}"
    );
    assert_eq!(
        read_field(&target, &identity(&target), MIGRATED_ENTRY, "credential").as_deref(),
        Some(API_KEY),
        "the restored entry does not hold the value the reference names"
    );
    let get = command(&target_root, &target)
        .args(["config", "get", "mcp.perplexity.api_key"])
        .output()
        .expect("config get");
    assert_eq!(get.status.code(), Some(0), "{}", stderr_of(&get));
    assert_eq!(stdout_of(&get).trim(), REFERENCE);
}

// ---------------------------------------------------------------------------
// S7-fix x S8: one limiter lock, and the availability check that comes first
// ---------------------------------------------------------------------------

/// The hidden `access` group and every other CLI gate share
/// `<vault>/.runtime-access.lock`, but the gate checks availability before it
/// ever takes that lock (design §5.5 step (2) before step (4)). A `CI=1` child
/// therefore answers `approval_unavailable` — not `approval_busy` — even while a
/// gated call holds the lock; the `approval_busy` half is pinned by the
/// `value_gate` unit test `the_access_group_shares_the_vault_limiter_lock`.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_held_limiter_lock_still_refuses_access_with_approval_unavailable() {
    let fixture = Fixture::with_plaintext_secret("access-busy");
    // The entry the `access` group reveals, written through the store.
    let vault_identity = identity(&fixture.vault);
    {
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&fixture.vault),
            &vault_identity,
        )
        .expect("open vault");
        store
            .write_new_entry(
                "s8/login",
                &symvault_store::Entry {
                    data: BTreeMap::from([(
                        "password".to_owned(),
                        serde_json::json!("s8-canary-int5"),
                    )])
                    .into(),
                    ..symvault_store::Entry::default()
                },
                &vault_identity,
            )
            .expect("seed entry");
    }
    let fields = fixture.run(&["access", "fields", "s8/login", "--json"]);
    assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));
    let token = serde_json::from_str::<serde_json::Value>(&stdout_of(&fields))
        .expect("fields json")["version"]
        .as_str()
        .expect("version token")
        .to_owned();

    // A gated call in another process holds the vault's one lock.
    let lock_path = fixture.vault.join(symvault_core::gate::LIMITER_LOCK_FILE);
    let holder = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .expect("open the limiter lock");
    holder.try_lock().expect("hold the limiter lock");

    let reveal = fixture.run(&[
        "access",
        "reveal",
        "s8/login",
        "--field",
        "password",
        "--expect-version",
        &token,
        "--json",
    ]);
    assert_eq!(reveal.status.code(), Some(5), "{}", stdout_of(&reveal));
    assert!(
        stderr_of(&reveal).is_empty(),
        "the group answers in JSON only: {}",
        stderr_of(&reveal)
    );
    let document: serde_json::Value =
        serde_json::from_str(&stdout_of(&reveal)).expect("one JSON document");
    assert_eq!(
        document["error"]["code"], "approval_unavailable",
        "availability precedes the limiter (design §5.5 step (2) before (4))"
    );
    assert!(!stdout_of(&reveal).contains("s8-canary-int5"));

    drop(holder);
    // With the lock released the answer is unchanged: the refusal was the
    // missing method, not the lock.
    let reveal = fixture.run(&[
        "access",
        "reveal",
        "s8/login",
        "--field",
        "password",
        "--expect-version",
        &token,
        "--json",
    ]);
    let document: serde_json::Value =
        serde_json::from_str(&stdout_of(&reveal)).expect("one JSON document");
    assert_eq!(document["error"]["code"], "approval_unavailable");
}

// ---------------------------------------------------------------------------
// S18 x S8: the hidden `access` group obeys the first-command migration rule
// ---------------------------------------------------------------------------

/// INT5-F1: `run_cli` hands an `access` argv to `access_commands::intercept`
/// before clap *and* before the S18 startup hook, so the group could run against
/// a plaintext document or a conflicting journal while every other value command
/// was migrated or refused. The group runs the same startup rule first and
/// answers a refusal with its own envelope.
#[test]
fn the_hidden_access_group_obeys_the_first_command_migration_rule() {
    // (a) A pending plaintext document is migrated before dispatch: `access
    // status` is enough, because it is the first command of this vault.
    let migrated = Fixture::with_plaintext_secret("access-migrates");
    let status = migrated.run(&["access", "status", "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr_of(&status));
    assert!(status.stderr.is_empty(), "{}", stderr_of(&status));
    assert_eq!(
        migrated.journal_phase().as_deref(),
        Some("complete"),
        "`access` did not run the first-command migration"
    );
    let config = migrated.config_text();
    assert!(!config.contains(API_KEY), "{config}");
    assert!(config.contains(REFERENCE), "{config}");
    assert_eq!(
        read_field(
            &migrated.vault,
            &identity(&migrated.vault),
            MIGRATED_ENTRY,
            "credential"
        )
        .as_deref(),
        Some(API_KEY),
        "the migration did not create the entry the document references"
    );
    // The second `access` command reads the migrated vault the way the metadata
    // surface always has.
    let fields = migrated.run(&["access", "fields", MIGRATED_ENTRY, "--json"]);
    assert_eq!(fields.status.code(), Some(0), "{}", stderr_of(&fields));

    // (b) A conflicting journal refuses the group before anything is read: one
    // JSON document on stdout, empty stderr, exit 9, and no value released.
    let conflict = Fixture::with_plaintext_secret("access-conflict");
    let mut child = conflict.spawn(&["list"], &[("SYMVAULT_TEST_CRASH_AT", "after_g3")]);
    assert_eq!(conflict.kill_at(&mut child), "after_g3");
    assert_eq!(
        conflict.journal_phase().as_deref(),
        Some("config_rewritten")
    );
    let edited = format!("{}# a hand edit\n", conflict.config_text());
    fs::write(conflict.config_path(), &edited).expect("edit the rewritten config");
    // The crash marker is a test artefact the next startup removes (ADR 0047
    // rule `run`); clear it so the tree comparison covers the command's writes
    // only.
    fs::remove_file(conflict.vault.join(CRASH_MARKER)).expect("clear the crash marker");
    let before = tree(&conflict.vault);

    let calls: [(&str, &[&str]); 2] = [
        ("fields", &["access", "fields", MIGRATED_ENTRY, "--json"]),
        (
            "reveal",
            &[
                "access",
                "reveal",
                MIGRATED_ENTRY,
                "--field",
                "credential",
                "--expect-version",
                "0123456789abcdef",
                "--json",
            ],
        ),
    ];
    for (label, args) in calls {
        let out = conflict.run(args);
        assert_eq!(out.status.code(), Some(9), "{label}: {}", stderr_of(&out));
        assert!(
            out.stderr.is_empty(),
            "{label} wrote to stderr: {}",
            stderr_of(&out)
        );
        let envelope: serde_json::Value =
            serde_json::from_str(&stdout_of(&out)).expect("one JSON envelope on stdout");
        assert_eq!(
            envelope["error"]["code"], "config_migration_conflict",
            "{label}: {envelope}"
        );
        assert_eq!(envelope["error"]["exit_code"], 9, "{label}: {envelope}");
        assert_eq!(envelope["schema_version"], 1, "{label}: {envelope}");
        assert!(
            !stdout_of(&out).contains(API_KEY),
            "{label} released a value: {}",
            stdout_of(&out)
        );
    }
    assert_eq!(
        tree(&conflict.vault),
        before,
        "a refused access command changed the vault (config, entries, copy or audit)"
    );

    // The conflict is the migration's, not the group's: the ordinary command
    // reports the same state, so the group did not invent a second answer.
    let list = conflict.run(&["list"]);
    assert_eq!(list.status.code(), Some(9), "{}", stderr_of(&list));
    assert!(
        stderr_of(&list).contains("config_migration_conflict"),
        "{}",
        stderr_of(&list)
    );
}

// ---------------------------------------------------------------------------
// S18 x S17: the opt-in backup classifies sequence and plural plaintext
// ---------------------------------------------------------------------------

/// INT5-F2: `backup --include-config` consumes the same S18 classifier the mask,
/// the migration and the Git scans use. A config whose only plaintext values are
/// a provider sequence and a secret-valued plural is refused by key name, with
/// no archive and no manifest; the reference-only version of the same shapes is
/// accepted (and warns), and `--include-secrets` is the deliberate opt-in.
#[test]
fn the_opt_in_backup_classifies_sequence_and_plural_plaintext() {
    const KEY_ONE: &str = "p-int5-seq-key-5001";
    const KEY_TWO: &str = "p-int5-seq-key-5002";
    const PROVIDER_TOKEN: &str = "t-int5-provider-token-5003";
    const ROTATION_SECRET: &str = "s-int5-rotation-secret-5004";
    const CANARIES: [&str; 4] = [KEY_ONE, KEY_TWO, PROVIDER_TOKEN, ROTATION_SECRET];
    const KEYS: [&str; 4] = [
        "mcp.perplexity.api_keys.0",
        "mcp.perplexity.api_keys.1",
        "mcp.providers.0.token",
        "mcp.rotation.secrets.0",
    ];

    let plaintext = format!(
        "mcp:\n  perplexity:\n    api_keys:\n      - {KEY_ONE}\n      - {KEY_TWO}\n    base_url: https://api.example.invalid\n  providers:\n    - name: first\n      token: {PROVIDER_TOKEN}\n  rotation:\n    secrets:\n      - {ROTATION_SECRET}\n"
    );
    let references = "mcp:\n  perplexity:\n    api_keys:\n      - symvault://_config/perplexity/api_keys/0#credential\n      - symvault://_config/perplexity/api_keys/1#credential\n    base_url: https://api.example.invalid\n  providers:\n    - name: first\n      token: symvault://_config/providers/0/token#credential\n  rotation:\n    secrets:\n      - symvault://_config/rotation/secrets/0#credential\n";

    // `backup` is exempt from the startup migration (int5), so the classifier
    // sees exactly the document the operator wrote.
    let fixture = Fixture::with_plaintext_secret("backup-sequence");
    let seeded = format!(
        "mcp:\n  perplexity:\n    api_key: {API_KEY}\n    base_url: https://api.example.invalid\n"
    );
    let base = fixture.config_text();
    assert!(
        base.contains(&seeded),
        "the seeded block is missing: {base}"
    );
    fs::write(fixture.config_path(), base.replace(&seeded, &plaintext))
        .expect("write the sequence/plural config");
    fixture.gate_off();

    // (a) Plaintext: refused, key names only, nothing written.
    let refused = fixture.root.join("sequence-refused");
    let backup = fixture.run(&[
        "backup",
        refused.to_str().expect("utf8"),
        "--include-config",
    ]);
    assert_eq!(backup.status.code(), Some(1), "{}", stderr_of(&backup));
    let stderr = stderr_of(&backup);
    assert!(stderr.contains("config_has_secrets"), "{stderr}");
    for key in KEYS {
        assert!(
            stderr.contains(key),
            "the refusal must name {key}: {stderr}"
        );
    }
    let printed = format!("{}{}", stdout_of(&backup), stderr);
    for canary in CANARIES {
        assert!(
            !printed.contains(canary),
            "the refusal leaked {canary}: {printed}"
        );
    }
    assert!(
        !fixture.root.join("sequence-refused.tar.gz").exists(),
        "a refused backup wrote an archive"
    );
    assert!(
        !fixture.root.join("sequence-refused.manifest.json").exists(),
        "a refused backup wrote a manifest"
    );

    // (b) The same shapes as references are configuration: the opt-in class
    // adds the document and warns, and no value is named.
    fs::write(
        fixture.config_path(),
        fixture.config_text().replace(&plaintext, references),
    )
    .expect("write the reference-only config");
    let accepted = fixture.root.join("sequence-references");
    let backup = fixture.run(&[
        "backup",
        accepted.to_str().expect("utf8"),
        "--include-config",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    assert!(
        stderr_of(&backup).contains("Warning: Including config.yaml"),
        "{}",
        stderr_of(&backup)
    );
    let members = archive_members(&fixture.root.join("sequence-references.tar.gz"));
    assert!(
        members.iter().any(|member| member == "config.yaml"),
        "the opt-in archive has no config.yaml: {members:?}"
    );
    for canary in CANARIES {
        assert!(
            !stderr_of(&backup).contains(canary) && !stdout_of(&backup).contains(canary),
            "the opt-in run leaked {canary}"
        );
    }

    // (c) `--include-secrets` is the deliberate opt-in: it succeeds and names
    // the same keys, still without a value.
    fs::write(
        fixture.config_path(),
        fixture.config_text().replace(references, &plaintext),
    )
    .expect("restore the plaintext config");
    let opted_in = fixture.root.join("sequence-opted-in");
    let backup = fixture.run(&[
        "backup",
        opted_in.to_str().expect("utf8"),
        "--include-secrets",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let stderr = stderr_of(&backup);
    for key in KEYS {
        assert!(stderr.contains(key), "the opt-in must name {key}: {stderr}");
    }
    let printed = format!("{}{}", stdout_of(&backup), stderr);
    for canary in CANARIES {
        assert!(
            !printed.contains(canary),
            "the opt-in leaked {canary}: {printed}"
        );
    }
    let members = archive_members(&fixture.root.join("sequence-opted-in.tar.gz"));
    assert!(
        members.iter().any(|member| member == "config.yaml"),
        "{members:?}"
    );
}

/// S18-F6/F7/F8 × S17: a config the classifier cannot understand cannot be
/// proven free of plaintext secrets, so the opt-in backup refuses it exactly
/// like a document with named plaintext leaves — `config_has_secrets`, no
/// archive, no manifest, no value in the refusal.
#[test]
fn the_opt_in_backup_refuses_an_unclassifiable_config() {
    const CANARIES: [&str; 5] = [
        "p-f6-backup-key",
        "p-f7-backup-set",
        "p-f8-backup-str",
        "p-control-backup-del",
        "p-control-backup-nel",
    ];
    // The constructs sit under top-level names the typed config ignores, so the
    // document still loads (and `value_approval: off` is honoured): the refusal
    // below is the content classifier, not a config-load failure.
    let documents = [
        "extra_map:\n  ? [provider, primary]\n  : {token: p-f6-backup-key}\n",
        "extra_set: !!set\n  p-f7-backup-set:\n",
        "extra_key: !!str {nested: p-f8-backup-str}\n",
        "extra_map:\n  \"a\\x7Fb\": p-control-backup-del\n",
        "extra_map:\n  \"a\\u0085b\": p-control-backup-nel\n",
    ];
    for (index, document) in documents.iter().enumerate() {
        let fixture = Fixture::with_plaintext_secret(&format!("backup-opaque-{index}"));
        let seeded = format!(
            "mcp:\n  perplexity:\n    api_key: {API_KEY}\n    base_url: https://api.example.invalid\n"
        );
        let base = fixture.config_text();
        assert!(base.contains(&seeded), "the seeded block is missing");
        fs::write(fixture.config_path(), base.replace(&seeded, document))
            .expect("write the opaque config");
        fixture.gate_off();

        let target = fixture.root.join(format!("opaque-refused-{index}"));
        let backup = fixture.run(&["backup", target.to_str().expect("utf8"), "--include-config"]);
        assert_eq!(
            backup.status.code(),
            Some(1),
            "{document}: {}",
            stderr_of(&backup)
        );
        let stderr = stderr_of(&backup);
        assert!(stderr.contains("config_has_secrets"), "{stderr}");
        assert!(
            stderr.contains("cannot be analysed"),
            "the refusal must say why: {stderr}"
        );
        let printed = format!("{}{}", stdout_of(&backup), stderr);
        for canary in CANARIES {
            assert!(!printed.contains(canary), "the refusal leaked {canary}");
        }
        assert!(
            !fixture
                .root
                .join(format!("opaque-refused-{index}.tar.gz"))
                .exists(),
            "a refused backup wrote an archive"
        );
        assert!(
            !fixture
                .root
                .join(format!("opaque-refused-{index}.manifest.json"))
                .exists(),
            "a refused backup wrote a manifest"
        );
    }
}
