//! V1 slice S17, fix round 2: the closed opt-in member set, the derived content
//! allow-list and the immutable archive capture.
//!
//! Round-2 review findings this file proves (each case fails on the round-1
//! candidate):
//!
//! * **S17-F1** — an opt-in member that appears **after** the plan is refused
//!   and never read. The approved member set is closed: an empty plan plus a
//!   `config.yaml` created before the write aborts with no archive, and a new
//!   `mcp-token*` file created after a non-empty approval aborts too, without a
//!   single byte of it being read.
//! * **S17-F2** — the default archive carries `recipients.txt` (multi-device
//!   authority) and legacy `*.age` entries at any depth, and a restore writes
//!   them back byte-identically; the rule is derived from the store's own entry
//!   enumeration, not from a hand-written list.
//! * **S17-F4** — the restore validates and extracts one private capture of the
//!   archive, so an archive replaced between the two passes cannot plant a
//!   member.
//!
//! The S17-F3 replay assertions live in `export_backup_restore_contract.rs`;
//! no frozen recording is edited by either file.

#[path = "../src/backup_commands.rs"]
#[allow(dead_code)]
mod backup_commands;

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::cell::RefCell;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use backup_commands::{BackupApproval, BackupOptions, BackupPlan, BackupReport};

/// The opt-in content-read counter is process-wide, so the cases that assert on
/// it run one at a time; a parallel case's reads must not be misattributed.
static READ_COUNTER: Mutex<()> = Mutex::new(());

fn counter_lock() -> MutexGuard<'static, ()> {
    READ_COUNTER
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

const CONFIG: &str = "vault_dir: .\nmcp:\n  perplexity:\n    api_key: canary-value-0042\n";
const TOKENS: &str = "{\"version\":2,\"tokens\":{\"work\":\"tok-canary-0042\"}}";
const TOKEN_FILE: &str = "tok-canary-0042\n";
const LATE_TOKEN: &str = "tok-late-canary-0043\n";
const RECIPIENTS: &str = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n\
     age1zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n";

/// An approval that approves, and records the member set it was asked about.
#[derive(Default)]
struct RecordingApproval {
    approved: RefCell<Vec<String>>,
    released: RefCell<bool>,
}

impl RecordingApproval {
    fn new() -> Self {
        Self::default()
    }

    fn approved(&self) -> Vec<String> {
        self.approved.borrow().clone()
    }
}

impl BackupApproval for RecordingApproval {
    fn approve(&self, plan: &BackupPlan) -> Result<(), String> {
        *self.approved.borrow_mut() = plan
            .opt_in
            .iter()
            .map(|member| member.label.clone())
            .collect();
        Ok(())
    }

    fn release(&self, _plan: &BackupPlan) -> Result<(), String> {
        *self.released.borrow_mut() = true;
        Ok(())
    }
}

fn secrets_options() -> BackupOptions {
    BackupOptions {
        include_config: true,
        include_secrets: true,
    }
}

fn archive_path(destination: &Path) -> PathBuf {
    if destination
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(b".tar.gz")
    {
        destination.to_path_buf()
    } else {
        PathBuf::from(format!("{}.tar.gz", destination.display()))
    }
}

fn manifest_path(destination: &Path) -> PathBuf {
    PathBuf::from(format!(
        "{}.manifest.json",
        archive_path(destination).display()
    ))
}

/// A vault with one entry and, optionally, the two opt-in classes.
fn vault(root: &Path, opt_in: bool) {
    fs::create_dir_all(root.join("entries")).expect("entries");
    fs::write(root.join("identity.age"), b"identity").expect("identity");
    fs::write(root.join("manifest.age"), b"manifest").expect("manifest");
    fs::write(root.join("entries/login.age"), b"ciphertext").expect("entry");
    if opt_in {
        fs::write(root.join("config.yaml"), CONFIG).expect("config");
        fs::write(root.join("mcp-tokens.json"), TOKENS).expect("tokens");
        fs::write(root.join("mcp-token.work"), TOKEN_FILE).expect("token");
    }
}

// ---------------------------------------------------------------------------
// S17-F1 — the approved opt-in member set is closed.
// ---------------------------------------------------------------------------

/// The empty-plan race: `--include-config` was given, no config existed at plan
/// time, and one appears before the write. Round 1 archived it in plaintext with
/// no approval and no `config_has_secrets` check.
#[test]
fn a_config_that_appears_after_an_empty_plan_aborts_the_backup() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir, false);
    let options = BackupOptions {
        include_config: true,
        include_secrets: false,
    };

    // What `run` does for a default-only plan: no approval, no content read.
    let plan = backup_commands::plan(&vault_dir, options).expect("plan");
    assert!(plan.is_empty(), "the config must not be part of the plan");

    // The member appears in the window between the plan and the write.
    fs::write(vault_dir.join("config.yaml"), CONFIG).expect("late config");
    let snapshot = backup_commands::snapshot(&vault_dir, &plan).expect("empty snapshot");
    assert!(snapshot.is_empty(), "the empty plan captures nothing");

    let reads_before = backup_commands::opt_in_content_reads();
    let destination = temp.path().join("late-config");
    let error =
        backup_commands::execute(&vault_dir, &destination, true, &plan, &snapshot, Vec::new())
            .expect_err("an unplanned config must abort the backup");

    assert!(
        error.contains("config.yaml (config) appeared after the approval"),
        "the refusal must name the member and its class: {error}"
    );
    assert!(
        error.contains("backup failed:"),
        "the CLI's error vocabulary: {error}"
    );
    assert_eq!(
        backup_commands::opt_in_content_reads(),
        reads_before,
        "the unplanned config was read; it must never be opened"
    );
    assert!(
        !archive_path(&destination).exists(),
        "the abort left an archive behind"
    );
    assert!(
        !manifest_path(&destination).exists(),
        "the abort left a manifest behind"
    );
}

/// The non-empty case: a token store created after the approval is refused and
/// never read, and the approval named exactly the members it covered.
#[test]
fn a_token_that_appears_after_the_approval_aborts_without_being_read() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir, true);
    let options = secrets_options();

    let plan = backup_commands::plan(&vault_dir, options).expect("plan");
    let approval = RecordingApproval::new();
    approval.approve(&plan).expect("approve");
    let snapshot = backup_commands::snapshot(&vault_dir, &plan).expect("snapshot");
    assert_eq!(
        approval.approved(),
        vec![
            "config.yaml".to_owned(),
            "mcp-token.work".to_owned(),
            "mcp-tokens.json".to_owned()
        ],
        "the approval binds exactly the planned members"
    );

    // A second token store appears after the grant.
    fs::write(vault_dir.join("mcp-token.late"), LATE_TOKEN).expect("late token");
    let reads_before = backup_commands::opt_in_content_reads();
    let destination = temp.path().join("late-token");
    let error =
        backup_commands::execute(&vault_dir, &destination, true, &plan, &snapshot, Vec::new())
            .expect_err("an unapproved token must abort the backup");

    assert!(
        error.contains("mcp-token.late (agent-tokens) appeared after the approval"),
        "{error}"
    );
    assert_eq!(
        backup_commands::opt_in_content_reads(),
        reads_before,
        "the unapproved token was read; it must never be opened"
    );
    assert!(
        !archive_path(&destination).exists() && !manifest_path(&destination).exists(),
        "the abort left an archive or manifest behind"
    );
}

/// A planned member keeps working: the closed set is not a refusal of approval.
#[test]
fn the_planned_opt_in_members_still_archive() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir, true);
    let approval = RecordingApproval::new();
    let destination = temp.path().join("opt-in");
    let report: BackupReport =
        backup_commands::run(&vault_dir, &destination, true, secrets_options(), &approval)
            .expect("a planned opt-in backup still succeeds");
    assert!(report.archive.members.iter().any(|m| m == "config.yaml"));
    assert!(report.archive.members.iter().any(|m| m == "mcp-token.work"));
    assert!(archive_path(&destination).exists());
}

// ---------------------------------------------------------------------------
// S17-F2 — the default content set is derived from the store's enumeration.
// ---------------------------------------------------------------------------

/// A default backup carries `recipients.txt` and legacy `*.age` entries, omits
/// the opt-in and control-state classes, and restores the multi-recipient file
/// and the legacy entries byte-identically.
#[test]
fn a_default_backup_round_trips_recipients_and_legacy_entries() {
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    fs::create_dir_all(vault_dir.join("entries/nested")).expect("entries");
    fs::create_dir_all(vault_dir.join("versions")).expect("versions");
    fs::create_dir_all(vault_dir.join("templates")).expect("templates");
    fs::create_dir_all(vault_dir.join("legacy/deeper")).expect("legacy");
    fs::write(vault_dir.join("identity.age"), b"identity").expect("identity");
    fs::write(vault_dir.join("manifest.age"), b"manifest").expect("manifest");
    fs::write(vault_dir.join("entries/login.age"), b"entry-bytes").expect("entry");
    fs::write(vault_dir.join("entries/nested/work.age"), b"nested-entry").expect("entry");
    fs::write(vault_dir.join("versions/0001.age"), b"version-bytes").expect("version");
    fs::write(vault_dir.join("templates/meeting.age"), b"template-bytes").expect("template");
    fs::write(vault_dir.join("recipients.txt"), RECIPIENTS).expect("recipients");
    fs::write(vault_dir.join("legacy/banking.age"), b"legacy-bytes").expect("legacy");
    fs::write(vault_dir.join("legacy/deeper/notes.age"), b"legacy-nested").expect("legacy");
    // Control state and the opt-in classes stay out of a default archive.
    fs::write(vault_dir.join("config.yaml"), CONFIG).expect("config");
    fs::write(vault_dir.join("mcp-token.work"), TOKEN_FILE).expect("token");
    fs::write(vault_dir.join(".lock"), b"").expect("lock");
    fs::write(vault_dir.join("legacy/notes.txt"), b"not ciphertext").expect("plaintext");

    let destination = temp.path().join("default");
    let archive = backup_commands::backup(&vault_dir, &destination, true).expect("backup");
    let members = archive_members(&archive);
    for expected in [
        "recipients.txt",
        "legacy/banking.age",
        "legacy/deeper/notes.age",
        "entries/login.age",
        "versions/0001.age",
        "templates/meeting.age",
    ] {
        assert!(
            members.iter().any(|member| member == expected),
            "{expected} is missing from the default archive: {members:?}"
        );
    }
    for refused in ["config.yaml", "mcp-token.work", ".lock", "legacy/notes.txt"] {
        assert!(
            !members.iter().any(|member| member == refused),
            "{refused} must not be in a default archive: {members:?}"
        );
    }

    let restored = temp.path().join("restored");
    fs::create_dir_all(&restored).expect("restore target");
    let skipped = backup_commands::restore_backup(
        &restored,
        &archive,
        backup_commands::RestoreOptions::default(),
    )
    .expect("the default archive restores");
    assert!(skipped.is_empty(), "nothing was skipped: {skipped:?}");

    // The multi-recipient authority arrives byte-identically: a lossy round trip
    // would break pairing and zero-key recovery.
    assert_eq!(
        fs::read(restored.join("recipients.txt")).expect("restored recipients"),
        RECIPIENTS.as_bytes()
    );
    for (path, bytes) in [
        ("legacy/banking.age", b"legacy-bytes".as_slice()),
        ("legacy/deeper/notes.age", b"legacy-nested".as_slice()),
        ("entries/login.age", b"entry-bytes".as_slice()),
        ("versions/0001.age", b"version-bytes".as_slice()),
        ("templates/meeting.age", b"template-bytes".as_slice()),
    ] {
        assert_eq!(
            fs::read(restored.join(path)).unwrap_or_default(),
            bytes,
            "{path} did not round trip"
        );
    }
    assert!(
        !restored.join("config.yaml").exists() || {
            // The restore writes its own minimal config; the archived one is never
            // written without `--with-config`.
            fs::read(restored.join("config.yaml")).expect("minimal config") != CONFIG.as_bytes()
        }
    );
    assert!(!restored.join("mcp-token.work").exists());
    assert!(
        restored.join(".lock").is_file(),
        "restore creates its own runtime lock, never restores one from the archive"
    );
}

/// Review fix-2 N3: a restore into an existing vault waits for the vault write
/// lock, so no entry writer can publish into a tree that is being replaced and
/// no member can be swapped between the extraction and the final check.
#[test]
fn a_restore_into_an_existing_vault_waits_for_the_vault_lock() {
    use std::sync::mpsc;
    use std::time::Duration;

    let temp = tempfile::tempdir().expect("temp");
    let archive = temp.path().join("backup.tar.gz");
    write_archive(
        &archive,
        &[
            ("identity.age", b"archived-identity"),
            ("entries/login.age", b"entry-bytes"),
        ],
    );
    let restored = temp.path().join("restored");
    fs::create_dir_all(restored.join("entries")).expect("entries");
    fs::write(restored.join("identity.age"), b"existing-identity").expect("identity");

    let lock = symvault_store::VaultWriteLock::acquire(&restored).expect("hold the vault lock");
    let (done, finished) = mpsc::channel();
    let target = restored.clone();
    let handle = std::thread::spawn(move || {
        let outcome = backup_commands::restore_backup(
            &target,
            &archive,
            backup_commands::RestoreOptions::default(),
        );
        let _ = done.send(());
        outcome
    });
    assert!(
        finished.recv_timeout(Duration::from_millis(500)).is_err(),
        "the restore finished although the vault lock was held"
    );
    drop(lock);
    let skipped = handle
        .join()
        .expect("restore thread")
        .expect("the restore succeeds once the lock is free");
    assert!(
        skipped.is_empty(),
        "nothing is skipped by default: {skipped:?}"
    );
    assert_eq!(
        fs::read(restored.join("entries/login.age")).expect("restored entry"),
        b"entry-bytes"
    );
}

/// The default member rule itself: the content classes the store enumerates are
/// admitted, everything else keeps its old verdict.
#[test]
fn the_default_member_rule_covers_the_store_enumeration() {
    use symvault_sync::backup_writer::is_default_backup_member;
    for admitted in [
        "identity.age",
        "manifest.age",
        "recipients.txt",
        "entries/login.age",
        "entries/nested/deep.age",
        "versions/0001.age",
        "templates/meeting.age",
        // Legacy layout: an entry at its ascii path plus `.age`, any depth.
        "legacy/banking.age",
        "legacy/deeper/notes.age",
    ] {
        assert!(
            is_default_backup_member(Path::new(admitted)),
            "{admitted} is vault content and must be admitted"
        );
    }
    for refused in [
        "evil.sh",
        "config.yaml",
        "mcp-token.work",
        "entries/config.yaml",
        "legacy/notes.txt",
        "config.yaml.pre-migration",
        ".config-secret-migration.json",
        ".lock",
        "nested/notes.md",
    ] {
        assert!(
            !is_default_backup_member(Path::new(refused)),
            "{refused} is not content and must stay refused"
        );
    }
}

// ---------------------------------------------------------------------------
// S17-F4 — validation and extraction read one immutable capture.
// ---------------------------------------------------------------------------

/// The archive path is replaced with a hostile archive between the policy pass
/// and the extraction: nothing of the hostile archive may reach the vault.
#[test]
fn an_archive_swapped_after_validation_cannot_plant_content() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-f4-");
    let vault_dir = root.join("vault");
    fs::create_dir_all(vault_dir.join("entries")).expect("entries");
    fs::write(vault_dir.join("identity.age"), b"local-identity").expect("identity");
    fs::write(vault_dir.join("config.yaml"), b"vault_dir: local\n").expect("config");
    fs::write(vault_dir.join("entries/local.age"), b"local-entry").expect("entry");

    let allowed = root.join("allowed.tar.gz");
    write_archive(
        &allowed,
        &[
            ("identity.age", b"restored-identity"),
            ("entries/login.age", b"allowed-entry"),
        ],
    );
    let hostile = root.join("hostile.tar.gz");
    write_archive(
        &hostile,
        &[
            ("identity.age", b"hostile-identity"),
            ("entries/planted.age", b"planted-entry"),
            (".config-secret-migration.json", b"{}\n"),
        ],
    );

    let swapped = std::cell::Cell::new(false);
    let skipped = backup_commands::restore_backup_with_hook(
        &vault_dir,
        &allowed,
        backup_commands::RestoreOptions::default(),
        &|source| {
            // The path now names a denied archive; only a second read could see
            // it, and the restore must not make one.
            fs::rename(&hostile, source).expect("swap the archive");
            swapped.set(true);
        },
    )
    .expect("the captured archive restores");

    assert!(swapped.get(), "the hook did not run");
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(
        fs::read(vault_dir.join("identity.age")).expect("identity"),
        b"restored-identity",
        "the restore must write the bytes it validated"
    );
    assert_eq!(
        fs::read(vault_dir.join("entries/login.age")).expect("entry"),
        b"allowed-entry"
    );
    assert!(
        !vault_dir.join("entries/planted.age").exists(),
        "the swapped-in archive planted content"
    );
    assert!(
        !vault_dir.join(".config-secret-migration.json").exists(),
        "the swapped-in archive planted control state"
    );
}

/// The capture is digest-bound and bounded: a directory is not an archive.
#[test]
fn the_capture_is_bound_to_the_bytes_it_read() {
    let root = test_temp_root::TempRoot::existing("symvault-s17-f4-capture-");
    let archive = root.join("one.tar.gz");
    write_archive(&archive, &[("identity.age", b"identity")]);
    let spool = symvault_sync::archive::ArchiveSpool::capture(&archive).expect("capture");
    assert_eq!(spool.len(), fs::metadata(&archive).expect("metadata").len());
    assert_eq!(spool.digest().len(), 64);

    let directory = root.join("adir");
    fs::create_dir(&directory).expect("dir");
    let error = symvault_sync::archive::ArchiveSpool::capture(&directory)
        .expect_err("a directory is not an archive");
    assert!(
        error.to_string().contains("is a directory"),
        "Go's wording for a directory: {error}"
    );
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn write_archive(destination: &Path, members: &[(&str, &[u8])]) {
    use std::io::Write as _;
    let file = fs::File::create(destination).expect("create archive");
    let gzip = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut builder = tar::Builder::new(gzip);
    for (name, bytes) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        header.set_entry_type(tar::EntryType::Regular);
        let raw = name.as_bytes();
        assert!(raw.len() <= 100, "test member name too long: {name}");
        header.as_gnu_mut().expect("gnu header").name[..raw.len()].copy_from_slice(raw);
        header.set_cksum();
        builder.append(&header, *bytes).expect("append member");
    }
    let mut gzip = builder.into_inner().expect("finish tar");
    gzip.flush().expect("flush gzip");
}

fn archive_members(archive: &Path) -> Vec<String> {
    let file = fs::File::open(archive).expect("open archive");
    let gzip = flate2::read::GzDecoder::new(file);
    let mut builder = tar::Archive::new(gzip);
    let mut members = Vec::new();
    for entry in builder.entries().expect("entries") {
        let entry = entry.expect("entry");
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        if path.ends_with('/') {
            continue;
        }
        let mut sink = std::io::sink();
        let mut handle = entry;
        std::io::copy(&mut handle, &mut sink).expect("drain");
        members.push(path);
    }
    members
}

#[allow(dead_code)]
fn read_all(path: &Path) -> Vec<u8> {
    let mut file = fs::File::open(path).expect("open");
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).expect("read");
    bytes
}
