//! V1 slice S17, review findings S17-I1 and S17-I2: the approval precedes every
//! secret-file read, and the archive carries exactly the bytes the approval
//! covered.
//!
//! Both findings are about ordering, so the tests drive `backup_commands`
//! directly with an injectable approval seam. What they prove:
//!
//! * **S17-I1** — `plan` is metadata only, so a refusing approval leaves the
//!   process-wide content-read counter at zero: no `config.yaml`, no `mcp-token*`
//!   file is opened before the grant. The approval's own statement set names the
//!   exact members.
//! * **S17-I1** — after the grant the members are read once, and the counter says
//!   so (config + two token stores = three reads).
//! * **S17-I2** — a member that changes between the approval and the read fails
//!   closed with `config_changed` *before* being read and leaves no archive;
//! * **S17-I2** — a member that changes between the snapshot and the write fails
//!   closed, and the partial archive and manifest are removed;
//! * **S17-I2** — the audit failure path (`release`) writes no archive.

#[path = "../src/backup_commands.rs"]
#[allow(dead_code)]
mod backup_commands;

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use backup_commands::{BackupApproval, BackupOptions, BackupPlan, BackupReport};

/// The content-read counter is process-wide, so the cases that assert on it run
/// one at a time (`nextest` isolates them by process; `cargo test` threads them).
static READ_COUNTER: Mutex<()> = Mutex::new(());

fn counter_lock() -> MutexGuard<'static, ()> {
    READ_COUNTER
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

const CONFIG: &str = "vault_dir: .\nmcp:\n  perplexity:\n    api_key: canary-value-0042\n";
const TOKENS: &str = "{\"version\":2,\"tokens\":{\"work\":\"tok-canary-0042\"}}";
const TOKEN_FILE: &str = "tok-canary-0042\n";

/// A documented approval seam: approve, refuse, or fail the release row.
struct FakeApproval {
    refuse: bool,
    audit_fails: bool,
    approved: RefCell<Vec<String>>,
    released: RefCell<bool>,
}

impl FakeApproval {
    fn new() -> Self {
        Self {
            refuse: false,
            audit_fails: false,
            approved: RefCell::new(Vec::new()),
            released: RefCell::new(false),
        }
    }

    fn refusing() -> Self {
        Self {
            refuse: true,
            ..Self::new()
        }
    }

    fn with_failing_audit() -> Self {
        Self {
            audit_fails: true,
            ..Self::new()
        }
    }
}

impl BackupApproval for FakeApproval {
    fn approve(&self, plan: &BackupPlan) -> Result<(), String> {
        if self.refuse {
            return Err("approval_denied: the request was refused".to_owned());
        }
        *self.approved.borrow_mut() = plan.opt_in.iter().map(|m| m.label.clone()).collect();
        Ok(())
    }

    fn release(&self, _plan: &BackupPlan) -> Result<(), String> {
        if self.audit_fails {
            return Err("approval_audit_unavailable: the audit log is unavailable".to_owned());
        }
        *self.released.borrow_mut() = true;
        Ok(())
    }
}

/// A vault-shaped tree with the two opt-in classes.
fn vault(root: &Path) {
    fs::create_dir_all(root.join("entries")).expect("entries");
    fs::write(root.join("identity.age"), b"identity").expect("identity");
    fs::write(root.join("manifest.age"), b"manifest").expect("manifest");
    fs::write(root.join("entries/login.age"), b"ciphertext").expect("entry");
    fs::write(root.join("config.yaml"), CONFIG).expect("config");
    fs::write(root.join("mcp-tokens.json"), TOKENS).expect("tokens");
    fs::write(root.join("mcp-token.work"), TOKEN_FILE).expect("token");
}

fn secrets_options() -> BackupOptions {
    BackupOptions {
        include_config: true,
        include_secrets: true,
    }
}

fn archive_path(root: &Path, name: &str) -> std::path::PathBuf {
    root.join(format!("{name}.tar.gz"))
}

fn run(root: &Path, destination: &Path, approval: &FakeApproval) -> Result<BackupReport, String> {
    backup_commands::run(root, destination, true, secrets_options(), approval)
}

/// S17-I1: a refused approval reads no secret-bearing file at all.
#[test]
fn a_refused_approval_reads_no_member_content() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let reads_before = backup_commands::opt_in_content_reads();
    let approval = FakeApproval::refusing();
    let destination = temp.path().join("refused");

    let error = run(&vault_dir, &destination, &approval).expect_err("the refusal must fail");
    assert!(error.contains("approval_denied"), "{error}");
    assert_eq!(
        backup_commands::opt_in_content_reads(),
        reads_before,
        "a refused approval read member content"
    );
    assert!(
        approval.approved.borrow().is_empty(),
        "approve was not reached"
    );
    assert!(
        !*approval.released.borrow(),
        "a refusal wrote a release row"
    );
    assert!(
        !archive_path(temp.path(), "refused").exists(),
        "a refusal wrote an archive"
    );
    assert!(
        !std::path::PathBuf::from(format!(
            "{}.manifest.json",
            archive_path(temp.path(), "refused").display()
        ))
        .exists(),
        "a refusal wrote a manifest"
    );
}

/// S17-I1: the plan binds exactly the members, from metadata only.
#[test]
fn the_plan_binds_the_member_set_without_reading_it() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let reads_before = backup_commands::opt_in_content_reads();
    let plan = backup_commands::plan(&vault_dir, secrets_options()).expect("plan");
    assert_eq!(
        backup_commands::opt_in_content_reads(),
        reads_before,
        "plan read member content before the approval"
    );
    let labels: Vec<&str> = plan
        .opt_in
        .iter()
        .map(|member| member.label.as_str())
        .collect();
    assert_eq!(
        labels,
        vec!["config.yaml", "mcp-token.work", "mcp-tokens.json"]
    );
    for member in &plan.opt_in {
        // The binding is the stat record: the label plus five numbers, no bytes.
        let binding = String::from_utf8(member.binding()).expect("binding is text");
        assert!(binding.starts_with("backup-member-v1|"), "{binding}");
        assert!(binding.contains(&member.label), "{binding}");
        assert!(
            !binding.contains("canary"),
            "the binding carries a value: {binding}"
        );
    }
}

/// S17-I1: after the grant each member is read exactly once, and the archive
/// carries those bytes.
#[test]
fn the_members_are_read_once_after_the_grant_and_archived() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let reads_before = backup_commands::opt_in_content_reads();
    let approval = FakeApproval::new();
    let destination = temp.path().join("opt-in");
    let report = run(&vault_dir, &destination, &approval).expect("backup");
    assert_eq!(
        backup_commands::opt_in_content_reads(),
        reads_before + 3,
        "each opt-in member must be read exactly once"
    );
    assert_eq!(
        approval.approved.borrow().clone(),
        vec!["config.yaml", "mcp-token.work", "mcp-tokens.json"]
    );
    assert!(*approval.released.borrow(), "no release row was written");
    let listed = report.archive.members.join(",");
    for member in ["config.yaml", "mcp-token.work", "mcp-tokens.json"] {
        assert!(listed.contains(member), "{member} missing from {listed}");
    }
    assert_eq!(report.config_secret_keys, vec!["mcp.perplexity.api_key"]);
}

/// S17-I2: a member that changes between the approval and the read fails closed
/// before it is read, and no archive exists.
#[test]
fn a_member_that_changes_after_the_approval_is_refused_before_the_read() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let options = secrets_options();
    let plan = backup_commands::plan(&vault_dir, options).expect("plan");
    let reads_before = backup_commands::opt_in_content_reads();
    // A different length, so the stat record the approval bound no longer holds.
    fs::write(
        vault_dir.join("config.yaml"),
        "vault_dir: .\nmcp:\n  perplexity:\n    api_key: rotated-after-approval-0042\n",
    )
    .expect("rotate config");

    let error = backup_commands::snapshot(&vault_dir, &plan).expect_err("drift must fail closed");
    assert!(error.starts_with("config_changed"), "{error}");
    assert!(error.contains("no archive was written"), "{error}");
    assert_eq!(
        backup_commands::opt_in_content_reads(),
        reads_before,
        "the drifted member was read anyway"
    );
    assert!(!archive_path(temp.path(), "drift").exists());
}

/// S17-I2: a member that changes between the snapshot and the write fails
/// closed, and the writer's partial archive and manifest are removed.
#[test]
fn a_member_that_changes_after_the_snapshot_aborts_and_leaves_no_archive() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let options = secrets_options();
    let plan = backup_commands::plan(&vault_dir, options).expect("plan");
    let snapshot = backup_commands::snapshot(&vault_dir, &plan).expect("snapshot");
    let destination = temp.path().join("drifted");
    let archive = archive_path(temp.path(), "drifted");
    let manifest = std::path::PathBuf::from(format!("{}.manifest.json", archive.display()));

    // The bytes were captured; now the file changes before the archive is
    // written. The archive must not appear at all.
    fs::write(
        vault_dir.join("mcp-token.work"),
        "tok-rotated-after-snapshot\n",
    )
    .expect("rotate token");
    let error =
        backup_commands::execute(&vault_dir, &destination, true, &plan, &snapshot, Vec::new())
            .expect_err("the write must abort");
    assert!(error.contains("changed after the approval"), "{error}");
    assert!(!archive.exists(), "a drifted backup left an archive");
    assert!(!manifest.exists(), "a drifted backup left a manifest");
}

/// The audit failure path writes no archive: it runs before the first byte.
#[test]
fn an_audit_failure_writes_no_archive() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let approval = FakeApproval::with_failing_audit();
    let destination = temp.path().join("audit");
    let error = run(&vault_dir, &destination, &approval).expect_err("the audit failure must fail");
    assert!(error.contains("approval_audit_unavailable"), "{error}");
    assert!(!archive_path(temp.path(), "audit").exists());
    assert!(!*approval.released.borrow());
}

/// `config_has_secrets` is a content decision, so it runs after the grant and
/// still refuses an archive.
#[test]
fn a_plaintext_secret_config_is_refused_after_the_grant_without_an_archive() {
    let _counter = counter_lock();
    let temp = tempfile::tempdir().expect("temp");
    let vault_dir = temp.path().join("vault");
    vault(&vault_dir);
    let approval = FakeApproval::new();
    let destination = temp.path().join("plaintext");
    let error = backup_commands::run(
        &vault_dir,
        &destination,
        true,
        BackupOptions {
            include_config: true,
            include_secrets: false,
        },
        &approval,
    )
    .expect_err("a plaintext secret config must be refused");
    assert!(error.contains("config_has_secrets"), "{error}");
    assert!(error.contains("mcp.perplexity.api_key"), "{error}");
    assert!(
        !error.contains("canary-value-0042"),
        "the refusal leaked a value: {error}"
    );
    assert!(!archive_path(temp.path(), "plaintext").exists());
    assert!(
        !*approval.released.borrow(),
        "a refusal wrote a release row"
    );
}
