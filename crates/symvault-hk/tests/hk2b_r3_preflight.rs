//! HK2b round 3, I-2 / N-3: recovery outcomes must not make the repair
//! surface unreachable, and recovery's own state writes must take `.lock`.

use std::fs::OpenOptions;

use rustix::fd::AsFd;
use rustix::fs::FlockOperation;
use symvault_hk::{
    Code, FakeKeychain, Journal, MigrationState, Phase, PreflightPolicy, RotationState, SlotMode,
    StateRecord, write_journal, write_state,
};
use symvault_hk::{preflight, read_state, recover};

fn complete_state() -> StateRecord {
    StateRecord {
        state: MigrationState::Complete,
        error_codes: vec!["p8_complete".to_owned()],
        ..StateRecord::default()
    }
}

/// C11: a `published` journal without a passed canary is undecidable, so
/// startup recovery marks the rotation `incomplete` and deletes nothing.
fn seed_incomplete(vault: &std::path::Path) {
    write_state(vault, &complete_state()).expect("state");
    let journal = Journal::new(
        Phase::Published,
        SlotMode::Absent,
        None,
        None,
        0,
        "0".repeat(64),
        "2026-01-01T00:00:00Z".to_owned(),
    );
    write_journal(vault, &journal).expect("journal");
}

#[test]
fn repair_operations_stay_reachable_when_recovery_reports_incomplete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    seed_incomplete(vault);
    let backend = FakeKeychain::new();
    for operation in [
        "doctor",
        "lock",
        "status",
        "--help",
        "hardening status",
        "hardening verify-presence",
        "hardening migrate",
    ] {
        assert!(
            preflight(vault, operation, &backend, PreflightPolicy::Tolerant).is_ok(),
            "{operation} must remain reachable in an undecidable rotation"
        );
    }
    let error = preflight(vault, "get", &backend, PreflightPolicy::Tolerant)
        .expect_err("value reads fail closed");
    assert_eq!(error.code(), Code::RotationIncomplete);
}

#[test]
fn repair_operations_stay_reachable_when_another_process_holds_the_rotation_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    write_state(vault, &complete_state()).expect("state");
    // A separate open file description holds the rotation lock: recovery
    // reports InProgress, same as a second rotator process would.
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(vault.join(".rotation.lock"))
        .expect("lock file");
    rustix::fs::flock(held.as_fd(), FlockOperation::LockExclusive).expect("hold lock");
    let backend = FakeKeychain::new();
    for operation in [
        "doctor",
        "lock",
        "status",
        "hardening status",
        "hardening verify-presence",
    ] {
        assert!(
            preflight(vault, operation, &backend, PreflightPolicy::Tolerant).is_ok(),
            "{operation} must remain reachable while a rotation owns the vault"
        );
    }
    let error = preflight(vault, "get", &backend, PreflightPolicy::Tolerant)
        .expect_err("value reads fail closed");
    assert_eq!(error.code(), Code::RotationInProgress);
    drop(held);
}

#[test]
fn recovery_does_not_write_state_while_another_opener_holds_the_vault_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    seed_incomplete(vault);
    let before = read_state(vault).expect("read").expect("state");
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(vault.join(".lock"))
        .expect("vault lock file");
    rustix::fs::flock(held.as_fd(), FlockOperation::LockExclusive).expect("hold lock");
    let backend = FakeKeychain::new();
    assert!(
        recover(vault, &backend).is_err(),
        "recovery must not publish an incomplete marker from a torn snapshot"
    );
    drop(held);
    let after = read_state(vault).expect("read").expect("state");
    assert_eq!(before, after);
    assert_eq!(before.rotation.state, RotationState::None);
}
