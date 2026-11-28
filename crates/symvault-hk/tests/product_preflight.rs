//! Decision A: the recovery-first preflight can be selected as a defined
//! no-op for fixture backends, or enforced for a product command (§4.2.10b).

use std::fs;

use symvault_hk::{
    Code, FakeKeychain, MigrationState, PreflightMode, RotationState, StateRecord, VaultKind,
    product_preflight_with, write_state,
};

fn vault() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn no_op_returns_allow_without_touching_the_vault() {
    let dir = vault();
    let backend = FakeKeychain::new();
    let result = product_preflight_with(dir.path(), "get", &backend, PreflightMode::NoOp).unwrap();
    assert!(result.is_none());
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[test]
fn enforced_preflight_refuses_product_commands_before_cutover() {
    let dir = vault();
    let backend = FakeKeychain::new();
    let state = StateRecord {
        vault_kind: VaultKind::Main,
        state: MigrationState::Prepared,
        ..Default::default()
    };
    write_state(dir.path(), &state).unwrap();
    let error = product_preflight_with(dir.path(), "get", &backend, PreflightMode::Enforced)
        .expect_err("pre-cutover product command must refuse");
    assert_eq!(error.code(), Code::HardeningMigrationRequired);
}

#[test]
fn enforced_preflight_keeps_diagnostic_and_repair_operations_available() {
    let dir = vault();
    let backend = FakeKeychain::new();
    let state = StateRecord {
        state: MigrationState::NeedsAttention,
        legacy_pending: vec!["L4".to_owned()],
        ..Default::default()
    };
    write_state(dir.path(), &state).unwrap();
    for operation in [
        "doctor",
        "status",
        "lock",
        "hardening migrate",
        "hardening purge-legacy",
    ] {
        assert!(
            product_preflight_with(dir.path(), operation, &backend, PreflightMode::Enforced)
                .is_ok(),
            "{operation} must stay available for repair"
        );
    }
    assert_eq!(
        product_preflight_with(dir.path(), "get", &backend, PreflightMode::Enforced)
            .expect_err("value read must refuse")
            .code(),
        Code::LegacyItemsPending
    );
}

#[test]
fn enforced_preflight_allows_a_completed_vault_and_sees_a_fresh_marker() {
    let dir = vault();
    let backend = FakeKeychain::new();
    let mut state = StateRecord {
        state: MigrationState::Complete,
        ..Default::default()
    };
    write_state(dir.path(), &state).unwrap();
    let result = product_preflight_with(dir.path(), "get", &backend, PreflightMode::Enforced)
        .unwrap()
        .expect("enforced mode returns a decision");
    assert_eq!(result.state.unwrap().state, MigrationState::Complete);

    // An orphan marker without a journal is decided by startup recovery and
    // cleared before the decision; the pure policy still refuses a live marker
    // when recovery cannot decide it (C11).
    state.rotation.state = RotationState::InProgress;
    assert_eq!(
        symvault_hk::command_decision(Some(&state), "get"),
        symvault_hk::CommandDecision::RotationInProgress
    );
    state.rotation.state = RotationState::Incomplete;
    write_state(dir.path(), &state).unwrap();
    assert_eq!(
        product_preflight_with(dir.path(), "get", &backend, PreflightMode::Enforced)
            .expect_err("an undecidable journal refuses product commands")
            .code(),
        Code::RotationIncomplete
    );
}
