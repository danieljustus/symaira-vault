//! HK2b startup-order evidence: recovery → locked state read → decision.

use std::sync::Arc;

use symvault_hk::protocol::{HelperService, PresencePrompt, UnavailableGate};
use symvault_hk::{
    Code, FakeKeychain, MigrationState, PreflightPolicy, RecoveringStatePolicy, RotationState,
    StateRecord,
};
use symvault_hk::{preflight, read_state, write_state};

struct Grant;

impl PresencePrompt for Grant {
    fn grant(&self, _: &str) -> bool {
        true
    }
}

fn complete_state() -> StateRecord {
    StateRecord {
        state: MigrationState::Complete,
        error_codes: vec!["p8_complete".to_owned()],
        ..StateRecord::default()
    }
}

#[test]
fn recovery_runs_before_the_marker_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    let backend = FakeKeychain::new();
    let mut state = complete_state();
    // A marker with no journal is a stale in-progress record; startup must
    // clear it before the command decision would refuse with exit 5.
    state.rotation.state = RotationState::InProgress;
    state.rotation.phase = "published".to_owned();
    write_state(vault, &state).expect("state");

    let result = preflight(vault, "get", &backend, PreflightPolicy::Strict);
    assert_eq!(
        result
            .expect("preflight")
            .state
            .expect("state")
            .rotation
            .state,
        RotationState::None
    );
    assert_eq!(
        read_state(vault)
            .expect("read")
            .expect("record")
            .rotation
            .state,
        RotationState::None
    );
}

#[test]
fn corrupt_state_is_tolerated_only_for_diagnostic_and_repair_operations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    std::fs::write(vault.join(".hk-migration.json"), b"{not json").expect("corrupt state");
    let backend = FakeKeychain::new();
    for operation in ["status", "lock", "doctor", "hardening migrate"] {
        assert!(
            preflight(vault, operation, &backend, PreflightPolicy::Tolerant).is_ok(),
            "{operation} must stay reachable"
        );
    }
    let error = preflight(vault, "get", &backend, PreflightPolicy::Tolerant)
        .expect_err("value commands fail closed");
    assert_eq!(
        error.code(),
        Code::Io,
        "a torn record fails closed for values"
    );
    assert!(
        preflight(vault, "status", &backend, PreflightPolicy::Strict).is_err(),
        "strict callers still reject a corrupt record"
    );
}

#[test]
fn pre_cutover_product_commands_refuse_without_touching_a_legacy_reader() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = FakeKeychain::new();
    let error = preflight(dir.path(), "get", &backend, PreflightPolicy::Strict)
        .expect_err("no state means no service");
    assert_eq!(error.code(), Code::HardeningMigrationRequired);
}

#[test]
fn engines_recheck_the_marker_after_taking_the_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    let backend = FakeKeychain::new();
    let mut state = complete_state();
    state.rotation.state = RotationState::InProgress;
    write_state(vault, &state).expect("state");
    let engine = symvault_hk::MigrationEngine::new(backend.clone());
    let error = engine
        .repair_presence(&symvault_hk::MigrationInput {
            vault: vault.to_path_buf(),
            kind: symvault_hk::VaultKind::Main,
            helper_registered: true,
            user_passphrase: None,
        })
        .expect_err("a marker set after the command decision must stop the engine");
    assert_eq!(error.code(), Code::RotationInProgress);
}

#[test]
fn rotation_r0_requires_a_completed_hardening_migration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    std::fs::write(vault.join("identity.age"), b"identity").expect("identity");
    write_state(vault, &StateRecord::default()).expect("pre-cutover state");
    let engine = symvault_hk::RotationEngine::new(
        FakeKeychain::new(),
        symvault_hk::TestCrypto,
        Arc::new(symvault_hk::FakeClock::new(0)),
    );
    let error = engine
        .rotate(symvault_hk::RotationInput {
            vault: vault.to_path_buf(),
            identity: zeroize::Zeroizing::new(b"new-identity".to_vec()),
            new_passphrase: zeroize::Zeroizing::new(b"a-new-passphrase".to_vec()),
            slot_mode: symvault_hk::SlotMode::Absent,
            old_slot: None,
            spare_slot: None,
        })
        .expect_err("rotation is not a bootstrap");
    assert_eq!(error.code(), Code::HardeningMigrationRequired);
}

#[test]
fn a_recovering_policy_serves_status_with_a_corrupt_record() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    std::fs::write(vault.join(".hk-migration.json"), b"{not json").expect("corrupt state");
    let backend = FakeKeychain::new();
    let service = HelperService::new(
        backend.clone(),
        UnavailableGate,
        Arc::new(Grant),
        Arc::new(symvault_hk::TestCrypto),
        Arc::new(symvault_hk::FakeClock::new(0)),
    )
    .with_state_policy(Arc::new(RecoveringStatePolicy::with_policy(
        backend,
        PreflightPolicy::Tolerant,
    )));
    let response = service.dispatch(symvault_hk::RequestEnvelope {
        version: symvault_hk::PROTOCOL_VERSION,
        request: symvault_hk::Request::Status {
            vault: vault.to_string_lossy().into_owned(),
        },
    });
    assert!(response.response.error_code().is_none());
}
