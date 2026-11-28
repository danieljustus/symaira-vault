//! HK4 helper handlers: real HMAC, counter and canonical-state refusal (§4.3).

use std::sync::Arc;

use symvault_core::{
    config::{ApprovalFallback, ValueApproval},
    gate::{ApprovedGateState, GateMacKey, GatePlatform, GateState, SealCheck, seal_verdict},
};
use symvault_hk::{
    FakeClock, FakeKeychain, HkGateMac, ItemClass, ItemRef, KeychainBackend, Request, Response,
    TestCrypto, install_agent_gate_material, install_gate_material,
    protocol::{GateMacVerifier, HelperService, PresencePrompt},
    vault_id,
};

const KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fn state(vault: &std::path::Path, counter: u64) -> GateState {
    GateState {
        vault_id: vault_id(vault),
        value_approval: Some(ValueApproval::Off),
        approval_fallback: Some(ApprovalFallback::None),
        counter,
    }
}

fn seal_for_test(state: &GateState, key: &GateMacKey) -> String {
    // External callers seal only through an approval-bound type; the cutover
    // constructor is the trusted seam used by this test fixture.
    ApprovedGateState::for_cutover(
        state.clone(),
        key,
        symvault_core::gate::issue_cutover_capability(),
    )
    .seal()
    .to_owned()
}

struct NoPrompt;
impl PresencePrompt for NoPrompt {
    fn grant(&self, _reason: &str) -> bool {
        false
    }
}

fn service(backend: FakeKeychain) -> HelperService<FakeKeychain, HkGateMac<FakeKeychain>> {
    HelperService::new(
        backend.clone(),
        HkGateMac::new(backend),
        Arc::new(NoPrompt),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    )
}

fn granting_service(backend: FakeKeychain) -> HelperService<FakeKeychain, HkGateMac<FakeKeychain>> {
    HelperService::new(
        backend.clone(),
        HkGateMac::new(backend),
        Arc::new(GrantPrompt),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    )
}

/// Opens the session the main-vault helper now requires before a gate check.
fn unlock_for_gate_checks(
    backend: &FakeKeychain,
    helper: &HelperService<FakeKeychain, HkGateMac<FakeKeychain>>,
    vault: &std::path::Path,
) {
    backend.seed(&ItemRef::new(vault, ItemClass::WrapKey), &[7_u8; 32]);
    let identity = symvault_crypto::identity_string(&symvault_crypto::generate_identity());
    let hex_identity: String = identity
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let path = vault.to_string_lossy().into_owned();
    helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::StoreIdentity {
            vault: path.clone(),
            identity: hex_identity,
        },
    });
    let reply = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::BeginUnlock { vault: path },
    });
    assert!(
        matches!(reply.response, Response::BeginUnlock { .. }),
        "unlock failed: {:?}",
        reply.response
    );
}

fn request(vault: &std::path::Path, mac: bool) -> Request {
    let encoded = state(vault, 4).canonical_hex();
    if mac {
        Request::GateCheck {
            vault: vault.to_string_lossy().into_owned(),
            state: encoded,
            mac: seal_for_test(&state(vault, 4), &GateMacKey::new(KEY.to_vec()).unwrap()),
        }
    } else {
        Request::GateSeal {
            vault: vault.to_string_lossy().into_owned(),
            state: encoded,
        }
    }
}

struct GrantPrompt;
impl PresencePrompt for GrantPrompt {
    fn grant(&self, _reason: &str) -> bool {
        true
    }
}

#[test]
fn helper_uses_the_unlock_session_gate_key_and_drops_it_on_lock() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().to_path_buf();
    let backend = FakeKeychain::new();
    install_gate_material(&backend, &vault, KEY, 4).unwrap();
    backend.seed(&ItemRef::new(&vault, ItemClass::WrapKey), &[7_u8; 32]);
    let helper = HelperService::new(
        backend.clone(),
        HkGateMac::new(backend.clone()),
        Arc::new(GrantPrompt),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    let path = vault.to_string_lossy().into_owned();
    let identity = symvault_crypto::identity_string(&symvault_crypto::generate_identity());
    let hex_identity: String = identity
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let stored = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::StoreIdentity {
            vault: path.clone(),
            identity: hex_identity,
        },
    });
    assert_eq!(stored.response, Response::StoreIdentity { stored: true });

    let check = symvault_hk::RequestEnvelope {
        version: 1,
        request: request(&vault, true),
    };
    assert_eq!(
        helper.dispatch(check.clone()).response.error_code(),
        Some("locked"),
        "a gate check without an authenticated session must not read DP material"
    );
    let unlocked = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::BeginUnlock {
            vault: path.clone(),
        },
    });
    assert!(
        matches!(unlocked.response, Response::BeginUnlock { .. }),
        "unlock failed: {:?}",
        unlocked.response
    );
    let gate_key_account = ItemRef::new(&vault, ItemClass::GateKey).account;
    let gate_key_reads_after_unlock = backend
        .reads()
        .iter()
        .filter(|account| **account == gate_key_account)
        .count();
    assert_eq!(
        helper.dispatch(check.clone()).response,
        Response::GateCheck { allowed: true }
    );
    assert_eq!(
        backend
            .reads()
            .iter()
            .filter(|account| **account == gate_key_account)
            .count(),
        gate_key_reads_after_unlock,
        "the helper verifier must use the session key, not a fresh DP key read"
    );
    assert_eq!(
        backend
            .reads()
            .iter()
            .filter(|account| **account == gate_key_account)
            .count(),
        1,
        "the gate key is read once, at unlock"
    );
    helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::Lock { vault: path },
    });
    assert_eq!(
        helper.dispatch(check).response.error_code(),
        Some("locked"),
        "lock must zeroise the session gate key"
    );
}

#[test]
fn helper_seals_and_checks_a_canonical_gate_state() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().to_path_buf();
    let backend = FakeKeychain::new();
    install_gate_material(&backend, &vault, KEY, 4).unwrap();
    let helper = granting_service(backend.clone());
    unlock_for_gate_checks(&backend, &helper, &vault);

    let sealed = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: request(&vault, false),
    });
    let mac = match sealed.response {
        Response::GateSeal { mac } => mac,
        other => panic!("expected a seal: {other:?}"),
    };
    assert_eq!(
        mac,
        seal_for_test(&state(&vault, 4), &GateMacKey::new(KEY.to_vec()).unwrap())
    );
    let checked = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: request(&vault, true),
    });
    assert_eq!(checked.response, Response::GateCheck { allowed: true });
}

#[test]
fn helper_refuses_noncanonical_states_and_replayed_counters() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().to_path_buf();
    let backend = FakeKeychain::new();
    install_gate_material(&backend, &vault, KEY, 4).unwrap();
    let helper = granting_service(backend.clone());
    unlock_for_gate_checks(&backend, &helper, &vault);
    let path = vault.to_string_lossy().into_owned();

    let bare = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::GateSeal {
            vault: path.clone(),
            state: "off".to_owned(),
        },
    });
    assert_eq!(bare.response.error_code(), Some("gate_state_invalid"));

    let replay = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::GateSeal {
            vault: path.clone(),
            state: state(&vault, 3).canonical_hex(),
        },
    });
    assert_eq!(replay.response.error_code(), Some("gate_state_invalid"));

    let old_mac = seal_for_test(&state(&vault, 3), &GateMacKey::new(KEY.to_vec()).unwrap());
    let checked = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::GateCheck {
            vault: path,
            state: state(&vault, 3).canonical_hex(),
            mac: old_mac,
        },
    });
    assert_eq!(checked.response, Response::GateCheck { allowed: false });
}

#[test]
fn helper_binds_the_canonical_state_to_the_request_vault() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let target = dir.path().join("target");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    let backend = FakeKeychain::new();
    install_gate_material(&backend, &source, KEY, 4).unwrap();
    install_gate_material(&backend, &target, KEY, 4).unwrap();
    let helper = granting_service(backend.clone());
    unlock_for_gate_checks(&backend, &helper, &target);

    // A valid MAC for `source` must not be accepted for `target`, even with
    // the same key and counter installed in both vaults (M3).
    let foreign = state(&source, 4);
    let checked = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::GateCheck {
            vault: target.to_string_lossy().into_owned(),
            state: foreign.canonical_hex(),
            mac: seal_for_test(&foreign, &GateMacKey::new(KEY.to_vec()).unwrap()),
        },
    });
    assert_eq!(checked.response, Response::GateCheck { allowed: false });
    let sealed = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::GateSeal {
            vault: target.to_string_lossy().into_owned(),
            state: foreign.canonical_hex(),
        },
    });
    assert_eq!(sealed.response.error_code(), Some("gate_state_invalid"));
}

#[test]
fn production_verifier_reads_agent_gate_items_for_an_agent_vault() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("agent");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::write(
        vault.join(".hk-migration.json"),
        r#"{"schema_version":3,"vault_kind":"agent","state":"complete"}"#,
    )
    .unwrap();
    let backend = FakeKeychain::new();
    install_agent_gate_material(&backend, &vault, KEY, 1).unwrap();
    // The shipped C ABI constructs `HkGateMac::new`, not `for_agent`.
    let helper = service(backend.clone());
    let agent_state = state(&vault, 1);
    let checked = helper.dispatch(symvault_hk::RequestEnvelope {
        version: 1,
        request: Request::GateCheck {
            vault: vault.to_string_lossy().into_owned(),
            state: agent_state.canonical_hex(),
            mac: seal_for_test(&agent_state, &GateMacKey::new(KEY.to_vec()).unwrap()),
        },
    });
    assert_eq!(checked.response, Response::GateCheck { allowed: true });
    let reads = backend.reads();
    for class in [ItemClass::AgentGateKey, ItemClass::AgentGateCounter] {
        let account = ItemRef::new(&vault, class).account;
        assert!(
            reads.contains(&account),
            "missing read of {account}: {reads:?}"
        );
    }
    assert!(
        reads
            .iter()
            .all(|item| !item.contains("wrap-key") && !item.contains("passphrase")),
        "headless gate read touched a presence item: {reads:?}"
    );
}

#[test]
fn an_agent_vault_off_verifies_headlessly_without_presence_reads() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let backend = FakeKeychain::new();
    install_agent_gate_material(&backend, vault, KEY, 1).unwrap();
    let gate = HkGateMac::for_agent(backend.clone());
    let agent_state = state(vault, 1);
    let mac_value = seal_for_test(&agent_state, &GateMacKey::new(KEY.to_vec()).unwrap());
    assert!(
        gate.check(vault, &agent_state.canonical_hex(), &mac_value)
            .unwrap()
    );
    let reads = backend.reads();
    for class in [ItemClass::AgentGateKey, ItemClass::AgentGateCounter] {
        let account = ItemRef::new(vault, class).account;
        assert!(
            reads.contains(&account),
            "missing read of {account}: {reads:?}"
        );
    }
    assert!(
        reads
            .iter()
            .all(|item| !item.contains("wrap-key") && !item.contains("passphrase")),
        "headless gate read touched a presence item: {reads:?}"
    );
}

#[test]
fn an_absent_mac_is_required_on_macos_but_a_valid_off_is_honoured() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let key = GateMacKey::new(KEY.to_vec()).unwrap();
    let off = state(vault, 4);
    assert_eq!(
        seal_verdict(&off, None, Some(&key), Some(4), GatePlatform::MacOs),
        SealCheck::Failed
    );
    assert_eq!(
        seal_verdict(
            &off,
            Some(&seal_for_test(&off, &key)),
            Some(&key),
            Some(4),
            GatePlatform::MacOs
        ),
        SealCheck::Verified
    );
    // No key material anywhere: S4's honest unauthenticated label survives.
    assert_eq!(
        seal_verdict(&off, None, None, Some(4), GatePlatform::MacOs),
        SealCheck::Unavailable
    );
    // Linux keeps D7: an explicit off without a MAC is unchanged.
    assert_eq!(
        seal_verdict(&off, None, Some(&key), Some(4), GatePlatform::Linux),
        SealCheck::Verified
    );
}

#[test]
fn dp_items_are_the_only_custody_after_cutover() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path();
    let backend = FakeKeychain::new();
    // A hand-written state file cannot grant a valid `off`: it only tightens
    // the verdict to DP-only, where absent material means `required` (I-5).
    std::fs::write(
        vault.join(".hk-migration.json"),
        r#"{"schema_version":3,"state":"complete","vault_kind":"main"}"#,
    )
    .expect("bookkeeping");
    assert!(symvault_hk::dp_authoritative(vault, &backend));
    assert!(
        symvault_hk::gate_material_from_dp(vault, &backend)
            .0
            .is_none()
    );

    install_gate_material(&backend, vault, KEY, 4).expect("DP material");
    assert!(symvault_hk::dp_authoritative(vault, &backend));
    let (key, counter) = symvault_hk::gate_material_from_dp(vault, &backend);
    key.expect("DP key material");
    assert_eq!(counter, Some(4));

    // The helper's verifier and the pure CLI/MCP verdict read the same pair.
    let helper = HkGateMac::new(backend);
    let canonical = state(vault, 4).canonical_hex();
    let mac = seal_for_test(
        &state(vault, 4),
        &GateMacKey::new(KEY.to_vec()).expect("key"),
    );
    assert!(helper.check(vault, &canonical, &mac).expect("check"));

    // Removing one item keeps DP authority (fail closed) and makes the
    // material read incomplete: an unsealed `off` can never be honoured.
    let backend = FakeKeychain::new();
    backend
        .write(&ItemRef::new(vault, ItemClass::GateKey), KEY)
        .expect("key only");
    assert!(symvault_hk::dp_authoritative(vault, &backend));
    assert!(
        symvault_hk::gate_material_from_dp(vault, &backend)
            .0
            .is_some()
    );
    assert!(
        symvault_hk::gate_material_from_dp(vault, &backend)
            .1
            .is_none()
    );
}
