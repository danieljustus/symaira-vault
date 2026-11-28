//! HK4 helper handlers: real HMAC, counter and canonical-state refusal (§4.3).

use std::sync::Arc;

use symvault_core::{
    config::{ApprovalFallback, ValueApproval},
    gate::{ApprovedGateState, GateMacKey, GatePlatform, GateState, SealCheck, seal_verdict},
};
use symvault_hk::{
    FakeClock, FakeKeychain, HkGateMac, Request, Response, TestCrypto, install_agent_gate_material,
    install_gate_material,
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
    ApprovedGateState::for_cutover(state.clone(), key)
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

#[test]
fn helper_seals_and_checks_a_canonical_gate_state() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().to_path_buf();
    let backend = FakeKeychain::new();
    install_gate_material(&backend, &vault, KEY, 4).unwrap();
    let helper = service(backend.clone());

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
    let helper = service(backend.clone());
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
