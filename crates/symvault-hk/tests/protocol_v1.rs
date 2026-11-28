//! HK2 mechanism 2: protocol v1, marker gating and the HK4 seam (§4.2.3).
use std::{fs, sync::Arc};

use symvault_hk::protocol::{
    GateMacVerifier, UnavailableGate, decode_request, encode_response, offered_operations,
};
use symvault_hk::{
    Code, FakeClock, FakeKeychain, HkResult, KeychainContext, PresenceStore, Request,
    RequestEnvelope, Response, ResponseEnvelope, RotationState, StateRecord, TestCrypto,
};

struct Prompt(bool);
impl symvault_hk::protocol::PresencePrompt for Prompt {
    fn grant(&self, reason: &str) -> bool {
        assert!(reason.contains("Symaira Vault"));
        self.0
    }
}

struct FakeGate;
impl GateMacVerifier for FakeGate {
    fn check(&self, _: &std::path::Path, state: &str, mac: &str) -> HkResult<bool> {
        Ok(mac == format!("mac:{state}"))
    }
    fn seal(&self, _: &std::path::Path, state: &str) -> HkResult<String> {
        Ok(format!("mac:{state}"))
    }
}

fn envelope(request: Request) -> RequestEnvelope {
    RequestEnvelope {
        version: 1,
        request,
    }
}

fn call<G: GateMacVerifier>(
    service: &symvault_hk::protocol::HelperService<FakeKeychain, G>,
    request: Request,
) -> ResponseEnvelope {
    service.dispatch(envelope(request))
}

#[test]
fn protocol_v1_offers_exactly_seven_operations_and_rejects_unknown_ops() {
    assert_eq!(
        offered_operations(),
        [
            "begin_unlock",
            "gate_check",
            "gate_seal",
            "identity",
            "lock",
            "status",
            "store_identity"
        ]
        .into_iter()
        .collect()
    );
    let backend = FakeKeychain::new();
    let _service = symvault_hk::protocol::HelperService::new(
        backend.clone(),
        FakeGate,
        Arc::new(Prompt(false)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    let before = backend.reads().len();
    let unknown = decode_request(r#"{"version":1,"op":"passphrase","vault":"/v"}"#).unwrap_err();
    assert_eq!(unknown.code(), Code::UnknownOperation);
    assert_eq!(backend.reads().len(), before, "unknown op changes no state");
    let wrong_version = decode_request(r#"{"version":2,"op":"status","vault":"/v"}"#).unwrap_err();
    assert_eq!(wrong_version.code(), Code::UnknownOperation);
    let malformed = decode_request("not json").unwrap_err();
    assert_eq!(malformed.code(), Code::UnknownOperation);
    for forbidden in symvault_hk::NOT_OFFERED {
        assert!(!offered_operations().contains(forbidden));
    }
    let json = encode_response(&ResponseEnvelope {
        version: 1,
        response: Response::Error {
            code: "unknown_operation".to_owned(),
            exit_code: 9,
        },
    })
    .unwrap();
    assert!(json.contains("\"version\":1"));
}

#[test]
fn marker_gate_serves_only_status_and_lock() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let mut state = StateRecord::default();
    state.mark_in_progress("begun", "clock-1".to_owned());
    symvault_hk::write_state(vault, &state).unwrap();
    let service = symvault_hk::protocol::HelperService::new(
        FakeKeychain::new(),
        FakeGate,
        Arc::new(Prompt(true)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    let path = vault.to_string_lossy().into_owned();
    let status = call(
        &service,
        Request::Status {
            vault: path.clone(),
        },
    );
    assert!(matches!(status.response, Response::Status { .. }));
    match status.response {
        Response::Status {
            rotation, phase, ..
        } => {
            assert_eq!(rotation, "in_progress");
            assert_eq!(phase, "begun");
        }
        _ => unreachable!(),
    }
    for request in [
        Request::BeginUnlock {
            vault: path.clone(),
        },
        Request::StoreIdentity {
            vault: path.clone(),
            identity: "00".to_owned(),
        },
        Request::Identity {
            vault: path.clone(),
        },
        Request::GateCheck {
            vault: path.clone(),
            state: "{}".to_owned(),
            mac: "m".to_owned(),
        },
        Request::GateSeal {
            vault: path.clone(),
            state: "{}".to_owned(),
        },
    ] {
        let reply = call(&service, request);
        assert_eq!(reply.response.error_code(), Some("rotation_in_progress"));
    }
    assert_eq!(
        call(&service, Request::Lock { vault: path })
            .response
            .error_code(),
        None,
        "lock stays available during rotation"
    );
}

#[test]
fn begin_unlock_identity_and_lock_use_the_session_only() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let backend = FakeKeychain::new();
    let store = PresenceStore::new(&backend);
    store.create_wrap_key(vault).unwrap();
    store
        .store_identity(vault, b"age-secret", KeychainContext::granted())
        .unwrap();
    let path = vault.to_string_lossy().into_owned();
    let no_prompt = symvault_hk::protocol::HelperService::new(
        backend.clone(),
        FakeGate,
        Arc::new(Prompt(false)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    assert_eq!(
        call(
            &no_prompt,
            Request::BeginUnlock {
                vault: path.clone()
            }
        )
        .response
        .error_code(),
        Some("interaction_not_allowed")
    );
    let service = symvault_hk::protocol::HelperService::new(
        backend,
        FakeGate,
        Arc::new(Prompt(true)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    assert!(matches!(
        call(
            &service,
            Request::Identity {
                vault: path.clone()
            }
        )
        .response,
        Response::Error { .. }
    ));
    let unlocked = call(
        &service,
        Request::BeginUnlock {
            vault: path.clone(),
        },
    );
    match unlocked.response {
        Response::BeginUnlock {
            already_unlocked,
            idle_lock,
            expires_in_s,
        } => {
            assert!(!already_unlocked);
            assert_eq!(idle_lock, "none");
            assert_eq!(expires_in_s, 8 * 60 * 60);
        }
        _ => panic!("expected begin_unlock reply"),
    }
    let second = call(
        &service,
        Request::BeginUnlock {
            vault: path.clone(),
        },
    );
    assert!(matches!(
        second.response,
        Response::BeginUnlock {
            already_unlocked: true,
            ..
        }
    ));
    let identity = call(
        &service,
        Request::Identity {
            vault: path.clone(),
        },
    );
    assert_eq!(
        identity.response,
        Response::Identity {
            identity: hex_encode(b"age-secret")
        }
    );
    call(
        &service,
        Request::Lock {
            vault: path.clone(),
        },
    );
    assert!(matches!(
        call(&service, Request::Identity { vault: path }).response,
        Response::Error { .. }
    ));
}

#[test]
fn gate_operations_roundtrip_but_the_mac_implementation_is_hk4_seamed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_string_lossy().into_owned();
    let fake = symvault_hk::protocol::HelperService::new(
        FakeKeychain::new(),
        FakeGate,
        Arc::new(Prompt(false)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    let sealed = call(
        &fake,
        Request::GateSeal {
            vault: path.clone(),
            state: "off".to_owned(),
        },
    );
    assert_eq!(
        sealed.response,
        Response::GateSeal {
            mac: "mac:off".to_owned()
        }
    );
    let checked = call(
        &fake,
        Request::GateCheck {
            vault: path.clone(),
            state: "off".to_owned(),
            mac: "mac:off".to_owned(),
        },
    );
    assert_eq!(checked.response, Response::GateCheck { allowed: true });
    let production =
        symvault_hk::protocol::HelperService::with_defaults(FakeKeychain::new(), UnavailableGate);
    assert_eq!(
        call(
            &production,
            Request::GateSeal {
                vault: path,
                state: "off".to_owned()
            }
        )
        .response
        .error_code(),
        Some("gate_mac_unavailable"),
        "HK4 owns MAC internals; HK2 fails closed"
    );
}

#[test]
fn incomplete_rotation_refuses_sessions_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = StateRecord::default();
    state.rotation.state = RotationState::Incomplete;
    state.rotation.phase = "published".to_owned();
    symvault_hk::write_state(dir.path(), &state).unwrap();
    let service = symvault_hk::protocol::HelperService::new(
        FakeKeychain::new(),
        FakeGate,
        Arc::new(Prompt(true)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    let vault = dir.path().to_string_lossy().into_owned();
    assert_eq!(
        call(&service, Request::Identity { vault })
            .response
            .error_code(),
        Some("rotation_incomplete")
    );
    let _ = fs::metadata(dir.path());
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
#[test]
fn the_helper_peer_requirement_uses_the_hk1_identifier_constant() {
    let identifier = symvault_hk::protocol::WRAPPER_IDENTIFIER;
    assert_eq!(
        identifier,
        symvault_platform::bundle_path::WRAPPER_IDENTIFIER
    );
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/macos/helper/xpc_service.m"
    ))
    .unwrap();
    assert!(source.contains(&format!("identifier \\\"{identifier}\\\"")));
    assert!(source.contains("com.symaira.symvault.helper.xpc"));
    assert!(source.contains("xpc_connection_set_peer_code_signing_requirement"));
    assert!(!source.contains("identifier \"symvault\""));
}
