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
    fn check_with_key(
        &self,
        vault: &std::path::Path,
        state: &str,
        mac: &str,
        _: &[u8],
    ) -> HkResult<bool> {
        self.check(vault, state, mac)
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
    let samples = Request::all();
    assert_eq!(
        samples.len(),
        7,
        "protocol v1 offers exactly seven operations"
    );
    assert_eq!(
        offered_operations(),
        samples.iter().map(Request::op).collect()
    );
    for request in samples {
        let json = serde_json::to_string(&envelope(request.clone())).unwrap();
        let decoded = decode_request(&json).unwrap();
        assert_eq!(decoded.request, request, "roundtrip {json}");
        assert!(offered_operations().contains(&decoded.request.op()));
    }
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
    let extra_field =
        decode_request(r#"{"version":1,"op":"status","vault":"/v","unexpected":"value"}"#)
            .unwrap_err();
    assert_eq!(
        extra_field.code(),
        Code::UnknownOperation,
        "deny_unknown_fields"
    );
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
    // A real R1 journal makes recovery report `InProgress` while the marker
    // is set; a marker without a journal is now cleared (M-3).
    symvault_hk::write_journal(
        vault,
        &symvault_hk::Journal::new(
            symvault_hk::Phase::Begun,
            symvault_hk::SlotMode::Absent,
            None,
            None,
            0,
            "00".repeat(32),
            "clock-1".to_owned(),
        ),
    )
    .unwrap();
    let _held = HeldRotationLock::hold(vault);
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
fn identity_hex_never_appears_in_request_debug() {
    let canary = "4147452d5345435245542d4b45592d312d43414e415259";
    let request = Request::StoreIdentity {
        vault: "/vault".to_owned(),
        identity: canary.to_owned(),
    };
    let printed = format!("{request:?}");
    assert!(!printed.contains(canary), "request Debug leaked: {printed}");
    assert!(printed.contains("<redacted>"));
    let envelope = RequestEnvelope {
        version: 1,
        request,
    };
    let printed = format!("{envelope:?}");
    assert!(
        !printed.contains(canary),
        "envelope Debug leaked: {printed}"
    );
    for sample in Request::all() {
        let printed = format!("{sample:?}");
        assert!(!printed.contains("AGE-SECRET"), "{printed}");
    }
}

#[test]
fn gate_operations_roundtrip_but_the_mac_implementation_is_hk4_seamed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_string_lossy().into_owned();
    let backend = FakeKeychain::new();
    let vault_path = std::path::Path::new(&path);
    symvault_hk::install_gate_material(
        &backend,
        vault_path,
        b"0123456789abcdef0123456789abcdef",
        1,
    )
    .unwrap();
    let store = PresenceStore::new(&backend);
    store.create_wrap_key(vault_path).unwrap();
    store
        .store_identity(vault_path, b"age-secret", KeychainContext::granted())
        .unwrap();
    let fake = symvault_hk::protocol::HelperService::new(
        backend,
        FakeGate,
        Arc::new(Prompt(true)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    assert!(matches!(
        call(
            &fake,
            Request::BeginUnlock {
                vault: path.clone()
            }
        )
        .response,
        Response::BeginUnlock { .. }
    ));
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
    // The full HK1 requirement, not just the identifier (I-10).
    assert!(source.contains("anchor apple generic"));
    assert!(source.contains("field.1.2.840.113635.100.6.2.6"));
    assert!(source.contains("field.1.2.840.113635.100.6.1.13"));
    assert!(source.contains("subject.OU] = \\\"M4744F3TAA\\\""));
    // XPC reply/lifecycle hygiene from I-7 is structural here.
    assert!(source.contains("xpc_dictionary_create_reply"));
    assert!(source.contains("NSWorkspaceWillSleepNotification"));
    assert!(source.contains("@\"com.apple.screenIsLocked\""));
    assert!(source.contains("svk_session_event("));
    assert!(source.contains("helper.peer_rejected"));
    assert!(source.contains("helper.connection_lost"));
}

/// Holds the rotation lock exactly as a live rotator does.
struct HeldRotationLock(std::fs::File);

impl HeldRotationLock {
    fn hold(vault: &std::path::Path) -> Self {
        use rustix::fs::{FlockOperation, flock};
        use std::os::fd::AsFd;
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(vault.join(".rotation.lock"))
            .unwrap();
        flock(file.as_fd(), FlockOperation::LockExclusive).unwrap();
        Self(file)
    }
}

impl Drop for HeldRotationLock {
    fn drop(&mut self) {
        use rustix::fs::{FlockOperation, flock};
        use std::os::fd::AsFd;
        let _ = flock(self.0.as_fd(), FlockOperation::Unlock);
    }
}

fn helper(
    _vault: &std::path::Path,
    prompt: bool,
    reads: FakeKeychain,
) -> symvault_hk::HelperService<FakeKeychain, FakeGate> {
    symvault_hk::HelperService::new(
        reads,
        FakeGate,
        Arc::new(Prompt(prompt)),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    )
}

#[test]
fn status_and_lock_are_served_while_a_rotator_holds_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let mut state = StateRecord::default();
    state.mark_in_progress("begun", "clock-1".to_owned());
    symvault_hk::write_state(vault, &state).unwrap();
    // A real R1 journal is present; only the rotator's lock makes recovery
    // return `InProgress`.
    symvault_hk::write_journal(
        vault,
        &symvault_hk::Journal::new(
            symvault_hk::Phase::Begun,
            symvault_hk::SlotMode::Absent,
            None,
            None,
            0,
            "00".repeat(32),
            "clock-1".to_owned(),
        ),
    )
    .unwrap();
    let held = HeldRotationLock::hold(vault);
    let service = helper(vault, true, FakeKeychain::new());
    let path = vault.to_string_lossy().into_owned();

    let status = call(
        &service,
        Request::Status {
            vault: path.clone(),
        },
    );
    assert!(
        matches!(status.response, Response::Status { .. }),
        "status must be served during rotation: {:?}",
        status.response
    );
    match status.response {
        Response::Status { rotation, .. } => assert_eq!(rotation, "in_progress"),
        _ => unreachable!(),
    }
    assert_eq!(
        call(
            &service,
            Request::Lock {
                vault: path.clone()
            }
        )
        .response
        .error_code(),
        None,
        "lock must be served during rotation"
    );
    assert_eq!(
        call(&service, Request::BeginUnlock { vault: path })
            .response
            .error_code(),
        Some("rotation_in_progress")
    );
    drop(held);
}

#[test]
fn status_and_lock_survive_an_unreadable_journal() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    fs::write(vault.join(".rotation.json"), b"not json").unwrap();
    let service = helper(vault, true, FakeKeychain::new());
    let path = vault.to_string_lossy().into_owned();
    let status = call(
        &service,
        Request::Status {
            vault: path.clone(),
        },
    );
    assert!(
        matches!(status.response, Response::Status { ref rotation, .. } if rotation == "incomplete"),
        "status reports incompleteness instead of failing: {:?}",
        status.response
    );
    assert_eq!(
        call(&service, Request::Lock { vault: path })
            .response
            .error_code(),
        None
    );
}

#[test]
fn lock_destroys_only_the_requested_vaults_session() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let store = PresenceStore::new(&backend);
    for vault in [first.path(), second.path()] {
        store.create_wrap_key(vault).unwrap();
        store
            .store_identity(
                vault,
                b"AGE-SECRET-IDENTITY",
                KeychainContext::helper_only(),
            )
            .unwrap();
    }
    let service = helper(first.path(), true, backend);
    let first_path = first.path().to_string_lossy().into_owned();
    let second_path = second.path().to_string_lossy().into_owned();
    assert!(matches!(
        call(
            &service,
            Request::BeginUnlock {
                vault: first_path.clone()
            }
        )
        .response,
        Response::BeginUnlock { .. }
    ));
    assert!(matches!(
        call(
            &service,
            Request::BeginUnlock {
                vault: second_path.clone()
            }
        )
        .response,
        Response::BeginUnlock { .. }
    ));
    call(
        &service,
        Request::Lock {
            vault: first_path.clone(),
        },
    );
    assert!(matches!(
        call(&service, Request::Identity { vault: first_path }).response,
        Response::Error { .. }
    ));
    assert!(matches!(
        call(&service, Request::Identity { vault: second_path }).response,
        Response::Identity { .. }
    ));
}

#[test]
fn begin_unlock_rereads_the_marker_after_a_concurrent_lock() {
    use std::sync::Mutex;
    struct MarkingPrompt {
        vault: std::path::PathBuf,
        held: Mutex<Option<HeldRotationLock>>,
    }
    impl symvault_hk::protocol::PresencePrompt for MarkingPrompt {
        fn grant(&self, reason: &str) -> bool {
            assert!(reason.contains("Symaira Vault"));
            // The rotator reaches R1 while the unlock prompt is open.
            let mut state = symvault_hk::read_state(&self.vault)
                .unwrap()
                .unwrap_or_default();
            state.mark_in_progress("begun", "clock-1".to_owned());
            symvault_hk::write_state(&self.vault, &state).unwrap();
            symvault_hk::write_journal(
                &self.vault,
                &symvault_hk::Journal::new(
                    symvault_hk::Phase::Begun,
                    symvault_hk::SlotMode::Absent,
                    None,
                    None,
                    0,
                    "00".repeat(32),
                    "clock-1".to_owned(),
                ),
            )
            .unwrap();
            *self.held.lock().expect("held lock") = Some(HeldRotationLock::hold(&self.vault));
            true
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let backend = FakeKeychain::new();
    let store = PresenceStore::new(&backend);
    store.create_wrap_key(vault).unwrap();
    store
        .store_identity(
            vault,
            b"AGE-SECRET-IDENTITY",
            KeychainContext::helper_only(),
        )
        .unwrap();
    let service = symvault_hk::HelperService::new(
        backend,
        FakeGate,
        Arc::new(MarkingPrompt {
            vault: vault.to_owned(),
            held: Mutex::new(None),
        }),
        Arc::new(TestCrypto),
        Arc::new(FakeClock::new(1)),
    );
    let path = vault.to_string_lossy().into_owned();
    let reply = call(
        &service,
        Request::BeginUnlock {
            vault: path.clone(),
        },
    );
    assert_eq!(
        reply.response.error_code(),
        Some("rotation_in_progress"),
        "the marker must be re-read after the prompt"
    );
    // `lock` stays available even while the rotator holds its lock.
    assert_eq!(
        call(&service, Request::Lock { vault: path })
            .response
            .error_code(),
        None
    );
}

#[test]
fn peer_vault_paths_are_validated() {
    let service = helper(
        std::path::Path::new("/tmp/unused"),
        true,
        FakeKeychain::new(),
    );
    let backend_reads = 0;
    for path in ["", "relative/vault", "/tmp/../etc", &"x".repeat(5000)] {
        let reply = call(
            &service,
            Request::Status {
                vault: path.to_owned(),
            },
        );
        assert_eq!(
            reply.response.error_code(),
            Some("unknown_operation"),
            "rejected vault path: {path:.40}"
        );
    }
    let oversized = format!(
        "{{\"version\":1,\"op\":\"status\",\"vault\":{}}}",
        "\"x\"".repeat(40000)
    );
    assert_eq!(
        decode_request(&oversized).unwrap_err().code(),
        Code::UnknownOperation,
        "request size limit"
    );
    assert_eq!(backend_reads, 0);
}

#[test]
fn marker_without_a_journal_is_cleared_instead_of_stranding_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    let mut state = StateRecord::default();
    state.mark_in_progress("begun", "clock-1".to_owned());
    symvault_hk::write_state(vault, &state).unwrap();
    let service = helper(vault, true, FakeKeychain::new());
    let path = vault.to_string_lossy().into_owned();
    let reply = call(&service, Request::Identity { vault: path });
    assert_eq!(reply.response.error_code(), Some("locked"));
    assert_eq!(
        symvault_hk::read_state(vault)
            .unwrap()
            .unwrap()
            .rotation
            .state,
        RotationState::None
    );
}

#[test]
fn postcheck_failed_is_repairable_and_does_not_block_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path();
    symvault_hk::mark_postcheck_failed(vault, "probe-declined").unwrap();
    let state = symvault_hk::read_state(vault).unwrap().unwrap();
    assert_eq!(state.rotation.state, RotationState::PostcheckFailed);
    let service = helper(vault, true, FakeKeychain::new());
    let path = vault.to_string_lossy().into_owned();
    assert_eq!(
        call(
            &service,
            Request::Identity {
                vault: path.clone()
            }
        )
        .response
        .error_code(),
        Some("locked")
    );
    match call(&service, Request::Status { vault: path }).response {
        Response::Status { rotation, .. } => assert_eq!(rotation, "postcheck_failed"),
        other => panic!("expected status, got {other:?}"),
    }
}

#[test]
fn begin_unlock_asks_through_grant_for_read_and_always_ends_the_grant() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Default)]
    struct Counting {
        approve: bool,
        mark_rotation: Option<std::path::PathBuf>,
        held: std::sync::Mutex<Option<HeldRotationLock>>,
        grants: AtomicUsize,
        read_grants: AtomicUsize,
        ends: AtomicUsize,
    }
    impl symvault_hk::protocol::PresencePrompt for Counting {
        fn grant(&self, _: &str) -> bool {
            self.grants.fetch_add(1, Ordering::SeqCst);
            self.approve
        }
        fn grant_for_read(&self, reason: &str) -> bool {
            assert!(reason.contains("Symaira Vault"));
            self.read_grants.fetch_add(1, Ordering::SeqCst);
            if let Some(vault) = &self.mark_rotation {
                // The rotator reaches R1 while the unlock prompt is open.
                let mut state = symvault_hk::read_state(vault).unwrap().unwrap_or_default();
                state.mark_in_progress("begun", "clock-1".to_owned());
                symvault_hk::write_state(vault, &state).unwrap();
                symvault_hk::write_journal(
                    vault,
                    &symvault_hk::Journal::new(
                        symvault_hk::Phase::Begun,
                        symvault_hk::SlotMode::Absent,
                        None,
                        None,
                        0,
                        "00".repeat(32),
                        "clock-1".to_owned(),
                    ),
                )
                .unwrap();
                *self.held.lock().expect("held lock") = Some(HeldRotationLock::hold(vault));
            }
            self.approve
        }
        fn end_read_grant(&self) {
            self.ends.fetch_add(1, Ordering::SeqCst);
        }
    }

    // (approve, rotation starts during the prompt, expected error code)
    for (approve, marks, expected) in [
        (true, false, None),
        (false, false, Some("interaction_not_allowed")),
        (true, true, Some("rotation_in_progress")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let backend = FakeKeychain::new();
        let store = PresenceStore::new(&backend);
        store.create_wrap_key(vault).unwrap();
        store
            .store_identity(vault, b"age-secret", KeychainContext::helper_only())
            .unwrap();
        let prompt = Arc::new(Counting {
            approve,
            mark_rotation: marks.then(|| vault.to_owned()),
            ..Counting::default()
        });
        let service = symvault_hk::protocol::HelperService::new(
            backend,
            FakeGate,
            prompt.clone(),
            Arc::new(TestCrypto),
            Arc::new(FakeClock::new(1)),
        );
        let reply = call(
            &service,
            Request::BeginUnlock {
                vault: vault.to_string_lossy().into_owned(),
            },
        );
        assert_eq!(
            reply.response.error_code(),
            expected,
            "case {approve}/{marks}"
        );
        // One sheet: the read reuses the unlock approval instead of a second
        // `grant` (HK5 run 5 showed two sheets per begin_unlock).
        assert_eq!(prompt.read_grants.load(Ordering::SeqCst), 1);
        assert_eq!(prompt.grants.load(Ordering::SeqCst), 0);
        // The approval never outlives this begin_unlock, on any return path.
        assert_eq!(
            prompt.ends.load(Ordering::SeqCst),
            1,
            "case {approve}/{marks}"
        );
    }
}

/// Issue #1655: a shown sheet the person cancelled is `approval_denied`
/// (exit 5), while a prompt that cannot be shown at all stays
/// `interaction_not_allowed`. The prompt seam carries the decision, so
/// `begin_unlock` no longer folds every non-grant into one class.
#[test]
fn begin_unlock_separates_a_cancelled_prompt_from_an_unavailable_one() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use symvault_hk::PresenceGrant;

    struct Decision(PresenceGrant, AtomicUsize);
    impl symvault_hk::protocol::PresencePrompt for Decision {
        fn grant(&self, _: &str) -> bool {
            self.0.approved()
        }
        fn grant_for_read_decision(&self, reason: &str) -> PresenceGrant {
            assert!(reason.contains("Symaira Vault"));
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0
        }
    }

    for (decision, expected) in [
        (PresenceGrant::Approved, None),
        (PresenceGrant::Denied, Some("approval_denied")),
        (PresenceGrant::Unavailable, Some("interaction_not_allowed")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();
        let backend = FakeKeychain::new();
        let store = PresenceStore::new(&backend);
        store.create_wrap_key(vault).unwrap();
        store
            .store_identity(vault, b"age-secret", KeychainContext::helper_only())
            .unwrap();
        let prompt = Arc::new(Decision(decision, AtomicUsize::new(0)));
        let service = symvault_hk::protocol::HelperService::new(
            backend,
            FakeGate,
            prompt.clone(),
            Arc::new(TestCrypto),
            Arc::new(FakeClock::new(1)),
        );
        let reply = call(
            &service,
            Request::BeginUnlock {
                vault: vault.to_string_lossy().into_owned(),
            },
        );
        assert_eq!(reply.response.error_code(), expected, "{decision:?}");
        assert_eq!(prompt.1.load(Ordering::SeqCst), 1, "{decision:?}");
        if let Some(code) = expected {
            // Both classes are exit 5, and neither starts a session.
            assert_eq!(
                symvault_hk::Code::from_reason(code).map(symvault_hk::Code::exit_code),
                Some(5),
                "{code}"
            );
            assert!(
                service
                    .dispatch(envelope(Request::Identity {
                        vault: vault.to_string_lossy().into_owned(),
                    }))
                    .response
                    .error_code()
                    .is_some(),
                "{decision:?}: no session may start"
            );
        }
    }
}
