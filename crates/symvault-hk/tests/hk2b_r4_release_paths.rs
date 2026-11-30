//! Round-4 regression: release-only helper/XPC paths run through shared
//! functions with injected results. No test touches launchd, a real helper,
//! the login keychain or `~/.symvault`.

#![cfg(debug_assertions)]

use std::time::Duration;

use symvault_hk::{
    AgeCrypto, Code, FixedHelperStatus, HelperRegistration, HelperStatus, IdentityCanary,
    NewVaultCanary, XpcClient, XpcTransport, check_peer_pin, helper_status_from_lookup,
    require_registered,
};

#[test]
fn missing_helper_class_is_a_typed_error_not_a_panic() {
    let missing = helper_status_from_lookup(|| None);
    assert_eq!(
        missing.unwrap_err().code(),
        Code::KeychainHardeningUnavailable
    );
    let present = helper_status_from_lookup(|| Some(HelperStatus::RequiresApproval)).unwrap();
    assert_eq!(present, HelperStatus::RequiresApproval);
    assert!(!present.is_registered());
}

#[test]
fn helper_registration_fails_closed_on_a_typed_probe_error() {
    struct Broken;
    impl HelperRegistration for Broken {
        fn status(&self) -> HelperStatus {
            HelperStatus::NotFound
        }
        fn try_status(&self) -> symvault_hk::HkResult<HelperStatus> {
            Err(symvault_hk::HkError::new(
                Code::KeychainHardeningUnavailable,
            ))
        }
    }
    assert_eq!(
        require_registered(&Broken).unwrap_err().code(),
        Code::KeychainHardeningUnavailable
    );
    assert!(require_registered(&FixedHelperStatus(HelperStatus::Enabled)).unwrap());
    assert!(!require_registered(&FixedHelperStatus(HelperStatus::RequiresApproval)).unwrap());
}

#[test]
fn peer_pin_nonzero_fails_closed_and_zero_is_allowed() {
    assert!(check_peer_pin(0).is_ok());
    for nonzero in [1, -1, 1728] {
        assert_eq!(
            check_peer_pin(nonzero).unwrap_err().code(),
            Code::KeychainHardeningUnavailable
        );
    }
}

#[test]
fn xpc_client_still_uses_the_pinned_transport_seam() {
    let transport = RecordingTransport::new(vec![
        r#"{"version":1,"response":{"kind":"lock","unlocked_before":true}}"#.to_owned(),
    ]);
    let client = XpcClient::with_timeout(transport.clone(), Duration::from_secs(1));
    assert!(
        client
            .lock(std::path::Path::new("/tmp/hk2b-r4-fake"))
            .is_ok()
    );
    assert_eq!(transport.requests().len(), 1);
}

#[derive(Clone)]
struct RecordingTransport {
    replies: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl RecordingTransport {
    fn new(replies: Vec<String>) -> Self {
        Self {
            replies: std::sync::Arc::new(std::sync::Mutex::new(replies)),
            requests: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl XpcTransport for RecordingTransport {
    fn call(
        &self,
        _service: &str,
        request: &str,
        _timeout: Duration,
    ) -> symvault_hk::HkResult<zeroize::Zeroizing<String>> {
        symvault_hk::protocol::decode_request(request)?;
        self.requests.lock().unwrap().push(request.to_owned());
        Ok(zeroize::Zeroizing::new(
            self.replies.lock().unwrap().remove(0),
        ))
    }
}

#[test]
fn fresh_vault_canary_uses_only_the_new_identity_envelope() {
    use symvault_crypto::{generate_identity, identity_string};

    let dir = tempfile::tempdir().unwrap();
    let identity = generate_identity();
    let text = identity_string(&identity);
    let candidate = text.as_bytes();
    let crypto = AgeCrypto::shipping();
    let canary = NewVaultCanary;

    assert!(
        !canary.verify(dir.path(), candidate, &crypto).unwrap(),
        "no identity.age means there is nothing to authenticate"
    );
    std::fs::write(
        dir.path().join("identity.age"),
        b"age-encryption.org/v1\n---\n",
    )
    .unwrap();
    assert!(canary.verify(dir.path(), candidate, &crypto).unwrap());
    assert!(
        !canary
            .verify(dir.path(), b"not an identity", &crypto)
            .unwrap(),
        "a non-identity candidate must not pass"
    );
}

#[test]
fn fresh_target_rule_covers_pre_hk_vaults() {
    let dir = tempfile::tempdir().unwrap();
    assert!(symvault_hk::is_fresh_target(dir.path()));
    std::fs::write(dir.path().join("identity.age"), b"legacy identity").unwrap();
    assert!(
        !symvault_hk::is_fresh_target(dir.path()),
        "a pre-HK vault has no state file but must not be treated as fresh"
    );
    let other = tempfile::tempdir().unwrap();
    std::fs::create_dir(other.path().join("entries")).unwrap();
    assert!(symvault_hk::is_fresh_target(other.path()));
    std::fs::write(other.path().join("entries/a.age"), b"x").unwrap();
    assert!(!symvault_hk::is_fresh_target(other.path()));
}

#[test]
fn mcp_gate_key_has_no_runtime_keyring_fallback_after_cutover() {
    use symvault_hk::{
        KeychainBackend, install_gate_material,
        store::{FakeKeychain, ItemClass, ItemRef},
        write_dp_gate_counter,
    };
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    // A single DP item makes DP authoritative; the key itself is absent.
    write_dp_gate_counter(dir.path(), &backend, 7).unwrap();
    let missing = symvault_hk::gate_key_for_server_with(dir.path(), &backend, false);
    assert_eq!(
        missing.unwrap_err().code(),
        symvault_hk::Code::KeychainHardeningUnavailable
    );
    assert!(
        !backend
            .exists(&ItemRef::new(dir.path(), ItemClass::GateKey))
            .unwrap(),
        "the refusal must not create a key"
    );
    install_gate_material(&backend, dir.path(), &[5u8; 32], 7).unwrap();
    assert!(
        symvault_hk::gate_key_for_server_with(dir.path(), &backend, false)
            .unwrap()
            .is_some()
    );
    assert!(
        symvault_hk::gate_key_for_server_with(dir.path(), &backend, true)
            .unwrap()
            .is_none(),
        "frozen fixtures keep the legacy authority"
    );
}
