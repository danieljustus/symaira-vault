//! Decision D: the CLI-side protocol v1 XPC client. Every operation is typed,
//! versioned and answered on the reply message; the transport and helper
//! registration status are injected so no test touches launchd or the helper.

#![cfg(debug_assertions)]

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use symvault_hk::{
    Code, FixedHelperRegistration, HELPER_MACH_SERVICE, HelperRegistration, PROTOCOL_VERSION,
    RecordingTransport, Response, XpcClient,
};

fn client(replies: Vec<String>) -> (XpcClient<RecordingTransport>, RecordingTransport) {
    let transport = RecordingTransport::new(replies);
    (XpcClient::new(transport.clone()), transport)
}

fn envelope(reply: &str) -> String {
    format!("{{\"version\":{PROTOCOL_VERSION},\"response\":{reply}}}")
}

#[test]
fn every_protocol_v1_operation_is_sent_with_the_mach_service_and_timeout() {
    let replies = vec![
        envelope(
            r#"{"kind":"status","unlocked":false,"expires_in_s":0,"idle_lock":"none","ttl_s":28800,"rotation":"none","phase":"","generation":0,"presence_slots":1,"passphrase_presence":"migrated"}"#,
        ),
        envelope(
            r#"{"kind":"begin_unlock","already_unlocked":false,"expires_in_s":28800,"idle_lock":"none"}"#,
        ),
        envelope(r#"{"kind":"store_identity","stored":true}"#),
        envelope(r#"{"kind":"identity","identity":"616263"}"#),
        envelope(r#"{"kind":"gate_check","allowed":true}"#),
        envelope(r#"{"kind":"gate_seal","mac":"aabb"}"#),
        envelope(r#"{"kind":"lock","unlocked_before":true}"#),
    ];
    let (mut client, transport) = client(replies);
    client.set_timeout(Duration::from_millis(1234));
    let vault = PathBuf::from("/fixture/vault");
    assert!(matches!(
        client.status(&vault).unwrap(),
        Response::Status { .. }
    ));
    assert!(matches!(
        client.begin_unlock(&vault).unwrap(),
        Response::BeginUnlock { .. }
    ));
    assert!(matches!(
        client.store_identity(&vault, b"AGE-SECRET").unwrap(),
        Response::StoreIdentity { .. }
    ));
    assert_eq!(
        client.identity(&vault).unwrap().as_slice(),
        b"abc",
        "the reply is the only identity channel"
    );
    assert!(matches!(
        client.gate_check(&vault, "{}", "aa").unwrap(),
        Response::GateCheck { allowed: true }
    ));
    assert!(matches!(
        client.gate_seal(&vault, "{}").unwrap(),
        Response::GateSeal { .. }
    ));
    assert!(matches!(
        client.lock(&vault).unwrap(),
        Response::Lock { .. }
    ));

    let calls = transport.calls();
    assert_eq!(calls.len(), 7);
    for (service, request, timeout) in calls {
        assert_eq!(service, HELPER_MACH_SERVICE);
        assert_eq!(timeout, Duration::from_millis(1234));
        assert!(request.contains(&format!("\"version\":{PROTOCOL_VERSION}")));
        assert!(
            !request.contains("AGE-SECRET"),
            "no secret in the request text"
        );
    }
    let ops: Vec<&str> = [
        "status",
        "begin_unlock",
        "store_identity",
        "identity",
        "gate_check",
        "gate_seal",
        "lock",
    ]
    .into_iter()
    .collect();
    for (index, op) in ops.iter().enumerate() {
        assert!(transport.requests()[index].contains(&format!("\"op\":\"{op}\"")));
    }
}

#[test]
fn helper_errors_and_wrong_versions_map_to_stable_codes() {
    let replies = vec![
        envelope(r#"{"kind":"error","code":"locked","exit_code":4}"#),
        r#"{"version":2,"response":{"kind":"lock","unlocked_before":false}}"#.to_owned(),
        "not json".to_owned(),
    ];
    let (client, _) = client(replies);
    let vault = PathBuf::from("/fixture/vault");
    assert_eq!(client.status(&vault).unwrap_err().code(), Code::Locked);
    assert_eq!(
        client.lock(&vault).unwrap_err().code(),
        Code::UnknownOperation
    );
    assert_eq!(
        client.lock(&vault).unwrap_err().code(),
        Code::UnknownOperation
    );
}

#[test]
fn helper_registration_is_a_seam_not_a_hardcoded_false() {
    assert!(!symvault_hk::registered(
        &FixedHelperRegistration::NOT_REGISTERED
    ));
    assert!(symvault_hk::registered(&FixedHelperRegistration::ENABLED));
    let calls = Mutex::new(0);
    struct Counting<'a>(&'a Mutex<u32>);
    impl HelperRegistration for Counting<'_> {
        fn status(&self) -> symvault_hk::HelperStatus {
            *self.0.lock().unwrap() += 1;
            symvault_hk::HelperStatus::Enabled
        }
    }
    assert!(symvault_hk::registered(&Counting(&calls)));
    assert_eq!(*calls.lock().unwrap(), 1);
}

#[test]
fn helper_status_never_registers_and_the_fake_records_calls() {
    let probe = symvault_hk::FakeHelperRegistration::new(symvault_hk::HelperStatus::NotRegistered);
    assert_eq!(
        symvault_hk::helper_status(&probe),
        symvault_hk::HelperStatus::NotRegistered
    );
    assert!(
        probe.calls().is_empty(),
        "a read must not register anything"
    );
}

#[test]
fn helper_register_and_unregister_are_explicit_seam_operations() {
    let probe = symvault_hk::FakeHelperRegistration::with_results(
        symvault_hk::HelperStatus::NotRegistered,
        symvault_hk::HelperStatus::RequiresApproval,
        symvault_hk::HelperStatus::NotRegistered,
    );
    assert_eq!(
        probe.register().unwrap(),
        symvault_hk::HelperStatus::RequiresApproval
    );
    assert_eq!(probe.status(), symvault_hk::HelperStatus::RequiresApproval);
    assert_eq!(
        probe.unregister().unwrap(),
        symvault_hk::HelperStatus::NotRegistered
    );
    assert_eq!(probe.calls(), vec!["register", "unregister"]);
}

#[test]
fn read_only_probes_cannot_register_by_default() {
    let probe = symvault_hk::FixedHelperRegistration::NOT_REGISTERED;
    assert_eq!(
        probe.register().unwrap_err().code(),
        Code::KeychainHardeningUnavailable
    );
    assert_eq!(
        probe.unregister().unwrap_err().code(),
        Code::KeychainHardeningUnavailable
    );
}

#[test]
fn helper_status_raw_values_are_the_probe_verified_sma_values() {
    for (status, raw) in [
        (symvault_hk::HelperStatus::NotRegistered, 0),
        (symvault_hk::HelperStatus::Enabled, 1),
        (symvault_hk::HelperStatus::RequiresApproval, 2),
        (symvault_hk::HelperStatus::NotFound, 3),
    ] {
        assert_eq!(status.raw(), raw);
    }
    assert_eq!(
        symvault_hk::HelperStatus::RequiresApproval.as_str(),
        "requires_approval"
    );
}
