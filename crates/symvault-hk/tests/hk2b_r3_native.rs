//! HK2b round 3, I-6 / I-7 / I-8: native macOS seams. Tests here never query
//! a real LAContext, launchd or a Mach service; they assert the pinned
//! constants and the probe-verified status mapping only.

#![cfg(debug_assertions)]

use symvault_hk::{
    FixedHelperStatus, HELPER_MACH_SERVICE, HELPER_PEER_REQUIREMENT, HELPER_PLIST_NAME,
    HelperStatus, helper_status, registered,
};

#[test]
fn helper_requires_approval_is_distinct_from_registered() {
    let probe = FixedHelperStatus(HelperStatus::RequiresApproval);
    assert_eq!(helper_status(&probe), HelperStatus::RequiresApproval);
    assert!(!registered(&probe));
    assert_eq!(HelperStatus::RequiresApproval.as_str(), "requires_approval");
    assert!(!HelperStatus::NotRegistered.is_registered());
    assert!(!HelperStatus::NotFound.is_registered());
    assert!(HelperStatus::Enabled.is_registered());
}

#[test]
fn helper_identity_matches_packaging_and_adr_0057() {
    assert_eq!(HELPER_PLIST_NAME, "com.symaira.symvault.helper.plist");
    assert_eq!(HELPER_MACH_SERVICE, "com.symaira.symvault.helper.xpc");
    assert!(HELPER_PEER_REQUIREMENT.contains("identifier \"com.symaira.symvault.helper\""));
    assert!(HELPER_PEER_REQUIREMENT.contains("subject.OU] = \"M4744F3TAA\""));
    assert!(HELPER_PEER_REQUIREMENT.contains("anchor apple generic"));
    assert!(HELPER_PEER_REQUIREMENT.contains("certificate leaf[field.1.2.840.113635.100.6.1.13]"));
}

#[test]
fn presence_adapter_uses_the_reply_block_selector() {
    // Structural check only: no LAContext is created. The synchronous
    // `evaluatePolicy:localizedReason:error:` selector does not exist on the
    // installed SDK (see hk2b-r3/apple-probes/api_probe.swift output).
    let platform = include_str!("../../symvault-platform/src/local_auth.rs");
    assert!(platform.contains("evaluatePolicy:localizedReason:reply:"));
    assert!(!platform.contains("localizedReason:error:"));
    assert!(platform.contains("recv_timeout"));
}
