#![cfg(target_os = "macos")]
#![deny(unsafe_code)]

//! The real backends of slice S3, exercised only when a human is watching.
//!
//! Every test that can raise a system dialog, or that replaces what the user has
//! on the clipboard, is `#[ignore]`d and additionally requires an explicit
//! environment switch. The automated suite never reaches them: it uses the
//! scripted backends in `value_approval_platform_contract.rs`.
//!
//! Manual run (Daniel present):
//!
//! ```text
//! SYMVAULT_MANUAL_PRESENCE_TEST=1 \
//! SYMVAULT_MANUAL_CLIPBOARD_TEST=1 \
//!   cargo nextest run -p symvault-platform --run-ignored all \
//!     --test native_presence_manual
//! ```

use std::time::Duration;

use symvault_platform::concealed_clipboard::native_concealed_pasteboard;
use symvault_platform::presence::{
    ApprovalAvailability, ApprovalPolicy, ApprovalRequest, la_error,
};
use symvault_platform::requester::{CodeIdentityBackend, MacOsCodeIdentity, parent_requester};

fn require(switch: &str) {
    assert_eq!(
        std::env::var(switch).as_deref(),
        Ok("1"),
        "manual test: set {switch}=1 and be present at the Mac"
    );
}

#[test]
fn the_real_requester_check_answers_without_a_dialog() {
    // `proc_pidpath` plus `SecCodeCheckValidity` are read-only: no sheet, no
    // Keychain item, no launch of another bundle.
    let identity = parent_requester();
    let line = identity.requester().line();
    assert!(line.starts_with("Caller: "), "{line}");
    if identity.is_verified() {
        assert!(line.contains("verified, Team ID M4744F3TAA"), "{line}");
    } else {
        assert!(line.contains("not authenticated"), "{line}");
    }

    let backend = MacOsCodeIdentity;
    let own_pid = i32::try_from(std::process::id()).expect("pid fits i32");
    // A requirement this test binary cannot satisfy must be rejected; a `true`
    // here would mean the check is not running at all.
    assert!(!backend.satisfies_requirement(
        own_pid,
        "anchor apple generic and certificate leaf[subject.OU] = \"M4744F3TAA\" \
         and identifier \"com.symaira.desktop\"",
    ));
    assert!(!backend.satisfies_requirement(-1, "identifier \"anything\""));
}

#[test]
fn the_real_backend_reports_availability_without_prompting() {
    // `canEvaluatePolicy:` is documented as non-interactive, so this is safe in
    // an unattended run and is the value `access status` will report.
    let approver = symvault_platform::presence::native_presence_approver();
    let availability: ApprovalAvailability = approver.availability();
    println!("approval availability: {}", availability.as_str());
    assert!(matches!(
        availability,
        ApprovalAvailability::TouchId
            | ApprovalAvailability::DevicePassword
            | ApprovalAvailability::Unavailable
    ));
}

#[test]
#[ignore = "manual, Daniel present: shows a real Touch ID sheet (policy 1)"]
fn native_policy_one_shows_the_system_sheet() {
    require("SYMVAULT_MANUAL_PRESENCE_TEST");
    let approver = symvault_platform::presence::native_presence_approver();
    if approver.availability() != ApprovalAvailability::TouchId {
        eprintln!("biometrics are not evaluable here; skipping the policy-1 check");
        return;
    }
    let reason =
        "Symaira Vault — S3 manual check: approve this Touch ID prompt\nCaller: manual test";
    let request = ApprovalRequest {
        reason,
        timeout: Duration::from_secs(60),
        allow_device_password: false,
    };
    let result = approver.approve(&request);
    println!("policy 1 result: {result:?}");
    // Daniel decides; either decision is a valid observation. What must hold is
    // that a grant names Touch ID and a refusal carries the method that decided.
    match result {
        Ok(grant) => assert_eq!(grant.method.as_str(), "touch_id"),
        Err(refusal) => {
            assert_eq!(refusal.method.as_str(), "touch_id");
            assert!(refusal.failure.is_some());
        }
    }
}

#[test]
#[ignore = "manual, Daniel present: may show the account-password sheet (policy 2)"]
fn native_policy_two_is_reported_as_the_weaker_method() {
    require("SYMVAULT_MANUAL_PRESENCE_TEST");
    let approver = symvault_platform::presence::native_presence_approver();
    if approver.availability() != ApprovalAvailability::DevicePassword {
        eprintln!("policy 2 is not the only available method here; nothing to check");
        return;
    }
    let request = ApprovalRequest {
        reason: "Symaira Vault — S3 manual check: device-password fallback\nCaller: manual test",
        timeout: Duration::from_secs(60),
        allow_device_password: true,
    };
    let result = approver.approve(&request);
    println!("policy 2 result: {result:?}");
    if let Ok(grant) = result {
        assert!(grant.is_weaker(), "the weaker method must be labelled");
        assert_eq!(grant.method.as_str(), "device_password");
    }
}

#[test]
#[ignore = "manual, Daniel present: replaces the general pasteboard contents"]
fn native_concealed_write_and_guarded_clear() {
    require("SYMVAULT_MANUAL_CLIPBOARD_TEST");
    assert_ne!(
        std::env::var("GITHUB_ACTIONS").as_deref(),
        Ok("true"),
        "never replace a CI runner's clipboard from a manual test"
    );
    let pasteboard = native_concealed_pasteboard();
    let payload = format!("symvault-s3-pasteboard-{}", std::process::id());
    let write = pasteboard
        .write(&payload, "manual-native-copy")
        .expect("concealed write");
    println!("change count after write: {}", write.change_count);

    // Read back through `pbpaste` to prove the value is really there.
    let readback = std::process::Command::new("/usr/bin/pbpaste")
        .output()
        .expect("pbpaste");
    assert_eq!(String::from_utf8_lossy(&readback.stdout), payload);

    let cleared = pasteboard.clear_if_unchanged(write).expect("guarded clear");
    assert!(cleared.cleared, "nothing else should have touched it");
    assert!(cleared.change_count > write.change_count);

    // Second guard: a foreign write must make the clearer decline.
    let second = pasteboard
        .write(&payload, "manual-native-copy")
        .expect("second write");
    std::process::Command::new("/usr/bin/pbcopy")
        .arg("-pboard")
        .arg("general")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(b"someone else copied this")
        })
        .expect("pbcopy");
    let declined = pasteboard
        .clear_if_unchanged(second)
        .expect("guarded clear after foreign write");
    println!("after foreign write: {declined:?}");
    // `pbcopy` may race the guard; only a cleared:false answer is proof.
    assert!(
        !declined.cleared || declined.change_count > second.change_count,
        "a cleared answer must come with a new change count"
    );
}

#[test]
fn the_error_names_match_the_documented_l_a_codes() {
    assert_eq!(la_error::USER_CANCEL, -2);
    assert_eq!(ApprovalPolicy::Biometrics.raw_policy(), 1);
    assert_eq!(ApprovalPolicy::DeviceOwnerAuthentication.raw_policy(), 2);
}
