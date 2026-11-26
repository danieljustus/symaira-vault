//! Slice S3 contract: policy order, requester identity and the change-count
//! guarded concealed write, exercised against fakes only.
//!
//! Nothing here touches LocalAuthentication, the pasteboard or a Keychain item:
//! the seams take a backend, and every backend in this file is local to the
//! test. The real backends are exercised only by the `#[ignore]`d manual tests
//! (`native_presence_manual.rs`), which require Daniel present.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use symvault_core::gate::{
    ApprovalAvailability, ApprovalMethod, ApprovalOutcome, GateError, GateOperation, PromptRequest,
    Requester,
};
use symvault_platform::concealed_clipboard::{
    ConcealedPasteboard, PasteboardBackend, SystemPasteboard,
};
use symvault_platform::presence::{
    ApprovalFailure, ApprovalGrant, ApprovalPolicy, ApprovalRefusal, ApprovalRequest,
    BackendFailure, PresenceApprover, PresenceBackend, Refusal, SystemPresenceApprover,
    effective_availability, la_error, localized_reason,
};
use symvault_platform::requester::{
    CodeIdentityBackend, DESKTOP_IDENTIFIER, DESKTOP_REQUIREMENT, RequesterIdentity,
    RequesterVerifier, SystemRequesterVerifier, VERIFIED_TEAM_ID,
};

// ---------------------------------------------------------------- approval --

#[derive(Default)]
struct Scripted {
    evaluable: (bool, bool),
    answers: Mutex<VecDeque<Result<(), BackendFailure>>>,
    asked: Mutex<Vec<ApprovalPolicy>>,
    reasons: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(evaluable: (bool, bool), answers: Vec<Result<(), BackendFailure>>) -> Self {
        Self {
            evaluable,
            answers: Mutex::new(answers.into()),
            asked: Mutex::new(Vec::new()),
            reasons: Mutex::new(Vec::new()),
        }
    }
}

impl PresenceBackend for Scripted {
    fn can_evaluate(&self, policy: ApprovalPolicy) -> bool {
        match policy {
            ApprovalPolicy::Biometrics => self.evaluable.0,
            ApprovalPolicy::DeviceOwnerAuthentication => self.evaluable.1,
        }
    }

    fn evaluate(
        &self,
        policy: ApprovalPolicy,
        reason: &str,
        _: Duration,
    ) -> Result<(), BackendFailure> {
        self.asked.lock().unwrap().push(policy);
        self.reasons.lock().unwrap().push(reason.to_owned());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(BackendFailure::Refused(ApprovalFailure::NOT_EVALUABLE)))
    }
}

fn approver(
    evaluable: (bool, bool),
    answers: Vec<Result<(), BackendFailure>>,
) -> SystemPresenceApprover<Scripted> {
    SystemPresenceApprover::new(Scripted::new(evaluable, answers))
}

#[test]
fn one_approval_reports_the_method_that_decided() {
    let subject = approver((true, true), vec![Ok(())]);
    assert_eq!(subject.availability(), ApprovalAvailability::TouchId);
    let grant = subject.approve(&ApprovalRequest::new("reason")).unwrap();
    assert_eq!(grant.method, ApprovalMethod::TouchId);
    assert!(!grant.is_weaker());
    assert_eq!(
        subject.backend().asked.lock().unwrap().as_slice(),
        [ApprovalPolicy::Biometrics],
        "policy 2 is never consulted while policy 1 is evaluable"
    );
}

#[test]
fn the_device_password_grant_is_labelled_weaker_and_never_silently_strong() {
    let subject = approver((false, true), vec![Ok(())]);
    assert_eq!(subject.availability(), ApprovalAvailability::DevicePassword);
    assert!(subject.availability().is_weaker());
    let grant = subject.approve(&ApprovalRequest::new("reason")).unwrap();
    assert_eq!(grant.method, ApprovalMethod::DevicePassword);
    assert!(grant.is_weaker());
    assert_eq!(
        subject.backend().asked.lock().unwrap().as_slice(),
        [ApprovalPolicy::DeviceOwnerAuthentication]
    );
}

#[test]
fn a_touch_id_refusal_is_final_and_does_not_reach_the_weaker_policy() {
    for code in [
        la_error::USER_CANCEL,
        la_error::USER_FALLBACK,
        la_error::AUTHENTICATION_FAILED,
    ] {
        let subject = approver(
            (true, true),
            vec![Err(BackendFailure::Refused(ApprovalFailure::new(code)))],
        );
        let refusal = subject.approve(&ApprovalRequest::new("r")).unwrap_err();
        assert_eq!(refusal.method, ApprovalMethod::TouchId);
        assert_eq!(
            subject.backend().asked.lock().unwrap().as_slice(),
            [ApprovalPolicy::Biometrics],
            "code {code} must not fall back"
        );
        let expected = match code {
            la_error::USER_CANCEL | la_error::USER_FALLBACK => Refusal::Cancelled,
            _ => Refusal::Denied,
        };
        assert_eq!(refusal.refusal, expected, "code {code}");
        assert_eq!(refusal.gate_error(), GateError::ApprovalDenied);
    }
}

#[test]
fn a_sensor_that_stops_working_falls_back_once_and_is_labelled_weaker() {
    for code in [
        la_error::BIOMETRY_NOT_AVAILABLE,
        la_error::BIOMETRY_NOT_ENROLLED,
        la_error::BIOMETRY_LOCKOUT,
    ] {
        let subject = approver(
            (true, true),
            vec![
                Err(BackendFailure::Refused(ApprovalFailure::new(code))),
                Ok(()),
            ],
        );
        let grant = subject
            .approve(&ApprovalRequest::new("r"))
            .unwrap_or_else(|refusal| panic!("code {code} should fall back: {refusal:?}"));
        assert_eq!(grant.method, ApprovalMethod::DevicePassword, "code {code}");
        assert!(grant.is_weaker());
        assert_eq!(
            subject.backend().asked.lock().unwrap().as_slice(),
            [
                ApprovalPolicy::Biometrics,
                ApprovalPolicy::DeviceOwnerAuthentication
            ],
            "exactly one retry, no loop"
        );
    }

    // Without the configured fallback the same sensor failure is a refusal and
    // no second sheet is shown.
    let subject = approver(
        (true, true),
        vec![Err(BackendFailure::Refused(ApprovalFailure::new(
            la_error::BIOMETRY_LOCKOUT,
        )))],
    );
    let mut request = ApprovalRequest::new("r");
    request.allow_device_password = false;
    assert_eq!(
        subject.approve(&request).unwrap_err().refusal,
        Refusal::Denied
    );
    assert_eq!(
        subject.backend().asked.lock().unwrap().as_slice(),
        [ApprovalPolicy::Biometrics]
    );
}

#[test]
fn every_refusal_class_maps_to_the_documented_gate_code() {
    let cases = [
        (
            Refusal::Unavailable,
            GateError::ApprovalUnavailable,
            None,
            ApprovalMethod::None,
        ),
        (
            Refusal::Denied,
            GateError::ApprovalDenied,
            Some(ApprovalOutcome::Denied),
            ApprovalMethod::TouchId,
        ),
        (
            Refusal::Cancelled,
            GateError::ApprovalDenied,
            Some(ApprovalOutcome::Cancelled),
            ApprovalMethod::TouchId,
        ),
        (
            Refusal::Timeout,
            GateError::ApprovalTimeout,
            Some(ApprovalOutcome::Timeout),
            ApprovalMethod::TouchId,
        ),
    ];
    for (refusal, error, outcome, method) in cases {
        let value = ApprovalRefusal {
            refusal,
            method,
            failure: None,
        };
        assert_eq!(value.gate_error(), error, "{refusal:?}");
        assert_eq!(value.outcome(), outcome, "{refusal:?}");
    }
}

#[test]
fn an_expired_deadline_is_a_timeout_with_no_value() {
    let subject = approver((true, true), vec![Err(BackendFailure::TimedOut)]);
    let refusal = subject.approve(&ApprovalRequest::new("r")).unwrap_err();
    assert_eq!(refusal.refusal, Refusal::Timeout);
    assert_eq!(refusal.gate_error(), GateError::ApprovalTimeout);
    assert_eq!(refusal.outcome(), Some(ApprovalOutcome::Timeout));
    assert!(refusal.outcome().unwrap().is_non_approval());
}

#[test]
fn nothing_evaluable_is_unavailable_and_is_not_charged_to_the_streak() {
    let subject = approver((false, false), vec![]);
    assert_eq!(subject.availability(), ApprovalAvailability::Unavailable);
    let refusal = subject.approve(&ApprovalRequest::new("r")).unwrap_err();
    assert_eq!(refusal.refusal, Refusal::Unavailable);
    assert_eq!(refusal.gate_error(), GateError::ApprovalUnavailable);
    assert_eq!(refusal.outcome(), None);
    assert!(subject.backend().asked.lock().unwrap().is_empty());
}

#[test]
fn the_fallback_configuration_decides_whether_the_password_may_approve() {
    // `approval_fallback: none` on a Mac without biometrics: no sheet at all.
    let subject = approver((false, true), vec![]);
    let mut request = ApprovalRequest::new("r");
    request.allow_device_password = false;
    let refusal = subject.approve(&request).unwrap_err();
    assert_eq!(refusal.refusal, Refusal::Unavailable);
    assert!(subject.backend().asked.lock().unwrap().is_empty());

    assert_eq!(
        effective_availability(ApprovalAvailability::DevicePassword, false),
        ApprovalAvailability::Unavailable
    );
    assert_eq!(
        effective_availability(ApprovalAvailability::DevicePassword, true),
        ApprovalAvailability::DevicePassword
    );
    assert_eq!(
        effective_availability(ApprovalAvailability::TouchId, false),
        ApprovalAvailability::TouchId
    );
}

#[test]
fn the_prompt_shown_is_the_prompt_the_gate_composed() {
    let text = PromptRequest::new(
        GateOperation::Reveal,
        Requester::VerifiedDesktop {
            team_id: VERIFIED_TEAM_ID.to_owned(),
        },
    )
    .path("entries/github.token")
    .field("password")
    .compose()
    .unwrap();
    let reason = localized_reason(&text);
    assert!(reason.starts_with("Symaira Vault — reveal password of entries/github.token"));
    assert!(reason.ends_with(&text.caller_line()));
    assert!(reason.contains("(verified, Team ID M4744F3TAA)"));

    let subject = approver((true, true), vec![Ok(())]);
    let mut request = ApprovalRequest::new(&reason);
    request.timeout = Duration::from_secs(5);
    subject.approve(&request).unwrap();
    assert_eq!(
        subject.backend().reasons.lock().unwrap().as_slice(),
        [reason],
        "the backend receives the composed reason verbatim"
    );
}

// --------------------------------------------------------------- requester --

#[derive(Default)]
struct Ids {
    path: Option<String>,
    verified: bool,
    requirements: Mutex<Vec<String>>,
}

impl CodeIdentityBackend for Ids {
    fn executable_path(&self, _: i32) -> Option<String> {
        self.path.clone()
    }
    fn satisfies_requirement(&self, _: i32, requirement: &str) -> bool {
        self.requirements
            .lock()
            .unwrap()
            .push(requirement.to_owned());
        self.verified
    }
}

#[test]
fn the_desktop_requirement_names_the_product_team_and_identifier() {
    assert!(DESKTOP_REQUIREMENT.contains("anchor apple generic"));
    // Developer ID only: intermediate and leaf markers (HK0 step 9).
    assert!(DESKTOP_REQUIREMENT.contains("certificate 1[field.1.2.840.113635.100.6.2.6] exists"));
    assert!(
        DESKTOP_REQUIREMENT.contains("certificate leaf[field.1.2.840.113635.100.6.1.13] exists")
    );
    assert!(DESKTOP_REQUIREMENT.contains("certificate leaf[subject.OU] = \"M4744F3TAA\""));
    assert!(DESKTOP_REQUIREMENT.contains(&format!("identifier \"{DESKTOP_IDENTIFIER}\"")));
    assert!(!DESKTOP_REQUIREMENT.contains("com.symaira.desktop"));
}

/// A build of the old desktop bundle must fail the new requirement: the bundle
/// identifier is part of the code identity, so the renamed product cannot
/// inherit verification from a previous `com.symaira.desktop` build.
struct OldDesktopIdentifierBackend;

impl CodeIdentityBackend for OldDesktopIdentifierBackend {
    fn executable_path(&self, _: i32) -> Option<String> {
        Some("/Applications/Symaira Desktop.app/Contents/MacOS/Symaira Desktop".to_owned())
    }

    fn satisfies_requirement(&self, _: i32, requirement: &str) -> bool {
        requirement.contains("identifier \"com.symaira.desktop\"")
    }
}

#[test]
fn a_desktop_build_with_the_old_identifier_is_not_authenticated() {
    let verifier = SystemRequesterVerifier::new(OldDesktopIdentifierBackend);
    let identity = verifier.identify(1234);
    assert!(!identity.is_verified());
    let line = identity.requester().line();
    assert!(
        line.contains("not authenticated"),
        "old identifier must not earn verified wording: {line}"
    );
}

#[test]
fn a_signed_desktop_parent_gets_the_verified_line() {
    let verifier = SystemRequesterVerifier::new(Ids {
        path: Some("/Applications/Symaira Desktop.app/Contents/MacOS/Symaira Desktop".into()),
        verified: true,
        ..Ids::default()
    });
    let identity = verifier.identify(99);
    assert!(identity.is_verified());
    assert_eq!(
        identity.requester().line(),
        "Caller: Symaira (verified, Team ID M4744F3TAA)"
    );
    assert_eq!(
        verifier.backend().requirements.lock().unwrap().as_slice(),
        [DESKTOP_REQUIREMENT]
    );
}

#[test]
fn an_agent_shell_is_named_and_marked_unauthenticated() {
    let verifier = SystemRequesterVerifier::new(Ids {
        path: Some("/bin/zsh".into()),
        verified: false,
        ..Ids::default()
    });
    let identity = verifier.identify(1234);
    assert_eq!(
        identity,
        RequesterIdentity::Unverified {
            name: "zsh".to_owned(),
            pid: 1234
        }
    );
    let line = identity.requester().line();
    assert_eq!(
        line,
        "Caller: unverified process \"zsh\" (pid 1234) — not authenticated"
    );
}

#[test]
fn an_unreadable_process_is_still_reported_and_never_verified() {
    let verifier = SystemRequesterVerifier::new(Ids::default());
    let identity = verifier.identify(-1);
    assert_eq!(
        identity,
        RequesterIdentity::Unverified {
            name: "unknown".to_owned(),
            pid: 0
        }
    );
    assert!(!identity.is_verified());
}

// -------------------------------------------------------------- pasteboard --

#[derive(Default)]
struct FakePasteboard {
    count: Mutex<i64>,
    contents: Mutex<Option<String>>,
    owner: Mutex<Option<String>>,
    writes: Mutex<Vec<String>>,
}

impl FakePasteboard {
    fn foreign_write(&self) -> i64 {
        let mut count = self.count.lock().unwrap();
        *count += 1;
        *self.contents.lock().unwrap() = Some("something else".to_owned());
        *count
    }
}

impl PasteboardBackend for &FakePasteboard {
    fn write_concealed(
        &self,
        text: &str,
        copy_id: &str,
    ) -> Result<i64, symvault_platform::concealed_clipboard::PasteboardWriteFailure> {
        let mut count = self.count.lock().unwrap();
        *count += 1;
        *self.contents.lock().unwrap() = Some(text.to_owned());
        *self.owner.lock().unwrap() = Some(copy_id.to_owned());
        self.writes.lock().unwrap().push(text.to_owned());
        Ok(*count)
    }
    fn change_count(&self) -> Result<i64, symvault_core::platform::PlatformError> {
        Ok(*self.count.lock().unwrap())
    }
    fn clear(&self) -> Result<i64, symvault_core::platform::PlatformError> {
        let mut count = self.count.lock().unwrap();
        *count += 1;
        *self.contents.lock().unwrap() = None;
        *self.owner.lock().unwrap() = None;
        Ok(*count)
    }
}

#[test]
fn a_guarded_clear_removes_only_its_own_write() {
    let backend = FakePasteboard::default();
    let pasteboard = SystemPasteboard::new(&backend);
    let write = pasteboard.write("hunter2", "0011223344556677").unwrap();
    assert_eq!(backend.writes.lock().unwrap().as_slice(), ["hunter2"]);
    assert_eq!(backend.contents.lock().unwrap().as_deref(), Some("hunter2"));

    let cleared = pasteboard.clear_if_unchanged(write).unwrap();
    assert!(cleared.cleared);
    assert!(cleared.change_count > write.change_count);
    assert!(backend.contents.lock().unwrap().is_none());
}

#[test]
fn a_foreign_write_since_our_copy_is_reported_and_left_alone() {
    let backend = FakePasteboard::default();
    let pasteboard = SystemPasteboard::new(&backend);
    let write = pasteboard.write("hunter2", "0011223344556677").unwrap();
    backend.foreign_write();

    let cleared = pasteboard.clear_if_unchanged(write).unwrap();
    assert!(!cleared.cleared, "another application owns the pasteboard");
    assert_eq!(
        backend.contents.lock().unwrap().as_deref(),
        Some("something else")
    );
    assert_eq!(
        backend.writes.lock().unwrap().as_slice(),
        ["hunter2"],
        "the value is written once, never re-written by the clearer"
    );
}

#[test]
fn a_backend_failure_is_never_reported_as_a_successful_copy() {
    struct Broken;
    impl PasteboardBackend for Broken {
        fn write_concealed(
            &self,
            _: &str,
            _: &str,
        ) -> Result<i64, symvault_platform::concealed_clipboard::PasteboardWriteFailure> {
            Err(
                symvault_platform::concealed_clipboard::PasteboardWriteFailure::not_published(
                    symvault_core::platform::PlatformError {
                        kind: symvault_core::platform::PlatformErrorKind::Unavailable,
                        message: "no pasteboard".to_owned(),
                    },
                ),
            )
        }
        fn change_count(&self) -> Result<i64, symvault_core::platform::PlatformError> {
            Err(symvault_core::platform::PlatformError {
                kind: symvault_core::platform::PlatformErrorKind::Unavailable,
                message: "no pasteboard".to_owned(),
            })
        }
        fn clear(&self) -> Result<i64, symvault_core::platform::PlatformError> {
            Err(symvault_core::platform::PlatformError {
                kind: symvault_core::platform::PlatformErrorKind::Unavailable,
                message: "no pasteboard".to_owned(),
            })
        }
    }
    let pasteboard = SystemPasteboard::new(Broken);
    let failure = pasteboard
        .write("value", "0011223344556677")
        .expect_err("no pasteboard");
    assert!(!failure.may_have_published, "nothing was stored");
    assert!(
        pasteboard
            .clear_if_unchanged(symvault_platform::concealed_clipboard::PasteboardWrite {
                change_count: 0
            })
            .is_err()
    );
}

#[test]
fn a_scripted_approver_is_not_a_gate_bypass() {
    // The trait object a release path could be handed: nothing here can produce
    // a value, it can only answer the same question the OS answers.
    let approver: Box<dyn PresenceApprover> = Box::new(approver((true, true), vec![Ok(())]));
    let grant: ApprovalGrant = approver.approve(&ApprovalRequest::new("r")).unwrap();
    assert_eq!(grant.method, ApprovalMethod::TouchId);
}
