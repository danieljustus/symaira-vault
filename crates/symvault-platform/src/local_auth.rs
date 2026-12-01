//! LocalAuthentication through the Objective-C runtime (macOS only).
//!
//! LocalAuthentication has no safe Rust binding: the context lifecycle, the two
//! `canEvaluatePolicy:`/`evaluatePolicy:` message sends and the reply block are
//! declared here, and nothing else in the workspace talks to the framework. The
//! prompt is shown in-process so the system sheet names the signed `symvault`
//! binary (the former JXA bridge made it name `osascript`, #1243).
//!
//! The reply block runs on a private queue. It records only an outcome and a
//! code; it never calls back into Rust state, logs, or holds a value.

use std::ffi::CString;
use std::sync::mpsc;
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyObject, Bool};
use objc2::{class, msg_send};

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

/// `LAPolicyDeviceOwnerAuthenticationWithBiometrics`: biometrics only. The
/// second policy (`deviceOwnerAuthentication`, raw value 2) is introduced by
/// [`crate::presence::ApprovalPolicy`]; this module only takes raw values.
pub(crate) const POLICY_BIOMETRICS: isize = 1;

/// `LAPolicyDeviceOwnerAuthentication` (raw 2): biometrics or the account
/// password. Used only when policy 1 cannot be evaluated; the weaker grant is
/// still a user-presence decision, matching the ACL's `userPresence` (N-M8).
pub(crate) const POLICY_DEVICE_OWNER: isize = 2;

/// The result of one `evaluatePolicy:` call.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PolicyOutcome {
    Authenticated,
    /// LocalAuthentication replied with an `LAError` code.
    Rejected {
        code: i64,
    },
    /// Our own deadline expired; `invalidate()` dismissed the sheet.
    TimedOut,
    /// No context could be created or the policy cannot be evaluated here.
    NotEvaluable,
}

fn context() -> Retained<AnyObject> {
    // SAFETY: `+[LAContext new]` returns a retained, initialised object.
    unsafe { msg_send![class!(LAContext), new] }
}

fn ns_string(value: &str) -> Retained<AnyObject> {
    let value = CString::new(value.replace('\0', "")).expect("NUL removed");
    // SAFETY: `stringWithUTF8String:` copies the NUL-terminated UTF-8 bytes; the
    // returned autoreleased string is retained by objc2.
    unsafe { msg_send![class!(NSString), stringWithUTF8String: value.as_ptr()] }
}

/// The outcome of one presence evaluation, mapped from SDK `LAError` codes.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresenceDecision {
    Approved,
    /// Cancel/userCancel/systemCancel/appCancel (and a failed or timed-out
    /// attempt): one denial, no retry loop.
    Denied,
    /// Lockout, not-enrolled, no passcode or no evaluable policy.
    Unavailable,
}

/// Maps one SDK reply to the stable decision and says whether policy 2 may be
/// tried. A shown sheet that was refused by the human is final; only an
/// unusable sensor (or a policy that cannot be evaluated at all) retries.
#[cfg(target_os = "macos")]
#[must_use]
fn policy_outcome(outcome: PolicyOutcome) -> (PresenceDecision, bool) {
    match outcome {
        PolicyOutcome::Authenticated => (PresenceDecision::Approved, false),
        PolicyOutcome::Rejected { code } => {
            const USER_CANCEL: i64 = -2;
            const USER_FALLBACK: i64 = -3;
            const SYSTEM_CANCEL: i64 = -4;
            const PASSCODE_NOT_SET: i64 = -5;
            const BIOMETRY_NOT_AVAILABLE: i64 = -6;
            const BIOMETRY_NOT_ENROLLED: i64 = -7;
            const BIOMETRY_LOCKOUT: i64 = -8;
            const APP_CANCEL: i64 = -9;
            const INVALID_CONTEXT: i64 = -10;
            const NOT_INTERACTIVE: i64 = -1004;
            match code {
                -1 | USER_CANCEL | USER_FALLBACK | SYSTEM_CANCEL | APP_CANCEL | INVALID_CONTEXT => {
                    (PresenceDecision::Denied, false)
                }
                PASSCODE_NOT_SET
                | BIOMETRY_NOT_AVAILABLE
                | BIOMETRY_NOT_ENROLLED
                | BIOMETRY_LOCKOUT
                | NOT_INTERACTIVE => (PresenceDecision::Unavailable, true),
                _ => (PresenceDecision::Unavailable, false),
            }
        }
        PolicyOutcome::TimedOut => (PresenceDecision::Denied, false),
        PolicyOutcome::NotEvaluable => (PresenceDecision::Unavailable, true),
    }
}

#[cfg(target_os = "macos")]
#[must_use]
pub fn evaluate_presence(reason: &str, timeout: Duration) -> PresenceDecision {
    evaluate_presence_with(reason, timeout, evaluate)
}

/// The retry/sequence logic behind [`evaluate_presence`], with the evaluator
/// injected so the two-stage policy order and the shared deadline are
/// executable in a test without raising a real Touch ID sheet (R4-M6).
#[cfg(target_os = "macos")]
fn evaluate_presence_with(
    reason: &str,
    timeout: Duration,
    evaluator: impl Fn(isize, &str, Duration) -> PolicyOutcome,
) -> PresenceDecision {
    let started = std::time::Instant::now();
    let first = policy_outcome(evaluator(POLICY_BIOMETRICS, reason, timeout));
    if !first.1 {
        return first.0;
    }
    // One deadline for the whole call: the fallback sheet never gets a fresh
    // full timeout (ADR 0050, review A5).
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return PresenceDecision::Denied;
    }
    policy_outcome(evaluator(POLICY_DEVICE_OWNER, reason, remaining)).0
}

/// Like [`evaluate_presence`], but hands back the `LAContext` that
/// authenticated. A Keychain read that passes it as
/// `kSecUseAuthenticationContext` is satisfied without a second sheet, so one
/// human decision covers the prompt and the presence-protected read that
/// follows it (HK5 run 5: two sheets per `begin_unlock`, #1652).
#[cfg(target_os = "macos")]
#[must_use]
pub fn evaluate_presence_retaining(
    reason: &str,
    timeout: Duration,
) -> (PresenceDecision, Option<Retained<AnyObject>>) {
    evaluate_presence_retaining_with(
        reason,
        timeout,
        context,
        |context, policy, reason, timeout| evaluate_in(context, policy, reason, timeout),
    )
}

/// The context bookkeeping behind [`evaluate_presence_retaining`]: every
/// policy attempt gets a fresh context, and only an approval returns one.
#[cfg(target_os = "macos")]
fn evaluate_presence_retaining_with<T>(
    reason: &str,
    timeout: Duration,
    make: impl Fn() -> T,
    evaluator: impl Fn(&T, isize, &str, Duration) -> PolicyOutcome,
) -> (PresenceDecision, Option<T>) {
    let approved = std::cell::RefCell::new(None);
    let decision = evaluate_presence_with(reason, timeout, |policy, reason, timeout| {
        let context = make();
        let outcome = evaluator(&context, policy, reason, timeout);
        if outcome == PolicyOutcome::Authenticated {
            *approved.borrow_mut() = Some(context);
        }
        outcome
    });
    let context = match decision {
        PresenceDecision::Approved => approved.into_inner(),
        PresenceDecision::Denied | PresenceDecision::Unavailable => None,
    };
    (decision, context)
}

#[cfg(all(test, target_os = "macos"))]
mod retaining_tests {
    use std::time::Duration;

    use super::{PolicyOutcome, PresenceDecision, evaluate_presence_retaining_with};

    fn run(outcomes: &[PolicyOutcome]) -> (PresenceDecision, Option<usize>, usize) {
        let made = std::cell::Cell::new(0);
        let (decision, context) = evaluate_presence_retaining_with(
            "reason",
            Duration::from_secs(30),
            || {
                made.set(made.get() + 1);
                made.get()
            },
            |context, _, _, _| match &outcomes[*context - 1] {
                PolicyOutcome::Authenticated => PolicyOutcome::Authenticated,
                PolicyOutcome::Rejected { code } => PolicyOutcome::Rejected { code: *code },
                PolicyOutcome::TimedOut => PolicyOutcome::TimedOut,
                PolicyOutcome::NotEvaluable => PolicyOutcome::NotEvaluable,
            },
        );
        (decision, context, made.get())
    }

    #[test]
    fn an_approval_returns_the_context_that_authenticated() {
        assert_eq!(
            run(&[PolicyOutcome::Authenticated]),
            (PresenceDecision::Approved, Some(1), 1)
        );
        // Biometrics unusable, the device-owner fallback approves: the second,
        // fresh context is the evaluated one.
        assert_eq!(
            run(&[
                PolicyOutcome::Rejected { code: -6 },
                PolicyOutcome::Authenticated
            ]),
            (PresenceDecision::Approved, Some(2), 2)
        );
    }

    #[test]
    fn a_refusal_or_timeout_returns_no_context() {
        assert_eq!(
            run(&[PolicyOutcome::Rejected { code: -2 }]),
            (PresenceDecision::Denied, None, 1)
        );
        assert_eq!(
            run(&[PolicyOutcome::TimedOut]),
            (PresenceDecision::Denied, None, 1)
        );
        assert_eq!(
            run(&[PolicyOutcome::NotEvaluable, PolicyOutcome::NotEvaluable]),
            (PresenceDecision::Unavailable, None, 2)
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod presence_policy_tests {
    use std::time::Duration;

    use super::{PolicyOutcome, PresenceDecision, policy_outcome};

    #[test]
    fn unavailable_biometrics_retry_once_with_the_device_owner_policy() {
        for code in [-5, -6, -7, -8, -1004] {
            assert_eq!(
                policy_outcome(PolicyOutcome::Rejected { code }),
                (PresenceDecision::Unavailable, true)
            );
        }
        assert_eq!(
            policy_outcome(PolicyOutcome::NotEvaluable),
            (PresenceDecision::Unavailable, true)
        );
    }

    #[test]
    fn a_shown_but_refused_sheet_is_final() {
        for code in [-1, -2, -3, -4, -9, -10] {
            assert_eq!(
                policy_outcome(PolicyOutcome::Rejected { code }),
                (PresenceDecision::Denied, false)
            );
        }
        assert_eq!(
            policy_outcome(PolicyOutcome::TimedOut),
            (PresenceDecision::Denied, false)
        );
    }

    /// R4-M6: the sequence itself, not just the outcome mapping. A biometrics
    /// success must never raise a second sheet; an unusable sensor gets exactly
    /// one fallback with policy 2 and the remaining (not a fresh) deadline.
    #[test]
    fn a_biometric_grant_does_not_raise_a_second_sheet() {
        let calls = std::cell::Cell::new(0);
        let decision =
            super::evaluate_presence_with("reason", Duration::from_secs(30), |policy, _, _| {
                calls.set(calls.get() + 1);
                assert_eq!(policy, super::POLICY_BIOMETRICS);
                PolicyOutcome::Authenticated
            });
        assert_eq!(decision, PresenceDecision::Approved);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn an_unusable_sensor_retries_once_with_policy_two_and_a_shorter_deadline() {
        let policies = std::cell::RefCell::new(Vec::new());
        let decision = super::evaluate_presence_with(
            "reason",
            Duration::from_secs(30),
            |policy, _, timeout| {
                policies.borrow_mut().push((policy, timeout));
                if policy == super::POLICY_BIOMETRICS {
                    PolicyOutcome::Rejected { code: -6 }
                } else {
                    PolicyOutcome::Authenticated
                }
            },
        );
        assert_eq!(decision, PresenceDecision::Approved);
        let policies = policies.borrow();
        assert_eq!(policies.len(), 2, "expected one fallback sheet");
        assert_eq!(policies[0].0, super::POLICY_BIOMETRICS);
        assert_eq!(policies[0].1, Duration::from_secs(30));
        assert_eq!(policies[1].0, super::POLICY_DEVICE_OWNER);
        assert!(policies[1].1 <= Duration::from_secs(30));
    }

    #[test]
    fn an_expired_shared_deadline_denies_without_a_second_sheet() {
        let calls = std::cell::Cell::new(0);
        let decision = super::evaluate_presence_with(
            "reason",
            Duration::from_millis(1),
            |policy, _, timeout| {
                calls.set(calls.get() + 1);
                assert_eq!(policy, super::POLICY_BIOMETRICS);
                assert_eq!(timeout, Duration::from_millis(1));
                std::thread::sleep(Duration::from_millis(5));
                PolicyOutcome::Rejected { code: -6 }
            },
        );
        assert_eq!(decision, PresenceDecision::Denied);
        assert_eq!(calls.get(), 1);
    }
}

/// `canEvaluatePolicy:error:` — documented as non-interactive.
pub(crate) fn can_evaluate(policy: isize) -> bool {
    autoreleasepool(|_| {
        let context = context();
        let mut error: *mut AnyObject = std::ptr::null_mut();
        let error: *mut *mut AnyObject = &mut error;
        // SAFETY: the error out-parameter may be NULL and is written by the
        // framework; `canEvaluatePolicy:` never shows UI.
        let ok: Bool = unsafe { msg_send![&*context, canEvaluatePolicy: policy, error: error] };
        ok.as_bool()
    })
}

/// `evaluatePolicy:localizedReason:reply:` bounded by `timeout`.
pub(crate) fn evaluate(policy: isize, reason: &str, timeout: Duration) -> PolicyOutcome {
    evaluate_in(&context(), policy, reason, timeout)
}

/// [`evaluate`] on a caller-owned context, so an approved context can be kept.
fn evaluate_in(
    context: &AnyObject,
    policy: isize,
    reason: &str,
    timeout: Duration,
) -> PolicyOutcome {
    autoreleasepool(|_| {
        if !can_evaluate(policy) {
            return PolicyOutcome::NotEvaluable;
        }
        let reason = ns_string(reason);
        let (sender, receiver) = mpsc::sync_channel::<i64>(1);
        let reply = RcBlock::new(move |success: Bool, error: *mut AnyObject| {
            let code = if success.as_bool() {
                0
            } else if error.is_null() {
                // A failure without an NSError is reported as "unknown".
                i64::MIN
            } else {
                // SAFETY: the NSError is valid for the duration of the block.
                let code: isize = unsafe { msg_send![&*error, code] };
                i64::try_from(code).unwrap_or(i64::MIN)
            };
            let _ = sender.try_send(code);
        });
        // SAFETY: the reply block is copied by LocalAuthentication and called
        // once on a private queue; this thread only waits for the code.
        let () = unsafe {
            msg_send![&*context, evaluatePolicy: policy, localizedReason: &*reason, reply: &*reply]
        };
        match receiver.recv_timeout(timeout) {
            Ok(0) => PolicyOutcome::Authenticated,
            Ok(code) => PolicyOutcome::Rejected { code },
            Err(_) => {
                // Dismisses the sheet; the pending reply then reports failure
                // into the dropped channel.
                // SAFETY: `invalidate` takes no arguments.
                let () = unsafe { msg_send![&*context, invalidate] };
                PolicyOutcome::TimedOut
            }
        }
    })
}
