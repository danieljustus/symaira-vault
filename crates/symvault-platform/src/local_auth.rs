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

/// Runs the documented reply-block form once with a bounded wait and maps the
/// SDK's negative `LAError.code` values (verified against MacOSX27.2.sdk).
#[cfg(target_os = "macos")]
#[must_use]
pub fn evaluate_presence(reason: &str, timeout: Duration) -> PresenceDecision {
    match evaluate(POLICY_BIOMETRICS, reason, timeout) {
        PolicyOutcome::Authenticated => PresenceDecision::Approved,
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
                    PresenceDecision::Denied
                }
                PASSCODE_NOT_SET
                | BIOMETRY_NOT_AVAILABLE
                | BIOMETRY_NOT_ENROLLED
                | BIOMETRY_LOCKOUT
                | NOT_INTERACTIVE => PresenceDecision::Unavailable,
                _ => PresenceDecision::Unavailable,
            }
        }
        PolicyOutcome::TimedOut => PresenceDecision::Denied,
        PolicyOutcome::NotEvaluable => PresenceDecision::Unavailable,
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
    autoreleasepool(|_| {
        if !can_evaluate(policy) {
            return PolicyOutcome::NotEvaluable;
        }
        let context = context();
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
