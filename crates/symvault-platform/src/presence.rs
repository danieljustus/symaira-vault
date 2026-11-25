//! LocalAuthentication presence approval (design §5.3, §6.3, §10.1 row S3).
//!
//! The gate core decides *what* a prompt says ([`symvault_core::gate::PromptRequest`])
//! and *when* an approval may be asked for; this module is the only place that
//! asks the OS and the only place that knows which policy decided.
//!
//! Three properties are deliberate:
//!
//! * **One approval, one decision.** [`PresenceApprover::approve`] returns either
//!   an [`ApprovalGrant`] naming the method that was used, or an
//!   [`ApprovalRefusal`] that maps onto the gate's refusal codes. There is no
//!   cached approval, no token and no extension: the 8-hour helper session
//!   (design §4.2) grants no value.
//! * **Policy 1 first, policy 2 only when policy 1 cannot be evaluated.** Policy 1
//!   is `LAPolicyDeviceOwnerAuthenticationWithBiometrics` (the `userPresence`
//!   equivalent); policy 2 is `LAPolicyDeviceOwnerAuthentication` and its grant is
//!   reported as [`ApprovalMethod::DevicePassword`], which every surface labels as
//!   weaker (D2). A Touch ID cancel or failure never falls back to the device
//!   password (§6.3).
//! * **The OS, not the caller, produces the decision.** A backend can only answer
//!   "evaluable?", "approved" or "refused with this LAError"; nothing here returns
//!   a passphrase, an identity or a key.
//!
//! [`PresenceApprover`] is the seam the value gate uses. The
//! `approver-test-double` feature (declared in this crate's `Cargo.toml`, with
//! `compile_error!` in `lib.rs`) turns on the scripted doubles in
//! [`crate::test_doubles`]: a release build that enables it must fail to
//! compile, and the release invariant
//! `cargo build --release --locked -p symvault-cli --features approver-test-double`
//! must fail (design §8.2 item 1).
//!
//! [`SystemPresenceApprover`] also implements [`GateApprover`], the
//! core-owned trait [`symvault_core::gate::ValueGate`] calls, so the policy
//! order below is the one the gate sees; the adapter maps the refusal classes
//! onto the gate's exit-table classes and keeps the "an unavailable method is
//! not charged" rule (design §5.5).

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use symvault_core::gate::ApprovalAvailability;
use symvault_core::gate::{
    ApprovalDecision, ApprovalMethod, ApprovalOutcome, GateApprover, GateError, PromptText,
    RefusalClass,
};

/// Prompt timeout used when a caller supplies none (design §6.1, §7.5.2a).
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// The two documented policies. The raw values are `LAPolicy`'s.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalPolicy {
    /// `LAPolicyDeviceOwnerAuthenticationWithBiometrics` (raw value 1).
    Biometrics,
    /// `LAPolicyDeviceOwnerAuthentication` (raw value 2): biometrics *or* the
    /// account password. Weaker, and labelled as such.
    DeviceOwnerAuthentication,
}

impl ApprovalPolicy {
    /// The `LAPolicy` raw value the Objective-C call takes.
    #[must_use]
    pub const fn raw_policy(self) -> isize {
        match self {
            Self::Biometrics => 1,
            Self::DeviceOwnerAuthentication => 2,
        }
    }

    /// The method a grant under this policy reports.
    #[must_use]
    pub const fn method(self) -> ApprovalMethod {
        match self {
            Self::Biometrics => ApprovalMethod::TouchId,
            Self::DeviceOwnerAuthentication => ApprovalMethod::DevicePassword,
        }
    }
}

/// `LAError` codes this layer distinguishes. Values are Apple's.
pub mod la_error {
    /// `LAErrorAuthenticationFailed`: the user failed authentication.
    pub const AUTHENTICATION_FAILED: i64 = -1;
    /// `LAErrorUserCancel`: the user tapped Cancel.
    pub const USER_CANCEL: i64 = -2;
    /// `LAErrorUserFallback`: the user asked for the fallback route.
    pub const USER_FALLBACK: i64 = -3;
    /// `LAErrorSystemCancel`: the system dismissed the sheet (app switched away).
    pub const SYSTEM_CANCEL: i64 = -4;
    /// `LAErrorPasscodeNotSet`: no account password is set.
    pub const PASSCODE_NOT_SET: i64 = -5;
    /// `LAErrorBiometryNotAvailable`: no sensor, or a sensor that cannot be used.
    pub const BIOMETRY_NOT_AVAILABLE: i64 = -6;
    /// `LAErrorBiometryNotEnrolled`: no fingerprint enrolled.
    pub const BIOMETRY_NOT_ENROLLED: i64 = -7;
    /// `LAErrorBiometryLockout`: too many failed attempts; biometrics are locked.
    pub const BIOMETRY_LOCKOUT: i64 = -8;
    /// `LAErrorAppCancel`: `invalidate()` was called on the context.
    pub const APP_CANCEL: i64 = -9;
    /// `LAErrorInvalidContext`: the context was reused after an invalidation.
    pub const INVALID_CONTEXT: i64 = -10;
    /// `LAErrorNotInteractive`: the process may not show UI.
    pub const NOT_INTERACTIVE: i64 = -1004;
}

/// One `LAError`, kept as a code plus a stable name so the audit row and
/// `doctor` never carry free-form platform text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalFailure {
    /// The `LAError` raw value; `0` means LocalAuthentication never ran.
    pub code: i64,
    /// Stable snake_case name derived from `code`.
    pub name: &'static str,
}

impl ApprovalFailure {
    /// Builds a failure from a raw `LAError` value.
    #[must_use]
    pub const fn new(code: i64) -> Self {
        Self {
            code,
            name: la_error_name(code),
        }
    }

    /// A LocalAuthentication invocation that never happened (no sensor, no UI
    /// session, no context).
    pub const NOT_EVALUABLE: Self = Self {
        code: 0,
        name: "not_evaluable",
    };
}

impl fmt::Display for ApprovalFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.name, self.code)
    }
}

/// Stable name for an `LAError` code.
#[must_use]
pub const fn la_error_name(code: i64) -> &'static str {
    match code {
        la_error::AUTHENTICATION_FAILED => "authentication_failed",
        la_error::USER_CANCEL => "user_cancel",
        la_error::USER_FALLBACK => "user_fallback",
        la_error::SYSTEM_CANCEL => "system_cancel",
        la_error::PASSCODE_NOT_SET => "passcode_not_set",
        la_error::BIOMETRY_NOT_AVAILABLE => "biometry_not_available",
        la_error::BIOMETRY_NOT_ENROLLED => "biometry_not_enrolled",
        la_error::BIOMETRY_LOCKOUT => "biometry_lockout",
        la_error::APP_CANCEL => "app_cancel",
        la_error::INVALID_CONTEXT => "invalid_context",
        la_error::NOT_INTERACTIVE => "not_interactive",
        0 => "not_evaluable",
        _ => "unknown",
    }
}

/// How one `evaluatePolicy` call ended for the *backend*.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendFailure {
    /// Our own deadline expired; the backend dismissed the sheet.
    TimedOut,
    /// LocalAuthentication replied with an error.
    Refused(ApprovalFailure),
}

/// The lowest layer: one LocalAuthentication call. Fakes implement this so the
/// policy order, the fallback rule and the refusal mapping are exercised
/// without ever showing a real sheet.
pub trait PresenceBackend: Send + Sync {
    /// `canEvaluatePolicy:error:` — never prompts.
    fn can_evaluate(&self, policy: ApprovalPolicy) -> bool;
    /// `evaluatePolicy:localizedReason:reply:` bounded by `timeout`.
    fn evaluate(
        &self,
        policy: ApprovalPolicy,
        reason: &str,
        timeout: Duration,
    ) -> Result<(), BackendFailure>;
}

/// One prompt. `reason` is composed by the gate core, never by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalRequest<'a> {
    /// The composed prompt text (see [`localized_reason`]).
    pub reason: &'a str,
    /// Deadline for the sheet; expiry dismisses it and is `approval_timeout`.
    pub timeout: Duration,
    /// Whether `security.approval_fallback: device_password` applies (D2).
    pub allow_device_password: bool,
}

impl<'a> ApprovalRequest<'a> {
    /// A request that allows the documented default fallback and the default
    /// timeout.
    #[must_use]
    pub const fn new(reason: &'a str) -> Self {
        Self {
            reason,
            timeout: DEFAULT_APPROVAL_TIMEOUT,
            allow_device_password: true,
        }
    }
}

/// Renders a composed prompt as an `LAContext.localizedReason`.
///
/// The reason is the headline the core composed (`Symaira Vault — reveal …`)
/// plus the caller line, so the sheet always states whether the caller was
/// authenticated (design §5.3).
#[must_use]
pub fn localized_reason(text: &PromptText) -> String {
    format!("{}\n{}", text.headline(), text.caller_line())
}

/// What an approval granted. The method is what every surface labels and audits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalGrant {
    /// Biometrics or the weaker device password.
    pub method: ApprovalMethod,
}

impl ApprovalGrant {
    /// Whether the grant is the weaker method (D2).
    #[must_use]
    pub const fn is_weaker(self) -> bool {
        self.method.is_weaker()
    }
}

/// Why no grant was produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No policy could be evaluated here; nothing was shown.
    Unavailable,
    /// The user rejected the attempt.
    Denied,
    /// The user or the system dismissed the sheet.
    Cancelled,
    /// Our deadline expired.
    Timeout,
}

/// A refusal plus the method that produced it and the platform code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalRefusal {
    /// The class the gate maps to a reason code.
    pub refusal: Refusal,
    /// The policy that decided; [`ApprovalMethod::None`] when nothing ran.
    pub method: ApprovalMethod,
    /// The `LAError` behind the refusal, when there was one.
    pub failure: Option<ApprovalFailure>,
}

impl Refusal {
    /// The gate's refusal class (design §5.5, §6.6).
    #[must_use]
    pub const fn class(self) -> RefusalClass {
        match self {
            Self::Unavailable => RefusalClass::Unavailable,
            Self::Denied => RefusalClass::Denied,
            Self::Cancelled => RefusalClass::Cancelled,
            Self::Timeout => RefusalClass::Timeout,
        }
    }
}

impl ApprovalRefusal {
    /// The gate error this refusal becomes (design §6.6).
    #[must_use]
    pub const fn gate_error(self) -> GateError {
        match self.refusal {
            Refusal::Unavailable => GateError::ApprovalUnavailable,
            Refusal::Denied | Refusal::Cancelled => GateError::ApprovalDenied,
            Refusal::Timeout => GateError::ApprovalTimeout,
        }
    }

    /// The limiter outcome, or `None` when no prompt was presented (an
    /// unavailable method must not be charged against the user's streak).
    #[must_use]
    pub const fn outcome(self) -> Option<ApprovalOutcome> {
        match self.refusal {
            Refusal::Unavailable => None,
            Refusal::Denied => Some(ApprovalOutcome::Denied),
            Refusal::Cancelled => Some(ApprovalOutcome::Cancelled),
            Refusal::Timeout => Some(ApprovalOutcome::Timeout),
        }
    }
}

/// The seam slice S4 calls once per gated operation.
pub trait PresenceApprover: Send + Sync {
    /// What this process can present here, without prompting.
    fn availability(&self) -> ApprovalAvailability;
    /// Presents the prompt and returns the decision.
    ///
    /// # Errors
    ///
    /// Returns the refusal class, the method that decided and the platform code;
    /// nothing is retried after policy 1 has actually been shown.
    fn approve(&self, request: &ApprovalRequest<'_>) -> Result<ApprovalGrant, ApprovalRefusal>;
}

/// The effective availability given `security.approval_fallback` (D2):
/// `device_password` keeps the weaker method, `none`/`passphrase_tty` do not
/// accept it as a fallback.
#[must_use]
pub const fn effective_availability(
    availability: ApprovalAvailability,
    allow_device_password: bool,
) -> ApprovalAvailability {
    match availability {
        ApprovalAvailability::DevicePassword if !allow_device_password => {
            ApprovalAvailability::Unavailable
        }
        other => other,
    }
}

/// The policy-order and fallback rules of design §6.3, with the OS behind
/// [`PresenceBackend`].
pub struct SystemPresenceApprover<B: PresenceBackend> {
    backend: B,
}

impl<B: PresenceBackend> SystemPresenceApprover<B> {
    /// Wraps a backend.
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// The backend, for diagnostics and for tests of the policy order.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    fn refusal(
        refusal: Refusal,
        method: ApprovalMethod,
        failure: Option<ApprovalFailure>,
    ) -> ApprovalRefusal {
        ApprovalRefusal {
            refusal,
            method,
            failure,
        }
    }

    fn classify(failure: BackendFailure, method: ApprovalMethod) -> ApprovalRefusal {
        match failure {
            BackendFailure::TimedOut => Self::refusal(Refusal::Timeout, method, None),
            BackendFailure::Refused(failure) => {
                let refusal = match failure.code {
                    // Our own "LocalAuthentication never ran" sentinel is not a
                    // human decision: it must not be charged against the
                    // non-approval streak (see `ApprovalRefusal::outcome`).
                    0 => Refusal::Unavailable,
                    la_error::USER_CANCEL
                    | la_error::USER_FALLBACK
                    | la_error::SYSTEM_CANCEL
                    | la_error::APP_CANCEL => Refusal::Cancelled,
                    la_error::PASSCODE_NOT_SET
                    | la_error::BIOMETRY_NOT_AVAILABLE
                    | la_error::BIOMETRY_NOT_ENROLLED
                    | la_error::INVALID_CONTEXT
                    | la_error::NOT_INTERACTIVE => Refusal::Unavailable,
                    // `authentication_failed`, `biometry_lockout` and an
                    // unknown code are all "the user did not authenticate".
                    _ => Refusal::Denied,
                };
                Self::refusal(refusal, method, Some(failure))
            }
        }
    }

    /// Whether the configured fallback allows the weaker policy at all.
    fn device_password_allowed(&self, request: &ApprovalRequest<'_>) -> bool {
        request.allow_device_password
            && self
                .backend
                .can_evaluate(ApprovalPolicy::DeviceOwnerAuthentication)
    }

    /// One `deviceOwnerAuthentication` prompt, reported as the weaker method.
    ///
    /// The policy gets only what is **left** of the call's one deadline
    /// (design §7.5.2a: 60 s per call, not per prompt): a late biometry failure
    /// must not hand the fallback sheet a second full timeout.
    fn approve_with_device_password(
        &self,
        request: &ApprovalRequest<'_>,
        deadline: Instant,
    ) -> Result<ApprovalGrant, ApprovalRefusal> {
        let policy = ApprovalPolicy::DeviceOwnerAuthentication;
        let Some(remaining) = remaining_until(deadline) else {
            return Err(Self::refusal(Refusal::Timeout, policy.method(), None));
        };
        self.backend
            .evaluate(policy, request.reason, remaining)
            .map(|()| ApprovalGrant {
                method: policy.method(),
            })
            .map_err(|failure| Self::classify(failure, policy.method()))
    }
}

/// What is left of one call's deadline, or `None` when it has passed.
///
/// `None` is a timeout, never a fresh prompt: the whole point of the compiled
/// deadline is that no later prompt can extend the call.
fn remaining_until(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left)
}

/// Whether a `evaluatePolicy:` failure means "biometrics cannot be used here"
/// rather than "this person did not approve".
///
/// These three codes are the retry triggers of design §7.5.2 (not available, not
/// enrolled, locked out). They are deliberately not a fallback for
/// `userCancel`, `userFallback`, `systemCancel`, `appCancel` or
/// `authenticationFailed`: once the person has declined or failed the sheet, the
/// device password is not offered (design §6.3).
#[must_use]
pub const fn biometrics_no_longer_usable(failure: BackendFailure) -> bool {
    match failure {
        BackendFailure::TimedOut => false,
        BackendFailure::Refused(failure) => matches!(
            failure.code,
            la_error::BIOMETRY_NOT_AVAILABLE
                | la_error::BIOMETRY_NOT_ENROLLED
                | la_error::BIOMETRY_LOCKOUT
        ),
    }
}

impl<B: PresenceBackend> PresenceApprover for SystemPresenceApprover<B> {
    fn availability(&self) -> ApprovalAvailability {
        if self.backend.can_evaluate(ApprovalPolicy::Biometrics) {
            ApprovalAvailability::TouchId
        } else if self
            .backend
            .can_evaluate(ApprovalPolicy::DeviceOwnerAuthentication)
        {
            ApprovalAvailability::DevicePassword
        } else {
            ApprovalAvailability::Unavailable
        }
    }

    fn approve(&self, request: &ApprovalRequest<'_>) -> Result<ApprovalGrant, ApprovalRefusal> {
        // One deadline for the whole call, not one per prompt: the retry rule of
        // §7.5.2 may present a second sheet, but never with a second full
        // timeout (review A5). A duration the clock cannot represent is clamped
        // to the compiled default instead of panicking on the addition.
        let started = Instant::now();
        let deadline = started
            .checked_add(request.timeout)
            .unwrap_or(started + DEFAULT_APPROVAL_TIMEOUT);
        if self.backend.can_evaluate(ApprovalPolicy::Biometrics) {
            let policy = ApprovalPolicy::Biometrics;
            let Some(remaining) = remaining_until(deadline) else {
                return Err(Self::refusal(Refusal::Timeout, policy.method(), None));
            };
            let failure = match self.backend.evaluate(policy, request.reason, remaining) {
                Ok(()) => {
                    return Ok(ApprovalGrant {
                        method: policy.method(),
                    });
                }
                Err(failure) => failure,
            };
            // A prompt that was shown and then refused is final: a Touch ID
            // cancel or a failed match never falls back (design §6.3). The one
            // exception is the sensor becoming unusable — unavailable, not
            // enrolled, or locked out — which is exactly the retry-once rule of
            // design §7.5.2, applied to the same LocalAuthentication policies.
            if !biometrics_no_longer_usable(failure) || !self.device_password_allowed(request) {
                return Err(Self::classify(failure, policy.method()));
            }
            return self.approve_with_device_password(request, deadline);
        }
        // Policy 1 could not be evaluated at all (no sensor, not enrolled, or
        // locked out): only here is policy 2 considered, and only when the
        // configured fallback allows it.
        if !self.device_password_allowed(request) {
            return Err(Self::refusal(
                Refusal::Unavailable,
                ApprovalMethod::None,
                Some(ApprovalFailure::NOT_EVALUABLE),
            ));
        }
        self.approve_with_device_password(request, deadline)
    }
}

impl<B: PresenceBackend> GateApprover for SystemPresenceApprover<B> {
    fn availability(&self) -> ApprovalAvailability {
        PresenceApprover::availability(self)
    }

    fn approve(
        &self,
        prompt: &PromptText,
        timeout: Duration,
        allow_device_password: bool,
    ) -> ApprovalDecision {
        let reason = localized_reason(prompt);
        let request = ApprovalRequest {
            reason: &reason,
            timeout,
            allow_device_password,
        };
        match PresenceApprover::approve(self, &request) {
            Ok(grant) => ApprovalDecision::Granted(grant.method),
            Err(refusal) => ApprovalDecision::Refused(refusal.refusal.class()),
        }
    }
}

/// A backend for platforms with no LocalAuthentication at all.
#[derive(Debug, Default)]
pub struct UnavailablePresence;

impl PresenceBackend for UnavailablePresence {
    fn can_evaluate(&self, _: ApprovalPolicy) -> bool {
        false
    }
    fn evaluate(&self, _: ApprovalPolicy, _: &str, _: Duration) -> Result<(), BackendFailure> {
        Err(BackendFailure::Refused(ApprovalFailure::NOT_EVALUABLE))
    }
}

/// The production approver for this host.
///
/// macOS gets the real LocalAuthentication backend; every other platform fails
/// closed with `approval_unavailable` (Linux uses the explicit `passphrase_tty`
/// route of D7, which slice S5 wires — it is not a LocalAuthentication method).
#[must_use]
pub fn native_presence_approver() -> Arc<dyn PresenceApprover> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(SystemPresenceApprover::new(MacOsLocalAuthentication))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(SystemPresenceApprover::new(UnavailablePresence))
    }
}

/// The production approver as the core-owned [`GateApprover`] the value gate
/// calls.
///
/// This is [`native_presence_approver`] behind the core trait; a caller that
/// wants the platform surface (policy order, the refusal codes) can still use the
/// `PresenceApprover` methods, which this adapter does not change.
#[must_use]
pub fn native_gate_approver() -> Arc<dyn GateApprover> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(SystemPresenceApprover::new(MacOsLocalAuthentication))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(SystemPresenceApprover::new(UnavailablePresence))
    }
}

/// The real LocalAuthentication backend. `canEvaluatePolicy:` never prompts;
/// `evaluatePolicy:` shows the system sheet owned by this signed process.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub struct MacOsLocalAuthentication;

#[cfg(target_os = "macos")]
impl PresenceBackend for MacOsLocalAuthentication {
    fn can_evaluate(&self, policy: ApprovalPolicy) -> bool {
        crate::local_auth::can_evaluate(policy.raw_policy())
    }

    fn evaluate(
        &self,
        policy: ApprovalPolicy,
        reason: &str,
        timeout: Duration,
    ) -> Result<(), BackendFailure> {
        match crate::local_auth::evaluate(policy.raw_policy(), reason, timeout) {
            crate::local_auth::PolicyOutcome::Authenticated => Ok(()),
            crate::local_auth::PolicyOutcome::TimedOut => Err(BackendFailure::TimedOut),
            crate::local_auth::PolicyOutcome::NotEvaluable => {
                Err(BackendFailure::Refused(ApprovalFailure::NOT_EVALUABLE))
            }
            crate::local_auth::PolicyOutcome::Rejected { code } => {
                Err(BackendFailure::Refused(ApprovalFailure::new(code)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ApprovalMethod, ApprovalPolicy, ApprovalRefusal, ApprovalRequest, BackendFailure,
        PresenceApprover, Refusal, SystemPresenceApprover, UnavailablePresence,
        effective_availability, la_error,
    };
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Duration;
    use symvault_core::gate::{ApprovalAvailability, ApprovalOutcome, GateError};

    #[derive(Default)]
    struct Scripted {
        evaluable: [bool; 2],
        results: Mutex<VecDeque<Option<BackendFailure>>>,
        /// How long each `evaluatePolicy` call appears to take before it
        /// answers. `Some(delay)` sleeps `min(delay, timeout)`; a delay at or
        /// past the timeout reports [`BackendFailure::TimedOut`], which is what
        /// a held system sheet does.
        delays: Mutex<VecDeque<Duration>>,
        /// Policy and deadline of every call, in order.
        seen: Mutex<Vec<(ApprovalPolicy, Duration)>>,
    }

    impl Scripted {
        fn new(evaluable: [bool; 2], results: Vec<Option<BackendFailure>>) -> Self {
            Self {
                evaluable,
                results: Mutex::new(results.into()),
                delays: Mutex::new(VecDeque::new()),
                seen: Mutex::new(Vec::new()),
            }
        }

        fn with_delays(mut self, delays: Vec<Duration>) -> Self {
            self.delays = Mutex::new(delays.into());
            self
        }

        fn seen(&self) -> Vec<(ApprovalPolicy, Duration)> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl super::PresenceBackend for Scripted {
        fn can_evaluate(&self, policy: ApprovalPolicy) -> bool {
            self.evaluable[match policy {
                ApprovalPolicy::Biometrics => 0,
                ApprovalPolicy::DeviceOwnerAuthentication => 1,
            }]
        }
        fn evaluate(
            &self,
            policy: ApprovalPolicy,
            _: &str,
            timeout: Duration,
        ) -> Result<(), BackendFailure> {
            {
                let mut seen = self.seen.lock().unwrap();
                seen.push((policy, timeout));
            }
            let delay = self.delays.lock().unwrap().pop_front().unwrap_or_default();
            if !delay.is_zero() {
                // A sheet that is held for the whole deadline is a timeout; a
                // shorter one answers with the scripted result afterwards.
                if delay >= timeout {
                    std::thread::sleep(timeout);
                    return Err(BackendFailure::TimedOut);
                }
                std::thread::sleep(delay);
            }
            match self
                .results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Some(BackendFailure::Refused(
                    super::ApprovalFailure::NOT_EVALUABLE,
                ))) {
                None => Ok(()),
                Some(failure) => Err(failure),
            }
        }
    }

    fn approver(
        evaluable: [bool; 2],
        results: Vec<Option<BackendFailure>>,
    ) -> SystemPresenceApprover<Scripted> {
        SystemPresenceApprover::new(Scripted::new(evaluable, results))
    }

    #[test]
    fn biometrics_are_preferred_and_reported_as_touch_id() {
        let subject = approver([true, true], vec![None]);
        let grant = subject
            .approve(&ApprovalRequest::new("reason"))
            .expect("grant");
        assert_eq!(grant.method, ApprovalMethod::TouchId);
        assert!(!grant.is_weaker());
        assert_eq!(subject.availability(), ApprovalAvailability::TouchId);
    }

    #[test]
    fn the_weaker_policy_is_used_only_when_biometrics_cannot_be_evaluated() {
        let subject = approver([false, true], vec![None]);
        assert_eq!(subject.availability(), ApprovalAvailability::DevicePassword);
        let grant = subject
            .approve(&ApprovalRequest::new("reason"))
            .expect("grant");
        assert_eq!(grant.method, ApprovalMethod::DevicePassword);
        assert!(grant.is_weaker());
    }

    #[test]
    fn a_touch_id_cancel_never_falls_back_to_the_device_password() {
        let subject = approver(
            [true, true],
            vec![Some(BackendFailure::Refused(super::ApprovalFailure::new(
                la_error::USER_CANCEL,
            )))],
        );
        let refusal = subject
            .approve(&ApprovalRequest::new("reason"))
            .unwrap_err();
        assert_eq!(refusal.refusal, Refusal::Cancelled);
        assert_eq!(refusal.method, ApprovalMethod::TouchId);
        assert_eq!(refusal.gate_error(), GateError::ApprovalDenied);
        assert_eq!(refusal.outcome(), Some(ApprovalOutcome::Cancelled));
    }

    #[test]
    fn the_configured_fallback_gate_refuses_before_any_sheet() {
        let subject = approver([false, true], vec![]);
        let mut request = ApprovalRequest::new("reason");
        request.allow_device_password = false;
        let refusal = subject.approve(&request).unwrap_err();
        assert_eq!(refusal.refusal, Refusal::Unavailable);
        assert_eq!(refusal.method, ApprovalMethod::None);
        assert_eq!(refusal.gate_error(), GateError::ApprovalUnavailable);
        assert_eq!(refusal.outcome(), None, "no prompt was charged");
        assert_eq!(
            effective_availability(ApprovalAvailability::DevicePassword, false),
            ApprovalAvailability::Unavailable
        );
    }

    #[test]
    fn nothing_evaluable_is_unavailable_not_denied() {
        let subject = approver([false, false], vec![]);
        assert_eq!(subject.availability(), ApprovalAvailability::Unavailable);
        let refusal = subject
            .approve(&ApprovalRequest::new("reason"))
            .unwrap_err();
        assert_eq!(refusal.refusal, Refusal::Unavailable);
        assert_eq!(refusal.failure.map(|f| f.name), Some("not_evaluable"));
    }

    #[test]
    fn a_deadline_is_a_timeout_and_a_dead_sensor_falls_back_once() {
        let timed_out = approver([true, true], vec![Some(BackendFailure::TimedOut)]);
        let refusal = timed_out.approve(&ApprovalRequest::new("r")).unwrap_err();
        assert_eq!(refusal.refusal, Refusal::Timeout);
        assert_eq!(refusal.gate_error(), GateError::ApprovalTimeout);

        // Lockout mid-prompt: the sensor is unusable, so the weaker policy is
        // offered exactly once (design §7.5.2's retry rule).
        let locked = approver(
            [true, true],
            vec![
                Some(BackendFailure::Refused(super::ApprovalFailure::new(
                    la_error::BIOMETRY_LOCKOUT,
                ))),
                None,
            ],
        );
        let grant = locked.approve(&ApprovalRequest::new("r")).expect("grant");
        assert_eq!(grant.method, ApprovalMethod::DevicePassword);

        // The same lockout without the configured fallback stays a refusal.
        let no_fallback = approver(
            [true, true],
            vec![Some(BackendFailure::Refused(super::ApprovalFailure::new(
                la_error::BIOMETRY_LOCKOUT,
            )))],
        );
        let mut request = ApprovalRequest::new("r");
        request.allow_device_password = false;
        assert!(matches!(
            no_fallback.approve(&request),
            Err(ApprovalRefusal {
                refusal: Refusal::Denied,
                ..
            })
        ));
    }

    /// A5 (review round 1): one call has **one** deadline. A biometry failure
    /// that arrives late must not hand the fallback sheet the original full
    /// timeout, or F23 could stay outstanding for almost twice the compiled 60 s.
    #[test]
    fn the_device_password_fallback_never_exceeds_the_one_call_deadline() {
        use std::time::Instant;

        let timeout = Duration::from_millis(1000);
        let backend = Scripted::new(
            [true, true],
            vec![
                Some(BackendFailure::Refused(super::ApprovalFailure::new(
                    la_error::BIOMETRY_LOCKOUT,
                ))),
                // The fallback sheet is held far beyond the call deadline.
                Some(BackendFailure::Refused(super::ApprovalFailure::new(
                    la_error::USER_CANCEL,
                ))),
            ],
        )
        .with_delays(vec![Duration::from_millis(600), Duration::from_secs(5)]);
        let subject = SystemPresenceApprover::new(backend);
        let request = ApprovalRequest {
            reason: "reason",
            timeout,
            allow_device_password: true,
        };

        let started = Instant::now();
        let refusal = subject.approve(&request).expect_err("held sheet");
        let elapsed = started.elapsed();

        assert_eq!(refusal.refusal, Refusal::Timeout);
        assert_eq!(refusal.gate_error(), GateError::ApprovalTimeout);
        assert!(
            elapsed < timeout + Duration::from_millis(400),
            "the fallback shared the one deadline ({elapsed:?} against {timeout:?})"
        );
        let seen = subject.backend().seen();
        assert_eq!(seen.len(), 2, "biometry once, then the fallback once");
        assert_eq!(seen[0].0, ApprovalPolicy::Biometrics);
        assert!(
            seen[0].1 <= timeout && seen[0].1 >= timeout - Duration::from_millis(5),
            "the first policy still gets the whole deadline, minus scheduling ({:?})",
            seen[0].1
        );
        let remaining = seen[1].1;
        assert!(
            remaining < timeout && remaining <= Duration::from_millis(600),
            "the fallback got only the remaining time ({remaining:?})"
        );
    }

    #[test]
    fn policy_raw_values_are_the_documented_l_a_policies() {
        assert_eq!(ApprovalPolicy::Biometrics.raw_policy(), 1);
        assert_eq!(ApprovalPolicy::DeviceOwnerAuthentication.raw_policy(), 2);
        assert_eq!(
            ApprovalPolicy::DeviceOwnerAuthentication.method(),
            ApprovalMethod::DevicePassword
        );
    }

    #[test]
    fn the_cross_platform_backend_fails_closed() {
        let subject = SystemPresenceApprover::new(UnavailablePresence);
        assert_eq!(subject.availability(), ApprovalAvailability::Unavailable);
        assert!(subject.approve(&ApprovalRequest::new("r")).is_err());
    }
}
