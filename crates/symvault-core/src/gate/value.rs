//! `ValueGate::require` — the single producer of [`ApprovedCall`] (design §5.1).
//!
//! `require` is the only way a value-releasing path can obtain the capability,
//! and it runs the documented sequence before any plaintext exists:
//!
//! 1. policy resolution — an `off` gate answers without a prompt, a deny
//!    short-circuits with [`GateError::PolicyDenied`];
//! 2. approval availability — no entry read, no manifest work;
//! 3. prompt composition over validated parts;
//! 4. limiter admission under the caller's exclusive state lock;
//! 5. audit `requested` — fail-closed: no row, no prompt;
//! 6. the platform prompt;
//! 7. re-hash of every manifest target and live subject;
//! 8. audit `granted` — fail-closed again, then the [`ApprovedCall`].
//!
//! The gate holds no key, decrypts nothing and never reads a file: the audit
//! row sink, the limiter file and the prompt are injected seams (design §6.5,
//! §5.5, §6.3). A caller that did not go through `require` cannot fabricate an
//! `ApprovedCall`, so "no value without an approval" is a property of the type
//! and not of a checklist.
//!
//! The limiter lock is held across the prompt: a second operation on the same
//! vault is refused with [`GateError::ApprovalBusy`] instead of showing a second
//! sheet, and the recorded prompt/outcome pair is written once, under the same
//! lock (design §5.5).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::approved::ApprovedCall;
use super::error::GateError;
use super::json::ApprovalAvailability;
use super::limiter::LimiterState;
use super::manifest::{Manifest, ManifestDigest, ManifestSource, ManifestTarget};
use super::oauth_flow::OAuthRequest;
use super::operation::{ApprovalMethod, ApprovalOutcome, AuditStage, GateOperation, RequestId};
use super::policy::EffectiveGate;
use super::prompt::{PromptRequest, PromptText, Requester};

/// Timeout used when the caller configures none (design §6.1: 60 s).
pub const DEFAULT_GATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Why an approval was not granted, in the classes the limiter and the exit
/// table distinguish (design §5.5, §6.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalClass {
    /// No method could be presented here; nothing was shown and nothing is
    /// charged against the user's non-approval streak.
    Unavailable,
    /// The person rejected the sheet.
    Denied,
    /// The person or the system dismissed the sheet.
    Cancelled,
    /// The deadline elapsed before an answer arrived.
    Timeout,
}

impl RefusalClass {
    /// The refusal code the operation fails with.
    #[must_use]
    pub const fn gate_error(self) -> GateError {
        match self {
            Self::Unavailable => GateError::ApprovalUnavailable,
            Self::Denied | Self::Cancelled => GateError::ApprovalDenied,
            Self::Timeout => GateError::ApprovalTimeout,
        }
    }

    /// The limiter outcome, or `None` when no prompt was presented.
    #[must_use]
    pub const fn outcome(self) -> Option<ApprovalOutcome> {
        match self {
            Self::Unavailable => None,
            Self::Denied => Some(ApprovalOutcome::Denied),
            Self::Cancelled => Some(ApprovalOutcome::Cancelled),
            Self::Timeout => Some(ApprovalOutcome::Timeout),
        }
    }

    /// Stable name for the audit row.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
        }
    }
}

/// What one prompt decided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalDecision {
    /// The approval was granted with this method.
    Granted(ApprovalMethod),
    /// Nothing was released.
    Refused(RefusalClass),
}

/// The platform prompt seam (implemented in `symvault-platform`).
///
/// A backend can only answer "evaluable?", "granted with this method" or
/// "refused for this reason"; nothing returns a passphrase, an identity or a
/// key, and the reason text is composed by the core, never by a caller.
pub trait GateApprover: Send + Sync {
    /// What this process can present here, without prompting.
    fn availability(&self) -> ApprovalAvailability;
    /// Presents one prompt and returns the decision.
    fn approve(
        &self,
        prompt: &PromptText,
        timeout: Duration,
        allow_device_password: bool,
    ) -> ApprovalDecision;
}

/// One audit row of a gated operation (design §6.5).
///
/// The row carries names, a digest, the request id and the method — never a
/// value, a length or a plaintext digest.
#[derive(Clone, Copy, Debug)]
pub struct GateAuditRow<'a> {
    /// The operation that was requested.
    pub operation: GateOperation,
    /// `requested`, `granted`, `denied` or `released`.
    pub stage: AuditStage,
    /// The id every row of this operation shares.
    pub request: &'a RequestId,
    /// The manifest digest that was shown (and, for `granted`, re-verified).
    pub manifest: ManifestDigest,
    /// The method, once one decided.
    pub method: Option<ApprovalMethod>,
    /// The refusal code, for `denied`.
    pub refusal: Option<&'static str>,
    /// The target paths, in manifest order.
    pub targets: &'a [ManifestTarget],
    /// The OAuth request this row is about, for an `oauth_grant` operation only
    /// (design §5.12.3: the rows carry `client_id`, `scopes` and `req_id`;
    /// review S19-I6). `None` for every other operation, so their rows are
    /// unchanged.
    pub oauth: Option<GateAuditOAuth<'a>>,
}

/// The value-free OAuth facts an `oauth_grant` audit row carries.
///
/// Nothing here is a secret or a credential: the client id is public by
/// construction, the scopes are the request's names, and the flow id names the
/// pending file. The authorization code, its verifier and the S256 challenge
/// are never in a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GateAuditOAuth<'a> {
    /// The registered client the grant is for.
    pub client_id: &'a str,
    /// The pending flow, i.e. the file the approval reads.
    pub flow_id: &'a str,
    /// The requested scope names, empty for the shipping full-tool-access grant.
    pub scopes: &'a [String],
}

/// The audit sink. An append failure is fail-closed (design §6.5): the
/// operation aborts with [`GateError::AuditUnavailable`] and no value is
/// released.
pub trait GateAudit: Send + Sync {
    /// Appends one row.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::AuditUnavailable`] when the row could not be
    /// appended.
    fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError>;
}

/// A sink that refuses nothing. Only for a gate that is `off`, where no row is
/// written anyway; it never satisfies a `required` gate.
#[derive(Debug, Default)]
pub struct NoAudit;

impl GateAudit for NoAudit {
    fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
        Err(GateError::AuditUnavailable)
    }
}

/// The approval limiter state, under an exclusive lock (design §5.5).
pub trait ApprovalStateStore: Send + Sync {
    /// Runs `body` with the vault's limiter state while holding the state lock.
    ///
    /// The lock is held across the prompt so a concurrent caller is refused
    /// with [`GateError::ApprovalBusy`] rather than shown a second sheet. Any
    /// mutation `body` made is written back before its result is returned, so a
    /// refusal still charges the streak.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalBusy`] when the lock is held elsewhere, and
    /// whatever `body` returned.
    fn with_exclusive(
        &self,
        now: SystemTime,
        body: &mut dyn FnMut(&mut LimiterState) -> Result<(), GateError>,
    ) -> Result<(), GateError>;
}

/// An in-process store for tests and for a gate that cannot reach a vault.
///
/// It is still exclusive and still charges the streak; it simply forgets the
/// state when the gate is dropped.
#[derive(Debug, Default)]
pub struct MemoryApprovalState {
    state: std::sync::Mutex<Option<LimiterState>>,
}

impl MemoryApprovalState {
    /// A fresh, empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ApprovalStateStore for MemoryApprovalState {
    fn with_exclusive(
        &self,
        now: SystemTime,
        body: &mut dyn FnMut(&mut LimiterState) -> Result<(), GateError>,
    ) -> Result<(), GateError> {
        let mut guard = self.state.lock().map_err(|_| GateError::ApprovalBusy)?;
        let mut state = match guard.as_ref() {
            Some(state) => state.clone(),
            None => LimiterState::load(&[], now).0,
        };
        let result = body(&mut state);
        *guard = Some(state);
        result
    }
}

/// The clock the gate reads. Injected so a test can pin the limiter window.
pub trait GateClock: Send + Sync {
    /// The current wall-clock time.
    fn now(&self) -> SystemTime;
}

/// The process clock.
#[derive(Debug, Default)]
pub struct SystemGateClock;

impl GateClock for SystemGateClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// One request to the gate.
pub struct GateRequest<'a> {
    operation: GateOperation,
    manifest: &'a Manifest,
    requester: &'a Requester,
    source: &'a mut dyn ManifestSource,
    path: Option<&'a str>,
    field: Option<&'a str>,
    reason: Option<&'a str>,
    notes: Vec<&'a str>,
    oauth: Option<(&'a str, &'a OAuthRequest)>,
}

impl<'a> GateRequest<'a> {
    /// A request for one operation over one manifest, on behalf of a caller.
    pub fn new(
        operation: GateOperation,
        manifest: &'a Manifest,
        requester: &'a Requester,
        source: &'a mut dyn ManifestSource,
    ) -> Self {
        Self {
            operation,
            manifest,
            requester,
            source,
            path: None,
            field: None,
            reason: None,
            notes: Vec::new(),
            oauth: None,
        }
    }

    /// The entry path shown in the prompt.
    #[must_use]
    pub fn path(mut self, path: &'a str) -> Self {
        self.path = Some(path);
        self
    }

    /// The field name shown in the prompt.
    #[must_use]
    pub fn field(mut self, field: &'a str) -> Self {
        self.field = Some(field);
        self
    }

    /// The `reason` line shown in the prompt (a validated context line).
    #[must_use]
    pub fn reason(mut self, reason: &'a str) -> Self {
        self.reason = Some(reason);
        self
    }

    /// One further prompt line — the sanitised argv, the entries a `run` will
    /// read (design §5.6).
    #[must_use]
    pub fn note(mut self, note: &'a str) -> Self {
        self.notes.push(note);
        self
    }

    /// The OAuth flow this approval is about, so its audit rows name the client,
    /// the flow and the scopes (design §5.12.3, review S19-I6).
    ///
    /// Only an `oauth_grant` operation has one; every other operation leaves it
    /// unset and its rows are byte-identical to before.
    #[must_use]
    pub fn oauth(mut self, flow_id: &'a str, request: &'a OAuthRequest) -> Self {
        self.oauth = Some((flow_id, request));
        self
    }
}

/// The gate. One instance per operation; it caches nothing between calls.
pub struct ValueGate {
    policy: EffectiveGate,
    approver: Arc<dyn GateApprover>,
    audit: Arc<dyn GateAudit>,
    state: Arc<dyn ApprovalStateStore>,
    clock: Arc<dyn GateClock>,
    timeout: Duration,
}

impl ValueGate {
    /// Builds a gate for a resolved policy with the injected seams.
    #[must_use]
    pub fn new(
        policy: EffectiveGate,
        approver: Arc<dyn GateApprover>,
        audit: Arc<dyn GateAudit>,
        state: Arc<dyn ApprovalStateStore>,
    ) -> Self {
        Self {
            policy,
            approver,
            audit,
            state,
            clock: Arc::new(SystemGateClock),
            timeout: DEFAULT_GATE_TIMEOUT,
        }
    }

    /// Replaces the clock (tests, and the iOS injected-clock deadline test).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn GateClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the prompt deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The policy this gate applies.
    #[must_use]
    pub const fn policy(&self) -> EffectiveGate {
        self.policy
    }

    /// Runs the documented sequence and returns the capability.
    ///
    /// # Errors
    ///
    /// - [`GateError::InvalidManifest`] for a manifest that binds nothing.
    /// - [`GateError::ApprovalUnavailable`] when no method can be presented.
    /// - [`GateError::ApprovalBusy`] when the state lock is held, the window is
    ///   exhausted or a cooldown is active.
    /// - [`GateError::AuditUnavailable`] when a fail-closed row cannot be
    ///   appended.
    /// - [`GateError::ApprovalDenied`] / [`GateError::ApprovalTimeout`] for a
    ///   refusal.
    /// - [`GateError::EntryChanged`] (or the subject's refusal) when a target
    ///   changed between hashing and the grant.
    /// - [`GateError::RandomUnavailable`] when a request id cannot be created.
    pub fn require(&self, request: GateRequest<'_>) -> Result<ApprovedCall, GateError> {
        let operation = request.operation;
        if request.manifest.is_empty() {
            return Err(GateError::InvalidManifest);
        }
        if operation != request.manifest.operation() {
            return Err(GateError::InvalidManifest);
        }

        let request_id = RequestId::generate()?;
        let granted_at = self.clock.now();
        let targets = request.manifest.targets().to_vec();
        let digest = request.manifest.digest();
        // Every row of one operation carries the same OAuth facts, or none.
        let oauth = request.oauth.map(|(flow_id, request)| GateAuditOAuth {
            client_id: request.client_id(),
            flow_id,
            scopes: request.scopes(),
        });

        // (1) Policy and (2) availability, before any entry read. An off gate
        // issues a capability with no probe, prompt or approval audit row.
        match self
            .policy
            .effective_approval_availability(|| self.approver.availability())
        {
            ApprovalAvailability::None => {
                return Ok(ApprovedCall::new(
                    operation,
                    targets,
                    digest,
                    ApprovalMethod::None,
                    request_id,
                    granted_at,
                ));
            }
            ApprovalAvailability::Unavailable => return Err(GateError::ApprovalUnavailable),
            ApprovalAvailability::TouchId
            | ApprovalAvailability::DevicePassword
            | ApprovalAvailability::PassphraseTty => {}
        }

        // (3) Compose the prompt from validated parts.
        let mut composer = PromptRequest::new(operation, request.requester.clone());
        if let Some(path) = request.path {
            composer = composer.path(path);
        }
        if let Some(field) = request.field {
            composer = composer.field(field);
        }
        if let Some(reason) = request.reason {
            composer = composer.context(reason);
        }
        for note in request.notes {
            composer = composer.note(note);
        }
        let prompt = composer.compose()?;

        // (4)–(8) under the exclusive limiter lock, which is held across the
        // prompt so a second operation cannot open a second sheet.
        let mut approved: Option<ApprovedCall> = None;
        let allow_device_password = self.policy.allows_device_password();
        let timeout = self.timeout;
        let approver = Arc::clone(&self.approver);
        let audit = Arc::clone(&self.audit);
        let clock = Arc::clone(&self.clock);
        let manifest = request.manifest;
        let source = request.source;
        let admitted_at = self.clock.now();
        let outcome = self.state.with_exclusive(admitted_at, &mut |limiter| {
            let now = admitted_at;
            // (4) Rate limit and cooldown. A refusal here is non-blocking.
            let admission = limiter.admit(now);
            if let Some(refusal) = admission.refusal() {
                return Err(refusal);
            }
            limiter.record_prompt(now);

            // (5) `requested`, fail-closed: an unavailable audit trail stops the
            // operation before the prompt, so nothing can be released unaudited.
            audit.append(GateAuditRow {
                operation,
                stage: AuditStage::Requested,
                request: &request_id,
                manifest: digest,
                method: None,
                refusal: None,
                targets: &targets,
                oauth,
            })?;

            // (6) The prompt.
            let decision = approver.approve(&prompt, timeout, allow_device_password);
            let decided_at = clock.now();
            match decision {
                ApprovalDecision::Refused(class) => {
                    if let Some(refused) = class.outcome() {
                        limiter.record_outcome(decided_at, refused);
                    }
                    // The `denied` row is best effort: the operation already
                    // fails, and a refusal must not become an audit error.
                    let _ = audit.append(GateAuditRow {
                        operation,
                        stage: AuditStage::Denied,
                        request: &request_id,
                        manifest: digest,
                        method: None,
                        refusal: Some(class.gate_error().reason()),
                        targets: &targets,
                        oauth,
                    });
                    Err(class.gate_error())
                }
                ApprovalDecision::Granted(method) => {
                    limiter.record_outcome(decided_at, ApprovalOutcome::Approved);

                    // (7) Re-hash every target (and the enumerated set for a
                    // bulk operation) before anything is decrypted.
                    if operation.is_bulk() {
                        manifest.verify_scope(source, |source| source.paths())?;
                    } else {
                        manifest.verify(source)?;
                    }

                    // (8) `granted`, fail-closed again.
                    audit.append(GateAuditRow {
                        operation,
                        stage: AuditStage::Granted,
                        request: &request_id,
                        manifest: digest,
                        method: Some(method),
                        refusal: None,
                        targets: &targets,
                        oauth,
                    })?;

                    approved = Some(ApprovedCall::new(
                        operation,
                        targets.clone(),
                        digest,
                        method,
                        request_id.clone(),
                        decided_at,
                    ));
                    Ok(())
                }
            }
        });

        outcome?;
        approved.ok_or(GateError::ApprovalBusy)
    }

    /// Appends the fail-closed `released` row for a call this gate issued.
    ///
    /// Design §6.5: a value release is fail-closed at `requested`, `granted`
    /// **and** `released` — a release site must call this before it produces the
    /// plaintext and must not produce it when this returns an error. The row
    /// shares the operation's `req_id`, so the trail can tell
    /// granted-then-crashed from released.
    ///
    /// # Errors
    ///
    /// [`GateError::AuditUnavailable`] when the row cannot be appended.
    pub fn release(&self, call: &ApprovedCall) -> Result<(), GateError> {
        call.record_release(self.audit.as_ref())
    }

    /// Whether this gate's policy requires an approval for a value operation.
    ///
    /// A caller uses this to keep a refusal that must precede any prompt (for
    /// example a `deny` approval profile) ahead of the gate itself (design
    /// §5.4 step 3).
    #[must_use]
    pub fn requires_approval(&self) -> bool {
        self.policy.requires_approval()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    use super::{
        ApprovalDecision, ApprovalStateStore, GateApprover, GateAudit, GateAuditRow, GateClock,
        GateRequest, MemoryApprovalState, RefusalClass, ValueGate,
    };
    use crate::config::{ApprovalFallback, ValueApproval};
    use crate::gate::json::ApprovalAvailability;
    use crate::gate::{
        ApprovalMethod, EffectiveGate, GateError, GateOperation, GatePlatform, LimiterState,
        Manifest, ManifestSource, ManifestTarget, PromptText, Requester, SealCheck,
    };

    const ENTRY: &str = "entries/github.token";
    const CIPHERTEXT: &[u8] = b"age-encryption.org/v1 ciphertext";
    const FIXED_NOW: u64 = 1_700_000_000;

    #[derive(Default)]
    struct Vault {
        entries: BTreeMap<String, Vec<u8>>,
    }

    impl Vault {
        fn new() -> Self {
            let mut vault = Self::default();
            vault.entries.insert(ENTRY.to_owned(), CIPHERTEXT.to_vec());
            vault
        }
    }

    impl ManifestSource for Vault {
        fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
            self.entries.get(path).cloned()
        }
        fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
            None
        }
        fn paths(&mut self) -> Vec<String> {
            self.entries.keys().cloned().collect()
        }
    }

    fn manifest() -> Manifest {
        let mut manifest = Manifest::new(GateOperation::Reveal);
        manifest.expect_bytes(ENTRY, CIPHERTEXT);
        manifest.bind_statement("field", b"password");
        manifest
    }

    struct ScriptedApprover {
        availability: ApprovalAvailability,
        replies: Mutex<Vec<ApprovalDecision>>,
        calls: AtomicUsize,
        allow_device_password: Mutex<Vec<bool>>,
    }

    impl ScriptedApprover {
        fn new(availability: ApprovalAvailability, replies: Vec<ApprovalDecision>) -> Self {
            Self {
                availability,
                replies: Mutex::new(replies),
                calls: AtomicUsize::new(0),
                allow_device_password: Mutex::new(Vec::new()),
            }
        }
    }

    impl GateApprover for ScriptedApprover {
        fn availability(&self) -> ApprovalAvailability {
            self.availability
        }
        fn approve(
            &self,
            _: &PromptText,
            _: Duration,
            allow_device_password: bool,
        ) -> ApprovalDecision {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.allow_device_password
                .lock()
                .expect("lock")
                .push(allow_device_password);
            self.replies
                .lock()
                .expect("lock")
                .pop()
                .unwrap_or(ApprovalDecision::Refused(RefusalClass::Unavailable))
        }
    }

    /// `(operation, stage, refusal code, method)` of one recorded row.
    type RecordedRow = (
        GateOperation,
        &'static str,
        Option<&'static str>,
        Option<ApprovalMethod>,
    );

    struct RecordingAudit {
        rows: Mutex<Vec<RecordedRow>>,
        /// Row index from which appends fail; `usize::MAX` never fails.
        fail_from: AtomicUsize,
    }

    impl Default for RecordingAudit {
        fn default() -> Self {
            Self {
                rows: Mutex::new(Vec::new()),
                fail_from: AtomicUsize::new(usize::MAX),
            }
        }
    }

    impl GateAudit for RecordingAudit {
        fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
            let index = self.rows.lock().expect("lock").len();
            if index >= self.fail_from.load(Ordering::SeqCst) {
                return Err(GateError::AuditUnavailable);
            }
            self.rows.lock().expect("lock").push((
                row.operation,
                row.stage.as_str(),
                row.refusal,
                row.method,
            ));
            Ok(())
        }
    }

    struct FixedClock;

    impl GateClock for FixedClock {
        fn now(&self) -> std::time::SystemTime {
            UNIX_EPOCH + Duration::from_secs(FIXED_NOW)
        }
    }

    fn gate(
        configured: Option<ValueApproval>,
        approver: ScriptedApprover,
        audit: std::sync::Arc<RecordingAudit>,
        state: std::sync::Arc<MemoryApprovalState>,
    ) -> (ValueGate, std::sync::Arc<ScriptedApprover>) {
        let approver = std::sync::Arc::new(approver);
        let effective = EffectiveGate::resolve(
            configured,
            None,
            GatePlatform::MacOs,
            SealCheck::Unavailable,
        );
        (
            ValueGate::new(effective, approver.clone(), audit, state)
                .with_clock(std::sync::Arc::new(FixedClock)),
            approver,
        )
    }

    fn requester() -> Requester {
        Requester::AgentProfile {
            name: "hermes".into(),
        }
    }

    #[test]
    fn status_approval_matches_the_value_gate_policy() {
        use crate::gate::json::{
            CapabilitiesJson, HardeningStatus, KeychainStatusJson, PassphrasePresence,
            RotationState,
        };
        use crate::gate::status::status_document;
        use ApprovalAvailability as Raw;
        use ApprovalMethod as Method;

        for (fallback, device_password_allowed) in [
            (Some(ApprovalFallback::None), false),
            (Some(ApprovalFallback::PassphraseTty), false),
            (None, true),
            (Some(ApprovalFallback::DevicePassword), true),
        ] {
            for (platform, raw, native_method) in [
                (
                    GatePlatform::MacOs,
                    Raw::DevicePassword,
                    Some(Method::DevicePassword),
                ),
                (GatePlatform::MacOs, Raw::TouchId, Some(Method::TouchId)),
                (GatePlatform::MacOs, Raw::Unavailable, None),
                (
                    GatePlatform::Linux,
                    Raw::PassphraseTty,
                    Some(Method::PassphraseTty),
                ),
                (GatePlatform::Linux, Raw::Unavailable, None),
                (GatePlatform::Other, Raw::Unavailable, None),
                (GatePlatform::Other, Raw::None, None),
            ] {
                for configured in [
                    Some(ValueApproval::Required),
                    Some(ValueApproval::Off),
                    None,
                ] {
                    let label = format!("{configured:?}/{fallback:?}/{platform:?}/{raw:?}");
                    let off = configured == Some(ValueApproval::Off)
                        || (configured.is_none() && platform == GatePlatform::Linux);
                    let expected = if off {
                        Some(Method::None)
                    } else if raw == Raw::DevicePassword && !device_password_allowed {
                        None
                    } else {
                        native_method
                    };
                    let policy = EffectiveGate::resolve(
                        configured,
                        fallback,
                        platform,
                        SealCheck::Unavailable,
                    );
                    let status = status_document(
                        policy,
                        || {
                            assert!(!off, "{label}: no platform probe for an off gate");
                            raw
                        },
                        "unavailable",
                        CapabilitiesJson::default(),
                        KeychainStatusJson {
                            hardening: HardeningStatus::Unavailable,
                            origin: "unknown".into(),
                            passphrase_presence: PassphrasePresence::Absent,
                            presence_slots: 0,
                            generation: 0,
                            rotation: RotationState::None,
                            legacy_pending: 0,
                        },
                    );
                    assert_eq!(
                        status.approval.as_str(),
                        expected.map_or("unavailable", Method::as_str),
                        "{label}"
                    );

                    let replies = native_method
                        .into_iter()
                        .map(ApprovalDecision::Granted)
                        .collect();
                    let approver = std::sync::Arc::new(ScriptedApprover::new(raw, replies));
                    let gate = ValueGate::new(
                        policy,
                        approver.clone(),
                        std::sync::Arc::new(RecordingAudit::default()),
                        std::sync::Arc::new(MemoryApprovalState::new()),
                    )
                    .with_clock(std::sync::Arc::new(FixedClock));
                    let result = gate.require(
                        GateRequest::new(
                            GateOperation::Reveal,
                            &manifest(),
                            &requester(),
                            &mut Vault::new(),
                        )
                        .path(ENTRY)
                        .field("password"),
                    );
                    assert_eq!(
                        result.map(|call| call.method()),
                        expected.ok_or(GateError::ApprovalUnavailable),
                        "{label}"
                    );
                    assert_eq!(
                        approver.calls.load(Ordering::SeqCst),
                        usize::from(expected.is_some() && !off),
                        "{label}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_off_gate_releases_without_a_prompt_or_a_row() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, approver) = gate(
            Some(ValueApproval::Off),
            ScriptedApprover::new(ApprovalAvailability::TouchId, Vec::new()),
            audit.clone(),
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let call = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect("off gate releases");
        assert_eq!(call.method(), ApprovalMethod::None);
        assert_eq!(call.operation(), GateOperation::Reveal);
        assert_eq!(call.manifest_digest(), manifest.digest());
        assert_eq!(call.targets().len(), 1);
        assert_eq!(approver.calls.load(Ordering::SeqCst), 0, "no prompt");
        assert!(audit.rows.lock().expect("lock").is_empty(), "no rows");
    }

    #[test]
    fn an_absent_key_is_required_and_a_grant_produces_the_capability() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, approver) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit.clone(),
            state,
        );
        assert!(gate.policy().requires_approval());
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let call = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect("grant");
        assert_eq!(call.method(), ApprovalMethod::TouchId);
        assert_eq!(approver.calls.load(Ordering::SeqCst), 1);
        let rows = audit.rows.lock().expect("lock").clone();
        assert_eq!(
            rows.iter().map(|row| row.1).collect::<Vec<_>>(),
            vec!["requested", "granted"],
            "{rows:?}"
        );
    }

    #[test]
    fn no_approval_primitive_refuses_before_the_manifest_is_touched() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, approver) = gate(
            None,
            ScriptedApprover::new(ApprovalAvailability::Unavailable, Vec::new()),
            audit.clone(),
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("unavailable");
        assert_eq!(error, GateError::ApprovalUnavailable);
        assert_eq!(error.exit_status(), 5);
        assert_eq!(approver.calls.load(Ordering::SeqCst), 0);
        assert!(audit.rows.lock().expect("lock").is_empty());
    }

    #[test]
    fn a_denied_prompt_charges_the_streak_and_writes_a_denied_row() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![
                    ApprovalDecision::Refused(RefusalClass::Denied),
                    ApprovalDecision::Refused(RefusalClass::Denied),
                    ApprovalDecision::Refused(RefusalClass::Denied),
                ],
            ),
            audit.clone(),
            state.clone(),
        );
        let manifest = manifest();
        let requester = requester();
        for _ in 0..3 {
            let mut vault = Vault::new();
            let error = gate
                .require(
                    GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                        .path(ENTRY)
                        .field("password"),
                )
                .expect_err("denied");
            assert_eq!(error, GateError::ApprovalDenied);
        }
        // The third denial armed the cooldown: the next call is busy.
        let mut vault = Vault::new();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("cooldown");
        assert_eq!(error, GateError::ApprovalBusy);
        assert_eq!(
            audit
                .rows
                .lock()
                .expect("lock")
                .iter()
                .filter(|row| row.1 == "denied")
                .count(),
            3
        );
        assert!(
            state
                .with_exclusive(
                    UNIX_EPOCH + Duration::from_secs(FIXED_NOW + 1),
                    &mut |limiter| {
                        assert_eq!(limiter.consecutive_non_approvals(), 0, "cooldown reset");
                        Ok(())
                    },
                )
                .is_ok()
        );
    }

    #[test]
    fn an_unavailable_method_is_not_charged_against_the_streak() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::DevicePassword,
                vec![ApprovalDecision::Refused(RefusalClass::Unavailable)],
            ),
            audit,
            state.clone(),
        );
        let manifest = manifest();
        let requester = requester();
        let mut vault = Vault::new();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("unavailable");
        assert_eq!(error, GateError::ApprovalUnavailable);
        assert!(
            state
                .with_exclusive(
                    UNIX_EPOCH + Duration::from_secs(FIXED_NOW),
                    &mut |limiter| {
                        assert_eq!(limiter.consecutive_non_approvals(), 0);
                        Ok(())
                    },
                )
                .is_ok()
        );
    }

    #[test]
    fn an_unavailable_audit_trail_stops_the_operation_before_the_prompt() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        audit.fail_from.store(0, Ordering::SeqCst);
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, approver) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit,
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("audit");
        assert_eq!(error, GateError::AuditUnavailable);
        assert_eq!(error.exit_status(), 1);
        assert_eq!(approver.calls.load(Ordering::SeqCst), 0, "no prompt");
    }

    #[test]
    fn a_failing_granted_row_withholds_the_capability() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        audit.fail_from.store(1, Ordering::SeqCst);
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, approver) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit,
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("granted row failed");
        assert_eq!(error, GateError::AuditUnavailable);
        assert_eq!(approver.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_release_row_follows_the_grant_and_shares_its_request_id() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit.clone(),
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let call = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect("granted");
        // The `released` row carries the call's own request id and manifest
        // digest, so the trail can tell granted-then-crashed from released
        // (design §6.5).
        gate.release(&call).expect("released row");
        let rows = audit.rows.lock().expect("lock").clone();
        assert_eq!(
            rows,
            [
                (GateOperation::Reveal, "requested", None, None),
                (
                    GateOperation::Reveal,
                    "granted",
                    None,
                    Some(ApprovalMethod::TouchId)
                ),
                (
                    GateOperation::Reveal,
                    "released",
                    None,
                    Some(ApprovalMethod::TouchId)
                ),
            ]
        );
        assert_eq!(call.request().as_str().len(), 32);
    }

    #[test]
    fn a_failing_release_row_is_fail_closed() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit.clone(),
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let call = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect("granted");
        // `requested` and `granted` landed; only the third, fail-closed stage
        // fails. The release site must not produce the plaintext.
        audit.fail_from.store(2, Ordering::SeqCst);
        let error = gate.release(&call).expect_err("released row");
        assert_eq!(error, GateError::AuditUnavailable);
        assert_eq!(error.reason(), "audit_unavailable");
        assert_eq!(error.exit_status(), 1);
        assert_eq!(audit.rows.lock().expect("lock").len(), 2);
    }

    #[test]
    fn an_entry_rewritten_during_the_prompt_is_never_released() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit.clone(),
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        vault
            .entries
            .insert(ENTRY.to_owned(), b"rewritten by another process".to_vec());
        let requester = requester();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("changed");
        assert_eq!(error, GateError::EntryChanged);
        assert_eq!(
            audit
                .rows
                .lock()
                .expect("lock")
                .iter()
                .map(|row| row.1)
                .collect::<Vec<_>>(),
            vec!["requested"],
            "no granted row for a drifted entry"
        );
    }

    #[test]
    fn a_manifest_for_another_operation_or_an_empty_one_is_refused() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(ApprovalAvailability::TouchId, Vec::new()),
            audit,
            state,
        );
        let requester = requester();
        let mut vault = Vault::new();

        let empty = Manifest::new(GateOperation::Reveal);
        let error = gate
            .require(GateRequest::new(
                GateOperation::Reveal,
                &empty,
                &requester,
                &mut vault,
            ))
            .expect_err("empty");
        assert_eq!(error, GateError::InvalidManifest);

        let manifest = manifest();
        let error = gate
            .require(GateRequest::new(
                GateOperation::Copy,
                &manifest,
                &requester,
                &mut vault,
            ))
            .expect_err("operation mismatch");
        assert_eq!(error, GateError::InvalidManifest);
    }

    #[test]
    fn the_weaker_fallback_is_refused_when_the_config_forbids_it() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let approver = std::sync::Arc::new(ScriptedApprover::new(
            ApprovalAvailability::DevicePassword,
            vec![ApprovalDecision::Granted(ApprovalMethod::DevicePassword)],
        ));
        let effective = EffectiveGate::resolve(
            Some(ValueApproval::Required),
            Some(ApprovalFallback::None),
            GatePlatform::MacOs,
            SealCheck::Unavailable,
        );
        let gate = ValueGate::new(effective, approver, audit, state);
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("no fallback");
        assert_eq!(error, GateError::ApprovalUnavailable);
    }

    #[test]
    fn a_concurrent_operation_is_busy_instead_of_prompting() {
        struct HeldStore;
        impl ApprovalStateStore for HeldStore {
            fn with_exclusive(
                &self,
                _: std::time::SystemTime,
                _: &mut dyn FnMut(&mut LimiterState) -> Result<(), GateError>,
            ) -> Result<(), GateError> {
                Err(GateError::ApprovalBusy)
            }
        }
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let approver = std::sync::Arc::new(ScriptedApprover::new(
            ApprovalAvailability::TouchId,
            vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
        ));
        let effective =
            EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable);
        let gate = ValueGate::new(
            effective,
            approver.clone(),
            audit,
            std::sync::Arc::new(HeldStore),
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let error = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect_err("busy");
        assert_eq!(error, GateError::ApprovalBusy);
        assert_eq!(approver.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_approved_targets_are_the_hashed_snapshot() {
        let audit = std::sync::Arc::new(RecordingAudit::default());
        let state = std::sync::Arc::new(MemoryApprovalState::new());
        let (gate, _) = gate(
            None,
            ScriptedApprover::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Granted(ApprovalMethod::TouchId)],
            ),
            audit,
            state,
        );
        let manifest = manifest();
        let mut vault = Vault::new();
        let requester = requester();
        let call = gate
            .require(
                GateRequest::new(GateOperation::Reveal, &manifest, &requester, &mut vault)
                    .path(ENTRY)
                    .field("password"),
            )
            .expect("grant");
        let targets: &[ManifestTarget] = call.targets();
        assert_eq!(targets[0].path(), ENTRY);
        assert_eq!(
            call.version_of(ENTRY),
            Some(crate::gate::VersionToken::from_ciphertext(CIPHERTEXT))
        );
        assert!(call.request().as_str().len() == 32);
        assert!(!format!("{call:?}").contains("password"));
    }
}
