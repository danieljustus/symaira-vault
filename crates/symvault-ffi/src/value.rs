//! ABI v2: the ungated metadata projection (F22) and the one approved value
//! read (F23) — design §7.5.1, §7.5.2, §7.5.2a.
//!
//! There is no export that takes an approval token, a callback pointer or a
//! "trusted host" flag, and none returns a whole entry, the identity or a
//! passphrase. [`read_value_json`] performs, in one call, exactly the order
//! design §7.5.2 fixes:
//!
//! 0. install the system background observer — before any state is read, so a
//!    transition that follows can invalidate the sheet;
//! 1. thread check — the main thread is refused before a prompt or a read;
//! 2. application state — a background app is refused before any Keychain read;
//! 3. policy resolution — the gate is **always required** here (an `off` in a
//!    synced `config.yaml` is ignored on iOS, design §7.5.5 step 7);
//! 4. hash the entry's ciphertext and compare `expectVersion`
//!    (`entry_changed`);
//! 5. single flight — a second call while one is in flight is `approval_busy`
//!    and never queues or shows a second sheet;
//! 6. the presence evaluation, executed by core code through
//!    [`ExecutionHost::approver`];
//! 7. the post-grant re-hash (inside [`ValueGate::require`]);
//! 8. decrypt **only** the approved field from the bytes the approval bound
//!    ([`Store::release`]), and return one scalar — or, for a `totp` field, one
//!    generated code (design §7.5.2: one approval per code; the seed never
//!    leaves the library).
//!
//! The deadline is [`FFI_APPROVAL_TIMEOUT`], a compiled constant; there is no
//! environment variable, no host argument and no cancellation export
//! (design §7.5.2a: `LAContext.invalidate()` is the only cancellation
//! mechanism). Backgrounding is observed by the platform layer, and this module
//! additionally re-checks the application state and a background generation
//! after the grant, so a value that raced the transition is dropped instead of
//! returned.
//!
//! Audit: iOS has no file sink, so the core records nothing and the app writes
//! its own value-free line (design §7.5.2). [`SilentAudit`] is that sink and
//! belongs to this crate only: it accepts the rows the gate wants to write and
//! discards them, and it can never make the gate `off`. The prompt, the
//! manifest and the field policy are the same code the CLI and MCP call.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use symvault_core::config::{ApprovalFallback, Config, ValueApproval};
use symvault_core::gate::{
    ApprovalMethod, ApprovalStateStore, EffectiveGate, FieldAccess, FieldKind, GateApprover,
    GateAudit, GateAuditRow, GateError, GateOperation, GatePlatform, GateRequest, Manifest,
    ManifestSource, MemoryApprovalState, Requester, SealCheck, ValueGate, VersionToken, field,
};
use symvault_core::metadata::{self, TotpStructure};
use symvault_crypto::Identity;
use symvault_store::Store;
use zeroize::Zeroizing;

use crate::gotext::bech32::validate_identity;

/// The prompt deadline of an FFI approval: 60 s, compiled (design §7.5.2a).
pub const FFI_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// The host application name the prompt shows (design §7.5.2).
pub const HOST_APPLICATION: &str = "Symaira Vault";

/// One process-wide flag: only one approval can be in flight, and a second call
/// never queues (design §7.5.2a).
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// The host seam
// ---------------------------------------------------------------------------

/// The thread and application state F23 runs in.
///
/// The production implementation is [`SystemHost`] (iOS `pthread_main_np()`,
/// `UIApplication.applicationState`, the LocalAuthentication approver). Tests
/// install a scripted host through the `approver-test-double` build; no release
/// build contains a way to replace it.
pub trait ExecutionHost: Send + Sync {
    /// Whether the calling thread is the UI thread.
    fn on_main_thread(&self) -> bool;
    /// Installs the system background observer before any state is read
    /// (design §7.5.2a).
    ///
    /// The default is a no-op so a host without an application lifecycle needs
    /// nothing here; iOS overrides it, and the tests count the call to prove
    /// the production host reaches the platform entry point.
    fn ensure_background_observer(&self) {}
    /// Whether the application is in the foreground.
    fn application_active(&self) -> bool;
    /// A counter bumped on every background transition.
    fn background_generation(&self) -> u64;
    /// The presence approver this process presents its sheet with.
    fn approver(&self) -> Arc<dyn GateApprover>;
}

/// The real host: platform predicates plus the LocalAuthentication approver.
#[derive(Debug, Default)]
pub struct SystemHost;

impl ExecutionHost for SystemHost {
    fn on_main_thread(&self) -> bool {
        symvault_platform::mobile::on_main_thread()
    }

    /// Registers the `UIApplicationDidEnterBackgroundNotification` observer
    /// before anything else happens in the call (design §7.5.2a).
    ///
    /// This is the production registration site: without it the shim has a
    /// context it can never invalidate on a background transition, and the only
    /// remaining guard would be the post-grant state check — a backstop, not the
    /// sub-second cancellation the design requires.
    fn ensure_background_observer(&self) {
        symvault_platform::mobile::install_background_observer();
    }

    fn application_active(&self) -> bool {
        symvault_platform::mobile::application_active()
    }

    fn background_generation(&self) -> u64 {
        symvault_platform::mobile::background_generation()
    }

    fn approver(&self) -> Arc<dyn GateApprover> {
        symvault_platform::mobile::gate_approver()
    }
}

/// The process's host. `None` means [`SystemHost`]; only a test build can
/// replace it.
static HOST: Mutex<Option<Arc<dyn ExecutionHost>>> = Mutex::new(None);

fn host() -> Arc<dyn ExecutionHost> {
    let guard = HOST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    match guard.as_ref() {
        Some(host) => Arc::clone(host),
        None => Arc::new(SystemHost),
    }
}

/// The audit sink of a gated read. Production always uses [`SilentAudit`];
/// only the approver test double can replace it to observe denial rows.
static AUDIT: Mutex<Option<Arc<dyn GateAudit>>> = Mutex::new(None);

fn audit_sink() -> Arc<dyn GateAudit> {
    let guard = AUDIT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match guard.as_ref() {
        Some(audit) => Arc::clone(audit),
        None => Arc::new(SilentAudit),
    }
}

/// Scripted hosts and approvers for the regression tests (design §10.1 row S6b).
///
/// Behind `approver-test-double`, exactly like `symvault-platform`'s doubles: a
/// release build that enables the feature fails to compile, so a shipped
/// library can never be told that it is, or is not, on the main thread, or that
/// the application is in the foreground, by anything but the OS.
#[cfg(feature = "approver-test-double")]
pub mod testing {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::time::Duration;

    use symvault_core::gate::{
        ApprovalAvailability, ApprovalDecision, ApprovalMethod, GateApprover, GateAudit,
        GateAuditRow, GateError, PromptText, RefusalClass,
    };

    use super::{AUDIT, ExecutionHost, HOST, LIMITER};

    /// The string the release probes grep for (design §8.2 items 2/4).
    pub const MARKER: &str = "approver-test-double-marker";

    /// A host with switchable thread/application state and a scripted approver.
    pub struct ScriptedHost {
        main_thread: AtomicBool,
        active: AtomicBool,
        generation: AtomicU64,
        observer_installs: AtomicUsize,
        /// The host calls this process made, in order: `observer`, `state`,
        /// `generation`, `approver`. It proves the observer is installed before
        /// the first state read.
        calls: Mutex<Vec<&'static str>>,
        approver: Arc<dyn GateApprover>,
    }

    impl ScriptedHost {
        /// A foreground, worker-thread host whose prompts go to `approver`.
        #[must_use]
        pub fn foreground(approver: Arc<dyn GateApprover>) -> Arc<Self> {
            Arc::new(Self {
                main_thread: AtomicBool::new(false),
                active: AtomicBool::new(true),
                generation: AtomicU64::new(0),
                observer_installs: AtomicUsize::new(0),
                calls: Mutex::new(Vec::new()),
                approver,
            })
        }

        /// Makes the host answer [`ExecutionHost::on_main_thread`] with `true`.
        pub fn set_main_thread(&self) {
            self.main_thread.store(true, Ordering::SeqCst);
        }

        /// Records a background transition: inactive plus a bumped generation.
        pub fn to_background(&self) {
            self.active.store(false, Ordering::SeqCst);
            self.generation.fetch_add(1, Ordering::SeqCst);
        }

        /// Returns to the foreground without bumping the generation.
        pub fn to_foreground(&self) {
            self.active.store(true, Ordering::SeqCst);
        }

        /// How often the FFI asked this host to install the observer.
        #[must_use]
        pub fn observer_installs(&self) -> usize {
            self.observer_installs.load(Ordering::SeqCst)
        }

        /// The host calls made so far, in order.
        #[must_use]
        pub fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().expect("calls lock").clone()
        }

        fn record(&self, call: &'static str) {
            self.calls.lock().expect("calls lock").push(call);
        }
    }

    impl ExecutionHost for ScriptedHost {
        fn on_main_thread(&self) -> bool {
            self.main_thread.load(Ordering::SeqCst)
        }
        fn ensure_background_observer(&self) {
            self.observer_installs.fetch_add(1, Ordering::SeqCst);
            self.record("observer");
        }
        fn application_active(&self) -> bool {
            self.record("state");
            self.active.load(Ordering::SeqCst)
        }
        fn background_generation(&self) -> u64 {
            self.record("generation");
            self.generation.load(Ordering::SeqCst)
        }
        fn approver(&self) -> Arc<dyn GateApprover> {
            Arc::clone(&self.approver)
        }
    }

    /// A gate approver with scripted decisions, a prompt counter, an optional
    /// hook that runs while the sheet is "open", and an optional hold that keeps
    /// the sheet open until the test releases it.
    pub struct ScriptedGateApprover {
        availability: ApprovalAvailability,
        replies: Mutex<VecDeque<ApprovalDecision>>,
        calls: AtomicUsize,
        hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
        hold: Mutex<Option<Arc<Hold>>>,
    }

    impl ScriptedGateApprover {
        /// Reports `availability` and answers `replies` in order; an empty
        /// script refuses with `unavailable`, so a test that forgot to script
        /// the call fails closed.
        #[must_use]
        pub fn new(
            availability: ApprovalAvailability,
            replies: Vec<ApprovalDecision>,
        ) -> Arc<Self> {
            Arc::new(Self {
                availability,
                replies: Mutex::new(replies.into()),
                calls: AtomicUsize::new(0),
                hook: Mutex::new(None),
                hold: Mutex::new(None),
            })
        }

        /// Grants `method` on every call.
        #[must_use]
        pub fn granting(method: ApprovalMethod, prompts: usize) -> Arc<Self> {
            Self::new(
                ApprovalAvailability::from(method),
                vec![ApprovalDecision::Granted(method); prompts],
            )
        }

        /// Refuses every call with `class`, `prompts` times.
        #[must_use]
        pub fn refusing(class: RefusalClass, prompts: usize) -> Arc<Self> {
            Self::new(
                ApprovalAvailability::TouchId,
                vec![ApprovalDecision::Refused(class); prompts],
            )
        }

        /// Runs `hook` inside every prompt, before the decision is returned.
        pub fn set_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
            *self.hook.lock().expect("hook lock") = Some(hook);
        }

        /// Keeps the sheet open until the test releases [`Hold`].
        pub fn set_hold(&self, hold: Arc<Hold>) {
            *self.hold.lock().expect("hold lock") = Some(hold);
        }

        /// How many prompts were presented.
        #[must_use]
        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl GateApprover for ScriptedGateApprover {
        fn availability(&self) -> ApprovalAvailability {
            self.availability
        }

        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let hook = self.hook.lock().expect("hook lock").clone();
            if let Some(hook) = hook {
                hook();
            }
            let hold = self.hold.lock().expect("hold lock").clone();
            if let Some(hold) = hold {
                hold.wait_open();
                hold.wait_released();
            }
            self.replies
                .lock()
                .expect("script lock")
                .pop_front()
                .unwrap_or(ApprovalDecision::Refused(RefusalClass::Unavailable))
        }
    }

    /// A two-party gate around one prompt: the test observes that the sheet is
    /// open, then releases it.
    pub struct Hold {
        entered: Barrier,
        release: Barrier,
    }

    impl Hold {
        /// A fresh gate.
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                entered: Barrier::new(2),
                release: Barrier::new(2),
            })
        }

        /// Blocks until the prompt is open (both sides arrive).
        pub fn wait_open(&self) {
            self.entered.wait();
        }

        /// Blocks until the test releases the prompt (both sides arrive).
        pub fn wait_released(&self) {
            self.release.wait();
        }

        /// The test side: waits until the prompt is open.
        pub fn open(&self) {
            self.entered.wait();
        }

        /// The test side: releases the prompt.
        pub fn release(&self) {
            self.release.wait();
        }
    }

    /// An approver that honours the deadline it is given: it waits `timeout`,
    /// then reports a timeout refusal. It records the deadline the gate passed,
    /// which is what proves the compiled constant reaches the platform layer.
    #[derive(Debug, Default)]
    pub struct DeadlineApprover {
        /// The deadlines the gate passed, in order.
        pub observed: Mutex<Vec<Duration>>,
        /// The number of prompts.
        pub calls: AtomicUsize,
    }

    impl GateApprover for DeadlineApprover {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }

        fn approve(&self, _: &PromptText, timeout: Duration, _: bool) -> ApprovalDecision {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.observed.lock().expect("observed lock").push(timeout);
            std::thread::sleep(timeout + Duration::from_millis(10));
            ApprovalDecision::Refused(RefusalClass::Timeout)
        }
    }

    /// Installs `host` for this process and returns the previous one.
    ///
    /// Tests in one binary must serialize on their own lock: the single-flight
    /// flag, the limiter and this slot are process-wide, exactly as the shipped
    /// library's are.
    pub fn install(host: Arc<dyn ExecutionHost>) -> Option<Arc<dyn ExecutionHost>> {
        let mut guard = HOST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.replace(host)
    }

    /// Removes any scripted host.
    pub fn clear() {
        let mut guard = HOST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }

    /// Install a sink that records the gate's audit rows for one test.
    pub fn install_audit(audit: Arc<dyn GateAudit>) {
        let mut guard = AUDIT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(audit);
    }

    /// Remove a scripted audit sink.
    pub fn clear_audit() {
        let mut guard = AUDIT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }

    /// A value-free view of the rows a gated call wrote, for canary scans.
    #[derive(Default)]
    pub struct RecordingAudit {
        rows: Mutex<Vec<String>>,
    }

    impl RecordingAudit {
        pub fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        pub fn rows(&self) -> Vec<String> {
            self.rows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }
    }

    impl GateAudit for RecordingAudit {
        fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
            self.rows
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(format!("{row:?}"));
            Ok(())
        }
    }

    /// Clears the process limiter state, scripted host and audit sink, so a
    /// test starts from the state a fresh process has.
    pub fn reset() {
        clear();
        clear_audit();
        let mut limiter = LIMITER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *limiter = None;
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The stable codes a v2 export reports (design §7.5.2's error mapping).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FfiErrorCode {
    /// F23 was called on the main thread; nothing was read and no sheet shown.
    InvalidThread,
    /// The gate cannot release a value in this process or app state.
    ApprovalUnavailable,
    /// A prompt is already in flight, or the limiter refuses for now.
    ApprovalBusy,
    /// The person declined, or the sheet was cancelled by the system or a
    /// background transition.
    ApprovalDenied,
    /// The prompt deadline elapsed.
    ApprovalTimeout,
    /// The configured policy denies this operation.
    PolicyDenied,
    /// The entry's ciphertext changed (or never existed) at the given token.
    EntryChanged,
    /// The entry has no such field.
    FieldNotFound,
    /// The field is neither a scalar nor a TOTP seed, so no code can be
    /// released for it.
    FieldNotScalar,
    /// The field kind cannot be released as a value at all.
    FieldNotRevealable,
    /// `expectVersion` is not a 16-hex-character token.
    InvalidVersion,
    /// The identity argument is not a vault identity.
    InvalidIdentity,
    /// The manifest the core built was refused (an internal invariant).
    InvalidManifest,
    /// The approval audit trail refused a row.
    AuditUnavailable,
    /// The vault could not be read or decrypted.
    VaultUnavailable,
    /// A bug the caller cannot fix; the call released nothing.
    Internal,
}

impl FfiErrorCode {
    /// The stable machine-readable code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidThread => "invalid_thread",
            Self::ApprovalUnavailable => "approval_unavailable",
            Self::ApprovalBusy => "approval_busy",
            Self::ApprovalDenied => "approval_denied",
            Self::ApprovalTimeout => "approval_timeout",
            Self::PolicyDenied => "policy_denied",
            Self::EntryChanged => "entry_changed",
            Self::FieldNotFound => "field_not_found",
            Self::FieldNotScalar => "field_not_scalar",
            Self::FieldNotRevealable => "field_not_revealable",
            Self::InvalidVersion => "invalid_version",
            Self::InvalidIdentity => "invalid_identity",
            Self::InvalidManifest => "invalid_manifest",
            Self::AuditUnavailable => "audit_unavailable",
            Self::VaultUnavailable => "vault_unavailable",
            Self::Internal => "internal",
        }
    }

    /// The gate refusal this code stands for, when it is one.
    #[must_use]
    fn from_gate(error: GateError) -> Self {
        match error {
            GateError::ApprovalUnavailable => Self::ApprovalUnavailable,
            GateError::ApprovalBusy => Self::ApprovalBusy,
            GateError::ApprovalDenied => Self::ApprovalDenied,
            GateError::ApprovalTimeout => Self::ApprovalTimeout,
            GateError::PolicyDenied => Self::PolicyDenied,
            GateError::EntryChanged | GateError::ConfigChanged => Self::EntryChanged,
            GateError::FieldNotFound => Self::FieldNotFound,
            GateError::FieldNotScalar => Self::FieldNotScalar,
            GateError::FieldNotRevealable => Self::FieldNotRevealable,
            GateError::InvalidVersionToken => Self::InvalidVersion,
            GateError::InvalidManifest => Self::InvalidManifest,
            GateError::AuditUnavailable => Self::AuditUnavailable,
            // The OAuth and subject variants cannot be produced by this read.
            GateError::OAuthFlowChanged
            | GateError::OAuthFlowInvalid
            | GateError::RandomUnavailable => Self::Internal,
        }
    }
}

/// One refusal: a stable code plus prose that never carries a value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FfiError {
    code: FfiErrorCode,
    reason: String,
}

impl FfiError {
    /// Builds one refusal with its prose.
    #[must_use]
    pub fn new(code: FfiErrorCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    fn from_gate(error: GateError) -> Self {
        Self::new(FfiErrorCode::from_gate(error), error.to_string())
    }

    /// The stable code.
    #[must_use]
    pub const fn code(&self) -> FfiErrorCode {
        self.code
    }

    /// The prose the host may show or log; never a value, a length or a digest.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The error document a v2 export puts in `*err`: `{"code","reason"}`.
    ///
    /// No key of a success document (`value`, `fields`) is ever present, so a
    /// caller that decodes both shapes can never read a value out of a refusal.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut document = Map::new();
        document.insert(
            "code".to_owned(),
            Value::String(self.code.as_str().to_owned()),
        );
        document.insert("reason".to_owned(), Value::String(self.reason.clone()));
        Value::Object(document).to_string()
    }
}

// ---------------------------------------------------------------------------
// The one in-flight approval
// ---------------------------------------------------------------------------

/// Process-wide single flight: one approval, no queue, no second sheet.
///
/// The flag is cleared by the guard's `Drop`, including on a panic the ABI's
/// `catch_unwind` contains, so a contained panic cannot wedge every later call
/// into `approval_busy` (design §7.5.2a).
struct InFlight;

impl InFlight {
    fn acquire() -> Result<Self, FfiError> {
        IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| {
                FfiError::new(
                    FfiErrorCode::ApprovalBusy,
                    "another approval is pending; retry shortly",
                )
            })
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.store(false, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// Seams the gate needs
// ---------------------------------------------------------------------------

/// Accepts and discards the gate's audit rows (design §7.5.2).
///
/// iOS has no audit file sink; the app records its own local, value-free line.
/// This sink exists so the gate's fail-closed stages cannot fail for a missing
/// file the platform cannot write — it is **not** a way to run the gate `off`,
/// because the policy above is always `required` and the prompt still runs.
#[derive(Debug, Default)]
pub struct SilentAudit;

impl GateAudit for SilentAudit {
    fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
        Ok(())
    }
}

/// The limiter state of this process, shared by every call. `None` until the
/// first gated call; only a test build can clear it (see `testing::reset`).
static LIMITER: Mutex<Option<Arc<MemoryApprovalState>>> = Mutex::new(None);

/// On iOS one process owns the vault, so the in-memory store gives the same
/// window, cooldown and non-approval streak the CLI keeps in its state file;
/// the cross-process lock exists to arbitrate between CLI invocations, which do
/// not exist here.
fn limiter() -> Arc<dyn ApprovalStateStore> {
    let mut slot = LIMITER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let store = slot.get_or_insert_with(|| Arc::new(MemoryApprovalState::new()));
    let store: Arc<MemoryApprovalState> = Arc::clone(store);
    store
}

/// Re-reads the manifest's targets from the same store the release decrypts
/// from (design §5.6).
struct StoreSnapshot<'a> {
    store: &'a Store,
    identity: &'a Identity,
}

impl ManifestSource for StoreSnapshot<'_> {
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
        self.store.ciphertext(path, self.identity).ok().flatten()
    }

    fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn paths(&mut self) -> Vec<String> {
        // `ffi_read` binds one entry and is not a bulk operation.
        Vec::new()
    }
}

/// The effective gate of this vault for an FFI read.
///
/// `required`, always: design §7.5.5 step 7 shows a synced
/// `value_approval: off` as `off (ignored on this device)`, so an `off` in the
/// config cannot release a value here. Only `security.approval_fallback` is
/// honoured, and a config that does not parse is treated as absent (still
/// `required`).
fn effective_gate(vault: &std::path::Path) -> EffectiveGate {
    let fallback = Config::load_quiet(vault.join("config.yaml"))
        .ok()
        .and_then(|config| config.security)
        .and_then(|security| security.approval_fallback());
    let fallback = fallback.or(Some(ApprovalFallback::DevicePassword));
    EffectiveGate::resolve(
        Some(ValueApproval::Required),
        fallback,
        // `Other` is the platform that has no macOS/Linux default; the explicit
        // `Required` above is what decides, and `Other` keeps the resolver from
        // applying either platform's absent-key rule.
        GatePlatform::Other,
        SealCheck::Unavailable,
    )
}

fn open_store(dir: &str, identity: &Identity) -> Result<Store, FfiError> {
    symvault_sync::data_safety::install();
    Store::open_lenient(dir, identity).map_err(|error| {
        FfiError::new(
            FfiErrorCode::VaultUnavailable,
            format!("the vault could not be opened: {error}"),
        )
    })
}

fn identity_of(text: &str) -> Result<Identity, FfiError> {
    validate_identity(text).map_err(|reason| {
        FfiError::new(
            FfiErrorCode::InvalidIdentity,
            format!("invalid identity: {reason}"),
        )
    })
}

// ---------------------------------------------------------------------------
// F22 — ungated metadata
// ---------------------------------------------------------------------------

/// F22 `symvault_entry_metadata_json`: the value-free projection of one entry.
///
/// `{"path","version","field_count","fields":[{"name","kind","revealable"}]}` —
/// no value, no length, no digest (design §5.10, D10). `version` is the
/// ciphertext version token F23 takes as `expectVersion`.
///
/// # Errors
///
/// An [`FfiError`] naming the refusal; a caller sees the same document F23 uses.
pub fn entry_metadata_json(
    vault_dir: &str,
    entry_path: &str,
    identity_text: &str,
) -> Result<String, FfiError> {
    crate::preflight::check(vault_dir, "entry_metadata_json")
        .map_err(|reason| FfiError::new(FfiErrorCode::VaultUnavailable, reason))?;
    let identity = identity_of(identity_text)?;
    let store = open_store(vault_dir, &identity)?;
    // One read, not two: the token and the field view are taken from the same
    // ciphertext snapshot (design §6.8, T-A20). Reading the bytes for the token
    // and asking `metadata` for the names would let a writer between those calls
    // produce a token that describes old bytes with names from new ones.
    let (version, metadata) = store
        .metadata_snapshot(entry_path, &identity)
        .map_err(|error| match error {
            symvault_store::StoreError::EntryNotFound(_) => {
                FfiError::new(FfiErrorCode::EntryChanged, "the entry is not in this vault")
            }
            other => FfiError::new(
                FfiErrorCode::VaultUnavailable,
                format!("the entry metadata could not be read: {other}"),
            ),
        })?;
    let mut document = Map::new();
    document.insert("path".to_owned(), Value::String(metadata.path().to_owned()));
    document.insert("version".to_owned(), Value::String(version.as_hex()));
    document.insert(
        "field_count".to_owned(),
        Value::from(u64::try_from(metadata.field_count()).unwrap_or(u64::MAX)),
    );
    let fields: Vec<Value> = metadata
        .fields()
        .iter()
        .map(|field| {
            json!({
                "name": field.name(),
                "kind": field.kind().as_str(),
                "revealable": field.revealable(),
            })
        })
        .collect();
    document.insert("fields".to_owned(), Value::Array(fields));
    Ok(Value::Object(document).to_string())
}

// ---------------------------------------------------------------------------
// F23 — one approved value
// ---------------------------------------------------------------------------

/// The approval label of a method, as the F23 document carries it.
fn approval_label(method: ApprovalMethod) -> Result<&'static str, FfiError> {
    match method {
        // The biometric policy of §7.5.2.
        ApprovalMethod::TouchId => Ok("biometry"),
        // The weaker `deviceOwnerAuthentication` result, labelled as such.
        ApprovalMethod::DevicePassword => Ok("device_password"),
        ApprovalMethod::PassphraseTty | ApprovalMethod::None => Err(FfiError::new(
            FfiErrorCode::Internal,
            "the iOS gate released a value without a presence evaluation",
        )),
    }
}

/// The wall clock F23 generates a TOTP code from (Unix seconds).
fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// One generated TOTP code from a released field value.
///
/// The seed exists only inside this function: it is copied into a
/// [`Zeroizing`] buffer, the code is generated, and the seed is dropped. Neither
/// the seed nor the stored object is returned, and the code is the only value
/// the caller ever sees (design §7.5.2, §6.1: one approval per generated code).
fn totp_code(value: &Value, now_unix: i64) -> Result<Zeroizing<String>, FfiError> {
    let structure = TotpStructure::from_value(value).ok_or_else(|| {
        FfiError::new(
            FfiErrorCode::FieldNotRevealable,
            "the TOTP field holds no seed, so no code can be generated",
        )
    })?;
    let seed = Zeroizing::new(
        value
            .get("secret")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    );
    symvault_core::totp::generate_totp_at(
        seed.as_str(),
        &structure.algorithm,
        i32::try_from(structure.digits).unwrap_or(6),
        i32::try_from(structure.period).unwrap_or(30),
        now_unix,
    )
    .map(|code| Zeroizing::new(code.code))
    .map_err(|error| {
        FfiError::new(
            FfiErrorCode::FieldNotRevealable,
            format!("the TOTP field cannot produce a code: {error}"),
        )
    })
}

/// How long a read may take and as of when it reads the clock.
///
/// Kept apart from the five arguments that name the value so that the C export
/// still maps one-to-one onto `(vaultDir, entryPath, field, expectVersion,
/// identity)` while each Rust read keeps one signature under clippy's argument
/// ceiling.
#[derive(Debug, Clone, Copy)]
pub struct ReadOptions {
    /// The deadline of the whole call, presence evaluation included.
    pub timeout: Duration,
    /// The wall clock a generated TOTP code is derived from.
    pub now_unix: i64,
}

impl ReadOptions {
    /// A read that starts now and must finish within `timeout`.
    #[must_use]
    pub fn now(timeout: Duration) -> Self {
        Self {
            timeout,
            now_unix: unix_seconds(),
        }
    }

    /// A read with an explicit clock: only the TOTP regression vectors use this
    /// (RFC 6238's published times), and nothing in the ABI can reach it.
    #[must_use]
    pub const fn at(timeout: Duration, now_unix: i64) -> Self {
        Self { timeout, now_unix }
    }
}

/// F23 `symvault_read_value_json`: one scalar, one prompt, one call.
///
/// `{"path","field","version","value","approval"}` on success, where `value` is
/// the scalar itself or — for a `totp` field — one generated code;
/// `{"code","reason"}` on every refusal, with no value key.
///
/// # Errors
///
/// An [`FfiError`] whose code is the stable reason the call released nothing.
pub fn read_value_json(
    vault_dir: &str,
    entry_path: &str,
    field_name: &str,
    expect_version: &str,
    identity_text: &str,
    timeout: Duration,
) -> Result<Zeroizing<String>, FfiError> {
    let process_host = host();
    read_value_json_with(
        process_host.as_ref(),
        vault_dir,
        entry_path,
        field_name,
        expect_version,
        identity_text,
        timeout,
    )
}

/// [`read_value_json`] against an explicit host and deadline.
///
/// The C export always passes the process host and [`FFI_APPROVAL_TIMEOUT`];
/// this signature is what the tests use to pin a host and a short deadline
/// without a test-only branch in the release path.
///
/// # Errors
///
/// Those of [`read_value_json`].
pub fn read_value_json_with(
    host: &dyn ExecutionHost,
    vault_dir: &str,
    entry_path: &str,
    field_name: &str,
    expect_version: &str,
    identity_text: &str,
    timeout: Duration,
) -> Result<Zeroizing<String>, FfiError> {
    read_value_json_at(
        host,
        vault_dir,
        entry_path,
        field_name,
        expect_version,
        identity_text,
        ReadOptions::now(timeout),
    )
}

/// [`read_value_json_with`] with an explicit deadline and wall clock.
///
/// The clock is a parameter only so a TOTP regression test can pin the RFC 6238
/// vector; the release path reads [`unix_seconds`] and nothing in the ABI lets a
/// host move the time.
///
/// # Errors
///
/// Those of [`read_value_json`].
#[allow(
    clippy::disallowed_methods,
    reason = "F23 unwraps the scalar only after its approved typed release"
)]
pub fn read_value_json_at(
    host: &dyn ExecutionHost,
    vault_dir: &str,
    entry_path: &str,
    field_name: &str,
    expect_version: &str,
    identity_text: &str,
    options: ReadOptions,
) -> Result<Zeroizing<String>, FfiError> {
    crate::preflight::check(vault_dir, "read_value_json")
        .map_err(|reason| FfiError::new(FfiErrorCode::VaultUnavailable, reason))?;
    let ReadOptions { timeout, now_unix } = options;
    // (0) The system background observer is installed before this call reads
    // any application state or generation (design §7.5.2a): a transition that
    // happens after the first state read must find an observer that invalidates
    // the in-flight context.
    host.ensure_background_observer();
    // (1) Thread: a main-thread call would block the run loop for the whole
    // sheet, so it is refused before anything is read (design §7.5.2a).
    if host.on_main_thread() {
        return Err(FfiError::new(
            FfiErrorCode::InvalidThread,
            "the value read must run off the main thread",
        ));
    }
    // (2) Application state: never read towards a backgrounded app.
    if !host.application_active() {
        return Err(FfiError::new(
            FfiErrorCode::ApprovalUnavailable,
            "the application is not in the foreground",
        ));
    }
    if field_name.is_empty() {
        return Err(FfiError::new(
            FfiErrorCode::FieldNotFound,
            "the requested field does not exist",
        ));
    }

    let identity = identity_of(identity_text)?;
    let token = VersionToken::parse(expect_version).map_err(FfiError::from_gate)?;
    let store = open_store(vault_dir, &identity)?;
    // (3) Hash the ciphertext and compare `expectVersion` before any approval.
    let ciphertext = store
        .ciphertext(entry_path, &identity)
        .map_err(|error| {
            FfiError::new(
                FfiErrorCode::VaultUnavailable,
                format!("the entry could not be read: {error}"),
            )
        })?
        .ok_or_else(|| {
            FfiError::new(FfiErrorCode::EntryChanged, "the entry is not in this vault")
        })?;
    if VersionToken::from_ciphertext(&ciphertext) != token {
        return Err(FfiError::new(
            FfiErrorCode::EntryChanged,
            "entry changed while approval was pending",
        ));
    }

    let mut manifest = Manifest::new(GateOperation::FfiRead);
    manifest.expect_bytes(entry_path, &ciphertext);
    // The field name is part of what the approval binds: one approval can only
    // ever release the field the sheet named.
    manifest.bind_statement("field", field_name.as_bytes());
    let requester = Requester::HostApplication {
        name: HOST_APPLICATION.to_owned(),
    };
    let gate = ValueGate::new(
        effective_gate(std::path::Path::new(vault_dir)),
        host.approver(),
        audit_sink(),
        limiter(),
    )
    .with_timeout(timeout);

    // (4) Single flight: a second call — another thread, the same thread, or a
    // reentrant call after a UI callback — is refused and never queues.
    let _single_flight = InFlight::acquire()?;
    let generation = host.background_generation();
    let mut source = StoreSnapshot {
        store: &store,
        identity: &identity,
    };
    let call = gate
        .require(
            GateRequest::new(GateOperation::FfiRead, &manifest, &requester, &mut source)
                .path(entry_path)
                .field(field_name),
        )
        .map_err(|error| refusal(error, host, generation))?;

    // (5) A grant that raced a background transition is dropped: the app would
    // otherwise render a value into an app-switcher snapshot.
    if !host.application_active() || host.background_generation() != generation {
        return Err(FfiError::new(FfiErrorCode::ApprovalDenied, "backgrounded"));
    }

    // (6) The `released` row, then the decrypt of exactly the approved bytes.
    gate.release(&call).map_err(FfiError::from_gate)?;
    let entry = store
        .release(&call, entry_path, &identity)
        .map_err(|error| {
            let code = match error {
                symvault_store::StoreError::ApprovedEntryChanged(_) => FfiErrorCode::EntryChanged,
                _ => FfiErrorCode::VaultUnavailable,
            };
            FfiError::new(
                code,
                format!("the approved entry could not be read: {error}"),
            )
        })?;
    let secret = entry.data.get(field_name).ok_or_else(|| {
        FfiError::new(
            FfiErrorCode::FieldNotFound,
            "the requested field does not exist",
        )
    })?;
    let value = secret.expose_secret();
    let kind = metadata::field_kind(
        value,
        entry.secret_metadata.attachments.contains_key(field_name),
    );
    // The field policy of design §6.2, on the decrypted snapshot. A TOTP field
    // is released as one generated code — never the stored seed or object
    // (design §7.5.2: "a TOTP field is read as a code and prompts per code");
    // an attachment or an object has nothing a scalar release could return.
    let released = if kind == FieldKind::Totp {
        field::check(Some(kind), FieldAccess::TotpCode).map_err(FfiError::from_gate)?;
        totp_code(value, now_unix)?
    } else {
        field::check(Some(kind), FieldAccess::RevealScalar).map_err(FfiError::from_gate)?;
        let scalar = value.as_str().ok_or_else(|| {
            FfiError::new(
                FfiErrorCode::FieldNotScalar,
                "the requested field is not a scalar",
            )
        })?;
        Zeroizing::new(scalar.to_owned())
    };

    let mut document = Map::new();
    document.insert("path".to_owned(), Value::String(entry_path.to_owned()));
    document.insert("field".to_owned(), Value::String(field_name.to_owned()));
    document.insert("version".to_owned(), Value::String(token.as_hex()));
    document.insert("value".to_owned(), Value::String(released.to_string()));
    document.insert(
        "approval".to_owned(),
        Value::String(approval_label(call.method())?.to_owned()),
    );
    // The document is a secret: the ABI copies it into the caller's `SvBuf`,
    // which zeroizes on free, and this buffer is zeroized on drop.
    Ok(Zeroizing::new(Value::Object(document).to_string()))
}

/// A refusal, labelled `backgrounded` when the app left the foreground while
/// the sheet was open (design §7.5.2a: `approval_denied`, `reason:
/// backgrounded`).
fn refusal(error: GateError, host: &dyn ExecutionHost, generation: u64) -> FfiError {
    let backgrounded = !host.application_active() || host.background_generation() != generation;
    match (backgrounded, error) {
        (true, GateError::ApprovalDenied)
        | (true, GateError::ApprovalTimeout)
        | (true, GateError::ApprovalUnavailable) => {
            FfiError::new(FfiErrorCode::from_gate(error), "backgrounded")
        }
        _ => FfiError::from_gate(error),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{FfiError, FfiErrorCode};

    #[test]
    fn a_sealed_off_config_still_resolves_to_required_in_the_ffi() {
        let dir = tempfile::tempdir().expect("vault");
        let vault = dir.path();
        let key =
            symvault_core::gate::GateMacKey::new(b"ffi-gate-key-material".to_vec()).expect("key");
        let state = symvault_core::gate::GateState {
            vault_id: symvault_core::gate::vault_id(vault),
            value_approval: Some(symvault_core::config::ValueApproval::Off),
            approval_fallback: None,
            counter: 3,
        };
        let mac = symvault_core::gate::ApprovedGateState::for_cutover(
            state,
            &key,
            symvault_core::gate::issue_cutover_capability(),
        )
        .seal()
        .to_owned();
        std::fs::write(
            vault.join("config.yaml"),
            format!(
                "security:\n  value_approval: off\n  gate:\n    counter: 3\n    mac: \"{mac}\"\n"
            ),
        )
        .expect("config");
        // Design §7.5.5 step 7: even a valid off seal is ignored by the FFI;
        // there is no `SealCheck::Unavailable` passthrough here (I2).
        let gate = super::effective_gate(vault);
        assert_eq!(gate.state(), symvault_core::gate::ValueGateState::Required);
    }

    #[test]
    fn every_code_has_a_distinct_snake_case_name() {
        let codes = [
            FfiErrorCode::InvalidThread,
            FfiErrorCode::ApprovalUnavailable,
            FfiErrorCode::ApprovalBusy,
            FfiErrorCode::ApprovalDenied,
            FfiErrorCode::ApprovalTimeout,
            FfiErrorCode::PolicyDenied,
            FfiErrorCode::EntryChanged,
            FfiErrorCode::FieldNotFound,
            FfiErrorCode::FieldNotScalar,
            FfiErrorCode::FieldNotRevealable,
            FfiErrorCode::InvalidVersion,
            FfiErrorCode::InvalidIdentity,
            FfiErrorCode::InvalidManifest,
            FfiErrorCode::AuditUnavailable,
            FfiErrorCode::VaultUnavailable,
            FfiErrorCode::Internal,
        ];
        let mut seen = Vec::new();
        for code in codes {
            let text = code.as_str();
            assert!(
                text.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{text}"
            );
            assert!(!seen.contains(&text), "duplicate {text}");
            seen.push(text);
        }
    }

    #[test]
    fn an_error_document_never_carries_a_value_key() {
        let error = FfiError::new(FfiErrorCode::ApprovalDenied, "the approval was denied");
        let document: serde_json::Value =
            serde_json::from_str(&error.to_json()).expect("error JSON");
        assert_eq!(document["code"], "approval_denied");
        assert_eq!(document["reason"], "the approval was denied");
        assert!(document.get("value").is_none());
        assert!(document.get("fields").is_none());
    }
}
