//! Scripted doubles for the platform seams (design §10.1 rows S3/S4).
//!
//! Compiled only with the `approver-test-double` feature. The feature exists so
//! the answer to "did this release path prompt?" can be tested by *removing* the
//! real backend from the build, not by a runtime switch: design §8.2 items 1–3
//! require a release build with this feature to fail to compile (the
//! `compile_error!` is added by slice S4, which is also the first slice that
//! consumes these doubles) and require the marker string
//! `approver-test-double-marker` to be absent from shipped binaries.
//!
//! Nothing here is a bypass of the gate: the doubles implement the same traits
//! the real backends implement, and only a caller that was given one can use it.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use symvault_core::gate::{ApprovalAvailability, ApprovalMethod};
use symvault_core::platform::PlatformError;

use crate::concealed_clipboard::{PasteboardBackend, SystemPasteboard};
use crate::presence::{
    ApprovalFailure, ApprovalGrant, ApprovalPolicy, ApprovalRefusal, ApprovalRequest,
    BackendFailure, PresenceApprover, PresenceBackend, Refusal, SystemPresenceApprover,
};
use crate::requester::{CodeIdentityBackend, RequesterIdentity};

/// The string the release probes grep for (design §8.2 item 2).
pub const MARKER: &str = "approver-test-double-marker";

/// An approver with a scripted answer and a call counter.
///
/// Each `approve` call pops the next scripted reply; an empty script answers
/// [`Refusal::Unavailable`], so a test that forgot to script the call fails
/// closed instead of accidentally approving.
pub struct ScriptedApprover {
    availability: ApprovalAvailability,
    replies: Mutex<VecDeque<Result<ApprovalGrant, ApprovalRefusal>>>,
    calls: AtomicUsize,
}

impl ScriptedApprover {
    /// An approver that reports `availability` and answers `replies` in order.
    #[must_use]
    pub fn new(
        availability: ApprovalAvailability,
        replies: Vec<Result<ApprovalGrant, ApprovalRefusal>>,
    ) -> Self {
        Self {
            availability,
            replies: Mutex::new(replies.into()),
            calls: AtomicUsize::new(0),
        }
    }

    /// An approver that grants `method` on every call.
    #[must_use]
    pub fn granting(method: ApprovalMethod) -> Self {
        Self::new(
            ApprovalAvailability::from(method),
            vec![Ok(ApprovalGrant { method })],
        )
    }

    /// An approver that refuses every call with `refusal`.
    #[must_use]
    pub fn refusing(refusal: Refusal, method: ApprovalMethod) -> Self {
        Self::new(
            ApprovalAvailability::from(method),
            vec![Err(ApprovalRefusal {
                refusal,
                method,
                failure: Some(ApprovalFailure::new(0)),
            })],
        )
    }

    /// How many prompts were requested.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl PresenceApprover for ScriptedApprover {
    fn availability(&self) -> ApprovalAvailability {
        self.availability
    }

    fn approve(&self, _: &ApprovalRequest<'_>) -> Result<ApprovalGrant, ApprovalRefusal> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.replies
            .lock()
            .expect("script lock")
            .pop_front()
            .unwrap_or(Err(ApprovalRefusal {
                refusal: Refusal::Unavailable,
                method: ApprovalMethod::None,
                failure: Some(ApprovalFailure::NOT_EVALUABLE),
            }))
    }
}

/// A [`PresenceBackend`] that records the policies it was asked to evaluate.
pub struct RecordingBackend {
    /// `canEvaluatePolicy:` answers for (biometrics, device owner).
    pub evaluable: (bool, bool),
    /// `evaluatePolicy:` answers, consumed in order.
    pub answers: Mutex<VecDeque<Result<(), BackendFailure>>>,
    /// Policies that reached `evaluatePolicy:`, in order.
    pub seen: Mutex<Vec<ApprovalPolicy>>,
}

impl RecordingBackend {
    /// Both policies evaluable, one approval scripted.
    #[must_use]
    pub fn approving() -> Self {
        Self {
            evaluable: (true, true),
            answers: Mutex::new(VecDeque::from(vec![Ok(())])),
            seen: Mutex::new(Vec::new()),
        }
    }
}

impl PresenceBackend for RecordingBackend {
    fn can_evaluate(&self, policy: ApprovalPolicy) -> bool {
        match policy {
            ApprovalPolicy::Biometrics => self.evaluable.0,
            ApprovalPolicy::DeviceOwnerAuthentication => self.evaluable.1,
        }
    }

    fn evaluate(&self, policy: ApprovalPolicy, _: &str, _: Duration) -> Result<(), BackendFailure> {
        self.seen.lock().expect("seen lock").push(policy);
        self.answers
            .lock()
            .expect("answers lock")
            .pop_front()
            .unwrap_or(Err(BackendFailure::Refused(ApprovalFailure::NOT_EVALUABLE)))
    }
}

/// A [`PresenceApprover`] over a [`RecordingBackend`], for tests that want the
/// real policy-order rules without a sheet.
#[must_use]
pub fn recording_approver(backend: RecordingBackend) -> SystemPresenceApprover<RecordingBackend> {
    SystemPresenceApprover::new(backend)
}

/// A code-identity backend with a fixed answer per pid.
#[derive(Default)]
pub struct ScriptedCodeIdentity {
    paths: Mutex<HashMap<i32, String>>,
    verified: Mutex<Vec<i32>>,
}

impl ScriptedCodeIdentity {
    /// A backend that knows `pid`'s path and whether it is the signed Desktop.
    #[must_use]
    pub fn new(pid: i32, path: &str, verified: bool) -> Self {
        let backend = Self::default();
        backend
            .paths
            .lock()
            .expect("paths lock")
            .insert(pid, path.to_owned());
        if verified {
            backend.verified.lock().expect("verified lock").push(pid);
        }
        backend
    }
}

impl CodeIdentityBackend for ScriptedCodeIdentity {
    fn executable_path(&self, pid: i32) -> Option<String> {
        self.paths.lock().expect("paths lock").get(&pid).cloned()
    }

    fn satisfies_requirement(&self, pid: i32, _: &str) -> bool {
        self.verified.lock().expect("verified lock").contains(&pid)
    }
}

/// A [`RequesterIdentity`] the doubles can hand out when a test wants the
/// unverified wording without a process.
#[must_use]
pub fn unverified(name: &str, pid: u32) -> RequesterIdentity {
    RequesterIdentity::Unverified {
        name: name.to_owned(),
        pid,
    }
}

/// An in-memory pasteboard with a real change counter and a write log.
#[derive(Default)]
pub struct MemoryPasteboard {
    state: Mutex<MemoryPasteboardState>,
}

#[derive(Default)]
struct MemoryPasteboardState {
    change_count: i64,
    contents: Option<String>,
    concealed: bool,
    owner: Option<String>,
    writes: Vec<String>,
}

impl MemoryPasteboard {
    /// A fresh, empty pasteboard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The current contents, if any.
    #[must_use]
    pub fn contents(&self) -> Option<String> {
        self.state.lock().expect("state lock").contents.clone()
    }

    /// Whether the last write carried the concealed marker.
    #[must_use]
    pub fn was_concealed(&self) -> bool {
        self.state.lock().expect("state lock").concealed
    }

    /// Everything written, in order.
    #[must_use]
    pub fn writes(&self) -> Vec<String> {
        self.state.lock().expect("state lock").writes.clone()
    }

    /// Simulates another application taking the pasteboard.
    pub fn foreign_write(&self, contents: &str) -> i64 {
        let mut state = self.state.lock().expect("state lock");
        state.change_count += 1;
        state.contents = Some(contents.to_owned());
        state.concealed = false;
        state.owner = None;
        state.change_count
    }

    /// The guarded clearer over this pasteboard (`SystemPasteboard<&MemoryPasteboard>`).
    #[must_use]
    pub fn pasteboard(&self) -> SystemPasteboard<&Self> {
        SystemPasteboard::new(self)
    }
}

impl PasteboardBackend for &MemoryPasteboard {
    fn write_concealed(
        &self,
        text: &str,
        copy_id: &str,
    ) -> Result<i64, crate::concealed_clipboard::PasteboardWriteFailure> {
        let mut state = self.state.lock().expect("state lock");
        state.change_count += 1;
        state.contents = Some(text.to_owned());
        state.concealed = true;
        state.owner = Some(copy_id.to_owned());
        state.writes.push(text.to_owned());
        Ok(state.change_count)
    }

    fn change_count(&self) -> Result<i64, PlatformError> {
        Ok(self.state.lock().expect("state lock").change_count)
    }

    fn clear(&self) -> Result<i64, PlatformError> {
        let mut state = self.state.lock().expect("state lock");
        state.change_count += 1;
        state.contents = None;
        state.concealed = false;
        state.owner = None;
        Ok(state.change_count)
    }

    fn copy_payload(
        &self,
    ) -> Result<Option<crate::concealed_clipboard::CopyPayload>, PlatformError> {
        let state = self.state.lock().expect("state lock");
        Ok(state
            .owner
            .as_ref()
            .zip(state.contents.as_ref())
            .filter(|_| state.concealed)
            .map(|(marker, text)| crate::concealed_clipboard::CopyPayload {
                marker: marker.clone(),
                text: zeroize::Zeroizing::new(text.clone()),
            }))
    }
}
