//! Issue #1649: where a store-backed MCP runtime takes the vault identity.
//!
//! A plain, pre-migration or agent vault hands the runtime one decrypted
//! identity for the lifetime of the process ([`VaultIdentity::Held`]) and keeps
//! the shipped behaviour byte for byte. A hardened main vault keeps **no**
//! identity in memory ([`VaultIdentity::PerCall`]): every tool call that needs
//! one asks the signed helper through an [`IdentitySource`], the answer serves
//! that call only, and it is dropped when the call returns (design r9 §4.2.2,
//! D8). An inactive helper session is a `locked` tool result that never prompts;
//! the same server answers again after the next `symvault unlock`, without a
//! restart.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, ThreadId};

use symvault_crypto::Identity;

use crate::call::ToolCallResult;

/// The tool result of a call that needs the identity while no helper session is
/// active (issue #1649): the call did nothing, nothing was read, and no prompt
/// was shown.
pub const LOCKED_TOOL_TEXT: &str = "vault locked: no active helper session; run 'symvault unlock' to approve the unlock with Touch ID, then retry";

/// Why an [`IdentitySource`] could not answer.
#[derive(Debug)]
pub enum IdentityError {
    /// No helper session is active: the call answers `locked` and does not
    /// prompt.
    Locked,
    /// Any other failure, already phrased as the tool-visible text.
    Unavailable(String),
}

impl IdentityError {
    fn into_failure(self) -> IdentityFailure {
        match self {
            Self::Locked => IdentityFailure::Locked,
            Self::Unavailable(message) => IdentityFailure::Unavailable(message),
        }
    }
}

/// The recorded failure of one tool call's single identity ask.
///
/// Issue #1649 review M4: the `locked` answer is keyed on this value for the
/// call in flight, never on the text a handler ends up carrying. A path or a
/// stored error string can therefore not impersonate a locked vault, however
/// it is spelled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IdentityFailure {
    /// No session is active. The call's answer is the canonical
    /// [`LOCKED_TOOL_TEXT`] and nothing prompts.
    Locked,
    /// Any other failure, already phrased as the tool-visible text.
    Unavailable(String),
}

impl IdentityFailure {
    fn message(&self) -> String {
        match self {
            Self::Locked => LOCKED_TOOL_TEXT.to_owned(),
            Self::Unavailable(message) => message.clone(),
        }
    }

    /// Whether this failure is an inactive session.
    pub(crate) fn is_locked(&self) -> bool {
        matches!(self, Self::Locked)
    }
}

/// Where one tool call's identity comes from.
///
/// The runtime asks at most once per call; an implementation must not cache
/// across calls, because the session it reads may end between two calls.
pub trait IdentitySource: Send + Sync {
    /// The identity of the call in flight.
    ///
    /// # Errors
    /// [`IdentityError::Locked`] when no session is active,
    /// [`IdentityError::Unavailable`] for any other failure.
    fn identity(&self) -> Result<Identity, IdentityError>;
}

/// How a runtime is given its vault identity.
pub enum VaultIdentity {
    /// One identity for the lifetime of the runtime: plain, pre-migration and
    /// agent vaults.
    Held(Identity),
    /// No identity between calls: a hardened main vault asks the helper once
    /// per tool call.
    PerCall(Arc<dyn IdentitySource>),
}

impl VaultIdentity {
    /// The held identity, or `None` when the runtime keeps none.
    #[must_use]
    pub fn held(&self) -> Option<&Identity> {
        match self {
            Self::Held(identity) => Some(identity),
            Self::PerCall(_) => None,
        }
    }
}

/// The identity a store adapter's operations use.
pub(crate) enum IdentitySlot {
    /// One identity for the whole runtime, shared without copying the key.
    Held(Arc<Identity>),
    /// A per-call identity that is fetched on first use and dropped with the
    /// call.
    PerCall(PerCallIdentity),
}

/// The per-call side of [`IdentitySlot`].
///
/// Issue #1649 review m3: the state is keyed by the thread that entered the
/// tool call, not shared by the whole runtime. Concurrent calls of one agent
/// (two HTTP sessions over the same runtime) therefore never drop each other's
/// identity when they return.
pub(crate) struct PerCallIdentity {
    source: Arc<dyn IdentitySource>,
    state: Mutex<HashMap<ThreadId, CallIdentity>>,
}

enum CallIdentity {
    /// The identity installed for the call in flight.
    Ready(Arc<Identity>),
    /// The call's one ask failed. A second store operation of the same call
    /// repeats the failure instead of asking the helper again.
    Failed(IdentityFailure),
}

impl IdentitySlot {
    pub(crate) fn held(identity: Identity) -> Self {
        Self::Held(Arc::new(identity))
    }

    pub(crate) fn per_call(source: Arc<dyn IdentitySource>) -> Self {
        Self::PerCall(PerCallIdentity {
            source,
            state: Mutex::new(HashMap::new()),
        })
    }

    /// The identity of the store operation in flight.
    ///
    /// # Errors
    /// The locked or unavailable text when a per-call source cannot answer.
    pub(crate) fn current(&self) -> Result<Arc<Identity>, String> {
        match self {
            Self::Held(identity) => Ok(Arc::clone(identity)),
            Self::PerCall(per_call) => per_call.current(),
        }
    }

    /// The failure the call in flight recorded, if its one ask failed. A held
    /// identity never records one.
    pub(crate) fn recorded_failure(&self) -> Option<IdentityFailure> {
        match self {
            Self::Held(_) => None,
            Self::PerCall(per_call) => per_call.recorded_failure(),
        }
    }

    /// Marks one tool call. When the returned guard drops, the identity the
    /// call used is dropped with it, so nothing survives between calls. A held
    /// identity is unaffected.
    pub(crate) fn scope(&self) -> IdentityScope<'_> {
        IdentityScope {
            slot: self,
            thread: thread::current().id(),
        }
    }
}

impl PerCallIdentity {
    fn current(&self) -> Result<Arc<Identity>, String> {
        let thread = thread::current().id();
        if let Some(recorded) = self.lookup(thread) {
            return recorded;
        }
        // The call's one ask, with the state lock released: a slow helper
        // answer must not serialize a concurrent call's lookup.
        match self.source.identity().map_err(IdentityError::into_failure) {
            Ok(identity) => {
                let identity = Arc::new(identity);
                self.record(thread, CallIdentity::Ready(Arc::clone(&identity)));
                Ok(identity)
            }
            Err(failure) => {
                let message = failure.message();
                self.record(thread, CallIdentity::Failed(failure));
                Err(message)
            }
        }
    }

    fn lookup(&self, thread: ThreadId) -> Option<Result<Arc<Identity>, String>> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.get(&thread) {
            Some(CallIdentity::Ready(identity)) => Some(Ok(Arc::clone(identity))),
            Some(CallIdentity::Failed(failure)) => Some(Err(failure.message())),
            None => None,
        }
    }

    fn record(&self, thread: ThreadId, identity: CallIdentity) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.insert(thread, identity);
    }

    fn recorded_failure(&self) -> Option<IdentityFailure> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.get(&thread::current().id()) {
            Some(CallIdentity::Failed(failure)) => Some(failure.clone()),
            Some(CallIdentity::Ready(_)) | None => None,
        }
    }

    fn end_call(&self, thread: ThreadId) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.remove(&thread);
    }
}

/// Drops the identity of a finished tool call.
pub(crate) struct IdentityScope<'a> {
    slot: &'a IdentitySlot,
    /// The call the scope was opened for: its state alone is dropped, so a
    /// concurrent call's identity survives this guard.
    thread: ThreadId,
}

impl Drop for IdentityScope<'_> {
    fn drop(&mut self) {
        if let IdentitySlot::PerCall(per_call) = self.slot {
            per_call.end_call(self.thread);
        }
    }
}

/// The tool result of a call whose identity ask found no active session
/// (#1649). The answer is always the canonical [`LOCKED_TOOL_TEXT`]; nothing
/// re-reads handler text to decide that, so no path or stored error can
/// impersonate it (review M4).
pub(crate) fn locked_tool_result() -> ToolCallResult {
    ToolCallResult::error(LOCKED_TOOL_TEXT.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use zeroize::Zeroizing;

    /// A helper session stand-in that answers the vault identity and counts
    /// every ask, so a test can prove one ask per call and none between calls.
    struct CountingSource {
        identity: Zeroizing<Vec<u8>>,
        locked: bool,
        asks: AtomicUsize,
    }

    impl CountingSource {
        fn answering(identity: Zeroizing<Vec<u8>>) -> Arc<Self> {
            Arc::new(Self {
                identity,
                locked: false,
                asks: AtomicUsize::new(0),
            })
        }

        fn locked() -> Arc<Self> {
            Arc::new(Self {
                identity: Zeroizing::new(Vec::new()),
                locked: true,
                asks: AtomicUsize::new(0),
            })
        }

        fn asks(&self) -> usize {
            self.asks.load(Ordering::SeqCst)
        }
    }

    impl IdentitySource for CountingSource {
        fn identity(&self) -> Result<Identity, IdentityError> {
            self.asks.fetch_add(1, Ordering::SeqCst);
            if self.locked {
                return Err(IdentityError::Locked);
            }
            let text = std::str::from_utf8(&self.identity).expect("fixture identity");
            symvault_crypto::parse_identity(text)
                .map_err(|error| IdentityError::Unavailable(error.to_string()))
        }
    }

    /// A vault with one entry, opened the way the shipped adapter opens one.
    fn vault_with_entry() -> (tempfile::TempDir, Zeroizing<Vec<u8>>) {
        let dir = tempfile::tempdir().expect("temporary vault directory");
        std::fs::create_dir(dir.path().join("entries")).expect("entries directory");
        std::fs::write(
            dir.path().join("config.yaml"),
            b"vault:\n  format_version: 2\n",
        )
        .expect("vault config");
        std::fs::write(dir.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        let text = Zeroizing::new(
            symvault_crypto::identity_string(&identity)
                .as_bytes()
                .to_vec(),
        );
        symvault_store::Store::open(
            symvault_store::data_safety::test_support_pre_marked(dir.path()),
            &identity,
        )
        .expect("open fixture vault")
        .write_new_entry(
            "github",
            &symvault_store::Entry {
                path: "github".into(),
                data: symvault_store::EntryData::from([(
                    "password".into(),
                    serde_json::json!("synthetic-value"),
                )]),
                ..symvault_store::Entry::default()
            },
            &identity,
        )
        .expect("write fixture entry");
        (dir, text)
    }

    fn adapter(dir: &std::path::Path, source: Arc<CountingSource>) -> crate::StoreReadOnlyAdapter {
        crate::StoreReadOnlyAdapter::open_per_call(dir, source).expect("open per-call adapter")
    }

    /// Issue #1649 point 1: the helper is asked once per tool call, and the
    /// identity is dropped when the call returns — the next call asks again.
    #[test]
    fn a_per_call_adapter_asks_once_per_call_and_keeps_nothing_between_calls() {
        let (dir, identity) = vault_with_entry();
        let source = CountingSource::answering(identity);
        let adapter = adapter(dir.path(), Arc::clone(&source));

        {
            let _scope = adapter.identity_scope();
            let first = adapter
                .current_identity()
                .expect("the first store operation of the call");
            let second = adapter
                .current_identity()
                .expect("a second store operation of the same call");
            assert_eq!(source.asks(), 1, "one ask per tool call");
            assert!(
                Arc::ptr_eq(&first, &second),
                "the call reuses the identity it asked for"
            );
        }
        // The call returned: nothing is kept.
        assert_eq!(source.asks(), 1);
        {
            let _scope = adapter.identity_scope();
            adapter.current_identity().expect("the next call");
            assert_eq!(source.asks(), 2, "the next call asks again, never cached");
        }
    }

    /// Issue #1649 point 1: an inactive session is `locked`, is never asked
    /// twice within one call, and does not prompt.
    #[test]
    fn a_locked_session_answers_locked_once_per_call() {
        let (dir, _identity) = vault_with_entry();
        let source = CountingSource::locked();
        let adapter = adapter(dir.path(), Arc::clone(&source));

        let _scope = adapter.identity_scope();
        let first = adapter.current_identity().expect_err("locked");
        let second = adapter.current_identity().expect_err("locked again");
        assert_eq!(source.asks(), 1, "one ask, then the same answer");
        assert_eq!(first, second);
        assert!(first.contains("vault locked"), "{first}");
        assert!(
            !first.contains("interaction") && !first.contains("prompt"),
            "the answer must not ask for presence: {first}"
        );
    }

    #[test]
    fn a_held_identity_is_never_asked_for_and_shared_without_copying() {
        let (_dir, _identity) = vault_with_entry();
        let identity = symvault_crypto::generate_identity();
        let slot = IdentitySlot::held(identity);
        let first = slot.current().expect("held identity");
        let second = slot.current().expect("held identity");
        assert!(Arc::ptr_eq(&first, &second));
        drop(slot.scope());
        assert!(
            slot.current().is_ok(),
            "a held identity survives the call scope"
        );
    }

    #[test]
    fn only_the_recorded_locked_flag_becomes_a_tool_result() {
        let locked = IdentityError::Locked.into_failure();
        assert!(locked.is_locked());
        assert_eq!(
            locked.message(),
            super::LOCKED_TOOL_TEXT,
            "the locked text carries no marker of its own"
        );
        let result = locked_tool_result();
        assert!(result.is_error);
        assert_eq!(result.text, LOCKED_TOOL_TEXT);
        // An ordinary failure is not a locked answer, and neither is text that
        // merely spells the old internal marker: the mapping reads the recorded
        // failure of the call, never a string.
        let unavailable = IdentityError::Unavailable("helper: io error".into()).into_failure();
        assert!(!unavailable.is_locked());
        assert_eq!(
            unavailable.message(),
            "helper: io error",
            "an unavailable failure keeps its own text"
        );
    }

    /// Issue #1649 review m3: two concurrent calls of one adapter each own
    /// their identity, so one call's end cannot clear the other's.
    #[test]
    fn a_finished_call_does_not_clear_a_concurrent_call_s_identity() {
        let (dir, identity) = vault_with_entry();
        let source = CountingSource::answering(identity);
        let adapter = Arc::new(adapter(dir.path(), Arc::clone(&source)));

        let (a_ready_tx, a_ready_rx) = std::sync::mpsc::channel();
        let (b_done_tx, b_done_rx) = std::sync::mpsc::channel();
        let first = {
            let adapter = Arc::clone(&adapter);
            std::thread::spawn(move || {
                let _scope = adapter.identity_scope();
                let first = adapter.current_identity().expect("the first call");
                a_ready_tx.send(()).expect("signal the second call");
                b_done_rx.recv().expect("wait for the second call");
                // The second call has ended and dropped its own scope.
                let again = adapter
                    .current_identity()
                    .expect("the first call still holds its identity");
                (first, again)
            })
        };
        a_ready_rx.recv().expect("the first call is ready");
        {
            let _scope = adapter.identity_scope();
            adapter
                .current_identity()
                .expect("the second call asks for its own identity");
        }
        b_done_tx.send(()).expect("signal the first call");
        let (first, again) = first.join().expect("join the first call");
        assert!(
            Arc::ptr_eq(&first, &again),
            "the first call reuses the identity it asked for"
        );
        assert_eq!(source.asks(), 2, "one ask per call, no cache across calls");
    }
}
