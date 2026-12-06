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

use std::sync::{Arc, Mutex, PoisonError};

use symvault_crypto::Identity;

use crate::call::ToolCallResult;

/// The tool result of a call that needs the identity while no helper session is
/// active (issue #1649): the call did nothing, nothing was read, and no prompt
/// was shown.
pub const LOCKED_TOOL_TEXT: &str = "vault locked: no active helper session; run 'symvault unlock' to approve the unlock with Touch ID, then retry";

/// Marks an internal failure that must surface as [`LOCKED_TOOL_TEXT`] instead
/// of a JSON-RPC error. The control byte never appears in a vault file or an
/// ordinary message, so a stored value can never impersonate a locked answer;
/// the mapped text is always the canonical [`LOCKED_TOOL_TEXT`].
const LOCKED_MARKER: &str = "\u{1}mcp-locked:";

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
    fn into_message(self) -> String {
        match self {
            Self::Locked => format!("{LOCKED_MARKER}{LOCKED_TOOL_TEXT}"),
            Self::Unavailable(message) => message,
        }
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
pub(crate) struct PerCallIdentity {
    source: Arc<dyn IdentitySource>,
    state: Mutex<CallIdentity>,
}

enum CallIdentity {
    /// No call in flight, or one that has not needed the identity yet.
    Idle,
    /// The identity installed for the call in flight.
    Ready(Arc<Identity>),
    /// The call's one ask failed. A second store operation of the same call
    /// repeats the failure instead of asking the helper again.
    Failed(String),
}

impl IdentitySlot {
    pub(crate) fn held(identity: Identity) -> Self {
        Self::Held(Arc::new(identity))
    }

    pub(crate) fn per_call(source: Arc<dyn IdentitySource>) -> Self {
        Self::PerCall(PerCallIdentity {
            source,
            state: Mutex::new(CallIdentity::Idle),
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

    /// Marks one tool call. When the returned guard drops, the identity the
    /// call used is dropped with it, so nothing survives between calls. A held
    /// identity is unaffected.
    pub(crate) fn scope(&self) -> IdentityScope<'_> {
        IdentityScope { slot: self }
    }
}

impl PerCallIdentity {
    fn current(&self) -> Result<Arc<Identity>, String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match &*state {
            CallIdentity::Ready(identity) => Ok(Arc::clone(identity)),
            CallIdentity::Failed(message) => Err(message.clone()),
            CallIdentity::Idle => match self.source.identity().map_err(IdentityError::into_message)
            {
                Ok(identity) => {
                    let identity = Arc::new(identity);
                    *state = CallIdentity::Ready(Arc::clone(&identity));
                    Ok(identity)
                }
                Err(message) => {
                    *state = CallIdentity::Failed(message.clone());
                    Err(message)
                }
            },
        }
    }

    fn end_call(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *state = CallIdentity::Idle;
    }
}

/// Drops the identity of a finished tool call.
pub(crate) struct IdentityScope<'a> {
    slot: &'a IdentitySlot,
}

impl Drop for IdentityScope<'_> {
    fn drop(&mut self) {
        if let IdentitySlot::PerCall(per_call) = self.slot {
            per_call.end_call();
        }
    }
}

/// Maps a locked internal failure to the tool result an agent sees (#1649).
///
/// A handler may wrap the identity failure with its own context (`get entry:
/// …`), so the marker is searched anywhere; the answer is always the canonical
/// [`LOCKED_TOOL_TEXT`], never the wrapped text.
pub(crate) fn locked_tool_result(error: &str) -> Option<ToolCallResult> {
    error
        .contains(LOCKED_MARKER)
        .then(|| ToolCallResult::error(LOCKED_TOOL_TEXT.to_owned()))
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
    fn only_the_locked_marker_becomes_a_tool_result() {
        let locked = IdentityError::Locked.into_message();
        let result = locked_tool_result(&locked).expect("locked maps to a tool result");
        assert!(result.is_error);
        assert_eq!(result.text, LOCKED_TOOL_TEXT);
        // A handler wraps the failure with its own context; the answer stays
        // canonical.
        let wrapped = locked_tool_result(&format!("get entry: {locked}"))
            .expect("a wrapped locked failure still maps");
        assert_eq!(wrapped.text, LOCKED_TOOL_TEXT);
        assert!(
            locked_tool_result("read error: permission denied").is_none(),
            "an ordinary failure stays a JSON-RPC error"
        );
    }
}
