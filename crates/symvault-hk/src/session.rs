//! The 8-hour in-memory presence session (design §4.2.2, D8).
//!
//! There is no idle timeout and no extension. Only `begin_unlock` creates a
//! session; every lock event destroys all sessions and writes no state.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use zeroize::Zeroizing;

use crate::error::{Code, HkError, HkResult};

/// Fixed session maximum: start + 8 hours.
pub const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);
/// `status` always reports `idle_lock: none` (D8).
pub const IDLE_LOCK: &str = "none";

/// Injectable clock so expiry and no-idle behaviour are deterministic in tests.
pub trait Clock: Send + Sync {
    /// Now, in milliseconds since the Unix epoch.
    fn now_ms(&self) -> u128;
}

/// Production clock.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    }
}

/// Test clock. Only advances when the test says so.
pub struct FakeClock {
    now_ms: Mutex<u128>,
}

impl FakeClock {
    /// Starts at an arbitrary fixed point, far from the Unix epoch boundary.
    #[must_use]
    pub fn new(start_ms: u128) -> Self {
        Self {
            now_ms: Mutex::new(start_ms),
        }
    }

    /// Advances time by `duration`.
    pub fn advance(&self, duration: Duration) {
        *self.now_ms.lock().expect("clock mutex") += duration.as_millis();
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u128 {
        *self.now_ms.lock().expect("clock mutex")
    }
}

/// Lifecycle events that end sessions (§4.2.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEndEvent {
    /// `symvault lock`.
    Explicit,
    /// System sleep.
    Sleep,
    /// Screen lock.
    ScreenLock,
    /// User logout / `NSWorkspace` session resign.
    SessionResign,
    /// Helper exit or restart.
    HelperRestart,
    /// Rotation R1.
    Rotation,
}

/// What `status` reports. No field carries a secret or a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionStatus {
    /// Whether an unexpired session exists.
    pub unlocked: bool,
    /// Whole seconds left before the fixed expiry.
    pub expires_in_s: u64,
    /// Always `none` (D8).
    pub idle_lock: &'static str,
    /// Fixed 8-hour maximum in seconds.
    pub ttl_s: u64,
}

struct SessionEntry {
    identity: Zeroizing<Vec<u8>>,
    expires_ms: u128,
}

/// Thread-safe table of vault-id → session.
pub struct SessionTable {
    entries: Mutex<BTreeMap<String, SessionEntry>>,
    clock: Arc<dyn Clock>,
}

impl SessionTable {
    /// Builds a table with an injected clock.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            clock,
        }
    }

    /// Production table with the system clock.
    #[must_use]
    pub fn with_system_clock() -> Self {
        Self::new(Arc::new(SystemClock))
    }

    fn key(vault: &Path) -> String {
        crate::store::vault_id(vault)
    }

    fn prune(&self, entries: &mut BTreeMap<String, SessionEntry>) {
        let now = self.clock.now_ms();
        entries.retain(|_, entry| entry.expires_ms > now);
    }

    /// Starts a session, or reports that one was already active without
    /// extending its expiry.
    pub fn begin_unlock(&self, vault: &Path, identity: Vec<u8>) -> HkResult<bool> {
        let key = Self::key(vault);
        let now = self.clock.now_ms();
        let mut entries = self.entries.lock().expect("session mutex");
        self.prune(&mut entries);
        if let Some(entry) = entries.get(&key) {
            debug_assert!(entry.expires_ms > now);
            return Ok(true);
        }
        entries.insert(
            key,
            SessionEntry {
                identity: Zeroizing::new(identity),
                expires_ms: now + SESSION_TTL.as_millis(),
            },
        );
        Ok(false)
    }

    /// Reports status, pruning an expired session first.
    #[must_use]
    pub fn status(&self, vault: &Path) -> SessionStatus {
        let key = Self::key(vault);
        let now = self.clock.now_ms();
        let mut entries = self.entries.lock().expect("session mutex");
        self.prune(&mut entries);
        let expires_in_s = entries
            .get(&key)
            .map(|entry| {
                u64::try_from((entry.expires_ms.saturating_sub(now)) / 1000).unwrap_or(u64::MAX)
            })
            .unwrap_or_default();
        SessionStatus {
            unlocked: entries.contains_key(&key),
            expires_in_s,
            idle_lock: IDLE_LOCK,
            ttl_s: SESSION_TTL.as_secs(),
        }
    }

    /// A copy of the identity for one CLI invocation, or `locked` (exit 4).
    pub fn identity(&self, vault: &Path) -> HkResult<Zeroizing<Vec<u8>>> {
        let key = Self::key(vault);
        let mut entries = self.entries.lock().expect("session mutex");
        self.prune(&mut entries);
        entries
            .get(&key)
            .map(|entry| Zeroizing::new(entry.identity.as_slice().to_vec()))
            .ok_or_else(|| HkError::new(Code::Locked))
    }

    /// Destroys one session. Returns whether one was present.
    pub fn lock(&self, vault: &Path) -> bool {
        let key = Self::key(vault);
        self.entries
            .lock()
            .expect("session mutex")
            .remove(&key)
            .is_some()
    }

    /// Destroys every session (lock events, helper restart, rotation).
    pub fn lock_all(&self) {
        self.entries.lock().expect("session mutex").clear();
    }

    /// Handles one lifecycle event; no state is persisted.
    pub fn on_event(&self, _event: SessionEndEvent) {
        self.lock_all();
    }
}
