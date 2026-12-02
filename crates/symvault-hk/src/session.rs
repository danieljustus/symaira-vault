//! The 8-hour in-memory presence session (design §4.2.2, D8).
//!
//! There is no idle timeout and no extension. Only `begin_unlock` creates a
//! session; every lock event destroys all sessions and writes no state.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

#[cfg(not(target_os = "macos"))]
use std::time::Instant;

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

/// The mach timebase ratio (nanoseconds per tick = `numer / denom`). Apple
/// Silicon reports 125/3 on a 24 MHz clock; Intel reports 1/1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timebase {
    numer: u32,
    denom: u32,
}

impl Timebase {
    /// Explicit ratio; tests inject the Apple Silicon value here.
    #[must_use]
    pub const fn new(numer: u32, denom: u32) -> Self {
        Self { numer, denom }
    }

    /// The running machine's ratio. A failed query falls back to 1/1, which
    /// is the documented Intel ratio and never divides by zero.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn system() -> Self {
        #[cfg(target_os = "macos")]
        {
            let mut info = MachTimebaseInfo { numer: 0, denom: 0 };
            // SAFETY: `mach_timebase_info` fills the struct and has no other
            // preconditions; a failure leaves the safe 1/1 fallback in place.
            if unsafe { mach_timebase_info(&mut info) } == 0 && info.numer > 0 && info.denom > 0 {
                return Self::new(info.numer, info.denom);
            }
        }
        Self::new(1, 1)
    }
}

/// Converts mach ticks to wall milliseconds. Without the timebase conversion
/// an Apple Silicon 8 h TTL would last about 13.9 days (N-8).
#[must_use]
pub fn mach_ticks_to_ms(ticks: u64, timebase: Timebase) -> u128 {
    u128::from(ticks).saturating_mul(u128::from(timebase.numer))
        / u128::from(timebase.denom)
        / 1_000_000
}

/// Clock driven by an injected tick source and timebase. Production uses the
/// same conversion through `SystemClock`; tests use it to pin the ratio.
pub struct MachClock<S> {
    ticks: S,
    timebase: Timebase,
}

impl<S: Fn() -> u64 + Send + Sync> MachClock<S> {
    /// Builds a clock from a tick reader and a timebase ratio.
    #[must_use]
    pub const fn new(ticks: S, timebase: Timebase) -> Self {
        Self { ticks, timebase }
    }
}

impl<S: Fn() -> u64 + Send + Sync> Clock for MachClock<S> {
    fn now_ms(&self) -> u128 {
        mach_ticks_to_ms((self.ticks)(), self.timebase)
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn mach_continuous_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
}

#[cfg(target_os = "macos")]
fn system_timebase() -> &'static Timebase {
    use std::sync::OnceLock;
    static TIMEBASE: OnceLock<Timebase> = OnceLock::new();
    TIMEBASE.get_or_init(Timebase::system)
}

/// Production monotonic clock. On macOS `mach_continuous_time` advances while
/// the machine sleeps, so a wall-clock rollback or sleep cannot extend a
/// session (I-7). Elsewhere a process-relative `Instant` is monotonic.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    fn now_ms(&self) -> u128 {
        // SAFETY: `mach_continuous_time` is a libSystem clock with no arguments.
        mach_ticks_to_ms(unsafe { mach_continuous_time() }, *system_timebase())
    }

    #[cfg(not(target_os = "macos"))]
    fn now_ms(&self) -> u128 {
        use std::sync::OnceLock;
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis()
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
    gate_key: Option<Zeroizing<Vec<u8>>>,
    expires_ms: u128,
}

/// Live session tables, held weakly so an OS lifecycle event can zeroise
/// every helper session without keeping tables alive.
static SESSION_TABLES: Mutex<Vec<Weak<SessionTable>>> = Mutex::new(Vec::new());

/// Thread-safe table of vault-id → session.
pub struct SessionTable {
    entries: Mutex<BTreeMap<String, SessionEntry>>,
    clock: Arc<dyn Clock>,
}

impl SessionTable {
    /// Registers a helper-owned table for global lifecycle events.
    pub fn register(table: &Arc<Self>) {
        if let Ok(mut tables) = SESSION_TABLES.lock() {
            tables.retain(|entry| entry.strong_count() > 0);
            tables.push(Arc::downgrade(table));
        }
    }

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
    /// extending its expiry. The identity buffer is `mlock`ed best effort.
    pub fn begin_unlock(&self, vault: &Path, identity: Vec<u8>) -> HkResult<bool> {
        self.begin_unlock_with_gate_key(vault, identity, Zeroizing::new(Vec::new()))
    }

    /// Starts a session with the gate key loaded at unlock (§4.2.2). Both
    /// buffers are `Zeroizing` and `mlock`ed; every lock event drops them.
    pub fn begin_unlock_with_gate_key(
        &self,
        vault: &Path,
        mut identity: Vec<u8>,
        mut gate_key: Zeroizing<Vec<u8>>,
    ) -> HkResult<bool> {
        crate::store::lock_memory(&mut identity);
        crate::store::lock_memory(&mut gate_key);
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
                gate_key: (!gate_key.is_empty()).then_some(gate_key),
                expires_ms: now + SESSION_TTL.as_millis(),
            },
        );
        Ok(false)
    }

    pub(crate) fn gate_key_for_verification(&self, vault: &Path) -> Option<Zeroizing<Vec<u8>>> {
        let key = Self::key(vault);
        let mut entries = self.entries.lock().expect("session mutex");
        self.prune(&mut entries);
        entries
            .get(&key)
            .and_then(|entry| entry.gate_key.as_ref())
            .map(|value| Zeroizing::new(value.to_vec()))
    }

    /// Gate key currently held for one vault. Hidden inspection seam for the
    /// zeroisation regression test; production callers use the crate-private
    /// verification accessor above.
    #[doc(hidden)]
    #[cfg(any(test, debug_assertions, feature = "test-support"))]
    #[must_use]
    pub fn gate_key_for(&self, vault: &Path) -> Option<Zeroizing<Vec<u8>>> {
        Self::gate_key_for_verification(self, vault)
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

    /// Handles one global lifecycle event; no state is persisted. Dropping
    /// entries zeroises both the identity and the gate key.
    pub fn on_event(&self, _event: SessionEndEvent) {
        self.lock_all();
    }

    /// Handles a per-vault event such as an explicit `lock`: other vaults keep
    /// their sessions (M-3).
    pub fn on_event_for(&self, _event: SessionEndEvent, vault: &Path) {
        let _ = self.lock(vault);
    }

    /// Ends all sessions in every live table for an OS lifecycle event. The
    /// XPC adapter calls the exported C ABI wrapper for sleep/screen lock/
    /// logout/rotation (I-7).
    pub fn end_all_tables(event: SessionEndEvent) {
        if let Ok(tables) = SESSION_TABLES.lock() {
            for table in tables.iter().filter_map(Weak::upgrade) {
                table.on_event(event);
            }
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::{Clock, FakeClock, MachClock, SESSION_TTL, SessionTable, Timebase};
    use std::{
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    };

    fn ticks_at_8h() -> u64 {
        // Apple Silicon: 24 MHz mach ticks, timebase 125/3 ns per tick.
        SESSION_TTL.as_secs() * 24_000_000
    }

    #[test]
    fn apple_silicon_mach_ticks_convert_to_the_full_eight_hour_ttl() {
        let ticks = Arc::new(AtomicU64::new(0));
        let source = {
            let ticks = Arc::clone(&ticks);
            move || ticks.load(Ordering::Relaxed)
        };
        let clock = Arc::new(MachClock::new(source, Timebase::new(125, 3)));
        let table = SessionTable::new(Arc::clone(&clock) as Arc<dyn Clock>);
        let vault = Path::new("/hk-fake-vault/clock-test");
        table
            .begin_unlock(vault, b"fake-identity".to_vec())
            .expect("unlock");
        ticks.store(ticks_at_8h() - 24_000, Ordering::Relaxed); // one ms short
        assert!(table.status(vault).unlocked);
        ticks.store(ticks_at_8h(), Ordering::Relaxed);
        assert_eq!(clock.now_ms(), SESSION_TTL.as_millis());
        assert!(!table.status(vault).unlocked, "8 h wall time must expire");
    }

    #[test]
    fn a_fake_clock_still_controls_expiry_in_tests() {
        let clock = Arc::new(FakeClock::new(1_000));
        let table = SessionTable::new(Arc::clone(&clock) as Arc<dyn Clock>);
        let vault = Path::new("/hk-fake-vault/fake-clock");
        table.begin_unlock(vault, vec![1]).expect("unlock");
        clock.advance(SESSION_TTL);
        assert!(!table.status(vault).unlocked);
    }
}
