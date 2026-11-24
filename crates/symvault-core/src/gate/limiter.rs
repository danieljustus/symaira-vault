//! The approval limiter: a pure state machine over `<vault>/.runtime-access.json`
//! (design §5.5).
//!
//! Limits: six prompts per rolling minute; three consecutive non-approvals
//! start a 30-second cooldown; one approval resets the streak. A corrupt state
//! file, or a wall clock earlier than the newest stored timestamp, starts a
//! cooldown instead of granting prompts — the limiter fails closed.
//!
//! This module performs no I/O. Slice S4 owns the `0600` file and the exclusive
//! `flock`; it calls [`LimiterState::load`] under the lock, [`LimiterState::admit`]
//! before the prompt and [`LimiterState::record_prompt`] /
//! [`LimiterState::record_outcome`] after it, then writes [`LimiterState::to_bytes`]
//! back. A concurrently held lock is `approval_busy` at that layer, not here.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;

use super::error::GateError;
use super::operation::ApprovalOutcome;

/// Prompts allowed inside one rolling window.
pub const PROMPTS_PER_WINDOW: usize = 6;
/// The rolling window length.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Consecutive non-approvals that start a cooldown.
pub const NON_APPROVAL_STREAK: u32 = 3;
/// The cooldown length.
pub const COOLDOWN: Duration = Duration::from_secs(30);
/// Upper bound on tracked prompt timestamps, so a hostile file cannot grow the
/// state without bound.
pub const MAX_TRACKED_PROMPTS: usize = 64;
/// The stable inode the limiter's exclusive lock lives on (design §5.5).
///
/// The state file is replaced by a rename, so its inode changes on every write;
/// an inode lock on the state would therefore let the next operation lock the
/// new file and open a second sheet. Every writer locks this one file instead:
/// the MCP server's limiter and the CLI's limiter use the same name, so a vault
/// keeps one prompt budget whichever process asks. The dotted
/// `.runtime-access.*` prefix is already runtime state for the backup
/// allow-list and the Git deny-list, so the lock is never archived or staged.
pub const LIMITER_LOCK_FILE: &str = ".runtime-access.lock";
/// The state schema this build writes and accepts.
pub const LIMITER_SCHEMA_VERSION: u32 = 1;

/// The decision for one prompt request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// The prompt may be shown.
    Allowed,
    /// A cooldown is active; nothing may prompt until `until`.
    Cooldown { until: SystemTime },
    /// The rolling window is exhausted; retry no earlier than `retry_after`.
    RateLimited { retry_after: Duration },
}

impl Admission {
    /// The refusal this admission produces, if any. Both refusals are
    /// `approval_busy` (exit 5) and non-blocking.
    #[must_use]
    pub const fn refusal(self) -> Option<GateError> {
        match self {
            Self::Allowed => None,
            Self::Cooldown { .. } | Self::RateLimited { .. } => Some(GateError::ApprovalBusy),
        }
    }

    /// Returns whether a prompt may be shown.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// What [`LimiterState::load`] had to repair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateHealth {
    /// The state was absent, empty or valid.
    Clean,
    /// The state was unreadable, malformed or out of schema; a cooldown started.
    RecoveredCorrupt,
    /// The stored timestamp was in the future; a cooldown started.
    RecoveredClockSkew,
}

impl StateHealth {
    /// Stable name for `doctor` and the audit trail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::RecoveredCorrupt => "recovered_corrupt",
            Self::RecoveredClockSkew => "recovered_clock_skew",
        }
    }
}

/// The persisted limiter state. Times are whole Unix seconds.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(default)]
pub struct LimiterState {
    schema_version: u32,
    prompts: Vec<u64>,
    consecutive_non_approvals: u32,
    cooldown_until: Option<u64>,
    last_seen: Option<u64>,
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn from_unix_seconds(seconds: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or(UNIX_EPOCH)
}

fn add(time: SystemTime, span: Duration) -> SystemTime {
    time.checked_add(span).unwrap_or(time)
}

impl LimiterState {
    /// A fresh, empty state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: LIMITER_SCHEMA_VERSION,
            ..Self::default()
        }
    }

    /// Loads the state from file bytes, repairing a corrupt file or a regressed
    /// clock into a cooldown (design §5.5).
    ///
    /// An empty file is a clean, empty state: the first command creates it.
    #[must_use]
    pub fn load(bytes: &[u8], now: SystemTime) -> (Self, StateHealth) {
        if bytes.is_empty() {
            return (Self::new(), StateHealth::Clean);
        }
        let parsed: Self = match serde_json::from_slice(bytes) {
            Ok(value) => value,
            Err(_) => return (Self::cooling_down(now), StateHealth::RecoveredCorrupt),
        };
        if parsed.schema_version != LIMITER_SCHEMA_VERSION
            || parsed.prompts.len() > MAX_TRACKED_PROMPTS
        {
            return (Self::cooling_down(now), StateHealth::RecoveredCorrupt);
        }

        let mut state = parsed;
        state.schema_version = LIMITER_SCHEMA_VERSION;
        let now_seconds = unix_seconds(now);
        let ahead = state
            .prompts
            .iter()
            .chain(state.last_seen.iter())
            .any(|stamp| *stamp > now_seconds);
        if let Some(until) = state.cooldown_until {
            if until > now_seconds {
                return (state, StateHealth::Clean);
            }
            state.cooldown_until = None;
        }
        if ahead {
            state.start_cooldown(now);
            return (state, StateHealth::RecoveredClockSkew);
        }
        (state, StateHealth::Clean)
    }

    /// A state that refuses every prompt until the cooldown ends.
    #[must_use]
    pub fn cooling_down(now: SystemTime) -> Self {
        let mut state = Self::new();
        state.start_cooldown(now);
        state
    }

    /// Is a cooldown active right now?
    #[must_use]
    pub fn cooldown_until(&self) -> Option<SystemTime> {
        self.cooldown_until.map(from_unix_seconds)
    }

    /// The number of consecutive non-approvals since the last success.
    #[must_use]
    pub const fn consecutive_non_approvals(&self) -> u32 {
        self.consecutive_non_approvals
    }

    /// The prompts recorded inside the window ending at `now`.
    #[must_use]
    pub fn prompts_in_window(&self, now: SystemTime) -> usize {
        let now_seconds = unix_seconds(now);
        let oldest = now_seconds.saturating_sub(WINDOW.as_secs());
        self.prompts
            .iter()
            .filter(|stamp| **stamp > oldest && **stamp <= now_seconds)
            .count()
    }

    fn start_cooldown(&mut self, now: SystemTime) {
        self.cooldown_until = Some(unix_seconds(add(now, COOLDOWN)));
        self.last_seen = Some(unix_seconds(now));
        self.consecutive_non_approvals = 0;
    }

    /// Decides whether a prompt may be shown.
    #[must_use]
    pub fn admit(&self, now: SystemTime) -> Admission {
        let now_seconds = unix_seconds(now).max(self.newest_timestamp());

        if let Some(until) = self.cooldown_until.map(from_unix_seconds)
            && until > now
        {
            return Admission::Cooldown { until };
        }

        let oldest = now_seconds.saturating_sub(WINDOW.as_secs());
        let mut in_window: Vec<u64> = self
            .prompts
            .iter()
            .copied()
            .filter(|stamp| *stamp > oldest && *stamp <= now_seconds)
            .collect();
        if in_window.len() < PROMPTS_PER_WINDOW {
            return Admission::Allowed;
        }
        in_window.sort_unstable();
        let oldest_prompt = in_window.first().copied().unwrap_or(now_seconds);
        let frees_at = oldest_prompt.saturating_add(WINDOW.as_secs());
        Admission::RateLimited {
            retry_after: Duration::from_secs(frees_at.saturating_sub(now_seconds)),
        }
    }

    fn newest_timestamp(&self) -> u64 {
        self.prompts
            .iter()
            .copied()
            .chain(self.last_seen)
            .chain(self.cooldown_until)
            .max()
            .unwrap_or(0)
    }

    /// Records that a prompt was shown. Call only after [`Self::admit`] allowed
    /// it.
    pub fn record_prompt(&mut self, now: SystemTime) {
        let now_seconds = unix_seconds(now);
        let oldest = now_seconds.saturating_sub(WINDOW.as_secs());
        self.prompts
            .retain(|stamp| *stamp > oldest && *stamp <= now_seconds);
        if self.prompts.len() >= MAX_TRACKED_PROMPTS {
            let excess = self.prompts.len() + 1 - MAX_TRACKED_PROMPTS;
            let _ = self.prompts.drain(..excess);
        }
        self.prompts.push(now_seconds);
        self.last_seen = Some(
            self.last_seen
                .map_or(now_seconds, |seen| seen.max(now_seconds)),
        );
    }

    /// Records the prompt's outcome: a success resets the streak, three
    /// consecutive non-approvals start a cooldown.
    pub fn record_outcome(&mut self, now: SystemTime, outcome: ApprovalOutcome) {
        let now_seconds = unix_seconds(now);
        self.last_seen = Some(
            self.last_seen
                .map_or(now_seconds, |seen| seen.max(now_seconds)),
        );
        if outcome.is_non_approval() {
            self.consecutive_non_approvals = self.consecutive_non_approvals.saturating_add(1);
            if self.consecutive_non_approvals >= NON_APPROVAL_STREAK {
                self.start_cooldown(now);
            }
        } else {
            self.consecutive_non_approvals = 0;
        }
    }

    /// Encodes the state exactly as the runtime file stores it.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let prompts = self
            .prompts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<String>>()
            .join(",");
        let cooldown = self
            .cooldown_until
            .map_or_else(|| "null".to_owned(), |value| value.to_string());
        let last_seen = self
            .last_seen
            .map_or_else(|| "null".to_owned(), |value| value.to_string());
        format!(
            "{{\"schema_version\":{},\"prompts\":[{}],\"consecutive_non_approvals\":{},\"cooldown_until\":{},\"last_seen\":{}}}",
            LIMITER_SCHEMA_VERSION, prompts, self.consecutive_non_approvals, cooldown, last_seen
        )
        .into_bytes()
    }
}

impl fmt::Display for LimiterState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&String::from_utf8_lossy(&self.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{
        Admission, COOLDOWN, LimiterState, MAX_TRACKED_PROMPTS, NON_APPROVAL_STREAK,
        PROMPTS_PER_WINDOW, StateHealth, WINDOW,
    };
    use crate::gate::{ApprovalOutcome, GateError};

    fn at(seconds: u64) -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn six_prompts_fit_in_a_minute_and_the_seventh_is_rate_limited() {
        let now = at(1_700_000_000);
        let mut state = LimiterState::new();
        for _ in 0..PROMPTS_PER_WINDOW {
            assert_eq!(state.admit(now), Admission::Allowed);
            state.record_prompt(now);
        }
        let refusal = state.admit(now);
        assert!(matches!(refusal, Admission::RateLimited { .. }));
        assert_eq!(refusal.refusal(), Some(GateError::ApprovalBusy));
        assert_eq!(
            refusal,
            Admission::RateLimited {
                retry_after: Duration::from_secs(WINDOW.as_secs())
            }
        );
    }

    #[test]
    fn the_window_rolls_over_so_prompts_free_up_again() {
        let start = at(1_700_000_000);
        let mut state = LimiterState::new();
        for _ in 0..PROMPTS_PER_WINDOW {
            state.record_prompt(start);
        }
        assert!(!state.admit(start).is_allowed());
        let later = start + WINDOW + Duration::from_secs(1);
        assert_eq!(state.admit(later), Admission::Allowed);
        assert_eq!(state.prompts_in_window(later), 0);
    }

    #[test]
    fn three_consecutive_non_approvals_start_a_thirty_second_cooldown() {
        let start = at(1_700_000_000);
        let mut state = LimiterState::new();
        for index in 0..NON_APPROVAL_STREAK {
            let now = start + Duration::from_secs(u64::from(index) * 5);
            assert_eq!(state.admit(now), Admission::Allowed);
            state.record_prompt(now);
            state.record_outcome(now, ApprovalOutcome::Denied);
        }
        let refusal = state.admit(start + Duration::from_secs(20));
        assert_eq!(
            refusal,
            Admission::Cooldown {
                until: start + Duration::from_secs(10) + COOLDOWN
            }
        );
        assert_eq!(refusal.refusal(), Some(GateError::ApprovalBusy));
        // The cooldown ends exactly at its deadline.
        assert_eq!(
            state.admit(start + Duration::from_secs(10) + COOLDOWN),
            Admission::Allowed
        );
    }

    #[test]
    fn one_approval_resets_the_streak() {
        let start = at(1_700_000_000);
        let mut state = LimiterState::new();
        state.record_outcome(start, ApprovalOutcome::Denied);
        state.record_outcome(start, ApprovalOutcome::Timeout);
        assert_eq!(state.consecutive_non_approvals(), 2);
        state.record_outcome(start, ApprovalOutcome::Approved);
        assert_eq!(state.consecutive_non_approvals(), 0);
        state.record_outcome(start, ApprovalOutcome::Cancelled);
        assert_eq!(state.admit(start), Admission::Allowed);
    }

    #[test]
    fn a_corrupt_file_starts_a_cooldown_instead_of_prompting() {
        let now = at(1_700_000_000);
        for corrupt in [
            &b"{"[..],
            &b"not json"[..],
            &br#"{"schema_version":99,"prompts":[]}"#[..],
            &br#"{"schema_version":1,"prompts":["x"]}"#[..],
        ] {
            let (state, health) = LimiterState::load(corrupt, now);
            assert_eq!(health, StateHealth::RecoveredCorrupt, "{corrupt:?}");
            assert_eq!(
                state.admit(now),
                Admission::Cooldown {
                    until: now + COOLDOWN
                }
            );
        }
    }

    #[test]
    fn an_empty_file_is_a_clean_start() {
        let now = at(1_700_000_000);
        let (state, health) = LimiterState::load(b"", now);
        assert_eq!(health, StateHealth::Clean);
        assert_eq!(state.admit(now), Admission::Allowed);
    }

    #[test]
    fn a_clock_earlier_than_the_stored_timestamp_starts_a_cooldown() {
        let now = at(1_700_000_000);
        let (mut state, _health) = LimiterState::load(b"", now);
        state.record_prompt(now + Duration::from_secs(600));
        let bytes = state.to_bytes();

        let earlier = at(1_699_999_000);
        let (repaired, health) = LimiterState::load(&bytes, earlier);
        assert_eq!(health, StateHealth::RecoveredClockSkew);
        assert_eq!(
            repaired.admit(earlier),
            Admission::Cooldown {
                until: earlier + COOLDOWN
            }
        );
    }

    #[test]
    fn the_encoded_shape_is_stable_and_round_trips() {
        let now = at(1_700_000_000);
        let mut state = LimiterState::new();
        state.record_prompt(now);
        assert_eq!(
            state.to_bytes(),
            br#"{"schema_version":1,"prompts":[1700000000],"consecutive_non_approvals":0,"cooldown_until":null,"last_seen":1700000000}"#.to_vec()
        );
        let (decoded, health) = LimiterState::load(&state.to_bytes(), now);
        assert_eq!(health, StateHealth::Clean);
        assert_eq!(decoded, state);
        assert_eq!(decoded.prompts_in_window(now), 1);
    }

    #[test]
    fn oversized_prompt_tracking_is_corrupt_and_bounded() {
        let now = at(1_700_000_000);
        let mut state = LimiterState::new();
        for index in 0..=MAX_TRACKED_PROMPTS {
            state.record_prompt(now + Duration::from_secs(index as u64));
        }
        assert!(state.prompts.len() <= MAX_TRACKED_PROMPTS);

        let mut oversized = String::from("{\"schema_version\":1,\"prompts\":[");
        oversized.push_str(&vec!["1"; MAX_TRACKED_PROMPTS + 1].join(","));
        oversized.push_str("]}");
        let (_, health) = LimiterState::load(oversized.as_bytes(), now);
        assert_eq!(health, StateHealth::RecoveredCorrupt);
    }

    #[test]
    fn an_active_cooldown_in_the_file_is_honoured_without_a_rewrite() {
        let now = at(1_700_000_000);
        let state = LimiterState::cooling_down(now);
        let bytes = state.to_bytes();
        let (loaded, health) = LimiterState::load(&bytes, now);
        assert_eq!(health, StateHealth::Clean);
        assert_eq!(
            loaded.admit(now),
            Admission::Cooldown {
                until: now + COOLDOWN
            }
        );
        // A stale cooldown is cleared on load.
        let later = now + COOLDOWN + Duration::from_secs(1);
        let (loaded, health) = LimiterState::load(&bytes, later);
        assert_eq!(health, StateHealth::Clean);
        assert_eq!(loaded.cooldown_until(), None);
        assert_eq!(loaded.admit(later), Admission::Allowed);
    }
}
