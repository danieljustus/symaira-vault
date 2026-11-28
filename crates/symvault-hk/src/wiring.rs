//! Shared startup order for every shipped entry point (design §4.2.10b/d).
//!
//! The order is fixed: rotation recovery → read the state record under the
//! vault `.lock` → `command_decision` → act. `status`, `lock`, `doctor` and the
//! repair surface stay reachable with a corrupt or incomplete record via
//! [`PreflightPolicy::Tolerant`]. Nothing here decrypts, prompts or touches a
//! legacy item.

use std::path::Path;

use crate::{
    error::{Code, HkError, HkResult},
    migration::{CommandDecision, REPAIR_OPERATIONS, command_decision},
    protocol::HkStatePolicy,
    rotation::{RecoveryOutcome, VAULT_LOCK, startup},
    state::{RotationState, StateRecord, read_state},
    store::KeychainBackend,
};

/// Which operations may be answered when the state record cannot be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightPolicy {
    /// Fail closed: a corrupt record is an error for every operation.
    Strict,
    /// Diagnostic and repair operations may proceed with `state: None`; all
    /// other operations still fail closed (M-D).
    Tolerant,
}

/// The result of one preflight: recovery happened first, then the state was
/// read under the `.lock`, then the decision was taken from that snapshot.
#[derive(Clone, Debug)]
pub struct StartupPreflight {
    pub recovery: RecoveryOutcome,
    pub state: Option<StateRecord>,
    pub decision: CommandDecision,
}

/// Maps a policy refusal to the stable typed error used by CLI/MCP/FFI.
#[must_use]
pub const fn refusal(decision: CommandDecision) -> HkError {
    match decision {
        CommandDecision::Allow => unreachable!(),
        CommandDecision::MigrationRequired => HkError::new(Code::HardeningMigrationRequired),
        CommandDecision::LegacyItemsPending => HkError::new(Code::LegacyItemsPending),
        CommandDecision::RotationIncomplete => HkError::new(Code::RotationIncomplete),
        CommandDecision::RotationInProgress => HkError::new(Code::RotationInProgress),
    }
}

/// Reads the record while holding the same `.lock` the migration and rotation
/// engines use, so a decision cannot be taken from a torn snapshot.
pub fn state_under_lock(vault: &Path) -> HkResult<Option<StateRecord>> {
    let _lock = crate::rotation::FileLock::acquire(&vault.join(VAULT_LOCK))?;
    read_state(vault)
}

/// Decision F: non-blocking variant for the two-process `.lock` race test.
#[cfg(debug_assertions)]
pub fn try_state_under_lock(vault: &Path) -> HkResult<Option<StateRecord>> {
    let Some(_lock) = crate::rotation::FileLock::try_acquire(&vault.join(VAULT_LOCK))? else {
        return Err(HkError::new(Code::RotationInProgress));
    };
    read_state(vault)
}

/// An undecidable/currently-owned rotation overrides the state record for the
/// decision, but never replaces the record itself: `doctor` and the repair
/// verbs must still see the real migration state (§4.2.10d, §4.4.6).
fn state_for_recovery(
    recovery: &RecoveryOutcome,
    state: Option<StateRecord>,
) -> Option<StateRecord> {
    let (marker, phase) = match recovery {
        RecoveryOutcome::InProgress => (RotationState::InProgress, None),
        RecoveryOutcome::Incomplete { phase } => (RotationState::Incomplete, Some(phase.as_str())),
        RecoveryOutcome::None | RecoveryOutcome::RolledBack | RecoveryOutcome::Complete { .. } => {
            return state;
        }
    };
    let mut effective = state.unwrap_or_default();
    if effective.rotation.state != marker || phase.is_some_and(|p| effective.rotation.phase != p) {
        effective.rotation.state = marker;
        if let Some(phase) = phase {
            effective.rotation.phase = phase.to_owned();
        }
    }
    Some(effective)
}

fn tolerant(operation: &str) -> bool {
    operation == "status"
        || operation == "lock"
        || operation == "doctor"
        || operation == "--help"
        || REPAIR_OPERATIONS.contains(&operation)
}

/// Runs startup recovery, reads state under the lock and decides `operation`.
/// A non-`Allow` decision is returned as the corresponding typed error.
pub fn preflight<B: KeychainBackend>(
    vault: &Path,
    operation: &str,
    backend: &B,
    policy: PreflightPolicy,
) -> HkResult<StartupPreflight> {
    let recovery = startup(vault, backend)?;
    // I-2: recovery's outcome is an override for the decision, not an
    // unconditional refusal. `doctor`, `lock`, `status` and the repair verbs
    // stay reachable in exactly the state that needs repair (§4.2.10d C11).
    let state = match state_under_lock(vault) {
        Ok(state) => state,
        Err(_) if policy == PreflightPolicy::Tolerant && tolerant(operation) => None,
        Err(error) => return Err(error),
    };
    let state = state_for_recovery(&recovery, state);
    let decision = command_decision(state.as_ref(), operation);
    if decision != CommandDecision::Allow {
        return Err(refusal(decision));
    }
    Ok(StartupPreflight {
        recovery,
        state,
        decision,
    })
}

/// Backend selection for a shipped product entry point (decision A).
///
/// `NoOp` is the defined behaviour on Linux and on the debug-only fixture
/// backend used by the frozen replays: the command chain stays byte-identical
/// because nothing is read, locked or written. `Enforced` runs recovery, the
/// locked state read and `command_decision` before any store is opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightMode {
    NoOp,
    Enforced,
}

/// Runs the product preflight with an explicit backend and mode. The seams are
/// injected so the selection itself can be tested without a real keychain.
pub fn product_preflight_with<B: KeychainBackend>(
    vault: &Path,
    operation: &str,
    backend: &B,
    mode: PreflightMode,
) -> HkResult<Option<StartupPreflight>> {
    match mode {
        PreflightMode::NoOp => Ok(None),
        PreflightMode::Enforced => {
            preflight(vault, operation, backend, PreflightPolicy::Tolerant).map(Some)
        }
    }
}

/// The production selection. Debug builds only enforce the preflight when a
/// test explicitly requests the in-memory fixture backend; every other debug
/// command (including all frozen Go replays) is a no-op. Release macOS builds
/// enforce it with the data-protection backend; Linux has no hardening.
#[cfg(not(target_os = "macos"))]
pub fn product_preflight(vault: &Path, operation: &str) -> HkResult<Option<StartupPreflight>> {
    let _ = (vault, operation);
    Ok(None)
}

/// See the Linux counterpart: the debug fixture override is compiled out of
/// release builds, so a signed CLI always uses the DP backend.
#[cfg(all(target_os = "macos", debug_assertions))]
pub fn product_preflight(vault: &Path, operation: &str) -> HkResult<Option<StartupPreflight>> {
    if std::env::var("SYMVAULT_HK2B_PREFLIGHT").as_deref() == Ok("memory") {
        product_preflight_with(
            vault,
            operation,
            &crate::store::FakeKeychain::new(),
            PreflightMode::Enforced,
        )
    } else {
        product_preflight_with(
            vault,
            operation,
            &crate::store::FakeKeychain::new(),
            PreflightMode::NoOp,
        )
    }
}

/// Release macOS: one preflight in front of every product command, session
/// request and FFI export, using the same DP backend as the helper.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub fn product_preflight(vault: &Path, operation: &str) -> HkResult<Option<StartupPreflight>> {
    product_preflight_with(
        vault,
        operation,
        &crate::macos::SecurityKeychain,
        PreflightMode::Enforced,
    )
}

/// The production helper's policy: it performs the same preflight on every
/// request instead of reading a cached state record.
pub struct RecoveringStatePolicy<B: KeychainBackend> {
    backend: B,
    policy: PreflightPolicy,
}

impl<B: KeychainBackend> RecoveringStatePolicy<B> {
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            policy: PreflightPolicy::Strict,
        }
    }

    #[must_use]
    pub const fn with_policy(backend: B, policy: PreflightPolicy) -> Self {
        Self { backend, policy }
    }
}

impl<B: KeychainBackend + 'static> HkStatePolicy for RecoveringStatePolicy<B> {
    fn check(&self, vault: &Path, operation: &str) -> HkResult<()> {
        // Diagnostic/repair operations are always tolerant; strictness applies
        // only to value and session operations (M-D, M-E).
        let effective = if tolerant(operation) {
            PreflightPolicy::Tolerant
        } else {
            self.policy
        };
        preflight(vault, operation, &self.backend, effective).map(|_| ())
    }
}
