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
    state::{StateRecord, read_state},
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

fn recovery_refusal(outcome: &RecoveryOutcome) -> Option<HkError> {
    match outcome {
        RecoveryOutcome::InProgress => Some(HkError::new(Code::RotationInProgress)),
        RecoveryOutcome::Incomplete { .. } => Some(HkError::new(Code::RotationIncomplete)),
        RecoveryOutcome::None | RecoveryOutcome::RolledBack | RecoveryOutcome::Complete { .. } => {
            None
        }
    }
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
    if let Some(error) = recovery_refusal(&recovery) {
        return Err(error);
    }
    let state = match state_under_lock(vault) {
        Ok(state) => state,
        Err(_) if policy == PreflightPolicy::Tolerant && tolerant(operation) => None,
        Err(error) => return Err(error),
    };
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
