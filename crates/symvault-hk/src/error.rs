//! Stable, non-secret failure codes for the HK2 surfaces (design §4.2.6, §4.2.10).

use std::fmt;

/// Stable reason code; no secret or path is included in a message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Code {
    /// The build cannot call SMAppService at all (debug or non-macOS; exit 5).
    /// Distinct from `KeychainHardeningUnavailable`: a signed cask binary can
    /// hit that one when the bundle or probe is missing.
    HelperUnsupported,
    /// No wrapper, no DP group or no working DP probe (exit 5).
    KeychainHardeningUnavailable,
    /// A rotation owns the vault (exit 5).
    RotationInProgress,
    /// An undecidable journal/state contradiction (exit 1).
    RotationIncomplete,
    /// No active presence session (exit 4).
    Locked,
    /// Unknown XPC operation or version (exit 9).
    UnknownOperation,
    /// The operation is deliberately not offered over XPC (exit 9).
    NotOffered,
    /// Presence was required and not granted.
    InteractionNotAllowed,
    /// The HK4 gate MAC implementation is not part of this slice.
    GateSeamUnavailable,
    /// HK3 requires the protected store before any legacy item is read.
    HardeningMigrationRequired,
    /// A legacy item survived P7/P8 and sessions must stay closed.
    LegacyItemsPending,
    /// No identity candidate decrypts the live vault (§4.4.3).
    MigrationUnsupported,
    /// A prompt occurred on the presence-free agent path (§4.4.5a).
    UnexpectedPrompt,
    /// A destructive repair had no approval (§4.4.6).
    ApprovalDenied,
    /// An injected step-boundary crash (not a backend failure).
    FaultInjected,
    /// A gate state that is not the canonical HK4 wire form.
    GateStateInvalid,
    /// Rotation canary or verification failed.
    RotationFailed,
    /// Backend or filesystem failure.
    Io,
    /// `store_identity` payload is not a canonical age secret key or is too
    /// large (I-8).
    InvalidIdentity,
    /// A migrate/repair request tries to relabel a vault's recorded kind (V-I3).
    VaultKindMismatch,
}

impl Code {
    /// The CLI process exit class for this code.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::HelperUnsupported
            | Self::KeychainHardeningUnavailable
            | Self::RotationInProgress => 5,
            Self::Locked => 4,
            Self::RotationIncomplete | Self::RotationFailed | Self::Io | Self::FaultInjected => 1,
            Self::UnknownOperation | Self::NotOffered | Self::GateSeamUnavailable => 9,
            Self::InteractionNotAllowed
            | Self::HardeningMigrationRequired
            | Self::UnexpectedPrompt
            | Self::ApprovalDenied => 5,
            Self::LegacyItemsPending => 1,
            Self::MigrationUnsupported => 9,
            Self::GateStateInvalid => 1,
            Self::InvalidIdentity => 9,
            Self::VaultKindMismatch => 9,
        }
    }

    /// Stable snake_case reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HelperUnsupported => "helper_unsupported",
            Self::KeychainHardeningUnavailable => "keychain_hardening_unavailable",
            Self::RotationInProgress => "rotation_in_progress",
            Self::RotationIncomplete => "rotation_incomplete",
            Self::Locked => "locked",
            Self::UnknownOperation => "unknown_operation",
            Self::NotOffered => "not_offered",
            Self::InteractionNotAllowed => "interaction_not_allowed",
            Self::GateSeamUnavailable => "gate_mac_unavailable",
            Self::HardeningMigrationRequired => "hardening_migration_required",
            Self::LegacyItemsPending => "legacy_items_pending",
            Self::MigrationUnsupported => "migration_unsupported",
            Self::UnexpectedPrompt => "unexpected_prompt",
            Self::ApprovalDenied => "approval_denied",
            Self::FaultInjected => "fault_injected",
            Self::GateStateInvalid => "gate_state_invalid",
            Self::RotationFailed => "rotation_failed",
            Self::Io => "io",
            Self::InvalidIdentity => "invalid_identity",
            Self::VaultKindMismatch => "vault_kind_mismatch",
        }
    }
    /// Reverse mapping for a stable wire reason (XPC replies, MCP errors).
    #[must_use]
    pub fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            "helper_unsupported" => Some(Self::HelperUnsupported),
            "keychain_hardening_unavailable" => Some(Self::KeychainHardeningUnavailable),
            "rotation_in_progress" => Some(Self::RotationInProgress),
            "rotation_incomplete" => Some(Self::RotationIncomplete),
            "locked" => Some(Self::Locked),
            "unknown_operation" => Some(Self::UnknownOperation),
            "not_offered" => Some(Self::NotOffered),
            "interaction_not_allowed" => Some(Self::InteractionNotAllowed),
            "gate_mac_unavailable" => Some(Self::GateSeamUnavailable),
            "hardening_migration_required" => Some(Self::HardeningMigrationRequired),
            "legacy_items_pending" => Some(Self::LegacyItemsPending),
            "migration_unsupported" => Some(Self::MigrationUnsupported),
            "unexpected_prompt" => Some(Self::UnexpectedPrompt),
            "approval_denied" => Some(Self::ApprovalDenied),
            "fault_injected" => Some(Self::FaultInjected),
            "gate_state_invalid" => Some(Self::GateStateInvalid),
            "rotation_failed" => Some(Self::RotationFailed),
            "io" => Some(Self::Io),
            "invalid_identity" => Some(Self::InvalidIdentity),
            "vault_kind_mismatch" => Some(Self::VaultKindMismatch),
            _ => None,
        }
    }
}

/// Stable message for §4.2.6: no wrapper or no working DP probe.
pub const KEYCHAIN_HARDENING_MESSAGE: &str = "Symaira Vault needs the Symaira Vault cask; this command cannot use the protected store. No legacy session is used.";

/// One HK2 failure. The message is a fixed sentence; values never enter it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HkError {
    code: Code,
}

impl HkError {
    /// Builds an error from a stable code.
    #[must_use]
    pub const fn new(code: Code) -> Self {
        Self { code }
    }

    /// Stable code.
    #[must_use]
    pub const fn code(self) -> Code {
        self.code
    }

    /// Stable reason string.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        self.code.as_str()
    }

    /// Exit class.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        self.code.exit_code()
    }
}

impl fmt::Display for HkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl std::error::Error for HkError {}

impl From<std::io::Error> for HkError {
    fn from(_: std::io::Error) -> Self {
        Self::new(Code::Io)
    }
}

/// Result alias for HK2 operations.
pub type HkResult<T> = Result<T, HkError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_unsupported_is_a_distinct_exit_5_reason() {
        let code = Code::HelperUnsupported;
        assert_eq!(code.exit_code(), 5);
        assert_eq!(code.as_str(), "helper_unsupported");
        assert_eq!(Code::from_reason("helper_unsupported"), Some(code));
        assert_ne!(code, Code::KeychainHardeningUnavailable);
        assert_eq!(Code::Locked.exit_code(), 4);
    }
}
