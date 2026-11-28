//! Stable, non-secret failure codes for the HK2 surfaces (design §4.2.6, §4.2.10).

use std::fmt;

/// Stable reason code; no secret or path is included in a message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Code {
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
    /// A gate state that is not the canonical HK4 wire form.
    GateStateInvalid,
    /// Rotation canary or verification failed.
    RotationFailed,
    /// Backend or filesystem failure.
    Io,
}

impl Code {
    /// The CLI process exit class for this code.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::KeychainHardeningUnavailable | Self::RotationInProgress => 5,
            Self::Locked => 4,
            Self::RotationIncomplete | Self::RotationFailed | Self::Io => 1,
            Self::UnknownOperation | Self::NotOffered | Self::GateSeamUnavailable => 9,
            Self::GateStateInvalid => 1,
            Self::InteractionNotAllowed => 5,
        }
    }

    /// Stable snake_case reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeychainHardeningUnavailable => "keychain_hardening_unavailable",
            Self::RotationInProgress => "rotation_in_progress",
            Self::RotationIncomplete => "rotation_incomplete",
            Self::Locked => "locked",
            Self::UnknownOperation => "unknown_operation",
            Self::NotOffered => "not_offered",
            Self::InteractionNotAllowed => "interaction_not_allowed",
            Self::GateSeamUnavailable => "gate_mac_unavailable",
            Self::GateStateInvalid => "gate_state_invalid",
            Self::RotationFailed => "rotation_failed",
            Self::Io => "io",
        }
    }
}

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
