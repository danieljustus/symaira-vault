//! The gate's error taxonomy, its stable reason codes and its exit classes.
//!
//! Reason codes are the `code` values of the `access` JSON error envelope and
//! the suffix of the audit rows; they are API, not log text. Exit classes come
//! from the process contract in [`crate::error::ExitCode`] and follow
//! `docs/cli-exit-codes.md`: 1 general/state drift, 2 not found, 5 approval or
//! permission refusal, 9 invalid input.

use std::fmt;

use crate::error::ExitCode;

/// A refusal or failure produced by the pure gate core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateError {
    /// A manifest target's ciphertext changed, appeared or vanished between
    /// hashing and release (TOCTOU), or the enumerated set drifted.
    EntryChanged,
    /// A subject digest (for example `config.yaml`) changed after the grant.
    ConfigChanged,
    /// The persisted OAuth request changed between the prompt and the handoff,
    /// or the handoff names a manifest that was not the approved one.
    OAuthFlowChanged,
    /// A persisted OAuth flow record is not a valid pending flow: wrong schema,
    /// another `flow_id`, expired, an unknown key, or a MAC that does not
    /// verify (design §5.12.3 step 1, exit 9).
    OAuthFlowInvalid,
    /// The audit row could not be appended; value release is fail-closed.
    AuditUnavailable,
    /// No approval primitive is usable in this process or on this platform.
    ApprovalUnavailable,
    /// A prompt is already in flight, the rate limit is exhausted or the
    /// limiter is cooling down. The operation was refused without blocking.
    ApprovalBusy,
    /// The user declined the prompt, or a request was denied by policy that
    /// cannot release a value.
    ApprovalDenied,
    /// The prompt deadline elapsed before an answer arrived.
    ApprovalTimeout,
    /// The policy engine issued a deny for this operation.
    PolicyDenied,
    /// The requested field is not present on the entry.
    FieldNotFound,
    /// The field exists but is not a scalar; only the field's own operation
    /// (for example a TOTP code) may release anything.
    FieldNotScalar,
    /// The field exists but its kind cannot be released by this operation.
    FieldNotRevealable,
    /// An `--expect-version` argument was not a 16-hex-character token.
    InvalidVersionToken,
    /// A manifest was built with no targets, or with a target that cannot be
    /// re-checked.
    InvalidManifest,
    /// The operating system refused to provide random bytes for a request id.
    RandomUnavailable,
}

impl GateError {
    /// Stable machine-readable code for the JSON envelope and the audit trail.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::EntryChanged => "entry_changed",
            Self::ConfigChanged => "config_changed",
            Self::OAuthFlowChanged => "oauth_flow_changed",
            Self::OAuthFlowInvalid => "oauth_flow_invalid",
            Self::AuditUnavailable => "audit_unavailable",
            Self::ApprovalUnavailable => "approval_unavailable",
            Self::ApprovalBusy => "approval_busy",
            Self::ApprovalDenied => "approval_denied",
            Self::ApprovalTimeout => "approval_timeout",
            Self::PolicyDenied => "policy_denied",
            Self::FieldNotFound => "field_not_found",
            Self::FieldNotScalar => "field_not_scalar",
            Self::FieldNotRevealable => "field_not_revealable",
            Self::InvalidVersionToken => "invalid_version",
            Self::InvalidManifest => "invalid_manifest",
            Self::RandomUnavailable => "random_unavailable",
        }
    }

    /// Process exit class for this refusal.
    #[must_use]
    pub const fn exit_code(self) -> ExitCode {
        match self {
            Self::EntryChanged | Self::ConfigChanged | Self::AuditUnavailable => ExitCode::General,
            Self::RandomUnavailable => ExitCode::General,
            Self::FieldNotFound => ExitCode::NotFound,
            Self::ApprovalUnavailable
            | Self::ApprovalBusy
            | Self::ApprovalDenied
            | Self::ApprovalTimeout
            | Self::PolicyDenied => ExitCode::PermissionDenied,
            Self::FieldNotScalar
            | Self::FieldNotRevealable
            | Self::InvalidVersionToken
            | Self::InvalidManifest
            | Self::OAuthFlowChanged
            | Self::OAuthFlowInvalid => ExitCode::InvalidInput,
        }
    }

    /// Numeric exit status, as the CLI writes it.
    #[must_use]
    pub const fn exit_status(self) -> u8 {
        self.exit_code().value()
    }

    /// Returns whether the failure means the caller may retry unchanged.
    ///
    /// Busy, timeout and unavailable approvals are retryable; a denial, a
    /// policy refusal and a changed entry are not.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::ApprovalBusy | Self::ApprovalTimeout | Self::ApprovalUnavailable
        )
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EntryChanged => "entry changed while approval was pending",
            Self::ConfigChanged => "configuration changed while approval was pending",
            Self::OAuthFlowChanged => "the OAuth request changed while approval was pending",
            Self::OAuthFlowInvalid => {
                "the pending OAuth flow is not valid: re-read it and start the authorization again"
            }
            Self::AuditUnavailable => "the approval audit trail is unavailable",
            Self::ApprovalUnavailable => "approval is unavailable in this process",
            Self::ApprovalBusy => "another approval is pending; retry shortly",
            Self::ApprovalDenied => "the approval was denied",
            Self::ApprovalTimeout => "the approval prompt timed out",
            Self::PolicyDenied => "policy denies this operation",
            Self::FieldNotFound => "the requested field does not exist",
            Self::FieldNotScalar => "the requested field is not a scalar",
            Self::FieldNotRevealable => "the requested field cannot be revealed",
            Self::InvalidVersionToken => "invalid version token: expected 16 hex characters",
            Self::InvalidManifest => "invalid approval manifest",
            Self::RandomUnavailable => "random bytes are unavailable",
        })
    }
}

impl std::error::Error for GateError {}

impl From<GateError> for ExitCode {
    fn from(error: GateError) -> Self {
        error.exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::GateError;
    use crate::error::ExitCode;

    const ALL: [GateError; 16] = [
        GateError::EntryChanged,
        GateError::ConfigChanged,
        GateError::OAuthFlowChanged,
        GateError::OAuthFlowInvalid,
        GateError::AuditUnavailable,
        GateError::ApprovalUnavailable,
        GateError::ApprovalBusy,
        GateError::ApprovalDenied,
        GateError::ApprovalTimeout,
        GateError::PolicyDenied,
        GateError::FieldNotFound,
        GateError::FieldNotScalar,
        GateError::FieldNotRevealable,
        GateError::InvalidVersionToken,
        GateError::InvalidManifest,
        GateError::RandomUnavailable,
    ];

    #[test]
    fn reason_codes_are_unique_snake_case_and_match_the_design() {
        let mut seen = Vec::new();
        for error in ALL {
            let reason = error.reason();
            assert_eq!(reason, reason.to_lowercase(), "{reason} must be lowercase");
            assert!(
                reason.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{reason} must be snake_case"
            );
            assert!(!seen.contains(&reason), "duplicate reason {reason}");
            seen.push(reason);
        }
        // Codes fixed by design §5.6/§6.2/§6.6 must keep their exact spelling.
        assert_eq!(GateError::EntryChanged.reason(), "entry_changed");
        assert_eq!(GateError::ApprovalBusy.reason(), "approval_busy");
        assert_eq!(GateError::ApprovalTimeout.reason(), "approval_timeout");
        assert_eq!(
            GateError::ApprovalUnavailable.reason(),
            "approval_unavailable"
        );
        assert_eq!(GateError::AuditUnavailable.reason(), "audit_unavailable");
        assert_eq!(GateError::ConfigChanged.reason(), "config_changed");
        assert_eq!(GateError::FieldNotFound.reason(), "field_not_found");
        assert_eq!(GateError::FieldNotScalar.reason(), "field_not_scalar");
        assert_eq!(
            GateError::FieldNotRevealable.reason(),
            "field_not_revealable"
        );
    }

    #[test]
    fn exit_classes_follow_the_process_contract() {
        assert_eq!(GateError::EntryChanged.exit_status(), 1);
        assert_eq!(GateError::ConfigChanged.exit_status(), 1);
        assert_eq!(GateError::AuditUnavailable.exit_status(), 1);
        assert_eq!(GateError::FieldNotFound.exit_status(), 2);
        for refusal in [
            GateError::ApprovalUnavailable,
            GateError::ApprovalBusy,
            GateError::ApprovalDenied,
            GateError::ApprovalTimeout,
            GateError::PolicyDenied,
        ] {
            assert_eq!(refusal.exit_code(), ExitCode::PermissionDenied);
            assert_eq!(refusal.exit_status(), 5);
        }
        for invalid in [
            GateError::FieldNotScalar,
            GateError::FieldNotRevealable,
            GateError::InvalidVersionToken,
            GateError::InvalidManifest,
            GateError::OAuthFlowChanged,
            GateError::OAuthFlowInvalid,
        ] {
            assert_eq!(invalid.exit_code(), ExitCode::InvalidInput);
            assert_eq!(invalid.exit_status(), 9);
        }
    }

    #[test]
    fn only_transient_refusals_are_retryable() {
        let retryable: Vec<&str> = ALL
            .into_iter()
            .filter(|error| error.is_retryable())
            .map(GateError::reason)
            .collect();
        assert_eq!(
            retryable,
            vec!["approval_unavailable", "approval_busy", "approval_timeout"]
        );
        assert!(!GateError::ApprovalDenied.is_retryable());
        assert!(!GateError::EntryChanged.is_retryable());
    }

    #[test]
    fn every_error_displays_a_non_empty_sentence() {
        for error in ALL {
            let text = error.to_string();
            assert!(!text.is_empty());
            assert!(!text.contains(error.reason()), "{text} must be prose");
        }
    }
}
