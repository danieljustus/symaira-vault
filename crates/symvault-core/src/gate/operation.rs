//! The gated operation vocabulary, request ids, approval methods and outcomes.
//!
//! The list is closed on purpose: an operation that does not appear here cannot
//! be presented to the approval prompt, so adding a value-releasing surface
//! requires an explicit edit of [`GateOperation::ALL`] and of the
//! `docs/audit-schema.md` row that names it.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::error::GateError;

/// Every operation that needs its own approval (design §5.1, "Operations").
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateOperation {
    Reveal,
    RevealEntry,
    Copy,
    Totp,
    Run,
    Export,
    Edit,
    FileExport,
    FileUse,
    SearchValues,
    Broker,
    ThirdPartySend,
    AccessGrant,
    ConfigReveal,
    ConfigDowngrade,
    BackupSecrets,
    TemplateRender,
    TuiDisplay,
    TuiCopy,
    Payment,
    Autotype,
    Fetch,
    SecretUnseal,
    FfiRead,
    AuthChange,
    Migrate,
    HardeningPurge,
    OAuthGrant,
}

impl GateOperation {
    /// Every operation, in design order.
    pub const ALL: [Self; 28] = [
        Self::Reveal,
        Self::RevealEntry,
        Self::Copy,
        Self::Totp,
        Self::Run,
        Self::Export,
        Self::Edit,
        Self::FileExport,
        Self::FileUse,
        Self::SearchValues,
        Self::Broker,
        Self::ThirdPartySend,
        Self::AccessGrant,
        Self::ConfigReveal,
        Self::ConfigDowngrade,
        Self::BackupSecrets,
        Self::TemplateRender,
        Self::TuiDisplay,
        Self::TuiCopy,
        Self::Payment,
        Self::Autotype,
        Self::Fetch,
        Self::SecretUnseal,
        Self::FfiRead,
        Self::AuthChange,
        Self::Migrate,
        Self::HardeningPurge,
        Self::OAuthGrant,
    ];

    /// Stable name used in audit rows, JSON and prompts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reveal => "reveal",
            Self::RevealEntry => "reveal_entry",
            Self::Copy => "copy",
            Self::Totp => "totp",
            Self::Run => "run",
            Self::Export => "export",
            Self::Edit => "edit",
            Self::FileExport => "file_export",
            Self::FileUse => "file_use",
            Self::SearchValues => "search_values",
            Self::Broker => "broker",
            Self::ThirdPartySend => "third_party_send",
            Self::AccessGrant => "access_grant",
            Self::ConfigReveal => "config_reveal",
            Self::ConfigDowngrade => "config_downgrade",
            Self::BackupSecrets => "backup_secrets",
            Self::TemplateRender => "template_render",
            Self::TuiDisplay => "tui_display",
            Self::TuiCopy => "tui_copy",
            Self::Payment => "payment",
            Self::Autotype => "autotype",
            Self::Fetch => "fetch",
            Self::SecretUnseal => "secret_unseal",
            Self::FfiRead => "ffi_read",
            Self::AuthChange => "auth_change",
            Self::Migrate => "migrate",
            Self::HardeningPurge => "hardening_purge",
            Self::OAuthGrant => "oauth_grant",
        }
    }

    /// Resolves the stable name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.as_str() == value)
    }

    /// Returns whether the operation's manifest covers more than one entry, so
    /// the post-grant check must also compare the enumerated set (design §5.6).
    #[must_use]
    pub const fn is_bulk(self) -> bool {
        matches!(
            self,
            Self::Export
                | Self::SearchValues
                | Self::AccessGrant
                | Self::BackupSecrets
                | Self::RevealEntry
        )
    }

    /// Returns whether the operation's subject is a non-vault file whose digest
    /// is bound by the manifest (`config.yaml`, a template, the OAuth record).
    #[must_use]
    pub const fn has_file_subject(self) -> bool {
        matches!(
            self,
            Self::ConfigReveal
                | Self::ConfigDowngrade
                | Self::TemplateRender
                | Self::OAuthGrant
                | Self::AuthChange
        )
    }

    /// The audit action for one stage of this operation (design §6.5).
    ///
    /// Approval stages are `approval.<op>.requested|granted|denied`; the
    /// release stage is `<op>.released`.
    #[must_use]
    pub fn audit_action(self, stage: AuditStage) -> String {
        match stage {
            AuditStage::Requested => format!("approval.{}.requested", self.as_str()),
            AuditStage::Granted => format!("approval.{}.granted", self.as_str()),
            AuditStage::Denied => format!("approval.{}.denied", self.as_str()),
            AuditStage::Released => format!("{}.released", self.as_str()),
        }
    }
}

impl fmt::Display for GateOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The stage of one operation that an audit row records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditStage {
    Requested,
    Granted,
    Denied,
    Released,
}

impl AuditStage {
    /// Stable suffix of the audit action.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::Released => "released",
        }
    }
}

/// Length in hex characters of a request id.
pub const REQUEST_ID_HEX_LEN: usize = 32;

/// Correlates every audit row and every target of one operation.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(String);

impl RequestId {
    /// Generates a 128-bit id from the operating system's random source.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::RandomUnavailable`] when the OS source fails.
    pub fn generate() -> Result<Self, GateError> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| GateError::RandomUnavailable)?;
        let mut value = String::with_capacity(REQUEST_ID_HEX_LEN);
        for byte in bytes {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            value.push(char::from(HEX[usize::from(byte >> 4)]));
            value.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(Self(value))
    }

    /// Parses a 32-hex-character id, normalising letter case.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidManifest`] unless the input is exactly
    /// [`REQUEST_ID_HEX_LEN`] hex characters.
    pub fn parse(value: &str) -> Result<Self, GateError> {
        if value.len() != REQUEST_ID_HEX_LEN || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(GateError::InvalidManifest);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// The id as 32 lowercase hex characters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// How the approval was obtained (design §6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMethod {
    TouchId,
    DevicePassword,
    PassphraseTty,
    None,
}

impl ApprovalMethod {
    /// Stable name used by `status` and the audit trail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TouchId => "touch_id",
            Self::DevicePassword => "device_password",
            Self::PassphraseTty => "passphrase_tty",
            Self::None => "none",
        }
    }

    /// Returns whether the method is weaker than Touch ID, so every surface can
    /// label it (design D2/D9).
    #[must_use]
    pub const fn is_weaker(self) -> bool {
        matches!(self, Self::DevicePassword)
    }

    /// Returns whether this method may approve an operation that is not a direct
    /// CLI call. The TTY passphrase is a direct-CLI-only route (design §6.3).
    #[must_use]
    pub const fn is_interactive_only(self) -> bool {
        matches!(self, Self::PassphraseTty)
    }
}

/// The outcome the platform prompt reports back to the limiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalOutcome {
    Approved,
    Denied,
    Cancelled,
    Timeout,
}

impl ApprovalOutcome {
    /// Returns whether this outcome counts as a non-approval for the streak.
    #[must_use]
    pub const fn is_non_approval(self) -> bool {
        !matches!(self, Self::Approved)
    }

    /// Stable name for the audit trail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
        }
    }

    /// The refusal this outcome produces when it is not an approval.
    #[must_use]
    pub const fn refusal(self) -> Option<GateError> {
        match self {
            Self::Approved => None,
            Self::Denied | Self::Cancelled => Some(GateError::ApprovalDenied),
            Self::Timeout => Some(GateError::ApprovalTimeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ApprovalMethod, ApprovalOutcome, AuditStage, GateOperation, RequestId};

    #[test]
    fn the_operation_list_is_closed_unique_and_round_trips() {
        assert_eq!(GateOperation::ALL.len(), 28);
        let mut names = Vec::new();
        for operation in GateOperation::ALL {
            let name = operation.as_str();
            assert!(!names.contains(&name), "duplicate operation {name}");
            names.push(name);
            assert_eq!(GateOperation::parse(name), Some(operation));
            assert_eq!(operation.to_string(), name);
            assert!(name.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
        }
        assert_eq!(GateOperation::parse("reveal-everything"), None);
        assert_eq!(GateOperation::parse(""), None);
        assert_eq!(GateOperation::parse("Reveal"), None);
    }

    #[test]
    fn bulk_and_file_subject_sets_are_explicit() {
        let bulk: Vec<&str> = GateOperation::ALL
            .into_iter()
            .filter(|operation| operation.is_bulk())
            .map(GateOperation::as_str)
            .collect();
        assert_eq!(
            bulk,
            vec![
                "reveal_entry",
                "export",
                "search_values",
                "access_grant",
                "backup_secrets"
            ]
        );
        let files: Vec<&str> = GateOperation::ALL
            .into_iter()
            .filter(|operation| operation.has_file_subject())
            .map(GateOperation::as_str)
            .collect();
        assert_eq!(
            files,
            vec![
                "config_reveal",
                "config_downgrade",
                "template_render",
                "auth_change",
                "oauth_grant"
            ]
        );
    }

    #[test]
    fn audit_actions_match_the_documented_shapes() {
        assert_eq!(
            GateOperation::Reveal.audit_action(AuditStage::Requested),
            "approval.reveal.requested"
        );
        assert_eq!(
            GateOperation::Reveal.audit_action(AuditStage::Granted),
            "approval.reveal.granted"
        );
        assert_eq!(
            GateOperation::Reveal.audit_action(AuditStage::Denied),
            "approval.reveal.denied"
        );
        assert_eq!(
            GateOperation::Reveal.audit_action(AuditStage::Released),
            "reveal.released"
        );
        assert_eq!(AuditStage::Granted.as_str(), "granted");
    }

    #[test]
    fn request_ids_are_32_hex_and_parse_case_insensitively() {
        let id = RequestId::generate().expect("random id");
        assert_eq!(id.as_str().len(), 32);
        assert!(id.as_str().bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(
            RequestId::parse(&id.as_str().to_ascii_uppercase()).expect("parsed"),
            id
        );
        assert!(RequestId::generate().expect("random id") != id);
        let bad_ids = vec![
            String::new(),
            "abc".to_owned(),
            "0".repeat(31),
            "0".repeat(33),
            format!("{}z", "0".repeat(31)),
            " 23456789abcdef0123456789abcdef".to_owned(),
        ];
        for bad in bad_ids {
            assert!(RequestId::parse(&bad).is_err(), "{bad:?} must not parse");
        }
    }

    #[test]
    fn approval_methods_are_labelled_and_scoped() {
        assert_eq!(ApprovalMethod::TouchId.as_str(), "touch_id");
        assert_eq!(ApprovalMethod::DevicePassword.as_str(), "device_password");
        assert_eq!(ApprovalMethod::PassphraseTty.as_str(), "passphrase_tty");
        assert_eq!(ApprovalMethod::None.as_str(), "none");
        assert!(ApprovalMethod::DevicePassword.is_weaker());
        assert!(!ApprovalMethod::TouchId.is_weaker());
        assert!(ApprovalMethod::PassphraseTty.is_interactive_only());
    }

    #[test]
    fn outcomes_map_to_the_documented_refusals() {
        assert_eq!(ApprovalOutcome::Approved.refusal(), None);
        assert!(!ApprovalOutcome::Approved.is_non_approval());
        assert!(ApprovalOutcome::Denied.is_non_approval());
        assert!(ApprovalOutcome::Cancelled.is_non_approval());
        assert!(ApprovalOutcome::Timeout.is_non_approval());
        assert_eq!(
            ApprovalOutcome::Timeout.refusal().map(|e| e.reason()),
            Some("approval_timeout")
        );
        assert_eq!(
            ApprovalOutcome::Cancelled.refusal().map(|e| e.reason()),
            Some("approval_denied")
        );
    }
}
