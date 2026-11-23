//! Field-kind policy: which field can release what, and with which refusal.
//!
//! The rules are deny-by-default. A field the store does not describe (missing
//! name, or a kind this build does not know) refuses with
//! [`FieldRefusal::NotFound`] / [`FieldRefusal::NotRevealable`] and never falls
//! back to "release it anyway".
//!
//! The checks run **after** the approval and on the decrypted snapshot
//! (design §6.2). They are pure so the same rules cover the CLI, MCP, the FFI
//! read of F23 and the Desktop caller.

use serde::{Deserialize, Serialize};

use super::error::GateError;

/// The entry field kinds of the metadata allow-list (design §5.10).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    String,
    Totp,
    Attachment,
    Object,
}

impl FieldKind {
    /// Stable name in `access fields` and every ungated projection.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Totp => "totp",
            Self::Attachment => "attachment",
            Self::Object => "object",
        }
    }

    /// Resolves a stored kind. Unknown kinds are `None`, never coerced.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "string" => Some(Self::String),
            "totp" => Some(Self::Totp),
            "attachment" => Some(Self::Attachment),
            "object" => Some(Self::Object),
            _ => None,
        }
    }

    /// Returns whether `access fields` may report this field as revealable.
    ///
    /// An object is structural (it has no single scalar) and an attachment is
    /// reached through `file get`, not through a value release.
    #[must_use]
    pub const fn is_revealable(self) -> bool {
        matches!(self, Self::String | Self::Totp)
    }
}

/// What the caller wants to do with one field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldAccess {
    /// `access reveal`, MCP `get_entry` value, FFI `ffi_read`, `tui_display`.
    RevealScalar,
    /// `access copy` and `tui_copy`.
    CopyScalar,
    /// `access totp` — one approval per generated code.
    TotpCode,
    /// `file get` / `file_use`: the attachment's bytes, never a scalar.
    Attachment,
}

impl FieldAccess {
    /// Stable name for the audit row and the refusal message.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RevealScalar => "reveal",
            Self::CopyScalar => "copy",
            Self::TotpCode => "totp",
            Self::Attachment => "attachment",
        }
    }

    /// The operation this access belongs to when no other operation is named.
    #[must_use]
    pub const fn requires_scalar(self) -> bool {
        matches!(self, Self::RevealScalar | Self::CopyScalar)
    }
}

/// What the policy allows, once the field checks pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Releasable {
    /// One scalar string value.
    Scalar,
    /// A generated TOTP code (digits, period, algorithm — never the seed).
    TotpCode,
    /// Attachment metadata and bytes, reached through the file path.
    Attachment,
}

impl Releasable {
    /// Stable name for the receipt.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::TotpCode => "totp",
            Self::Attachment => "attachment",
        }
    }
}

/// Why the field check refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldRefusal {
    /// The field name is not present on the decrypted entry.
    NotFound,
    /// The field is not a scalar, so `reveal`/`copy` cannot return it.
    NotScalar,
    /// The field kind cannot be released through this access at all.
    NotRevealable,
}

impl FieldRefusal {
    /// The gate error this refusal maps to.
    #[must_use]
    pub const fn error(self) -> GateError {
        match self {
            Self::NotFound => GateError::FieldNotFound,
            Self::NotScalar => GateError::FieldNotScalar,
            Self::NotRevealable => GateError::FieldNotRevealable,
        }
    }
}

impl From<FieldRefusal> for GateError {
    fn from(refusal: FieldRefusal) -> Self {
        refusal.error()
    }
}

/// Decides what one field access releases.
///
/// `kind` is the stored kind; `None` means the field name was absent, or the
/// stored kind is outside [`FieldKind`] and therefore unclassified.
///
/// # Errors
///
/// Returns [`FieldRefusal`] mapped onto the matching [`GateError`].
pub fn check(kind: Option<FieldKind>, access: FieldAccess) -> Result<Releasable, GateError> {
    let Some(kind) = kind else {
        return Err(FieldRefusal::NotFound.into());
    };
    match access {
        FieldAccess::RevealScalar | FieldAccess::CopyScalar => match kind {
            FieldKind::String => Ok(Releasable::Scalar),
            // A secret seed is not a scalar: the only release is a fresh code.
            FieldKind::Totp => Err(FieldRefusal::NotScalar.into()),
            FieldKind::Attachment | FieldKind::Object => Err(FieldRefusal::NotRevealable.into()),
        },
        FieldAccess::TotpCode => match kind {
            FieldKind::Totp | FieldKind::Object | FieldKind::String => Ok(Releasable::TotpCode),
            FieldKind::Attachment => Err(FieldRefusal::NotRevealable.into()),
        },
        FieldAccess::Attachment => match kind {
            FieldKind::Attachment => Ok(Releasable::Attachment),
            _ => Err(FieldRefusal::NotRevealable.into()),
        },
    }
}

/// Returns whether the field kind may appear in the ungated `fields` projection
/// with `revealable: true`.
#[must_use]
pub fn is_revealable(kind: Option<FieldKind>) -> bool {
    kind.is_some_and(FieldKind::is_revealable)
}

#[cfg(test)]
mod tests {
    use super::{FieldAccess, FieldKind, FieldRefusal, Releasable, check, is_revealable};
    use crate::gate::GateError;

    #[test]
    fn kinds_round_trip_and_unknown_kinds_are_not_revealable() {
        for kind in [
            FieldKind::String,
            FieldKind::Totp,
            FieldKind::Attachment,
            FieldKind::Object,
        ] {
            assert_eq!(FieldKind::parse(kind.as_str()), Some(kind));
        }
        for unknown in ["", "String", "boolean", "array", "totp_seed"] {
            assert_eq!(FieldKind::parse(unknown), None, "{unknown:?}");
            assert!(!is_revealable(FieldKind::parse(unknown)));
        }
        assert!(is_revealable(Some(FieldKind::String)));
        assert!(is_revealable(Some(FieldKind::Totp)));
        assert!(!is_revealable(Some(FieldKind::Object)));
        assert!(!is_revealable(Some(FieldKind::Attachment)));
    }

    #[test]
    fn a_missing_or_unclassified_field_is_not_found_never_released() {
        for access in [
            FieldAccess::RevealScalar,
            FieldAccess::CopyScalar,
            FieldAccess::TotpCode,
            FieldAccess::Attachment,
        ] {
            assert_eq!(
                check(None, access).map_err(|e| e.reason()),
                Err(FieldRefusal::NotFound.error().reason())
            );
        }
    }

    #[test]
    fn reveal_and_copy_accept_only_strings() {
        assert_eq!(
            check(Some(FieldKind::String), FieldAccess::RevealScalar),
            Ok(Releasable::Scalar)
        );
        assert_eq!(
            check(Some(FieldKind::String), FieldAccess::CopyScalar),
            Ok(Releasable::Scalar)
        );
        assert_eq!(
            check(Some(FieldKind::Totp), FieldAccess::RevealScalar),
            Err(GateError::FieldNotScalar)
        );
        assert_eq!(
            check(Some(FieldKind::Object), FieldAccess::RevealScalar),
            Err(GateError::FieldNotRevealable)
        );
        assert_eq!(
            check(Some(FieldKind::Attachment), FieldAccess::CopyScalar),
            Err(GateError::FieldNotRevealable)
        );
    }

    #[test]
    fn totp_releases_a_code_for_seed_shapes_only() {
        assert_eq!(
            check(Some(FieldKind::Totp), FieldAccess::TotpCode),
            Ok(Releasable::TotpCode)
        );
        assert_eq!(
            check(Some(FieldKind::Object), FieldAccess::TotpCode),
            Ok(Releasable::TotpCode)
        );
        assert_eq!(
            check(Some(FieldKind::String), FieldAccess::TotpCode),
            Ok(Releasable::TotpCode)
        );
        assert_eq!(
            check(Some(FieldKind::Attachment), FieldAccess::TotpCode),
            Err(GateError::FieldNotRevealable)
        );
    }

    #[test]
    fn attachment_access_accepts_only_attachments() {
        assert_eq!(
            check(Some(FieldKind::Attachment), FieldAccess::Attachment),
            Ok(Releasable::Attachment)
        );
        assert_eq!(
            check(Some(FieldKind::String), FieldAccess::Attachment),
            Err(GateError::FieldNotRevealable)
        );
        assert_eq!(
            check(Some(FieldKind::Object), FieldAccess::Attachment),
            Err(GateError::FieldNotRevealable)
        );
    }

    #[test]
    fn refusal_codes_are_the_documented_ones() {
        assert_eq!(FieldRefusal::NotFound.error().reason(), "field_not_found");
        assert_eq!(FieldRefusal::NotScalar.error().reason(), "field_not_scalar");
        assert_eq!(
            FieldRefusal::NotRevealable.error().reason(),
            "field_not_revealable"
        );
        assert_eq!(FieldRefusal::NotFound.error().exit_status(), 2);
        assert_eq!(FieldRefusal::NotScalar.error().exit_status(), 9);
        assert_eq!(FieldRefusal::NotRevealable.error().exit_status(), 9);
    }
}
