//! The gate's `status` and `doctor` surfaces (design §5.11, §6.6).
//!
//! Two documents come out of this module and nothing else: the `access status`
//! JSON ([`AccessStatusJson`], wired by slice S8) and the `doctor` rows the
//! gate owns. Both use [`EffectiveGate`] for policy state; `access status`
//! reports the policy-effective approval method, while `doctor` also exposes
//! diagnostics about the process's platform primitive.
//!
//! The labels are part of the product contract: a downgrade must be visible as
//! `off (unauthenticated)` and the weaker fallback as
//! `device_password (weaker than Touch ID)` (D2, §4.3). Nothing here reads the
//! environment or a file.

use super::json::{
    AccessStatusJson, ApprovalAvailability, CapabilitiesJson, KeychainStatusJson, ValueGateState,
};
use super::policy::{EffectiveGate, GateOrigin};

/// Severity of one `doctor` row, in the CLI's vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RowStatus {
    /// Nothing to report.
    Ok,
    /// The configuration is accepted but the person should know.
    Warn,
    /// A precondition of the gate is broken; `doctor` exits non-zero (T-S4a).
    Fail,
}

impl RowStatus {
    /// The `doctor` JSON spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// One `doctor` row owned by the gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateRow {
    /// Stable check id (`security.*`).
    pub id: &'static str,
    /// Short row label.
    pub name: &'static str,
    /// Verdict.
    pub status: RowStatus,
    /// One sentence; never a value, a length or an environment dump.
    pub message: String,
    /// Optional remediation.
    pub hint: Option<String>,
}

/// Check id of the configured gate state.
pub const VALUE_APPROVAL_ID: &str = "security.value_approval";
/// Check id of the effective gate state (authenticity of `off`).
pub const VALUE_GATE_ID: &str = "security.value_gate";
/// Check id of the approval primitive this process can present.
pub const APPROVAL_ID: &str = "security.approval";
/// Check id of the environment-passphrase precondition (P-A).
pub const PASSPHRASE_ENV_ID: &str = "security.env_passphrase";

fn row(
    id: &'static str,
    name: &'static str,
    status: RowStatus,
    message: impl Into<String>,
) -> GateRow {
    GateRow {
        id,
        name,
        status,
        message: message.into(),
        hint: None,
    }
}

impl GateRow {
    /// Adds a remediation line.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// `value_approval: …` — what the vault says, and which default applied.
///
/// `holds_entries` is whether the vault holds any entry at all; `off` on a vault
/// with entries is a warning, because that is exactly the shape of an unattended
/// agent vault holding more than agent credentials (§5.11).
#[must_use]
pub fn value_approval_row(gate: EffectiveGate, holds_entries: bool) -> GateRow {
    match (gate.state(), gate.origin()) {
        // A failed seal is a `required` state the person must be able to tell
        // apart from a configured one.
        (_, GateOrigin::RejectedUnauthenticated) => row(
            VALUE_APPROVAL_ID,
            "value_approval",
            RowStatus::Ok,
            "required (the configured off state could not be authenticated)",
        ),
        (ValueGateState::Required, _) => row(
            VALUE_APPROVAL_ID,
            "value_approval",
            RowStatus::Ok,
            "required",
        ),
        (ValueGateState::Off, GateOrigin::PlatformDefault) => row(
            VALUE_APPROVAL_ID,
            "value_approval",
            RowStatus::Warn,
            "off (default on this platform; values are not gated)",
        )
        .with_hint(
            "set security.value_approval: required in config.yaml to gate values on this platform",
        ),
        (ValueGateState::Off, _) => {
            let mut row = row(
                VALUE_APPROVAL_ID,
                "value_approval",
                if holds_entries {
                    RowStatus::Warn
                } else {
                    RowStatus::Ok
                },
                "off (configured; unattended vault)",
            );
            if holds_entries {
                row = row.with_hint(
                    "an unattended vault should hold only agent credentials; use a separate vault for values that need approval",
                );
            }
            row
        }
    }
}

/// `value_gate: …` — the effective state plus whether it could be authenticated.
#[must_use]
pub fn value_gate_row(gate: EffectiveGate) -> GateRow {
    if gate.shows_unauthenticated_off() {
        return row(
            VALUE_GATE_ID,
            "value_gate",
            RowStatus::Warn,
            "off (unauthenticated)",
        )
        .with_hint(
            "an explicit off is not sealed by a gate MAC in this build; a hand edit cannot be told from a deliberate setting",
        );
    }
    if !matches!(gate.state(), ValueGateState::Off) {
        return row(VALUE_GATE_ID, "value_gate", RowStatus::Ok, "required");
    }
    row(
        VALUE_GATE_ID,
        "value_gate",
        RowStatus::Ok,
        if gate.is_platform_default_off() {
            "off (platform default)"
        } else {
            "off (authenticated)"
        },
    )
}

/// `approval: …` — the primitive this process can present, with the weaker
/// device-password fallback labelled (D2).
#[must_use]
pub fn approval_row(availability: ApprovalAvailability, reason: Option<&str>) -> GateRow {
    let (status, message) = match availability {
        ApprovalAvailability::TouchId => (RowStatus::Ok, "touch_id (Touch ID)".to_owned()),
        ApprovalAvailability::DevicePassword => (
            RowStatus::Warn,
            "device_password (weaker than Touch ID)".to_owned(),
        ),
        ApprovalAvailability::PassphraseTty => {
            (RowStatus::Ok, "passphrase_tty (/dev/tty)".to_owned())
        }
        ApprovalAvailability::None | ApprovalAvailability::Unavailable => {
            let reason = reason.unwrap_or("no approval method is usable here");
            (RowStatus::Warn, format!("unavailable ({reason})"))
        }
    };
    row(APPROVAL_ID, "approval", status, message)
}

/// `passphrase_env: …` — presence only, never a value (P-A, §5.11).
///
/// A present environment passphrase is a `FAIL`: the gate cannot protect a
/// process that holds the passphrase, so the precondition is claimed violated.
#[must_use]
pub fn passphrase_env_row(present: bool) -> GateRow {
    if present {
        return row(
            PASSPHRASE_ENV_ID,
            "passphrase_env",
            RowStatus::Fail,
            "present (FAIL)",
        )
        .with_hint(
            "unset SYMVAULT_PASSPHRASE and SYMVAULT_ALLOW_ENV_PASSPHRASE on an interactive vault; unattended callers must use a separate vault with security.value_approval: off",
        );
    }
    row(PASSPHRASE_ENV_ID, "passphrase_env", RowStatus::Ok, "absent")
}

/// Builds the `access status` document (§6.6).
///
/// `probe` supplies the raw platform availability only when approval is required.
/// The method in the document is filtered by the same policy as value access.
///
/// `hardening_state` is the §4.4.6 state name; `keychain` is the block slice HK3
/// fills; `capabilities` is the value-command set the caller actually
/// implements (design §7.4 D1). Slice S4 supplies the former as the
/// pre-migration value (`unavailable` until `hardening migrate` exists) and a
/// keyboard-free default block; the caller derives the capability object from
/// its own command table, so no capability can be claimed here.
#[must_use]
pub fn status_document(
    gate: EffectiveGate,
    probe: impl FnOnce() -> ApprovalAvailability,
    hardening_state: impl Into<String>,
    capabilities: CapabilitiesJson,
    keychain: KeychainStatusJson,
) -> AccessStatusJson {
    AccessStatusJson::new(
        gate.state(),
        gate.effective_approval_availability(probe),
        hardening_state,
        capabilities,
        keychain,
    )
}

/// The `value_gate` label `status` prints when the state is off without a MAC,
/// for surfaces that render a sentence instead of the enum.
#[must_use]
pub fn value_gate_label(gate: EffectiveGate) -> String {
    if gate.shows_unauthenticated_off() {
        return "off (unauthenticated)".to_owned();
    }
    gate.state().as_str().to_owned()
}

#[cfg(test)]
mod tests {
    use super::{
        RowStatus, approval_row, passphrase_env_row, status_document, value_approval_row,
        value_gate_label, value_gate_row,
    };
    use crate::config::{ApprovalFallback, ValueApproval};
    use crate::gate::json::{
        ApprovalAvailability, CapabilitiesJson, Capability, HardeningStatus, KeychainStatusJson,
        PassphrasePresence, RotationState, ValueGateState,
    };
    use crate::gate::policy::{EffectiveGate, GateOrigin, GatePlatform, SealCheck};

    fn gate(
        configured: Option<ValueApproval>,
        fallback: Option<ApprovalFallback>,
        platform: GatePlatform,
        seal: SealCheck,
    ) -> EffectiveGate {
        EffectiveGate::resolve(configured, fallback, platform, seal)
    }

    #[test]
    fn a_required_gate_reports_required_on_every_platform() {
        for platform in [
            GatePlatform::MacOs,
            GatePlatform::Linux,
            GatePlatform::Other,
        ] {
            let row = value_approval_row(gate(None, None, platform, SealCheck::Unavailable), true);
            if platform == GatePlatform::Linux {
                assert_eq!(row.status, RowStatus::Warn);
                assert_eq!(
                    row.message,
                    "off (default on this platform; values are not gated)"
                );
            } else {
                assert_eq!(row.status, RowStatus::Ok);
                assert_eq!(row.message, "required");
            }
            assert_eq!(row.id, "security.value_approval");
            assert_eq!(row.name, "value_approval");
        }
    }

    #[test]
    fn a_configured_off_warns_only_when_the_vault_holds_entries() {
        let configured = gate(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Verified,
        );
        let empty = value_approval_row(configured, false);
        assert_eq!(empty.status, RowStatus::Ok);
        assert_eq!(empty.message, "off (configured; unattended vault)");
        assert!(empty.hint.is_none());

        let populated = value_approval_row(configured, true);
        assert_eq!(populated.status, RowStatus::Warn);
        assert!(populated.hint.is_some());
    }

    #[test]
    fn an_unauthenticated_off_is_reported_as_such_and_required_after_a_failed_seal() {
        let unsealed = gate(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Unavailable,
        );
        assert_eq!(value_gate_label(unsealed), "off (unauthenticated)");
        let row = value_gate_row(unsealed);
        assert_eq!(row.status, RowStatus::Warn);
        assert_eq!(row.message, "off (unauthenticated)");

        let failed = gate(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Failed,
        );
        assert_eq!(value_gate_row(failed).message, "required");
        let configured = value_approval_row(failed, true);
        assert_eq!(
            configured.message,
            "required (the configured off state could not be authenticated)"
        );

        let verified = gate(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Verified,
        );
        assert_eq!(value_gate_row(verified).message, "off (authenticated)");
        assert_eq!(value_gate_label(verified), "off");
    }

    #[test]
    fn a_missing_material_off_is_required_but_keeps_the_unauthenticated_label() {
        let rejected = gate(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::NoMaterial,
        );
        assert_eq!(rejected.state(), ValueGateState::Required);
        assert_eq!(rejected.origin(), GateOrigin::RejectedUnauthenticated);
        assert_eq!(value_gate_label(rejected), "off (unauthenticated)");
        let row = value_gate_row(rejected);
        assert_eq!(row.status, RowStatus::Warn);
        assert_eq!(row.message, "off (unauthenticated)");
        assert_eq!(
            value_approval_row(rejected, false).message,
            "required (the configured off state could not be authenticated)"
        );
    }

    #[test]
    fn the_weaker_fallback_is_labelled_and_an_unavailable_method_names_a_reason() {
        let weaker = approval_row(ApprovalAvailability::DevicePassword, None);
        assert_eq!(weaker.status, RowStatus::Warn);
        assert_eq!(weaker.message, "device_password (weaker than Touch ID)");
        assert_eq!(weaker.id, "security.approval");

        assert_eq!(
            approval_row(ApprovalAvailability::TouchId, None).message,
            "touch_id (Touch ID)"
        );
        assert_eq!(
            approval_row(ApprovalAvailability::PassphraseTty, None).message,
            "passphrase_tty (/dev/tty)"
        );
        let unavailable = approval_row(ApprovalAvailability::Unavailable, Some("no GUI session"));
        assert_eq!(unavailable.status, RowStatus::Warn);
        assert_eq!(unavailable.message, "unavailable (no GUI session)");
        assert_eq!(
            approval_row(ApprovalAvailability::Unavailable, None).message,
            "unavailable (no approval method is usable here)"
        );
    }

    #[test]
    fn a_present_environment_passphrase_is_a_fail_and_never_prints_a_value() {
        let present = passphrase_env_row(true);
        assert_eq!(present.status, RowStatus::Fail);
        assert_eq!(present.message, "present (FAIL)");
        assert_eq!(present.name, "passphrase_env");
        assert!(present.hint.is_some());
        let absent = passphrase_env_row(false);
        assert_eq!(absent.status, RowStatus::Ok);
        assert_eq!(absent.message, "absent");
    }

    #[test]
    fn the_status_document_carries_the_gate_the_availability_and_no_idle_lock() {
        let required_capabilities = CapabilitiesJson::from_capabilities([
            Capability::Fields,
            Capability::Reveal,
            Capability::Totp,
        ]);
        let required = gate(None, None, GatePlatform::MacOs, SealCheck::Unavailable);
        let keychain = KeychainStatusJson {
            hardening: HardeningStatus::Unavailable,
            origin: "fresh".into(),
            passphrase_presence: PassphrasePresence::Absent,
            presence_slots: 0,
            generation: 0,
            rotation: RotationState::None,
            legacy_pending: 0,
        };
        let document = status_document(
            required,
            || ApprovalAvailability::TouchId,
            "unavailable",
            required_capabilities,
            keychain,
        );
        let json = document.to_json();
        assert!(json.contains("\"value_gate\":\"required\""), "{json}");
        assert!(json.contains("\"approval\":\"touch_id\""), "{json}");
        assert!(json.contains("\"idle_lock\":\"none\""), "{json}");
        // The S8 command table implements exactly these three; `copy`, `set`
        // and `create` stay false until S9/S10 register them (D1 reads it).
        assert!(
            json.contains("\"capabilities\":{\"fields\":true,\"reveal\":true,\"copy\":false,\"totp\":true,\"set\":false,\"create\":false}"),
            "{json}"
        );

        let off = status_document(
            gate(
                Some(ValueApproval::Off),
                Some(ApprovalFallback::None),
                GatePlatform::Linux,
                SealCheck::Verified,
            ),
            || panic!("gate off must not probe the platform"),
            "unavailable",
            required_capabilities,
            KeychainStatusJson {
                hardening: HardeningStatus::Unavailable,
                origin: "fresh".into(),
                passphrase_presence: PassphrasePresence::Absent,
                presence_slots: 0,
                generation: 0,
                rotation: RotationState::None,
                legacy_pending: 0,
            },
        );
        let json = off.to_json();
        assert!(json.contains("\"value_gate\":\"off\""), "{json}");
        assert!(json.contains("\"approval\":\"none\""), "{json}");
        // The capability object describes the binary, not the gate state.
        assert!(json.contains("\"fields\":true"), "{json}");
    }
}
