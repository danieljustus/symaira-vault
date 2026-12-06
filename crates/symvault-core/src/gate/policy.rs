//! Policy resolution for `security.value_approval` (design §5.2, §5.11).
//!
//! The gate is tri-state on disk and platform-dependent when it resolves:
//!
//! | configured | macOS/other | Linux |
//! |---|---|---|
//! | absent | `required` | `off` (`doctor` warns on every run) |
//! | `required` | `required` | `required` (needs `passphrase_tty`) |
//! | `off` | `off`, labelled `(unauthenticated)` until a gate MAC verifies | `off` |
//!
//! "Absent stays absent" is a config rule ([`crate::config::SecurityConfig`]);
//! this module only decides what it means here. There is no environment
//! variable, flag or test hook in this module, so no release path can disable
//! the gate (design §5.2, §8.2 item 5).
//!
//! ## Authenticity of an explicit `off`
//!
//! Design §4.3 seals the gate state with an HMAC under `K_gate` and says that an
//! absent or invalid MAC means `required`. That seal is HK4's slice and does not
//! exist yet, so this module takes a [`SealCheck`] input instead of reading a
//! key: with no gate key in the build the verdict is [`SealCheck::Unavailable`],
//! an explicit `off` is honoured but reported as `off (unauthenticated)`, and a
//! hand edit is therefore visible in `status` and `doctor` rather than silently
//! trusted. HK4 only has to supply [`SealCheck::Verified`] / [`SealCheck::Failed`]
//! here; the resolver's behaviour for those two is already fixed and tested.
//!
//! Nothing here reads a file, a Keychain item or the environment.

use crate::config::{ApprovalFallback, ValueApproval};
use crate::gate::json::{ApprovalAvailability, ValueGateState};

/// Which platform's default applies to an absent key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatePlatform {
    /// macOS: absent means `required` (D2); the Touch ID primitive exists.
    MacOs,
    /// Linux: absent means `off` with a `doctor` warning (D7); `required` needs
    /// the `passphrase_tty` method.
    Linux,
    /// Any other platform: absent means `required`; a `required` gate fails
    /// every value operation with `approval_unavailable` (§5.2).
    Other,
}

impl GatePlatform {
    /// The platform this build runs on.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Self::Other
        }
    }

    /// Stable name for audit rows and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOs => "macos",
            Self::Linux => "linux",
            Self::Other => "other",
        }
    }

    /// Who can approve on this platform, as the `approval_unavailable` refusal
    /// names it: Touch ID on macOS, the passphrase prompt on a terminal on Linux
    /// (`passphrase_tty`, the only Linux method), and nobody elsewhere (§5.2).
    #[must_use]
    pub const fn approver_phrase(self) -> &'static str {
        match self {
            Self::MacOs => "Mac (Touch ID or account password)",
            Self::Linux => "computer (vault passphrase on a terminal)",
            Self::Other => "computer, and this platform has no approval method",
        }
    }
}

/// The part of the `approval_unavailable` refusal that is the same on every
/// platform; callers that classify tool results match on it instead of on the
/// platform-specific approver.
pub const APPROVAL_UNAVAILABLE_MARKER: &str = "needs approval at this ";

/// The design §5.3 sentence for `approval_unavailable` on the platform this
/// build runs on. It names the vault and the agent-vault way out, never a value
/// or a field.
#[must_use]
pub fn approval_unavailable_message(vault: &str) -> String {
    format!(
        "value access on vault \"{vault}\" {APPROVAL_UNAVAILABLE_MARKER}{}. Unattended callers \
         must use a vault with security.value_approval: off — see \
         docs/access-approval.md#agent-vault.",
        GatePlatform::current().approver_phrase()
    )
}

/// The authenticity verdict for the persisted gate state (design §4.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SealCheck {
    /// The MAC verified and the counter matched (HK4).
    Verified,
    /// A MAC was present but did not verify, or the counter replayed (HK4).
    Failed,
    /// This build has no gate key, so an explicit state cannot be authenticated
    /// (slice S4, before HK4).
    Unavailable,
    /// DP is authoritative but the presence-free gate key or counter could not
    /// be read: an explicit `off` resolves to `required` (§4.3, T-HK10) while
    /// `status`/`doctor` keep the honest `off (unauthenticated)` label.
    NoMaterial,
}

impl SealCheck {
    /// Stable name for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
            Self::NoMaterial => "no_material",
        }
    }
}

/// Where the effective value came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateOrigin {
    /// `security.value_approval` was present and valid and was honoured.
    Configured,
    /// The key was absent; the platform default applies.
    PlatformDefault,
    /// The key said `off` but the state could not be authenticated; the gate
    /// resolves to `required` (design §4.3).
    RejectedUnauthenticated,
}

impl GateOrigin {
    /// Stable name for `doctor`/`status` diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::PlatformDefault => "platform_default",
            Self::RejectedUnauthenticated => "rejected_unauthenticated",
        }
    }
}

/// The resolved gate: what this process must do, and why.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveGate {
    state: ValueGateState,
    origin: GateOrigin,
    platform: GatePlatform,
    fallback: Option<ApprovalFallback>,
    seal: SealCheck,
}

impl EffectiveGate {
    /// Resolves the configured state for one platform.
    #[must_use]
    pub const fn resolve(
        configured: Option<ValueApproval>,
        fallback: Option<ApprovalFallback>,
        platform: GatePlatform,
        seal: SealCheck,
    ) -> Self {
        let (state, origin) = match (configured, platform) {
            (None, GatePlatform::Linux) => (ValueGateState::Off, GateOrigin::PlatformDefault),
            (None, GatePlatform::MacOs | GatePlatform::Other) => {
                (ValueGateState::Required, GateOrigin::PlatformDefault)
            }
            (Some(ValueApproval::Required), _) => {
                (ValueGateState::Required, GateOrigin::Configured)
            }
            (Some(ValueApproval::Off), _) => match seal {
                SealCheck::Verified | SealCheck::Unavailable => {
                    (ValueGateState::Off, GateOrigin::Configured)
                }
                SealCheck::Failed | SealCheck::NoMaterial => (
                    ValueGateState::Required,
                    GateOrigin::RejectedUnauthenticated,
                ),
            },
        };
        Self {
            state,
            origin,
            platform,
            fallback,
            seal,
        }
    }

    /// The gate a value operation must apply.
    #[must_use]
    pub const fn state(self) -> ValueGateState {
        self.state
    }

    /// Whether a value operation needs an approval.
    #[must_use]
    pub const fn requires_approval(self) -> bool {
        matches!(self.state, ValueGateState::Required)
    }

    /// Where the value came from.
    #[must_use]
    pub const fn origin(self) -> GateOrigin {
        self.origin
    }

    /// The platform whose default was applied.
    #[must_use]
    pub const fn platform(self) -> GatePlatform {
        self.platform
    }

    /// The configured fallback, if any (D2's default is `device_password` on
    /// macOS and is applied by the caller's composition).
    #[must_use]
    pub const fn approval_fallback(self) -> Option<ApprovalFallback> {
        self.fallback
    }

    /// The seal verdict this resolution used.
    #[must_use]
    pub const fn seal(self) -> SealCheck {
        self.seal
    }

    /// Whether the platform default produced `off` (Linux, design D7).
    #[must_use]
    pub const fn is_platform_default_off(self) -> bool {
        matches!(self.state, ValueGateState::Off)
            && matches!(self.origin, GateOrigin::PlatformDefault)
    }

    /// Whether the state says `off` but no gate MAC could authenticate it
    /// (design §4.3: `status` and `doctor` print `off (unauthenticated)`).
    #[must_use]
    pub const fn is_unauthenticated_off(self) -> bool {
        matches!(self.state, ValueGateState::Off)
            && matches!(self.origin, GateOrigin::Configured)
            && matches!(self.seal, SealCheck::Unavailable)
    }

    /// Whether `status`/`doctor` must still show `off (unauthenticated)`.
    ///
    /// `NoMaterial` is fail-closed for policy (`required`) but keeps the S4
    /// label: the configured `off` is visible without claiming it is trusted.
    #[must_use]
    pub const fn shows_unauthenticated_off(self) -> bool {
        matches!(self.seal, SealCheck::Unavailable | SealCheck::NoMaterial)
            && self.has_configured_off()
    }

    const fn has_configured_off(self) -> bool {
        matches!(self.state, ValueGateState::Off) && matches!(self.origin, GateOrigin::Configured)
            || matches!(self.origin, GateOrigin::RejectedUnauthenticated)
    }

    /// Whether the weaker device-password fallback is allowed.
    ///
    /// `device_password` is the default on macOS when the key is absent (D2);
    /// `none` and `passphrase_tty` never accept it.
    #[must_use]
    pub const fn allows_device_password(self) -> bool {
        !matches!(
            self.fallback,
            Some(ApprovalFallback::None | ApprovalFallback::PassphraseTty)
        )
    }

    /// The method this gate can use now, without presenting an approval.
    ///
    /// `None` means approval is not required; `Unavailable` means approval
    /// is required but the process has no permitted method. A platform's
    /// primary method (Touch ID or a Linux controlling TTY) is not a macOS
    /// fallback. An off gate does not probe the platform at all.
    #[must_use]
    pub fn effective_approval_availability(
        self,
        probe: impl FnOnce() -> ApprovalAvailability,
    ) -> ApprovalAvailability {
        if !self.requires_approval() {
            return ApprovalAvailability::None;
        }
        match probe() {
            ApprovalAvailability::None => ApprovalAvailability::Unavailable,
            ApprovalAvailability::DevicePassword if !self.allows_device_password() => {
                ApprovalAvailability::Unavailable
            }
            availability => availability,
        }
    }

    /// The approval primitive this configuration expects on this platform.
    #[must_use]
    pub const fn expected_method(self) -> ApprovalAvailability {
        match self.platform {
            GatePlatform::MacOs => {
                if self.allows_device_password() {
                    ApprovalAvailability::DevicePassword
                } else {
                    ApprovalAvailability::TouchId
                }
            }
            GatePlatform::Linux => ApprovalAvailability::PassphraseTty,
            GatePlatform::Other => ApprovalAvailability::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        APPROVAL_UNAVAILABLE_MARKER, EffectiveGate, GateOrigin, GatePlatform, SealCheck,
        approval_unavailable_message,
    };
    use crate::config::{ApprovalFallback, ValueApproval};
    use crate::gate::json::ValueGateState;

    #[test]
    fn an_absent_key_is_required_on_macos_and_off_on_linux() {
        let mac = EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable);
        assert_eq!(mac.state(), ValueGateState::Required);
        assert_eq!(mac.origin(), GateOrigin::PlatformDefault);
        assert!(mac.requires_approval());
        assert!(!mac.is_unauthenticated_off());

        let linux = EffectiveGate::resolve(None, None, GatePlatform::Linux, SealCheck::Unavailable);
        assert_eq!(linux.state(), ValueGateState::Off);
        assert!(linux.is_platform_default_off());
        assert!(!linux.requires_approval());

        let other = EffectiveGate::resolve(None, None, GatePlatform::Other, SealCheck::Unavailable);
        assert_eq!(other.state(), ValueGateState::Required);
        assert_eq!(other.origin(), GateOrigin::PlatformDefault);
    }

    #[test]
    fn an_explicit_required_wins_on_every_platform() {
        for platform in [
            GatePlatform::MacOs,
            GatePlatform::Linux,
            GatePlatform::Other,
        ] {
            let gate = EffectiveGate::resolve(
                Some(ValueApproval::Required),
                None,
                platform,
                SealCheck::Unavailable,
            );
            assert_eq!(gate.state(), ValueGateState::Required);
            assert_eq!(gate.origin(), GateOrigin::Configured);
        }
    }

    #[test]
    fn an_explicit_off_is_unauthenticated_until_a_gate_key_exists() {
        let gate = EffectiveGate::resolve(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Unavailable,
        );
        assert_eq!(gate.state(), ValueGateState::Off);
        assert!(gate.is_unauthenticated_off());
        assert!(!gate.is_platform_default_off());

        let verified = EffectiveGate::resolve(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Verified,
        );
        assert_eq!(verified.state(), ValueGateState::Off);
        assert!(!verified.is_unauthenticated_off());
    }

    #[test]
    fn a_failed_seal_turns_off_back_into_required() {
        let gate = EffectiveGate::resolve(
            Some(ValueApproval::Off),
            None,
            GatePlatform::MacOs,
            SealCheck::Failed,
        );
        assert_eq!(gate.state(), ValueGateState::Required);
        assert_eq!(gate.origin(), GateOrigin::RejectedUnauthenticated);
        assert!(gate.requires_approval());
    }

    #[test]
    fn the_fallback_only_weakens_macos_and_only_when_it_is_device_password() {
        let default =
            EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable);
        assert!(default.allows_device_password());
        assert_eq!(
            default.expected_method(),
            crate::gate::json::ApprovalAvailability::DevicePassword
        );

        for fallback in [ApprovalFallback::None, ApprovalFallback::PassphraseTty] {
            let strict = EffectiveGate::resolve(
                Some(ValueApproval::Required),
                Some(fallback),
                GatePlatform::MacOs,
                SealCheck::Unavailable,
            );
            assert!(!strict.allows_device_password());
            assert_eq!(
                strict.expected_method(),
                crate::gate::json::ApprovalAvailability::TouchId
            );
        }

        let linux = EffectiveGate::resolve(
            Some(ValueApproval::Required),
            None,
            GatePlatform::Linux,
            SealCheck::Unavailable,
        );
        assert_eq!(
            linux.expected_method(),
            crate::gate::json::ApprovalAvailability::PassphraseTty
        );
        let other = EffectiveGate::resolve(
            Some(ValueApproval::Required),
            None,
            GatePlatform::Other,
            SealCheck::Unavailable,
        );
        assert_eq!(
            other.expected_method(),
            crate::gate::json::ApprovalAvailability::Unavailable
        );
    }

    #[test]
    fn origin_and_seal_names_are_stable() {
        assert_eq!(GateOrigin::Configured.as_str(), "configured");
        assert_eq!(GateOrigin::PlatformDefault.as_str(), "platform_default");
        assert_eq!(
            GateOrigin::RejectedUnauthenticated.as_str(),
            "rejected_unauthenticated"
        );
        assert_eq!(SealCheck::Verified.as_str(), "verified");
        assert_eq!(SealCheck::Failed.as_str(), "failed");
        assert_eq!(SealCheck::Unavailable.as_str(), "unavailable");
        assert_eq!(SealCheck::NoMaterial.as_str(), "no_material");
        assert_eq!(GatePlatform::MacOs.as_str(), "macos");
        assert_eq!(GatePlatform::Linux.as_str(), "linux");
        assert_eq!(GatePlatform::Other.as_str(), "other");
    }

    #[test]
    fn the_unavailable_refusal_names_the_approver_of_this_platform() {
        // macOS keeps the Touch ID sentence; Linux names the terminal
        // passphrase (#1660), the only Linux method.
        assert!(
            GatePlatform::MacOs
                .approver_phrase()
                .starts_with("Mac (Touch ID")
        );
        assert!(
            GatePlatform::Linux
                .approver_phrase()
                .contains("passphrase on a terminal")
        );
        assert!(!GatePlatform::Linux.approver_phrase().contains("Mac"));
        assert!(
            GatePlatform::Other
                .approver_phrase()
                .contains("no approval method")
        );
        let message = approval_unavailable_message("/v");
        assert!(message.contains(APPROVAL_UNAVAILABLE_MARKER), "{message}");
        assert!(
            message.contains(GatePlatform::current().approver_phrase()),
            "{message}"
        );
        assert!(
            message.contains("security.value_approval: off"),
            "{message}"
        );
    }
}
