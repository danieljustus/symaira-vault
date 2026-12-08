//! Gate-state MAC and counter (design §4.3, slice HK4).
//!
//! `mac = HMAC-SHA-256(K_gate, canonical(vault_id, value_approval,
//! approval_fallback, counter))`. The canonical encoding is deliberately
//! explicit and byte-for-byte pinned by a golden vector: a fixed domain tag,
//! then every field as a four-byte big-endian length followed by its bytes
//! (the counter is its eight-byte big-endian integer). Length prefixes make
//! field-boundary confusion impossible. Verification checks the counter
//! against the authoritative store value and compares tags in constant time.

use std::path::{Component, Path, PathBuf};

use subtle::ConstantTimeEq;

use super::approved::ApprovedCall;
use super::oauth_flow::GateMacKey;
use super::operation::GateOperation;
use super::policy::{GatePlatform, SealCheck};
use crate::config::{ApprovalFallback, ValueApproval};

/// First 16 hex of SHA-256 over the canonical vault path (§4.1). The lexical
/// fallback keeps a not-yet-created path stable within one process.
#[must_use]
pub fn vault_id(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| lexical_canonical(path));
    let text = canonical.to_string_lossy();
    super::sha256_hex(text.as_bytes())[..16].to_owned()
}

fn lexical_canonical(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other.as_os_str()),
        }
    }
    result
}

/// Domain tag of the gate-state MAC. Changing it invalidates every old MAC.
pub const GATE_STATE_DOMAIN: &[u8] = b"symvault-gate-state-v1";
/// Domain tag of the `.hk-migration.json` state-record MAC (issue #1637).
///
/// Separate from [`GATE_STATE_DOMAIN`] so a gate-state MAC can never be replayed
/// as a record MAC (or the reverse): the domain is length-prefixed into the
/// signed bytes.
pub const HK_STATE_DOMAIN: &[u8] = b"symvault-hk-state-v1";
/// Hex-encoded HMAC-SHA-256 tag length.
pub const GATE_MAC_HEX_LEN: usize = 64;

/// The four gate fields bound by §4.3.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateState {
    /// First 16 hex characters of the canonical vault path's SHA-256 (§4.1).
    pub vault_id: String,
    /// `security.value_approval`, absent when the key is not written.
    pub value_approval: Option<ValueApproval>,
    /// `security.approval_fallback`, absent when the key is not written.
    pub approval_fallback: Option<ApprovalFallback>,
    /// `security.gate.counter`, compared with the authoritative counter.
    pub counter: u64,
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn approval_token(value: Option<ValueApproval>) -> &'static [u8] {
    match value {
        Some(ValueApproval::Required) => b"required",
        Some(ValueApproval::Off) => b"off",
        None => b"-",
    }
}

fn fallback_token(value: Option<ApprovalFallback>) -> &'static [u8] {
    match value {
        Some(ApprovalFallback::DevicePassword) => b"device_password",
        Some(ApprovalFallback::None) => b"none",
        Some(ApprovalFallback::PassphraseTty) => b"passphrase_tty",
        None => b"-",
    }
}

impl GateState {
    /// The exact bytes signed by `seal` (golden-tested; no YAML involved).
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        push_field(&mut out, GATE_STATE_DOMAIN);
        push_field(&mut out, self.vault_id.as_bytes());
        push_field(&mut out, approval_token(self.value_approval));
        push_field(&mut out, fallback_token(self.approval_fallback));
        push_field(&mut out, &self.counter.to_be_bytes());
        out
    }

    /// Lowercase hex MAC over [`Self::canonical_bytes`].
    ///
    /// Restricted to the gate module: external callers must go through
    /// [`ApprovedGateState`] (a gated path or the HK3 cutover) or
    /// [`CanonicalGateState`] (the helper's canonical protocol state). HMAC
    /// accepts any non-empty key, so the impossible failure cannot turn into
    /// an empty MAC (M4).
    pub(crate) fn seal(&self, key: &GateMacKey) -> String {
        mac(key, self).map_or_else(
            || panic!("HMAC-SHA-256 accepts a non-empty gate key"),
            |tag| to_hex(&tag),
        )
    }

    /// True only when the MAC verifies in constant time and `current_counter`
    /// equals the counter bound into the state (replay protection).
    #[must_use]
    pub fn verify(&self, key: &GateMacKey, supplied: &str, current_counter: u64) -> bool {
        if current_counter != self.counter {
            return false;
        }
        // Issue #1689 (optional hardening from the #1646 review): the supplied
        // tag must have exactly the MAC's hex length. A shorter or longer value
        // could only fail the comparison below, but the explicit bound says so
        // before any decoding work happens.
        if supplied.len() != GATE_MAC_HEX_LEN {
            return false;
        }
        let Some(bytes) = from_hex(supplied) else {
            return false;
        };
        let Some(expected) = mac(key, self) else {
            return false;
        };
        bool::from(bytes.as_slice().ct_eq(&expected))
    }

    /// Strict parse of the canonical wire form used by `gate_check`/`gate_seal`.
    /// Anything else (including a bare `off`) is refused.
    #[must_use]
    pub fn from_canonical_hex(value: &str) -> Option<Self> {
        let bytes = from_hex(value)?;
        let mut cursor = 0_usize;
        let mut field = || -> Option<Vec<u8>> {
            let head = bytes.get(cursor..cursor.checked_add(4)?)?;
            let len = usize::try_from(u32::from_be_bytes(head.try_into().ok()?)).ok()?;
            cursor = cursor.checked_add(4)?.checked_add(len)?;
            bytes.get(cursor - len..cursor).map(<[u8]>::to_vec)
        };
        if field()? != GATE_STATE_DOMAIN {
            return None;
        }
        let vault_id = String::from_utf8(field()?).ok()?;
        let approval = field()?;
        let fallback = field()?;
        let counter_bytes = field()?;
        if cursor != bytes.len() || counter_bytes.len() != 8 {
            return None;
        }
        let value_approval = match approval.as_slice() {
            b"-" => None,
            b"required" => Some(ValueApproval::Required),
            b"off" => Some(ValueApproval::Off),
            _ => return None,
        };
        let approval_fallback = match fallback.as_slice() {
            b"-" => None,
            b"device_password" => Some(ApprovalFallback::DevicePassword),
            b"none" => Some(ApprovalFallback::None),
            b"passphrase_tty" => Some(ApprovalFallback::PassphraseTty),
            _ => return None,
        };
        let counter = u64::from_be_bytes(counter_bytes.try_into().ok()?);
        Some(Self {
            vault_id,
            value_approval,
            approval_fallback,
            counter,
        })
    }

    /// Canonical wire form for the helper protocol.
    #[must_use]
    pub fn canonical_hex(&self) -> String {
        to_hex(&self.canonical_bytes())
    }
}

/// The helper protocol's canonical wire state (§4.2.3, §4.3).
///
/// Only a value parsed from the strict canonical hex form can seal here; a
/// config-writing caller cannot manufacture one by building a `GateState`.
#[derive(Clone, Debug)]
pub struct CanonicalGateState(GateState);

impl CanonicalGateState {
    /// Parses the canonical wire form; rejects anything else.
    #[must_use]
    pub fn from_hex(value: &str) -> Option<Self> {
        GateState::from_canonical_hex(value).map(Self)
    }

    /// The underlying state, for field checks such as the vault id (M3).
    #[must_use]
    pub const fn state(&self) -> &GateState {
        &self.0
    }

    /// The MAC returned by `gate_seal` (never empty, M4).
    #[must_use]
    pub fn seal(&self, key: &GateMacKey) -> String {
        self.0.seal(key)
    }

    /// Constant-time check used by `gate_check`.
    #[must_use]
    pub fn verify(&self, key: &GateMacKey, supplied: &str, current_counter: u64) -> bool {
        self.0.verify(key, supplied, current_counter)
    }
}

/// Capability required to seal a cutover gate state (HK4 I5). The field is
/// private, so no crate can forge the token by struct literal; the only
/// constructor is feature-gated to the HK cutover owner and test builds.
#[derive(Clone, Copy, Debug)]
pub struct CutoverCapability {
    _issued: (),
}

/// Issues the single cutover capability available to this process. Only
/// `symvault-hk` enables the `cutover` feature in shipped builds; no library
/// consumer can call this constructor in a normal dependency build.
#[cfg(any(feature = "cutover", test))]
#[must_use]
pub const fn issue_cutover_capability() -> CutoverCapability {
    CutoverCapability { _issued: () }
}

/// A gate state sealed only after an in-process `config_downgrade` or
/// `auth_change` approval (§4.2.3). The sole constructors consume an
/// [`ApprovedCall`] or the HK3 cutover seam; the MAC is computed inside them,
/// so the key argument cannot be ignored (I5).
#[derive(Clone, Debug)]
pub struct ApprovedGateState {
    state: GateState,
    mac: String,
}

impl ApprovedGateState {
    /// Seals `state` after one of the two gated approvals, incrementing the
    /// counter for this write. `None` for any other approved operation, a
    /// counter overflow or an impossible HMAC failure.
    #[must_use]
    pub fn after_approval(
        approved: &ApprovedCall,
        state: GateState,
        key: &GateMacKey,
    ) -> Option<Self> {
        if !matches!(
            approved.operation(),
            GateOperation::ConfigDowngrade | GateOperation::AuthChange
        ) {
            return None;
        }
        let state = GateState {
            counter: state.counter.checked_add(1)?,
            ..state
        };
        let mac = state.seal(key);
        (!mac.is_empty()).then_some(Self { state, mac })
    }

    /// The HK3 migration/bootstrap cutover seam (design §4.4 P6/B6).
    ///
    /// Contract for the migration caller: `state.counter` must already be the
    /// target counter, computed as `max(keyring_counter, config.gate.counter) +
    /// 1` (checked). This function returns the MAC for exactly that state; the
    /// caller persists both the counter and the returned MAC in
    /// `security.gate`, and never writes a MAC without its counter. No
    /// `ApprovedCall` exists in the cutover path; its authorization comes from
    /// the §4.4 state machine, whose `cutover` phase is the trust boundary.
    #[must_use]
    pub fn for_cutover(state: GateState, key: &GateMacKey, _capability: CutoverCapability) -> Self {
        let mac = state.seal(key);
        assert!(!mac.is_empty(), "HMAC-SHA-256 accepts a non-empty gate key");
        Self { state, mac }
    }

    /// The sealed state's canonical wire form (safe to hand to the helper).
    #[must_use]
    pub fn canonical_hex(&self) -> String {
        self.state.canonical_hex()
    }

    /// The MAC the CLI writes into `security.gate.mac`.
    #[must_use]
    pub fn seal(&self) -> &str {
        &self.mac
    }

    /// The counter the CLI writes into `security.gate.counter`.
    #[must_use]
    pub const fn counter(&self) -> u64 {
        self.state.counter
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn from_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            u8::try_from((high << 4) | low).ok()
        })
        .collect()
}

/// HMAC used by both sealing and verification; constant-time tag comparison
/// is performed with `subtle`'s `ConstantTimeEq`.
///
/// M9 (accepted): `K_gate` is also the OAuth MAC key. The OAuth domains
/// (`oauth-pending-v1`, `oauth-approval-v1`, u64-prefixed parts) and this
/// state's domain (`symvault-gate-state-v1`, u32-prefixed parts) are distinct,
/// so no cross-protocol collision is known. Deriving a per-purpose HKDF subkey
/// would change the frozen HK4 golden vector, which is a frozen contract; it
/// is deferred rather than silently broken here.
fn mac(key: &GateMacKey, state: &GateState) -> Option<[u8; 32]> {
    key.gate_state_mac(&state.canonical_bytes())
}

/// `mac = HMAC-SHA-256(K_gate, domain || payload)`, lowercase hex.
///
/// The HK state record (`.hk-migration.json`, issue #1637) is signed with this
/// so its `vault_kind`, migration state and rotation marker cannot be edited by
/// hand: only a process that can read `K_gate` — the signed CLI after cutover —
/// can produce a tag that verifies. Both fields are length-prefixed exactly
/// like [`GateState::canonical_bytes`], so no payload can shift into the domain.
#[must_use]
pub fn seal_record(key: &GateMacKey, domain: &[u8], payload: &[u8]) -> String {
    let mut canonical = Vec::with_capacity(domain.len() + payload.len() + 8);
    push_field(&mut canonical, domain);
    push_field(&mut canonical, payload);
    key.gate_state_mac(&canonical).map_or_else(
        || panic!("HMAC-SHA-256 accepts a non-empty gate key"),
        |tag| to_hex(&tag),
    )
}

/// Constant-time verification of [`seal_record`]. A malformed or truncated tag
/// is `false`, never an error: an unauthenticated record is indistinguishable
/// from an absent one at every decision that matters.
#[must_use]
pub fn verify_record(key: &GateMacKey, domain: &[u8], payload: &[u8], supplied: &str) -> bool {
    let Some(bytes) = from_hex(supplied) else {
        return false;
    };
    let mut canonical = Vec::with_capacity(domain.len() + payload.len() + 8);
    push_field(&mut canonical, domain);
    push_field(&mut canonical, payload);
    let Some(expected) = key.gate_state_mac(&canonical) else {
        return false;
    };
    bool::from(bytes.as_slice().ct_eq(&expected))
}

/// Name of HK3's metadata-only state record (§4.4.2). Readers that do not
/// depend on the HK crate use this constant plus [`dp_authoritative_state`].
pub const HK_MIGRATION_STATE_FILE: &str = ".hk-migration.json";

/// Whether the DP store is authoritative in an HK3 state record (§4.4.6).
/// Before `cutover` the S4 `off (unauthenticated)` label is still the honest
/// reading of a vault without gate material; after it, missing material fails
/// closed (design §4.3, T-HK10).
#[must_use]
pub fn dp_authoritative_state(state: Option<&str>) -> bool {
    matches!(state, Some("cutover" | "complete" | "needs_attention"))
}

/// Upgrades a pure verdict for the shipped wiring.
///
/// On macOS a DP-authoritative vault with no readable gate key or counter is
/// [`SealCheck::NoMaterial`]: the policy resolves to `required` while
/// `status`/`doctor` keep the `off (unauthenticated)` label. Before cutover the
/// verdict stays `Unavailable` so the frozen S4 contract is unchanged.
#[must_use]
pub const fn production_seal_verdict(
    verdict: SealCheck,
    dp_authoritative: bool,
    platform: GatePlatform,
) -> SealCheck {
    if dp_authoritative
        && matches!(platform, GatePlatform::MacOs)
        && matches!(verdict, SealCheck::Unavailable)
    {
        SealCheck::NoMaterial
    } else {
        verdict
    }
}

/// The verdict used by policy resolution for an explicit `off`.
///
/// macOS fails closed on a missing/invalid seal when key material exists; in a
/// process with no gate key at all the verdict stays `Unavailable`, which is
/// the honest S4/HK2 label (`off (unauthenticated)`). Linux keeps D7: an
/// explicit `off` without a MAC is honoured exactly as before. Other platforms
/// have no approval primitive, so an explicit `off` fails closed (M7).
#[must_use]
pub fn seal_verdict(
    state: &GateState,
    mac: Option<&str>,
    key: Option<&GateMacKey>,
    authoritative_counter: Option<u64>,
    platform: GatePlatform,
) -> SealCheck {
    let Some(key) = key else {
        return if matches!(platform, GatePlatform::Linux) {
            SealCheck::Verified
        } else {
            SealCheck::Unavailable
        };
    };
    if platform == GatePlatform::Linux {
        return SealCheck::Verified;
    }
    if platform != GatePlatform::MacOs {
        return SealCheck::Failed;
    }
    // Without the authoritative counter there is no replay check, so a claim
    // of `off` cannot be authenticated on macOS (S4's honest label persists).
    let Some(counter) = authoritative_counter else {
        return SealCheck::Unavailable;
    };
    let Some(mac) = mac else {
        return SealCheck::Failed;
    };
    if state.verify(key, mac, counter) {
        SealCheck::Verified
    } else {
        SealCheck::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::super::manifest::ManifestDigest;
    use super::super::operation::{ApprovalMethod, RequestId};
    use super::*;
    use std::time::SystemTime;

    fn key() -> GateMacKey {
        GateMacKey::new(b"0123456789abcdef0123456789abcdef".to_vec()).expect("key")
    }

    fn state() -> GateState {
        GateState {
            vault_id: "0123456789abcdef".to_owned(),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: Some(ApprovalFallback::None),
            counter: 7,
        }
    }

    #[test]
    fn the_golden_vector_pins_the_canonical_bytes_and_mac() {
        let expected = "0000001673796d7661756c742d676174652d73746174652d7631\
0000001030313233343536373839616263646566000000036f6666000000046e6f6e65\
000000080000000000000007";
        let expected_mac = "33e84c21b93f2cb2bcd49bc5de60251b5226b667abb049f28dad7b6441c93085";
        let golden = state();
        assert_eq!(hex::encode_for_test(&golden.canonical_bytes()), expected);
        assert_eq!(golden.seal(&key()), expected_mac);
        assert!(golden.verify(&key(), expected_mac, 7));
        assert_eq!(golden.canonical_hex(), expected);
    }

    #[test]
    fn wrong_key_and_tampered_field_are_rejected() {
        let golden = state();
        let mac = golden.seal(&key());
        let wrong_key = GateMacKey::new(b"ffffffffffffffffffffffffffffffff".to_vec()).unwrap();
        assert!(!golden.verify(&wrong_key, &mac, 7));
        let tampered = GateState {
            approval_fallback: Some(ApprovalFallback::DevicePassword),
            ..state()
        };
        assert!(!tampered.verify(&key(), &mac, 7));
    }

    #[test]
    fn a_replayed_mac_fails_against_a_higher_counter() {
        let golden = state();
        let mac = golden.seal(&key());
        assert!(!golden.verify(&key(), &mac, 8));
    }

    /// Issue #1689: a supplied tag of any other length is refused before it is
    /// decoded, not only by the constant-time comparison that follows.
    #[test]
    fn a_mac_of_the_wrong_length_is_rejected() {
        let golden = state();
        let mac = golden.seal(&key());
        assert_eq!(mac.len(), GATE_MAC_HEX_LEN);
        assert!(!golden.verify(&key(), &mac[..GATE_MAC_HEX_LEN - 2], 7));
        assert!(!golden.verify(&key(), &format!("{mac}00"), 7));
        assert!(!golden.verify(&key(), "", 7));
    }

    #[test]
    fn other_platforms_fail_closed_and_missing_material_is_a_production_decision() {
        let off = state();
        let key = key();
        assert_eq!(
            seal_verdict(&off, None, Some(&key), Some(7), GatePlatform::Other),
            SealCheck::Failed
        );
        assert_eq!(
            seal_verdict(&off, None, None, None, GatePlatform::Linux),
            SealCheck::Verified
        );
        // The pure verdict keeps S4's label; the shipped wiring upgrades it
        // only once HK3 says DP is authoritative.
        assert_eq!(
            production_seal_verdict(SealCheck::Unavailable, false, GatePlatform::MacOs),
            SealCheck::Unavailable
        );
        assert_eq!(
            production_seal_verdict(SealCheck::Unavailable, true, GatePlatform::MacOs),
            SealCheck::NoMaterial
        );
        assert_eq!(
            production_seal_verdict(SealCheck::Unavailable, true, GatePlatform::Linux),
            SealCheck::Unavailable
        );
        assert!(dp_authoritative_state(Some("cutover")));
        assert!(dp_authoritative_state(Some("complete")));
        assert!(dp_authoritative_state(Some("needs_attention")));
        assert!(!dp_authoritative_state(Some("verified")));
        assert!(!dp_authoritative_state(None));
    }

    #[test]
    fn an_agent_vault_off_verifies_without_presence() {
        let agent = GateState {
            vault_id: "fedcba9876543210".to_owned(),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: Some(ApprovalFallback::None),
            counter: 1,
        };
        let mac = agent.seal(&key());
        assert!(agent.verify(&key(), &mac, 1));
    }

    fn approved(operation: GateOperation) -> ApprovedCall {
        ApprovedCall::new(
            operation,
            Vec::new(),
            ManifestDigest::of(b"manifest"),
            ApprovalMethod::TouchId,
            RequestId::generate().expect("request id"),
            SystemTime::now(),
        )
    }

    #[test]
    fn adversarial_wire_inputs_are_rejected_or_bound_to_the_exact_bytes() {
        let base = state();
        let canonical = base.canonical_hex();
        assert!(GateState::from_canonical_hex(&canonical).is_some());
        assert!(GateState::from_canonical_hex(&format!("{canonical}00")).is_none());
        assert!(GateState::from_canonical_hex("zz").is_none());
        let wrong_domain = GateState::from_canonical_hex(&canonical.replacen(
            "0000001673796d7661756c742d676174652d73746174652d7631",
            "0000001673796d7661756c742d676174652d73746174652d7632",
            1,
        ));
        assert!(wrong_domain.is_none());
        let mut adversarial_id = GateState {
            vault_id: "0123456789abcdef:../../etc/passwd".to_owned(),
            ..state()
        };
        let mac = approved_mac_for_test(&adversarial_id, &key());
        // A free-form id is safe only because it is length-prefixed and
        // authenticated; changing it must break the MAC.
        adversarial_id.vault_id.push('x');
        assert!(!adversarial_id.verify(&key(), &mac, 7));
        let lowercase = base.seal(&key());
        assert!(base.verify(&key(), &lowercase.to_ascii_uppercase(), 7));
        assert!(!base.verify(&key(), &format!("{lowercase}00"), 7));
    }

    fn approved_mac_for_test(state: &GateState, key: &GateMacKey) -> String {
        ApprovedGateState::for_cutover(state.clone(), key, issue_cutover_capability())
            .seal()
            .to_owned()
    }

    #[test]
    fn only_approval_bound_constructors_seal_and_a_mac_is_never_empty() {
        let key = key();
        let sealed = ApprovedGateState::after_approval(
            &approved(GateOperation::ConfigDowngrade),
            state(),
            &key,
        )
        .expect("approved downgrade");
        assert!(!sealed.seal().is_empty());
        assert_eq!(sealed.counter(), 8);
        // The cutover contract: the caller supplies the target counter and
        // persists both it and the returned MAC.
        let cutover = ApprovedGateState::for_cutover(
            GateState {
                counter: 9,
                ..state()
            },
            &key,
            issue_cutover_capability(),
        );
        assert_eq!(cutover.counter(), 9);
        assert!(
            GateState {
                counter: 9,
                ..state()
            }
            .verify(&key, cutover.seal(), 9)
        );
        let canonical = CanonicalGateState::from_hex(&state().canonical_hex()).expect("wire form");
        assert_eq!(canonical.seal(&key), state().seal(&key));
        assert!(CanonicalGateState::from_hex("off").is_none());
    }

    #[test]
    fn sealing_requires_a_gated_approval() {
        let sealed = ApprovedGateState::after_approval(
            &approved(GateOperation::ConfigDowngrade),
            state(),
            &key(),
        )
        .expect("downgrade is a gated path");
        assert_eq!(sealed.counter(), 8);
        assert!(
            GateState {
                counter: 8,
                ..state()
            }
            .verify(&key(), sealed.seal(), 8)
        );
        assert!(
            ApprovedGateState::after_approval(&approved(GateOperation::Reveal), state(), &key())
                .is_none()
        );
    }
}

/// Test-only hex helper, kept in a module so production code has no extra
/// dependency on a formatting crate.
#[cfg(test)]
mod hex {
    pub fn encode_for_test(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}
