//! The JSON shapes of the gated surface (design §6.1, §6.6).
//!
//! Every document is `schema_version: 1` with `snake_case` keys. These types
//! only model bytes that are safe to print: field **names**, kinds, counts,
//! version tokens and state labels. No shape here can carry a value, a length,
//! a digest of a value or an emptiness flag (design §5.10).
//!
//! Rendering is a thin `serde_json` call so the CLI, the MCP server and the FFI
//! cannot drift into three spellings of the same document.

use serde::Serialize;

use super::{ApprovalMethod, FieldKind, GateError, VersionToken, field, operation::RequestId};

/// The only schema version this build emits.
pub const SCHEMA_VERSION: u32 = 1;

/// `idle_lock` is always `none`: the session has no idle timeout (decision D8).
pub const IDLE_LOCK_NONE: &str = "none";

/// The `access` JSON error envelope, written after a parser-level refusal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ErrorJson {
    schema_version: u32,
    error: ErrorBodyJson,
}

/// The body of [`ErrorJson`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ErrorBodyJson {
    code: String,
    exit_code: u8,
    message: String,
}

impl ErrorJson {
    /// Builds the envelope for one gate refusal.
    #[must_use]
    pub fn of(error: GateError) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            error: ErrorBodyJson {
                code: error.reason().to_owned(),
                exit_code: error.exit_status(),
                message: error.to_string(),
            },
        }
    }

    /// Builds the envelope for a refusal that is not a [`GateError`].
    ///
    /// The `access` group refuses argument and vault-state failures before a
    /// gate exists (design §6.6: "parser-level JSON for `access`, exit 9 with
    /// empty stderr"), and it must use the same envelope as the gate so the
    /// reader parses one document shape. `code` is the stable reason and
    /// `exit_code` the process class.
    #[must_use]
    pub fn new(code: impl Into<String>, exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            error: ErrorBodyJson {
                code: code.into(),
                exit_code,
                message: message.into(),
            },
        }
    }

    /// The stable reason code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.error.code
    }

    /// The exit status the process must return.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.error.exit_code
    }

    /// The human-readable sentence.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.error.message
    }

    /// Renders the envelope as compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// `security.value_approval` as `status` reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueGateState {
    Required,
    Off,
}

impl ValueGateState {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Off => "off",
        }
    }
}

/// The approval primitive `status` reports, or its absence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalAvailability {
    TouchId,
    DevicePassword,
    PassphraseTty,
    None,
    Unavailable,
}

impl ApprovalAvailability {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TouchId => "touch_id",
            Self::DevicePassword => "device_password",
            Self::PassphraseTty => "passphrase_tty",
            Self::None => "none",
            Self::Unavailable => "unavailable",
        }
    }

    /// Returns whether the reported method is weaker than Touch ID.
    #[must_use]
    pub const fn is_weaker(self) -> bool {
        matches!(self, Self::DevicePassword)
    }
}

impl From<ApprovalMethod> for ApprovalAvailability {
    fn from(method: ApprovalMethod) -> Self {
        match method {
            ApprovalMethod::TouchId => Self::TouchId,
            ApprovalMethod::DevicePassword => Self::DevicePassword,
            ApprovalMethod::PassphraseTty => Self::PassphraseTty,
            ApprovalMethod::None => Self::None,
        }
    }
}

/// Keychain-hardening state names of `doctor`/`status` (design §4.4.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HardeningStatus {
    Ok,
    Unavailable,
    Migrating,
    NeedsAttention,
}

impl HardeningStatus {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unavailable => "unavailable",
            Self::Migrating => "migrating",
            Self::NeedsAttention => "needs_attention",
        }
    }
}

/// The passphrase-presence states of the state record (design §4.2.10c).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphrasePresence {
    Migrated,
    Absent,
    Declined,
}

impl PassphrasePresence {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Migrated => "migrated",
            Self::Absent => "absent",
            Self::Declined => "declined",
        }
    }
}

/// The rotation states of the state record (design §4.2.10e).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationState {
    None,
    InProgress,
    Incomplete,
    PostcheckFailed,
}

impl RotationState {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InProgress => "in_progress",
            Self::Incomplete => "incomplete",
            Self::PostcheckFailed => "postcheck_failed",
        }
    }
}

/// The `keychain` object of `status` (design §6.6).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct KeychainStatusJson {
    /// `ok`, `unavailable`, `migrating` or `needs_attention`.
    pub hardening: HardeningStatus,
    /// Where the stored item state came from; opaque to consumers.
    pub origin: String,
    /// `migrated`, `absent` or `declined`.
    pub passphrase_presence: PassphrasePresence,
    /// 0, 1 or 2 presence slots.
    pub presence_slots: u8,
    /// Monotonic presence generation.
    pub generation: u64,
    /// `none`, `in_progress`, `incomplete` or `postcheck_failed`.
    pub rotation: RotationState,
    /// Number of legacy items still pending migration.
    pub legacy_pending: usize,
}

/// One value-surface capability the Desktop handshake reads (design §7.4 D1).
///
/// The vocabulary is the consumer's, not this crate's invention: D1 keeps every
/// value control hidden unless the `capabilities` object of `access status`
/// names **all six** and each one is `true`. A build therefore cannot advertise
/// a verb it does not ship, and cannot leave a name out that the consumer would
/// read as absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Capability {
    /// Ungated field metadata (`access fields`).
    Fields,
    /// One approved scalar (`access reveal`).
    Reveal,
    /// A guarded clipboard copy (`access copy`).
    Copy,
    /// One approved code (`access totp`).
    Totp,
    /// One approved write (`access set`).
    Set,
    /// A new entry from stdin (`access create`).
    Create,
}

impl Capability {
    /// Every capability, in the order the document lists them.
    pub const ALL: [Self; 6] = [
        Self::Fields,
        Self::Reveal,
        Self::Copy,
        Self::Totp,
        Self::Set,
        Self::Create,
    ];

    /// The document key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fields => "fields",
            Self::Reveal => "reveal",
            Self::Copy => "copy",
            Self::Totp => "totp",
            Self::Set => "set",
            Self::Create => "create",
        }
    }
}

/// The `capabilities` object of `status` (design §7.4 D1, §6.6).
///
/// One boolean per capability, all six always present. `false` is the only
/// value a build can report for a verb it does not implement, so the object is
/// additive to `schema_version: 1` and needs no new version: a consumer that
/// does not know it ignores it, and one that does treats a missing or `false`
/// member as unavailable (the D1 handshake stays closed).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CapabilitiesJson {
    /// `access fields` exists.
    pub fields: bool,
    /// `access reveal` exists.
    pub reveal: bool,
    /// `access copy` exists.
    pub copy: bool,
    /// `access totp` exists.
    pub totp: bool,
    /// `access set` exists.
    pub set: bool,
    /// `access create` exists.
    pub create: bool,
}

impl CapabilitiesJson {
    /// Nothing available: the truthful document for a build whose group ships
    /// no value command at all.
    pub const NONE: Self = Self {
        fields: false,
        reveal: false,
        copy: false,
        totp: false,
        set: false,
        create: false,
    };

    /// Every capability available.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            fields: true,
            reveal: true,
            copy: true,
            totp: true,
            set: true,
            create: true,
        }
    }

    /// Builds the object from the capabilities one caller's command table
    /// provides.
    ///
    /// This is the only way the CLI produces the object: a capability is
    /// reported `true` because a registered command declares it, never because
    /// a list here says so.
    #[must_use]
    pub fn from_capabilities(capabilities: impl IntoIterator<Item = Capability>) -> Self {
        let mut document = Self::NONE;
        for capability in capabilities {
            document.grant(capability);
        }
        document
    }

    /// Marks one capability available.
    pub fn grant(&mut self, capability: Capability) {
        match capability {
            Capability::Fields => self.fields = true,
            Capability::Reveal => self.reveal = true,
            Capability::Copy => self.copy = true,
            Capability::Totp => self.totp = true,
            Capability::Set => self.set = true,
            Capability::Create => self.create = true,
        }
    }

    /// Whether one capability is reported available.
    #[must_use]
    pub const fn provides(self, capability: Capability) -> bool {
        match capability {
            Capability::Fields => self.fields,
            Capability::Reveal => self.reveal,
            Capability::Copy => self.copy,
            Capability::Totp => self.totp,
            Capability::Set => self.set,
            Capability::Create => self.create,
        }
    }

    /// Renders compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// `symvault access status --json` (design §6.1, §6.6, §7.4 D1).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AccessStatusJson {
    /// Always [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// `required` or `off`.
    pub value_gate: ValueGateState,
    /// The approval primitive, or `unavailable`.
    pub approval: ApprovalAvailability,
    /// Always [`IDLE_LOCK_NONE`].
    pub idle_lock: String,
    /// The hardening state name of §4.4.6.
    pub hardening_state: String,
    /// The value commands this binary implements (design §7.4 D1).
    pub capabilities: CapabilitiesJson,
    /// Optional protocol extensions beyond the base value verbs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<&'static str>,
    /// The keychain block.
    pub keychain: KeychainStatusJson,
}

impl AccessStatusJson {
    /// Builds a status document.
    #[must_use]
    pub fn new(
        value_gate: ValueGateState,
        approval: ApprovalAvailability,
        hardening_state: impl Into<String>,
        capabilities: CapabilitiesJson,
        keychain: KeychainStatusJson,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            value_gate,
            approval,
            idle_lock: IDLE_LOCK_NONE.to_owned(),
            hardening_state: hardening_state.into(),
            capabilities,
            features: Vec::new(),
            keychain,
        }
    }

    /// Renders compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// One field row of the ungated `access fields` projection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FieldProjectionJson {
    /// The top-level field name — never its value.
    pub name: String,
    /// `string`, `totp`, `attachment` or `object`.
    pub kind: FieldKind,
    /// Whether a value operation can release this field at all.
    pub revealable: bool,
}

impl FieldProjectionJson {
    /// Builds one row. An unknown kind is reported as `object` and is not
    /// revealable, matching the deny-by-default field policy.
    #[must_use]
    pub fn new(name: impl Into<String>, kind: Option<FieldKind>) -> Self {
        let kind = kind.unwrap_or(FieldKind::Object);
        Self {
            name: name.into(),
            kind,
            revealable: field::is_revealable(Some(kind)),
        }
    }
}

/// `symvault access fields <path> --json` (design §6.1).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FieldsJson {
    /// Always [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The entry path.
    pub path: String,
    /// The ciphertext version token the names were read from.
    pub version: VersionToken,
    /// The number of fields; `field_count` is structural metadata (D10).
    pub field_count: usize,
    /// The field rows, in entry order.
    pub fields: Vec<FieldProjectionJson>,
}

impl FieldsJson {
    /// Builds the projection and derives `field_count` from the rows.
    #[must_use]
    pub fn new(
        path: impl Into<String>,
        version: VersionToken,
        fields: Vec<FieldProjectionJson>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            path: path.into(),
            version,
            field_count: fields.len(),
            fields,
        }
    }

    /// Renders compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// The write receipt of `access set` / `access create` (design §6.7).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WriteReceiptJson {
    /// Whether the write verified by re-read.
    pub ok: bool,
    /// The entry path.
    pub path: String,
    /// The changed field, or absent for a whole-entry create.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The new ciphertext version token.
    pub version: VersionToken,
    /// Whether the stored bytes compared equal to the input.
    pub verified: bool,
    /// The number of fields after the write.
    pub field_count: usize,
    /// The request id shared by every audit row of this operation.
    pub req_id: RequestId,
}

impl WriteReceiptJson {
    /// Renders compact JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{
        AccessStatusJson, ApprovalAvailability, CapabilitiesJson, Capability, ErrorJson,
        FieldProjectionJson, FieldsJson, HardeningStatus, KeychainStatusJson, PassphrasePresence,
        RotationState, ValueGateState, WriteReceiptJson,
    };
    use crate::gate::{ApprovalMethod, FieldKind, GateError, RequestId, VersionToken};

    fn keychain() -> KeychainStatusJson {
        KeychainStatusJson {
            hardening: HardeningStatus::Ok,
            origin: "keychain".into(),
            passphrase_presence: PassphrasePresence::Migrated,
            presence_slots: 1,
            generation: 7,
            rotation: RotationState::None,
            legacy_pending: 0,
        }
    }

    #[test]
    fn the_error_envelope_names_the_code_and_the_exit_status() {
        let envelope = ErrorJson::of(GateError::ApprovalBusy);
        assert_eq!(
            envelope.to_json(),
            r#"{"schema_version":1,"error":{"code":"approval_busy","exit_code":5,"message":"another approval is pending; retry shortly"}}"#
        );
        assert_eq!(envelope.code(), "approval_busy");
        assert_eq!(envelope.exit_code(), 5);
        assert!(envelope.message().starts_with("another approval"));

        let invalid = ErrorJson::of(GateError::FieldNotRevealable);
        assert_eq!(invalid.exit_code(), 9);
        assert_eq!(
            invalid.to_json(),
            r#"{"schema_version":1,"error":{"code":"field_not_revealable","exit_code":9,"message":"the requested field cannot be revealed"}}"#
        );
    }

    #[test]
    fn the_error_envelope_accepts_a_state_refusal_with_the_same_shape() {
        let envelope = ErrorJson::new("invalid_value", 9, "--field is required");
        assert_eq!(
            envelope.to_json(),
            r#"{"schema_version":1,"error":{"code":"invalid_value","exit_code":9,"message":"--field is required"}}"#
        );
        assert_eq!(envelope.code(), "invalid_value");
        assert_eq!(envelope.exit_code(), 9);
    }

    #[test]
    fn status_reports_every_documented_key_in_snake_case() {
        let status = AccessStatusJson::new(
            ValueGateState::Required,
            ApprovalAvailability::from(ApprovalMethod::TouchId),
            "complete",
            CapabilitiesJson::all(),
            keychain(),
        );
        let value: Value = serde_json::from_str(&status.to_json()).expect("json");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["value_gate"], "required");
        assert_eq!(value["approval"], "touch_id");
        assert_eq!(value["idle_lock"], "none");
        assert_eq!(value["hardening_state"], "complete");
        assert_eq!(value["capabilities"]["fields"], true);
        assert_eq!(value["keychain"]["hardening"], "ok");
        assert_eq!(value["keychain"]["passphrase_presence"], "migrated");
        assert_eq!(value["keychain"]["presence_slots"], 1);
        assert_eq!(value["keychain"]["generation"], 7);
        assert_eq!(value["keychain"]["rotation"], "none");
        assert_eq!(value["keychain"]["legacy_pending"], 0);
        assert_eq!(value["keychain"]["origin"], "keychain");
    }

    #[test]
    fn the_capabilities_object_names_all_six_keys_in_the_documented_order() {
        // The D1 handshake reads exactly these names; a renamed or missing
        // field closes every value control in the app (`VaultAccessStatus`
        // rejects an absent member by reporting it as not provided).
        let document = CapabilitiesJson::all();
        assert_eq!(
            document.to_json(),
            r#"{"fields":true,"reveal":true,"copy":true,"totp":true,"set":true,"create":true}"#,
            "the object form D1 reads, one boolean per capability, in order"
        );
        let value: Value = serde_json::from_str(&document.to_json()).expect("json");
        let object = value.as_object().expect("an object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected: Vec<&str> = Capability::ALL
            .iter()
            .map(|capability| capability.as_str())
            .collect();
        expected.sort_unstable();
        assert_eq!(keys, expected, "the vocabulary and the object agree");
        for capability in Capability::ALL {
            assert_eq!(object[capability.as_str()], true, "{capability:?}");
            assert!(document.provides(capability), "{capability:?}");
        }

        // A build that ships nothing says so without inventing a key.
        let none = CapabilitiesJson::NONE.to_json();
        assert_eq!(
            none,
            r#"{"fields":false,"reveal":false,"copy":false,"totp":false,"set":false,"create":false}"#
        );
        for capability in Capability::ALL {
            assert!(!CapabilitiesJson::NONE.provides(capability));
        }
    }

    #[test]
    fn capabilities_are_derived_from_the_capabilities_a_caller_provides() {
        let document = CapabilitiesJson::from_capabilities([
            Capability::Reveal,
            Capability::Fields,
            Capability::Fields,
        ]);
        assert_eq!(
            document.to_json(),
            r#"{"fields":true,"reveal":true,"copy":false,"totp":false,"set":false,"create":false}"#
        );
        assert!(document.provides(Capability::Fields));
        assert!(document.provides(Capability::Reveal));
        assert!(!document.provides(Capability::Copy));
        assert!(!document.provides(Capability::Totp));
        assert!(!document.provides(Capability::Set));
        assert!(!document.provides(Capability::Create));
    }

    #[test]
    fn status_labels_cover_the_documented_variants() {
        assert_eq!(ValueGateState::Off.as_str(), "off");
        assert_eq!(ApprovalAvailability::Unavailable.as_str(), "unavailable");
        assert_eq!(ApprovalAvailability::None.as_str(), "none");
        assert_eq!(
            ApprovalAvailability::PassphraseTty.as_str(),
            "passphrase_tty"
        );
        assert!(ApprovalAvailability::from(ApprovalMethod::DevicePassword).is_weaker());
        assert!(!ApprovalAvailability::from(ApprovalMethod::TouchId).is_weaker());
        assert_eq!(HardeningStatus::NeedsAttention.as_str(), "needs_attention");
        assert_eq!(PassphrasePresence::Declined.as_str(), "declined");
        assert_eq!(PassphrasePresence::Absent.as_str(), "absent");
        assert_eq!(RotationState::PostcheckFailed.as_str(), "postcheck_failed");
        assert_eq!(RotationState::InProgress.as_str(), "in_progress");
        assert_eq!(RotationState::Incomplete.as_str(), "incomplete");
        let off = AccessStatusJson::new(
            ValueGateState::Off,
            ApprovalAvailability::Unavailable,
            "unavailable",
            CapabilitiesJson::from_capabilities([
                Capability::Fields,
                Capability::Reveal,
                Capability::Totp,
            ]),
            keychain(),
        );
        assert_eq!(
            off.to_json(),
            r#"{"schema_version":1,"value_gate":"off","approval":"unavailable","idle_lock":"none","hardening_state":"unavailable","capabilities":{"fields":true,"reveal":true,"copy":false,"totp":true,"set":false,"create":false},"keychain":{"hardening":"ok","origin":"keychain","passphrase_presence":"migrated","presence_slots":1,"generation":7,"rotation":"none","legacy_pending":0}}"#
        );
    }

    #[test]
    fn fields_projection_carries_names_kinds_and_counts_but_no_value() {
        let fields = FieldsJson::new(
            "entries/github.token",
            VersionToken::from_ciphertext(b"ciphertext"),
            vec![
                FieldProjectionJson::new("username", Some(FieldKind::String)),
                FieldProjectionJson::new("password", Some(FieldKind::String)),
                FieldProjectionJson::new("otp", Some(FieldKind::Totp)),
                FieldProjectionJson::new("meta", Some(FieldKind::Object)),
                FieldProjectionJson::new("cert", Some(FieldKind::Attachment)),
                FieldProjectionJson::new("mystery", None),
            ],
        );
        assert_eq!(fields.field_count, 6);
        let value: Value = serde_json::from_str(&fields.to_json()).expect("json");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["path"], "entries/github.token");
        assert_eq!(
            value["version"],
            VersionToken::from_ciphertext(b"ciphertext").as_hex()
        );
        assert_eq!(value["field_count"], 6);
        assert_eq!(value["fields"][0]["name"], "username");
        assert_eq!(value["fields"][0]["kind"], "string");
        assert!(value["fields"][0]["revealable"].as_bool().unwrap_or(false));
        assert_eq!(value["fields"][2]["kind"], "totp");
        assert_eq!(value["fields"][3]["kind"], "object");
        assert!(!value["fields"][3]["revealable"].as_bool().unwrap_or(true));
        assert_eq!(value["fields"][4]["kind"], "attachment");
        assert!(!value["fields"][4]["revealable"].as_bool().unwrap_or(true));
        // An unknown kind is reported as an object and never as revealable.
        assert_eq!(value["fields"][5]["kind"], "object");
        assert!(!value["fields"][5]["revealable"].as_bool().unwrap_or(true));
    }

    #[test]
    fn the_write_receipt_matches_the_documented_shape() {
        let receipt = WriteReceiptJson {
            ok: true,
            path: "entries/github.token".into(),
            field: Some("password".into()),
            version: VersionToken::from_ciphertext(b"new"),
            verified: true,
            field_count: 3,
            req_id: RequestId::parse("0123456789abcdef0123456789abcdef").expect("id"),
        };
        let value: Value = serde_json::from_str(&receipt.to_json()).expect("json");
        for key in [
            "ok",
            "path",
            "field",
            "version",
            "verified",
            "field_count",
            "req_id",
        ] {
            assert!(!value.get(key).is_none(), "missing {key}");
        }
        assert!(value["ok"].as_bool().unwrap_or(false));
        assert!(value["verified"].as_bool().unwrap_or(false));
        assert_eq!(value["field_count"], 3);
        assert_eq!(value["req_id"], "0123456789abcdef0123456789abcdef");

        let create = WriteReceiptJson {
            ok: true,
            path: "entries/new".into(),
            field: None,
            version: VersionToken::from_ciphertext(b"new"),
            verified: true,
            field_count: 1,
            req_id: RequestId::parse("0123456789abcdef0123456789abcdef").expect("id"),
        };
        let value: Value = serde_json::from_str(&create.to_json()).expect("json");
        assert!(value.get("field").is_none(), "a create has no field");
    }
}
