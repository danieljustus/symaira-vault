//! The single ungated metadata allow-list (design §5.10, decision D10).
//!
//! Every surface that reads entry structure without an approval — CLI `list`,
//! MCP `list_entries`/`get_entry_metadata`, `access fields`, the FFI metadata
//! projections — emits only the keys named here. Field *names* and
//! `field_count` are structural; every field *value* (`username`, `url`,
//! `notes`, TOTP `issuer`/`account` included) is a value and needs approval.
//! `has_value` is value-derived and no longer exists anywhere.
//!
//! Lengths, digests, emptiness checks and buckets are never part of this list,
//! so an ungated projection can never grow one by accident: a new key has to be
//! added here, in one place, on purpose.

use serde_json::{Map, Value};

/// Entry-level keys an ungated projection may emit.
pub const ENTRY_KEYS: &[&str] = &[
    "path",
    "version",
    "field_count",
    "auto_rotate",
    "created",
    "updated",
    "expires_at",
];

/// Field-level keys an ungated projection may emit. `digits`, `period` and
/// `algorithm` are the structural TOTP parameters: a TOTP object projects as
/// its configuration, never as its seed, issuer or account.
pub const FIELD_KEYS: &[&str] = &[
    "name",
    "kind",
    "revealable",
    "digits",
    "period",
    "algorithm",
];

/// The structural TOTP parameters. `secret` is the seed, `issuer` and
/// `account` are values, and a generated `code` is a value.
pub const TOTP_KEYS: &[&str] = &["digits", "period", "algorithm"];

/// True when an entry-level projection key is ungated metadata.
#[must_use]
pub fn entry_key_allowed(key: &str) -> bool {
    ENTRY_KEYS.contains(&key)
}

/// True when a field-level projection key is ungated metadata.
#[must_use]
pub fn field_key_allowed(key: &str) -> bool {
    FIELD_KEYS.contains(&key)
}

/// The structural kinds a stored field can have.
///
/// This is the gate's own [`crate::gate::FieldKind`], re-exported rather than
/// duplicated: one definition keeps the ungated metadata surface and the field
/// policy (`is_revealable`, the audit vocabulary) from drifting apart (V1
/// review S2 M1).
pub use crate::gate::FieldKind;

/// Classifies a stored value. `attachment` says whether the entry records the
/// field in its attachment map, which a value of any shape cannot express.
#[must_use]
pub fn field_kind(value: &Value, attachment: bool) -> FieldKind {
    if attachment {
        return FieldKind::Attachment;
    }
    match value {
        Value::String(_) => FieldKind::String,
        Value::Object(map) if is_totp_object(map) => FieldKind::Totp,
        _ => FieldKind::Object,
    }
}

/// A TOTP object is a map holding a non-empty seed. The `add` form writes no
/// `type` key, the importer writes `type: totp`; both are the same object, and
/// `get` already generates the code from `secret` alone
/// (`vault_commands::entry_totp`).
fn is_totp_object(map: &Map<String, Value>) -> bool {
    !matches!(map.get("type").and_then(Value::as_str), Some(other) if other != "totp")
        && map
            .get("secret")
            .and_then(Value::as_str)
            .is_some_and(|secret| !secret.is_empty())
}

/// The structural TOTP parameters of one field: `digits`, `period` and
/// `algorithm`, with the defaults `entry_totp` applies when it generates a code.
///
/// This is the only shape in which a TOTP object may cross an ungated surface:
/// the seed, the issuer, the account and a generated `code` are values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TotpStructure {
    /// Code length in digits.
    pub digits: i64,
    /// Code lifetime in seconds.
    pub period: i64,
    /// Hash algorithm name (`SHA1`, `SHA256`, `SHA512`).
    pub algorithm: String,
}

impl TotpStructure {
    /// The structure of a stored value, or `None` when the value is not a TOTP
    /// object.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        let map = value.as_object()?;
        if !is_totp_object(map) {
            return None;
        }
        Some(Self {
            digits: map.get("digits").and_then(Value::as_i64).unwrap_or(6),
            period: map.get("period").and_then(Value::as_i64).unwrap_or(30),
            algorithm: map
                .get("algorithm")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .unwrap_or("SHA1")
                .to_owned(),
        })
    }

    /// The three allow-listed keys as a JSON object.
    #[must_use]
    pub fn to_map(&self) -> Map<String, Value> {
        Map::from_iter([
            (
                "algorithm".to_owned(),
                Value::String(self.algorithm.clone()),
            ),
            ("digits".to_owned(), Value::from(self.digits)),
            ("period".to_owned(), Value::from(self.period)),
        ])
    }
}

/// The structural view of a TOTP object: `digits`, `period` and `algorithm`
/// only. The seed, the issuer, the account and a generated code never appear.
#[must_use]
pub fn totp_structure(value: &Value) -> Option<Map<String, Value>> {
    TotpStructure::from_value(value).map(|structure| structure.to_map())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_outside_the_allow_list_are_not_ungated() {
        for key in ["path", "version", "field_count", "auto_rotate", "created"] {
            assert!(entry_key_allowed(key), "{key}");
        }
        for key in [
            "has_value",
            "hasvalue",
            "type",
            "usage_hint",
            "tags",
            "handle",
            "usage",
            "fields",
            "length",
            "digest",
        ] {
            assert!(!entry_key_allowed(key), "{key}");
        }
        for key in [
            "name",
            "kind",
            "revealable",
            "digits",
            "period",
            "algorithm",
        ] {
            assert!(field_key_allowed(key), "{key}");
        }
        for key in [
            "value", "length", "digest", "handle", "usage", "secret", "code",
        ] {
            assert!(!field_key_allowed(key), "{key}");
        }
    }

    #[test]
    fn kinds_and_revealability() {
        assert_eq!(
            field_kind(&Value::String("v".into()), false),
            FieldKind::String
        );
        assert_eq!(
            field_kind(&serde_json::json!([1, 2]), false),
            FieldKind::Object
        );
        assert_eq!(
            field_kind(&serde_json::json!({"a": 1}), false),
            FieldKind::Object
        );
        assert_eq!(
            field_kind(&Value::String("v".into()), true),
            FieldKind::Attachment
        );
        let totp = serde_json::json!({"type": "totp", "secret": "JBSWY3DP"});
        assert_eq!(field_kind(&totp, false), FieldKind::Totp);
        assert!(FieldKind::String.is_revealable());
        assert!(FieldKind::Totp.is_revealable());
        assert!(!FieldKind::Attachment.is_revealable());
        assert!(!FieldKind::Object.is_revealable());
    }

    #[test]
    fn totp_structure_drops_the_seed_the_issuer_and_the_account() {
        let totp = serde_json::json!({
            "type": "totp",
            "secret": "JBSWY3DPEHPK3PXP",
            "issuer": "Example",
            "account": "alice@example.test",
            "digits": 6,
            "period": 30,
            "algorithm": "SHA1",
            "code": "123456",
        });
        let structural = totp_structure(&totp).expect("totp structure");
        let keys = structural.keys().cloned().collect::<Vec<_>>();
        assert_eq!(keys, vec!["algorithm", "digits", "period"]);
        assert_eq!(structural["digits"], serde_json::json!(6));
        assert_eq!(structural["period"], serde_json::json!(30));
        assert_eq!(structural["algorithm"], serde_json::json!("SHA1"));
        assert!(totp_structure(&serde_json::json!({"type": "totp"})).is_none());
        assert!(totp_structure(&serde_json::json!("plain")).is_none());
    }
}
