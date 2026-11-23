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

/// Field-level keys an ungated projection may emit.
pub const FIELD_KEYS: &[&str] = &["name", "kind", "revealable"];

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

/// The structural kind of a stored field value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldKind {
    /// A single scalar string (the only kind that carries one value).
    Str,
    /// A TOTP object (`type: totp` with a non-empty seed).
    Totp,
    /// A field recorded in the entry's attachment map.
    Attachment,
    /// Any other object, array, number, boolean or null.
    Object,
}

impl FieldKind {
    /// The wire spelling of the kind.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Str => "string",
            Self::Totp => "totp",
            Self::Attachment => "attachment",
            Self::Object => "object",
        }
    }

    /// Whether one approval can release this field as a value. Attachments and
    /// objects are not single scalars: an attachment goes through the file
    /// surface and an object is not revealable as a whole.
    #[must_use]
    pub fn revealable(self) -> bool {
        matches!(self, Self::Str | Self::Totp)
    }
}

/// Classifies a stored value. `attachment` says whether the entry records the
/// field in its attachment map, which a value of any shape cannot express.
#[must_use]
pub fn field_kind(value: &Value, attachment: bool) -> FieldKind {
    if attachment {
        return FieldKind::Attachment;
    }
    match value {
        Value::String(_) => FieldKind::Str,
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

/// The structural view of a TOTP object: `digits`, `period` and `algorithm`
/// only. The seed, the issuer, the account and a generated code never appear.
#[must_use]
pub fn totp_structure(value: &Value) -> Option<Map<String, Value>> {
    let map = value.as_object()?;
    if !is_totp_object(map) {
        return None;
    }
    // The same defaults `entry_totp` applies when it generates the code, so the
    // structural view always names all three parameters.
    let digits = map.get("digits").and_then(Value::as_i64).unwrap_or(6);
    let period = map.get("period").and_then(Value::as_i64).unwrap_or(30);
    let algorithm = map
        .get("algorithm")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("SHA1");
    let mut structural = Map::new();
    structural.insert("algorithm".to_owned(), Value::String(algorithm.to_owned()));
    structural.insert("digits".to_owned(), Value::from(digits));
    structural.insert("period".to_owned(), Value::from(period));
    Some(structural)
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
        for key in ["name", "kind", "revealable"] {
            assert!(field_key_allowed(key), "{key}");
        }
        for key in ["value", "length", "digest", "handle", "usage"] {
            assert!(!field_key_allowed(key), "{key}");
        }
    }

    #[test]
    fn kinds_and_revealability() {
        assert_eq!(
            field_kind(&Value::String("v".into()), false),
            FieldKind::Str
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
        assert!(FieldKind::Str.revealable());
        assert!(FieldKind::Totp.revealable());
        assert!(!FieldKind::Attachment.revealable());
        assert!(!FieldKind::Object.revealable());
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
