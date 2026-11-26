//! Deny-by-default masking for structured output (design §7.1 item F1).
//!
//! Structured output (`--json`, `--output json|yaml`) without `--print` never
//! carries a value. The old rule masked a field only when its *name* contained
//! one of a few words, which leaked `username`, `url`, `notes`, `pin`, `cvv`
//! and every nested object such as `totp.secret`. The rule is now inverted:
//! every value is masked, whether it is a scalar, an array or an object, and a
//! TOTP object keeps only its structural parameters (`digits`, `period`,
//! `algorithm`) because those are not values.
//!
//! `--print` and the text renderer are the reveal paths; the value gate (a
//! later slice) puts an approval in front of them.

use std::collections::BTreeMap;

use serde_json::Value;
use symvault_core::metadata;

use crate::vault_commands::GetResult;

/// The text that replaces a value.
pub const MASK: &str = "***";

/// Masks one stored field value.
///
/// A TOTP object is replaced by `{"digits", "period", "algorithm"}`; everything
/// else — scalars, arrays, objects, null — becomes [`MASK`]. Field names stay
/// visible: they are structural metadata (§5.10).
#[must_use]
pub fn mask_field_value(value: &Value) -> Value {
    if let Some(structural) = metadata::totp_structure(value) {
        return Value::Object(structural);
    }
    Value::String(MASK.to_owned())
}

/// Applies the masking rule to a `get` result.
///
/// The stored values are `Secret`s: the projection reads each one through
/// `expose_secret`, and the replacement map is built before the `EntryData` is
/// swapped in, so the dropped `Secret`s wipe their old contents on drop.
#[must_use]
#[allow(
    clippy::disallowed_methods,
    reason = "build the fixed redacted get projection, not plaintext output"
)]
pub fn mask_get_result(result: GetResult) -> GetResult {
    match result {
        GetResult::Field { path, field, .. } => GetResult::Field {
            path,
            field,
            value: Value::String(MASK.to_owned()),
        },
        GetResult::Entry { path, mut entry } => {
            // Release site: masked structured output reads and replaces every
            // value.
            let masked: BTreeMap<String, Value> = entry
                .data
                .iter()
                .map(|(name, value)| (name.clone(), mask_field_value(value.expose_secret())))
                .collect();
            entry.data = masked.into();
            GetResult::Entry { path, entry }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry(data: BTreeMap<String, Value>) -> GetResult {
        GetResult::Entry {
            path: "p".to_owned(),
            entry: Box::new(symvault_store::Entry {
                data: data.into(),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn every_value_kind_is_masked_including_username_url_and_notes() {
        let GetResult::Entry { entry, .. } = mask_get_result(entry(BTreeMap::from([
            ("username".to_owned(), Value::String("alice".into())),
            (
                "url".to_owned(),
                Value::String("https://example.test".into()),
            ),
            ("notes".to_owned(), Value::String("a,b".into())),
            ("pin".to_owned(), Value::String("1234".into())),
            ("cvv".to_owned(), Value::String("999".into())),
            (
                "private_key_b64_0000".to_owned(),
                Value::String("QUJD".into()),
            ),
            ("list".to_owned(), serde_json::json!(["one", "two"])),
            ("object".to_owned(), serde_json::json!({"nested": "value"})),
            ("number".to_owned(), serde_json::json!(42)),
            ("nothing".to_owned(), Value::Null),
        ]))) else {
            panic!("entry expected");
        };
        for (name, value) in &entry.data {
            assert_eq!(value.expose_secret(), MASK, "{name} must be masked");
        }
        assert_eq!(entry.data.len(), 10, "names are kept");
    }

    #[test]
    fn a_totp_object_keeps_only_its_structural_parameters() {
        let GetResult::Entry { entry, .. } = mask_get_result(entry(BTreeMap::from([(
            "totp".to_owned(),
            serde_json::json!({
                "type": "totp",
                "secret": "JBSWY3DPEHPK3PXP",
                "issuer": "Example",
                "account": "alice@example.test",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA256",
            }),
        )]))) else {
            panic!("entry expected");
        };
        let totp = entry.data["totp"]
            .expose_secret()
            .as_object()
            .expect("totp object");
        assert_eq!(
            totp.keys().cloned().collect::<Vec<_>>(),
            vec!["algorithm", "digits", "period"]
        );
        for (name, value) in &entry.data {
            assert!(
                !value
                    .expose_secret()
                    .to_string()
                    .contains("JBSWY3DPEHPK3PXP"),
                "{name} must not carry the TOTP seed"
            );
        }
    }

    #[test]
    fn a_single_field_read_is_always_masked() {
        let GetResult::Field { value, .. } = mask_get_result(GetResult::Field {
            path: "p".to_owned(),
            field: "username".to_owned(),
            value: Value::String("alice".into()),
        }) else {
            panic!("field expected");
        };
        assert_eq!(value, MASK);
    }
}
