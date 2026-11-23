//! ADR-A (V1 slice S1) declared projection of the recorded Go metadata.
//!
//! The MCP fixtures under `testdata/port/mcp/` are frozen Go recordings and are
//! anchored byte for byte by `scripts/rust-port/mcp_fixture_contract.py`, so
//! they are not rewritten. The ratified ungated metadata allow-list (design
//! §5.10, decision D10) removes `has_value` everywhere and stops emitting
//! `type`, `usage_hint`, `tags`, the per-field `handle`/`usage` hints and full
//! TOTP internals from an ungated projection, and adds `field_count` and
//! `revealable`.
//!
//! Replays therefore project the *recorded* side onto the allow-list before
//! comparing, and [`apply`] reports how many keys it removed: a fixture that
//! stops carrying them makes the projection a no-op and must fail instead of
//! silently re-baselining.

use serde_json::{Map, Value};

/// Keys an ungated entry projection no longer carries.
const REMOVED_ENTRY_KEYS: &[&str] = &["has_value", "type", "usage_hint", "tags"];

/// Keys an ungated field projection no longer carries.
const REMOVED_FIELD_KEYS: &[&str] = &["handle", "usage"];

/// Projects every recorded metadata object in `value` onto the allow-list.
/// Returns the number of keys removed or added.
pub fn apply(value: &mut Value) -> usize {
    match value {
        Value::String(text) if text.trim_start().starts_with(['{', '[']) => {
            match serde_json::from_str::<Value>(text) {
                Ok(mut nested) => {
                    let changed = apply(&mut nested);
                    if changed > 0 {
                        *text = symvault_gojson::to_string(&nested).expect("re-encode projection");
                    }
                    changed
                }
                Err(_) => 0,
            }
        }
        Value::Array(items) => items.iter_mut().map(apply).sum(),
        Value::Object(map) => {
            let mut changed = 0;
            for value in map.values_mut() {
                changed += apply(value);
            }
            if is_entry_projection(map) {
                changed += project_entry(map);
            }
            changed
        }
        _ => 0,
    }
}

fn is_entry_projection(map: &Map<String, Value>) -> bool {
    map.contains_key("path") && map.contains_key("has_value")
}

fn project_entry(map: &mut Map<String, Value>) -> usize {
    let mut changed = 0;
    for key in REMOVED_ENTRY_KEYS {
        if map.remove(*key).is_some() {
            changed += 1;
        }
    }
    if let Some(Value::Array(fields)) = map.get_mut("fields") {
        changed += 1;
        let count = i64::try_from(fields.len()).unwrap_or(i64::MAX);
        for field in fields.iter_mut() {
            let Some(field) = field.as_object_mut() else {
                continue;
            };
            for key in REMOVED_FIELD_KEYS {
                if field.remove(*key).is_some() {
                    changed += 1;
                }
            }
            let kind = field
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("object")
                .to_owned();
            field.insert(
                "revealable".to_owned(),
                Value::Bool(matches!(kind.as_str(), "string" | "totp")),
            );
            changed += 1;
        }
        map.insert("field_count".to_owned(), Value::from(count));
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_summaries_lose_the_value_derived_keys() {
        let mut recorded = serde_json::json!([{
            "path": "alpha",
            "type": "login",
            "usage_hint": "Use for authentication.",
            "has_value": true,
            "field_count": 2
        }]);
        assert_eq!(apply(&mut recorded), 3);
        assert_eq!(
            recorded,
            serde_json::json!([{"path": "alpha", "field_count": 2}])
        );
    }

    #[test]
    fn nested_json_strings_are_projected_too() {
        let mut recorded =
            serde_json::json!({"content": [{"text": "[{\"path\":\"a\",\"has_value\":false}]"}]});
        assert_eq!(apply(&mut recorded), 1);
        assert_eq!(recorded["content"][0]["text"], "[{\"path\":\"a\"}]");
    }

    #[test]
    fn entry_metadata_loses_the_gated_keys_and_gains_field_count_and_revealable() {
        let mut recorded = serde_json::json!({
            "path": "alpha",
            "type": "login",
            "usage_hint": "hint",
            "tags": ["t"],
            "has_value": true,
            "fields": [
                {"handle": "op://alpha/password", "kind": "string", "name": "password", "usage": {"n": 1}},
                {"handle": "op://alpha/blob", "kind": "object", "name": "blob", "usage": {"n": 1}}
            ]
        });
        assert!(apply(&mut recorded) > 0);
        assert!(recorded.get("has_value").is_none());
        assert!(recorded.get("type").is_none());
        assert!(recorded.get("usage_hint").is_none());
        assert!(recorded.get("tags").is_none());
        assert_eq!(recorded["field_count"], 2);
        assert_eq!(
            recorded["fields"][0],
            serde_json::json!({"kind": "string", "name": "password", "revealable": true})
        );
        assert_eq!(
            recorded["fields"][1],
            serde_json::json!({"kind": "object", "name": "blob", "revealable": false})
        );
    }

    #[test]
    fn an_already_allow_listed_object_is_untouched() {
        let mut allowed = serde_json::json!({"path": "alpha", "field_count": 1});
        assert_eq!(apply(&mut allowed), 0);
        assert_eq!(
            allowed,
            serde_json::json!({"path": "alpha", "field_count": 1})
        );
    }
}
