//! `MetadataView` — the value-free projection of one entry (design §5.10, S2b).
//!
//! Every ungated surface (CLI `list`, MCP `list_entries`/`get_entry_metadata`,
//! FFI metadata, Desktop projections) is meant to consume this type. It holds
//! only the keys of the §5.10 allow-list: `path`, `version`, field `name`,
//! `kind` (`string`, `totp`, `attachment`, `object`), `revealable`,
//! `field_count`, timestamps and `auto_rotate`. It carries no value, no length,
//! no digest and no emptiness flag, so a projection built from it cannot leak
//! one by accident.
//!
//! There is no public constructor and no constructor that accepts values: the
//! only way to obtain a view is [`crate::Store::metadata`] (or
//! [`crate::Entry::metadata_view`], which already received the decrypted
//! entry). A value-carrying constructor is not expressible:
//!
//! ```compile_fail
//! use symvault_store::MetadataView;
//! // Fields are private and there is no `new`.
//! let _ = MetadataView { path: String::new(), fields: Vec::new() };
//! ```
//!
//! ```compile_fail
//! use symvault_store::MetadataView;
//! // No constructor takes values.
//! let _ = MetadataView::from_values(vec![("password".to_owned(), "hunter2".to_owned())]);
//! ```

use serde_json::{Map, Value};
use symvault_core::gate::FieldKind;

use crate::Entry;

/// One field of the ungated projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldMetadata {
    name: String,
    kind: FieldKind,
}

impl FieldMetadata {
    /// The field name (structural).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The field kind.
    #[must_use]
    pub const fn kind(&self) -> FieldKind {
        self.kind
    }

    /// Whether one approval can release this field as a value.
    #[must_use]
    pub const fn revealable(&self) -> bool {
        self.kind.is_revealable()
    }

    fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("name".to_owned(), Value::String(self.name.clone()));
        map.insert(
            "kind".to_owned(),
            Value::String(self.kind.as_str().to_owned()),
        );
        map.insert("revealable".to_owned(), Value::Bool(self.revealable()));
        Value::Object(map)
    }
}

/// The structural view of one entry: names, kinds and timestamps only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataView {
    path: String,
    version: i64,
    created: String,
    updated: String,
    expires_at: Option<String>,
    auto_rotate: bool,
    fields: Vec<FieldMetadata>,
}

impl MetadataView {
    /// Builds the view from a decrypted entry. Deliberately private: callers
    /// get a view from the store, never from a value map.
    pub(crate) fn from_entry(entry: &Entry) -> Self {
        let fields = entry
            .data
            .iter()
            .map(|(name, value)| FieldMetadata {
                name: name.clone(),
                kind: classify(
                    name,
                    &entry.secret_metadata.attachments,
                    value.expose_secret(),
                ),
            })
            .collect();
        Self {
            path: entry.path.clone(),
            version: entry.metadata.version,
            created: entry.metadata.created.clone(),
            updated: entry.metadata.updated.clone(),
            expires_at: entry.secret_metadata.expires_at.clone(),
            auto_rotate: entry.secret_metadata.auto_rotate,
            fields,
        }
    }

    /// The entry path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The entry version.
    #[must_use]
    pub const fn version(&self) -> i64 {
        self.version
    }

    /// The RFC3339 creation timestamp.
    #[must_use]
    pub fn created(&self) -> &str {
        &self.created
    }

    /// The RFC3339 update timestamp.
    #[must_use]
    pub fn updated(&self) -> &str {
        &self.updated
    }

    /// The optional RFC3339 expiry.
    #[must_use]
    pub fn expires_at(&self) -> Option<&str> {
        self.expires_at.as_deref()
    }

    /// Whether the secret auto-rotates.
    #[must_use]
    pub const fn auto_rotate(&self) -> bool {
        self.auto_rotate
    }

    /// Number of fields (structural).
    #[must_use]
    pub fn field_count(&self) -> usize {
        self.fields.len()
    }

    /// The fields in name order.
    #[must_use]
    pub fn fields(&self) -> &[FieldMetadata] {
        &self.fields
    }

    /// Fills an absent stored path with the requested logical path.
    pub(crate) fn set_path(&mut self, path: &str) {
        if self.path.is_empty() {
            self.path = path.to_owned();
        }
    }

    /// The §5.10 JSON projection. Contains only allow-listed keys and no value.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("path".to_owned(), Value::String(self.path.clone()));
        map.insert("version".to_owned(), Value::from(self.version));
        map.insert(
            "field_count".to_owned(),
            Value::from(self.fields.len() as u64),
        );
        map.insert("auto_rotate".to_owned(), Value::Bool(self.auto_rotate));
        map.insert("created".to_owned(), Value::String(self.created.clone()));
        map.insert("updated".to_owned(), Value::String(self.updated.clone()));
        map.insert(
            "expires_at".to_owned(),
            self.expires_at.clone().map_or(Value::Null, Value::String),
        );
        map.insert(
            "fields".to_owned(),
            Value::Array(self.fields.iter().map(FieldMetadata::to_json).collect()),
        );
        Value::Object(map)
    }
}

/// Classifies one stored value without copying it out.
fn classify(
    name: &str,
    attachments: &std::collections::BTreeMap<String, crate::AttachmentInfo>,
    value: &Value,
) -> FieldKind {
    if attachments.contains_key(name) {
        return FieldKind::Attachment;
    }
    match value {
        Value::String(_) => FieldKind::String,
        Value::Object(map) if is_totp_object(map) => FieldKind::Totp,
        _ => FieldKind::Object,
    }
}

/// A TOTP object holds a non-empty seed; `issuer` and `account` are values and
/// never appear in the view.
fn is_totp_object(map: &Map<String, Value>) -> bool {
    !matches!(map.get("type").and_then(Value::as_str), Some(other) if other != "totp")
        && map
            .get("secret")
            .and_then(Value::as_str)
            .is_some_and(|secret| !secret.is_empty())
}

#[cfg(test)]
mod tests {
    use super::MetadataView;
    use crate::{Entry, EntryData};
    use serde_json::{Value, json};

    fn entry() -> Entry {
        Entry {
            path: "work/github".into(),
            data: EntryData::from([
                ("password".to_owned(), json!("hunter2-do-not-print")),
                ("username".to_owned(), json!("alice@example.test")),
                ("url".to_owned(), json!("https://example.test")),
                (
                    "totp".to_owned(),
                    json!({"secret": "JBSWY3DPEHPK3PXP", "issuer": "Bank", "account": "alice"}),
                ),
                ("note".to_owned(), json!({"nested": "hidden"})),
            ]),
            ..Entry::default()
        }
    }

    #[test]
    fn the_view_has_every_field_but_no_value() {
        let view = MetadataView::from_entry(&entry());
        assert_eq!(view.path(), "work/github");
        assert_eq!(view.field_count(), 5);
        let names: Vec<_> = view.fields().iter().map(|f| f.name()).collect();
        assert_eq!(names, ["note", "password", "totp", "url", "username"]);
        let kinds: Vec<_> = view.fields().iter().map(|f| f.kind().as_str()).collect();
        assert_eq!(kinds, ["object", "string", "totp", "string", "string"]);

        let json = view.to_json().to_string();
        for secret in [
            "hunter2-do-not-print",
            "alice@example.test",
            "https://example.test",
            "JBSWY3DPEHPK3PXP",
            "Bank",
            "alice",
            "hidden",
        ] {
            assert!(!json.contains(secret), "projection leaked {secret}");
        }
        assert!(!json.contains("has_value"));
        assert!(!json.contains("length"));
    }

    #[test]
    fn only_the_allow_listed_keys_are_projected() {
        let value = MetadataView::from_entry(&entry()).to_json();
        let root = value.as_object().expect("object");
        let mut keys: Vec<_> = root.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "auto_rotate",
                "created",
                "expires_at",
                "field_count",
                "fields",
                "path",
                "updated",
                "version"
            ]
        );
        assert_eq!(root.get("field_count").and_then(Value::as_u64), Some(5));
        let field = &root["fields"][0].as_object().expect("field object");
        let mut field_keys: Vec<_> = field.keys().map(String::as_str).collect();
        field_keys.sort_unstable();
        assert_eq!(field_keys, ["kind", "name", "revealable"]);
    }

    #[test]
    fn attachment_names_are_classified_without_reading_the_value() {
        let mut entry = entry();
        entry
            .secret_metadata
            .attachments
            .insert("file_b64_0".to_owned(), crate::AttachmentInfo::default());
        entry
            .data
            .insert("file_b64_0".to_owned(), json!("c2VjcmV0LWJ5dGVz"));
        let view = MetadataView::from_entry(&entry);
        let field = view
            .fields()
            .iter()
            .find(|field| field.name() == "file_b64_0")
            .expect("attachment field");
        assert_eq!(field.kind().as_str(), "attachment");
        assert!(!field.revealable());
        assert!(!view.to_json().to_string().contains("c2VjcmV0LWJ5dGVz"));
    }

    #[test]
    fn revealable_follows_the_shared_field_policy() {
        let view = MetadataView::from_entry(&entry());
        for field in view.fields() {
            assert_eq!(
                field.revealable(),
                matches!(field.kind().as_str(), "string" | "totp")
            );
        }
    }
}
