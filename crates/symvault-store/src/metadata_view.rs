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
//! No constructor accepts a value. A view comes from [`crate::Store::metadata`]
//! or [`crate::Entry::metadata_view`] (which already received the decrypted
//! entry), or from [`MetadataView::from_structural`] with names, kinds and
//! timestamps only — the shape a bounded read-only port uses. A value-carrying
//! constructor is not expressible:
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
use symvault_core::metadata::{self, TotpStructure};

use crate::Entry;

/// One field of the ungated projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldMetadata {
    name: String,
    kind: FieldKind,
    totp: Option<TotpStructure>,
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

    /// The structural TOTP parameters (`digits`, `period`, `algorithm`) of a
    /// `totp` field. The seed, the issuer and the account never appear.
    #[must_use]
    pub fn totp_structure(&self) -> Option<&TotpStructure> {
        self.totp.as_ref()
    }

    fn to_json(&self, totp_keys: bool) -> Value {
        let mut map = Map::new();
        map.insert("name".to_owned(), Value::String(self.name.clone()));
        map.insert(
            "kind".to_owned(),
            Value::String(self.kind.as_str().to_owned()),
        );
        map.insert("revealable".to_owned(), Value::Bool(self.revealable()));
        if totp_keys && let Some(structure) = &self.totp {
            map.insert(
                "algorithm".to_owned(),
                Value::String(structure.algorithm.clone()),
            );
            map.insert("digits".to_owned(), Value::from(structure.digits));
            map.insert("period".to_owned(), Value::from(structure.period));
        }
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
    #[allow(
        clippy::disallowed_methods,
        reason = "extract structural kinds into a value-free metadata view"
    )]
    pub(crate) fn from_entry(entry: &Entry) -> Self {
        let fields = entry
            .data
            .iter()
            .map(|(name, value)| {
                let value = value.expose_secret();
                let kind = metadata::field_kind(
                    value,
                    entry.secret_metadata.attachments.contains_key(name),
                );
                FieldMetadata {
                    name: name.clone(),
                    kind,
                    totp: TotpStructure::from_value(value),
                }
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

    /// Builds a view from an already value-free projection.
    ///
    /// Every parameter is structural: names, kinds, the optional TOTP
    /// configuration and timestamps. There is no value parameter, so a caller
    /// that holds values still has no way to put one into a view.
    #[must_use]
    pub fn from_structural(
        path: &str,
        version: i64,
        created: &str,
        updated: &str,
        expires_at: Option<&str>,
        auto_rotate: bool,
        fields: impl IntoIterator<Item = (String, FieldKind, Option<TotpStructure>)>,
    ) -> Self {
        Self {
            path: path.to_owned(),
            version,
            created: created.to_owned(),
            updated: updated.to_owned(),
            expires_at: expires_at.map(str::to_owned),
            auto_rotate,
            fields: fields
                .into_iter()
                .map(|(name, kind, totp)| FieldMetadata { name, kind, totp })
                .collect(),
        }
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
    ///
    /// A `totp` field carries its structural configuration (`digits`, `period`,
    /// `algorithm`); every other field carries `name`, `kind` and `revealable`.
    /// Use [`Self::to_field_json`] for the three-key field shape the shipping
    /// MCP metadata tool emits.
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
            Value::Array(
                self.fields
                    .iter()
                    .map(|field| field.to_json(true))
                    .collect(),
            ),
        );
        Value::Object(map)
    }

    /// The three-key field projection (`name`, `kind`, `revealable`) without the
    /// structural TOTP parameters — the shape the shipping MCP
    /// `get_entry_metadata` and `access fields` emit (`access fields` adds the
    /// parameters only once the surface is wired in S5).
    #[must_use]
    pub fn to_field_json(&self) -> Value {
        Value::Array(
            self.fields
                .iter()
                .map(|field| field.to_json(false))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::MetadataView;
    use crate::{Entry, EntryData};
    use serde_json::{Value, json};
    use std::collections::BTreeSet;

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
    fn a_totp_field_carries_its_structural_parameters() {
        let view = MetadataView::from_entry(&entry());
        let totp = view
            .fields()
            .iter()
            .find(|field| field.name() == "totp")
            .expect("totp field");
        let structure = totp.totp_structure().expect("structure");
        assert_eq!(structure.digits, 6);
        assert_eq!(structure.period, 30);
        assert_eq!(structure.algorithm, "SHA1");

        let projected = view.to_json();
        let field = projected["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["name"] == "totp")
            .expect("totp projection");
        let mut keys: Vec<_> = field
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "algorithm",
                "digits",
                "kind",
                "name",
                "period",
                "revealable"
            ]
        );
        assert_eq!(field["algorithm"], "SHA1");
        assert_eq!(field["digits"], 6);
        assert_eq!(field["period"], 30);

        // The three-key shape the shipping MCP surface emits stays compact.
        let compact = view.to_field_json();
        let compact_totp = compact
            .as_array()
            .expect("fields")
            .iter()
            .find(|field| field["name"] == "totp")
            .expect("totp projection");
        assert_eq!(
            compact_totp
                .as_object()
                .expect("object")
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["kind", "name", "revealable"])
        );
    }

    #[test]
    fn only_a_totp_field_carries_parameters() {
        let view = MetadataView::from_entry(&entry());
        for field in view.fields() {
            assert_eq!(
                field.totp_structure().is_some(),
                field.kind() == symvault_core::gate::FieldKind::Totp,
                "{}",
                field.name()
            );
        }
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
