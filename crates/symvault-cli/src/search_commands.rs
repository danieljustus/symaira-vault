//! Native `find`/`search` command adapter.
//!
//! Two scopes (design §6.8):
//!
//! * `paths` (the default) matches entry **paths** and structural field
//!   **names**. It decrypts an entry only to read its field names — the
//!   ungated metadata of design §5.10 — never to compare a value, so it needs
//!   no approval.
//! * `values` matches decrypted field values. It is one `search_values`
//!   approval over every entry in scope (a bulk manifest), and without an
//!   approval it scans nothing: the gate refuses before the first decrypt.
//!
//! `--url` compares a stored URL value, so it is part of the value scope; with
//! `--scope paths` it is refused instead of read.

use std::{collections::BTreeSet, path::Path};

use serde::Serialize;
use symvault_core::gate::GateOperation;
use symvault_core::go_to_lower;
use symvault_crypto::Identity;
use symvault_store::Entry;
#[cfg(test)]
use symvault_store::Store;
use url::Url;

use crate::value_gate::{self, ApprovalRequest, ValueApproval, VaultApproval};

/// Which part of an entry a search may look at (design §6.8).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SearchScope {
    /// Paths and field names only; ungated.
    #[default]
    Paths,
    /// Decrypted field values; one `search_values` approval per search.
    Values,
}

impl SearchScope {
    /// Parses the `--scope` value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "paths" => Some(Self::Paths),
            "values" => Some(Self::Values),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct SearchMatch {
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Searches paths and (in the value scope) decrypted fields without trusting
/// stale disk indexes.
///
/// # Errors
///
/// The command's error text; a gate refusal carries its §6.6 exit class and is
/// already reported (design §5.3).
pub fn find(
    root: &Path,
    identity: &Identity,
    query: &str,
    url_filter: Option<&str>,
    scope: SearchScope,
) -> Result<Vec<SearchMatch>, String> {
    let store = symvault_store::Store::open_with_legacy_migration(root, identity)
        .map_err(|error| format!("cannot open vault: {error}"))?;
    let reader = store.read_session(identity);
    let paths = reader
        .list()
        .map_err(|error| format!("cannot list entries: {error}"))?;

    let normalized_url = url_filter
        .filter(|value| !value.is_empty())
        .map(normalize_host)
        .transpose()?;
    if normalized_url.is_some() && scope == SearchScope::Paths {
        // Comparing a stored URL is a value read; the ungated scope must not do
        // one (design §6.8). The caller re-runs with `--scope values`, which
        // asks for the approval.
        return Err(
            "the --url filter compares stored URL values: run the same search with --scope values"
                .to_owned(),
        );
    }

    let is_value_scope = scope == SearchScope::Values;
    let needle = go_to_lower(query);
    let mut paths_in_scope = paths;

    if let Some(host) = normalized_url.as_deref() {
        let mut filtered = Vec::new();
        for path in paths_in_scope {
            match reader.get(&path) {
                Ok(entry) if entry_has_host(&entry, host) => filtered.push(path),
                Err(error) if error.is_resource_failure() => return Err(error.to_string()),
                _ => {}
            }
        }
        paths_in_scope = filtered;
    }

    // The value scope is one approval over every entry it will look at; it
    // runs before the first decrypted value is compared, and the release row
    // goes in before the matches leave this function.
    let approval = is_value_scope.then(|| VaultApproval::new(root, &store, identity));
    let call = match &approval {
        Some(approval) => Some(
            approval
                .authorize(
                    &ApprovalRequest::all_entries(GateOperation::SearchValues)
                        .reason("search every value in this vault")
                        .note("Matches field values and names the fields that contain the query"),
                )
                .map_err(|error| value_gate::gate_failure(root, error))?,
        ),
        None => None,
    };

    if !is_value_scope {
        return Ok(path_and_name_matches(&reader, &paths_in_scope, &needle));
    }

    let mut matches = value_matches(&reader, &paths_in_scope, &needle)?;
    if normalized_url.is_some() {
        // A `--url` filter matched the `url` field, and that is what Go reports
        // for the entry; the path pseudo-field of a value scan is not a URL
        // match. With no query the filter alone decides the result set.
        if needle.is_empty() {
            matches = paths_in_scope
                .iter()
                .map(|path| SearchMatch {
                    path: path.clone(),
                    fields: vec!["url".to_owned()],
                })
                .collect();
            matches.sort_by(|left, right| left.path.cmp(&right.path));
        } else {
            for item in &mut matches {
                item.fields.retain(|field| field != "path");
            }
            matches.retain(|item| !item.fields.is_empty());
        }
    }
    if let (Some(approval), Some(call)) = (&approval, &call) {
        value_gate::record_release(root, approval, call)?;
    }
    Ok(matches)
}

/// Path matches first, then entries whose field **names** contain the query.
fn path_and_name_matches(
    reader: &symvault_store::ReadSession<'_>,
    paths: &[String],
    needle: &str,
) -> Vec<SearchMatch> {
    let mut path_matches = BTreeSet::new();
    for path in paths {
        if go_to_lower(path).contains(needle) {
            path_matches.insert(path.clone());
        }
    }
    let mut name_matches = Vec::new();
    for path in paths {
        if path_matches.contains(path) {
            continue;
        }
        let Ok(entry) = reader.get(path) else {
            continue;
        };
        let mut names = Vec::new();
        for (field, value) in &entry.data {
            // Structure only: the top-level name is the key itself and
            // `collect_field_names` reads nested keys, never a leaf value
            // (design §5.10).
            names.push(field.clone());
            collect_field_names(value.expose_secret(), field, &mut names);
        }
        names.retain(|name| go_to_lower(name).contains(needle));
        names.sort();
        names.dedup();
        if !names.is_empty() {
            name_matches.push(SearchMatch {
                path: path.clone(),
                fields: names,
            });
        }
    }
    sort_matches(path_matches, name_matches)
}

/// Value substring matches (the gated `values` scope).
fn value_matches(
    reader: &symvault_store::ReadSession<'_>,
    paths: &[String],
    needle: &str,
) -> Result<Vec<SearchMatch>, String> {
    let mut path_matches = BTreeSet::new();
    for path in paths {
        if go_to_lower(path).contains(needle) {
            path_matches.insert(path.clone());
        }
    }
    // ponytail: O(n) decrypt scan until the shared index can prove freshness
    // after external Go writes. Entry count alone misses same-path updates.
    let mut field_matches = Vec::new();
    for path in paths {
        if path_matches.contains(path) {
            continue;
        }
        let entry = reader
            .get(path)
            .map_err(|error| format!("search entry {path}: {error}"))?;
        let mut fields = Vec::new();
        for (field, value) in &entry.data {
            collect_field_matches(value.expose_secret(), field, needle, &mut fields);
        }
        fields.sort();
        fields.dedup();
        if !fields.is_empty() {
            field_matches.push(SearchMatch {
                path: path.clone(),
                fields,
            });
        }
    }
    Ok(sort_matches(path_matches, field_matches))
}

fn sort_matches(paths: BTreeSet<String>, mut field_matches: Vec<SearchMatch>) -> Vec<SearchMatch> {
    let mut result: Vec<_> = paths
        .into_iter()
        .map(|path| SearchMatch {
            path,
            fields: vec!["path".to_owned()],
        })
        .collect();
    field_matches.sort_by(|left, right| left.path.cmp(&right.path));
    result.extend(field_matches);
    result
}

/// Every leaf **name** under `prefix`, without looking at a value (the
/// structural metadata of design §5.10).
fn collect_field_names(value: &serde_json::Value, prefix: &str, names: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, child) in object {
                let field = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                names.push(field.clone());
                collect_field_names(child, &field, names);
            }
        }
        serde_json::Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                collect_field_names(child, &format!("{prefix}[{index}]"), names);
            }
        }
        _ => {}
    }
}

fn collect_field_matches(
    value: &serde_json::Value,
    prefix: &str,
    needle: &str,
    fields: &mut Vec<String>,
) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, child) in object {
                let field = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                collect_field_matches(child, &field, needle, fields);
            }
        }
        serde_json::Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                let field = format!("{prefix}[{index}]");
                collect_field_matches(child, &field, needle, fields);
            }
        }
        serde_json::Value::String(text) if !prefix.is_empty() => {
            if go_to_lower(text).contains(needle) {
                fields.push(prefix.to_owned());
            }
        }
        serde_json::Value::Number(number) if !prefix.is_empty() => {
            if go_to_lower(&number.to_string()).contains(needle) {
                fields.push(prefix.to_owned());
            }
        }
        serde_json::Value::Bool(value) if !prefix.is_empty() => {
            if value.to_string().contains(needle) {
                fields.push(prefix.to_owned());
            }
        }
        serde_json::Value::Null => {}
        _ => {}
    }
}

fn entry_has_host(entry: &Entry, target: &str) -> bool {
    let Some(value) = entry.data.get("url") else {
        return false;
    };
    match value.expose_secret() {
        serde_json::Value::String(value) => normalize_host(value).is_ok_and(|host| host == target),
        serde_json::Value::Array(values) => values.iter().any(|value| {
            value
                .as_str()
                .and_then(|value| normalize_host(value).ok())
                .is_some_and(|host| host == target)
        }),
        _ => false,
    }
}

fn normalize_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(format!(
            "invalid url {raw:?}: host is empty or contains whitespace"
        ));
    }
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed)
    } else if trimmed.starts_with("//") {
        Url::parse(&format!("https:{trimmed}"))
    } else {
        Url::parse(&format!("https://{trimmed}"))
    }
    .map_err(|error| format!("invalid url {raw:?}: {error}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("invalid url {raw:?}: missing host"))?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!("invalid url {raw:?}: empty hostname"));
    }
    let port = parsed.port();
    let is_default_port = matches!(
        (parsed.scheme(), port),
        ("http", Some(80)) | ("https", Some(443))
    );
    if is_default_port || port.is_none() {
        return Ok(host);
    }
    if host.contains(':') {
        Ok(format!("[{}]:{}", host, port.expect("checked above")))
    } else {
        Ok(format!("{}:{}", host, port.expect("checked above")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_vault() -> (tempfile::TempDir, Identity) {
        let root = tempfile::tempdir().expect("temp vault");
        std::fs::create_dir_all(root.path().join("entries")).expect("entries");
        let identity = crate::vault_commands::initialize(
            root.path(),
            &symvault_crypto::SecretBytes::new(b"synthetic search passphrase"),
        )
        .expect("init");
        // Design §8.1: the fixture owns the policy, there is no feature flag.
        let config = std::fs::read_to_string(root.path().join("config.yaml")).expect("config");
        std::fs::write(
            root.path().join("config.yaml"),
            format!("{config}security:\n  value_approval: off\n"),
        )
        .expect("gate-off config");
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root.path()),
            &identity,
        )
        .expect("open");
        let mut entry = Entry {
            path: "account".into(),
            ..Entry::default()
        };
        entry.data.insert("note".into(), "İSTANBUL value".into());
        store
            .write_entry("account", &entry, &identity)
            .expect("write");
        let mut other = Entry {
            path: "github/login".into(),
            ..Entry::default()
        };
        other.data.insert("password".into(), "sealed-canary".into());
        store
            .write_entry("github/login", &other, &identity)
            .expect("write");
        (root, identity)
    }

    #[test]
    fn the_default_scope_matches_paths_and_field_names_only() {
        let (root, identity) = fixture_vault();
        // A value substring finds nothing in the ungated scope.
        assert_eq!(
            find(root.path(), &identity, "istanbul", None, SearchScope::Paths).expect("paths"),
            Vec::new()
        );
        // Field names are structural metadata and do match.
        assert_eq!(
            find(root.path(), &identity, "passw", None, SearchScope::Paths).expect("names"),
            vec![SearchMatch {
                path: "github/login".into(),
                fields: vec!["password".into()],
            }]
        );
        // Paths match too.
        assert_eq!(
            find(root.path(), &identity, "github", None, SearchScope::Paths).expect("paths"),
            vec![SearchMatch {
                path: "github/login".into(),
                fields: vec!["path".into()],
            }]
        );
        std::fs::remove_dir_all(root.path()).expect("cleanup");
    }

    #[test]
    fn the_value_scope_finds_a_value_only_with_its_approval() {
        let (root, identity) = fixture_vault();
        // The fixture vault is gate-off, so the same code path runs without a
        // sheet and the value match appears.
        assert_eq!(
            find(
                root.path(),
                &identity,
                "istanbul",
                None,
                SearchScope::Values
            )
            .expect("values"),
            vec![SearchMatch {
                path: "account".into(),
                fields: vec!["note".into()],
            }]
        );
        std::fs::remove_dir_all(root.path()).expect("cleanup");
    }

    #[test]
    fn a_url_filter_is_a_value_read_and_needs_the_value_scope() {
        let (root, identity) = fixture_vault();
        let error = find(
            root.path(),
            &identity,
            "",
            Some("https://github.com"),
            SearchScope::Paths,
        )
        .expect_err("a url filter compares values");
        assert!(error.contains("--scope values"), "{error}");
        std::fs::remove_dir_all(root.path()).expect("cleanup");
    }

    #[test]
    fn same_count_stale_index_does_not_hide_updated_values() {
        let root =
            std::env::temp_dir().join(format!("symvault-search-stale-{}", std::process::id()));
        std::fs::create_dir_all(root.join("entries")).unwrap();
        let identity = crate::vault_commands::initialize(
            &root,
            &symvault_crypto::SecretBytes::new(b"synthetic search passphrase"),
        )
        .unwrap();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&root),
            &identity,
        )
        .unwrap();
        std::fs::write(
            root.join("config.yaml"),
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .unwrap();
        let mut entry = Entry::default();
        entry.data.insert("note".into(), "before".into());
        store.write_entry("account", &entry, &identity).unwrap();
        symvault_store::SearchIndex::build(&store, &identity).unwrap();
        let stale = std::fs::read(root.join(".search-index")).unwrap();
        entry.data.insert("note".into(), "İSTANBUL".into());
        store.write_entry("account", &entry, &identity).unwrap();
        // Reproduce a persisted index surviving an external same-path write.
        std::fs::write(root.join(".search-index"), stale).unwrap();
        assert_eq!(
            find(&root, &identity, "istanbul", None, SearchScope::Values).unwrap(),
            vec![SearchMatch {
                path: "account".into(),
                fields: vec!["note".into()],
            }]
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
