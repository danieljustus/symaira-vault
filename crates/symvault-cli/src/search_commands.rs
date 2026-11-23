//! Native `find`/`search` command adapter.
//!
//! Searches decrypted fields and paths with the Go command URL filter.

use std::{collections::BTreeSet, path::Path};

use serde::Serialize;
use symvault_core::go_to_lower;
use symvault_crypto::Identity;
use symvault_store::Entry;
#[cfg(test)]
use symvault_store::Store;
use url::Url;

use crate::vault_commands::{self, GetError, GetResult};

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct SearchMatch {
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Search paths and decrypted fields without trusting stale disk indexes.
pub fn find(
    root: &Path,
    identity: &Identity,
    query: &str,
    url_filter: Option<&str>,
) -> Result<Vec<SearchMatch>, String> {
    let store = symvault_store::Store::open_with_legacy_migration(root, identity)
        .map_err(|error| format!("cannot open vault: {error}"))?;
    let reader = store.read_session(identity);
    let mut paths = reader
        .list()
        .map_err(|error| format!("cannot list entries: {error}"))?;

    let normalized_url = url_filter
        .filter(|value| !value.is_empty())
        .map(normalize_host)
        .transpose()?;
    if let Some(host) = normalized_url.as_deref() {
        let mut filtered = Vec::new();
        for path in paths {
            match reader.get(&path) {
                Ok(entry) if entry_has_host(&entry, host) => filtered.push(path),
                Err(error) if error.is_resource_failure() => return Err(error.to_string()),
                _ => {}
            }
        }
        paths = filtered;
    }

    if query.is_empty() && normalized_url.is_some() {
        return Ok(paths
            .into_iter()
            .map(|path| SearchMatch {
                path,
                fields: vec!["url".to_owned()],
            })
            .collect());
    }

    let needle = go_to_lower(query);
    let path_matches: BTreeSet<_> = paths
        .iter()
        .filter(|path| go_to_lower(path).contains(&needle))
        .cloned()
        .collect();

    // ponytail: O(n) decrypt scan until the shared index can prove freshness
    // after external Go writes. Entry count alone misses same-path updates.
    let mut field_matches = Vec::new();
    for path in paths {
        if path_matches.contains(&path) {
            continue;
        }
        let entry = reader
            .get(&path)
            .map_err(|error| format!("search entry {path}: {error}"))?;
        let mut fields = Vec::new();
        for (field, value) in &entry.data {
            collect_field_matches(value.expose_secret(), field, &needle, &mut fields);
        }
        fields.sort();
        fields.dedup();
        if !fields.is_empty() {
            field_matches.push(SearchMatch { path, fields });
        }
    }

    let mut result: Vec<_> = path_matches
        .into_iter()
        .map(|path| SearchMatch {
            path,
            fields: vec!["path".to_owned()],
        })
        .collect();
    result.extend(field_matches);
    result.sort_by(|left, right| {
        let left_path = left.fields == ["path"];
        let right_path = right.fields == ["path"];
        right_path
            .cmp(&left_path)
            .then_with(|| left.path.cmp(&right.path))
    });
    Ok(result)
}

/// `get <query>` as Go resolves it: an exact `path.field`, an exact path, and
/// only when no entry has that path the `find` substring search over paths and
/// decrypted fields. One hit is read as if its path had been given; several hits
/// are returned as [`GetError::Ambiguous`] in `find`'s order.
pub fn get_or_search(root: &Path, identity: &Identity, query: &str) -> Result<GetResult, GetError> {
    match vault_commands::get(root, identity, query) {
        Err(GetError::NotFound(_)) => {}
        other => return other,
    }
    let matches = find(root, identity, query, None)
        .map_err(|error| GetError::Other(format!("search entry: {error}")))?;
    match matches.as_slice() {
        [] => Err(GetError::NotFound(query.to_owned())),
        [single] => match vault_commands::get_exact(root, identity, &single.path) {
            // The hit vanished between the search and the read.
            Err(GetError::NotFound(_)) => Err(GetError::NotFound(single.path.clone())),
            other => other,
        },
        _ => Err(GetError::Ambiguous {
            query: query.to_owned(),
            paths: matches.into_iter().map(|found| found.path).collect(),
        }),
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
        Ok(format!("[{host}]:{}", port.expect("checked above")))
    } else {
        Ok(format!("{host}:{}", port.expect("checked above")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            find(&root, &identity, "istanbul", None).unwrap(),
            vec![SearchMatch {
                path: "account".into(),
                fields: vec!["note".into()],
            }]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    fn seeded_vault(name: &str) -> (std::path::PathBuf, Identity) {
        let root =
            std::env::temp_dir().join(format!("symvault-get-search-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("entries")).unwrap();
        let identity = crate::vault_commands::initialize(
            &root,
            &symvault_crypto::SecretBytes::new(b"synthetic get search passphrase"),
        )
        .unwrap();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&root),
            &identity,
        )
        .unwrap();
        for (path, field, value) in [
            ("a/first", "password", "Val-Alpha-000"),
            ("work/example", "url", "https://example.test"),
            ("work/two", "username", "bob"),
        ] {
            let mut entry = Entry::default();
            entry.data.insert(field.into(), value.into());
            store.write_entry(path, &entry, &identity).unwrap();
        }
        (root, identity)
    }

    fn resolved_path(result: Result<GetResult, GetError>) -> String {
        match result.expect("one hit") {
            GetResult::Entry { path, .. } | GetResult::Field { path, .. } => path,
        }
    }

    #[test]
    fn get_falls_back_to_the_substring_search_like_go() {
        let (root, identity) = seeded_vault("fallback");
        // Path substring, field value, and case-insensitivity each reach one entry.
        assert_eq!(
            resolved_path(get_or_search(&root, &identity, "first")),
            "a/first"
        );
        assert_eq!(
            resolved_path(get_or_search(&root, &identity, "HTTPS:")),
            "work/example"
        );
        // An exact path wins over a search even when it is also a substring.
        assert_eq!(
            resolved_path(get_or_search(&root, &identity, "work/two")),
            "work/two"
        );
        // Several hits: path matches first, then field matches, as `find` orders them.
        assert_eq!(
            get_or_search(&root, &identity, "t"),
            Err(GetError::Ambiguous {
                query: "t".into(),
                paths: vec!["a/first".into(), "work/two".into(), "work/example".into()],
            })
        );
        // The lone `-` is a plain query: only one value here contains a dash.
        assert_eq!(
            resolved_path(get_or_search(&root, &identity, "-")),
            "a/first"
        );
        assert_eq!(
            get_or_search(&root, &identity, "zzz"),
            Err(GetError::NotFound("zzz".into()))
        );
        // The search never replaces a path the store rejects.
        assert!(matches!(
            get_or_search(&root, &identity, ""),
            Err(GetError::InvalidPath(_))
        ));
        std::fs::remove_dir_all(root).unwrap();
    }
}
