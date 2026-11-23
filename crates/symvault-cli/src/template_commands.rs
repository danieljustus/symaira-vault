//! `template generate`: built-in and custom (`~/.config/symvault/templates`)
//! templates, executed by the Go `text/template`-compatible interpreter.
use std::{collections::BTreeMap, path::Path};
use symvault_core::go_quote;
use symvault_crypto::Identity;
use symvault_store::ReadSession;
use symvault_sync::template::{CustomTemplates, render_source, template_source};

/// The rendered template bytes, exactly as Go's `engine.Render` returns them.
pub fn generate_bytes(
    root: &Path,
    identity: &Identity,
    kind: &str,
    name: &str,
    prefix: &str,
    args: &[String],
    dry_run: bool,
) -> Result<Vec<u8>, String> {
    let store = symvault_store::Store::open_with_legacy_migration(root, identity)
        .map_err(|error| error.to_string())?;
    let reader = store.read_session(identity);
    let mut refs = BTreeMap::new();
    if !prefix.is_empty() {
        for path in reader.list().map_err(|error| error.to_string())? {
            if !path.starts_with(prefix) {
                continue;
            }
            let entry = reader
                .get(&path)
                .map_err(|error| format!("read entry {}: {error}", go_quote(&path)))?;
            for field in entry.data.keys() {
                let basename = path.rsplit('/').next().unwrap_or(&path);
                refs.insert(format!("{basename}.{field}"), format!("{path}.{field}"));
            }
        }
    }
    for arg in args {
        let (key, value) = arg.split_once('=').ok_or_else(|| {
            format!(
                "invalid ref format: {} (expected KEY=path[.field])",
                go_quote(arg)
            )
        })?;
        if key.is_empty() || value.is_empty() {
            return Err(format!("empty key or ref in: {}", go_quote(arg)));
        }
        refs.insert(key.to_owned(), value.to_owned());
    }
    if refs.is_empty() {
        return Err(
            "no secret references provided: use positional KEY=ref arguments or --prefix"
                .to_owned(),
        );
    }
    // Go loads $HOME/.config/symvault/templates (ignoring any load error) and
    // looks the template up before resolving a single reference.
    let custom = CustomTemplates::load_default();
    let src =
        template_source(kind, &custom).map_err(|error| format!("render template: {error}"))?;
    let mut values = BTreeMap::new();
    for (alias, reference) in &refs {
        let value = if dry_run {
            "***".to_owned()
        } else {
            resolve(&reader, reference).map_err(|error| {
                format!("render template: resolve ref {}: {error}", go_quote(alias))
            })?
        };
        values.insert(alias.clone(), value);
    }
    render_source(kind, &src, name, &refs, &values)
        .map_err(|error| format!("render template: {error}"))
}

fn resolve(reader: &ReadSession<'_>, reference: &str) -> Result<String, String> {
    let (path, field) = if reference.is_empty() {
        return Err("invalid secret reference: empty reference".to_owned());
    } else if let Some(rest) = reference.strip_prefix("op://") {
        rest.rsplit_once('/')
            .filter(|(_, field)| !field.is_empty())
            .ok_or_else(|| {
                format!("invalid secret reference: missing field in op:// reference: {reference}")
            })?
    } else {
        reference.rsplit_once('.').filter(|(path, field)| !path.is_empty() && !field.is_empty()).ok_or_else(|| format!("invalid secret reference: expected path.field or op://path/field syntax, got: {reference}"))?
    };
    let entry = reader
        .get(path)
        .map_err(|error| format!("resolve ref {}: {error}", go_quote(reference)))?;
    let value = entry.data.get(field).ok_or_else(|| {
        format!(
            "resolve ref {}: field {} not found",
            go_quote(reference),
            go_quote(field)
        )
    })?;
    match value.expose_secret() {
        serde_json::Value::Null => Err("resolved value is nil".to_owned()),
        serde_json::Value::String(value) => Ok(value.clone()),
        // fmt.Sprintf("%v", v) of the JSON-decoded value.
        other => Ok(
            String::from_utf8_lossy(&symvault_sync::gotemplate::sprint_json_value(other))
                .into_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use symvault_store::EntryData;
    #[test]
    fn template_resolutions_share_the_operation_allowance() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("entries")).unwrap();
        std::fs::write(
            temp.path().join("config.yaml"),
            b"vault:\n  format_version: 2\n",
        )
        .unwrap();
        std::fs::write(
            temp.path().join("identity.age"),
            b"synthetic identity marker",
        )
        .unwrap();
        let identity = symvault_crypto::generate_identity();
        let store = symvault_store::Store::open(
            symvault_store::data_safety::test_support_pre_marked(temp.path()),
            &identity,
        )
        .unwrap();
        let data = ["one", "two", "three", "four"].map(|key| {
            (
                key.into(),
                serde_json::Value::String("public-fixture".repeat((1024 * 1024) / 14)),
            )
        });
        store
            .write_new_entry(
                "control",
                &symvault_store::Entry {
                    data: EntryData::from(data),
                    ..Default::default()
                },
                &identity,
            )
            .unwrap();
        let args: Vec<_> = (0..14).map(|i| format!("KEY_{i:02}=control.one")).collect();
        let error =
            generate_bytes(temp.path(), &identity, "env", "fixture", "", &args, false).unwrap_err();
        assert!(error.contains("vault resource limit exceeded"), "{error}");
        generate_bytes(temp.path(), &identity, "env", "fixture", "", &args, true).unwrap();
    }
}
