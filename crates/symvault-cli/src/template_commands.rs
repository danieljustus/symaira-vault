//! `template generate`: built-in and custom (`~/.config/symvault/templates`)
//! templates, executed by the Go `text/template`-compatible interpreter.
//!
//! A non-dry-run render is a value release: it is one `template_render`
//! approval over the template digest and every entry it references, asked for
//! before a single value is resolved, and the `released` row goes in before the
//! rendered bytes are returned (design §5.6, §6.5).
use std::{collections::BTreeMap, path::Path};
use symvault_core::gate::{Manifest, TemplateSource};
use symvault_core::go_quote;
use symvault_crypto::Identity;
use symvault_store::Entry;
use symvault_sync::template::{CustomTemplates, render_source, template_source};

use crate::value_gate::{self, ManifestApproval, PromptSpec, VaultSnapshot};

/// The rendered template bytes, exactly as Go's `engine.Render` returns them.
///
/// `dry_run` renders `***` for every reference and asks for nothing; every
/// other call is gated.
#[allow(
    clippy::disallowed_methods,
    reason = "resolve the approved template render; dry-run emits masks"
)]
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
            let view = reader
                .metadata(&path)
                .map_err(|error| format!("read entry {}: {error}", go_quote(&path)))?;
            for field in view.fields() {
                let field = field.name();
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

    // Every entry the template will read, resolved from the references without
    // touching a value: the manifest binds those paths' ciphertext.
    let mut referenced_paths: Vec<String> = Vec::new();
    for reference in refs.values() {
        let (path, _field) = split_reference(reference)?;
        if !referenced_paths.contains(&path) {
            referenced_paths.push(path);
        }
    }

    let release = if dry_run {
        None
    } else {
        Some(authorize_render(
            root,
            &store,
            identity,
            kind,
            &custom,
            &src,
            &referenced_paths,
        )?)
    };

    #[cfg(test)]
    crate::release_fault_tests::before_read();
    let mut values = BTreeMap::new();
    let mut entries = BTreeMap::new();
    for (alias, reference) in &refs {
        let value = if let Some((_, call)) = &release {
            let (path, field) = split_reference(reference)?;
            let entry = match entries.entry(path) {
                std::collections::btree_map::Entry::Occupied(cached) => cached.into_mut(),
                std::collections::btree_map::Entry::Vacant(uncached) => {
                    let entry = reader.release(call, uncached.key()).map_err(|error| {
                        format!(
                            "render template: resolve ref {}: resolve ref {}: {error}",
                            go_quote(alias),
                            go_quote(reference)
                        )
                    })?;
                    uncached.insert(entry)
                }
            };
            let value = resolve(entry, &field, reference).map_err(|error| {
                format!("render template: resolve ref {}: {error}", go_quote(alias))
            })?;
            reader
                .charge_projected_bytes(value.len())
                .map_err(|error| format!("render template: {error}"))?;
            value
        } else {
            "***".to_owned()
        };
        values.insert(alias.clone(), value);
    }
    if let Some((approval, call)) = &release {
        value_gate::record_manifest_release(root, approval, call)?;
    }
    render_source(kind, &src, name, &refs, &values)
        .map_err(|error| format!("render template: {error}"))
}

/// One `template_render` approval over the template digest and every referenced
/// entry (design §5.6).
fn authorize_render(
    root: &Path,
    store: &symvault_store::Store,
    identity: &Identity,
    kind: &str,
    custom: &CustomTemplates,
    template: &[u8],
    referenced_paths: &[String],
) -> Result<(ManifestApproval, symvault_core::gate::ApprovedCall), String> {
    // A custom template is a file on disk and is re-read after the grant; a
    // built-in has no file, so its bytes are bound by digest.
    let template_file = custom.path(kind);
    let file_label = template_file
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let source = match file_label.as_deref() {
        Some(label) => TemplateSource::File(label),
        None => TemplateSource::Builtin(kind),
    };
    let mut referenced = Vec::new();
    for path in referenced_paths {
        let bytes = store
            .ciphertext(path, identity)
            .map_err(|error| format!("render template: read entry {path}: {error}"))?
            .ok_or_else(|| format!("render template: read entry {path}: no such entry"))?;
        referenced.push((path.clone(), bytes));
    }
    let referenced_refs: Vec<(&str, &[u8])> = referenced
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let manifest: Manifest =
        symvault_core::gate::template_render(source, template, &referenced_refs)
            .map_err(|error| value_gate::gate_failure(root, error))?;
    let mut snapshot = VaultSnapshot::entries(store, identity, referenced_paths.to_vec());
    if let (TemplateSource::File(label), Some(path)) = (source, template_file) {
        snapshot = snapshot.subject(label, path);
    }
    let approval = ManifestApproval::for_store(root, store, identity);
    let reads = format!("Reads: {}", referenced_paths.join(", "));
    let mut prompt = PromptSpec::new()
        .path(kind)
        .reason("render a template with this vault's values");
    if !referenced_paths.is_empty() {
        prompt = prompt.note(reads.as_str());
    }
    let call = approval
        .authorize(&manifest, &mut snapshot, &prompt)
        .map_err(|error| value_gate::gate_failure(root, error))?;
    Ok((approval, call))
}

/// Splits `path.field` / `op://path/field` without reading a value.
fn split_reference(reference: &str) -> Result<(String, String), String> {
    if reference.is_empty() {
        return Err("invalid secret reference: empty reference".to_owned());
    }
    if let Some(rest) = reference.strip_prefix("op://") {
        let (path, field) = rest
            .rsplit_once('/')
            .filter(|(_, field)| !field.is_empty())
            .ok_or_else(|| {
                format!("invalid secret reference: missing field in op:// reference: {reference}")
            })?;
        return Ok((path.to_owned(), field.to_owned()));
    }
    match reference
        .rsplit_once('.')
        .filter(|(path, field)| !path.is_empty() && !field.is_empty())
    {
        Some((path, field)) => Ok((path.to_owned(), field.to_owned())),
        None => Err(format!(
            "invalid secret reference: expected path.field or op://path/field syntax, got: {reference}"
        )),
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "unwrap the field from the manifest-approved template render"
)]
fn resolve(entry: &Entry, field: &str, reference: &str) -> Result<String, String> {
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
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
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
        let entry = symvault_store::Entry {
            data: EntryData::from(data),
            ..Default::default()
        };
        store.write_new_entry("control", &entry, &identity).unwrap();
        // Aliases reuse the same decrypted entry, rather than consuming a
        // full entry's read/normalization budget once per alias.
        let aliases: Vec<_> = (0..14).map(|i| format!("KEY_{i:02}=control.one")).collect();
        generate_bytes(
            temp.path(),
            &identity,
            "env",
            "fixture",
            "",
            &aliases,
            false,
        )
        .unwrap();

        // Distinct entries must still share one allowance, not get one each.
        let args: Vec<_> = (0..14)
            .map(|i| {
                let path = format!("control-{i:02}");
                store.write_new_entry(&path, &entry, &identity).unwrap();
                format!("KEY_{i:02}={path}.one")
            })
            .collect();
        let Err(error) = generate_bytes(temp.path(), &identity, "env", "fixture", "", &args, false)
        else {
            panic!("distinct entries must exhaust the shared read allowance");
        };
        assert!(error.contains("vault resource limit exceeded"), "{error}");
        generate_bytes(temp.path(), &identity, "env", "fixture", "", &args, true).unwrap();
    }
}
