//! File-based Credential Exchange Format (CXF) export.
//!
//! The document is built from the data model the #736 importer reads
//! (`crate::importer::cxf`): one account with flat items, typed credentials,
//! item scope URLs and tags. `symvault import --format cxf` therefore accepts
//! the archive unchanged. Entries keep their path as the item title and
//! folders are not reconstructed; passkeys are opaque JSON and are written back
//! exactly as stored.

use crate::export::{ExportEntry, ExportError};
use serde_json::{Value, json};
use std::io::Write;

/// The credential `type` of an opaque imported passkey.
const PASSKEY: &str = "passkey";

/// Entry fields with a CXF representation. Anything else is skipped with a
/// notice; CXF has no custom-field escape hatch the importer preserves.
const KNOWN_FIELDS: &[&str] = &[
    "username",
    "password",
    "url",
    "urls",
    "notes",
    "totp",
    "passkey",
    "passkeys",
    "card_number",
    "cardholder",
    "expiry_month",
    "expiry_year",
    "cvc",
    "subtype",
    "private_key",
    "tags",
];

/// Writes an unencrypted local CXF zip holding a single `cxf.json` document.
pub fn write<W: Write>(
    mut output: W,
    entries: &[ExportEntry],
    mut notices: Option<&mut dyn Write>,
) -> Result<(), ExportError> {
    let mut items = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let (item, warnings) = item(entry, index);
        if let Some(writer) = notices.as_mut() {
            for warning in warnings {
                writeln!(writer, "{warning}")?;
            }
        }
        if let Some(item) = item {
            items.push(item);
        }
    }
    let document = json!({
        "version": {"major": 1, "minor": 0},
        "accounts": [{
            "id": "symaira-vault",
            "username": "",
            "email": "",
            "collections": [],
            "items": items,
        }],
    });
    let payload = serde_json::to_vec(&document)?;
    // `zip` needs `Write + Seek`; assemble in memory, then hand the bytes to
    // the caller's writer (stdout or the CLI's private output file).
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    archive.start_file("cxf.json", options)?;
    archive.write_all(&payload)?;
    let bytes = archive.finish()?.into_inner();
    output.write_all(&bytes)?;
    Ok(())
}

/// One CXF item, or `None` when nothing can be represented.
fn item(entry: &ExportEntry, index: usize) -> (Option<Value>, Vec<String>) {
    let mut warnings = Vec::new();
    if entry.path.trim().is_empty() {
        warnings.push("export: skipped an entry with an empty path".to_owned());
        return (None, warnings);
    }
    let data = &entry.data;
    let mut credentials = Vec::new();
    let mut urls = string_list(data.get("urls"));
    if urls.is_empty()
        && let Some(url) = data.get("url").and_then(text).filter(|url| !url.is_empty())
    {
        urls.push(url);
    }
    urls.retain(|url| !url.trim().is_empty());
    if data.contains_key("username") || data.contains_key("password") || !urls.is_empty() {
        credentials.push(json!({
            "type": "basic-auth",
            "username": data.get("username").and_then(text).unwrap_or_default(),
            "password": data.get("password").and_then(text).unwrap_or_default(),
        }));
    }
    if let Some(value) = data.get("totp") {
        match totp_credential(value) {
            Ok(credential) => credentials.push(credential),
            Err(reason) => warnings.push(format!(
                "export: entry {}: {reason}; TOTP seed omitted",
                entry.path
            )),
        }
    }
    if let Some(notes) = data
        .get("notes")
        .and_then(text)
        .filter(|notes| !notes.is_empty())
    {
        credentials.push(json!({"type": "note", "content": notes}));
    }
    // The importer rebuilds `passkey` from the first passkey credential, so a
    // stored `passkeys` list is written once and reconstructs both fields;
    // emitting the separate `passkey` as well would duplicate its first entry.
    if let Some(values) = data
        .get("passkeys")
        .and_then(Value::as_array)
        .filter(|values| !values.is_empty())
    {
        if let Some(passkey) = data.get("passkey")
            && values.first() != Some(passkey)
        {
            warnings.push(format!(
                "export: entry {}: passkey differs from the first passkey list entry and was omitted",
                entry.path
            ));
        }
        for value in values {
            if let Some(credential) = passkey_credential(Some(value), &entry.path, &mut warnings) {
                credentials.push(credential);
            }
        }
    } else if let Some(credential) =
        passkey_credential(data.get("passkey"), &entry.path, &mut warnings)
    {
        credentials.push(credential);
    }
    if is_card(data) {
        credentials.push(card_credential(data));
    }
    if let Some(key) = data
        .get("private_key")
        .and_then(text)
        .filter(|key| !key.is_empty())
    {
        credentials.push(json!({"type": "ssh-key", "privateKey": key}));
    }
    for key in data.keys() {
        if is_attachment(key) {
            warnings.push(format!(
                "export: entry {}: attachment data omitted; use --format json for a lossless export",
                entry.path
            ));
        } else if !KNOWN_FIELDS.contains(&key.as_str()) {
            warnings.push(format!(
                "export: entry {}: field \"{key}\" is not representable in CXF and was omitted",
                entry.path
            ));
        }
    }
    if credentials.is_empty() {
        warnings.push(format!(
            "export: entry {}: no field is representable in CXF; entry omitted from the archive",
            entry.path
        ));
        return (None, warnings);
    }
    let mut item = json!({
        "id": format!("symvault-{index}"),
        "title": entry.path,
        "credentials": credentials,
    });
    if !urls.is_empty() {
        item["scope"] = json!({"urls": urls});
    }
    let tags = string_list(data.get("tags"));
    if !tags.is_empty() {
        item["tags"] = Value::Array(tags.into_iter().map(Value::String).collect());
    }
    (Some(item), warnings)
}

fn totp_credential(value: &Value) -> Result<Value, String> {
    let Value::Object(map) = value else {
        return Err("TOTP seed is not a structured value".to_owned());
    };
    let secret = map
        .get("secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|secret| !secret.is_empty())
        .ok_or("TOTP seed has no secret")?;
    let algorithm = map
        .get("algorithm")
        .and_then(Value::as_str)
        .filter(|algorithm| !algorithm.is_empty())
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| "SHA1".to_owned());
    let mut credential = json!({
        "type": "totp",
        "secret": secret,
        "algorithm": algorithm,
        "digits": map.get("digits").and_then(Value::as_i64).filter(|digits| *digits != 0).unwrap_or(6),
        "period": map.get("period").and_then(Value::as_i64).filter(|period| *period != 0).unwrap_or(30),
    });
    for (source, target) in [
        ("issuer", "issuer"),
        ("username", "username"),
        ("account", "username"),
    ] {
        if let Some(value) = map
            .get(source)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            credential[target] = Value::String(value.to_owned());
        }
    }
    Ok(credential)
}

/// Writes an imported passkey credential back unchanged.
///
/// Passkeys are opaque JSON: the object the #736 importer stored *is* the
/// credential, so any normalization here would break the byte-for-byte
/// round-trip (and #1743's replacement storage). Keep this path separate from
/// the field mapping above.
fn passkey_credential(
    value: Option<&Value>,
    path: &str,
    warnings: &mut Vec<String>,
) -> Option<Value> {
    let value = value?;
    let Value::Object(map) = value else {
        warnings.push(format!(
            "export: entry {path}: passkey is not a JSON object and was omitted"
        ));
        return None;
    };
    match map.get("type") {
        Some(Value::String(kind)) if kind == PASSKEY => Some(Value::Object(map.clone())),
        _ => {
            warnings.push(format!(
                "export: entry {path}: passkey has no \"type\": \"passkey\" marker and was omitted"
            ));
            None
        }
    }
}

fn is_card(data: &std::collections::BTreeMap<String, Value>) -> bool {
    [
        "card_number",
        "cardholder",
        "expiry_month",
        "expiry_year",
        "cvc",
        "subtype",
    ]
    .iter()
    .any(|field| data.contains_key(*field))
}

fn card_credential(data: &std::collections::BTreeMap<String, Value>) -> Value {
    let month = data.get("expiry_month").and_then(text).unwrap_or_default();
    let year = data.get("expiry_year").and_then(text).unwrap_or_default();
    let expiry = if month.is_empty() || year.is_empty() {
        String::new()
    } else {
        format!("{month}-{year}")
    };
    json!({
        "type": "credit-card",
        "number": data.get("card_number").and_then(text).unwrap_or_default(),
        "fullName": data.get("cardholder").and_then(text).unwrap_or_default(),
        "verificationNumber": data.get("cvc").and_then(text).unwrap_or_default(),
        "expiryDate": expiry,
    })
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn is_attachment(key: &str) -> bool {
    key.starts_with("file_b64_") || matches!(key, "chunk_count" | "chunk_size")
}
