//! Read-only vault commands and the bounded initialization bootstrap.
//!
//! The command dispatcher owns argument parsing and session policy.  These
//! functions accept an already-unlocked identity so callers can reuse the
//! same session boundary for every command without duplicating key handling.

use std::{collections::BTreeMap, io::Write, path::Path};

#[cfg(test)]
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use symvault_core::config::{AgentProfile, Config, GitConfig, VaultConfig};
use symvault_crypto::{
    Argon2idParams, Identity, KeyFamily, SecretBytes, encrypt_identity_argon2id,
    generate_hybrid_identity, generate_identity,
};
use symvault_gojson::yaml::{self, Node};
use symvault_store::{Entry, Store};
use symvault_sync::safeio;

/// Metadata emitted by `list --output json`.
///
/// Only the ungated structural keys of the design's metadata allow-list
/// (§5.10, D10): the path, whether the entry rotates, and how many value fields
/// it holds. The stored `type`, the `usage_hint` and `has_value` are not
/// structural metadata — a caller that needs them goes through an approved
/// read.
#[derive(Debug, Serialize, Eq, PartialEq)]
pub struct ListEntryInfo {
    pub path: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub auto_rotate: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub field_count: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// The result of resolving an exact entry path, optionally to one field.
#[derive(Debug, Eq, PartialEq)]
pub enum GetResult {
    Entry {
        path: String,
        entry: Box<Entry>,
    },
    Field {
        path: String,
        field: String,
        value: serde_json::Value,
    },
}

#[derive(Debug, Serialize, Eq, PartialEq)]
struct TotpOutput {
    code: String,
    period: i64,
    remaining: i64,
}

#[derive(Serialize)]
struct GetEntryOutput<'a> {
    #[serde(rename = "Fields")]
    fields: &'a BTreeMap<String, serde_json::Value>,
    #[serde(rename = "TOTP")]
    totp: Option<TotpOutput>,
    #[serde(rename = "Path")]
    path: &'a str,
    #[serde(rename = "Modified")]
    modified: String,
}

/// Opens an existing vault using a caller-provided unlocked identity.
pub fn open_vault(root: &Path, identity: &Identity) -> Result<Store, String> {
    Store::open_with_legacy_migration(root, identity)
        .map_err(|error| format!("cannot open vault: {error}"))
}

/// Creates the first vault files and returns the generated identity.
///
/// The passphrase is borrowed only for the encryption call.  Session storage
/// and prompts remain outside this module so tests and platform callers can
/// inject their own policy without touching a real keychain.
#[cfg(test)] // the CLI keeps this lock through its additional Git initialization
pub fn initialize(root: &Path, passphrase: &SecretBytes) -> Result<Identity, String> {
    initialize_with(root, passphrase, KeyFamily::MlKem768X25519)
}

/// [`initialize`] for an explicit recipient family (ADR 0005).
#[cfg(test)]
pub fn initialize_with(
    root: &Path,
    passphrase: &SecretBytes,
    family: KeyFamily,
) -> Result<Identity, String> {
    if passphrase.as_bytes().is_empty() {
        return Err("passphrase is empty".to_owned());
    }
    let lock = lock_for_init(root)?;
    initialize_locked_with(root, &lock, passphrase, family)
}

pub(crate) fn lock_for_init(root: &Path) -> Result<symvault_store::VaultWriteLock, String> {
    symvault_sync::archive::prepare_restore_destination(root)
        .map_err(|error| format!("create vault dir: {error}"))?;
    let lock = symvault_store::VaultWriteLock::acquire(root)
        .map_err(|error| format!("cannot lock the vault: {error}"))?;
    if lock.has_vault_state() {
        return Err(format!("vault already initialized at {}", root.display()));
    }
    Ok(lock)
}

/// Creates the vault identity of `family` (ADR 0005: hybrid by default).
pub(crate) fn initialize_locked_with(
    requested_root: &Path,
    lock: &symvault_store::VaultWriteLock,
    passphrase: &SecretBytes,
    family: KeyFamily,
) -> Result<Identity, String> {
    let root = lock.root();
    safeio::create_dir_all(&root.join("entries"))
        .map_err(|error| format!("create vault dir: {error}"))?;

    let config = Config {
        vault_dir: requested_root.to_string_lossy().into_owned(),
        default_agent: "cli".to_owned(),
        agents: BTreeMap::from([(
            "cli".to_owned(),
            AgentProfile {
                allowed_paths: vec!["*".to_owned()],
                can_write: true,
                require_approval: false,
                ..AgentProfile::default()
            },
        )]),
        vault: Some(VaultConfig {
            search_index: true,
            auto_heal_zero_key: true,
            ..VaultConfig::default()
        }),
        git: Some(GitConfig {
            auto_push: true,
            auto_pull: false,
            auto_pull_interval: std::time::Duration::ZERO,
            commit_template: "Update from Symaira Vault".to_owned(),
            author: String::new(),
            email: String::new(),
        }),
        ..Config::default()
    };
    let config_bytes = config
        .to_yaml_bytes()
        .map_err(|error| format!("marshal config: {error}"))?;
    safeio::write_atomic(&root.join("config.yaml"), &config_bytes)
        .map_err(|error| format!("write config: {error}"))?;

    let identity = match family {
        KeyFamily::MlKem768X25519 => generate_hybrid_identity(),
        KeyFamily::X25519 => generate_identity(),
    };
    let encrypted = encrypt_identity_argon2id(&identity, passphrase, Argon2idParams::default())
        .map_err(|error| format!("save identity: {error}"))?;
    if let Err(error) = safeio::write_atomic(&root.join("identity.age"), &encrypted) {
        let _ = std::fs::remove_file(root.join("config.yaml"));
        let _ = std::fs::remove_dir(root.join("entries"));
        return Err(format!("save identity: {error}"));
    }
    // A vault Rust creates needs no pre-migration backup (D1).
    symvault_store::data_safety::mark_created(root)
        .map_err(|error| format!("write rust marker: {error}"))?;
    Ok(identity)
}

#[cfg(test)]
mod creation_lock_tests {
    use super::*;
    use std::{
        sync::{Barrier, mpsc},
        thread,
        time::Duration,
    };
    use symvault_store::VaultWriteLock;

    #[test]
    fn creation_lock_init_vs_init() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let held = VaultWriteLock::acquire(tmp.path()).expect("hold shared creation lock");
        let started = Barrier::new(3);
        let (tx, rx) = mpsc::channel();
        thread::scope(|scope| {
            for _ in 0..2 {
                let tx = tx.clone();
                let started = &started;
                let root = tmp.path();
                scope.spawn(move || {
                    started.wait();
                    let result = initialize(root, &SecretBytes::new(b"synthetic init passphrase"));
                    tx.send(result).expect("send outcome");
                });
            }
            started.wait();
            let premature = rx.recv_timeout(Duration::from_millis(300));
            let touched = tmp.path().join("entries").exists();
            drop(held);
            assert!(
                premature.is_err() && !touched,
                "init wrote before the creation lock was released"
            );
            let results = [
                rx.recv().expect("first result"),
                rx.recv().expect("second result"),
            ];
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            assert!(
                results
                    .into_iter()
                    .filter_map(Result::err)
                    .all(|error| error.contains("already initialized"))
            );
        });
    }
}

/// Lists entry metadata, optionally restricted to a path prefix.
pub fn list(root: &Path, identity: &Identity, prefix: &str) -> Result<Vec<ListEntryInfo>, String> {
    let store = open_vault(root, identity)?;
    let reader = store.read_session(identity);
    let paths = reader
        .list()
        .map_err(|error| format!("cannot list entries: {error}"))?;
    paths
        .into_iter()
        .filter(|path| prefix.is_empty() || path.starts_with(prefix))
        .map(|path| {
            // The ungated store read (§5.10): a value-free view, never the
            // decrypted entry. A non-resource failure still lists the path with
            // no details, as Go did for an unreadable entry.
            let info = match reader.metadata(&path) {
                Ok(view) => ListEntryInfo {
                    path,
                    auto_rotate: view.auto_rotate(),
                    field_count: view.field_count(),
                },
                Err(error) if error.is_resource_failure() => return Err(error.to_string()),
                Err(_) => ListEntryInfo {
                    path,
                    auto_rotate: false,
                    field_count: 0,
                },
            };
            Ok(info)
        })
        .collect()
}

/// Why `get` could not resolve a query to one entry or field.
#[derive(Debug, Eq, PartialEq)]
pub enum GetError {
    /// No entry has this path and the search fallback found nothing.
    NotFound(String),
    /// The search fallback found several entries; `paths` is Go's match order.
    Ambiguous { query: String, paths: Vec<String> },
    /// The store refused the path itself (empty, `..`, absolute, ...).
    InvalidPath(String),
    /// Any other failure, already worded for the user.
    Other(String),
}

impl std::fmt::Display for GetError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(path) => write!(formatter, "entry not found: {path}"),
            Self::Ambiguous { query, .. } => write!(formatter, "ambiguous path: {query}"),
            Self::InvalidPath(path) => write!(formatter, "entry path {path:?} is not valid"),
            Self::Other(message) => formatter.write_str(message),
        }
    }
}

impl From<GetError> for String {
    fn from(error: GetError) -> Self {
        error.to_string()
    }
}

/// Reads one entry, or one named field of it, from an opened session.
///
/// This is the release-side half of `get` (slice S5): the caller has already
/// obtained an `ApprovedCall` for this exact path; the store compares and
/// decrypts the same snapshot. A missing field is [`GetError::NotFound`], which is what Go's
/// exact-`path.field` probe reports after its fallback fails.
// The integration tests include this file without the binary that calls it.
#[allow(dead_code)]
#[allow(
    clippy::disallowed_methods,
    reason = "build masked structured output or a release result for the approved get sink"
)]
pub fn read_target(
    reader: &symvault_store::ReadSession<'_>,
    call: &symvault_core::gate::ApprovedCall,
    path: &str,
    field: Option<&str>,
) -> Result<GetResult, GetError> {
    let result = read_exact(reader, call, path)?;
    let Some(field) = field.filter(|field| !field.is_empty()) else {
        return Ok(result);
    };
    match result {
        GetResult::Entry { entry, .. } => match entry.data.get(field) {
            // Release site: `get` returns the value to its caller.
            Some(value) => Ok(GetResult::Field {
                path: path.to_owned(),
                field: field.to_owned(),
                value: value.expose_secret().clone(),
            }),
            None => Err(GetError::NotFound(path.to_owned())),
        },
        other => Ok(other),
    }
}

fn read_exact(
    reader: &symvault_store::ReadSession<'_>,
    call: &symvault_core::gate::ApprovedCall,
    path: &str,
) -> Result<GetResult, GetError> {
    match reader.release(call, path) {
        Ok(entry) => Ok(GetResult::Entry {
            path: path.to_owned(),
            entry: Box::new(entry),
        }),
        Err(error) if error.is_resource_failure() => Err(GetError::Other(error.to_string())),
        Err(symvault_store::StoreError::EntryNotFound(_)) => {
            Err(GetError::NotFound(path.to_owned()))
        }
        Err(symvault_store::StoreError::InvalidEntryPath(invalid)) => {
            Err(GetError::InvalidPath(invalid))
        }
        Err(error) => Err(GetError::Other(format!("cannot read entry: {error}"))),
    }
}

/// Builds the legacy masked document from allow-listed metadata, not from
/// plaintext. The synthetic `Entry` merely reuses the legacy serializers.
#[allow(dead_code)] // integration test binaries include this module directly
pub fn read_masked_target(
    reader: &symvault_store::ReadSession<'_>,
    path: &str,
    field: Option<&str>,
) -> Result<GetResult, GetError> {
    let view = reader.metadata(path).map_err(|error| match error {
        symvault_store::StoreError::EntryNotFound(_) => GetError::NotFound(path.to_owned()),
        symvault_store::StoreError::InvalidEntryPath(path) => GetError::InvalidPath(path),
        error if error.is_resource_failure() => GetError::Other(error.to_string()),
        error => GetError::Other(format!("cannot read entry: {error}")),
    })?;
    if let Some(field) = field {
        if !view.fields().iter().any(|item| item.name() == field) {
            return Err(GetError::NotFound(path.to_owned()));
        }
        return Ok(GetResult::Field {
            path: path.to_owned(),
            field: field.to_owned(),
            value: serde_json::json!("***"),
        });
    }
    let mut entry = Entry::default();
    entry.metadata.updated = view.updated().to_owned();
    for item in view.fields() {
        let value = match item.totp_structure() {
            Some(totp) => serde_json::json!({
                "algorithm": totp.algorithm,
                "digits": totp.digits,
                "period": totp.period,
            }),
            None => serde_json::json!("***"),
        };
        entry.data.insert(item.name().to_owned(), value);
    }
    Ok(GetResult::Entry {
        path: path.to_owned(),
        entry: Box::new(entry),
    })
}

/// Writes list output in the format selected by the dispatcher.
pub fn write_list<W: Write>(
    output: &mut W,
    entries: &[ListEntryInfo],
    format: &str,
    quiet: bool,
) -> Result<(), String> {
    if quiet {
        return Ok(());
    }
    match format {
        "text" | "" => entries.iter().try_for_each(|entry| {
            writeln!(output, "{}", entry.path).map_err(|error| error.to_string())
        }),
        "json" => {
            // Go marshals the nil slice of an empty listing as `null`.
            if entries.is_empty() {
                output
                    .write_all(b"null")
                    .map_err(|error| error.to_string())?;
            } else {
                serde_json::to_writer(&mut *output, entries).map_err(|error| error.to_string())?;
            }
            writeln!(output).map_err(|error| error.to_string())
        }
        "yaml" => {
            // yaml.v3 marshals the struct with lower-cased field names and no
            // omitempty, so every ungated field is present.
            let node = Node::Seq(
                entries
                    .iter()
                    .map(|entry| {
                        Node::Map(vec![
                            ("path".to_owned(), Node::Str(entry.path.clone())),
                            ("autorotate".to_owned(), Node::Bool(entry.auto_rotate)),
                            (
                                "fieldcount".to_owned(),
                                Node::Int(i64::try_from(entry.field_count).unwrap_or(i64::MAX)),
                            ),
                        ])
                    })
                    .collect(),
            );
            output
                .write_all(yaml::to_string(&node).as_bytes())
                .map_err(|error| error.to_string())
        }
        other => Err(format!(
            "unknown output format: {other:?} (valid: text, json, yaml)"
        )),
    }
}

/// Writes get output. Field reads never print surrounding entry metadata.
#[cfg(test)]
#[allow(dead_code)] // Used by integration tests that include this module.
pub fn write_get<W: Write>(
    output: &mut W,
    result: &GetResult,
    format: &str,
    quiet: bool,
) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs() as i64;
    let mut diagnostics = io::sink();
    write_get_at(output, &mut diagnostics, result, format, quiet, now, true)
}

/// The fields as `get` may render them: a TOTP object is replaced by its
/// structural parameters (`digits`, `period`, `algorithm`). The seed, the issuer
/// and the account are values and never leave the vault through `get`, in any
/// output format (§7.1 item b).
#[allow(
    clippy::disallowed_methods,
    reason = "mask every value while retaining TOTP structural parameters"
)]
pub fn structural_fields(entry: &Entry) -> BTreeMap<String, serde_json::Value> {
    entry
        .data
        .iter()
        .map(|(name, value)| {
            // Release site: the text and structured renderers read the value
            // through the structural projection only.
            let value = value.expose_secret();
            let value = symvault_core::metadata::totp_structure(value)
                .map_or_else(|| value.clone(), serde_json::Value::Object);
            (name.clone(), value)
        })
        .collect()
}

/// Writes get output at a fixed Unix timestamp for deterministic contract tests.
///
/// `diagnostics` receives the text-mode TOTP status or warning that Go writes to
/// stderr. Structured output contains the generated TOTP object and does not
/// write diagnostics. `show_totp` is false for masked structured output: a
/// generated code is a value (§7.1 item d). `quiet` is a non-release path in
/// every format — the entry, the code and the warning are all suppressed, so a
/// code can never leave an invocation that writes no exposure-audit row.
pub fn write_get_at<W: Write, E: Write>(
    output: &mut W,
    diagnostics: &mut E,
    result: &GetResult,
    format: &str,
    quiet: bool,
    unix_time: i64,
    show_totp: bool,
) -> Result<(), String> {
    match result {
        GetResult::Field { value, .. } => match format {
            _ if quiet => Ok(()),
            "text" | "" => writeln!(output, "{}", value_text(value)).map_err(|e| e.to_string()),
            "json" => {
                serde_json::to_writer(&mut *output, value).map_err(|e| e.to_string())?;
                writeln!(output).map_err(|e| e.to_string())
            }
            "yaml" => output
                .write_all(yaml::to_string(&Node::from_json(value)).as_bytes())
                .map_err(|e| e.to_string()),
            other => Err(format!(
                "unknown output format: {other:?} (valid: text, json, yaml)"
            )),
        },
        GetResult::Entry { path, entry } => match format {
            "text" | "" => {
                // `--quiet` is a non-release path: `emit_get_result` reports
                // that nothing left the vault and writes no `expose_plaintext`
                // row, so it must not write the entry *or* a generated code. A
                // code is a value (§7.1 item d); Go wrote it to stderr even
                // under `--quiet` (ADR 0038 row 7).
                if quiet {
                    return Ok(());
                }
                write_entry_text(
                    output,
                    path,
                    &entry.metadata.updated,
                    &structural_fields(entry),
                )?;
                match entry_totp(entry, unix_time, show_totp) {
                    Ok(Some(totp)) => writeln!(
                        diagnostics,
                        "TOTP Code: {} (expires in {}s)",
                        totp.code, totp.remaining
                    )
                    .map_err(|error| error.to_string()),
                    Ok(None) => Ok(()),
                    Err(error) => writeln!(
                        diagnostics,
                        "Warning: could not generate TOTP code: {error}"
                    )
                    .map_err(|error| error.to_string()),
                }
            }
            "json" => {
                if quiet {
                    return Ok(());
                }
                let fields = structural_fields(entry);
                let value = GetEntryOutput {
                    fields: &fields,
                    totp: entry_totp(entry, unix_time, show_totp).ok().flatten(),
                    path,
                    modified: modified_text(&entry.metadata.updated),
                };
                serde_json::to_writer(&mut *output, &value).map_err(|e| e.to_string())?;
                writeln!(output).map_err(|e| e.to_string())
            }
            "yaml" => {
                if quiet {
                    return Ok(());
                }
                let totp = match entry_totp(entry, unix_time, show_totp).ok().flatten() {
                    Some(totp) => Node::Map(vec![
                        ("code".to_owned(), Node::Str(totp.code)),
                        ("period".to_owned(), Node::Int(totp.period)),
                        ("remaining".to_owned(), Node::Int(totp.remaining)),
                    ]),
                    None => Node::Null,
                };
                let node = Node::Map(vec![
                    (
                        "fields".to_owned(),
                        Node::Map(
                            structural_fields(entry)
                                .iter()
                                .map(|(name, value)| (name.clone(), Node::from_json(value)))
                                .collect(),
                        ),
                    ),
                    ("totp".to_owned(), totp),
                    ("path".to_owned(), Node::Str(path.clone())),
                    (
                        "modified".to_owned(),
                        Node::Str(modified_text(&entry.metadata.updated)),
                    ),
                ]);
                output
                    .write_all(yaml::to_string(&node).as_bytes())
                    .map_err(|e| e.to_string())
            }
            other => Err(format!(
                "unknown output format: {other:?} (valid: text, json, yaml)"
            )),
        },
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "derive the code at the already-approved get sink"
)]
fn entry_totp(entry: &Entry, unix_time: i64, show: bool) -> Result<Option<TotpOutput>, String> {
    let Some(serde_json::Value::Object(totp)) =
        entry.data.get("totp").map(|value| value.expose_secret())
    else {
        return Ok(None);
    };
    let Some(secret) = totp.get("secret").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    if secret.is_empty() || !show {
        return Ok(None);
    }
    let algorithm = totp
        .get("algorithm")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("SHA1");
    let digits = json_integer(totp.get("digits")).unwrap_or(6);
    let period = json_integer(totp.get("period")).unwrap_or(30);
    let code = symvault_core::totp::generate_totp_at(secret, algorithm, digits, period, unix_time)
        .map_err(|error| error.to_string())?;
    let period = i64::from(code.period);
    let remaining = period - unix_time.rem_euclid(period);
    Ok(Some(TotpOutput {
        code: code.code,
        period,
        remaining,
    }))
}

fn json_integer(value: Option<&serde_json::Value>) -> Option<i32> {
    value
        .and_then(serde_json::Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .or_else(|| {
            value
                .and_then(serde_json::Value::as_f64)
                .map(|value| value as i32)
        })
}

fn value_text(value: &serde_json::Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn modified_text(value: &str) -> String {
    value
        .get(..16)
        .map_or_else(|| value.to_owned(), |prefix| prefix.replace('T', " "))
}

fn write_entry_text<W: Write>(
    output: &mut W,
    path: &str,
    modified: &str,
    fields: &BTreeMap<String, serde_json::Value>,
) -> Result<(), String> {
    writeln!(output, "Path: {path}").map_err(|e| e.to_string())?;
    writeln!(output, "Modified: {}", modified_text(modified)).map_err(|e| e.to_string())?;
    writeln!(output).map_err(|e| e.to_string())?;
    for (field, value) in fields {
        writeln!(output, "{field}: {}", value_text(value)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
