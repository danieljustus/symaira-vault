#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

//! Access to the Symaira Vault filesystem format.
//!
//! The store opens current, legacy, and mixed vault layouts, lists logical
//! names, decrypts JSON entries, and performs safe atomic writes, migration,
//! manifest verification, and encrypted search-index persistence.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use symvault_core::gate::VersionToken;
use symvault_core::secret::Secret;
use symvault_crypto::{Identity, encrypt, parse_recipient, recipient_string};
use thiserror::Error;
#[cfg(not(unix))]
use walkdir::WalkDir;
use zeroize::{Zeroize, Zeroizing};

/// Keyed JSONL audit logging, verification, rotation, and export.
pub mod audit;

/// The Rust-cutover pre-mutation backup gate (D1, RUST-014).
pub mod data_safety;

/// Go-compatible grant signing key persistence.
pub mod grant_key;

/// Pure fixed-clock write metadata preparation.
pub mod metadata;

/// The value-free entry projection used by every ungated surface (§5.10).
pub mod metadata_view;

/// Fault-injection seam for the single-snapshot regression tests (design
/// T-A20). `test-support` only; never compiled into a shipped build.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_hooks;

/// Thread-safe process-local ownership of encrypted search indexes.
pub mod search_index_store;

/// Go-compatible MCP share metadata and atomic lifecycle updates.
pub mod sharing;

/// Go-compatible decoding of the MCP token registry file.
pub mod go_registry;

/// Go-compatible agent-scoped MCP token registry mutations.
pub mod token_registry;

/// Go's legacy zero-key identity heal (`tryHealZeroKeyIdentity`).
pub mod zero_key;

mod entry_budget;
mod entry_resources;
mod file_digest;
mod pseudonymize_migration;
mod publication;
mod read_admission;
mod reencrypt_journal;

#[cfg(unix)]
mod rooted;

const ENTRIES_DIR: &str = "entries";
const CONFIG_FILE: &str = "config.yaml";
const IDENTITY_FILE: &str = "identity.age";
/// The decrypt-only key a post-quantum migration keeps beside `identity.age`
/// (ADR 0005, issue #1661). It is a vault file like the identity, not a legacy
/// root-layout entry: without this, the legacy `*.age` rule would list it as an
/// entry named `identity-legacy`.
const LEGACY_IDENTITY_FILE: &str = "identity-legacy.age";
const RECIPIENTS_FILE: &str = "recipients.txt";
const MANIFEST_FILE: &str = "manifest.age";
/// Non-secret layout metadata carried by default backups. Only the boolean
/// flag is stored; no path, ciphertext or value is included (int7 I-3).
pub const LAYOUT_METADATA_FILE: &str = ".symvault-layout";
const LAYOUT_PSEUDONYMIZED: &str = "pseudonymize_paths: true\n";
const ENTRY_EXTENSION: &str = ".age";
const LOCK_FILE: &str = ".lock";

/// Read and parse limits are deliberately explicit. They cap allocation before
/// decryption and reject pathological JSON structures after parsing.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Version 1 entry envelope budgets shared with Go's Entry-Read path.
pub const MAX_ENTRY_CIPHERTEXT_BYTES_V1: u64 = 24 * 1024 * 1024;
pub const MAX_ENTRY_PLAINTEXT_BYTES_V1: u64 = 16 * 1024 * 1024;
pub const MAX_ENTRY_FIELDS: usize = 1024;
pub const MAX_ENTRY_DEPTH: usize = 32;
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;
pub const MAX_ARRAY_ITEMS: usize = 1024;
pub const MAX_VAULT_ENTRY_COUNT: usize = 100_000;
pub const MAX_VAULT_ENTRY_PATH_DEPTH: usize = 64;

/// Whether a vault-relative path is an entry file this store enumerates.
///
/// One rule for both layouts [`Store::entry_candidates`] reads (pre-v4 Go and
/// current Rust): a `*.age` file under `entries/`, whose logical name is the
/// path below `entries/`, and a **legacy** `*.age` file outside `entries/` at
/// any depth, whose logical name is the whole relative path. The root
/// `identity.age`, `identity-legacy.age` and `manifest.age` are vault files, not
/// entries, so they are not members of this class.
///
/// The backup writer and the restore allow-list read this function instead of
/// keeping their own copy of the rule (review S17-F2): an archive must carry
/// exactly the entry files the store itself will read, or a restore silently
/// loses records.
#[must_use]
pub fn is_entry_path(relative: &Path) -> bool {
    let name = relative
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if !name.ends_with(ENTRY_EXTENSION) {
        return false;
    }
    let fresh = relative.starts_with(Path::new(ENTRIES_DIR));
    let depth = relative.components().count() - usize::from(fresh);
    if depth > MAX_VAULT_ENTRY_PATH_DEPTH {
        return false;
    }
    fresh || !matches!(name, IDENTITY_FILE | LEGACY_IDENTITY_FILE | MANIFEST_FILE)
}

/// Whether a vault-relative path is the multi-recipient authority file.
///
/// `recipients.txt` holds the age recipients of every paired device; `device
/// accept`/`device revoke` and zero-key recovery read it as authority, so it is
/// vault content, not local state (review S17-F2). The vault root is the only
/// place the store reads it from.
#[must_use]
pub fn is_recipients_path(relative: &Path) -> bool {
    relative == Path::new(RECIPIENTS_FILE)
}

/// Whether a vault-relative path is content the store itself enumerates: one
/// entry file (either layout) or the recipient authority file.
///
/// This is the derived half of the backup/restore allow-list (review S17-F2);
/// `identity.age`, `manifest.age` and the `entries`/`versions`/`templates`
/// subtrees are admitted by `symvault_sync::backup_writer` in addition.
#[must_use]
pub fn is_enumerated_content(relative: &Path) -> bool {
    is_entry_path(relative) || is_recipients_path(relative)
}

/// Reads the non-secret layout flag carried in a default backup.
///
/// `None` means no marker (a plain-layout or pre-marker vault). The marker is
/// written by the pseudonymize migration and restored as metadata, never from
/// an entry or config value.
#[must_use]
pub fn layout_metadata_pseudonymizes(root: &Path) -> Option<bool> {
    let bytes = fs::read(root.join(LAYOUT_METADATA_FILE)).ok()?;
    Some(bytes.starts_with(LAYOUT_PSEUDONYMIZED.as_bytes()))
}

/// Whether one vault-relative entry path has the exact physical shape produced
/// by `configured_entry_path` when `pseudonymize_paths` is enabled:
/// `entries/<2 lowercase hex chars>/<64 lowercase hex chars>.age`.
///
/// This is a *suspicion* signal, not an authoritative layout flag. It is used
/// to refuse an unmarked restore and to make health checks flag a store whose
/// metadata cannot explain its filenames. A plain-layout vault could only
/// match by deliberately choosing the same HMAC-shaped logical path; in that
/// case the refusal names the recovery path (`--with-config`, whose config is
/// authoritative) instead of silently changing the layout.
#[must_use]
pub fn pseudonymized_entry_shape(relative: &Path) -> bool {
    fn lowercase_hex(value: &str, len: usize) -> bool {
        value.len() == len
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
    let Ok(rest) = relative.strip_prefix(Path::new(ENTRIES_DIR)) else {
        return false;
    };
    let Some(parent) = rest.parent() else {
        return false;
    };
    if parent.components().count() != 1 {
        return false;
    }
    let Some(prefix) = parent.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    if !lowercase_hex(prefix, 2) {
        return false;
    }
    let Some(name) = rest.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    let Some(stem) = name.strip_suffix(ENTRY_EXTENSION) else {
        return false;
    };
    lowercase_hex(stem, 64)
}

/// Whether any entry in `root/entries` has the pseudonymized physical shape.
/// Symlinks are skipped and the walk is bounded by the store's entry limit.
///
/// # Errors
/// Returns [`StoreError::Read`] when the entries directory cannot be walked.
pub fn store_looks_pseudonymized(root: &Path) -> Result<bool, StoreError> {
    let entries = root.join(ENTRIES_DIR);
    // A plain-layout vault may have no entries directory, or a frozen fixture
    // may place a file there. Neither is a pseudonymized layout: do not turn
    // an unrelated restore error into a layout-inspection error.
    if !fs::metadata(&entries).is_ok_and(|metadata| metadata.is_dir()) {
        return Ok(false);
    }
    let directories = match fs::read_dir(&entries) {
        Ok(directories) => directories,
        Err(source) => {
            return Err(StoreError::Read {
                path: entries,
                source,
            });
        }
    };
    let mut inspected = 0usize;
    for directory in directories {
        let directory = directory.map_err(|source| StoreError::Read {
            path: entries.clone(),
            source,
        })?;
        let file_type = directory.file_type().map_err(|source| StoreError::Read {
            path: directory.path(),
            source,
        })?;
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let prefix = directory.file_name();
        let Some(prefix) = prefix.to_str() else {
            continue;
        };
        if prefix.len() != 2
            || !prefix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            continue;
        }
        for file in fs::read_dir(directory.path()).map_err(|source| StoreError::Read {
            path: directory.path(),
            source,
        })? {
            let file = file.map_err(|source| StoreError::Read {
                path: directory.path(),
                source,
            })?;
            if file
                .file_type()
                .map_err(|source| StoreError::Read {
                    path: file.path(),
                    source,
                })?
                .is_symlink()
            {
                continue;
            }
            let relative = Path::new(ENTRIES_DIR).join(prefix).join(file.file_name());
            if pseudonymized_entry_shape(&relative) {
                return Ok(true);
            }
            inspected += 1;
            if inspected >= MAX_VAULT_ENTRY_COUNT {
                break;
            }
        }
    }
    Ok(false)
}

/// Atomically publishes the non-secret layout marker when `root` is known to
/// be pseudonymized. Idempotent; a symlink at the marker path is refused by
/// the shared publication policy.
///
/// # Errors
/// Returns [`StoreError`] if the marker cannot be published safely.
pub fn publish_layout_metadata(root: &Path) -> Result<(), StoreError> {
    if layout_metadata_pseudonymizes(root) == Some(true) {
        return Ok(());
    }
    let root_cap = ensure_directory(root)?;
    publication::replace(
        &root.join(LAYOUT_METADATA_FILE),
        LAYOUT_PSEUDONYMIZED.as_bytes(),
        &root_cap,
    )
}

/// Errors returned by the read-only store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("vault resource limit exceeded")]
    ResourceLimit,
    #[error("vault resources are busy")]
    ResourceBusy,
    #[error("vault root is not a directory: {0}")]
    RootNotDirectory(PathBuf),
    #[error("vault root changed while it was being acquired: {0}")]
    RootChanged(PathBuf),
    #[error("required vault file is missing: {0}")]
    MissingFile(PathBuf),
    #[error("vault path is unsafe: {0}")]
    UnsafePath(String),
    #[error("vault path is a symlink: {0}")]
    Symlink(PathBuf),
    #[error("vault path is not a regular file: {0}")]
    NotRegularFile(PathBuf),
    #[error("failed to read {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("failed to write {path}: {source}")]
    Write { path: PathBuf, source: io::Error },
    #[error("invalid vault config: {0}")]
    Config(String),
    #[error("invalid entry {path}: {detail}")]
    Entry { path: String, detail: String },
    #[error("entry not found: {0}")]
    EntryNotFound(String),
    #[error("entry path {0:?} is not valid")]
    InvalidEntryPath(String),
    #[error("entry ciphertext is invalid: {0}")]
    Decryption(String),
    /// The entry no longer holds the bytes the person approved (design §5.6):
    /// the ciphertext changed between the manifest hash and the release, so
    /// nothing is decrypted.
    #[error("entry_changed: entry changed while approval was pending: {0}")]
    ApprovedEntryChanged(String),
    #[error("{0}")]
    SearchIndex(String),
    #[error("search index build produced no entries")]
    SearchIndexBuildEmpty,
    #[error("vault resource limit exceeded")]
    Limit { path: PathBuf, limit: u64 },
    #[error("entry value exceeds the supported structure limits: {0}")]
    ValueLimit(String),
    #[error("data-safety gate: {0}")]
    DataSafety(String),
    /// A registry write failure whose text is already Go's, printed verbatim.
    #[error("{0}")]
    RegistryWrite(String),
}

/// Which on-disk entry namespace was observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// Entries are stored below `entries/`.
    Fresh,
    /// Entries are stored as top-level `<path>.age` files.
    Legacy,
    /// Both namespaces are present; fresh entries take precedence on get.
    Mixed,
}

/// The subset of vault configuration needed by read-only storage.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VaultConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub legacy_mode: Option<bool>,
    #[serde(default)]
    pub pseudonymize_paths: bool,
    #[serde(default)]
    pub format_version: u32,
    #[serde(default)]
    pub manifest_generation: u64,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct RawConfig {
    #[serde(rename = "vaultDir", default)]
    vault_dir: String,
    #[serde(default)]
    vault: Option<VaultConfig>,
}

/// Metadata for the three vault-level files.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Presence {
    pub config: bool,
    pub identity: bool,
    pub recipients: bool,
}

/// A filesystem item exposed by [`Store::files`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub kind: FileKind,
    pub mode: u32,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Directory,
    Regular,
}

/// A decrypted vault entry. Its JSON field names and omission rules match the Go model.
///
/// Every field value is a [`Secret`] (design §5.10, slice S2b): the store never
/// hands a bare plaintext value to a caller. `data` is [`EntryData`], which
/// keeps the map API but wraps each value on the way in and exposes it only
/// through `expose_secret`.
#[derive(Clone, Default, Deserialize, Eq, PartialEq)]
pub struct Entry {
    #[serde(default)]
    pub path: String,
    #[serde(default, deserialize_with = "deserialize_null_map")]
    pub data: EntryData,
    #[serde(
        rename = "meta",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub metadata: EntryMetadata,
    #[serde(
        rename = "secret_meta",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub secret_metadata: SecretMetadata,
    #[serde(default, deserialize_with = "deserialize_null_i32")]
    pub classification: i32,
    #[serde(default, deserialize_with = "deserialize_null_bool")]
    pub canary: bool,
}

pub use metadata_view::{FieldMetadata, MetadataView};

/// The field map of a decrypted entry: field name → [`Secret`] value.
///
/// The map keeps the familiar `BTreeMap`-like surface so write sites keep
/// working, but a value can only be read through [`Secret::expose_secret`].
/// `insert` accepts a plain value because construction is not a release.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct EntryData(BTreeMap<String, Secret<serde_json::Value>>);

impl EntryData {
    /// An empty field map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the entry has no fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The secret value of one field.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Secret<serde_json::Value>> {
        self.0.get(name)
    }

    /// The secret value of one field, for in-place modification.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Secret<serde_json::Value>> {
        self.0.get_mut(name)
    }

    /// Field names, sorted as the Go model sorts them.
    pub fn keys(&self) -> std::collections::btree_map::Keys<'_, String, Secret<serde_json::Value>> {
        self.0.keys()
    }

    /// Secret values in field-name order.
    pub fn values(
        &self,
    ) -> std::collections::btree_map::Values<'_, String, Secret<serde_json::Value>> {
        self.0.values()
    }

    /// Secret values in field-name order, mutably.
    pub fn values_mut(
        &mut self,
    ) -> std::collections::btree_map::ValuesMut<'_, String, Secret<serde_json::Value>> {
        self.0.values_mut()
    }

    /// Iterates the secret field pairs.
    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, String, Secret<serde_json::Value>> {
        self.0.iter()
    }

    /// Iterates the secret field pairs, mutably.
    pub fn iter_mut(
        &mut self,
    ) -> std::collections::btree_map::IterMut<'_, String, Secret<serde_json::Value>> {
        self.0.iter_mut()
    }

    /// Whether a field exists.
    #[must_use]
    pub fn contains_key(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Inserts a field value, replacing an existing one. Construction is not a
    /// release, so the argument is a plain value.
    pub fn insert(
        &mut self,
        name: String,
        value: serde_json::Value,
    ) -> Option<Secret<serde_json::Value>> {
        self.0.insert(name, Secret::new(value))
    }

    /// Removes a field and returns its secret value.
    pub fn remove(&mut self, name: &str) -> Option<Secret<serde_json::Value>> {
        self.0.remove(name)
    }

    /// The writable slot of one field, creating a `null` value when absent.
    pub fn entry(&mut self, name: String) -> &mut Secret<serde_json::Value> {
        self.0
            .entry(name)
            .or_insert_with(|| Secret::new(serde_json::Value::Null))
    }

    /// A plain map of the values for the one wire serializer in
    /// [`Entry`]'s `Serialize`. Every other read goes through `expose_secret`.
    #[allow(
        clippy::disallowed_methods,
        reason = "serialize an entry supplied by the write-side caller"
    )]
    fn plain(&self) -> BTreeMap<&String, &serde_json::Value> {
        self.0
            .iter()
            .map(|(name, value)| (name, value.expose_secret()))
            .collect()
    }
}

impl std::ops::Index<&str> for EntryData {
    type Output = Secret<serde_json::Value>;

    fn index(&self, name: &str) -> &Self::Output {
        &self.0[name]
    }
}

impl From<BTreeMap<String, serde_json::Value>> for EntryData {
    fn from(map: BTreeMap<String, serde_json::Value>) -> Self {
        Self(
            map.into_iter()
                .map(|(name, value)| (name, Secret::new(value)))
                .collect(),
        )
    }
}

impl FromIterator<(String, serde_json::Value)> for EntryData {
    fn from_iter<I: IntoIterator<Item = (String, serde_json::Value)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(name, value)| (name, Secret::new(value)))
                .collect(),
        )
    }
}

impl<const N: usize> From<[(String, serde_json::Value); N]> for EntryData {
    fn from(pairs: [(String, serde_json::Value); N]) -> Self {
        pairs.into_iter().collect()
    }
}

impl<'de> Deserialize<'de> for EntryData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Self(
            BTreeMap::<String, Secret<serde_json::Value>>::deserialize(deserializer)?,
        ))
    }
}

impl fmt::Debug for EntryData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Field names are structural and ungated (§5.10); values never print.
        formatter
            .debug_map()
            .entries(self.0.keys().map(|name| (name, "<redacted>")))
            .finish()
    }
}

impl IntoIterator for EntryData {
    type Item = (String, Secret<serde_json::Value>);
    type IntoIter = std::collections::btree_map::IntoIter<String, Secret<serde_json::Value>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl Entry {
    /// The ungated structural view of this entry (design §5.10). Values are
    /// classified but never copied into the view.
    #[must_use]
    pub fn metadata_view(&self) -> MetadataView {
        MetadataView::from_entry(self)
    }
}

/// The value-free view of a decrypted entry, filling an absent stored path with
/// the requested logical path (pseudonymized names, legacy records).
fn metadata_view_of(entry: Entry, requested_path: &str) -> MetadataView {
    let mut view = MetadataView::from_entry(&entry);
    if view.path().is_empty() {
        view.set_path(requested_path);
    }
    view
}

impl<'a> IntoIterator for &'a EntryData {
    type Item = (&'a String, &'a Secret<serde_json::Value>);
    type IntoIter = std::collections::btree_map::Iter<'a, String, Secret<serde_json::Value>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a mut EntryData {
    type Item = (&'a String, &'a mut Secret<serde_json::Value>);
    type IntoIter = std::collections::btree_map::IterMut<'a, String, Secret<serde_json::Value>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("path", &self.path)
            .field("fields", &self.data.keys().collect::<Vec<_>>())
            .field("metadata", &self.metadata)
            .field("secret_type", &self.secret_metadata.secret_type)
            .field("auto_rotate", &self.secret_metadata.auto_rotate)
            .field("has_expiration", &self.secret_metadata.expires_at.is_some())
            .field("classification", &self.classification)
            .field("canary", &self.canary)
            .finish()
    }
}

impl Serialize for Entry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut fields = 3;
        if !self.path.is_empty() {
            fields += 1;
        }
        if self.classification != 0 {
            fields += 1;
        }
        if self.canary {
            fields += 1;
        }
        let mut state = serializer.serialize_struct("Entry", fields)?;
        if !self.path.is_empty() {
            state.serialize_field("path", &self.path)?;
        }
        state.serialize_field("data", &self.data.plain())?;
        state.serialize_field("meta", &self.metadata)?;
        // Go's encoding/json does not omit a non-pointer struct, even with
        // `omitempty`, so secret_meta is present for every Entry.
        state.serialize_field("secret_meta", &self.secret_metadata)?;
        if self.classification != 0 {
            state.serialize_field("classification", &self.classification)?;
        }
        if self.canary {
            state.serialize_field("canary", &self.canary)?;
        }
        state.end()
    }
}

fn deserialize_null_map<'de, D>(deserializer: D) -> Result<EntryData, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<BTreeMap<String, serde_json::Value>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into(),
    )
}
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
fn deserialize_null_i32<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<i32>::deserialize(deserializer)?.unwrap_or_default())
}
fn deserialize_null_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or_default())
}

fn go_zero_time() -> String {
    "0001-01-01T00:00:00Z".into()
}

fn utc_now_string(path: &Path) -> Result<String, StoreError> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|source| StoreError::Read {
            path: path.to_path_buf(),
            source: io::Error::other(source.to_string()),
        })
}

fn system_time_string(path: &Path, value: std::time::SystemTime) -> Result<String, StoreError> {
    let value = time::OffsetDateTime::from(value);
    value
        .to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|source| StoreError::Read {
            path: path.to_path_buf(),
            source: io::Error::other(source.to_string()),
        })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntryMetadata {
    #[serde(default = "go_zero_time")]
    pub created: String,
    #[serde(default = "go_zero_time")]
    pub updated: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_history: Vec<WriteRecord>,
}

impl Default for EntryMetadata {
    fn default() -> Self {
        Self {
            created: "0001-01-01T00:00:00Z".into(),
            updated: "0001-01-01T00:00:00Z".into(),
            version: 0,
            tags: Vec::new(),
            write_history: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WriteRecord {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    #[serde(default)]
    pub action: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretMetadata {
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub secret_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub usage_hint: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_rotate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attachments: BTreeMap<String, AttachmentInfo>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttachmentInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub filename: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub sha256: String,
}

/// Outcome of a vault-wide pseudonymize migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PseudonymizeSummary {
    /// Encrypted entry files discovered under `entries/`.
    pub scanned: usize,
    /// Entries rewritten to their HMAC-derived path.
    pub migrated: usize,
}

/// A read-only vault handle.
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
    #[cfg(unix)]
    requested_root: PathBuf,
    root_cap: std::sync::Arc<fs::File>,
    layout: Layout,
    config: VaultConfig,
    presence: Presence,
}

/// One bounded multi-entry request. Listing and subsequent reads share the same
/// non-resettable ciphertext allowance, including pseudonymized name discovery.
pub struct ReadSession<'a> {
    store: &'a Store,
    identity: &'a Identity,
    batch: read_admission::Batch,
}

/// The manifest key has the same representation at hashing and release.
/// `SearchValues` alone does not identify a layout: MCP binds logical paths
/// for its per-agent scope, while CLI bulk operations bind `bulk_paths`.
#[derive(Clone, Copy)]
enum ReleaseTarget<'a> {
    Logical(&'a str),
    Bulk(&'a str),
}

impl ReadSession<'_> {
    pub fn list(&self) -> Result<Vec<String>, StoreError> {
        self.batch.consume(0)?;
        self.store.list_with_budget(self.identity, &self.batch)
    }

    /// Charges materialized output bytes to the shared decoded allowance when
    /// aliases can reuse one approved snapshot without another decryption.
    ///
    /// # Errors
    /// Returns [`StoreError::ResourceLimit`] once the batch is exhausted.
    pub fn charge_projected_bytes(&self, bytes: usize) -> Result<(), StoreError> {
        self.batch.consume_decoded(bytes)
    }

    /// Enumerates ciphertext targets without decoding any entries.
    pub fn bulk_paths(&self) -> Result<Vec<String>, StoreError> {
        self.store.bulk_paths(self.identity)
    }

    /// Re-enumerates a bulk release's scope before returning its targets. Every
    /// subsequent value read must still compare its own token via `release`.
    ///
    /// # Errors
    /// Returns [`StoreError::ApprovedEntryChanged`] when the path set no longer
    /// matches the manifest, or the failure of [`Self::bulk_paths`].
    pub fn approved_scope(
        &self,
        call: &symvault_core::gate::ApprovedCall,
    ) -> Result<Vec<String>, StoreError> {
        let paths = self.bulk_paths()?;
        let actual: BTreeSet<&str> = paths.iter().map(String::as_str).collect();
        let expected: BTreeSet<&str> = call.targets().iter().map(|target| target.path()).collect();
        if actual != expected {
            return Err(StoreError::ApprovedEntryChanged("vault scope".into()));
        }
        Ok(paths)
    }

    pub fn get(&self, path: &str) -> Result<Entry, StoreError> {
        #[cfg(feature = "test-support")]
        crate::test_hooks::note_full_read();
        self.batch.consume(0)?;
        self.store
            .get_with_budget(path, self.identity, Some(&self.batch))
    }

    /// The value-free metadata of one entry, under the same read allowance
    /// (design §5.10). Listing surfaces use this instead of decrypting a full
    /// entry only to count its fields.
    /// (design §5.10). Listing surfaces use this instead of decrypting a full
    /// entry only to count its fields.
    #[allow(
        clippy::disallowed_methods,
        reason = "project only structural metadata at the storage boundary"
    )]
    pub fn metadata(&self, path: &str) -> Result<MetadataView, StoreError> {
        self.batch.consume(0)?;
        let entry = self
            .store
            .get_with_budget(path, self.identity, Some(&self.batch))?;
        Ok(metadata_view_of(entry, path))
    }

    /// Decrypts one entry only from the ciphertext an approval bound (design
    /// §5.6, §5.10), charging this session's shared read allowance — the
    /// released counterpart of [`ReadSession::get`], so one operation that
    /// resolves many references cannot exceed the batch budget by splitting
    /// its reads.
    ///
    /// # Errors
    ///
    /// Those of [`Store::release`], plus [`StoreError::ResourceLimit`] when the
    /// session's shared allowance is exhausted.
    pub fn release(
        &self,
        call: &symvault_core::gate::ApprovedCall,
        path: &str,
    ) -> Result<Entry, StoreError> {
        self.batch.consume(0)?;
        self.store.release_with_batch(
            call,
            ReleaseTarget::Logical(path),
            self.identity,
            &self.batch,
        )
    }

    /// Releases a target from [`Self::bulk_paths`], bound by
    /// [`Store::bulk_ciphertext`]. Callers with a logical path use [`Self::release`].
    pub fn release_bulk(
        &self,
        call: &symvault_core::gate::ApprovedCall,
        locator: &str,
    ) -> Result<Entry, StoreError> {
        self.batch.consume(0)?;
        self.store.release_with_batch(
            call,
            ReleaseTarget::Bulk(locator),
            self.identity,
            &self.batch,
        )
    }
}

impl StoreError {
    /// Resource failures must abort a batch instead of being treated as a
    /// corrupt entry that an optional optimization can silently skip.
    #[must_use]
    pub fn is_resource_failure(&self) -> bool {
        match self {
            Self::ResourceLimit | Self::ResourceBusy | Self::Limit { .. } => true,
            Self::ValueLimit(reason) => {
                reason != "duplicate data fields" && reason != "entry data must be an object"
            }
            _ => false,
        }
    }
}

impl Store {
    /// Starts the shared read allowance for one CLI command or service request.
    #[must_use]
    pub fn read_session<'a>(&'a self, identity: &'a Identity) -> ReadSession<'a> {
        ReadSession {
            store: self,
            identity,
            batch: read_admission::Batch::default(),
        }
    }

    /// Opens an existing vault and completes any pending re-encryption journal.
    pub fn open(root: impl AsRef<Path>, identity: &Identity) -> Result<Self, StoreError> {
        let store = Self::open_with_root_acquisition(root, |_: &Path| {}, false)?;
        store.publish_layout_metadata_for_open()?;
        reencrypt_journal::recover_if_present(&store, identity)?;
        Ok(store)
    }

    /// Opens an existing vault for inspection without recovery or migration.
    ///
    /// Use only non-mutating operations on this handle; it observes files as
    /// they are and does not recover any pending re-encryption journal.
    pub fn open_for_inspection(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_root_acquisition(root, |_: &Path| {}, false)
    }

    /// Opens a vault the way Go's package-level `List`, `WriteEntry` and
    /// `VerifyManifestIntegrity` use it: they never read `identity.age`, and a
    /// missing `config.yaml` means default settings (`loadVaultConfig` maps
    /// `os.IsNotExist` to `Default()`). Every other failure, including a
    /// config that exists but cannot be read or parsed, is reported as by
    /// [`Store::open`].
    pub fn open_lenient(root: impl AsRef<Path>, identity: &Identity) -> Result<Self, StoreError> {
        let store = Self::open_with_root_acquisition(root, |_: &Path| {}, true)?;
        store.publish_layout_metadata_for_open()?;
        reencrypt_journal::recover_if_present(&store, identity)?;
        Ok(store)
    }

    /// Opens a vault and performs the legacy migration Go runs during Vault.Open.
    pub fn open_with_legacy_migration(
        root: impl AsRef<Path>,
        identity: &Identity,
    ) -> Result<Self, StoreError> {
        let store = Self::open_for_inspection(root)?;
        store.recover_and_migrate_legacy(identity)?;
        Ok(store)
    }

    /// Runs the ordinary open-time recovery and migration on this same root
    /// handle, for callers that needed a read-only open before authorization.
    ///
    /// # Errors
    /// Returns [`StoreError`] if recovery or migration fails.
    pub fn recover_and_migrate_legacy(&self, identity: &Identity) -> Result<(), StoreError> {
        reencrypt_journal::recover_if_present(self, identity)?;
        self.migrate_legacy()?;
        self.publish_layout_metadata_for_open()?;
        Ok(())
    }

    /// [`Store::open_lenient`] followed by the legacy migration Go runs during
    /// `Vault.Open`, which never examines `identity.age` either.
    pub fn open_lenient_with_legacy_migration(
        root: impl AsRef<Path>,
        identity: &Identity,
    ) -> Result<Self, StoreError> {
        let store = Self::open_lenient(root, identity)?;
        store.migrate_legacy()?;
        Ok(store)
    }

    fn open_with_root_acquisition(
        root: impl AsRef<Path>,
        acquire_hook: impl FnOnce(&Path),
        lenient: bool,
    ) -> Result<Self, StoreError> {
        let requested_root = root.as_ref();
        #[cfg(unix)]
        let root = requested_root
            .canonicalize()
            .map_err(|source| StoreError::Read {
                path: requested_root.to_path_buf(),
                source,
            })?;
        #[cfg(not(unix))]
        {
            reject_symlink(requested_root)?;
        }
        #[cfg(not(unix))]
        let root = requested_root
            .canonicalize()
            .map_err(|source| StoreError::Read {
                path: requested_root.to_path_buf(),
                source,
            })?;
        #[cfg(unix)]
        let root_snapshot = root_identity(&root)?;
        acquire_hook(&root);
        let root_cap = std::sync::Arc::new(ensure_directory(&root)?);
        #[cfg(unix)]
        if root_identity_from_file(&root_cap)? != root_snapshot {
            return Err(StoreError::RootChanged(requested_root.to_path_buf()));
        }
        reject_symlink(&root)?;
        let config_path = root.join(CONFIG_FILE);
        let identity_path = root.join(IDENTITY_FILE);
        #[cfg(unix)]
        let config_exists =
            rooted::regular_exists_at(&root_cap, Path::new(CONFIG_FILE), &config_path)?;
        #[cfg(not(unix))]
        let config_exists = ensure_regular_file(&config_path, false)?;
        if !config_exists && !lenient {
            return Err(StoreError::MissingFile(config_path));
        }

        #[cfg(unix)]
        let identity_exists =
            rooted::regular_exists_at(&root_cap, Path::new(IDENTITY_FILE), &identity_path)?;
        #[cfg(not(unix))]
        let identity_exists = ensure_regular_file(&identity_path, false)?;
        if !identity_exists && !lenient {
            return Err(StoreError::MissingFile(identity_path));
        }

        let config = if config_exists {
            #[cfg(unix)]
            let config_bytes = rooted::read(&root_cap, Path::new(CONFIG_FILE), &config_path)?;
            #[cfg(not(unix))]
            let config_bytes = read_regular(&config_path)?;
            parse_config(&config_bytes)?
        } else {
            VaultConfig::default()
        };

        #[cfg(unix)]
        let recipients = rooted::regular_exists_at(
            &root_cap,
            Path::new(RECIPIENTS_FILE),
            &root.join(RECIPIENTS_FILE),
        )?;
        #[cfg(not(unix))]
        let recipients = regular_exists(&root.join(RECIPIENTS_FILE))?;
        let presence = Presence {
            config: config_exists,
            identity: identity_exists,
            recipients,
        };
        #[cfg(unix)]
        let layout = detect_layout_rooted(&root_cap, &root)?;
        #[cfg(not(unix))]
        let layout = detect_layout(&root)?;
        #[cfg(unix)]
        reject_user_owned_root_symlink(requested_root)?;
        Ok(Self {
            root,
            #[cfg(unix)]
            requested_root: requested_root.to_path_buf(),
            root_cap,
            layout,
            config,
            presence,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Reads the encrypted identity from this handle's vault root, not a
    /// newly resolved filesystem path. Uses the bounded regular-file reader.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the envelope cannot be safely read.
    pub fn read_identity_envelope(&self) -> Result<Vec<u8>, StoreError> {
        self.read_root_file(IDENTITY_FILE)
    }

    fn read_root_file(&self, name: &str) -> Result<Vec<u8>, StoreError> {
        #[cfg(unix)]
        {
            rooted::read(&self.root_cap, Path::new(name), &self.root.join(name))
        }
        #[cfg(not(unix))]
        {
            read_regular(&self.root.join(name))
        }
    }

    fn relative_path(&self, target: &Path) -> Result<PathBuf, StoreError> {
        target
            .strip_prefix(&self.root)
            .map(Path::to_path_buf)
            .map_err(|_| StoreError::UnsafePath(target.display().to_string()))
    }

    fn regular_exists_path(&self, target: &Path) -> Result<bool, StoreError> {
        #[cfg(unix)]
        {
            let relative = self.relative_path(target)?;
            let parent = rooted::directory(
                &self.root_cap,
                relative.parent().unwrap_or(Path::new("")),
                target,
                false,
            );
            match parent {
                Ok(parent) => rooted::regular_exists(&parent, target),
                Err(StoreError::Read { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        }
        #[cfg(not(unix))]
        {
            regular_exists(target)
        }
    }

    fn remove_path(&self, target: &Path) -> Result<bool, StoreError> {
        let relative = self.relative_path(target)?;
        #[cfg(unix)]
        {
            rooted::remove(&self.root_cap, &relative, target)
        }
        #[cfg(not(unix))]
        {
            let _ = relative;
            match fs::remove_file(target) {
                Ok(()) => Ok(true),
                Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(source) => Err(StoreError::Write {
                    path: target.to_path_buf(),
                    source,
                }),
            }
        }
    }

    /// The D1 gate for writers that publish files without holding the write
    /// lock (entry writes and deletes, as in Go): called right before the first
    /// filesystem mutation, after validation, so a rejected request leaves no
    /// backup behind. A no-op once the vault carries the Rust marker.
    fn data_safety_gate(&self) -> Result<(), StoreError> {
        // Looked up through the retained root capability (see
        // `marker_via_capability`) before any path-based work.
        if data_safety::marker_via_capability(&self.root_cap, &self.root)? {
            return Ok(());
        }
        data_safety::ensure_marker(&self.root)
    }

    /// Repairs the pre-int8 state of a pseudonymized vault: the flag lived in
    /// `config.yaml` but no `.symvault-layout` marker was published, so a
    /// default backup could not tell restore how to resolve logical names.
    /// Called only on identity-bearing opens; idempotent and atomic.
    fn publish_layout_metadata_for_open(&self) -> Result<(), StoreError> {
        if !self.config.pseudonymize_paths
            || layout_metadata_pseudonymizes(&self.root) == Some(true)
        {
            return Ok(());
        }
        self.data_safety_gate()?;
        publication::replace(
            &self.root.join(LAYOUT_METADATA_FILE),
            LAYOUT_PSEUDONYMIZED.as_bytes(),
            &self.root_cap,
        )
    }

    fn acquire_write_lock(&self) -> Result<fs::File, StoreError> {
        open_root_write_lock(&self.root_cap, &self.root)
    }

    /// Runs an operation while holding the vault's cross-process write lock.
    ///
    /// Callers that need to combine several store and filesystem mutations may
    /// use this boundary to keep the lock held across the complete operation.
    pub fn with_write_lock<T>(
        &self,
        operation: impl FnOnce(&Self) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let lock = self.acquire_write_lock()?;
        let result = operation(self);
        let unlock = lock.unlock();
        match (result, unlock) {
            (Err(error), _) => Err(error),
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(source)) => Err(StoreError::Write {
                path: self.root.join(LOCK_FILE),
                source,
            }),
        }
    }

    /// Completes a pending re-encryption journal while the caller already
    /// holds this store's write lock.
    pub fn recover_reencrypt_journal_locked(&self, identity: &Identity) -> Result<(), StoreError> {
        reencrypt_journal::recover_locked_if_present(self, identity)
    }

    fn entry_candidates(&self) -> Result<Vec<Candidate>, StoreError> {
        #[cfg(unix)]
        {
            let mut result = Vec::new();
            for item in rooted::walk_vault_root_with_limits(
                &self.root_cap,
                &self.root,
                Some(MAX_VAULT_ENTRY_PATH_DEPTH + 1),
                Some(MAX_VAULT_ENTRY_COUNT),
            )? {
                let relative = item.relative;
                let fresh = relative.starts_with(Path::new(ENTRIES_DIR));
                if relative.components().count() - usize::from(fresh) > MAX_VAULT_ENTRY_PATH_DEPTH {
                    return Err(StoreError::ResourceLimit);
                }
                if !item.regular {
                    continue;
                }
                // One rule, shared with the backup/restore allow-list (review
                // S17-F2): `is_entry_path` is the enumeration predicate, so an
                // archive and the store cannot disagree about what an entry is.
                if !is_entry_path(&relative) {
                    continue;
                }
                let logical = if fresh {
                    relative
                        .strip_prefix(ENTRIES_DIR)
                        .map_err(|_| StoreError::UnsafePath(relative.display().to_string()))?
                } else {
                    &relative
                };
                let logical = logical
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/");
                result.push(Candidate {
                    path: self.root.join(&relative),
                    relative,
                    logical: logical.trim_end_matches(ENTRY_EXTENSION).to_owned(),
                    fresh,
                });
            }
            result.sort_by(|a, b| a.logical.cmp(&b.logical).then_with(|| a.path.cmp(&b.path)));
            Ok(result)
        }
        #[cfg(not(unix))]
        {
            entry_candidates(&self.root)
        }
    }

    fn entry_parent_cap(&self, target: &Path) -> Result<fs::File, StoreError> {
        let relative = target
            .strip_prefix(&self.root)
            .map_err(|_| StoreError::UnsafePath(target.display().to_string()))?;
        let parent = relative
            .parent()
            .ok_or_else(|| StoreError::UnsafePath(target.display().to_string()))?;
        #[cfg(unix)]
        {
            rooted::directory(&self.root_cap, parent, target, true)
        }
        #[cfg(not(unix))]
        {
            ensure_directory_recursive(&self.root.join(parent))
        }
    }

    #[must_use]
    pub const fn layout(&self) -> Layout {
        self.layout
    }

    #[must_use]
    pub const fn config(&self) -> &VaultConfig {
        &self.config
    }

    #[must_use]
    pub const fn presence(&self) -> &Presence {
        &self.presence
    }

    /// Returns normalized public recipients, preserving file order.
    pub fn recipients(&self) -> Result<Vec<String>, StoreError> {
        let bytes = match self.read_root_file(RECIPIENTS_FILE) {
            Ok(bytes) => bytes,
            Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| StoreError::Config("recipients.txt is not UTF-8".into()))?;
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                parse_recipient(line)
                    .map(|recipient| recipient.to_string())
                    .map_err(|error| StoreError::Config(error.to_string()))
            })
            .collect()
    }

    /// Lists logical entry paths in deterministic lexical order.
    pub fn list(&self, identity: &Identity) -> Result<Vec<String>, StoreError> {
        self.list_with_budget(identity, &read_admission::Batch::default())
    }

    fn list_with_budget(
        &self,
        identity: &Identity,
        batch: &read_admission::Batch,
    ) -> Result<Vec<String>, StoreError> {
        let mut path_bytes = 0;
        let mut paths = BTreeSet::new();
        for candidate in self.entry_candidates()? {
            let logical = candidate.logical.clone();
            if self.config.pseudonymize_paths {
                let entry = self.read_candidate_with_budget(&candidate, identity, Some(batch))?;
                if !entry.path.is_empty() {
                    if !paths.contains(&entry.path) {
                        read_admission::add_path_bytes(&mut path_bytes, &entry.path)?;
                    }
                    paths.insert(entry.path);
                }
            } else {
                if !paths.contains(&logical) {
                    read_admission::add_path_bytes(&mut path_bytes, &logical)?;
                }
                paths.insert(logical);
            }
        }
        Ok(paths.into_iter().collect())
    }

    /// Enumerates logical names for scoped approval without opening an entry.
    /// In a pseudonymized vault `manifest.age` provides names and integrity
    /// metadata, not entry contents. Reconcile its names against the live
    /// filesystem so a stale catalog never hides a newly arrived ciphertext.
    /// Unmapped opaque names are refused, not recovered by decrypting entries.
    pub fn scoped_search_paths(&self, identity: &Identity) -> Result<Vec<String>, StoreError> {
        Ok(self
            .scoped_search_candidates(identity)?
            .into_keys()
            .collect())
    }

    /// Bind only in-scope ciphertexts. In a pseudonymized layout the catalog
    /// supplies the expected size and SHA-256 for each fresh entry. Pin the
    /// approval against the exact bytes that passed that comparison.
    pub fn scoped_search_versions(
        &self,
        identity: &Identity,
        in_scope: impl Fn(&str) -> bool,
    ) -> Result<Vec<(String, VersionToken)>, StoreError> {
        let batch = read_admission::Batch::default();
        let mut versions = Vec::new();
        for (name, (candidate, record)) in self.scoped_search_candidates(identity)? {
            if !in_scope(&name) {
                continue;
            }
            validate_entry_path(&name)?;
            let _lease = read_admission::acquire()?;
            let bytes = self.read_candidate_bytes(&candidate, Some(&batch))?;
            if record.is_some_and(|record| {
                usize::try_from(record.size).ok() != Some(bytes.len())
                    || record.sha256 != sha256_hex(&bytes)
            }) {
                return Err(StoreError::ApprovedEntryChanged(name));
            }
            versions.push((name, VersionToken::from_ciphertext(&bytes)));
        }
        Ok(versions)
    }

    fn scoped_search_candidates(
        &self,
        identity: &Identity,
    ) -> Result<BTreeMap<String, (Candidate, Option<ManifestEntry>)>, StoreError> {
        let candidates = self.entry_candidates()?;
        let mut names_by_location = BTreeMap::new();
        if self.config.pseudonymize_paths && candidates.iter().any(|candidate| candidate.fresh) {
            let manifest = self.load_manifest(identity).map_err(|_| {
                StoreError::Config("pseudonymized search requires a readable name manifest".into())
            })?;
            for (name, record) in manifest.entries {
                validate_entry_path(&name)?;
                let relative = self.relative_path(&self.configured_entry_path(&name, identity)?)?;
                names_by_location.insert(relative, (name, record));
            }
        }
        let mut path_bytes = 0;
        let mut paths = BTreeMap::new();
        for mut candidate in candidates {
            let record = if self.config.pseudonymize_paths && candidate.fresh {
                let (name, record) =
                    names_by_location
                        .remove(&candidate.relative)
                        .ok_or_else(|| {
                            StoreError::Config(
                                "pseudonymized search found an entry outside the name manifest"
                                    .into(),
                            )
                        })?;
                candidate.logical = name;
                Some(record)
            } else {
                None
            };
            match paths.entry(candidate.logical.clone()) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    read_admission::add_path_bytes(&mut path_bytes, entry.key())?;
                    entry.insert((candidate, record));
                }
                std::collections::btree_map::Entry::Occupied(mut entry) if candidate.fresh => {
                    entry.insert((candidate, record));
                }
                _ => {}
            }
        }
        Ok(paths)
    }

    /// Lists targets for a whole-vault approval without decrypting entries.
    /// Pseudonymized names are recovered only after release; the manifest uses
    /// vault-relative ciphertext locations instead. Ordinary vaults keep their
    /// logical paths and fresh-over-legacy precedence.
    pub fn bulk_paths(&self, identity: &Identity) -> Result<Vec<String>, StoreError> {
        if !self.config.pseudonymize_paths {
            return self.list(identity);
        }
        let candidates = self.entry_candidates()?;
        let fresh: BTreeSet<&Path> = candidates
            .iter()
            .filter(|c| c.fresh)
            .map(|c| c.relative.as_path())
            .collect();
        let mut path_bytes = 0;
        let mut paths = BTreeSet::new();
        for candidate in &candidates {
            if !candidate.fresh
                && fresh.contains(
                    self.candidates_for(&candidate.logical, identity)?[0]
                        .relative
                        .as_path(),
                )
            {
                continue;
            }
            let path = candidate
                .relative
                .to_str()
                .ok_or_else(|| StoreError::UnsafePath(candidate.relative.display().to_string()))?
                .replace(std::path::MAIN_SEPARATOR, "/");
            read_admission::add_path_bytes(&mut path_bytes, &path)?;
            paths.insert(path);
        }
        Ok(paths.into_iter().collect())
    }

    /// Reads a bulk manifest target as ciphertext only.
    pub fn bulk_ciphertext(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        if !self.config.pseudonymize_paths {
            return self.ciphertext(path, identity);
        }
        let candidate = self.bulk_candidate(path)?;
        let batch = read_admission::Batch::default();
        match self.read_candidate_bytes(&candidate, Some(&batch)) {
            Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(None)
            }
            result => result.map(Some),
        }
    }

    fn bulk_candidate(&self, path: &str) -> Result<Candidate, StoreError> {
        let relative = PathBuf::from(path);
        let fresh = relative.starts_with(ENTRIES_DIR);
        let logical = path.strip_prefix("entries/").unwrap_or(path);
        let logical = logical
            .strip_suffix(ENTRY_EXTENSION)
            .ok_or_else(|| StoreError::InvalidEntryPath(path.to_owned()))?;
        validate_entry_path(logical)?;
        if !is_entry_path(&relative) || relative.is_absolute() {
            return Err(StoreError::InvalidEntryPath(path.to_owned()));
        }
        Ok(Candidate {
            path: self.root.join(&relative),
            relative,
            logical: logical.to_owned(),
            fresh,
        })
    }

    /// Decrypts and parses one entry. This method never writes or migrates files.
    pub fn get(&self, path: &str, identity: &Identity) -> Result<Entry, StoreError> {
        #[cfg(feature = "test-support")]
        crate::test_hooks::note_full_read();
        self.get_with_budget(path, identity, Some(&read_admission::Batch::default()))
    }

    fn get_with_budget(
        &self,
        path: &str,
        identity: &Identity,
        batch: Option<&read_admission::Batch>,
    ) -> Result<Entry, StoreError> {
        validate_entry_path(path)?;
        let candidates = self.candidates_for(path, identity)?;
        for candidate in candidates {
            if self.regular_exists_path(&candidate.path)? {
                return self.read_candidate_with_budget(&candidate, identity, batch);
            }
        }
        Err(StoreError::EntryNotFound(path.to_owned()))
    }

    /// The raw ciphertext bytes of one entry, without decrypting it.
    ///
    /// This is what the value gate hashes before a prompt and re-hashes after
    /// the grant (design §5.6): the bytes of the first existing candidate, in
    /// the same order [`Self::get`] would pick, so the version token always
    /// describes the file that a later read decrypts. `Ok(None)` means no
    /// candidate exists — the caller decides whether that is `entry_changed`,
    /// `not found` or a compare-and-set create.
    ///
    /// # Errors
    /// A refused path ([`StoreError::InvalidEntryPath`]) or a read/resource
    /// failure; never a decryption error, because nothing is decrypted.
    pub fn ciphertext(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        validate_entry_path(path)?;
        let batch = read_admission::Batch::default();
        for candidate in self.candidates_for(path, identity)? {
            if self.regular_exists_path(&candidate.path)? {
                return self
                    .read_candidate_bytes(&candidate, Some(&batch))
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Decrypts one entry **only** from the ciphertext an approval bound
    /// (design §5.6, §5.10).
    ///
    /// This is the one value-bearing read a caller may perform after
    /// `ValueGate::require`: the entry's current bytes are compared against the
    /// version token of `call` before anything is decrypted, and the decryption
    /// runs on exactly those compared bytes. A changed or unapproved path is
    /// [`StoreError::ApprovedEntryChanged`] with no plaintext, so a release site
    /// cannot turn an approval into a read of different content.
    ///
    /// The read runs under its own fresh read allowance; a caller that resolves
    /// several references for one operation shares one allowance through
    /// [`Store::read_session`] and [`ReadSession::release`] instead, so one
    /// call cannot exceed the batch budget by splitting its reads.
    ///
    /// # Errors
    ///
    /// [`StoreError::ApprovedEntryChanged`] when the path is not in the call's
    /// manifest, its ciphertext moved, or the approved entry disappeared;
    /// otherwise the read/decrypt errors of [`Self::get`].
    pub fn release(
        &self,
        call: &symvault_core::gate::ApprovedCall,
        path: &str,
        identity: &Identity,
    ) -> Result<Entry, StoreError> {
        let batch = read_admission::Batch::default();
        self.release_with_batch(call, ReleaseTarget::Logical(path), identity, &batch)
    }

    /// [`Store::release`] under a caller-owned read allowance: one tool call
    /// that resolves many references shares one batch, exactly as a
    /// [`ReadSession`] shares one across its reads.
    ///
    /// # Errors
    ///
    /// Those of [`Store::release`], plus [`StoreError::ResourceLimit`] when the
    /// shared allowance is exhausted before this read.
    fn release_with_batch(
        &self,
        call: &symvault_core::gate::ApprovedCall,
        target: ReleaseTarget<'_>,
        identity: &Identity,
        batch: &read_admission::Batch,
    ) -> Result<Entry, StoreError> {
        let (path, bulk) = match target {
            ReleaseTarget::Logical(path) => (path, false),
            ReleaseTarget::Bulk(locator) => (locator, true),
        };
        let approved = call
            .version_of(path)
            .ok_or_else(|| StoreError::ApprovedEntryChanged(path.to_owned()))?;

        let result = if bulk && self.config.pseudonymize_paths {
            let candidate = self.bulk_candidate(path)?;
            self.read_candidate_snapshot(&candidate, identity, Some(batch), Some(approved))
                .and_then(|(_, mut entry)| {
                    if !candidate.fresh && entry.path.is_empty() {
                        entry.path.clone_from(&candidate.logical);
                    }
                    validate_entry_path(&entry.path)?;
                    if !self
                        .candidates_for(&entry.path, identity)?
                        .iter()
                        .any(|expected| expected.relative == candidate.relative)
                    {
                        return Err(StoreError::ApprovedEntryChanged(path.to_owned()));
                    }
                    Ok(entry)
                })
        } else {
            self.read_entry_snapshot(path, identity, batch, Some(approved))
                .map(|(_, mut entry)| {
                    if bulk {
                        path.clone_into(&mut entry.path);
                    }
                    entry
                })
        };
        result.map_err(|error| match error {
            StoreError::EntryNotFound(_) | StoreError::ApprovedEntryChanged(_) => {
                StoreError::ApprovedEntryChanged(path.to_owned())
            }
            StoreError::Read { source, .. } if source.kind() == io::ErrorKind::NotFound => {
                StoreError::ApprovedEntryChanged(path.to_owned())
            }
            other => other,
        })
    }

    /// One entry read: the version token of the ciphertext snapshot and the
    /// entry decrypted from exactly those bytes, optionally compared against an
    /// expected token **before** the decrypt.
    ///
    /// This is the single read path behind [`Self::release_with_batch`] and
    /// [`Self::metadata_snapshot`], so the value-bearing and the value-free
    /// reader cannot drift into two different decryption or limit behaviours.
    #[allow(
        clippy::disallowed_methods,
        reason = "storage owner of the approved ciphertext-to-plaintext conversion"
    )]
    fn read_entry_snapshot(
        &self,
        path: &str,
        identity: &Identity,
        batch: &read_admission::Batch,
        expected: Option<VersionToken>,
    ) -> Result<(VersionToken, Entry), StoreError> {
        validate_entry_path(path)?;
        for candidate in self.candidates_for(path, identity)? {
            if self.regular_exists_path(&candidate.path)? {
                let (version, entry) =
                    self.read_candidate_snapshot(&candidate, identity, Some(batch), expected)?;
                // Plain or legacy entries may omit path. An explicit name
                // (required on opaque entries) must agree before projection.
                if expected.is_some()
                    && (!entry.path.is_empty() || self.config.pseudonymize_paths && candidate.fresh)
                    && entry.path != path
                {
                    return Err(StoreError::ApprovedEntryChanged(path.to_owned()));
                }
                return Ok((version, entry));
            }
        }
        Err(StoreError::EntryNotFound(path.to_owned()))
    }

    /// Writes a new encrypted entry to the current `entries/` layout using
    /// Go-compatible metadata and best-effort manifest bookkeeping.
    ///
    /// This first-write slice refuses replacement; atomic-update semantics
    /// remain separate STORE-003 work. The create runs inside
    /// [`Store::with_write_lock`], so its existence check and its publication
    /// cannot be interleaved with `access create` (design §6.7, review I3).
    pub fn write_new_entry(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        self.with_write_lock(|store| store.write_new_entry_locked(path, entry, identity))
    }

    /// [`Self::write_new_entry`] for a caller that already holds
    /// [`Store::with_write_lock`].
    pub fn write_new_entry_locked(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        validate_entry_path(path)?;
        let entries_root = self.root.join(ENTRIES_DIR);
        // Resolve and prepare all potentially fallible content before creating
        // directories, so invalid configuration has no filesystem side effect.
        let target = if self.config.pseudonymize_paths {
            let name = symvault_crypto::pseudonymize_path(identity, path);
            entries_root
                .join(&name[..2])
                .join(format!("{name}{ENTRY_EXTENSION}"))
        } else {
            let relative = Path::new(path);
            let parent = relative.parent().unwrap_or_else(|| Path::new(""));
            let parent_path = entries_root.join(parent);
            let file_name = relative
                .file_name()
                .ok_or_else(|| StoreError::InvalidEntryPath(path.to_owned()))?;
            parent_path.join(format!(
                "{}{}",
                file_name.to_string_lossy(),
                ENTRY_EXTENSION
            ))
        };
        let now = utc_now_string(&self.root)?;
        let mut stored =
            metadata::prepare_entry(entry, &now, path, self.config.pseudonymize_paths, None)
                .map_err(|detail| StoreError::Entry {
                    path: path.to_owned(),
                    detail,
                })?;
        stored.classification = infer_classification(&stored);
        validate_entry_values(&stored)?;
        let plaintext =
            Zeroizing::new(
                serde_json::to_vec(&stored).map_err(|error| StoreError::Entry {
                    path: path.to_owned(),
                    detail: error.to_string(),
                })?,
            );
        if plaintext.len() as u64 > MAX_ENTRY_PLAINTEXT_BYTES_V1 {
            return Err(StoreError::Limit {
                path: target.clone(),
                limit: MAX_ENTRY_PLAINTEXT_BYTES_V1,
            });
        }
        entry_budget::validate(&plaintext, path)?;
        let mut recipient_strings = self.recipients()?;
        recipient_strings.insert(0, recipient_string(identity));
        let mut seen = BTreeSet::new();
        let recipients = recipient_strings
            .into_iter()
            .filter(|value| seen.insert(value.clone()))
            .map(|value| {
                parse_recipient(&value).map_err(|error| StoreError::Config(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ciphertext = encrypt(&plaintext, &recipients)
            .map_err(|error| StoreError::Decryption(error.to_string()))?;
        if ciphertext.len() as u64 > MAX_ENTRY_CIPHERTEXT_BYTES_V1 {
            return Err(StoreError::Limit {
                path: target.clone(),
                limit: MAX_ENTRY_CIPHERTEXT_BYTES_V1,
            });
        }

        self.data_safety_gate()?;
        #[cfg(unix)]
        let _entries_cap =
            rooted::directory(&self.root_cap, Path::new(ENTRIES_DIR), &entries_root, false)?;
        #[cfg(not(unix))]
        let _entries_cap = ensure_directory(&entries_root)?;
        let parent_cap = self.entry_parent_cap(&target)?;
        #[cfg(unix)]
        let exists = rooted::regular_exists(&parent_cap, &target)?;
        #[cfg(not(unix))]
        let exists = regular_exists(&target)?;
        if exists {
            return Err(StoreError::Config(
                "entry replacement is not part of the new-entry slice".into(),
            ));
        }
        atomic_create(&target, &ciphertext, &parent_cap)?;
        let _ = self.update_manifest_entry_unlocked(path, &ciphertext, identity);
        Ok(())
    }

    /// The version token **and** the entry, both taken from one ciphertext read
    /// (design §6.7).
    ///
    /// A compare-and-set writer must not hash one read and edit another: a
    /// writer between a `ciphertext` call and a `get` would make the compared
    /// token describe bytes that were never decrypted, so the edit would land on
    /// a snapshot nobody approved. This returns the token of exactly the bytes
    /// the returned entry was decrypted from, and it is the read side of the
    /// `with_write_lock` transaction `access set` performs.
    ///
    /// # Errors
    /// [`StoreError::EntryNotFound`] when no candidate exists, plus the
    /// read/decrypt/limit errors of [`Self::get`].
    pub fn entry_snapshot(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<(VersionToken, Entry), StoreError> {
        let batch = read_admission::Batch::default();
        self.read_entry_snapshot(path, identity, &batch, None)
    }

    /// Returns only the metadata portion of an entry after decryption.
    #[allow(
        clippy::disallowed_methods,
        reason = "storage owner of the non-output metadata projection"
    )]
    pub fn get_metadata(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<EntryMetadata, StoreError> {
        Ok(self.get(path, identity)?.metadata)
    }

    /// The only ungated read of an entry: a value-free [`MetadataView`]
    /// (design §5.10). The entry is decrypted inside the store; the values are
    /// classified and dropped (wiped by [`Secret`]) and never returned.
    #[allow(
        clippy::disallowed_methods,
        reason = "project only structural metadata at the storage boundary"
    )]
    pub fn metadata(&self, path: &str, identity: &Identity) -> Result<MetadataView, StoreError> {
        Ok(metadata_view_of(self.get(path, identity)?, path))
    }

    /// The value-free metadata **and** the ciphertext version token of one
    /// entry, both taken from a single read (design §6.8: `access fields` reads
    /// one ciphertext snapshot, so the names and the token cannot describe two
    /// different versions — T-A5, T-A14, T-A20).
    ///
    /// The bytes that are hashed are the bytes that are decrypted; a caller
    /// that read the ciphertext for the token and asked [`Self::metadata`] for
    /// the names would have two reads with a writer between them. The values
    /// are classified and dropped by [`MetadataView`], never returned.
    ///
    /// # Errors
    ///
    /// [`StoreError::EntryNotFound`] when no candidate exists, plus the
    /// read/decrypt/size errors of [`Self::get`].
    pub fn metadata_snapshot(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<(VersionToken, MetadataView), StoreError> {
        let batch = read_admission::Batch::default();
        self.read_entry_snapshot(path, identity, &batch, None)
            .map(|(token, entry)| (token, metadata_view_of(entry, path)))
    }

    /// Returns a sorted recursive manifest of the vault tree.
    pub fn files(&self) -> Result<Vec<FileInfo>, StoreError> {
        self.files_with_limits(MAX_VAULT_ENTRY_PATH_DEPTH + 1, MAX_VAULT_ENTRY_COUNT)
    }

    fn files_with_limits(
        &self,
        max_depth: usize,
        max_entries: usize,
    ) -> Result<Vec<FileInfo>, StoreError> {
        let mut result = Vec::new();
        let batch = read_admission::Batch::default();
        #[cfg(unix)]
        for item in rooted::walk_with_limits(
            &self.root_cap,
            &self.root,
            Some(max_depth),
            Some(max_entries),
        )? {
            let metadata = rooted::metadata(
                &self.root_cap,
                &item.relative,
                &self.root.join(&item.relative),
            )?;
            result.push(self.file_info(&item.relative, metadata, &batch)?);
        }
        #[cfg(not(unix))]
        let mut visited = 0usize;
        #[cfg(not(unix))]
        let mut path_bytes = 0usize;
        #[cfg(not(unix))]
        for item in WalkDir::new(&self.root)
            .max_depth(max_depth + 1)
            .follow_links(false)
        {
            let item = item.map_err(|error| StoreError::Read {
                path: self.root.clone(),
                source: io::Error::other(error.to_string()),
            })?;
            if item.path() == self.root {
                continue;
            }
            if item.depth() > max_depth {
                return Err(StoreError::ResourceLimit);
            }
            visited += 1;
            if visited > max_entries {
                return Err(StoreError::ValueLimit(
                    "vault entry enumeration limit exceeded".into(),
                ));
            }
            let relative = item
                .path()
                .strip_prefix(&self.root)
                .map_err(|_| StoreError::UnsafePath(item.path().display().to_string()))?;
            path_bytes = path_bytes
                .checked_add(relative.to_string_lossy().len())
                .filter(|total| *total <= read_admission::MAX_PATH_BYTES)
                .ok_or(StoreError::ResourceLimit)?;
            let metadata =
                fs::symlink_metadata(item.path()).map_err(|source| StoreError::Read {
                    path: self.root.join(relative),
                    source,
                })?;
            result.push(self.file_info(relative, metadata, &batch)?);
        }
        result.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(result)
    }

    fn file_info(
        &self,
        relative: &Path,
        mut metadata: fs::Metadata,
        batch: &read_admission::Batch,
    ) -> Result<FileInfo, StoreError> {
        let display = self.root.join(relative);
        if metadata.file_type().is_symlink() {
            return Err(StoreError::Symlink(display));
        }
        let kind = if metadata.is_dir() {
            FileKind::Directory
        } else if metadata.is_file() {
            FileKind::Regular
        } else {
            return Err(StoreError::NotRegularFile(display));
        };
        let digest = if kind == FileKind::Regular {
            let limit = if relative
                .extension()
                .is_some_and(|extension| extension == "age")
                && !matches!(
                    relative.file_name().and_then(|name| name.to_str()),
                    Some(IDENTITY_FILE | MANIFEST_FILE)
                ) {
                MAX_ENTRY_CIPHERTEXT_BYTES_V1
            } else {
                MAX_FILE_BYTES
            };
            let (digest, _, opened_metadata) = self.hash_file(relative, limit, Some(batch))?;
            metadata = opened_metadata;
            digest
        } else {
            sha256_hex(&[])
        };
        Ok(FileInfo {
            path: relative
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            kind,
            mode: mode_bits(&metadata),
            size: metadata.len(),
            sha256: digest,
        })
    }

    fn candidates_for(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<Vec<Candidate>, StoreError> {
        let mut result = Vec::new();
        if self.config.pseudonymize_paths {
            let name = symvault_crypto::pseudonymize_path(identity, path);
            let relative = PathBuf::from(ENTRIES_DIR)
                .join(&name[..2])
                .join(format!("{name}{ENTRY_EXTENSION}"));
            result.push(Candidate {
                path: self.root.join(&relative),
                relative,
                logical: path.to_owned(),
                fresh: true,
            });
        } else {
            let relative = PathBuf::from(ENTRIES_DIR).join(format!("{path}{ENTRY_EXTENSION}"));
            result.push(Candidate {
                path: self.root.join(&relative),
                relative,
                logical: path.to_owned(),
                fresh: true,
            });
        }
        if can_use_legacy_path(path) {
            let relative = PathBuf::from(format!("{path}{ENTRY_EXTENSION}"));
            result.push(Candidate {
                path: self.root.join(&relative),
                relative,
                logical: path.to_owned(),
                fresh: false,
            });
        }
        Ok(result)
    }

    fn read_candidate_snapshot(
        &self,
        candidate: &Candidate,
        identity: &Identity,
        batch: Option<&read_admission::Batch>,
        expected: Option<VersionToken>,
    ) -> Result<(VersionToken, Entry), StoreError> {
        let _lease = read_admission::acquire()?;
        let mut raw = self.read_candidate_bytes(candidate, batch)?;
        let token = VersionToken::from_ciphertext(&raw);
        if expected.is_some_and(|expected| expected != token) {
            raw.zeroize();
            return Err(StoreError::ApprovedEntryChanged(candidate.logical.clone()));
        }
        let entry = Self::decode_candidate(candidate, identity, batch, &mut raw)?;
        Ok((token, entry))
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "storage owner of the bounded legacy candidate decrypt"
    )]
    fn read_candidate_with_budget(
        &self,
        candidate: &Candidate,
        identity: &Identity,
        batch: Option<&read_admission::Batch>,
    ) -> Result<Entry, StoreError> {
        let _lease = read_admission::acquire()?;
        let mut raw = self.read_candidate_bytes(candidate, batch)?;
        Self::decode_candidate(candidate, identity, batch, &mut raw)
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "storage owner decodes bounded plaintext from its own decrypt"
    )]
    fn decode_candidate(
        candidate: &Candidate,
        identity: &Identity,
        batch: Option<&read_admission::Batch>,
        raw: &mut Vec<u8>,
    ) -> Result<Entry, StoreError> {
        #[cfg(feature = "test-support")]
        crate::test_hooks::note_decrypt();
        let decrypted =
            symvault_crypto::decrypt_bounded(raw, identity, MAX_ENTRY_PLAINTEXT_BYTES_V1);
        raw.zeroize();
        let mut plaintext = match decrypted {
            Ok(plaintext) => plaintext,
            Err(error) if error.class() == symvault_crypto::FailureClass::SizeLimit => {
                return Err(StoreError::Limit {
                    path: candidate.path.clone(),
                    limit: MAX_ENTRY_PLAINTEXT_BYTES_V1,
                });
            }
            Err(error) => return Err(StoreError::Decryption(error.to_string())),
        };
        let result = entry_budget::validate_with_batch(&plaintext, &candidate.logical, batch)
            .and_then(|()| decode_entry_plaintext(&plaintext, &candidate.logical));
        plaintext.zeroize();
        if result
            .as_ref()
            .is_err_and(|error| error.is_resource_failure())
            && let Some(batch) = batch
        {
            batch.fail();
        }
        result
    }

    fn hash_file(
        &self,
        relative: &Path,
        limit: u64,
        batch: Option<&read_admission::Batch>,
    ) -> Result<(String, u64, fs::Metadata), StoreError> {
        if let Some(batch) = batch {
            batch.consume(0)?;
        }
        let path = self.root.join(relative);
        #[cfg(unix)]
        let file = rooted::open_regular(&self.root_cap, relative, &path)?;
        #[cfg(not(unix))]
        let file = open_nofollow(&path).map_err(|source| StoreError::Read {
            path: path.clone(),
            source,
        })?;
        file_digest::opened(file, &path, limit, batch)
    }

    fn read_index_bytes(&self, path: &Path) -> Result<Vec<u8>, StoreError> {
        let limit = (read_admission::MAX_INDEX_BYTES + 28 + 17) as u64;
        #[cfg(unix)]
        {
            rooted::read_limited(&self.root_cap, Path::new(".search-index"), path, limit)
        }
        #[cfg(not(unix))]
        {
            read_regular_limited(path, limit)
        }
    }

    fn read_candidate_bytes(
        &self,
        candidate: &Candidate,
        batch: Option<&read_admission::Batch>,
    ) -> Result<Vec<u8>, StoreError> {
        self.read_candidate_file(candidate, batch)
            .map(|(bytes, _)| bytes)
    }

    fn read_candidate_file(
        &self,
        candidate: &Candidate,
        batch: Option<&read_admission::Batch>,
    ) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
        // Design T-A20: a test can act between two reads only if it sees the
        // ordinal of each one. `test-support` only; a shipped build has no hook
        // and no branch here.
        #[cfg(feature = "test-support")]
        crate::test_hooks::note_ciphertext_read(&candidate.path.to_string_lossy());
        #[cfg(unix)]
        let file = rooted::open_regular(&self.root_cap, &candidate.relative, &candidate.path)?;
        #[cfg(not(unix))]
        let file = open_nofollow(&candidate.path).map_err(|source| StoreError::Read {
            path: candidate.path.clone(),
            source,
        })?;
        read_open_regular_with_metadata_budget(
            file,
            &candidate.path,
            MAX_ENTRY_CIPHERTEXT_BYTES_V1,
            batch,
        )
    }
}

fn normalize_entry_data_key(value: &mut serde_json::Value) {
    if let Some(fields) = value.as_object_mut()
        && let Some(key) = fields
            .keys()
            .find(|key| key.as_str() != "data" && key.eq_ignore_ascii_case("data"))
            .cloned()
        && let Some(data) = fields.remove(&key)
    {
        fields.insert("data".into(), data);
    }
}

/// Decodes decrypted entry JSON like the store does for every read: negative
/// zero survives (Go decodes every number into a `float64`) and a differently
/// cased `data` key is normalized. `logical` names the entry in error text.
///
/// # Errors
///
/// Returns [`StoreError::Entry`] when the bytes are not a valid entry.
pub fn decode_entry_plaintext(plaintext: &[u8], logical: &str) -> Result<Entry, StoreError> {
    serde_json::from_slice::<serde_json::Value>(
        keep_negative_zero(plaintext)
            .as_deref()
            .map_or(plaintext, |rewritten| &rewritten[..]),
    )
    .map_err(|error| StoreError::Entry {
        path: logical.to_owned(),
        detail: error.to_string(),
    })
    .and_then(|mut value| {
        normalize_entry_data_key(&mut value);
        serde_json::from_value(value).map_err(|error| StoreError::Entry {
            path: logical.to_owned(),
            detail: error.to_string(),
        })
    })
}

/// `serde_json` with `arbitrary_precision` reads the integer literal `-0` as
/// `0`, but Go decodes every number of an entry into a `float64` and so keeps
/// negative zero (and writes it back as `-0`). Rewrites each such literal
/// outside strings to `-0.0`, which `serde_json` keeps. Only a `-` that starts
/// a number counts: in `1e-0` it belongs to the exponent. Returns `None` when
/// nothing changes; the rewritten copy holds plaintext and is zeroized.
fn keep_negative_zero(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut rewritten: Option<Zeroizing<Vec<u8>>> = None;
    let mut copied = 0;
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            match byte {
                b'\\' => index += 1,
                b'"' => in_string = false,
                _ => {}
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b'-'
            && !matches!(
                index.checked_sub(1).map(|before| bytes[before]),
                Some(b'e' | b'E')
            )
            && bytes.get(index + 1) == Some(&b'0')
            && !matches!(bytes.get(index + 2), Some(b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            let out = rewritten
                .get_or_insert_with(|| Zeroizing::new(Vec::with_capacity(bytes.len() + 8)));
            out.extend_from_slice(&bytes[copied..index + 2]);
            out.extend_from_slice(b".0");
            copied = index + 2;
            index += 1;
        }
        index += 1;
    }
    if let Some(out) = rewritten.as_mut() {
        out.extend_from_slice(&bytes[copied..]);
    }
    rewritten
}

fn validate_entry_values(entry: &Entry) -> Result<(), StoreError> {
    validate_entry_data(&entry.data)
}

#[allow(
    clippy::disallowed_methods,
    reason = "validate the raw entry on behalf of the store; no external output"
)]
fn validate_entry_data(data: &EntryData) -> Result<(), StoreError> {
    if data.len() > MAX_ENTRY_FIELDS {
        return Err(StoreError::ValueLimit("too many top-level fields".into()));
    }
    let mut fields = 0usize;
    for (key, value) in data {
        if key.len() > MAX_VALUE_BYTES {
            return Err(StoreError::ValueLimit("field name too large".into()));
        }
        validate_json_value(value.expose_secret(), 1, &mut fields)?;
    }
    Ok(())
}

// These numeric values are the wire values of Go's taint.Classification.
fn classify_secret_type(secret_type: SecretType) -> i32 {
    match secret_type {
        SecretType::SshKey | SecretType::Certificate | SecretType::TotpSeed => 4,
        SecretType::ApiKey
        | SecretType::BearerToken
        | SecretType::BasicAuth
        | SecretType::DatabaseUrl => 3,
        SecretType::Password | SecretType::Payment | SecretType::Custom => 2,
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "infer reserved classification fields before committing a write"
)]
fn infer_classification(entry: &Entry) -> i32 {
    entry
        .data
        .values()
        .fold(entry.classification, |current, value| {
            let serde_json::Value::String(value) = value.expose_secret() else {
                return current;
            };
            current.max(classify_secret_type(detect_secret_type(value)))
        })
}

fn validate_json_value(
    value: &serde_json::Value,
    depth: usize,
    fields: &mut usize,
) -> Result<(), StoreError> {
    if depth > MAX_ENTRY_DEPTH {
        return Err(StoreError::ValueLimit(
            "maximum nesting depth exceeded".into(),
        ));
    }
    match value {
        serde_json::Value::String(value) if value.len() > MAX_VALUE_BYTES => {
            Err(StoreError::ValueLimit("string value too large".into()))
        }
        serde_json::Value::Array(values) => {
            if values.len() > MAX_ARRAY_ITEMS {
                return Err(StoreError::ValueLimit("array has too many items".into()));
            }
            for value in values {
                validate_json_value(value, depth + 1, fields)?;
            }
            Ok(())
        }
        serde_json::Value::Object(values) => {
            *fields = fields.saturating_add(values.len());
            if *fields > MAX_ENTRY_FIELDS {
                return Err(StoreError::ValueLimit("too many fields".into()));
            }
            for (key, value) in values {
                if key.len() > MAX_VALUE_BYTES {
                    return Err(StoreError::ValueLimit("field name too large".into()));
                }
                validate_json_value(value, depth + 1, fields)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    path: PathBuf,
    relative: PathBuf,
    logical: String,
    fresh: bool,
}

fn parse_config(bytes: &[u8]) -> Result<VaultConfig, StoreError> {
    let raw: RawConfig =
        serde_yaml_ng::from_slice(bytes).map_err(|error| StoreError::Config(error.to_string()))?;
    let mut config = raw.vault.unwrap_or_default();
    if config.path.is_empty() {
        config.path = raw.vault_dir;
    }
    Ok(config)
}

#[cfg(unix)]
fn detect_layout_rooted(root_cap: &fs::File, root: &Path) -> Result<Layout, StoreError> {
    let fresh_entries = match rooted::walk_from_with_limits(
        root_cap,
        Path::new(ENTRIES_DIR),
        &root.join(ENTRIES_DIR),
        Some(MAX_VAULT_ENTRY_PATH_DEPTH + 1),
        Some(MAX_VAULT_ENTRY_COUNT),
    ) {
        Ok(entries) => entries,
        Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    let legacy_entries = rooted::walk_vault_root_with_limits(
        root_cap,
        root,
        Some(MAX_VAULT_ENTRY_PATH_DEPTH + 1),
        Some(MAX_VAULT_ENTRY_COUNT),
    )?;
    for item in &legacy_entries {
        let fresh = item.relative.starts_with(Path::new(ENTRIES_DIR));
        if item.relative.components().count() - usize::from(fresh) > MAX_VAULT_ENTRY_PATH_DEPTH {
            return Err(StoreError::ResourceLimit);
        }
    }
    let fresh = fresh_entries.iter().any(|item| {
        item.regular
            && item.relative.starts_with(Path::new(ENTRIES_DIR))
            && item
                .relative
                .file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(ENTRY_EXTENSION))
    });
    let legacy = legacy_entries.iter().any(|item| {
        item.regular
            && !item.relative.starts_with(Path::new(ENTRIES_DIR))
            && item.relative.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.ends_with(ENTRY_EXTENSION) && name != IDENTITY_FILE && name != MANIFEST_FILE
            })
    });
    Ok(match (fresh, legacy) {
        (true, true) => Layout::Mixed,
        (true, false) => Layout::Fresh,
        (false, true) => Layout::Legacy,
        (false, false) => Layout::Fresh,
    })
}

#[cfg(not(unix))]
fn detect_layout(root: &Path) -> Result<Layout, StoreError> {
    let fresh = root.join(ENTRIES_DIR).is_dir()
        && entry_candidates(root)?
            .iter()
            .any(|candidate| candidate.path.starts_with(root.join(ENTRIES_DIR)));
    let legacy = entry_candidates(root)?
        .iter()
        .any(|candidate| !candidate.path.starts_with(root.join(ENTRIES_DIR)));
    Ok(match (fresh, legacy) {
        (true, true) => Layout::Mixed,
        (true, false) => Layout::Fresh,
        (false, true) => Layout::Legacy,
        (false, false) => Layout::Fresh,
    })
}

#[cfg(not(unix))]
fn entry_candidates(root: &Path) -> Result<Vec<Candidate>, StoreError> {
    let mut result = Vec::new();
    let mut visited = 0;
    let mut path_bytes = 0;
    for item in WalkDir::new(root)
        .max_depth(MAX_VAULT_ENTRY_PATH_DEPTH + 2)
        .follow_links(false)
    {
        let item = item.map_err(|error| StoreError::Read {
            path: root.to_owned(),
            source: io::Error::other(error.to_string()),
        })?;
        if item.depth() == 0 {
            continue;
        }
        visited += 1;
        if visited > MAX_VAULT_ENTRY_COUNT {
            return Err(StoreError::ValueLimit(
                "vault entry enumeration limit exceeded".into(),
            ));
        }
        if item.file_type().is_symlink() {
            return Err(StoreError::Symlink(item.path().to_owned()));
        }
        let relative = item
            .path()
            .strip_prefix(root)
            .map_err(|_| StoreError::UnsafePath(item.path().display().to_string()))?;
        let fresh = relative.starts_with(ENTRIES_DIR);
        let logical_depth = item.depth() - usize::from(fresh);
        if logical_depth > MAX_VAULT_ENTRY_PATH_DEPTH {
            return Err(StoreError::ResourceLimit);
        }
        let path = relative.to_string_lossy();
        read_admission::add_path_bytes(&mut path_bytes, &path)?;
        if !item.file_type().is_file() || !relative.extension().is_some_and(|ext| ext == "age") {
            continue;
        }
        if !fresh
            && matches!(
                relative.file_name().and_then(|name| name.to_str()),
                Some(IDENTITY_FILE | MANIFEST_FILE)
            )
        {
            continue;
        }
        let logical = if fresh {
            relative.strip_prefix(ENTRIES_DIR).unwrap()
        } else {
            relative
        };
        result.push(Candidate {
            path: item.path().to_owned(),
            relative: relative.to_owned(),
            logical: logical
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/")
                .trim_end_matches(ENTRY_EXTENSION)
                .to_owned(),
            fresh,
        });
    }
    result.sort_by(|a, b| a.logical.cmp(&b.logical).then_with(|| a.path.cmp(&b.path)));
    Ok(result)
}

fn validate_entry_path(path: &str) -> Result<(), StoreError> {
    if path.trim().is_empty()
        || path.contains('\0')
        // Go rejects only runes below 0x20; DEL and C1 controls are accepted.
        || path.chars().any(|character| u32::from(character) < 0x20)
        || Path::new(path).is_absolute()
    {
        return Err(StoreError::InvalidEntryPath(path.to_owned()));
    }
    let normalized = path.replace('\\', "/");
    for component in normalized.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(StoreError::InvalidEntryPath(path.to_owned()));
        }
    }
    if normalized.split('/').count() > MAX_VAULT_ENTRY_PATH_DEPTH {
        return Err(StoreError::ResourceLimit);
    }
    if Path::new(path).components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(StoreError::InvalidEntryPath(path.to_owned()));
    }
    Ok(())
}

fn can_use_legacy_path(path: &str) -> bool {
    path != "identity" && path != ENTRIES_DIR && !path.starts_with("entries/")
}

fn set_private_permissions(_file: &fs::File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        _file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn atomic_create(target: &Path, bytes: &[u8], parent: &fs::File) -> Result<(), StoreError> {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = target
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| StoreError::Write {
            path: target.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "entry filename is not UTF-8"),
        })?;

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, fsync, linkat, openat, unlinkat};
        for _ in 0..32 {
            let temporary = format!(
                ".{name}.tmp-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let mut file = match openat(
                parent,
                temporary.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(file) => fs::File::from(file),
                Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(StoreError::Write {
                        path: target.to_path_buf(),
                        source: source.into(),
                    });
                }
            };
            let result = (|| {
                file.write_all(bytes).map_err(|source| StoreError::Write {
                    path: target.to_path_buf(),
                    source,
                })?;
                fsync(&file).map_err(|source| StoreError::Write {
                    path: target.to_path_buf(),
                    source: source.into(),
                })?;
                linkat(parent, temporary.as_str(), parent, name, AtFlags::empty()).map_err(
                    |source| {
                        if source.kind() == io::ErrorKind::AlreadyExists {
                            StoreError::Config(
                                "entry replacement is not part of the new-entry slice".into(),
                            )
                        } else {
                            StoreError::Write {
                                path: target.to_path_buf(),
                                source: source.into(),
                            }
                        }
                    },
                )?;
                fsync(parent).map_err(|source| StoreError::Write {
                    path: target.to_path_buf(),
                    source: source.into(),
                })?;
                Ok(())
            })();
            drop(file);
            let _ = unlinkat(parent, temporary.as_str(), AtFlags::empty());
            let cleanup = fsync(parent).map_err(|source| StoreError::Write {
                path: target.to_path_buf(),
                source: source.into(),
            });
            return result.and(cleanup.map(|_| ()));
        }
        Err(StoreError::Write {
            path: target.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a unique temporary entry path",
            ),
        })
    }

    #[cfg(not(unix))]
    {
        let _ = parent;
        // Windows publication remains explicitly unproven; retain the path-based
        // implementation and its old retry/error taxonomy until native tests exist.
        let parent_path = target.parent().ok_or_else(|| StoreError::Write {
            path: target.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "entry has no parent directory"),
        })?;
        for _ in 0..32 {
            let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temporary =
                parent_path.join(format!(".{name}.tmp-{}-{sequence}", std::process::id()));
            let mut file = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(file) => file,
                Err(source) if source.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(StoreError::Write {
                        path: target.to_path_buf(),
                        source,
                    });
                }
            };
            let result = (|| {
                set_private_permissions(&file).map_err(|source| StoreError::Write {
                    path: target.to_path_buf(),
                    source,
                })?;
                file.write_all(bytes).map_err(|source| StoreError::Write {
                    path: target.to_path_buf(),
                    source,
                })?;
                file.sync_all().map_err(|source| StoreError::Write {
                    path: target.to_path_buf(),
                    source,
                })?;
                drop(file);
                fs::hard_link(&temporary, target).map_err(|source| {
                    if source.kind() == io::ErrorKind::AlreadyExists {
                        StoreError::Config(
                            "entry replacement is not part of the new-entry slice".into(),
                        )
                    } else {
                        StoreError::Write {
                            path: target.to_path_buf(),
                            source,
                        }
                    }
                })
            })();
            let _ = fs::remove_file(&temporary);
            return result;
        }
        Err(StoreError::Write {
            path: target.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a unique temporary entry path",
            ),
        })
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RootIdentity {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
fn root_identity(path: &Path) -> Result<RootIdentity, StoreError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path).map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        return Err(StoreError::Symlink(path.to_path_buf()));
    }
    if !metadata.is_dir() {
        return Err(StoreError::RootNotDirectory(path.to_path_buf()));
    }
    Ok(RootIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

#[cfg(unix)]
fn reject_user_owned_root_symlink(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::symlink_metadata(path).map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() && metadata.uid() != 0 {
        return Err(StoreError::Symlink(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_trusted_root(requested: &Path) -> Result<PathBuf, StoreError> {
    use std::os::unix::fs::MetadataExt;

    let inspect = || -> Result<(), StoreError> {
        let absolute = if requested.is_absolute() {
            requested.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|source| StoreError::Read {
                    path: requested.to_path_buf(),
                    source,
                })?
                .join(requested)
        };
        let mut current = PathBuf::new();
        for component in absolute.components() {
            match component {
                Component::RootDir => current.push(component.as_os_str()),
                Component::Normal(part) => {
                    current.push(part);
                    let metadata =
                        fs::symlink_metadata(&current).map_err(|source| StoreError::Read {
                            path: current.clone(),
                            source,
                        })?;
                    if metadata.file_type().is_symlink() && metadata.uid() != 0 {
                        return Err(StoreError::Symlink(current.clone()));
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(StoreError::UnsafePath(requested.display().to_string()));
                }
            }
        }
        Ok(())
    };

    inspect()?;
    let root = requested
        .canonicalize()
        .map_err(|source| StoreError::Read {
            path: requested.to_path_buf(),
            source,
        })?;
    inspect()?;
    let verified = requested
        .canonicalize()
        .map_err(|source| StoreError::Read {
            path: requested.to_path_buf(),
            source,
        })?;
    if verified != root {
        return Err(StoreError::RootChanged(requested.to_path_buf()));
    }
    Ok(root)
}

#[cfg(unix)]
fn root_identity_from_file(file: &fs::File) -> Result<RootIdentity, StoreError> {
    use std::os::unix::fs::MetadataExt;
    file.metadata()
        .map(|metadata| RootIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
        .map_err(|source| StoreError::Read {
            path: PathBuf::from("<acquired vault root>"),
            source,
        })
}

fn ensure_directory(path: &Path) -> Result<fs::File, StoreError> {
    let file = open_directory_nofollow(path).map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(StoreError::RootNotDirectory(path.to_path_buf()));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn ensure_regular_file(path: &Path, required: bool) -> Result<bool, StoreError> {
    let file = match open_nofollow(path) {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound && !required => return Ok(false),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(StoreError::MissingFile(path.to_path_buf()));
        }
        Err(source) => {
            return Err(StoreError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let metadata = file.metadata().map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(StoreError::NotRegularFile(path.to_path_buf()));
    }
    Ok(true)
}

#[cfg(not(unix))]
fn regular_exists(path: &Path) -> Result<bool, StoreError> {
    ensure_regular_file(path, false)
}

fn reject_symlink(path: &Path) -> Result<(), StoreError> {
    // Kept as a cheap diagnostic for callers; all actual reads use the same
    // descriptor-based no-follow open below, so there is no check/use split.
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(StoreError::Symlink(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(source) => Err(StoreError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(not(unix))]
fn read_regular(path: &Path) -> Result<Vec<u8>, StoreError> {
    read_regular_with_metadata(path).map(|(bytes, _)| bytes)
}

#[cfg(not(unix))]
fn read_regular_limited(path: &Path, limit: u64) -> Result<Vec<u8>, StoreError> {
    let file = open_nofollow(path).map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    read_open_regular_with_metadata_limit(file, path, limit).map(|(bytes, _)| bytes)
}

#[cfg(not(unix))]
fn read_regular_with_metadata(path: &Path) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
    let file = open_nofollow(path).map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    read_open_regular_with_metadata(file, path)
}

fn read_open_regular_with_metadata(
    file: fs::File,
    path: &Path,
) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
    read_open_regular_with_metadata_limit(file, path, MAX_FILE_BYTES)
}

fn read_open_regular_with_metadata_limit(
    file: fs::File,
    path: &Path,
    limit: u64,
) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
    read_open_regular_with_metadata_budget(file, path, limit, None)
}

fn read_open_regular_with_metadata_budget(
    file: fs::File,
    path: &Path,
    limit: u64,
    batch: Option<&read_admission::Batch>,
) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
    let metadata = file.metadata().map_err(|source| StoreError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(StoreError::NotRegularFile(path.to_path_buf()));
    }
    let size = metadata.len();
    if size > limit {
        if let Some(batch) = batch {
            batch.fail();
            return Err(StoreError::ResourceLimit);
        }
        return Err(StoreError::Limit {
            path: path.to_path_buf(),
            limit,
        });
    }
    if let Some(batch) = batch {
        batch.consume(size as usize)?;
    }
    let read_limit = if batch.is_some() { size } else { limit };
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(read_limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| StoreError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > read_limit {
        if let Some(batch) = batch {
            batch.fail();
        }
        return Err(StoreError::Limit {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok((bytes, metadata))
}

#[cfg(unix)]
fn open_directory_nofollow(path: &Path) -> io::Result<fs::File> {
    open_nofollow_kind(path, true)
}

#[cfg(unix)]
fn open_nofollow_kind(path: &Path, final_directory: bool) -> io::Result<fs::File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    // One kernel lookup instead of an `openat` per component: intermediate
    // symlinks (e.g. macOS `/var` -> `/private/var`) resolve like the Go
    // oracle's plain `os.Open`, and NOFOLLOW guards only the final component,
    // exactly as before. A per-component walk also needed read access to
    // every ancestor, which the iOS sandbox refuses for the app container's
    // parents (`EPERM` on a physical iPhone), while path lookup only needs
    // search access. The path is rebuilt from its components so a trailing
    // `/` or `.` cannot make the kernel follow a final symlink.
    let mut clean = PathBuf::new();
    let mut has_name = false;
    for component in path.components() {
        match component {
            Component::RootDir => clean.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(name) => {
                clean.push(name);
                has_name = true;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsafe path"));
            }
        }
    }
    if !has_name {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    let flags = if final_directory {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW
    } else {
        OFlags::RDONLY | OFlags::NOFOLLOW
    };
    Ok(fs::File::from(openat(CWD, &clean, flags, Mode::empty())?))
}

#[cfg(not(unix))]
fn open_nofollow(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().read(true).open(path)
}

#[cfg(not(unix))]
fn open_directory_nofollow(path: &Path) -> io::Result<fs::File> {
    open_nofollow(path)
}

#[cfg(unix)]
fn mode_bits(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_bits(_metadata: &fs::Metadata) -> u32 {
    0
}

/// Returns the lowercase hexadecimal SHA-256 digest used by manifest entries.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Supported semantic secret types from the Go entry model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretType {
    ApiKey,
    BearerToken,
    BasicAuth,
    SshKey,
    Password,
    Certificate,
    DatabaseUrl,
    TotpSeed,
    Payment,
    Custom,
}

impl SecretType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::BearerToken => "bearer_token",
            Self::BasicAuth => "basic_auth",
            Self::SshKey => "ssh_key",
            Self::Password => "password",
            Self::Certificate => "certificate",
            Self::DatabaseUrl => "database_url",
            Self::TotpSeed => "totp_seed",
            Self::Payment => "payment",
            Self::Custom => "custom",
        }
    }

    /// Parses a stored type name (the inverse of [`SecretType::as_str`]).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "api_key" => Self::ApiKey,
            "bearer_token" => Self::BearerToken,
            "basic_auth" => Self::BasicAuth,
            "ssh_key" => Self::SshKey,
            "password" => Self::Password,
            "certificate" => Self::Certificate,
            "database_url" => Self::DatabaseUrl,
            "totp_seed" => Self::TotpSeed,
            "payment" => Self::Payment,
            "custom" => Self::Custom,
            _ => return None,
        })
    }

    /// Go's `UsageHintForType`: the agent-facing hint stored with the type.
    #[must_use]
    pub const fn usage_hint(self) -> &'static str {
        match self {
            Self::ApiKey => {
                "Set as header or query parameter depending on API documentation. Common: X-API-Key: <key> or ?api_key=<key>"
            }
            Self::BearerToken => "Set Header Authorization: Bearer <token>",
            Self::BasicAuth => {
                "Encode as base64(user:pass) and set Header Authorization: Basic <encoded>"
            }
            Self::SshKey => {
                "Write to temporary file with chmod 600 before use. Use with ssh -i <keyfile>"
            }
            Self::Password => {
                "Use for authentication. Consider using a password manager or secret injection."
            }
            Self::Certificate => "Use with TLS/SSL configuration. May require private key pairing.",
            Self::DatabaseUrl => "Use as connection string. Ensure credentials are not logged.",
            Self::TotpSeed => {
                "Use with TOTP generator. Never share the seed - only share generated codes."
            }
            Self::Payment => {
                "Payment card or bank account details. Sensitive fields (card_number, cvc, iban) are redacted by default."
            }
            Self::Custom => "Follow the specific integration instructions for this secret.",
        }
    }
}

fn ascii_alnum(value: &str) -> bool {
    value
        .chars()
        .all(|character| character.is_ascii_alphanumeric())
}

#[must_use]
pub fn detect_secret_type(value: &str) -> SecretType {
    let value = value.trim();
    if value.is_empty() {
        return SecretType::Password;
    }
    let upper = value.to_ascii_uppercase();
    if [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
    {
        return SecretType::SshKey;
    }
    if upper.starts_with("-----BEGIN CERTIFICATE-----") {
        return SecretType::Certificate;
    }
    if [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "sqlite://",
        "mariadb://",
    ]
    .iter()
    .any(|prefix| value.starts_with(prefix))
    {
        return SecretType::DatabaseUrl;
    }
    let github = ["ghp_", "gho_", "ghs_", "ghr_"].iter().any(|prefix| {
        value
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.len() == 36 && ascii_alnum(suffix))
    }) || value
        .strip_prefix("github_pat_")
        .and_then(|suffix| suffix.split_once('_'))
        .is_some_and(|(first, second)| {
            first.len() == 22 && second.len() == 59 && ascii_alnum(first) && ascii_alnum(second)
        });
    if github {
        return SecretType::BearerToken;
    }
    if value.starts_with("AKIA")
        && value.len() == 20
        && value[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return SecretType::ApiKey;
    }
    if value.len() >= 16
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && value.chars().all(|c| !matches!(c, '0' | '1' | '8' | '9'))
    {
        return SecretType::TotpSeed;
    }
    let jwt_parts: Vec<_> = value.split('.').collect();
    if jwt_parts.len() == 3
        && jwt_parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    {
        return SecretType::BearerToken;
    }
    let basic_parts: Vec<_> = value.split(':').collect();
    if basic_parts.len() == 2 && basic_parts.iter().all(|part| !part.is_empty()) {
        return SecretType::BasicAuth;
    }
    if value.len() >= 32
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return SecretType::ApiKey;
    }
    SecretType::Password
}

#[must_use]
pub fn detect_type_from_path(path: &str) -> Option<SecretType> {
    for part in path.to_ascii_lowercase().split('/') {
        if matches!(part, "api-key" | "apikey") {
            return Some(SecretType::ApiKey);
        }
        for segment in part.split('-') {
            let kind = match segment {
                "apikey" => Some(SecretType::ApiKey),
                "token" => Some(SecretType::BearerToken),
                "ssh" => Some(SecretType::SshKey),
                "seed" | "mnemonic" => Some(SecretType::TotpSeed),
                "database" | "db" => Some(SecretType::DatabaseUrl),
                "password" | "pass" => Some(SecretType::Password),
                _ => None,
            };
            if kind.is_some() {
                return kind;
            }
        }
    }
    None
}

#[must_use]
pub fn detect_type_from_field_name(field: &str) -> Option<SecretType> {
    Some(match field.trim().to_ascii_lowercase().as_str() {
        "api_key" | "apikey" => SecretType::ApiKey,
        "token" | "access_token" | "bearer_token" => SecretType::BearerToken,
        "seed_phrase" | "mnemonic" => SecretType::TotpSeed,
        "private_key" | "ssh_key" => SecretType::SshKey,
        "database_url" | "connection_string" => SecretType::DatabaseUrl,
        "cert_pem" | "certificate" => SecretType::Certificate,
        _ => return None,
    })
}

/// Infers a type using the Go precedence: explicit, value, path, field, password.
#[must_use]
pub fn infer_secret_type(
    path: &str,
    field: &str,
    value: &str,
    explicit: Option<&str>,
) -> SecretType {
    if let Some(explicit) = explicit.filter(|value| !value.is_empty()) {
        return parse_secret_type(explicit);
    }
    let detected = detect_secret_type(value);
    if detected != SecretType::Password {
        return detected;
    }
    if let Some(detected) = detect_type_from_path(path) {
        return detected;
    }
    detect_type_from_field_name(field).unwrap_or(SecretType::Password)
}

fn parse_secret_type(value: &str) -> SecretType {
    match value.to_ascii_lowercase().as_str() {
        "api_key" => SecretType::ApiKey,
        "bearer_token" => SecretType::BearerToken,
        "basic_auth" => SecretType::BasicAuth,
        "ssh_key" => SecretType::SshKey,
        "password" => SecretType::Password,
        "certificate" => SecretType::Certificate,
        "database_url" => SecretType::DatabaseUrl,
        "totp_seed" => SecretType::TotpSeed,
        "payment" => SecretType::Payment,
        "custom" => SecretType::Custom,
        _ => SecretType::Custom,
    }
}

/// Integrity metadata for one encrypted entry in `manifest.age`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub sha256: String,
    pub size: i64,
    pub mtime: String,
}

/// The encrypted manifest format used by the Go vault.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: i64,
    pub generation: i64,
    pub created: String,
    pub updated: String,
    #[serde(deserialize_with = "deserialize_manifest_entries")]
    pub entries: BTreeMap<String, ManifestEntry>,
}

fn deserialize_manifest_entries<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, ManifestEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{Error, MapAccess, Visitor};

    struct EntriesVisitor;

    impl<'de> Visitor<'de> for EntriesVisitor {
        type Value = BTreeMap<String, ManifestEntry>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a bounded manifest entry map")
        }

        fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut entries = BTreeMap::new();
            let mut count = 0;
            let mut path_bytes = 0;
            while let Some(key) = map.next_key::<String>()? {
                read_admission::add_path_bytes(&mut path_bytes, &key).map_err(M::Error::custom)?;
                count += 1;
                if count > MAX_VAULT_ENTRY_COUNT {
                    return Err(M::Error::custom("manifest entry count exceeds limit"));
                }
                entries.insert(key, map.next_value()?);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(EntriesVisitor)
}

/// The four independent outcomes of manifest verification.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestVerifyResult {
    pub missing: Vec<String>,
    pub tampered: Vec<String>,
    pub unknown: Vec<String>,
    pub ok: usize,
}

impl Store {
    /// Moves legacy top-level `.age` entries into `entries/` without changing
    /// their ciphertext. Existing fresh files win; a marker makes the operation
    /// idempotent. No plaintext is ever loaded during migration.
    pub fn migrate_legacy(&self) -> Result<(), StoreError> {
        let marker = self.root.join(".symvault-migrated");
        if self.regular_exists_path(&marker)? {
            return Ok(());
        }
        #[cfg(unix)]
        if resolve_trusted_root(&self.requested_root)? != self.root {
            return Err(StoreError::RootChanged(self.requested_root.clone()));
        }

        let entries = self.entry_candidates()?;
        // Moving legacy entry files into `entries/` rewrites the vault layout
        // even when it is triggered by a read command, so it is a mutation for
        // the D1 gate: a vault without a Rust marker is backed up first.
        // Creating the empty migration marker alone is not.
        if entries.iter().any(|candidate| !candidate.fresh) {
            self.data_safety_gate()?;
        }
        let fresh_root = self.root.join(ENTRIES_DIR);
        #[cfg(unix)]
        rooted::directory(&self.root_cap, Path::new(ENTRIES_DIR), &fresh_root, true)?;
        #[cfg(not(unix))]
        ensure_directory_recursive(&fresh_root)?;
        for candidate in entries {
            if candidate.fresh {
                continue;
            }
            let destination_relative = PathBuf::from(ENTRIES_DIR)
                .join(format!("{}{}", candidate.logical, ENTRY_EXTENSION));
            let destination = self.root.join(&destination_relative);
            if self.regular_exists_path(&destination)? {
                continue;
            }
            #[cfg(unix)]
            {
                if !rooted::regular_exists_at(&self.root_cap, &candidate.relative, &candidate.path)?
                {
                    continue;
                }
                rooted::rename(
                    &self.root_cap,
                    &candidate.relative,
                    &destination_relative,
                    &destination,
                )?;
            }
            #[cfg(not(unix))]
            {
                reject_symlink(&candidate.path)?;
                let parent = destination
                    .parent()
                    .ok_or_else(|| StoreError::UnsafePath(candidate.logical.clone()))?;
                ensure_directory_recursive(parent)?;
                fs::rename(&candidate.path, &destination).map_err(|source| StoreError::Write {
                    path: destination.clone(),
                    source,
                })?;
            }
        }
        if !self.regular_exists_path(&marker)? {
            publication::replace(&marker, &[], &self.root_cap)?;
        }
        Ok(())
    }

    /// Replaces or creates an entry using a same-directory temporary file and
    /// rename. The old ciphertext remains intact if encryption or writing fails.
    pub fn write_entry(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        // Preserve the historical writer contract: write_entry did not stamp
        // wall-clock metadata. Callers that need Go-compatible stamping use
        // write_entry_at with an explicit clock.
        self.write_entry_at(path, entry, identity, "0001-01-01T00:00:00Z", false, None)
    }

    /// Writes an entry after applying metadata with an explicit clock seam.
    ///
    /// The publication runs inside [`Store::with_write_lock`], so it is
    /// serialized with every other entry writer, including the compare-and-set
    /// writer of `access set`/`create` (design §6.7). A caller that already
    /// holds the lock takes [`Self::write_entry_at_locked`] instead: an `flock`
    /// belongs to the open file description, so a nested acquisition would block
    /// on our own lock.
    pub fn write_entry_at(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
        now: &str,
        pseudonymize: bool,
        pending: Option<&WriteRecord>,
    ) -> Result<(), StoreError> {
        self.with_write_lock(|store| {
            store.write_entry_at_locked(path, entry, identity, now, pseudonymize, pending)
        })
    }

    /// [`Self::write_entry_at`] for a caller that already holds
    /// [`Store::with_write_lock`].
    pub fn write_entry_at_locked(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
        now: &str,
        pseudonymize: bool,
        pending: Option<&WriteRecord>,
    ) -> Result<(), StoreError> {
        validate_entry_path(path)?;
        let stored = metadata::prepare_entry(
            entry,
            now,
            path,
            pseudonymize || self.config.pseudonymize_paths,
            pending,
        )
        .map_err(|detail| StoreError::Entry {
            path: path.to_owned(),
            detail,
        })?;
        let mut stored = stored;
        stored.classification = infer_classification(&stored);
        // Keep the single-recipient entry seam distinct from Go's
        // WriteEntryWithRecipients. Manifests use all configured recipients.
        let recipient = parse_recipient(&recipient_string(identity))
            .map_err(|error| StoreError::Decryption(error.to_string()))?;
        self.publish_prepared_entry(path, &stored, identity, &[recipient], false)
    }

    /// Applies Go metadata preparation and encrypts for every configured
    /// recipient, corresponding to `WriteEntryWithRecipients` with a clock seam.
    ///
    /// The publication and the manifest record run inside
    /// [`Store::with_write_lock`]: every entry mutation of this store is
    /// serialized on the vault lock, so a writer that reads, edits and publishes
    /// cannot be interleaved with the compare-and-set of `access set`/`create`
    /// (design §6.7, review I3).
    pub fn write_entry_with_recipients_at(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
        now: &str,
        pending: Option<&WriteRecord>,
    ) -> Result<(), StoreError> {
        self.with_write_lock(|store| {
            store.write_entry_with_recipients_inner(path, entry, identity, now, pending, false)
        })
    }

    /// [`Self::write_entry_with_recipients_at`] for a caller that already holds
    /// [`Store::with_write_lock`].
    ///
    /// The manifest record is updated through the **unlocked** path. Taking the
    /// vault write lock a second time from inside the same process cannot
    /// succeed — an `flock` belongs to the open file description, so the second
    /// open blocks on our own lock — and the previous shape therefore waited out
    /// the 30-second lock deadline, discarded the manifest error and left the
    /// entry's manifest record stale. `access set`/`access create` write inside
    /// `with_write_lock` (design §6.7), so this entry point exists.
    pub fn write_entry_with_recipients_locked(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
        now: &str,
        pending: Option<&WriteRecord>,
    ) -> Result<(), StoreError> {
        self.write_entry_with_recipients_inner(path, entry, identity, now, pending, false)
    }

    fn write_entry_with_recipients_inner(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
        now: &str,
        pending: Option<&WriteRecord>,
        lock_manifest: bool,
    ) -> Result<(), StoreError> {
        validate_entry_path(path)?;
        let recipients = self.encryption_recipients(identity)?;
        let stored =
            metadata::prepare_entry(entry, now, path, self.config.pseudonymize_paths, pending)
                .map_err(|detail| StoreError::Entry {
                    path: path.to_owned(),
                    detail,
                })?;
        self.publish_prepared_entry(path, &stored, identity, &recipients, lock_manifest)
    }

    fn publish_prepared_entry(
        &self,
        path: &str,
        entry: &Entry,
        identity: &Identity,
        recipients: &[symvault_crypto::Recipient],
        lock_manifest: bool,
    ) -> Result<(), StoreError> {
        let encrypted = encode_prepared_entry(path, entry, recipients)?;
        let target = self.configured_entry_path(path, identity)?;
        self.data_safety_gate()?;
        let parent_cap = self.entry_parent_cap(&target)?;
        publication::replace_entry(&target, &encrypted, &parent_cap)?;
        // Go publishes the primary entry first and intentionally discards
        // queued manifest failures from this high-level mutation. A caller that
        // already holds the write lock must not take it again.
        let _ = if lock_manifest {
            self.update_manifest_entry(path, &encrypted, identity)
        } else {
            self.update_manifest_entry_unlocked(path, &encrypted, identity)
        };
        Ok(())
    }

    /// Deletes a fresh entry. Missing entries are reported as `EntryNotFound`;
    /// symlinks and non-regular targets are never followed.
    ///
    /// The unlink and the manifest record run inside
    /// [`Store::with_write_lock`], like every other entry mutation.
    pub fn delete_entry(&self, path: &str) -> Result<(), StoreError> {
        self.with_write_lock(|store| store.delete_entry_at(path, None))
    }

    /// Deletes the configured entry path, including pseudonymized layouts.
    /// Manifest bookkeeping is best-effort after the primary unlink, matching
    /// the high-level Go mutation contract. Runs under [`Store::with_write_lock`].
    pub fn delete_entry_with_identity(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        self.with_write_lock(|store| store.delete_entry_at(path, Some(identity)))
    }

    /// [`Self::delete_entry_with_identity`] for a caller that already holds
    /// [`Store::with_write_lock`] (review fix-2 N4: a promotion deletes the
    /// quarantine entry in the same transaction that wrote the destination).
    ///
    /// # Errors
    /// See [`Self::delete_entry_at`].
    pub fn delete_entry_with_identity_locked(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        self.delete_entry_at(path, Some(identity))
    }

    /// Reports whether the configured identity-derived entry exists.
    pub fn entry_exists(&self, path: &str, identity: &Identity) -> Result<bool, StoreError> {
        let target = self.configured_entry_path(path, identity)?;
        #[cfg(unix)]
        {
            let relative = target
                .strip_prefix(&self.root)
                .map_err(|_| StoreError::UnsafePath(target.display().to_string()))?;
            let parent = rooted::directory(
                &self.root_cap,
                relative.parent().unwrap_or(Path::new("")),
                &target,
                false,
            );
            match parent {
                Ok(parent) => rooted::regular_exists(&parent, &target),
                Err(StoreError::Read { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        }
        #[cfg(not(unix))]
        {
            regular_exists(&target)
        }
    }

    fn delete_entry_at(&self, path: &str, identity: Option<&Identity>) -> Result<(), StoreError> {
        validate_entry_path(path)?;
        self.data_safety_gate()?;
        let configured = identity.map(|identity| self.configured_entry_path(path, identity));
        #[cfg(unix)]
        {
            let fresh_path = match configured {
                Some(path) => path?,
                None => self
                    .root
                    .join(ENTRIES_DIR)
                    .join(format!("{path}{ENTRY_EXTENSION}")),
            };
            let fresh = fresh_path
                .strip_prefix(&self.root)
                .map_err(|_| StoreError::UnsafePath(fresh_path.display().to_string()))?;
            if rooted::remove(&self.root_cap, fresh, &self.root.join(fresh))? {
                if let Some(identity) = identity {
                    let _ = self.remove_manifest_entry_unlocked(path, identity);
                }
                return Ok(());
            }
            if can_use_legacy_path(path) {
                let legacy = PathBuf::from(format!("{path}{ENTRY_EXTENSION}"));
                if rooted::remove(&self.root_cap, &legacy, &self.root.join(&legacy))? {
                    if let Some(identity) = identity {
                        let _ = self.remove_manifest_entry_unlocked(path, identity);
                    }
                    return Ok(());
                }
            }
            Err(StoreError::EntryNotFound(path.to_owned()))
        }
        #[cfg(not(unix))]
        {
            let fresh = match configured {
                Some(path) => path?,
                None => self.fresh_entry_path(path)?,
            };
            let target = if regular_exists(&fresh)? {
                fresh
            } else if can_use_legacy_path(path) {
                let legacy = self.root.join(format!("{path}{ENTRY_EXTENSION}"));
                if regular_exists(&legacy)? {
                    legacy
                } else {
                    return Err(StoreError::EntryNotFound(path.to_owned()));
                }
            } else {
                return Err(StoreError::EntryNotFound(path.to_owned()));
            };
            fs::remove_file(&target).map_err(|source| StoreError::Write {
                path: target,
                source,
            })?;
            if let Some(identity) = identity {
                let _ = self.remove_manifest_entry_unlocked(path, identity);
            }
            Ok(())
        }
    }

    fn fresh_entry_path(&self, path: &str) -> Result<PathBuf, StoreError> {
        validate_entry_path(path)?;
        Ok(self
            .root
            .join(ENTRIES_DIR)
            .join(format!("{path}{ENTRY_EXTENSION}")))
    }

    /// Resolves a validated logical path to the configured ciphertext location.
    pub fn configured_entry_path(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<PathBuf, StoreError> {
        validate_entry_path(path)?;
        if self.config.pseudonymize_paths {
            let name = symvault_crypto::pseudonymize_path(identity, path);
            Ok(self
                .root
                .join(ENTRIES_DIR)
                .join(&name[..2])
                .join(format!("{name}{ENTRY_EXTENSION}")))
        } else {
            self.fresh_entry_path(path)
        }
    }

    fn encryption_recipients(
        &self,
        identity: &Identity,
    ) -> Result<Vec<symvault_crypto::Recipient>, StoreError> {
        let mut values = self.recipients()?;
        values.insert(0, recipient_string(identity));
        let mut seen = BTreeSet::new();
        values
            .into_iter()
            .filter(|value| seen.insert(value.clone()))
            .map(|value| {
                parse_recipient(&value).map_err(|error| StoreError::Config(error.to_string()))
            })
            .collect()
    }

    /// Loads and decrypts the manifest. A missing manifest is distinguished
    /// from malformed or unauthentic ciphertext.
    #[allow(
        clippy::disallowed_methods,
        reason = "storage owner decrypts the structural manifest, not entry values"
    )]
    pub fn load_manifest(&self, identity: &Identity) -> Result<Manifest, StoreError> {
        let _lease = read_admission::acquire()?;
        let mut raw = self.read_root_file(MANIFEST_FILE)?;
        let mut plaintext =
            symvault_crypto::decrypt_bounded(&raw, identity, MAX_ENTRY_PLAINTEXT_BYTES_V1)
                .map_err(|error| {
                    if error.class() == symvault_crypto::FailureClass::SizeLimit {
                        StoreError::ResourceLimit
                    } else {
                        StoreError::Decryption(error.to_string())
                    }
                })?;
        raw.zeroize();
        let result = serde_json::from_slice::<Manifest>(&plaintext)
            .map_err(|error| StoreError::Config(error.to_string()));
        plaintext.zeroize();
        let mut manifest: Manifest = result?;
        if manifest.entries.is_empty() {
            manifest.entries = BTreeMap::new();
        }
        Ok(manifest)
    }

    /// Verifies manifest entries and reports missing, tampered, and unknown
    /// files separately, matching the Go diagnostic shape.
    pub fn verify_manifest(&self, identity: &Identity) -> Result<ManifestVerifyResult, StoreError> {
        let manifest = self.load_manifest(identity)?;
        let mut result = ManifestVerifyResult::default();
        let batch = read_admission::Batch::default();
        let mut expected = BTreeSet::new();
        for (logical, metadata) in &manifest.entries {
            let target = self.configured_entry_path(logical, identity)?;
            let target_relative = self.relative_path(&target)?;
            expected.insert(
                target_relative
                    .strip_prefix(ENTRIES_DIR)
                    .unwrap_or(&target_relative)
                    .to_string_lossy()
                    .into_owned(),
            );
            match self.hash_file(
                &target_relative,
                MAX_ENTRY_CIPHERTEXT_BYTES_V1,
                Some(&batch),
            ) {
                Ok((digest, _, _)) => {
                    if digest == metadata.sha256 {
                        result.ok += 1;
                    } else {
                        result.tampered.push(logical.clone());
                    }
                }
                Err(StoreError::Read { source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    result.missing.push(logical.clone());
                }
                Err(error) => return Err(error),
            }
        }
        for candidate in self.entry_candidates()? {
            if !candidate.fresh {
                continue;
            }
            let storage = candidate
                .relative
                .strip_prefix(ENTRIES_DIR)
                .unwrap_or(&candidate.relative)
                .to_string_lossy()
                .into_owned();
            if !expected.contains(&storage) {
                result.unknown.push(storage);
            }
        }
        result.missing.sort();
        result.tampered.sort();
        result.unknown.sort();
        Ok(result)
    }

    /// Rebuilds the manifest from regular fresh-layout entry files. This is
    /// unlocked local maintenance: pseudonymized filenames require reading
    /// their embedded logical names. MCP search must never invoke it.
    pub fn rebuild_manifest(&self, identity: &Identity) -> Result<Manifest, StoreError> {
        self.with_write_lock(|store| store.rebuild_manifest_locked(identity))
    }

    /// The plain-layout manifest consistency block of Go's `Vault.Open`: a missing
    /// `manifest.age`, one older than the configured generation counter, or one
    /// that does not list every `.age` file under `entries/` (typically after
    /// a git pull or rsync) is rebuilt from the entries on disk. Every failure
    /// is ignored, as in Go (`_ = RebuildManifest(...)`).
    pub fn reconcile_manifest_on_open(&self, identity: &Identity) {
        // Only explicit maintenance may recover logical names from entry
        // plaintext. A missing or incomplete opaque catalog stays unavailable.
        if self.config.pseudonymize_paths {
            return;
        }
        let rebuild = || {
            let _ = self.with_write_lock(|store| {
                store.rebuild_manifest_with_budget(
                    identity,
                    &read_admission::Batch::default(),
                    false,
                )
            });
        };
        let missing = matches!(
            fs::metadata(self.root.join(MANIFEST_FILE)),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        );
        if missing {
            rebuild();
            return;
        }
        let generation = self.config.manifest_generation;
        let Ok(manifest) = self.load_manifest(identity) else {
            // `DetectOutOfBandEntries` needs the manifest too; with a
            // configured generation a failed load is not examined further.
            return;
        };
        if generation > 0 && manifest.generation < i64::try_from(generation).unwrap_or(i64::MAX) {
            rebuild();
            return;
        }
        if self.has_out_of_band_entries(&manifest, identity) == Some(true) {
            rebuild();
        }
    }

    /// `DetectOutOfBandEntries`: whether an entry file is absent from `manifest`
    /// (`None` when the listing fails).
    fn has_out_of_band_entries(&self, manifest: &Manifest, identity: &Identity) -> Option<bool> {
        let mut expected = BTreeSet::new();
        for logical in manifest.entries.keys() {
            let target = self.configured_entry_path(logical, identity).ok()?;
            expected.insert(self.relative_path(&target).ok()?);
        }
        let candidates = self.entry_candidates().ok()?;
        Some(
            candidates
                .iter()
                .any(|candidate| candidate.fresh && !expected.contains(&candidate.relative)),
        )
    }

    /// Explicit maintenance rebuild under `with_write_lock`. May decrypt entries.
    pub fn rebuild_manifest_locked(&self, identity: &Identity) -> Result<Manifest, StoreError> {
        self.rebuild_manifest_with_budget(
            identity,
            &read_admission::Batch::default(),
            self.config.pseudonymize_paths,
        )
    }

    fn rebuild_manifest_with_budget(
        &self,
        identity: &Identity,
        batch: &read_admission::Batch,
        recover_names: bool,
    ) -> Result<Manifest, StoreError> {
        let mut manifest = Manifest {
            version: 1,
            // Go's writeManifest increments a newly rebuilt manifest before
            // publishing it, so the first persisted generation is one.
            generation: 1,
            created: utc_now_string(&self.root)?,
            updated: go_zero_time(),
            entries: BTreeMap::new(),
        };
        for candidate in self.entry_candidates()? {
            if !candidate.fresh {
                continue;
            }
            let (logical, digest, size, metadata) = if recover_names {
                let _lease = read_admission::acquire()?;
                let (mut raw, metadata) = self.read_candidate_file(&candidate, Some(batch))?;
                let digest = sha256_hex(&raw);
                let size = raw.len() as u64;
                // Hash and decode the very same snapshot. A valid encrypted
                // entry placed at someone else's HMAC must not seed a catalog.
                let Entry { path, .. } =
                    Self::decode_candidate(&candidate, identity, Some(batch), &mut raw)?;
                if self.configured_entry_path(&path, identity)? != candidate.path {
                    return Err(StoreError::Config(
                        "pseudonymized entry does not match its logical name".into(),
                    ));
                }
                (path, digest, size, metadata)
            } else {
                let (digest, size, metadata) = self.hash_file(
                    &candidate.relative,
                    MAX_ENTRY_CIPHERTEXT_BYTES_V1,
                    Some(batch),
                )?;
                (candidate.logical, digest, size, metadata)
            };
            manifest.entries.insert(
                logical,
                ManifestEntry {
                    sha256: digest,
                    size: size as i64,
                    mtime: system_time_string(
                        &candidate.path,
                        metadata.modified().map_err(|source| StoreError::Read {
                            path: candidate.path.clone(),
                            source,
                        })?,
                    )?,
                },
            );
        }
        self.write_manifest(&manifest, identity)
    }

    /// Updates one manifest record after a successful entry write.
    /// Like Go's UpdateManifestEntry, this treats `path` as a verbatim map key;
    /// entry filesystem operations validate their paths separately.
    pub fn update_manifest_entry(
        &self,
        path: &str,
        ciphertext: &[u8],
        identity: &Identity,
    ) -> Result<(), StoreError> {
        self.with_write_lock(|store| {
            store.update_manifest_entry_unlocked(path, ciphertext, identity)
        })
    }

    fn update_manifest_entry_unlocked(
        &self,
        path: &str,
        ciphertext: &[u8],
        identity: &Identity,
    ) -> Result<(), StoreError> {
        let mut manifest = match self.load_manifest(identity) {
            Ok(value) => value,
            Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Manifest {
                    version: 1,
                    generation: 0,
                    created: utc_now_string(&self.root)?,
                    updated: go_zero_time(),
                    entries: BTreeMap::new(),
                }
            }
            Err(error) => return Err(error),
        };
        manifest.entries.insert(
            path.to_owned(),
            ManifestEntry {
                sha256: sha256_hex(ciphertext),
                size: ciphertext.len() as i64,
                mtime: utc_now_string(&self.root)?,
            },
        );
        manifest.generation = manifest.generation.wrapping_add(1);
        self.write_manifest(&manifest, identity).map(|_| ())
    }

    /// Removes one manifest record. Missing manifests are a no-op.
    /// The key is used verbatim, including empty or non-filesystem strings.
    pub fn remove_manifest_entry(&self, path: &str, identity: &Identity) -> Result<(), StoreError> {
        self.with_write_lock(|store| store.remove_manifest_entry_unlocked(path, identity))
    }

    fn remove_manifest_entry_unlocked(
        &self,
        path: &str,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        let mut manifest = match self.load_manifest(identity) {
            Ok(value) => value,
            Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        manifest.entries.remove(path);
        manifest.generation = manifest.generation.wrapping_add(1);
        self.write_manifest(&manifest, identity).map(|_| ())
    }

    fn write_manifest(
        &self,
        manifest: &Manifest,
        identity: &Identity,
    ) -> Result<Manifest, StoreError> {
        let (manifest, ciphertext) = self.prepare_manifest(manifest, identity)?;
        publication::replace(&self.root.join(MANIFEST_FILE), &ciphertext, &self.root_cap)?;
        Ok(manifest)
    }

    fn prepare_manifest(
        &self,
        manifest: &Manifest,
        identity: &Identity,
    ) -> Result<(Manifest, Vec<u8>), StoreError> {
        if manifest.entries.len() > MAX_VAULT_ENTRY_COUNT {
            return Err(StoreError::Config(
                "manifest entry count exceeds limit".into(),
            ));
        }
        let mut manifest = manifest.clone();
        if manifest.version == 0 {
            manifest.version = 1;
        }
        manifest.updated = utc_now_string(&self.root)?;
        let recipients = self.encryption_recipients(identity)?;
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&manifest).map_err(|error| StoreError::Config(error.to_string()))?,
        );
        let ciphertext = encrypt(&plaintext, &recipients)
            .map_err(|error| StoreError::Decryption(error.to_string()))?;
        if ciphertext.len() as u64 > MAX_FILE_BYTES {
            return Err(StoreError::Limit {
                path: self.root.join(MANIFEST_FILE),
                limit: MAX_FILE_BYTES,
            });
        }
        Ok((manifest, ciphertext))
    }
}

fn encode_prepared_entry(
    path: &str,
    entry: &Entry,
    recipients: &[symvault_crypto::Recipient],
) -> Result<Vec<u8>, StoreError> {
    validate_entry_values(entry)?;
    let plaintext =
        Zeroizing::new(
            serde_json::to_vec(entry).map_err(|error| StoreError::Entry {
                path: path.to_owned(),
                detail: error.to_string(),
            })?,
        );
    entry_budget::validate(&plaintext, path)?;
    let encrypted = encrypt(&plaintext, recipients)
        .map_err(|error| StoreError::Decryption(error.to_string()))?;
    if encrypted.len() as u64 > MAX_ENTRY_CIPHERTEXT_BYTES_V1 {
        return Err(StoreError::ResourceLimit);
    }
    Ok(encrypted)
}

#[cfg(any(not(unix), test))]
fn ensure_directory_recursive(path: &Path) -> Result<fs::File, StoreError> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, fsync, mkdirat, openat};
        use std::os::fd::AsFd;
        let mut dir = if path.is_absolute() {
            openat(
                CWD,
                "/",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
        } else {
            openat(
                CWD,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
        }
        .map_err(|source| StoreError::Write {
            path: path.to_path_buf(),
            source: source.into(),
        })?;
        for component in path.components() {
            let name = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(StoreError::UnsafePath(path.display().to_string()));
                }
            };
            match openat(
                &dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            ) {
                Ok(next) => dir = next,
                Err(source) if source.kind() == io::ErrorKind::NotFound => {
                    let created = match mkdirat(&dir, name, Mode::from_raw_mode(0o700)) {
                        Ok(()) => true,
                        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => false,
                        Err(source) => {
                            return Err(StoreError::Write {
                                path: path.to_path_buf(),
                                source: source.into(),
                            });
                        }
                    };
                    if created {
                        // Persist the new directory entry before descending;
                        // the retained parent capability is the publication root.
                        fsync(&dir).map_err(|source| StoreError::Write {
                            path: path.to_path_buf(),
                            source: source.into(),
                        })?;
                    }
                    // Another creator may have won mkdirat; either way reopen
                    // the component relative to the retained parent capability.
                    dir = openat(
                        &dir,
                        name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                        Mode::empty(),
                    )
                    .map_err(|source| StoreError::Write {
                        path: path.to_path_buf(),
                        source: source.into(),
                    })?;
                }
                Err(source) => {
                    return Err(StoreError::Write {
                        path: path.to_path_buf(),
                        source: source.into(),
                    });
                }
            }
        }
        let _ = dir.as_fd();
        Ok(fs::File::from(dir))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).map_err(|source| StoreError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        ensure_directory(path)
    }
}

/// An encrypted, persistent search index. Only encrypted bytes are retained on
/// disk; plaintext is held transiently while a query is executed.
#[derive(Debug, Default)]
pub struct SearchIndex {
    salt: Vec<u8>,
    ciphertext: Vec<u8>,
    doc: Option<IndexDocument>,
    root: PathBuf,
    // Retain the directory handle on every platform; invalidation uses it on Unix.
    _root_cap: Option<std::sync::Arc<fs::File>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EmptyIndexValue {}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct IndexDocument {
    #[serde(rename = "v", default, deserialize_with = "deserialize_null_generic")]
    values: BTreeMap<String, Vec<String>>,
    #[serde(
        rename = "ti",
        default,
        deserialize_with = "deserialize_null_generic",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    token_index: BTreeMap<String, BTreeMap<String, EmptyIndexValue>>,
    #[serde(
        rename = "pt",
        default,
        deserialize_with = "deserialize_null_generic",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    path_tokens: BTreeMap<String, Vec<String>>,
    #[serde(
        rename = "hi",
        default,
        deserialize_with = "deserialize_null_generic",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    host_index: BTreeMap<String, BTreeMap<String, EmptyIndexValue>>,
    #[serde(
        rename = "ph",
        default,
        deserialize_with = "deserialize_null_generic",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    path_hosts: BTreeMap<String, Vec<String>>,
    #[serde(
        rename = "c",
        default,
        deserialize_with = "deserialize_null_generic",
        skip_serializing_if = "is_zero"
    )]
    entry_count: usize,
    #[serde(
        rename = "p",
        default,
        deserialize_with = "deserialize_null_generic",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    paths: BTreeMap<String, EmptyIndexValue>,
    #[serde(
        rename = "s",
        default,
        deserialize_with = "deserialize_index_salt",
        serialize_with = "serialize_index_salt",
        skip_serializing_if = "Vec::is_empty"
    )]
    salt: Vec<u8>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn deserialize_null_generic<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_index_salt<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let encoded = Option::<String>::deserialize(deserializer)?;
    encoded
        .map(|value| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(value)
                .map_err(serde::de::Error::custom)
        })
        .transpose()
        .map(|value| value.unwrap_or_default())
}

fn serialize_index_salt<S>(salt: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use base64::Engine;
    serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(salt))
}

impl SearchIndex {
    /// Builds and persists an encrypted index from every decryptable entry.
    /// Rejects a nonempty vault with no searchable values, preserving any
    /// existing index. An empty vault can still produce a valid empty index.
    #[allow(
        clippy::disallowed_methods,
        reason = "construct the encrypted search index inside its storage owner"
    )]
    pub fn build(store: &Store, identity: &Identity) -> Result<Self, StoreError> {
        let batch = read_admission::Batch::default();
        let paths = store.list_with_budget(identity, &batch)?;
        let mut remaining = read_admission::MAX_INDEX_BYTES - 16 * 1024;
        let mut document = IndexDocument {
            entry_count: paths.len(),
            ..Default::default()
        };
        for path in &paths {
            index_consume(&mut remaining, 1024 + 12 * path.len())?;
            document.paths.insert(path.clone(), EmptyIndexValue {});
            let result = store.get_with_budget(path, identity, Some(&batch));
            if result
                .as_ref()
                .is_err_and(|error| error.is_resource_failure())
            {
                return result.map(|_| unreachable!());
            }
            if let Ok(entry) = result {
                let mut values = Vec::new();
                for (field, value) in &entry.data {
                    collect_index_strings(
                        &mut values,
                        field,
                        value.expose_secret(),
                        &mut remaining,
                    )?;
                }
                values.sort();
                if !values.is_empty() {
                    document.values.insert(path.clone(), values);
                }
            }
        }
        // Go's buildIndex rejects this before publishing. Host extraction only
        // accepts nonempty strings, which are already included in values here.
        if !paths.is_empty() && document.values.is_empty() {
            return Err(StoreError::SearchIndexBuildEmpty);
        }
        let mut salt = vec![0u8; 16];
        getrandom::fill(&mut salt).map_err(|source| StoreError::Write {
            path: store.root.join(".search-index"),
            source: io::Error::other(source.to_string()),
        })?;
        document.salt = salt.clone();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&document).map_err(|error| StoreError::Config(error.to_string()))?,
        );
        entry_resources::validate_index(&plaintext, ".search-index")?;
        let encrypted = symvault_crypto::encrypt_index(&plaintext, identity, &salt)
            .map_err(|error| StoreError::Decryption(error.to_string()))?;
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&encrypted);
        publication::replace(&store.root.join(".search-index"), &bytes, &store.root_cap)?;
        Ok(Self {
            salt,
            ciphertext: encrypted,
            doc: Some(document),
            root: store.root.clone(),
            _root_cap: Some(std::sync::Arc::clone(&store.root_cap)),
        })
    }

    /// Loads a current or legacy encrypted index, rejecting malformed or stale indexes.
    ///
    /// A missing index is reported as `Ok(None)`. Invalid persisted state is
    /// removed on a best-effort basis and returned as an error, so callers can
    /// distinguish an absent optimization from a failed integrity check.
    #[allow(
        clippy::disallowed_methods,
        reason = "search index owner decrypts the derived index it validates"
    )]
    pub fn load(store: &Store, identity: &Identity) -> Result<Option<Self>, StoreError> {
        let path = store.root.join(".search-index");
        let lease = read_admission::acquire()?;
        let raw = match store.read_index_bytes(&path) {
            Ok(value) => value,
            Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let (salt, ciphertext) = if raw.len() > 1 && raw[0] == 1 {
            if raw.len() < 18 {
                let _ = store.remove_path(&path);
                return Err(StoreError::SearchIndex("truncated search index".into()));
            }
            (raw[1..17].to_vec(), raw[17..].to_vec())
        } else {
            (Vec::new(), raw)
        };
        if ciphertext.len() > read_admission::MAX_INDEX_BYTES + 28 {
            return Err(StoreError::ResourceLimit);
        }
        let mut plaintext = match symvault_crypto::decrypt_index(&ciphertext, identity, &salt) {
            Ok(value) => value,
            Err(error) => {
                let _ = store.remove_path(&path);
                return Err(StoreError::Decryption(error.to_string()));
            }
        };
        if let Err(error) = entry_resources::validate_index(&plaintext, ".search-index") {
            plaintext.zeroize();
            return Err(error);
        }
        let document: IndexDocument = match serde_json::from_slice(&plaintext) {
            Ok(value) => value,
            Err(error) => {
                plaintext.zeroize();
                let _ = store.remove_path(&path);
                return Err(StoreError::SearchIndex(error.to_string()));
            }
        };
        plaintext.zeroize();
        drop(lease); // listing can acquire entry leases; do not hold a nested read reservation
        let paths = match store.list(identity) {
            Ok(paths) => paths,
            Err(error) => {
                // Go discards the persisted index when freshness cannot be
                // checked, while preserving the original listing error.
                let _ = store.remove_path(&path);
                return Err(error);
            }
        };
        if document.entry_count != paths.len() {
            let _ = store.remove_path(&path);
            return Err(StoreError::SearchIndex("stale index".into()));
        }
        Ok(Some(Self {
            salt,
            ciphertext,
            doc: Some(document),
            root: store.root.clone(),
            _root_cap: Some(std::sync::Arc::clone(&store.root_cap)),
        }))
    }

    /// Returns matching logical paths for a case-insensitive substring query.
    pub fn search(
        &mut self,
        candidates: &[String],
        needle: &str,
    ) -> Result<BTreeSet<String>, StoreError> {
        if needle.is_empty() {
            return Ok(BTreeSet::new());
        }
        if self.doc.is_none() {
            let identity_error = StoreError::Config("search index is not loaded".into());
            return Err(identity_error);
        }
        let query = symvault_core::go_to_lower(needle);
        let allowed: BTreeSet<_> = candidates.iter().cloned().collect();
        Ok(self
            .doc
            .as_ref()
            .expect("checked above")
            .values
            .iter()
            .filter(|(path, values)| {
                allowed.contains(*path) && values.iter().any(|value| value.contains(&query))
            })
            .map(|(path, _)| path.clone())
            .collect())
    }

    pub(crate) fn clear_memory(&mut self) {
        self.doc = None;
        self.salt.clear();
        self.ciphertext.zeroize();
        self.ciphertext.clear();
    }

    pub(crate) fn is_loaded(&self) -> bool {
        self.doc.is_some()
    }

    pub(crate) fn invalidate_persisted(store: &Store) -> Result<(), StoreError> {
        let path = store.root.join(".search-index");
        #[cfg(unix)]
        {
            rooted::remove(&store.root_cap, Path::new(".search-index"), &path)?;
            Ok(())
        }
        #[cfg(not(unix))]
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(StoreError::Write { path, source }),
        }
    }

    /// Removes the persisted index and all transient plaintext.
    pub fn invalidate(&mut self) -> Result<(), StoreError> {
        self.clear_memory();
        if self.root.as_os_str().is_empty() {
            return Ok(());
        }
        let path = self.root.join(".search-index");
        #[cfg(unix)]
        if let Some(root_cap) = &self._root_cap {
            rooted::remove(root_cap, Path::new(".search-index"), &path)?;
            return Ok(());
        }
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(StoreError::Write { path, source }),
        }
    }
}

/// Opens the vault root capability for a registry (`mcp-tokens.json`,
/// `mcp-shares.json`) mutation.
///
/// Go reads these registries with a plain `os.ReadFile` that treats a missing
/// file as empty, and only fails at the later write.  A vault root that does not
/// exist therefore reads as an empty registry (`Ok(None)`); the caller decides
/// what an empty registry means and must never create the directory.  Every
/// other failure, including a symlinked root, still fails closed.
pub(crate) fn open_registry_root(root: &Path) -> Result<Option<fs::File>, StoreError> {
    match open_directory_nofollow(root) {
        Ok(file) => Ok(Some(file)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(StoreError::Read {
            path: root.to_path_buf(),
            source,
        }),
    }
}

/// The vault's cross-process write lock, without a store and without an
/// identity.
///
/// First-party mutators that rewrite the working tree **without** going through
/// the store's entry writers take this lock so their entry mutations cannot
/// interleave with the compare-and-set writers (review fix-2 N3): `sync` and
/// `git pull` acquire it after the fetch and the pre-pull scan, S17 restore
/// across the archive extraction and its final reconciliation, and
/// `migrate pseudonymize` for its whole maintenance transaction.
///
/// A holder must not call [`Store::with_write_lock`] or any public writer that
/// takes it: an `flock` belongs to the open file description, so a second
/// acquisition blocks on our own lock. Use the `*_locked` store variants.
#[derive(Debug)]
pub struct VaultWriteLock {
    _file: fs::File,
    root: PathBuf,
}

impl VaultWriteLock {
    /// Takes the write lock of an existing, trusted vault directory. No
    /// data-safety gate or backup runs here.
    ///
    /// # Errors
    /// The root resolution, opening or locking error.
    pub fn acquire(root: &Path) -> Result<Self, StoreError> {
        #[cfg(unix)]
        let root = resolve_trusted_root(root)?;
        #[cfg(not(unix))]
        let root = root.to_path_buf();
        let capability = ensure_directory(&root)?;
        let file = lock_root(&capability, &root, false)?;
        Ok(Self { _file: file, root })
    }

    /// Whether this locked root already has state a fresh initializer must
    /// leave alone. A non-directory `entries` obstruction is checked by the
    /// caller's directory creation path, not mistaken for an initialized vault.
    #[must_use]
    pub fn has_vault_state(&self) -> bool {
        vault_bootstrap_state(&self.root).files != 0
    }

    /// The root the lock belongs to.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Presence of the vault's creation artifacts, not their contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultBootstrapState {
    files: u8,
    rust_marker: bool,
}

/// Snapshot the creation artifacts before archive validation. A restore must
/// compare this snapshot under [`VaultWriteLock`] before writing any members;
/// a partially initialized root must not be mistaken for an existing vault.
#[must_use]
pub fn vault_bootstrap_state(root: &Path) -> VaultBootstrapState {
    let names = [
        IDENTITY_FILE,
        "config.yaml",
        "manifest.age",
        "recipients.txt",
        "entries",
    ];
    let mut files = 0;
    for (index, name) in names.into_iter().enumerate() {
        let path = root.join(name);
        if fs::symlink_metadata(&path).is_ok_and(|metadata| {
            name != "entries"
                || metadata.file_type().is_symlink()
                || (metadata.is_dir()
                    && fs::read_dir(&path).map_or(true, |mut entries| entries.next().is_some()))
        }) {
            files |= 1 << index;
        }
    }
    VaultBootstrapState {
        files,
        rust_marker: fs::symlink_metadata(root.join(data_safety::MARKER_FILE)).is_ok(),
    }
}

fn open_root_write_lock(root_cap: &fs::File, root: &Path) -> Result<fs::File, StoreError> {
    lock_root(root_cap, root, true)
}

/// [`open_root_write_lock`] without the data-safety gate.
///
/// [`VaultWriteLock`] uses it: the callers that mutate the working tree outside
/// the store's writers run the gate themselves (`sync`'s `pull` gate and the
/// restore command's `ensure_marker`), and a bare lock acquisition must not
/// create a pre-migration backup as a side effect of, say, a restore into a
/// directory the command has not written yet.
fn lock_root(root_cap: &fs::File, root: &Path, gate: bool) -> Result<fs::File, StoreError> {
    let path = root.join(LOCK_FILE);
    #[cfg(unix)]
    let file = rooted::open_lock(root_cap, &path)?;
    #[cfg(not(unix))]
    {
        let _ = root_cap;
    }
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|source| StoreError::Write {
            path: path.clone(),
            source,
        })?;
    let metadata = file.metadata().map_err(|source| StoreError::Write {
        path: path.clone(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(StoreError::NotRegularFile(path));
    }
    set_private_permissions(&file).map_err(|source| StoreError::Write {
        path: path.clone(),
        source,
    })?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match file.try_lock() {
            Ok(()) => {
                // The lock is held from here to the caller's unlock: the
                // pre-migration backup and the marker happen inside it. On
                // refusal the file drops, which releases the lock.
                if gate {
                    data_safety::ensure_locked(root_cap, root)?;
                }
                return Ok(file);
            }
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(StoreError::Write {
                    path,
                    source: io::Error::new(
                        io::ErrorKind::TimedOut,
                        "vault is currently locked by another process, try again in a moment",
                    ),
                });
            }
            Err(std::fs::TryLockError::Error(source)) => {
                return Err(StoreError::Write { path, source });
            }
        }
    }
}

fn index_consume(remaining: &mut usize, cost: usize) -> Result<(), StoreError> {
    if cost > *remaining {
        return Err(StoreError::ResourceLimit);
    }
    *remaining -= cost;
    Ok(())
}

fn collect_index_strings(
    values: &mut Vec<String>,
    field: &str,
    value: &serde_json::Value,
    remaining: &mut usize,
) -> Result<(), StoreError> {
    match value {
        serde_json::Value::String(value) if field == "backup_codes" => {
            for code in value
                .split('\n')
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                index_consume(remaining, 256 + 12 * code.len())?;
                values.push(symvault_core::go_to_lower(code));
            }
        }
        serde_json::Value::String(value) if !value.is_empty() => {
            index_consume(remaining, 256 + 12 * value.len())?;
            values.push(symvault_core::go_to_lower(value));
        }
        serde_json::Value::Array(children) => {
            for child in children {
                collect_index_strings(values, "", child, remaining)?;
            }
        }
        serde_json::Value::Object(children) => {
            for child in children.values() {
                collect_index_strings(values, "", child, remaining)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod resource_policy_fixture;
