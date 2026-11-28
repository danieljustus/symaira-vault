//! `<vault>/.hk-migration.json` state record (design §4.4.2, §4.2.10b).
//!
//! Metadata only. No value, digest of a value, passphrase or identity is
//! stored here; rotation digests live in `.rotation.json`.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use serde::{Deserialize, Serialize};

use crate::error::{Code, HkError, HkResult};

/// State record schema. Schema 2 records are upgraded in place with
/// `rotation: none` (§4.4.2).
pub const STATE_SCHEMA: u32 = 3;
/// File name inside the vault directory.
pub const STATE_FILE: &str = ".hk-migration.json";

/// N-I2: "genuinely fresh" means no state record *and* no pre-HK vault files.
/// A pre-HK vault has no state record; exempting it would overwrite identity
/// and config from `setup`, `restore` or FFI `init_vault`.
#[must_use]
pub fn is_fresh_target(vault: &Path) -> bool {
    for name in [
        STATE_FILE,
        "identity.age",
        "config.yaml",
        "manifest.age",
        "recipients.txt",
        symvault_store::data_safety::MARKER_FILE,
    ] {
        if vault.join(name).symlink_metadata().is_ok() {
            return false;
        }
    }
    let entries = vault.join("entries");
    !entries.symlink_metadata().is_ok_and(|metadata| {
        metadata.file_type().is_symlink()
            || (metadata.is_dir()
                && fs::read_dir(&entries).is_ok_and(|mut items| items.next().is_some()))
    })
}

/// Vault kind.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKind {
    #[default]
    Main,
    Agent,
}

/// Migration state labels of §4.4.2.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationState {
    #[default]
    None,
    Prepared,
    Written,
    Verified,
    Cutover,
    Complete,
    NeedsAttention,
}

impl VaultKind {
    /// Stable label used by the state record and canonical gate state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Agent => "agent",
        }
    }
}

impl MigrationState {
    /// Stable label used by status documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Prepared => "prepared",
            Self::Written => "written",
            Self::Verified => "verified",
            Self::Cutover => "cutover",
            Self::Complete => "complete",
            Self::NeedsAttention => "needs_attention",
        }
    }
}

/// `passphrase_presence` from the same record.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphrasePresence {
    Migrated,
    #[default]
    Absent,
    Declined,
}

impl PassphrasePresence {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Migrated => "migrated",
            Self::Absent => "absent",
            Self::Declined => "declined",
        }
    }
}

/// `rotation.state` (§4.2.10b).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationState {
    #[default]
    None,
    InProgress,
    Incomplete,
    PostcheckFailed,
}

impl RotationState {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InProgress => "in_progress",
            Self::Incomplete => "incomplete",
            Self::PostcheckFailed => "postcheck_failed",
        }
    }
}

/// Rotation marker embedded in the state record.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RotationMarker {
    #[serde(default)]
    pub state: RotationState,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub at: Option<String>,
}

/// The full metadata-only record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StateRecord {
    pub schema_version: u32,
    #[serde(default)]
    pub vault_kind: VaultKind,
    #[serde(default)]
    pub state: MigrationState,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub passphrase_presence: PassphrasePresence,
    #[serde(default)]
    pub presence_slots: u8,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub active_slot: Option<u8>,
    #[serde(default)]
    pub rotation: RotationMarker,
    #[serde(default)]
    pub last_rotated: Option<String>,
    #[serde(default)]
    pub legacy_pending: Vec<String>,
    #[serde(default)]
    pub legacy_ignored: Vec<String>,
    /// Metadata-only names of conflicting legacy sources (§4.4.3).
    #[serde(default)]
    pub legacy_conflict: Vec<String>,
    /// Canary kind recorded by P3.5 (`passed`, `failed` or `skipped`).
    #[serde(default)]
    pub canary: String,
    /// Identity source selected in P2 (`L2`, `L4`, `user`, ...).
    #[serde(default)]
    pub identity_source: String,
    /// Passphrase source selected in P3 (`L4`, `user`, `none`, ...).
    #[serde(default)]
    pub passphrase_source: String,
    /// Stable failure codes of this run; never a value or a path to one.
    #[serde(default)]
    pub error_codes: Vec<String>,
    /// Count of one-time foreign-ACL legacy sheets (D15, HK0 Befund 12).
    #[serde(default)]
    pub migration_prompts: usize,
    /// Item names written by this run; the only pre-cutover rollback list.
    #[serde(default)]
    pub written_targets: Vec<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl Default for StateRecord {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA,
            vault_kind: VaultKind::Main,
            state: MigrationState::None,
            origin: "fresh".to_owned(),
            passphrase_presence: PassphrasePresence::Absent,
            presence_slots: 0,
            generation: 0,
            active_slot: None,
            rotation: RotationMarker::default(),
            last_rotated: None,
            legacy_pending: Vec::new(),
            legacy_ignored: Vec::new(),
            legacy_conflict: Vec::new(),
            canary: String::new(),
            identity_source: String::new(),
            passphrase_source: String::new(),
            error_codes: Vec::new(),
            migration_prompts: 0,
            written_targets: Vec::new(),
            created_at: None,
            updated_at: None,
        }
    }
}

impl StateRecord {
    /// Reads the marker without any keychain access.
    #[must_use]
    pub fn rotation_in_progress(&self) -> bool {
        self.rotation.state == RotationState::InProgress
    }

    /// Whether a command other than `status`/`lock` may run.
    #[must_use]
    pub fn blocks_sessions(&self) -> bool {
        matches!(
            self.rotation.state,
            RotationState::InProgress | RotationState::Incomplete
        )
    }

    /// Sets the rotation marker (R1).
    pub fn mark_in_progress(&mut self, phase: &str, at: String) {
        self.rotation = RotationMarker {
            state: RotationState::InProgress,
            phase: phase.to_owned(),
            at: Some(at),
        };
    }

    /// Clears the marker (R7).
    pub fn clear_marker(&mut self) {
        self.rotation = RotationMarker::default();
    }
}

/// Path of the state record in a vault directory.
#[must_use]
pub fn state_path(vault: &Path) -> std::path::PathBuf {
    vault.join(STATE_FILE)
}

/// Reads a state record. A schema-2 record is upgraded with `rotation: none`.
pub fn read_state(vault: &Path) -> HkResult<Option<StateRecord>> {
    let path = state_path(vault);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(HkError::new(Code::Io)),
    };
    let mut value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| HkError::new(Code::Io))?;
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        == Some(2)
    {
        value["schema_version"] = serde_json::json!(STATE_SCHEMA);
        if value.get("rotation").is_none() {
            value["rotation"] = serde_json::json!({"state":"none","phase":"","at":null});
        }
    }
    let record: StateRecord = serde_json::from_value(value).map_err(|_| HkError::new(Code::Io))?;
    Ok(Some(record))
}

/// Writes a state record atomically with mode 0600 and fsync.
pub fn write_state(vault: &Path, record: &StateRecord) -> HkResult<()> {
    let bytes = serde_json::to_vec(record).map_err(|_| HkError::new(Code::Io))?;
    atomic_write(&state_path(vault), &bytes)
}

/// Shared atomic, symlink-refusing write for metadata files.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> HkResult<()> {
    let directory = path.parent().ok_or_else(|| HkError::new(Code::Io))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| HkError::new(Code::Io))?;
    // M-B: a name derived only from the PID collides between threads (and a
    // stale temp file blocks all later writes). Include a process-wide unique
    // counter and retry on create_new so independent writers never share a
    // temporary inode.
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let uniqueness = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = None;
    let mut temporary = None;
    for attempt in 0..32u64 {
        let candidate = directory.join(format!(
            ".{file_name}.tmp-{}-{uniqueness}-{attempt}",
            std::process::id()
        ));
        match options.open(&candidate) {
            Ok(opened) => {
                file = Some(opened);
                temporary = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let mut file = file.ok_or_else(|| HkError::new(Code::Io))?;
    let temporary = temporary.ok_or_else(|| HkError::new(Code::Io))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    if let Ok(directory) = fs::File::open(directory) {
        let _ = directory.sync_all();
    }
    Ok(())
}
