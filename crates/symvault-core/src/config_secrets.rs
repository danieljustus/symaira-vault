#![deny(unsafe_code)]

//! Config-secret migration contracts (design §5.9.2, §5.9.2a; slice S18).
//!
//! A `symvault://` reference is what `config.yaml` keeps after the automatic
//! migration; the value itself lives in a vault entry under the reserved
//! `_config/` prefix. This module holds the parts of that contract that must be
//! identical on every surface and testable without a vault:
//!
//! - the reference form `symvault://_config/<provider>/<leaf>#credential` and
//!   the reserved entry prefix the user-facing writers refuse;
//! - the key classifier's application to a whole document
//!   ([`plaintext_candidates`]), which names the keys but never returns them
//!   unless the caller asked for the value-bearing [`Candidate`];
//! - the journal document ([`Journal`]) and the pure resume decision
//!   ([`decide`]) of §5.9.2a, so the state machine is pinned by table tests
//!   rather than by filesystem probes;
//! - the atomic-rewrite helper that turns each migrated value into its
//!   reference.
//!
//! Nothing here reads a vault, prompts, decrypts or prints a value. The
//! execution of G0–G7 lives in the CLI (`config_secret_migration`), which owns
//! the store, the write lock and the identity.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// The scheme of a config reference value.
pub const REFERENCE_PREFIX: &str = "symvault://";
/// The reserved entry prefix: user writers (`set`, `create`) refuse it.
pub const RESERVED_ENTRY_PREFIX: &str = "_config/";
/// The field a migrated config value is stored in (design §5.9.2).
pub const CREDENTIAL_FIELD: &str = "credential";
/// The journal file name inside the vault.
pub const JOURNAL_FILE: &str = ".config-secret-migration.json";
/// The plaintext copy kept next to the rewritten config until G6.
pub const PRE_MIGRATION_FILE: &str = "config.yaml.pre-migration";
/// The config file name inside the vault directory.
pub const CONFIG_FILE: &str = "config.yaml";
/// Schema of the journal document.
pub const JOURNAL_SCHEMA: u32 = 1;
/// Deepest provider path the entry form addresses (`_config/a/b/c/<leaf>`).
const MAX_PROVIDER_SEGMENTS: usize = 3;
/// Longest entry-path segment the generator writes.
const MAX_SEGMENT_LEN: usize = 64;

/// The reason code for a config reference that resolves to nothing.
pub const REFERENCE_UNRESOLVED: &str = "config_reference_unresolved";
/// The reason code for an entry that already holds a different value.
pub const SECRET_CONFLICT: &str = "config_secret_conflict";
/// The reason code for a config that is neither the old nor the new document.
pub const MIGRATION_CONFLICT: &str = "config_migration_conflict";
/// The reason code for a `config_rewritten` journal without a rollback copy.
pub const ROLLBACK_UNAVAILABLE: &str = "config_secret_rollback_unavailable";

/// A parsed `symvault://_config/<provider>/<leaf>#<field>` reference.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConfigSecretRef {
    /// Entry path below `_config/` (for example `_config/perplexity/api_key`).
    pub path: String,
    /// Field inside that entry (`credential`).
    pub field: String,
}

/// Why a value is not a usable reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigSecretRefError {
    /// The value does not carry the `symvault://` scheme.
    NotAReference,
    /// The path is empty, has an empty component or leaves `_config/`.
    InvalidPath(String),
    /// The `#field` part is missing or empty.
    MissingField,
}

impl fmt::Display for ConfigSecretRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAReference => write!(f, "not a symvault:// reference"),
            Self::InvalidPath(path) => write!(f, "invalid config reference path: {path}"),
            Self::MissingField => write!(f, "config reference has no #field component"),
        }
    }
}

impl std::error::Error for ConfigSecretRefError {}

impl ConfigSecretRef {
    /// Parses a reference value.
    ///
    /// # Errors
    ///
    /// [`ConfigSecretRefError`] for a value without the scheme, an empty or
    /// escaping path, or a missing field.
    pub fn parse(value: &str) -> Result<Self, ConfigSecretRefError> {
        let rest = value
            .strip_prefix(REFERENCE_PREFIX)
            .ok_or(ConfigSecretRefError::NotAReference)?;
        let (path, field) = rest
            .split_once('#')
            .ok_or(ConfigSecretRefError::MissingField)?;
        if field.is_empty() || field.contains(['#', '/']) {
            return Err(ConfigSecretRefError::MissingField);
        }
        if !path.starts_with(RESERVED_ENTRY_PREFIX)
            || path
                .split('/')
                .any(|component| component.is_empty() || component == "." || component == "..")
            || path.chars().any(|character| u32::from(character) < 0x20)
        {
            return Err(ConfigSecretRefError::InvalidPath(path.to_owned()));
        }
        Ok(Self {
            path: path.to_owned(),
            field: field.to_owned(),
        })
    }

    /// Renders the reference in its canonical form.
    #[must_use]
    pub fn to_reference(&self) -> String {
        format!("{REFERENCE_PREFIX}{}#{}", self.path, self.field)
    }
}

impl fmt::Display for ConfigSecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_reference())
    }
}

/// Whether a config value is a `symvault://` reference.
///
/// Only the scheme is checked here: a malformed reference must still be
/// recognised as "not a plaintext secret" so the migration never overwrites it
/// with a new value, and the resolver refuses it as `config_reference_unresolved`.
#[must_use]
pub fn is_reference(value: &str) -> bool {
    value.starts_with(REFERENCE_PREFIX)
}

/// Whether an entry path belongs to the reserved `_config/` namespace.
#[must_use]
pub fn is_reserved_entry_path(path: &str) -> bool {
    path.replace('\\', "/").starts_with(RESERVED_ENTRY_PREFIX)
}

/// One config leaf that must move into the vault.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Dotted config key (`mcp.perplexity.api_key`).
    pub key: String,
    /// Target entry path (`_config/perplexity/api_key`).
    pub path: String,
    /// Target field (`credential`).
    pub field: &'static str,
    /// The plaintext value, wiped on drop.
    pub value: Zeroizing<String>,
}

impl Candidate {
    /// The reference that replaces the plaintext value.
    #[must_use]
    pub fn reference(&self) -> String {
        ConfigSecretRef {
            path: self.path.clone(),
            field: self.field.to_owned(),
        }
        .to_reference()
    }
}

/// Sanitises one path segment: entry paths may carry any byte above 0x1f, but a
/// generated name must stay stable, readable and free of `/`, `.` and `#`.
fn segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SEGMENT_LEN));
    for character in raw.chars() {
        let safe = character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.');
        out.push(if safe { character } else { '_' });
        if out.len() >= MAX_SEGMENT_LEN {
            break;
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        out.push('_');
    }
    out
}

/// The entry path of one config key: `_config/<provider>/<leaf>`.
///
/// The provider is the dotted path without the leaf and without a leading
/// `mcp.`, so `mcp.perplexity.api_key` becomes `_config/perplexity/api_key` and
/// a top-level `token` becomes `_config/token`. A deeper provider keeps its last
/// three segments.
#[must_use]
pub fn entry_path_for(key: &str) -> String {
    let mut parts: Vec<&str> = key.split('.').filter(|part| !part.is_empty()).collect();
    let leaf = parts.pop().unwrap_or_default();
    if parts.first() == Some(&"mcp") {
        parts.remove(0);
    }
    let mut path = String::from(RESERVED_ENTRY_PREFIX);
    let keep = parts.len().saturating_sub(MAX_PROVIDER_SEGMENTS);
    for part in parts.iter().skip(keep) {
        path.push_str(&segment(part));
        path.push('/');
    }
    path.push_str(&segment(leaf));
    path
}

/// Every plaintext secret-bearing leaf of a config document.
///
/// A leaf is a candidate when [`crate::config::leaf_is_secret_bearing`] matches
/// its name and its value is a non-empty string that is not already a
/// `symvault://` reference.
///
/// # Errors
///
/// A document that is not UTF-8 or does not parse yields the cause; the caller
/// refuses rather than migrating a document it cannot read completely.
pub fn plaintext_candidates(bytes: &[u8]) -> Result<Vec<Candidate>, String> {
    use serde_yaml_ng::Value;

    fn walk(value: &Value, prefix: &str, out: &mut Vec<Candidate>) {
        let Value::Mapping(mapping) = value else {
            return;
        };
        for (key, child) in mapping {
            let Some(key) = key.as_str() else {
                continue;
            };
            let dotted = if prefix.is_empty() {
                key.to_owned()
            } else {
                format!("{prefix}.{key}")
            };
            match child {
                Value::String(text) => {
                    if !text.is_empty()
                        && !is_reference(text)
                        && crate::config::leaf_is_secret_bearing(key)
                    {
                        let path = entry_path_for(&dotted);
                        out.push(Candidate {
                            key: dotted,
                            path,
                            field: CREDENTIAL_FIELD,
                            value: Zeroizing::new(text.clone()),
                        });
                    }
                }
                Value::Mapping(_) => walk(child, &dotted, out),
                // A sequence leaf is not a scalar a reference can replace; the
                // classifier only ever rewrites strings.
                Value::Sequence(sequence) => {
                    for (index, item) in sequence.iter().enumerate() {
                        walk(item, &format!("{dotted}.{index}"), out);
                    }
                }
                _ => {}
            }
        }
    }

    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let document: Value = serde_yaml_ng::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    let mut out = Vec::new();
    walk(&document, "", &mut out);
    Ok(out)
}

/// The dotted keys of every plaintext secret-bearing leaf, without values.
///
/// # Errors
///
/// As [`plaintext_candidates`].
pub fn plaintext_keys(bytes: &[u8]) -> Result<Vec<String>, String> {
    Ok(plaintext_candidates(bytes)?
        .into_iter()
        .map(|candidate| candidate.key)
        .collect())
}

/// Rewrites a config document so every named key holds `replacement`.
///
/// The edit is positional: every byte outside the replaced scalars stays as it
/// was, so comments, key order and unrelated values survive. The caller
/// canonicalises indentation afterwards, exactly as `config set` does.
///
/// # Errors
///
/// A document that does not parse or a key the editor cannot address.
pub fn rewrite_values(bytes: &[u8], replacements: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    use yaml_edit::path::YamlPath;

    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(source)
        .map_err(|error| format!("the document cannot be edited: {error}"))?;
    let document = file
        .documents()
        .next()
        .ok_or_else(|| "the document holds no YAML document".to_owned())?;
    for (key, value) in replacements {
        document
            .try_set_path(key, value)
            .map_err(|error| format!("the key {key:?} cannot be rewritten: {error}"))?;
    }
    Ok(document.to_string().into_bytes())
}

/// The migration phases of §5.9.2a.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// G1 journaled; entries may be partially created.
    Journaled,
    /// G2 finished: every entry exists, the config is still plaintext.
    EntriesCreated,
    /// G3 finished: references only, the plaintext copy exists.
    ConfigRewritten,
    /// G4/G5 finished: verified, cleanup pending.
    Verified,
    /// Cleanup finished.
    Complete,
    /// G7 restored the config and deleted the journaled entries.
    RolledBack,
}

impl Phase {
    /// Stable journal spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Journaled => "journaled",
            Self::EntriesCreated => "entries_created",
            Self::ConfigRewritten => "config_rewritten",
            Self::Verified => "verified",
            Self::Complete => "complete",
            Self::RolledBack => "rolled_back",
        }
    }

    /// Parses the journal spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "journaled" => Self::Journaled,
            "entries_created" => Self::EntriesCreated,
            "config_rewritten" => Self::ConfigRewritten,
            "verified" => Self::Verified,
            "complete" => Self::Complete,
            "rolled_back" => Self::RolledBack,
            _ => return None,
        })
    }

    /// Whether the journal at this phase is finished (rule 1b of §5.9.2).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::RolledBack)
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One migrated key as the journal records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    /// Dotted config key.
    pub key: String,
    /// Entry path the migration wrote or is about to write.
    pub path: String,
    /// Field inside that entry.
    pub field: String,
    /// Whether this run (or an earlier one) completed the write. `false` means
    /// the path was recorded before its write and the entry must be treated as
    /// possibly absent.
    pub created: bool,
    /// Whether the entry already existed with the byte-identical value before
    /// this migration (G2 "skip when present and byte-identical").
    ///
    /// A pre-existing entry is not the migration's to delete: G7 removes only
    /// the entries this migration owns.
    #[serde(default)]
    pub preexisting: bool,
}

/// The `.config-secret-migration.json` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// Document schema.
    pub schema: u32,
    /// Current phase.
    pub phase: Phase,
    /// `sha256` of `config.yaml` before G3.
    pub old_hash: String,
    /// `sha256` of the rewritten `config.yaml`, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_hash: Option<String>,
    /// Which file holds the plaintext: `config.yaml` before G3,
    /// `config.yaml.pre-migration` after it.
    pub plaintext_source: String,
    /// Every key the journal owns.
    #[serde(default)]
    pub entries: Vec<JournalEntry>,
}

/// Which plaintext file the journal points at.
pub const SOURCE_CONFIG: &str = CONFIG_FILE;

impl Journal {
    /// A fresh `journaled` journal (G1).
    #[must_use]
    pub fn journaled(old_hash: String) -> Self {
        Self {
            schema: JOURNAL_SCHEMA,
            phase: Phase::Journaled,
            old_hash,
            new_hash: None,
            plaintext_source: SOURCE_CONFIG.to_owned(),
            entries: Vec::new(),
        }
    }

    /// Parses the journal document.
    ///
    /// # Errors
    ///
    /// A malformed document, an unknown schema or an unknown phase.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let journal: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("the journal does not parse: {error}"))?;
        if journal.schema != JOURNAL_SCHEMA {
            return Err(format!(
                "unsupported journal schema {} (expected {JOURNAL_SCHEMA})",
                journal.schema
            ));
        }
        Ok(journal)
    }

    /// Renders the journal document.
    ///
    /// # Errors
    ///
    /// A serialisation failure (not reachable for this document shape).
    pub fn to_json(&self) -> Result<String, String> {
        let mut rendered = serde_json::to_string_pretty(self).map_err(|error| error.to_string())?;
        rendered.push('\n');
        Ok(rendered)
    }

    /// The journaled entry for one key.
    #[must_use]
    pub fn entry_for(&self, key: &str) -> Option<&JournalEntry> {
        self.entries.iter().find(|entry| entry.key == key)
    }

    /// Every reference the journal promises, as `(key, path, field)`.
    #[must_use]
    pub fn references(&self) -> Vec<(String, String, String)> {
        self.entries
            .iter()
            .map(|entry| (entry.key.clone(), entry.path.clone(), entry.field.clone()))
            .collect()
    }

    /// The hashes a resume accepts for `config.yaml`.
    #[must_use]
    pub fn known_hashes(&self) -> Vec<&str> {
        let mut hashes = vec![self.old_hash.as_str()];
        if let Some(new_hash) = self.new_hash.as_deref() {
            hashes.push(new_hash);
        }
        hashes
    }
}

/// What a startup must do, decided from disk state alone (§5.9.2a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No journal, no plaintext secret: nothing to do.
    Idle,
    /// No journal, plaintext secret: start G0.
    Start,
    /// `journaled`: re-run G2 from `plaintext_source`, then G3–G6.
    ResumeFromG2,
    /// `entries_created`: G3–G6.
    ResumeFromG3,
    /// `config_rewritten` with the rollback copy present: G4–G6, rollback on
    /// failure.
    ResumeFromG4,
    /// `config_rewritten` without the copy: G4, and a failure is a conflict.
    ResumeFromG4NoRollback,
    /// `verified`: the pre-push scan and one resolve, then G6.
    ResumeFromG6,
    /// A terminal journal whose evidence matched: remove it and re-evaluate.
    RemoveTerminalJournal,
    /// A state the migration must not touch.
    Conflict(Conflict),
}

/// The conflicts of §5.9.2a, each with its own reason code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// `sha256(config.yaml)` matches neither journaled hash.
    ConfigEdited,
    /// A terminal `complete` journal whose references or document no longer
    /// hold up.
    TerminalEvidenceMismatch,
    /// A terminal `rolled_back` journal whose config is not the old document.
    RolledBackEvidenceMismatch,
    /// `config_rewritten` and no rollback copy: the failure cannot be undone.
    RollbackUnavailable,
}

impl Conflict {
    /// The reason code reported to the user.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ConfigEdited
            | Self::TerminalEvidenceMismatch
            | Self::RolledBackEvidenceMismatch => MIGRATION_CONFLICT,
            Self::RollbackUnavailable => ROLLBACK_UNAVAILABLE,
        }
    }
}

/// The inputs of [`decide`]: what the startup found on disk.
#[derive(Clone, Copy, Debug)]
pub struct State<'a> {
    /// The journal, when one exists.
    pub journal: Option<&'a Journal>,
    /// `sha256` of `config.yaml`, or `None` when the file is absent.
    pub config_hash: Option<&'a str>,
    /// Whether `config.yaml` holds a plaintext secret-bearing value.
    pub plaintext_present: bool,
    /// Whether `config.yaml.pre-migration` exists.
    pub pre_migration_present: bool,
    /// Whether a terminal `complete` journal's references still resolve (the
    /// caller evaluated them; unused for every other phase).
    pub terminal_evidence_ok: bool,
}

/// The pure resume decision of §5.9.2a.
#[must_use]
pub fn decide(state: State<'_>) -> Decision {
    let Some(journal) = state.journal else {
        return if state.plaintext_present {
            Decision::Start
        } else {
            Decision::Idle
        };
    };
    if journal.phase == Phase::RolledBack {
        // Rule 1b: the rollback is only believed when the config is the old
        // document again; otherwise the journal is evidence of a conflict.
        return if state.config_hash == Some(journal.old_hash.as_str()) {
            Decision::RemoveTerminalJournal
        } else {
            Decision::Conflict(Conflict::RolledBackEvidenceMismatch)
        };
    }
    if journal.phase == Phase::Complete {
        return if state.terminal_evidence_ok {
            Decision::RemoveTerminalJournal
        } else {
            Decision::Conflict(Conflict::TerminalEvidenceMismatch)
        };
    }
    // Every non-terminal phase accepts the old or the new document. A config
    // that is neither was edited by someone else while the journal was open.
    if !state
        .config_hash
        .is_some_and(|hash| journal.known_hashes().contains(&hash))
    {
        return Decision::Conflict(Conflict::ConfigEdited);
    }
    match journal.phase {
        Phase::Journaled => Decision::ResumeFromG2,
        Phase::EntriesCreated => Decision::ResumeFromG3,
        Phase::ConfigRewritten => {
            if state.pre_migration_present {
                Decision::ResumeFromG4
            } else {
                Decision::ResumeFromG4NoRollback
            }
        }
        Phase::Verified => Decision::ResumeFromG6,
        Phase::Complete | Phase::RolledBack => unreachable!("terminal phases returned above"),
    }
}

/// `sha256` of a document, lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The reference form of one journaled entry.
#[must_use]
pub fn reference_for(path: &str, field: &str) -> String {
    ConfigSecretRef {
        path: path.to_owned(),
        field: field.to_owned(),
    }
    .to_reference()
}

/// Whether `config.yaml` carries any plaintext secret-bearing value.
#[must_use]
pub fn has_plaintext_secret(bytes: &[u8]) -> bool {
    plaintext_candidates(bytes).is_ok_and(|candidates| !candidates.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_roundtrips() {
        let reference = "symvault://_config/perplexity/api_key#credential";
        let parsed = ConfigSecretRef::parse(reference).expect("valid reference");
        assert_eq!(parsed.path, "_config/perplexity/api_key");
        assert_eq!(parsed.field, "credential");
        assert_eq!(parsed.to_reference(), reference);
    }

    #[test]
    fn reference_rejects_foreign_and_escaping_forms() {
        for value in [
            "plain-value",
            "op://vault/item/field",
            "symvault://",
            "symvault://mcp/x#f",
            "symvault://_config//x#f",
            "symvault://_config/../x#f",
            "symvault://_config/x",
            "symvault://_config/x#",
        ] {
            assert!(
                ConfigSecretRef::parse(value).is_err(),
                "{value} must not parse"
            );
        }
    }

    #[test]
    fn entry_paths_follow_the_documented_form() {
        assert_eq!(
            entry_path_for("mcp.perplexity.api_key"),
            "_config/perplexity/api_key"
        );
        assert_eq!(entry_path_for("mcp.openai.token"), "_config/openai/token");
        assert_eq!(entry_path_for("token"), "_config/token");
        assert_eq!(entry_path_for("a.b.c.d.api_key"), "_config/b/c/d/api_key");
        assert!(is_reserved_entry_path(&entry_path_for("mcp.x.api_key")));
        assert!(!is_reserved_entry_path("mcp/x"));
    }

    #[test]
    fn candidates_name_keys_and_keep_values_zeroized() {
        let document = b"security:\n  value_approval: off\nmcp:\n  perplexity:\n    api_key: p-live-key\n    base_url: https://example.invalid\n    rate_limit_per_min: 30\n  tokens_ttl: 10m\nvault:\n  authMethod: passphrase\n";
        let candidates = plaintext_candidates(document).expect("parses");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].key, "mcp.perplexity.api_key");
        assert_eq!(candidates[0].path, "_config/perplexity/api_key");
        assert_eq!(candidates[0].field, CREDENTIAL_FIELD);
        assert_eq!(
            candidates[0].reference(),
            "symvault://_config/perplexity/api_key#credential"
        );
    }

    #[test]
    fn a_reference_is_not_plaintext() {
        let document =
            b"mcp:\n  openai:\n    api_key: symvault://_config/openai/api_key#credential\n";
        assert!(!has_plaintext_secret(document));
        assert!(plaintext_candidates(document).expect("parses").is_empty());
    }

    #[test]
    fn unknown_token_keys_are_candidates() {
        let document = b"mcp:\n  acme:\n    token: t-1\n    tokens_ttl: 5m\n";
        let keys = plaintext_keys(document).expect("parses");
        assert_eq!(keys, vec!["mcp.acme.token".to_owned()]);
    }

    #[test]
    fn rewrite_replaces_only_the_named_scalars() {
        let document = b"# keep this comment\nmcp:\n  perplexity:\n    api_key: p-live-key # inline\n    base_url: https://example.invalid\n";
        let rewritten = rewrite_values(
            document,
            &[(
                "mcp.perplexity.api_key",
                "symvault://_config/perplexity/api_key#credential",
            )],
        )
        .expect("rewrite");
        let text = String::from_utf8(rewritten).expect("utf-8");
        assert!(text.contains("# keep this comment"));
        assert!(text.contains("symvault://_config/perplexity/api_key#credential"));
        assert!(!text.contains("p-live-key"));
        assert!(text.contains("base_url: https://example.invalid"));
    }

    fn journal(phase: Phase, new_hash: Option<&str>) -> Journal {
        Journal {
            schema: JOURNAL_SCHEMA,
            phase,
            old_hash: "old".to_owned(),
            new_hash: new_hash.map(str::to_owned),
            plaintext_source: CONFIG_FILE.to_owned(),
            entries: vec![JournalEntry {
                key: "mcp.perplexity.api_key".to_owned(),
                path: "_config/perplexity/api_key".to_owned(),
                field: CREDENTIAL_FIELD.to_owned(),
                created: true,
                preexisting: false,
            }],
        }
    }

    /// The §5.9.2a table, one row per line, with the decision each row must
    /// produce.
    #[test]
    fn resume_table() {
        struct Row {
            label: &'static str,
            phase: Option<Phase>,
            new_hash: Option<&'static str>,
            config_hash: Option<&'static str>,
            plaintext: bool,
            copy: bool,
            terminal_ok: bool,
            expected: Decision,
        }
        let rows = [
            Row {
                label: "no journal, plaintext",
                phase: None,
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::Start,
            },
            Row {
                label: "no journal, references only",
                phase: None,
                new_hash: None,
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: false,
                expected: Decision::Idle,
            },
            Row {
                label: "journaled",
                phase: Some(Phase::Journaled),
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::ResumeFromG2,
            },
            Row {
                label: "entries_created",
                phase: Some(Phase::EntriesCreated),
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::ResumeFromG3,
            },
            Row {
                label: "config_rewritten with copy",
                phase: Some(Phase::ConfigRewritten),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: true,
                terminal_ok: false,
                expected: Decision::ResumeFromG4,
            },
            Row {
                label: "config_rewritten without copy",
                phase: Some(Phase::ConfigRewritten),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: false,
                expected: Decision::ResumeFromG4NoRollback,
            },
            Row {
                label: "verified",
                phase: Some(Phase::Verified),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: true,
                terminal_ok: false,
                expected: Decision::ResumeFromG6,
            },
            Row {
                label: "complete with evidence",
                phase: Some(Phase::Complete),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: true,
                expected: Decision::RemoveTerminalJournal,
            },
            Row {
                label: "complete without evidence",
                phase: Some(Phase::Complete),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: false,
                expected: Decision::Conflict(Conflict::TerminalEvidenceMismatch),
            },
            Row {
                label: "rolled_back with the old document",
                phase: Some(Phase::RolledBack),
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: true,
                expected: Decision::RemoveTerminalJournal,
            },
            Row {
                label: "rolled_back with a different document",
                phase: Some(Phase::RolledBack),
                new_hash: None,
                config_hash: Some("other"),
                plaintext: true,
                copy: false,
                terminal_ok: true,
                expected: Decision::Conflict(Conflict::RolledBackEvidenceMismatch),
            },
            Row {
                label: "journaled, config edited",
                phase: Some(Phase::Journaled),
                new_hash: None,
                config_hash: Some("other"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::Conflict(Conflict::ConfigEdited),
            },
            Row {
                label: "verified, config missing",
                phase: Some(Phase::Verified),
                new_hash: Some("new"),
                config_hash: None,
                plaintext: false,
                copy: true,
                terminal_ok: false,
                expected: Decision::Conflict(Conflict::ConfigEdited),
            },
        ];
        for row in rows {
            let journal = row.phase.map(|phase| journal(phase, row.new_hash));
            let decision = decide(State {
                journal: journal.as_ref(),
                config_hash: row.config_hash,
                plaintext_present: row.plaintext,
                pre_migration_present: row.copy,
                terminal_evidence_ok: row.terminal_ok,
            });
            assert_eq!(decision, row.expected, "{}", row.label);
        }
    }

    #[test]
    fn journal_roundtrips_and_rejects_unknown_fields() {
        let mut value = journal(Phase::ConfigRewritten, Some("new"));
        value.phase = Phase::Verified;
        let rendered = value.to_json().expect("renders");
        let parsed = Journal::from_json(rendered.as_bytes()).expect("parses");
        assert_eq!(parsed, value);
        let tampered = rendered.replace("\"schema\": ", "\"extra\": 1,\n  \"schema\": ");
        assert!(Journal::from_json(tampered.as_bytes()).is_err());
        // A journal written before the `preexisting` flag existed still reads:
        // the field defaults to "the migration owns this entry", which is the
        // pre-flag behaviour.
        let legacy = rendered.replace(",\n      \"preexisting\": false", "");
        let parsed = Journal::from_json(legacy.as_bytes()).expect("legacy journal parses");
        assert!(parsed.entries.iter().all(|entry| !entry.preexisting));
        let wrong_schema =
            rendered.replace(&format!("\"schema\": {JOURNAL_SCHEMA}"), "\"schema\": 9");
        assert!(Journal::from_json(wrong_schema.as_bytes()).is_err());
        let unknown_phase = rendered.replace("\"verified\"", "\"halfway\"");
        assert!(Journal::from_json(unknown_phase.as_bytes()).is_err());
    }

    #[test]
    fn terminal_phases_are_named() {
        assert!(Phase::Complete.is_terminal());
        assert!(Phase::RolledBack.is_terminal());
        for phase in [
            Phase::Journaled,
            Phase::EntriesCreated,
            Phase::ConfigRewritten,
            Phase::Verified,
        ] {
            assert!(!phase.is_terminal(), "{phase}");
            assert_eq!(Phase::parse(phase.as_str()), Some(phase));
        }
    }

    #[test]
    fn hashes_are_lowercase_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
