#![deny(unsafe_code)]

//! Automatic config-secret migration (design §5.9.2, §5.9.2a; slice S18).
//!
//! The rules run at the start of every command, before the command resolves its
//! configuration, before the value gate and before any approval session:
//!
//! 1. a journal whose phase is not terminal resumes that phase (§5.9.2a table);
//! 2. a terminal journal is evidence-checked, removed, and the rules re-run in
//!    the same startup, so a crash between the phase write and the journal
//!    removal never blocks a retry (rule 1b);
//! 3. without a journal, a `config.yaml` that carries a plaintext secret-bearing
//!    value starts G0.
//!
//! The journal is the authority and `config.yaml` is evidence. Every mutation
//! is ordered so that at least one plaintext copy of each secret exists at every
//! crash point (T-K10): the pre-migration copy is written before the config is
//! renamed, and deleted only after verification, a clean pre-push scan and one
//! further resolve.
//!
//! The identity is taken from the session cache or the allow-listed environment
//! passphrase — never from Touch ID, a TTY prompt or a GUI sheet: a startup
//! hook must not raise a system dialog. A locked vault therefore defers the
//! migration to the next command that can unlock without asking; the plaintext
//! config keeps working in the meantime (a plaintext value needs no resolution)
//! and `doctor` reports the pending state.

use std::{fs, io::Write, path::Path};

use symvault_core::config_secrets::{
    self, CONFIG_FILE, Decision, JOURNAL_FILE, Journal, JournalEntry, PRE_MIGRATION_FILE, Phase,
    REFERENCE_UNRESOLVED, SECRET_CONFLICT, SOURCE_CONFIG, SOURCE_PRE_MIGRATION,
};
use symvault_store::{Entry, Store, StoreError};
use zeroize::Zeroizing;

/// The marker file [`crash_point`] writes for the test that kills it.
const CRASH_MARKER: &str = ".config-secret-crash-point";
/// Exit code of a migration conflict (design §5.9.2: exit 9).
const CONFLICT_EXIT: u8 = 9;
/// Exit code of a configuration that cannot be read or parsed.
const CONFIG_EXIT: u8 = 6;

#[derive(Clone, Copy, Debug)]
enum MigrationReason {
    EvidenceConflict,
    TargetConflict,
    RollbackUnavailable,
    InvalidConfig,
    Failed,
}

/// A migration refusal; the reason determines both the shell and JSON codes.
#[derive(Debug)]
pub(crate) struct MigrationError {
    reason: MigrationReason,
    pub(crate) message: String,
}

impl MigrationError {
    fn new(reason: MigrationReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::new(MigrationReason::EvidenceConflict, message)
    }

    fn rollback_unavailable(message: impl Into<String>) -> Self {
        Self::new(MigrationReason::RollbackUnavailable, message)
    }

    fn config(message: impl Into<String>) -> Self {
        Self::new(MigrationReason::InvalidConfig, message)
    }

    fn general(message: impl Into<String>) -> Self {
        Self::new(MigrationReason::Failed, message)
    }

    pub(crate) fn exit_status(&self) -> u8 {
        match self.reason {
            MigrationReason::EvidenceConflict
            | MigrationReason::TargetConflict
            | MigrationReason::RollbackUnavailable => CONFLICT_EXIT,
            MigrationReason::InvalidConfig => CONFIG_EXIT,
            MigrationReason::Failed => 1,
        }
    }

    pub(crate) fn json_code(&self) -> &'static str {
        match self.reason {
            MigrationReason::EvidenceConflict => config_secrets::MIGRATION_CONFLICT,
            MigrationReason::TargetConflict => SECRET_CONFLICT,
            MigrationReason::RollbackUnavailable => config_secrets::ROLLBACK_UNAVAILABLE,
            MigrationReason::InvalidConfig => "config_invalid",
            MigrationReason::Failed => "migration_failed",
        }
    }
}

/// What a startup run did, for `doctor` and the evidence file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Report {
    /// Keys this run moved into the vault.
    pub(crate) migrated: Vec<String>,
    /// The journal phase the vault is left in, when a journal exists.
    pub(crate) phase: Option<Phase>,
    /// Why nothing ran, when nothing ran.
    pub(crate) deferred: Option<&'static str>,
    /// A terminal journal removed at rule 1b.
    pub(crate) terminal_journal_removed: bool,
    /// Paths the migration took out of the Git index (legacy tracked state).
    pub(crate) untracked: Vec<String>,
}

/// The state `doctor` reports without running anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Inspection {
    /// No config, no journal: nothing to report.
    Clear,
    /// A plaintext secret is still in `config.yaml`.
    PendingPlaintext(Vec<String>),
    /// A journal is open in this phase.
    Pending(Phase),
    /// Verification finished, the plaintext copy is still on disk.
    PreMigrationCopyPresent,
    /// A migration evidence conflict.
    Conflict(String),
    /// A G2 target already contains a different credential. Only keys are kept.
    TargetConflict(Vec<String>),
    /// G2 stays pending, but the read-only collision check could not finish.
    G2Unchecked(Box<Inspection>, &'static str),
    /// The document cannot be classified at all — a YAML construct outside the
    /// allow-list, a mapping entry the two parsers read differently, or more
    /// than one document (review S18-F11). `doctor` fails with this reason
    /// instead of reporting `none`, which used to be `unwrap_or_default()` on
    /// the classifier's error.
    Unclassifiable(String),
    /// The migration is settled, but the vault's Git history still contains a
    /// legacy plaintext `config.yaml` (review S18-I3).
    HistoryPlaintext(Vec<String>),
}

impl Inspection {
    /// One line for `doctor`; names keys, never values.
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Clear => "none".to_owned(),
            Self::PendingPlaintext(keys) => {
                format!("{} plaintext key(s) pending", keys.len())
            }
            Self::Pending(phase) => format!("journal phase {phase}"),
            Self::PreMigrationCopyPresent => {
                format!("{PRE_MIGRATION_FILE} present (0600)")
            }
            Self::Conflict(cause) => format!("conflict: {cause}"),
            Self::TargetConflict(keys) => {
                format!("conflict ({SECRET_CONFLICT}): {}", keys.join(", "))
            }
            Self::G2Unchecked(pending, reason) => format!(
                "{}; G2 collision check deferred: {reason}",
                pending.describe()
            ),
            Self::Unclassifiable(cause) => format!("unclassifiable config: {cause}"),
            Self::HistoryPlaintext(paths) => format!(
                "Git history still holds the pre-migration {}; rotate the migrated secrets and remove the path from history deliberately (this migration never rewrites history)",
                paths.join(", ")
            ),
        }
    }

    /// Whether `doctor` must fail.
    pub(crate) fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Conflict(_) | Self::TargetConflict(_) | Self::Unclassifiable(_)
        )
    }
}

/// Runs the startup rules for the vault the command addresses.
///
/// A vault that cannot be resolved (no `--vault`, a broken default profile) has
/// nothing to migrate; a hook must never turn that into a command failure.
pub(crate) fn startup(
    explicit: Option<&Path>,
    profile: Option<&str>,
) -> Result<(), MigrationError> {
    // Quiet: the command's own resolution is the load Go records, so this
    // earlier policy read must not repeat a loader warning.
    let Ok(vault) = crate::resolve_vault_quiet(explicit, profile) else {
        return Ok(());
    };
    run(&vault).map(|_| ())
}

/// Runs the startup rules against one vault directory.
pub(crate) fn run(vault: &Path) -> Result<Report, MigrationError> {
    let mut report = Report::default();
    // A crash marker is a test artefact; a later command removes it so the
    // throwaway vault (and any Git working tree) stays clean.
    if std::env::var_os("SYMVAULT_TEST_CRASH_AT").is_none() {
        let _ = fs::remove_file(vault.join(CRASH_MARKER));
    }
    // Rule 1b removes a terminal journal and re-evaluates; one re-entry is
    // enough because the removal is the only side effect of that pass.
    for pass in 0..2 {
        // The journal first: it decides whether an unreadable document is a
        // deferral (the command owns the failure) or a conflict (the evidence
        // check cannot be performed).
        let journal = read_journal(vault)?;
        let config_path = vault.join(CONFIG_FILE);
        let bytes = match read_optional(&config_path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                // Rule (1): the journal is the authority and `config.yaml` is
                // evidence. With a journal but no document, the evidence the
                // resume must check is gone, so the state is a conflict and
                // nothing is written or deleted (review S18-I2). Only "no
                // journal and no document" is genuinely nothing to do.
                if let Some(journal) = journal.as_ref() {
                    return Err(MigrationError::conflict(format!(
                        "config secret migration conflict ({}): {JOURNAL_FILE} records phase {} but {CONFIG_FILE} is missing; nothing was written or deleted",
                        config_secrets::MIGRATION_CONFLICT,
                        journal.phase
                    )));
                }
                return Ok(report);
            }
            Err(_error) if journal.is_none() => {
                report.deferred = Some("config.yaml cannot be read (the command reports it)");
                return Ok(report);
            }
            Err(error) => {
                return Err(MigrationError::conflict(format!(
                    "config secret migration conflict ({}): cannot read {CONFIG_FILE}: {error}",
                    config_secrets::MIGRATION_CONFLICT
                )));
            }
        };
        let hash = config_secrets::sha256_hex(&bytes);
        // A stream with more than one YAML document has no single
        // classification (review S18-F9): `config list` refuses it, and a
        // migration that acted on the first document would leave every later
        // one untouched while the journal claimed the work was done. Refused
        // with no journal, no copy, no entry and no rewrite.
        if config_secrets::is_multi_document(&bytes).unwrap_or(false) {
            return Err(MigrationError::conflict(format!(
                "config secret migration conflict ({}): {}; nothing was written or deleted",
                config_secrets::MIGRATION_CONFLICT,
                config_secrets::MULTI_DOCUMENT_CAUSE
            )));
        }
        let candidates = match config_secrets::plaintext_candidates(&bytes) {
            Ok(candidates) => candidates,
            // A document the classifier cannot read is the command's own
            // failure to report (`config list` refuses it too); without a
            // journal there is nothing the migration could safely do. With a
            // journal the evidence check is mandatory, so it is a conflict.
            Err(_cause) if journal.is_none() => {
                report.deferred = Some(
                    "config.yaml cannot be analysed for secret-bearing keys (the command reports it)",
                );
                return Ok(report);
            }
            Err(cause) => {
                return Err(MigrationError::conflict(format!(
                    "config secret migration conflict ({}): cannot analyse {CONFIG_FILE}: {cause}",
                    config_secrets::MIGRATION_CONFLICT
                )));
            }
        };
        // A symlinked or non-regular rollback copy is refused rather than read:
        // `is_file()` would follow the link (review S18-C1/C2).
        let pre_migration_present = matches!(
            artifact_state(&vault.join(PRE_MIGRATION_FILE), PRE_MIGRATION_FILE)?,
            Artifact::File
        );

        // The `complete` evidence needs the vault open; evaluate it only then.
        let mut terminal_evidence_ok = false;
        if journal.as_ref().is_some_and(|j| j.phase == Phase::Complete) {
            let Some(vault_session) = open_vault(vault)? else {
                report.deferred = Some(
                    "vault locked (a terminal journal is checked on the next unlocked command)",
                );
                return Ok(report);
            };
            terminal_evidence_ok = references_resolve(&vault_session, &bytes, journal.as_ref())?;
        }

        let decision = config_secrets::decide(config_secrets::State {
            journal: journal.as_ref(),
            config_hash: Some(&hash),
            plaintext_present: !candidates.is_empty(),
            pre_migration_present,
            terminal_evidence_ok,
        });
        report.phase = journal.as_ref().map(|journal| journal.phase);

        // C1: a journal that survives `validate` must still describe *this*
        // document before any resume, rollback or terminal removal runs. A
        // journal whose keys the config does not carry cannot name entries this
        // vault owns, so it is a conflict with no mutation.
        if let Some(journal) = journal.as_ref()
            && !matches!(decision, Decision::Idle | Decision::Conflict(_))
            && let Err(cause) = config_secrets::check_journal_binding(journal, &bytes)
        {
            return Err(MigrationError::conflict(format!(
                "config secret migration conflict ({}): {cause}; nothing was written or deleted",
                config_secrets::MIGRATION_CONFLICT
            )));
        }

        match decision {
            Decision::Idle => return Ok(report),
            Decision::Conflict(conflict) => {
                let reason = match conflict {
                    config_secrets::Conflict::RollbackUnavailable => {
                        MigrationReason::RollbackUnavailable
                    }
                    _ => MigrationReason::EvidenceConflict,
                };
                return Err(MigrationError::new(
                    reason,
                    format!(
                        "config secret migration conflict ({}): {}; nothing was written or deleted, run 'symvault doctor'",
                        conflict.reason(),
                        conflict_cause(conflict, journal.as_ref())
                    ),
                ));
            }
            Decision::RemoveTerminalJournal => {
                if pass > 0 {
                    // The re-evaluation must never loop: a journal that comes
                    // back after removal means somebody is writing one.
                    return Err(MigrationError::conflict(format!(
                        "config secret migration conflict ({}): the terminal journal reappeared after removal",
                        config_secrets::MIGRATION_CONFLICT
                    )));
                }
                report.terminal_journal_removed = true;
                remove_file(&vault.join(JOURNAL_FILE))?;
                continue;
            }
            Decision::Start => {
                let Some(vault_session) = open_vault_for(vault, true)? else {
                    report.deferred = Some(
                        "vault locked (config secrets stay plaintext until a command can unlock)",
                    );
                    return Ok(report);
                };
                let mut journal = Journal::journaled(hash.clone());
                migrate(
                    &vault_session,
                    vault,
                    &bytes,
                    candidates,
                    &mut journal,
                    &mut report,
                )?;
                return Ok(report);
            }
            Decision::ResumeFromG2
            | Decision::ResumeFromG3
            | Decision::ResumeFromG4
            | Decision::ResumeFromG4NoRollback
            | Decision::ResumeFromG6 => {
                let Some(vault_session) = open_vault_for(vault, true)? else {
                    report.deferred = Some(
                        "vault locked (the pending journal resumes on the next unlocked command)",
                    );
                    return Ok(report);
                };
                let journal = journal.expect("a resume decision implies a journal");
                resume(&vault_session, vault, decision, journal, &mut report)?;
                return Ok(report);
            }
        }
    }
    Ok(report)
}

fn conflict_cause(conflict: config_secrets::Conflict, journal: Option<&Journal>) -> String {
    match conflict {
        config_secrets::Conflict::ConfigEdited => {
            let keys = journal
                .map(|journal| {
                    journal
                        .references()
                        .into_iter()
                        .map(|(key, _, _)| key)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            format!(
                "{CONFIG_FILE} matches neither the journaled old nor the new document (keys: {})",
                keys.join(", ")
            )
        }
        config_secrets::Conflict::TerminalEvidenceMismatch => {
            "a completed migration no longer resolves from the journal".to_owned()
        }
        config_secrets::Conflict::RolledBackEvidenceMismatch => {
            format!(
                "a rolled-back migration left {CONFIG_FILE} different from the journaled document"
            )
        }
        config_secrets::Conflict::RollbackUnavailable => format!(
            "the migration was interrupted after the rewrite and {PRE_MIGRATION_FILE} is missing"
        ),
    }
}

/// G0 preflight: the migration's own artefacts must be private.
///
/// The design's "0600 check" (G0) is enforced where it matters — on the journal,
/// the plaintext copy and the staged rewrite — rather than by refusing a user
/// document whose mode the operator chose. `safeio::write_atomic` writes 0600;
/// re-reading the mode catches a platform or umask that would widen it, before
/// the file can hold anything worth protecting.
#[cfg(unix)]
fn ensure_private(path: &Path, label: &str) -> Result<(), MigrationError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .map_err(|error| MigrationError::general(format!("cannot inspect {label}: {error}")))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(MigrationError::conflict(format!(
            "{label} was created with mode {mode:o}; the migration needs 0600 and refuses to continue"
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private(_path: &Path, _label: &str) -> Result<(), MigrationError> {
    Ok(())
}

fn read_journal(vault: &Path) -> Result<Option<Journal>, MigrationError> {
    let path = vault.join(JOURNAL_FILE);
    // The journal drives reads, writes and deletes: a symlink here would let the
    // document be read from outside the vault (review S18-C1).
    match artifact_state(&path, JOURNAL_FILE)? {
        Artifact::Absent => return Ok(None),
        Artifact::File => {}
    }
    let bytes = fs::read(&path).map_err(|error| {
        MigrationError::conflict(format!("cannot read {JOURNAL_FILE}: {error}"))
    })?;
    Journal::from_json(&bytes).map(Some).map_err(|cause| {
        MigrationError::conflict(format!("config secret migration conflict: {cause}"))
    })
}

/// What one fixed migration artefact name is on disk.
enum Artifact {
    Absent,
    /// A regular file the migration may read.
    File,
}

/// Classifies one of the migration's fixed artefact names without following a
/// symlink.
///
/// The names are constants ([`CONFIG_FILE`], [`PRE_MIGRATION_FILE`],
/// [`JOURNAL_FILE`]), so the path is always inside the vault; this check refuses
/// the remaining escape, a symlink that points the *name* elsewhere.
fn artifact_state(path: &Path, label: &str) -> Result<Artifact, MigrationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(Artifact::File),
        Ok(metadata) => Err(MigrationError::conflict(format!(
            "config secret migration conflict ({}): {label} is not a regular file ({}); the migration refuses to follow it",
            config_secrets::MIGRATION_CONFLICT,
            if metadata.file_type().is_symlink() {
                "a symlink"
            } else if metadata.is_dir() {
                "a directory"
            } else {
                "a special file"
            }
        ))),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            // A vault path that is a regular file (an operator mistake such as
            // `--vault ./config.yaml`) has no artefacts: the command reports its
            // own error, exactly as it did before this slice (ADR 0047 row 20).
            Ok(Artifact::Absent)
        }
        Err(error) => Err(MigrationError::conflict(format!(
            "cannot inspect {label}: {error}"
        ))),
    }
}

/// Reads the journal's plaintext source: one of the two fixed names, checked to
/// be a regular file.
fn read_plaintext_source(vault: &Path, source: &str) -> Result<Option<Vec<u8>>, MigrationError> {
    let name = plaintext_source_name(source)?;
    if matches!(artifact_state(&vault.join(name), name)?, Artifact::Absent) {
        return Ok(None);
    }
    read_optional(&vault.join(name))
        .map_err(|error| MigrationError::conflict(format!("cannot read {name}: {error}")))
}

/// The fixed file a journal's `plaintext_source` names.
///
/// [`Journal::validate`] already refuses anything else; mapping the name through
/// a constant keeps the join itself free of journal-controlled text.
fn plaintext_source_name(source: &str) -> Result<&'static str, MigrationError> {
    match source {
        SOURCE_CONFIG => Ok(CONFIG_FILE),
        SOURCE_PRE_MIGRATION => Ok(PRE_MIGRATION_FILE),
        other => Err(MigrationError::conflict(format!(
            "config secret migration conflict ({}): the journal names {other:?} as its plaintext source",
            config_secrets::MIGRATION_CONFLICT
        ))),
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    symvault_sync::safeio::write_atomic(path, bytes).map_err(|error| error.to_string())
}

fn remove_file(path: &Path) -> Result<(), MigrationError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(MigrationError::general(format!(
            "cannot remove {}: {error}",
            path.display()
        ))),
    }
}

fn write_journal(vault: &Path, journal: &Journal) -> Result<(), MigrationError> {
    // A journal this process would refuse to read back must never reach disk:
    // the sanity of the document is part of the same contract the reader
    // enforces (review S18-C1).
    journal.validate().map_err(|cause| {
        MigrationError::general(format!("cannot record the migration journal: {cause}"))
    })?;
    let rendered = journal
        .to_json()
        .map_err(|cause| MigrationError::general(format!("cannot render the journal: {cause}")))?;
    write_private(&vault.join(JOURNAL_FILE), rendered.as_bytes()).map_err(|error| {
        MigrationError::general(format!("cannot write {JOURNAL_FILE}: {error}"))
    })?;
    ensure_private(&vault.join(JOURNAL_FILE), JOURNAL_FILE)
}

/// An open vault and the identity the store was opened with.
pub(crate) struct VaultSession {
    pub(crate) store: Store,
    pub(crate) identity: symvault_crypto::Identity,
}

/// Opens the vault with an identity that needs no prompt.
///
/// `require_identity` distinguishes "cannot migrate anything" from "nothing to
/// migrate into": without `identity.age` there is no vault to write to, and the
/// rules leave the plaintext config alone (there is no encrypted store whose
/// value could replace it).
fn open_vault_for(
    vault: &Path,
    _require_identity: bool,
) -> Result<Option<VaultSession>, MigrationError> {
    if !vault.join("identity.age").is_file() {
        return Ok(None);
    }
    let Some(identity) = promptless_identity(vault) else {
        return Ok(None);
    };
    let store = Store::open_with_legacy_migration(vault, &identity)
        .map_err(|error| MigrationError::general(format!("cannot open the vault: {error}")))?;
    Ok(Some(VaultSession { store, identity }))
}

/// [`open_vault_for`] for the callers that already decided a store is required.
fn open_vault(vault: &Path) -> Result<Option<VaultSession>, MigrationError> {
    open_vault_for(vault, true)
}

/// The session-cache identity, else the allow-listed environment passphrase.
///
/// Deliberately no Touch ID, no TTY read and no GUI sheet: the hook runs before
/// every command, and an upgrade must never greet the user with a dialog.
fn promptless_identity(vault: &Path) -> Option<symvault_crypto::Identity> {
    if let Some(identity) = cached_identity(vault) {
        return Some(identity);
    }
    let config_bytes = fs::read(vault.join(CONFIG_FILE)).ok()?;
    let passphrase =
        crate::session_input::unlock_passphrase_noninteractive(&config_bytes, false).ok()?;
    let data = fs::read(vault.join("identity.age")).ok()?;
    crate::identity_error::open_identity(vault, &data, passphrase.as_bytes()).ok()
}

fn cached_identity(vault: &Path) -> Option<symvault_crypto::Identity> {
    // Issue #1648: a hardened vault has no legacy identity cache. The helper
    // session is its only identity source, and `locked` must not fall through
    // to a legacy read (T-HK12).
    match crate::hardened_session::hardened_any(vault) {
        Ok(true) => return crate::hardened_session::identity_any(vault).ok().flatten(),
        Ok(false) => {}
        // An unreadable record is refused by the product preflight; never guess.
        Err(_) => return None,
    }
    let runtime = crate::runtime_session_manager();
    let cached = Zeroizing::new(runtime.manager.load_identity(vault.to_str()?, false).ok()?);
    let text = std::str::from_utf8(&cached).ok()?;
    symvault_crypto::parse_identity(text.trim()).ok()
}

/// No cache refresh, env-use warning or legacy identity healing from doctor.
fn inspection_identity(vault: &Path, config: &[u8]) -> Option<symvault_crypto::Identity> {
    cached_identity(vault).or_else(|| {
        env_identity_without_healing(config, || fs::read(vault.join("identity.age")).ok())
    })
}

#[allow(
    clippy::disallowed_methods,
    reason = "resolve an env-supplied identity without healing or entry reads"
)]
fn env_identity_without_healing(
    config: &[u8],
    read_envelope: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<symvault_crypto::Identity> {
    if !crate::session_input::env_passphrase_selected(config) {
        return None;
    }
    let passphrase = Zeroizing::new(std::env::var("SYMVAULT_PASSPHRASE").ok()?);
    let data = read_envelope()?;
    symvault_crypto::decrypt_identity(
        &data,
        &symvault_crypto::SecretBytes::new(passphrase.as_bytes()),
    )
    .ok()
}

/// `config migrate-secrets` (design §5.9.2): run the rules now and report.
///
/// The command is the explicit form of the startup rule and has no gate: the
/// migration must run before any approval exists, and it prints key names and
/// phases only — never a value.
pub(crate) fn command(vault: &Path, json: bool, quiet: bool) -> Result<(), (u8, String)> {
    // The explicit migration is a write path, so a document outside the
    // classifier's allow-list refuses instead of reporting "nothing to
    // migrate" (review S18-F6/F7/F8): an opaque node may hold plaintext values
    // nobody can name, and only a classification may move or skip them.
    if let Ok(bytes) = fs::read(vault.join(CONFIG_FILE)) {
        if let Ok(opaque) = config_secrets::opaque_nodes(&bytes)
            && let Some(first) = opaque.first()
        {
            let where_ = if first.is_empty() {
                "the document root".to_owned()
            } else {
                format!("{first:?}")
            };
            return Err((
                CONFLICT_EXIT,
                format!(
                    "config secret migration conflict ({}): {CONFIG_FILE} holds a YAML construct \
                     the secret classifier does not understand at {where_}; nothing was written or \
                     deleted",
                    config_secrets::MIGRATION_CONFLICT
                ),
            ));
        }
        // Any other classification failure is the explicit command's to refuse
        // (review S18-F9): `run` defers a document it cannot analyse so the
        // command that reports the failure keeps its own error, but this
        // command *is* the migration and has nothing else to report, so
        // "deferred" would be a success-shaped answer for a config nothing can
        // be moved out of — a multi-document stream in particular.
        if let Err(cause) = config_secrets::plaintext_candidates(&bytes) {
            return Err((
                CONFLICT_EXIT,
                format!(
                    "config secret migration conflict ({}): {CONFIG_FILE} cannot be classified \
                     ({cause}); nothing was written or deleted",
                    config_secrets::MIGRATION_CONFLICT
                ),
            ));
        }
    }
    let report = run(vault).map_err(|error| (error.exit_status(), error.message))?;
    if quiet {
        return Ok(());
    }
    let mut out = String::new();
    if json {
        let report_json = serde_json::json!({
            "migrated": report.migrated,
            "phase": report.phase.map(Phase::as_str),
            "deferred": report.deferred,
            "terminal_journal_removed": report.terminal_journal_removed,
            "untracked": report.untracked,
        });
        out.push_str(&report_json.to_string());
        out.push('\n');
    } else {
        for key in &report.migrated {
            out.push_str(&format!("migrated: {key}\n"));
        }
        match report.phase {
            Some(phase) => out.push_str(&format!("phase: {phase}\n")),
            None => out.push_str("phase: none\n"),
        }
        if let Some(reason) = report.deferred {
            out.push_str(&format!("deferred: {reason}\n"));
        }
        if report.terminal_journal_removed {
            out.push_str("terminal journal: removed after its evidence check\n");
        }
        for path in &report.untracked {
            out.push_str(&format!("untracked: {path}\n"));
        }
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|error| (1, format!("cannot write the report: {error}")))
}

/// G0–G6 for a config that still holds plaintext secrets.
fn migrate(
    session: &VaultSession,
    vault: &Path,
    original: &[u8],
    candidates: Vec<config_secrets::Candidate>,
    journal: &mut Journal,
    report: &mut Report,
) -> Result<(), MigrationError> {
    crate::config_secret_migration::crash_point(vault, "after_g0");
    // G1: the journal first, so a crash in G2 is attributable.
    write_journal(vault, journal)?;
    crate::config_secret_migration::crash_point(vault, "after_g1");
    create_entries(session, vault, journal, &candidates)?;
    journal.phase = Phase::EntriesCreated;
    write_journal(vault, journal)?;
    crate::config_secret_migration::crash_point(vault, "after_g2");
    // A G3 failure after the copy is kept rolls back through G7 (T-K8: the
    // injected G3 failure deletes only the journaled entries and restores the
    // plaintext document).
    if let Err(cause) = rewrite_config(session, vault, journal, original, &candidates) {
        return rollback(session, vault, journal, cause);
    }
    verify(session, vault, journal, report, PlaintextSource::Required)?;
    cleanup(session, vault, journal, report)?;
    Ok(())
}

/// The resume half of §5.9.2a.
fn resume(
    session: &VaultSession,
    vault: &Path,
    decision: Decision,
    mut journal: Journal,
    report: &mut Report,
) -> Result<(), MigrationError> {
    report.phase = Some(journal.phase);
    // `config_rewritten` without the copy is the documented G4-without-rollback
    // row (§5.9.2a; design.md:441): there is no plaintext left to compare
    // against, so resolution alone is the evidence and a failure is
    // `config_secret_rollback_unavailable` (review S18-I4).
    if matches!(
        decision,
        Decision::ResumeFromG2 | Decision::ResumeFromG3 | Decision::ResumeFromG4
    ) {
        // The plaintext document the journal points at is the byte-exact
        // source; after G3 that is the pre-migration copy.
        let source = read_plaintext_source(vault, &journal.plaintext_source)?;
        let Some(source) = source else {
            return Err(MigrationError::conflict(format!(
                "config secret migration conflict ({}): {} is missing",
                config_secrets::MIGRATION_CONFLICT,
                journal.plaintext_source
            )));
        };
        let candidates = config_secrets::plaintext_candidates(&source).map_err(|cause| {
            MigrationError::conflict(format!(
                "config secret migration conflict ({}): {}",
                config_secrets::MIGRATION_CONFLICT,
                cause
            ))
        })?;
        if decision == Decision::ResumeFromG2 {
            create_entries(session, vault, &mut journal, &candidates)?;
            // G2 of the resumed run is finished: record the phase the resume
            // table names (ADR 0047 row 12), so a kill inside the following G3
            // is attributable to G3 rather than looking like a killed G1.
            journal.phase = Phase::EntriesCreated;
            write_journal(vault, &journal)?;
        }
        if matches!(decision, Decision::ResumeFromG2 | Decision::ResumeFromG3) {
            rewrite_config(session, vault, &mut journal, &source, &candidates)?;
        }
    }
    if decision != Decision::ResumeFromG6 {
        // Only the documented no-copy row may verify resolution-only; every
        // other resume brings the plaintext source it must compare against.
        let requirement = if decision == Decision::ResumeFromG4NoRollback {
            PlaintextSource::Optional
        } else {
            PlaintextSource::Required
        };
        verify(session, vault, &mut journal, report, requirement)?;
    }
    cleanup(session, vault, &journal, report)?;
    Ok(())
}

/// G2: create every entry before the config changes (design §5.9.2).
///
/// Each `write_new_entry` takes the vault's cross-process write lock for its own
/// atomic create, so the journal bookkeeping stays outside it: taking the lock
/// here as well would nest it (the manifest update inside `write_new_entry`
/// acquires the same lock) and stall until the 30 s acquisition deadline.
fn create_entries(
    session: &VaultSession,
    vault: &Path,
    journal: &mut Journal,
    candidates: &[config_secrets::Candidate],
) -> Result<(), MigrationError> {
    for candidate in candidates {
        // A resumed run re-reads the journal: an entry this journal already
        // recorded as created is not written again.
        if journal
            .entry_for(&candidate.key)
            .is_some_and(|entry| entry.created && entry.path == candidate.path)
        {
            continue;
        }
        match existing_field_value(
            &session.store,
            &session.identity,
            &candidate.path,
            candidate.field,
        ) {
            Ok(Some(existing)) => {
                if existing != candidate.value.as_str() {
                    return Err(conflict_for(candidate));
                }
                // Byte-identical and already present: G2 skips the write, but
                // the journal still records the key so the rewrite and the
                // verification cover it. Whether the migration *owns* the entry
                // decides what a later rollback may delete (review S18-I1): a
                // journal that already names this path without `preexisting`
                // recorded it before the write, so a crash between the write and
                // the bookkeeping must not turn the entry into somebody else's
                // data and leave it behind on rollback.
                let owned = journal
                    .entry_for(&candidate.key)
                    .is_some_and(|entry| entry.path == candidate.path && !entry.preexisting);
                record_entry(
                    vault,
                    journal,
                    &candidate.key,
                    candidate.path.as_str(),
                    candidate.field,
                    true,
                    !owned,
                )?;
            }
            Ok(None) => {
                // Record the path before the write, so a partial G2 is always
                // attributable (design §5.9.2 G2).
                record_entry(
                    vault,
                    journal,
                    &candidate.key,
                    candidate.path.as_str(),
                    candidate.field,
                    false,
                    false,
                )?;
                let mut entry = Entry::default();
                entry.data.insert(
                    candidate.field.to_owned(),
                    serde_json::Value::String(candidate.value.to_string()),
                );
                if let Err(error) =
                    session
                        .store
                        .write_new_entry(&candidate.path, &entry, &session.identity)
                {
                    // A concurrent writer may have created the entry between the
                    // read and the write: an identical value is adopted (it is
                    // then somebody else's to keep), a different one is the
                    // documented conflict.
                    match existing_field_value(
                        &session.store,
                        &session.identity,
                        &candidate.path,
                        candidate.field,
                    ) {
                        Ok(Some(existing)) if existing == candidate.value.as_str() => {
                            record_entry(
                                vault,
                                journal,
                                &candidate.key,
                                candidate.path.as_str(),
                                candidate.field,
                                true,
                                true,
                            )?;
                            continue;
                        }
                        Ok(Some(_)) => return Err(conflict_for(candidate)),
                        _ => {
                            return Err(MigrationError::general(format!(
                                "cannot write {}: {error}",
                                candidate.path
                            )));
                        }
                    }
                }
                // A kill here leaves an entry the journal still calls "possibly
                // absent": the resume must treat it as its own pre-existing
                // value rather than writing it again.
                crash_point(vault, "after_entry_write");
                if let Some(record) = journal
                    .entries
                    .iter_mut()
                    .find(|entry| entry.key == candidate.key)
                {
                    record.created = true;
                }
                write_journal(vault, journal)?;
                crash_point(vault, "after_entry");
            }
            Err(error) => {
                return Err(MigrationError::general(format!(
                    "cannot read {}: {error}",
                    candidate.path
                )));
            }
        }
    }
    Ok(())
}

/// The documented refusal for an entry that already holds another value.
fn conflict_for(candidate: &config_secrets::Candidate) -> MigrationError {
    MigrationError::new(
        MigrationReason::TargetConflict,
        format!(
            "config secret conflict ({SECRET_CONFLICT}): {} already holds a different value for {}; nothing was overwritten",
            candidate.key, candidate.path
        ),
    )
}

/// Records one key in the journal and persists it before the caller acts.
fn record_entry(
    vault: &Path,
    journal: &mut Journal,
    key: &str,
    path: &str,
    field: &str,
    created: bool,
    preexisting: bool,
) -> Result<(), MigrationError> {
    journal.entries.retain(|entry| entry.key != key);
    journal.entries.push(JournalEntry {
        key: key.to_owned(),
        path: path.to_owned(),
        field: field.to_owned(),
        created,
        preexisting,
    });
    write_journal(vault, journal)
}

/// The stored string of one field, or `None` when the entry or field is absent.
#[allow(
    clippy::disallowed_methods,
    reason = "internal migration collision comparison; do not print the value"
)]
fn existing_field_value(
    store: &Store,
    identity: &symvault_crypto::Identity,
    path: &str,
    field: &str,
) -> Result<Option<String>, StoreError> {
    match store.get(path, identity) {
        Ok(entry) => Ok(field_value(&entry, field)),
        Err(StoreError::EntryNotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "compare a migration field value in memory; no output sink"
)]
fn field_value(entry: &Entry, field: &str) -> Option<String> {
    entry
        .data
        .get(field)
        .map(|value| match value.expose_secret() {
            serde_json::Value::String(text) => text.clone(),
            other => other.to_string(),
        })
}

/// G3: keep the plaintext copy, rewrite every value to its reference, rename.
fn rewrite_config(
    _session: &VaultSession,
    vault: &Path,
    journal: &mut Journal,
    original: &[u8],
    candidates: &[config_secrets::Candidate],
) -> Result<(), MigrationError> {
    let config_path = vault.join(CONFIG_FILE);
    // A stale staging file from a crash during the previous rename is removed
    // before this run stages its own, so the vault never accumulates them.
    remove_stale_staging(vault);
    let replacements: Vec<(String, String)> = candidates
        .iter()
        .map(|candidate| (candidate.key.clone(), candidate.reference()))
        .collect();
    let borrowed: Vec<(&str, &str)> = replacements
        .iter()
        .map(|(key, reference)| (key.as_str(), reference.as_str()))
        .collect();
    let rewritten = config_secrets::rewrite_values(original, &borrowed).map_err(|cause| {
        MigrationError::config(format!("cannot rewrite {CONFIG_FILE}: {cause}"))
    })?;
    let rewritten = canonical_config_bytes(&rewritten)?;

    // 1. The plaintext copy, 0600, before anything of the original is lost.
    write_private(&vault.join(PRE_MIGRATION_FILE), original).map_err(|error| {
        MigrationError::general(format!("cannot write {PRE_MIGRATION_FILE}: {error}"))
    })?;
    ensure_private(&vault.join(PRE_MIGRATION_FILE), PRE_MIGRATION_FILE)?;

    // 2. Record the rewritten document's hash and the copy as the plaintext
    // source *before* the rename. A kill between the rename and the phase write
    // then leaves a `config.yaml` whose hash the journal already names, so the
    // resume decides by hash (§5.9.2a, T-K10) instead of reporting an edit that
    // never happened. The phase stays `entries_created` until the rename.
    journal.new_hash = Some(config_secrets::sha256_hex(&rewritten));
    journal.plaintext_source = PRE_MIGRATION_FILE.to_owned();
    mark_entries_created(journal);
    write_journal(vault, journal)?;
    if fail_point("g3") {
        return Err(MigrationError::general(
            "injected failure at G3 (SYMVAULT_TEST_FAIL_AT)",
        ));
    }

    // 3. Stage the new document beside the config, fsync, then rename.
    let staged = vault.join(format!(".{CONFIG_FILE}.tmp-{}", std::process::id()));
    write_private(&staged, &rewritten)
        .map_err(|error| MigrationError::general(format!("cannot write {CONFIG_FILE}: {error}")))?;
    ensure_private(&staged, "the staged config")?;
    fs::rename(&staged, &config_path).map_err(|error| {
        let _ = fs::remove_file(&staged);
        MigrationError::general(format!("cannot replace {CONFIG_FILE}: {error}"))
    })?;

    // The rename is the one non-atomic step of G3: a kill here leaves the new
    // document on disk under the old phase, which is exactly the state the
    // recorded hash makes resumable.
    crash_point(vault, "after_rename");
    journal.phase = Phase::ConfigRewritten;
    write_journal(vault, journal)?;
    crash_point(vault, "after_g3");
    Ok(())
}

/// Records a resumed G2's keys in the journal so a later rollback knows them.
fn mark_entries_created(journal: &mut Journal) {
    for entry in &mut journal.entries {
        entry.created = true;
    }
}

fn remove_stale_staging(vault: &Path) {
    let prefix = format!(".{CONFIG_FILE}.tmp-");
    let Ok(entries) = fs::read_dir(vault) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// The canonical two-space form `config set` writes, with a final newline.
fn canonical_config_bytes(bytes: &[u8]) -> Result<Vec<u8>, MigrationError> {
    let source = std::str::from_utf8(bytes)
        .map_err(|_| MigrationError::config(format!("{CONFIG_FILE} is not valid UTF-8")))?;
    let mut rendered = crate::config::canonical_config_text(source);
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered.into_bytes())
}

/// Whether G4 must compare against the plaintext source the journal names.
///
/// Only the documented `config_rewritten`-without-copy row (§5.9.2a,
/// design.md:441; review S18-I4/F3) may verify without one. Every other state
/// has, or must have, the document the journal recorded, and a missing,
/// unreadable or replaced source fails closed instead of silently degrading
/// into resolution-only verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlaintextSource {
    /// G4 of this run and every resume row but one: the source is evidence.
    Required,
    /// `ResumeFromG4NoRollback`: the copy is legitimately absent.
    Optional,
}

impl PlaintextSource {
    /// Applies the rule to one source read.
    ///
    /// An error is never "no copy": it is the same conflict the caller would
    /// report for an unreadable document.
    fn resolve(
        self,
        read: Result<Option<Vec<u8>>, MigrationError>,
        name: &str,
    ) -> Result<Option<Vec<u8>>, MigrationError> {
        match read {
            Ok(Some(bytes)) => Ok(Some(bytes)),
            Ok(None) if self == Self::Optional => Ok(None),
            Ok(None) => Err(MigrationError::conflict(format!(
                "config secret migration conflict ({}): {name} is missing and {CONFIG_FILE} was rewritten; \
                 nothing was written or deleted, the entries and the journal are kept for 'symvault doctor'",
                config_secrets::MIGRATION_CONFLICT
            ))),
            Err(error) => Err(error),
        }
    }
}

/// The plaintext candidates a journaled document must still carry.
///
/// G4's byte comparison is only evidence when the source still holds every
/// value the journal recorded (review S18-F3): a document that parses but no
/// longer carries a journaled key would otherwise compare nothing and pass.
fn plaintext_evidence(
    bytes: &[u8],
    journal: &Journal,
) -> Result<Vec<config_secrets::Candidate>, String> {
    let candidates = config_secrets::plaintext_candidates(bytes)
        .map_err(|cause| format!("the plaintext source cannot be read back: {cause}"))?;
    for entry in &journal.entries {
        if !candidates
            .iter()
            .any(|candidate| candidate.key == entry.key)
        {
            return Err(format!(
                "the plaintext source no longer holds the value of {}",
                entry.key
            ));
        }
    }
    Ok(candidates)
}

/// G4/G5: the config parses, every reference resolves, the values match, the
/// document validates. A failure rolls back (G7) through the pre-migration copy.
fn verify(
    session: &VaultSession,
    vault: &Path,
    journal: &mut Journal,
    report: &mut Report,
    requirement: PlaintextSource,
) -> Result<(), MigrationError> {
    let config_path = vault.join(CONFIG_FILE);
    let bytes = read_optional(&config_path)
        .map_err(|error| MigrationError::config(format!("cannot read {CONFIG_FILE}: {error}")))?
        .ok_or_else(|| {
            MigrationError::config(format!("{CONFIG_FILE} is missing after the rewrite"))
        })?;
    // The plaintext source, when this state must have one. A missing source is
    // only the documented G4-without-rollback path (`source: None` ⇒ resolution
    // is the only evidence); every read or type error is a conflict.
    let name = plaintext_source_name(&journal.plaintext_source)?;
    let source = requirement.resolve(
        read_plaintext_source(vault, &journal.plaintext_source),
        name,
    )?;
    // The source is evidence only when it still carries every journaled value.
    // This runs before the injected-failure hook and outside the rollback path:
    // a copy that is not the recorded document must be reported as that
    // conflict, not as a rollback refusal (review S18-F3).
    let plaintext = match source.as_deref() {
        Some(bytes) => Some(plaintext_evidence(bytes, journal).map_err(|cause| {
            MigrationError::conflict(format!(
                "config secret migration conflict ({}): {cause}; nothing was written or deleted, \
                 the entries and the journal are kept for 'symvault doctor'",
                config_secrets::MIGRATION_CONFLICT
            ))
        })?),
        None => None,
    };
    if fail_point("g4") {
        return rollback(
            session,
            vault,
            journal,
            MigrationError::config("injected failure at G4 (SYMVAULT_TEST_FAIL_AT)"),
        );
    }
    let result = verify_inner(session, vault, &bytes, plaintext.as_deref(), journal);
    match result {
        Ok(()) => {
            journal.phase = Phase::Verified;
            write_journal(vault, journal)?;
            report.phase = Some(Phase::Verified);
            report.migrated = journal
                .entries
                .iter()
                .map(|entry| entry.key.clone())
                .collect();
            crash_point(vault, "after_g4");
            Ok(())
        }
        Err(cause) => rollback(session, vault, journal, cause),
    }
}

fn verify_inner(
    session: &VaultSession,
    vault: &Path,
    bytes: &[u8],
    plaintext: Option<&[config_secrets::Candidate]>,
    journal: &Journal,
) -> Result<(), MigrationError> {
    // (a) the document parses and validates.
    let config = symvault_core::config::Config::load_from_bytes(bytes).map_err(|error| {
        MigrationError::config(format!(
            "{CONFIG_FILE} does not load after the rewrite: {error}"
        ))
    })?;
    let violations = config.validate();
    if !violations.is_empty() {
        return Err(MigrationError::config(format!(
            "{CONFIG_FILE} is invalid after the rewrite: {}",
            violations.join("; ")
        )));
    }
    // (b) every journaled key holds its reference.
    let expected: Vec<(String, String)> = journal
        .entries
        .iter()
        .map(|entry| {
            (
                entry.key.clone(),
                config_secrets::reference_for(&entry.path, &entry.field),
            )
        })
        .collect();
    for (key, reference) in &expected {
        let stored = lookup_scalar(bytes, key)?;
        if &stored != reference {
            return Err(MigrationError::config(format!(
                "{CONFIG_FILE} does not hold the reference for {key} after the rewrite"
            )));
        }
    }
    // (c) every reference resolves, and each resolved value is byte-identical
    // to what the plaintext document carried. Nothing is printed.
    if let Some(plaintext) = plaintext {
        for candidate in plaintext {
            let entry = journal.entry_for(&candidate.key).ok_or_else(|| {
                MigrationError::config(format!(
                    "the journal does not cover {} after the rewrite",
                    candidate.key
                ))
            })?;
            if entry.path != candidate.path {
                return Err(MigrationError::config(format!(
                    "the journal records a different entry for {}",
                    candidate.key
                )));
            }
            let resolved =
                existing_field_value(&session.store, &session.identity, &entry.path, &entry.field)
                    .map_err(|error| {
                        MigrationError::config(format!(
                            "{} does not resolve ({REFERENCE_UNRESOLVED}): {error}",
                            entry.path
                        ))
                    })?;
            let Some(resolved) = resolved else {
                return Err(MigrationError::config(format!(
                    "{} does not resolve ({REFERENCE_UNRESOLVED})",
                    entry.path
                )));
            };
            if resolved != *candidate.value {
                return Err(MigrationError::config(format!(
                    "{} resolves to a different value than {CONFIG_FILE} carried",
                    entry.path
                )));
            }
        }
    } else {
        // No plaintext source to compare against: resolution alone is the
        // evidence, and a reference that resolves to nothing must not pass.
        for entry in &journal.entries {
            if existing_field_value(&session.store, &session.identity, &entry.path, &entry.field)
                .map_err(|error| {
                    MigrationError::config(format!(
                        "{} does not resolve ({REFERENCE_UNRESOLVED}): {error}",
                        entry.path
                    ))
                })?
                .is_none()
            {
                return Err(MigrationError::config(format!(
                    "{} does not resolve ({REFERENCE_UNRESOLVED})",
                    entry.path
                )));
            }
        }
    }
    let _ = vault;
    // (d) The rewrite left no plaintext candidate behind (review S18-F10): a
    //     rewrite that addressed a different path than the one the leaf came
    //     from would verify a reference while the original value stayed
    //     readable in the same document.
    let remaining = config_secrets::plaintext_candidates(bytes).map_err(|cause| {
        MigrationError::config(format!(
            "{CONFIG_FILE} cannot be classified after the rewrite: {cause}"
        ))
    })?;
    if let Some(candidate) = remaining.first() {
        return Err(MigrationError::config(format!(
            "{CONFIG_FILE} still holds a plaintext value for {} after the rewrite",
            candidate.key
        )));
    }
    Ok(())
}

/// G7: restore the plaintext config, delete only the journaled entries, journal
/// `rolled_back`, then remove the journal once the restore is verified.
fn rollback(
    session: &VaultSession,
    vault: &Path,
    journal: &mut Journal,
    cause: MigrationError,
) -> Result<(), MigrationError> {
    let copy_path = vault.join(PRE_MIGRATION_FILE);
    // The copy is verified *before* anything is replaced (review S18-C2): a
    // corrupted, replaced or symlinked copy must leave the reference-only
    // document and every entry untouched, not overwrite them and report a
    // conflict afterwards.
    if matches!(
        artifact_state(&copy_path, PRE_MIGRATION_FILE)?,
        Artifact::Absent
    ) {
        return Err(MigrationError::rollback_unavailable(format!(
            "config secret rollback unavailable ({}): {} is missing and {} was rewritten; entries are kept",
            config_secrets::ROLLBACK_UNAVAILABLE,
            PRE_MIGRATION_FILE,
            CONFIG_FILE
        )));
    }
    let copy = read_optional(&copy_path)
        .map_err(|error| {
            MigrationError::general(format!("cannot read {PRE_MIGRATION_FILE}: {error}"))
        })?
        .ok_or_else(|| {
            MigrationError::rollback_unavailable(format!(
                "config secret rollback unavailable ({}): {} is missing and {} was rewritten; entries are kept",
                config_secrets::ROLLBACK_UNAVAILABLE, PRE_MIGRATION_FILE, CONFIG_FILE
            ))
        })?;
    if config_secrets::sha256_hex(&copy) != journal.old_hash {
        return Err(MigrationError::rollback_unavailable(format!(
            "config secret rollback unavailable ({}): {PRE_MIGRATION_FILE} is not the document the journal recorded; nothing was written or deleted",
            config_secrets::ROLLBACK_UNAVAILABLE
        )));
    }
    write_private(&vault.join(CONFIG_FILE), &copy).map_err(|error| {
        MigrationError::general(format!("cannot restore {CONFIG_FILE}: {error}"))
    })?;
    let restored = read_optional(&vault.join(CONFIG_FILE))
        .ok()
        .flatten()
        .unwrap_or_default();
    if config_secrets::sha256_hex(&restored) != journal.old_hash {
        return Err(MigrationError::rollback_unavailable(format!(
            "config secret rollback unavailable ({}): the restored document does not match the journal",
            config_secrets::ROLLBACK_UNAVAILABLE
        )));
    }
    // Only the entries this migration owns are deleted; anything else is
    // someone else's data (a pre-existing byte-identical entry, in particular,
    // keeps its value).
    for entry in journal.entries.iter().filter(|entry| !entry.preexisting) {
        match session
            .store
            .delete_entry_with_identity(&entry.path, &session.identity)
        {
            Ok(()) | Err(StoreError::EntryNotFound(_)) => {}
            Err(error) => {
                return Err(MigrationError::general(format!(
                    "cannot delete {} during rollback: {error}",
                    entry.path
                )));
            }
        }
    }
    let _ = fs::remove_file(vault.join(PRE_MIGRATION_FILE));
    journal.phase = Phase::RolledBack;
    journal.plaintext_source = SOURCE_CONFIG.to_owned();
    write_journal(vault, journal)?;
    // T-K10 (rereview7 M2): a kill here leaves the terminal journal on disk, so
    // the next startup exercises rule 1b for `rolled_back`.
    crash_point(vault, "after_rolled_back_phase");
    // The restore is verified; the journal has served its purpose.
    remove_file(&vault.join(JOURNAL_FILE))?;
    Err(MigrationError::general(format!(
        "config secret migration failed and was rolled back: {}",
        cause.message
    )))
}

/// G6: the pre-push scan and one further resolve, then delete the copy and
/// close the journal. Until then `doctor` reports the copy.
fn cleanup(
    session: &VaultSession,
    vault: &Path,
    journal: &Journal,
    report: &mut Report,
) -> Result<(), MigrationError> {
    // A legacy tracked `config.yaml` is untracked first (review S18-I3): the
    // copy may only be deleted once the index no longer publishes it. A failure
    // keeps the copy and retries on the next startup (`verified` resumes at G6).
    if untrack_legacy_paths(vault, report).is_err() {
        report.deferred =
            Some("the tracked config.yaml could not be untracked (the pre-migration copy stays)");
        return Ok(());
    }
    if !pre_push_scan_clear(vault) {
        // The copy stays; the next startup retries. Nothing is lost and nothing
        // is published.
        return Ok(());
    }
    let config_path = vault.join(CONFIG_FILE);
    let bytes = read_optional(&config_path)
        .map_err(|error| MigrationError::config(format!("cannot read {CONFIG_FILE}: {error}")))?
        .unwrap_or_default();
    if !references_resolve(session, &bytes, Some(journal))? {
        return Ok(());
    }
    remove_file(&vault.join(PRE_MIGRATION_FILE))?;
    let mut journal = journal.clone();
    journal.phase = Phase::Complete;
    write_journal(vault, &journal)?;
    report.phase = Some(Phase::Complete);
    report.migrated = journal
        .entries
        .iter()
        .map(|entry| entry.key.clone())
        .collect();
    // T-K10 (M2): a kill here leaves the terminal `complete` journal, which the
    // next startup evidence-checks and removes (rule 1b).
    crash_point(vault, "after_complete_phase");
    Ok(())
}

/// Whether the outgoing state of the vault carries a plaintext deny-list path.
///
/// The scan is the §5.9.1 rule applied to cleanup: a staged deny-list path that
/// could carry a plaintext value, or a tracked pre-migration copy, journal or
/// `config.yaml`, means the plaintext copy must stay until the operator has
/// dealt with it. The rewritten `config.yaml` is exempt from the *staged* rule:
/// at this point it holds `symvault://` references only, and §5.9.1 says a
/// reference is not a secret. A *tracked* `config.yaml` is not exempt (review
/// S18-I3): the index would keep publishing the document, and its earlier
/// revisions still hold the plaintext.
fn pre_push_scan_clear(vault: &Path) -> bool {
    if !vault.join(".git").exists() {
        return true;
    }
    let Ok(repository) = symvault_sync::GitRepository::open(vault) else {
        return false;
    };
    match repository.staged_denied_paths() {
        Ok(paths) => {
            if paths
                .iter()
                .any(|path| path != CONFIG_FILE && symvault_sync::gitpolicy::is_denied(path))
            {
                return false;
            }
        }
        Err(_) => return false,
    }
    match repository.tracked_paths() {
        Ok(paths) => !paths
            .iter()
            .any(|path| path == PRE_MIGRATION_FILE || path == JOURNAL_FILE || path == CONFIG_FILE),
        Err(_) => false,
    }
}

/// Removes a legacy tracked `config.yaml` (and the migration's own artefacts)
/// from the index, keeping the worktree file.
///
/// `symvault sync migrate-config` is the explicit form of this cleanup; the
/// migration needs the same effect before it may delete the pre-migration copy,
/// because "the copy is gone" must not coexist with an index that still
/// publishes the plaintext document (review S18-I3). It runs through the same
/// sync-layer call (`GitRepository::migrate_config`: `git rm --cached` for every
/// deny-listed tracked path, one commit, the files stay on disk). History is
/// never rewritten: `doctor` reports the earlier plaintext as a rotation task.
fn untrack_legacy_paths(vault: &Path, report: &mut Report) -> Result<(), MigrationError> {
    if !vault.join(".git").exists() {
        return Ok(());
    }
    let repository = symvault_sync::GitRepository::open(vault).map_err(|error| {
        MigrationError::general(format!("cannot open the vault repository: {error}"))
    })?;
    let tracked = repository
        .tracked_paths()
        .map_err(|error| MigrationError::general(format!("cannot list tracked paths: {error}")))?;
    let ours =
        |path: &String| path == CONFIG_FILE || path == PRE_MIGRATION_FILE || path == JOURNAL_FILE;
    if !tracked.iter().any(ours) {
        return Ok(());
    }
    let migrated = repository.migrate_config().map_err(|error| {
        MigrationError::general(format!(
            "cannot untrack the pre-migration config with 'symvault sync migrate-config': {error}"
        ))
    })?;
    let still_tracked = repository
        .tracked_paths()
        .map_err(|error| MigrationError::general(format!("cannot list tracked paths: {error}")))?;
    if still_tracked.iter().any(ours) {
        return Err(MigrationError::general(
            "the pre-migration config is still tracked after the untrack commit".to_owned(),
        ));
    }
    report.untracked = migrated.untracked;
    Ok(())
}

/// Whether every journaled reference in `bytes` resolves to a stored value.
fn references_resolve(
    session: &VaultSession,
    bytes: &[u8],
    journal: Option<&Journal>,
) -> Result<bool, MigrationError> {
    let Some(journal) = journal else {
        return Ok(true);
    };
    if symvault_core::config::Config::load_from_bytes(bytes).is_err() {
        return Ok(false);
    }
    for entry in &journal.entries {
        let expected = config_secrets::reference_for(&entry.path, &entry.field);
        match lookup_scalar(bytes, &entry.key) {
            Ok(stored) if stored == expected => {}
            _ => return Ok(false),
        }
        let resolved =
            existing_field_value(&session.store, &session.identity, &entry.path, &entry.field)
                .map_err(|error| {
                    MigrationError::general(format!("cannot read {}: {error}", entry.path))
                })?;
        if resolved.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Reads one dotted scalar out of a config document, exactly as `config get`
/// resolves it (without the Go-formatting branches).
///
/// The traversal is `config_secrets::lookup_dotted`, so a sequence element the
/// migration rewrote (`mcp.providers.0.api_key`) is read back at the same path
/// the masker and the rewriter used.
fn lookup_scalar(bytes: &[u8], key: &str) -> Result<String, MigrationError> {
    let source = std::str::from_utf8(bytes)
        .map_err(|_| MigrationError::config(format!("{CONFIG_FILE} is not valid UTF-8")))?;
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(source)
        .map_err(|error| MigrationError::config(format!("{CONFIG_FILE}: {error}")))?;
    let current = config_secrets::lookup_dotted(&value, key)
        .ok_or_else(|| MigrationError::config(format!("{CONFIG_FILE} has no key {key}")))?;
    match current {
        serde_yaml_ng::Value::String(text) => Ok(text.clone()),
        other => Ok(other.as_str().unwrap_or_default().to_owned()),
    }
}

/// Why a reference could not be resolved.
pub(crate) enum ResolveError {
    /// The vault cannot be opened without an approval; the caller reports the
    /// locked class (exit 4) instead of pretending the reference is broken.
    Locked(String),
    /// The reference itself does not resolve (`config_reference_unresolved`).
    Unresolved(String),
}

fn reference_locked() -> ResolveError {
    ResolveError::Locked(
        "vault locked: run 'symvault unlock' first or enable Touch ID with 'symvault auth set touchid'".to_owned(),
    )
}

/// Pins the session identity and store for Linux terminal approval without
/// reading any entry or triggering open-time recovery before approval.
pub(crate) fn prepare_reference_session(vault: &Path) -> Result<VaultSession, ResolveError> {
    let store = Store::open_for_inspection(vault).map_err(|error| {
        ResolveError::Unresolved(format!(
            "{REFERENCE_UNRESOLVED}: cannot open the vault: {error}"
        ))
    })?;
    let identity = cached_identity(vault)
        .or_else(|| {
            let config = read_optional(&vault.join(CONFIG_FILE)).ok()??;
            env_identity_without_healing(&config, || {
                crate::session_input::warn_env_passphrase_used();
                store.read_identity_envelope().ok()
            })
        })
        .ok_or_else(reference_locked)?;
    Ok(VaultSession { store, identity })
}

/// Resolves one `symvault://` reference against the vault.
///
/// The value is returned only to the caller that already holds an approval; an
/// unresolvable reference is `config_reference_unresolved`, never an empty value.
#[allow(
    clippy::disallowed_methods,
    reason = "read a config reference only from the gated CLI config sink"
)]
pub(crate) fn resolve_reference(
    vault: &Path,
    reference: &str,
    prepared: Option<Result<VaultSession, ResolveError>>,
    approval: Option<&symvault_core::gate::ApprovedCall>,
) -> Result<Zeroizing<String>, ResolveError> {
    let parsed = config_secrets::ConfigSecretRef::parse(reference)
        .map_err(|error| ResolveError::Unresolved(format!("{REFERENCE_UNRESOLVED}: {error}")))?;
    let unresolved =
        |detail: String| ResolveError::Unresolved(format!("{REFERENCE_UNRESOLVED}: {detail}"));
    let VaultSession { store, identity } = match prepared.transpose()? {
        Some(session) => {
            session
                .store
                .recover_and_migrate_legacy(&session.identity)
                .map_err(|error| unresolved(format!("cannot open the vault: {error}")))?;
            session
        }
        None => {
            let identity = promptless_identity(vault).ok_or_else(reference_locked)?;
            let store = Store::open_with_legacy_migration(vault, &identity)
                .map_err(|error| unresolved(format!("cannot open the vault: {error}")))?;
            VaultSession { store, identity }
        }
    };
    let entry = match approval {
        // The manifest bound this exact entry at grant time. `release`
        // re-hashes it before decrypting, so a replacement is `entry_changed`
        // with no plaintext (int7 I-2; the MCP twin at store_adapter.rs:4189).
        Some(call) => store.release(call, &parsed.path, &identity),
        None => store.get(&parsed.path, &identity),
    }
    .map_err(|error| unresolved(format!("{}: {error}", parsed.path)))?;
    let value = entry
        .data
        .get(&parsed.field)
        .map(|value| match value.expose_secret() {
            serde_json::Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .filter(|value| !value.is_empty())
        .ok_or_else(|| unresolved(format!("{} has no field {}", parsed.path, parsed.field)))?;
    Ok(Zeroizing::new(value))
}

/// The state `doctor` prints (design §5.11); read-only, no value, no write.
pub(crate) fn inspect(vault: &Path) -> Inspection {
    let config_path = vault.join(CONFIG_FILE);
    let journal = match read_journal(vault) {
        Ok(journal) => journal,
        Err(error) => return Inspection::Conflict(error.message),
    };
    let config = match read_optional(&config_path) {
        Ok(config) => config,
        // A document that exists but cannot be read is never "clear": with a
        // journal it is the missing evidence of S18-I2, without one the command
        // that reads it owns the failure and the row stays a conflict here.
        Err(error) => return Inspection::Conflict(format!("cannot read {CONFIG_FILE}: {error}")),
    };
    let Some(config) = config else {
        // No document but a journal is *not* clear (review S18-I2): the resume
        // cannot check its evidence, so `doctor` must name the conflict instead
        // of reporting a settled migration.
        return match journal {
            Some(journal) => Inspection::Conflict(format!(
                "{}: {JOURNAL_FILE} records phase {} but {CONFIG_FILE} is missing",
                config_secrets::MIGRATION_CONFLICT,
                journal.phase
            )),
            None => Inspection::Clear,
        };
    };
    let hash = config_secrets::sha256_hex(&config);
    // A document the classifier refuses is never "clear" (review S18-F11):
    // `unwrap_or_default` turned every classification failure into an empty
    // candidate set, so `decide` could answer `Idle` and `doctor` printed
    // `config.secrets: none` for exactly the document the masker, the migration
    // and the Git scans refuse. The reason names constructs and paths, never a
    // value.
    let keys = match config_secrets::plaintext_keys(&config) {
        Ok(keys) => keys,
        Err(cause) => return Inspection::Unclassifiable(cause),
    };
    // A copy that exists but is not a regular file is the conflict the startup
    // reports, not the legitimate no-copy row (reviews S18-C1/F3).
    let pre_migration_present =
        match artifact_state(&vault.join(PRE_MIGRATION_FILE), PRE_MIGRATION_FILE) {
            Ok(Artifact::File) => true,
            Ok(Artifact::Absent) => false,
            Err(error) => return Inspection::Conflict(error.message),
        };
    let decision = config_secrets::decide(config_secrets::State {
        journal: journal.as_ref(),
        config_hash: Some(&hash),
        plaintext_present: !keys.is_empty(),
        pre_migration_present,
        // Terminal reference verification belongs to the startup hook. Only
        // pending G2 candidates get a promptless read-only check here.
        terminal_evidence_ok: true,
    });
    let inspection = match decision {
        Decision::Idle | Decision::RemoveTerminalJournal => {
            if pre_migration_present {
                Inspection::PreMigrationCopyPresent
            } else {
                Inspection::Clear
            }
        }
        Decision::Start => Inspection::PendingPlaintext(keys),
        Decision::ResumeFromG2
        | Decision::ResumeFromG3
        | Decision::ResumeFromG4
        | Decision::ResumeFromG4NoRollback
        | Decision::ResumeFromG6 => Inspection::Pending(
            journal
                .as_ref()
                .map(|journal| journal.phase)
                .unwrap_or(Phase::Journaled),
        ),
        Decision::Conflict(conflict) => Inspection::Conflict(format!(
            "{}: {}",
            conflict.reason(),
            journal
                .as_ref()
                .map(|journal| conflict_cause(conflict, Some(journal)))
                .unwrap_or_else(|| conflict_cause(conflict, None))
        )),
    };
    // `doctor` must agree with the startup hook: a journal whose keys the
    // document does not carry is a conflict there, so it is a FAIL row here and
    // not a pending state (review S18-C1).
    if let Some(journal) = journal.as_ref()
        && !matches!(inspection, Inspection::Conflict(_))
        && let Err(cause) = config_secrets::check_journal_binding(journal, &config)
    {
        return Inspection::Conflict(format!("{}: {cause}", config_secrets::MIGRATION_CONFLICT));
    }
    // The `config_rewritten` row whose copy is present must hold the evidence
    // `verify` compares against. `doctor` reports the same conflict the next
    // command would hit instead of a pending state nothing can settle
    // (review S18-F3).
    if let Some(journal) = journal.as_ref()
        && journal.phase == Phase::ConfigRewritten
        && pre_migration_present
        && let Err(cause) = fs::read(vault.join(PRE_MIGRATION_FILE))
            .map_err(|error| format!("cannot read {PRE_MIGRATION_FILE}: {error}"))
            .and_then(|bytes| plaintext_evidence(&bytes, journal))
    {
        return Inspection::Conflict(format!("{}: {cause}", config_secrets::MIGRATION_CONFLICT));
    }
    if matches!(decision, Decision::Start | Decision::ResumeFromG2) {
        return match inspect_g2(vault, &config, journal.as_ref()) {
            Ok(keys) if keys.is_empty() => inspection,
            Ok(keys) => Inspection::TargetConflict(keys),
            Err(reason) => Inspection::G2Unchecked(Box::new(inspection), reason),
        };
    }
    // A settled migration can still leave the old plaintext in the vault's Git
    // history (review S18-I3); that is a warning with remediation, not a
    // failure, and the migration never rewrites history itself.
    if matches!(
        inspection,
        Inspection::Clear | Inspection::PreMigrationCopyPresent
    ) && let Some(paths) = history_plaintext(vault)
    {
        return Inspection::HistoryPlaintext(paths);
    }
    inspection
}

/// Compare only the targets G2 would still attempt. The check never runs
/// recovery, config rewrite, lock creation or journal bookkeeping.
/// Reports G2 targets that already exist. The doctor deliberately does not
/// decrypt `_config/*` entries: comparing a guessed plaintext to a stored value
/// would be an equality oracle for anyone who can write `config.yaml`. An
/// existing target is reported regardless of its value (int7 M-1).
fn inspect_g2(
    vault: &Path,
    config: &[u8],
    journal: Option<&Journal>,
) -> Result<Vec<String>, &'static str> {
    let identity =
        inspection_identity(vault, config).ok_or("vault locked (no promptless identity)")?;
    let store = Store::open_for_inspection(vault).map_err(|_| "cannot open the store read-only")?;
    let candidates = config_secrets::plaintext_candidates(config)
        .map_err(|_| "cannot classify G2 candidates")?;
    let mut conflicts = Vec::new();
    let mut incomplete = false;
    for candidate in candidates {
        if journal
            .and_then(|journal| journal.entry_for(&candidate.key))
            .is_some_and(|entry| entry.created && entry.path == candidate.path)
        {
            continue;
        }
        match store.ciphertext(&candidate.path, &identity) {
            Ok(Some(_)) => conflicts.push(candidate.key),
            Ok(None) => {}
            Err(_) => incomplete = true,
        }
    }
    if conflicts.is_empty() && incomplete {
        return Err("cannot inspect one or more G2 targets read-only");
    }
    Ok(conflicts)
}

/// The S18 paths a vault's Git history still contains, when it is a repository.
fn history_plaintext(vault: &Path) -> Option<Vec<String>> {
    if !vault.join(".git").exists() {
        return None;
    }
    let repository = symvault_sync::GitRepository::open(vault).ok()?;
    let hits = repository.history_denied_paths(200).ok()?;
    let mut paths: Vec<String> = hits
        .into_iter()
        .map(|hit| hit.path)
        .filter(|path| path == CONFIG_FILE || path == PRE_MIGRATION_FILE || path == JOURNAL_FILE)
        .collect();
    paths.sort();
    paths.dedup();
    (!paths.is_empty()).then_some(paths)
}

/// Whether a test asked for an injected failure at `step` (debug builds only).
///
/// `SYMVAULT_TEST_FAIL_AT=g3|g4` makes the named step fail exactly as a real
/// error would, so the G7 rollback path is exercised by the production code
/// rather than by a test-only branch. A release build compiles the hook away.
pub(crate) fn fail_point(step: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var("SYMVAULT_TEST_FAIL_AT").ok().as_deref() == Some(step)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = step;
        false
    }
}

/// Halts the process at a named step so a test can `kill -9` it.
///
/// Debug builds only, and only when `SYMVAULT_TEST_CRASH_AT` names the step:
/// the marker file tells the test which step was reached, and the process then
/// waits to be killed. A release build compiles the whole hook away.
pub(crate) fn crash_point(vault: &Path, step: &str) {
    #[cfg(debug_assertions)]
    {
        if std::env::var("SYMVAULT_TEST_CRASH_AT").ok().as_deref() != Some(step) {
            return;
        }
        let marker = vault.join(CRASH_MARKER);
        let mut file = match fs::File::create(&marker) {
            Ok(file) => file,
            Err(_) => return,
        };
        let _ = file.write_all(step.as_bytes());
        let _ = file.sync_all();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = (vault, step);
    }
}

/// Builds an approval request for a config reveal of `config.yaml`.
pub(crate) fn reveal_request(
    label: &str,
    path: &Path,
    bytes: Vec<u8>,
) -> crate::value_gate::ApprovalRequest {
    crate::value_gate::ApprovalRequest::new(symvault_core::gate::GateOperation::ConfigReveal)
        .subject(
            "config.yaml",
            symvault_core::gate::SubjectKind::Config,
            path,
            bytes,
        )
        .path(label)
        .reason("config get")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value_gate::FileSubjectApproval;
    use serde_json::json;
    use symvault_store::{Entry, EntryData};

    const REF: &str = "symvault://_config/perplexity/api_key#credential";
    const ENTRY: &str = "_config/perplexity/api_key";

    fn reveal_fixture() -> (tempfile::TempDir, symvault_crypto::Identity, Store) {
        let root = tempfile::tempdir().expect("tempdir");
        let bytes = b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n";
        fs::write(root.path().join(CONFIG_FILE), bytes).expect("config");
        fs::write(root.path().join("identity.age"), b"test layout marker").expect("identity");
        fs::create_dir(root.path().join("entries")).expect("entries");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root.path()),
            &identity,
        )
        .expect("store");
        store
            .write_entry(
                ENTRY,
                &Entry {
                    data: EntryData::from([("credential".to_owned(), json!("i2-approved-canary"))]),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("write entry");
        (root, identity, store)
    }

    fn reveal_call(
        root: &std::path::Path,
        store: &Store,
        identity: &symvault_crypto::Identity,
    ) -> symvault_core::gate::ApprovedCall {
        let request = reveal_request(
            "config.yaml",
            &root.join(CONFIG_FILE),
            b"vault: {}\n".to_vec(),
        );
        FileSubjectApproval::for_store(root, store, identity)
            .authorize_reference(&request, store, identity, ENTRY)
            .expect("bound approval")
    }

    #[test]
    fn an_approved_config_reference_releases_the_bound_entry() {
        let (root, identity, store) = reveal_fixture();
        let call = reveal_call(root.path(), &store, &identity);
        let prepared = Some(Ok(VaultSession { store, identity }));
        let value = match resolve_reference(root.path(), REF, prepared, Some(&call)) {
            Ok(value) => value,
            Err(ResolveError::Locked(message) | ResolveError::Unresolved(message)) => {
                panic!("unchanged approved reference did not resolve: {message}")
            }
        };
        assert_eq!(value.as_str(), "i2-approved-canary");
    }

    #[test]
    fn a_replaced_config_reference_entry_is_not_released() {
        let (root, identity, store) = reveal_fixture();
        let call = reveal_call(root.path(), &store, &identity);
        store
            .write_entry(
                ENTRY,
                &Entry {
                    data: EntryData::from([(
                        "credential".to_owned(),
                        json!("i2-replacement-canary"),
                    )]),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("replace entry after approval");
        let prepared = Some(Ok(VaultSession { store, identity }));
        let error = match resolve_reference(root.path(), REF, prepared, Some(&call)) {
            Ok(_) => panic!("a swapped entry must not be released"),
            Err(error) => error,
        };
        let ResolveError::Unresolved(message) = error else {
            panic!("expected an unresolved (no output) refusal");
        };
        assert!(
            message.contains("entry_changed"),
            "the refusal must name entry_changed: {message}"
        );
        assert!(
            !message.contains("i2-replacement-canary") && !message.contains("i2-approved-canary"),
            "a canary leaked into the refusal: {message}"
        );
    }

    #[test]
    fn inspection_describes_without_values() {
        assert_eq!(Inspection::Clear.describe(), "none");
        assert!(!Inspection::Clear.is_failure());
        assert_eq!(
            Inspection::Pending(Phase::ConfigRewritten).describe(),
            "journal phase config_rewritten"
        );
        assert!(Inspection::Conflict("config_migration_conflict".to_owned()).is_failure());
    }

    /// Review S18-F3: only the documented no-copy row may verify without a
    /// source; every other state treats a missing or unreadable one as a
    /// conflict, never as "nothing to compare".
    #[test]
    fn only_the_no_copy_row_verifies_without_a_plaintext_source() {
        let missing = || Ok(None);
        let unreadable = || {
            Err(MigrationError::conflict(
                "config secret migration conflict (config_migration_conflict): cannot read \
                 config.yaml.pre-migration: permission denied"
                    .to_owned(),
            ))
        };
        assert_eq!(
            PlaintextSource::Required
                .resolve(Ok(Some(b"vault: {}\n".to_vec())), PRE_MIGRATION_FILE)
                .expect("a present source is evidence")
                .as_deref(),
            Some(&b"vault: {}\n"[..])
        );
        assert!(
            PlaintextSource::Optional
                .resolve(missing(), PRE_MIGRATION_FILE)
                .expect("the no-copy row verifies resolution-only")
                .is_none()
        );
        for requirement in [PlaintextSource::Required, PlaintextSource::Optional] {
            // A read error is never the no-copy state, even in the row that
            // tolerates an absent copy.
            let error = requirement
                .resolve(unreadable(), PRE_MIGRATION_FILE)
                .expect_err("an unreadable source must fail closed");
            assert_eq!(error.exit_status(), CONFLICT_EXIT);
            assert!(error.message.contains("cannot read"), "{}", error.message);
        }
        let error = PlaintextSource::Required
            .resolve(missing(), PRE_MIGRATION_FILE)
            .expect_err("a missing source is not evidence");
        assert_eq!(error.exit_status(), CONFLICT_EXIT);
        assert!(
            error.message.contains("config_migration_conflict"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains(PRE_MIGRATION_FILE),
            "{}",
            error.message
        );
    }

    /// A source that parses but no longer carries a journaled value is not
    /// evidence: the comparison would otherwise run over zero candidates.
    #[test]
    fn a_source_without_the_journaled_values_is_not_evidence() {
        let journal = Journal {
            entries: vec![JournalEntry {
                key: "mcp.perplexity.api_key".to_owned(),
                path: "_config/perplexity/api_key".to_owned(),
                field: "credential".to_owned(),
                created: true,
                preexisting: false,
            }],
            ..Journal::journaled("0".repeat(64))
        };
        let error = plaintext_evidence(b"vault: {}\n", &journal)
            .expect_err("no journaled value in the source");
        assert!(
            error.contains("no longer holds the value of mcp.perplexity.api_key"),
            "{error}"
        );
        let source = b"mcp:\n  perplexity:\n    api_key: p-canary\n";
        let candidates = plaintext_evidence(source, &journal).expect("the value is there");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].value.as_str(), "p-canary");
    }

    #[test]
    fn stale_staging_files_are_removed() {
        let root = std::env::temp_dir().join(format!(
            "symvault-s18-staging-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&root).expect("create root");
        let stale = root.join(".config.yaml.tmp-999999");
        fs::write(&stale, b"stale").expect("write stale stage");
        let keep = root.join("config.yaml");
        fs::write(&keep, b"a: 1\n").expect("write config");
        remove_stale_staging(&root);
        assert!(!stale.exists());
        assert!(keep.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lookup_reads_a_dotted_scalar() {
        let bytes =
            b"mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n";
        assert_eq!(
            lookup_scalar(bytes, "mcp.perplexity.api_key").expect("value"),
            "symvault://_config/perplexity/api_key#credential"
        );
        assert!(lookup_scalar(bytes, "mcp.missing").is_err());
    }
}
