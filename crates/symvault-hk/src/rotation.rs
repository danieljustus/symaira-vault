//! Rotation journal R0–R9 and startup recovery C0–C11 (design §4.2.10c–e).
//!
//! The journal is the authority; recovery never decrypts and never prompts.
//! Mutations are 0600 atomic writes under `.rotation.lock` and the vault write
//! lock. Only the two presence-slot items may be touched in Keychain.

use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::os::fd::AsFd;
use zeroize::Zeroizing;

use crate::{
    error::{Code, HkError, HkResult},
    session::Clock,
    state::{
        PassphrasePresence, RotationState, StateRecord, atomic_write, read_state, write_state,
    },
    store::{ItemClass, ItemRef, KeychainBackend, PresenceStore},
};

/// Metadata-only journal file (design §5.9.1 deny-list).
pub const JOURNAL_FILE: &str = ".rotation.json";
/// Exclusive rotation lock.
pub const ROTATION_LOCK: &str = ".rotation.lock";
/// Vault write lock, shared with `Store::with_write_lock`.
pub const VAULT_LOCK: &str = ".lock";
/// Live identity file.
pub const IDENTITY_FILE: &str = "identity.age";
/// Staged identity file.
pub const NEW_FILE: &str = "identity.age.new";
/// Preserved identity file.
pub const PREV_FILE: &str = "identity.age.prev";
/// Journal schema.
pub const JOURNAL_SCHEMA: u32 = 1;
/// Lock acquisition deadline (§4.2.10b).
pub const LOCK_DEADLINE: Duration = Duration::from_secs(30);

/// Rotation phase persisted before each step.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Begun,
    Staged,
    SlotWritten,
    SlotSkipped,
    PrevKept,
    Published,
    Flipped,
    Verified,
}

impl Phase {
    /// Stable journal label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Begun => "begun",
            Self::Staged => "staged",
            Self::SlotWritten => "slot_written",
            Self::SlotSkipped => "slot_skipped",
            Self::PrevKept => "prev_kept",
            Self::Published => "published",
            Self::Flipped => "flipped",
            Self::Verified => "verified",
        }
    }
}

/// The three slot modes of §4.2.10.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotMode {
    Migrated,
    Absent,
    Declined,
}

impl SlotMode {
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

/// Canary state from R2.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Canary {
    Pending,
    Passed,
}

/// The metadata-only rotation journal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    pub schema_version: u32,
    pub phase: Phase,
    pub slot_mode: SlotMode,
    pub old_slot: Option<u8>,
    pub spare_slot: Option<u8>,
    pub generation: u64,
    pub old_digest: String,
    pub new_digest: Option<String>,
    pub canary: Canary,
    pub at: String,
}

impl Journal {
    /// Starts a fresh R1 journal.
    #[must_use]
    pub fn new(
        phase: Phase,
        slot_mode: SlotMode,
        old_slot: Option<u8>,
        spare_slot: Option<u8>,
        generation: u64,
        old_digest: String,
        at: String,
    ) -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA,
            phase,
            slot_mode,
            old_slot,
            spare_slot,
            generation,
            old_digest,
            new_digest: None,
            canary: Canary::Pending,
            at,
        }
    }
}

/// Identity crypto seam. The canary shape is HK2; the age format was approved
/// in HK0. Tests use a cheap deterministic double so all crash points run.
pub trait IdentityCrypto: Send + Sync {
    /// Encrypts the identity string with a passphrase.
    fn encrypt(&self, identity: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>>;
    /// Decrypts an identity envelope with a passphrase.
    fn decrypt(&self, ciphertext: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>>;
    /// Canonical age recipient string.
    fn recipient(&self, identity: &[u8]) -> HkResult<String>;
}

/// Production age/scrypt implementation.
pub struct AgeCrypto {
    work_factor: u8,
}

impl AgeCrypto {
    /// The shipping work factor (0 → scrypt 18).
    #[must_use]
    pub const fn shipping() -> Self {
        Self { work_factor: 0 }
    }

    /// Reduced work factor for local compatibility tests only.
    #[must_use]
    pub const fn with_work_factor(work_factor: u8) -> Self {
        Self { work_factor }
    }
}

impl IdentityCrypto for AgeCrypto {
    fn encrypt(&self, identity: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>> {
        let text = std::str::from_utf8(identity).map_err(|_| HkError::new(Code::RotationFailed))?;
        let identity = symvault_crypto::parse_identity(text)
            .map_err(|_| HkError::new(Code::RotationFailed))?;
        let secret = Zeroizing::new(passphrase.to_vec());
        let passphrase = symvault_crypto::SecretBytes::new(&secret);
        symvault_crypto::encrypt_identity_scrypt(&identity, &passphrase, self.work_factor)
            .map_err(|_| HkError::new(Code::RotationFailed))
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "the HK2 rotation canary unwraps an identity envelope into a typed Identity"
    )]
    fn decrypt(&self, ciphertext: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>> {
        let secret = Zeroizing::new(passphrase.to_vec());
        let passphrase = symvault_crypto::SecretBytes::new(&secret);
        let identity = symvault_crypto::decrypt_identity(ciphertext, &passphrase)
            .map_err(|_| HkError::new(Code::RotationFailed))?;
        Ok(symvault_crypto::identity_string(&identity)
            .as_bytes()
            .to_vec())
    }

    fn recipient(&self, identity: &[u8]) -> HkResult<String> {
        let text = std::str::from_utf8(identity).map_err(|_| HkError::new(Code::RotationFailed))?;
        let identity = symvault_crypto::parse_identity(text)
            .map_err(|_| HkError::new(Code::RotationFailed))?;
        Ok(symvault_crypto::recipient_string(&identity))
    }
}

/// Deterministic, reversible test double. Not a cryptographic primitive and
/// never linked into the helper.
pub struct TestCrypto;

impl IdentityCrypto for TestCrypto {
    fn encrypt(&self, identity: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>> {
        let mut result = b"hk2-test-envelope:".to_vec();
        result.extend_from_slice(passphrase);
        result.push(b'|');
        result.extend(identity.iter().map(|byte| byte ^ 0x5a));
        Ok(result)
    }

    fn decrypt(&self, ciphertext: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>> {
        let rest = ciphertext
            .strip_prefix(b"hk2-test-envelope:")
            .ok_or_else(|| HkError::new(Code::RotationFailed))?;
        let divider = rest
            .iter()
            .position(|byte| *byte == b'|')
            .ok_or_else(|| HkError::new(Code::RotationFailed))?;
        if &rest[..divider] != passphrase {
            return Err(HkError::new(Code::RotationFailed));
        }
        Ok(rest[divider + 1..].iter().map(|byte| byte ^ 0x5a).collect())
    }

    fn recipient(&self, identity: &[u8]) -> HkResult<String> {
        Ok(symvault_core::gate::sha256_hex(identity)[..16].to_owned())
    }
}

/// Input to R0. The identity must be freshly obtained by the rotator, never
/// reused from an old session (§4.2.10b).
pub struct RotationInput {
    /// Vault directory.
    pub vault: PathBuf,
    /// Fresh in-memory age identity string.
    pub identity: Vec<u8>,
    /// New passphrase, typed by a human (min 12 is the CLI's check).
    pub new_passphrase: Vec<u8>,
    /// Slot mode from the state record.
    pub slot_mode: SlotMode,
    /// Active slot before rotation, if any.
    pub old_slot: Option<u8>,
    /// Spare slot named by the journal for `migrated`.
    pub spare_slot: Option<u8>,
}

/// Terminal report of a rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationReport {
    /// Rotation completed; the CLI must run R8 for `migrated`.
    Complete {
        /// New generation from R6.
        generation: u64,
        /// Whether the R8 production postcheck still has to run.
        postcheck_required: bool,
    },
    /// Rolled back cleanly; the old passphrase remains authoritative.
    RolledBack,
}

/// Outcome of startup recovery (§4.2.10d).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryOutcome {
    /// No journal was found (C0).
    None,
    /// Every prefix was rolled back (C1–C5 old, C10 old).
    RolledBack,
    /// Rolled forward (C5 new, C6–C10 new).
    Complete {
        /// Whether the R8 production postcheck still has to run.
        postcheck_required: bool,
    },
    /// A concurrent rotator holds the lock; no change was made.
    InProgress,
    /// C11 contradiction: refuse service, delete nothing.
    Incomplete {
        /// Journal phase for `doctor`.
        phase: String,
    },
}

/// Exclusive lock with a bounded acquisition deadline.
struct FileLock {
    file: fs::File,
}

impl FileLock {
    fn acquire(path: &Path) -> HkResult<Self> {
        let file = open_lock_file(path)?;
        let deadline = Instant::now() + LOCK_DEADLINE;
        loop {
            match flock(file.as_fd(), FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { file }),
                Err(error) if error == Errno::WOULDBLOCK || error == Errno::AGAIN => {
                    if Instant::now() >= deadline {
                        return Err(HkError::new(Code::RotationInProgress));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return Err(HkError::new(Code::Io)),
            }
        }
    }

    fn try_acquire(path: &Path) -> HkResult<Option<Self>> {
        let file = open_lock_file(path)?;
        match flock(file.as_fd(), FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Self { file })),
            Err(error) if error == Errno::WOULDBLOCK || error == Errno::AGAIN => Ok(None),
            Err(_) => Err(HkError::new(Code::Io)),
        }
    }
}

fn open_lock_file(path: &Path) -> HkResult<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    options.mode(0o600);
    Ok(options.open(path)?)
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = flock(self.file.as_fd(), FlockOperation::Unlock);
    }
}

/// Reads a journal. A malformed journal is C11 for recovery.
pub fn read_journal(vault: &Path) -> HkResult<Option<Journal>> {
    let path = vault.join(JOURNAL_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(HkError::new(Code::Io)),
    };
    let journal: Journal =
        serde_json::from_slice(&bytes).map_err(|_| HkError::new(Code::RotationIncomplete))?;
    Ok(Some(journal))
}

/// Writes a journal atomically with mode 0600. Exposed as a fault-injection
/// seam so tests can construct every crash prefix exactly.
pub fn write_journal(vault: &Path, journal: &Journal) -> HkResult<()> {
    let bytes = serde_json::to_vec(journal).map_err(|_| HkError::new(Code::Io))?;
    atomic_write(&vault.join(JOURNAL_FILE), &bytes)
}

fn digest(bytes: &[u8]) -> String {
    symvault_core::gate::sha256_hex(bytes)
}

fn stable_now(clock: &dyn Clock) -> String {
    format!("clock-{}", clock.now_ms())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn remove_if_present(path: &Path) -> HkResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(HkError::new(Code::Io)),
    }
}

fn sync_directory(vault: &Path) {
    if let Ok(directory) = fs::File::open(vault) {
        let _ = directory.sync_all();
    }
}

fn live_digest(vault: &Path, name: &str) -> Option<String> {
    fs::read(vault.join(name)).ok().map(|bytes| digest(&bytes))
}

fn journal_contradiction<B: KeychainBackend>(vault: &Path, journal: &Journal, backend: &B) -> bool {
    if journal.schema_version != JOURNAL_SCHEMA {
        return true;
    }
    if matches!(
        journal.phase,
        Phase::Published | Phase::Flipped | Phase::Verified
    ) && journal.canary != Canary::Passed
    {
        return true;
    }
    if journal.slot_mode == SlotMode::Migrated
        && matches!(
            journal.phase,
            Phase::Published | Phase::Flipped | Phase::Verified
        )
    {
        let Some(spare) = journal.spare_slot else {
            return true;
        };
        let item = ItemRef::new(vault, ItemClass::PassphraseSlot(spare));
        return !backend.exists(&item).unwrap_or(false);
    }
    false
}

fn rollback_outcome<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
) -> HkResult<RecoveryOutcome> {
    rollback(vault, journal, store)?;
    Ok(RecoveryOutcome::RolledBack)
}

fn mark_incomplete(vault: &Path, phase: &str) -> HkResult<RecoveryOutcome> {
    let mut state = read_state(vault)?.unwrap_or_default();
    state.rotation.state = RotationState::Incomplete;
    state.rotation.phase = phase.to_owned();
    write_state(vault, &state)?;
    Ok(RecoveryOutcome::Incomplete {
        phase: phase.to_owned(),
    })
}

fn rollback<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
) -> HkResult<()> {
    remove_if_present(&vault.join(NEW_FILE))?;
    remove_if_present(&vault.join(PREV_FILE))?;
    if journal.phase == Phase::SlotWritten
        && journal.slot_mode == SlotMode::Migrated
        && let Some(spare) = journal.spare_slot
    {
        store.delete_slot(vault, spare)?;
    }
    let mut state = read_state(vault)?.unwrap_or_default();
    state.clear_marker();
    write_state(vault, &state)?;
    remove_if_present(&vault.join(JOURNAL_FILE))?;
    remove_if_present(&vault.join(ROTATION_LOCK))?;
    sync_directory(vault);
    Ok(())
}

/// R7 cleanup: an idempotent delete-if-present list.
fn cleanup<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
) -> HkResult<()> {
    if journal.slot_mode == SlotMode::Migrated
        && let Some(old) = journal.old_slot
    {
        store.delete_slot(vault, old)?;
    }
    remove_if_present(&vault.join(PREV_FILE))?;
    let mut state = read_state(vault)?.unwrap_or_default();
    state.clear_marker();
    write_state(vault, &state)?;
    remove_if_present(&vault.join(JOURNAL_FILE))?;
    remove_if_present(&vault.join(ROTATION_LOCK))?;
    sync_directory(vault);
    Ok(())
}

fn roll_forward<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
) -> HkResult<RecoveryOutcome> {
    let mut state = read_state(vault)?.unwrap_or_default();
    state.generation = state.generation.saturating_add(1);
    if journal.slot_mode == SlotMode::Migrated {
        state.active_slot = journal.spare_slot;
        state.passphrase_presence = PassphrasePresence::Migrated;
        state.presence_slots = 1;
    }
    write_state(vault, &state)?;
    let mut verified = journal.clone();
    verified.phase = Phase::Verified;
    write_journal(vault, &verified)?;
    cleanup(vault, &verified, store)?;
    Ok(RecoveryOutcome::Complete {
        postcheck_required: journal.slot_mode == SlotMode::Migrated,
    })
}

/// Startup recovery for every prefix C0–C11. Never decrypts, never prompts.
pub fn recover<B: KeychainBackend>(vault: &Path, backend: &B) -> HkResult<RecoveryOutcome> {
    let Some(journal) = read_journal(vault)? else {
        return Ok(RecoveryOutcome::None);
    };
    let Some(_lock) = FileLock::try_acquire(&vault.join(ROTATION_LOCK))? else {
        return Ok(RecoveryOutcome::InProgress);
    };
    if journal_contradiction(vault, &journal, backend) {
        return mark_incomplete(vault, journal.phase.as_str());
    }
    let store = PresenceStore::new(backend);
    let new_digest = journal.new_digest.clone().unwrap_or_default();
    let have_new = vault.join(NEW_FILE).exists();
    let have_prev = vault.join(PREV_FILE).exists();

    // C10: `identity.age` absent (the r7 hole). The digest decides, never a
    // timestamp. Each arm is gated on an exact digest match.
    if !vault.join(IDENTITY_FILE).exists() {
        if have_new && live_digest(vault, NEW_FILE).as_deref() == Some(new_digest.as_str()) {
            fs::rename(vault.join(NEW_FILE), vault.join(IDENTITY_FILE))?;
            sync_directory(vault);
            return roll_forward(vault, &journal, &store);
        }
        if have_prev
            && live_digest(vault, PREV_FILE).as_deref() == Some(journal.old_digest.as_str())
        {
            fs::rename(vault.join(PREV_FILE), vault.join(IDENTITY_FILE))?;
            sync_directory(vault);
            return rollback_outcome(vault, &journal, &store);
        }
        return mark_incomplete(vault, journal.phase.as_str());
    }

    match journal.phase {
        Phase::Begun if !have_new => rollback_outcome(vault, &journal, &store),
        Phase::Begun
        | Phase::Staged
        | Phase::SlotWritten
        | Phase::SlotSkipped
        | Phase::PrevKept => rollback_outcome(vault, &journal, &store),
        // C5: the digest decides between old and new, never a timestamp.
        Phase::Published => {
            if live_digest(vault, IDENTITY_FILE).as_deref() == Some(new_digest.as_str()) {
                roll_forward(vault, &journal, &store)
            } else if live_digest(vault, IDENTITY_FILE).as_deref()
                == Some(journal.old_digest.as_str())
            {
                rollback_outcome(vault, &journal, &store)
            } else {
                mark_incomplete(vault, journal.phase.as_str())
            }
        }
        Phase::Flipped | Phase::Verified => {
            if live_digest(vault, IDENTITY_FILE).as_deref() != Some(new_digest.as_str()) {
                return mark_incomplete(vault, journal.phase.as_str());
            }
            cleanup(vault, &journal, &store)?;
            Ok(RecoveryOutcome::Complete {
                postcheck_required: journal.slot_mode == SlotMode::Migrated,
            })
        }
    }
}

/// Recovery at process start, before any session request is answered.
pub fn startup<B: KeychainBackend>(vault: &Path, backend: &B) -> HkResult<RecoveryOutcome> {
    recover(vault, backend)
}

/// The rotation engine. One process, inside the wrapper, no secret output.
pub struct RotationEngine<B: KeychainBackend, C: IdentityCrypto> {
    store: PresenceStore<B>,
    crypto: C,
    clock: Arc<dyn Clock>,
}

impl<B: KeychainBackend, C: IdentityCrypto> RotationEngine<B, C> {
    /// Builds an engine with injected backend, crypto and clock.
    #[must_use]
    pub fn new(backend: B, crypto: C, clock: Arc<dyn Clock>) -> Self {
        Self {
            store: PresenceStore::new(backend),
            crypto,
            clock,
        }
    }

    /// Runs R0–R7. R8/R9 are the CLI's postcheck/report steps (§4.2.10c).
    pub fn rotate(&self, input: RotationInput) -> HkResult<RotationReport> {
        let vault = &input.vault;
        let state = read_state(vault)?.unwrap_or_default();
        if state.rotation.state != RotationState::None
            || vault.join(JOURNAL_FILE).exists()
            || vault.join(NEW_FILE).exists()
        {
            return Err(HkError::new(Code::RotationInProgress));
        }
        self.store.probe()?; // R0 DP probe; no write before this succeeds
        let result = {
            // Both locks are dropped before any rollback recovery runs.
            let _write_lock = FileLock::acquire(&vault.join(VAULT_LOCK))?;
            let _rotation_lock = FileLock::acquire(&vault.join(ROTATION_LOCK))?;
            self.rotate_locked(&input, &state)
        };
        if result.is_err() {
            // Journal-driven rollback; never decrypts and never prompts.
            let _ = recover(vault, self.store.backend());
        }
        result
    }

    fn rotate_locked(
        &self,
        input: &RotationInput,
        state: &StateRecord,
    ) -> HkResult<RotationReport> {
        let vault = &input.vault;
        let old_bytes = fs::read(vault.join(IDENTITY_FILE)).map_err(|_| HkError::new(Code::Io))?;
        let old_digest = digest(&old_bytes);
        let recipient = self.crypto.recipient(&input.identity)?;
        let at = stable_now(self.clock.as_ref());

        // R1: journal, then marker; both fsynced by atomic_write.
        let mut journal = Journal::new(
            Phase::Begun,
            input.slot_mode,
            input.old_slot,
            input.spare_slot,
            state.generation,
            old_digest.clone(),
            at,
        );
        write_journal(vault, &journal)?;
        let mut marker = state.clone();
        marker.mark_in_progress(journal.phase.as_str(), stable_now(self.clock.as_ref()));
        write_state(vault, &marker)?;

        // R2: stage and canary against the in-memory identity from R0.
        let new_bytes = self
            .crypto
            .encrypt(&input.identity, &input.new_passphrase)?;
        atomic_write(&vault.join(NEW_FILE), &new_bytes)?;
        journal.phase = Phase::Staged;
        journal.new_digest = Some(digest(&new_bytes));
        write_journal(vault, &journal)?;
        let roundtrip = self.crypto.decrypt(&new_bytes, &input.new_passphrase)?;
        let canary_ok = constant_time_equal(&roundtrip, &input.identity)
            && constant_time_equal(
                self.crypto.recipient(&roundtrip)?.as_bytes(),
                recipient.as_bytes(),
            );
        if !canary_ok {
            return Err(HkError::new(Code::RotationFailed));
        }
        journal.canary = Canary::Passed;
        write_journal(vault, &journal)?;

        // R3: at most one presence-slot write; absent|declined writes none.
        if input.slot_mode == SlotMode::Migrated {
            let spare = input
                .spare_slot
                .ok_or_else(|| HkError::new(Code::RotationFailed))?;
            self.store.write_slot(vault, spare, &input.new_passphrase)?;
            journal.phase = Phase::SlotWritten;
        } else {
            journal.phase = Phase::SlotSkipped;
        }
        write_journal(vault, &journal)?;

        // R4: preserve the old identity and verify its digest.
        atomic_write(&vault.join(PREV_FILE), &old_bytes)?;
        if live_digest(vault, PREV_FILE).as_deref() != Some(old_digest.as_str()) {
            return Err(HkError::new(Code::RotationFailed));
        }
        journal.phase = Phase::PrevKept;
        write_journal(vault, &journal)?;

        // R5: one atomic publication rename; no interval without identity.age.
        fs::rename(vault.join(NEW_FILE), vault.join(IDENTITY_FILE))?;
        sync_directory(vault);
        journal.phase = Phase::Published;
        write_journal(vault, &journal)?;

        // R6: one atomic state write.
        let mut flipped = marker;
        flipped.generation = flipped.generation.saturating_add(1);
        if input.slot_mode == SlotMode::Migrated {
            flipped.active_slot = input.spare_slot;
            flipped.passphrase_presence = PassphrasePresence::Migrated;
            flipped.presence_slots = 1;
        }
        write_state(vault, &flipped)?;
        journal.phase = Phase::Flipped;
        write_journal(vault, &journal)?;

        // R7: verify by metadata only, journal `verified`, then cleanup.
        if live_digest(vault, IDENTITY_FILE).as_deref() != journal.new_digest.as_deref()
            || live_digest(vault, PREV_FILE).as_deref() != Some(old_digest.as_str())
        {
            return Err(HkError::new(Code::RotationFailed));
        }
        journal.phase = Phase::Verified;
        write_journal(vault, &journal)?;
        cleanup(vault, &journal, &self.store)?;
        Ok(RotationReport::Complete {
            generation: flipped.generation,
            postcheck_required: input.slot_mode == SlotMode::Migrated,
        })
    }
}
