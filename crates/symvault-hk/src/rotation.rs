//! Rotation journal R0–R9 and startup recovery C0–C11 (design §4.2.10c–e).
//!
//! The journal is the authority; recovery never decrypts and never prompts.
//! Mutations are 0600 atomic writes under `.rotation.lock` and the vault write
//! lock. Only the two presence-slot items may be touched in Keychain.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::os::fd::AsFd;
use zeroize::Zeroizing;

use crate::{
    error::{Code, HkError, HkResult},
    session::{Clock, SystemClock},
    state::{
        MigrationState, PassphrasePresence, RotationState, StateRecord, atomic_write, read_state,
        write_state,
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

    /// Monotonic R1–R7 phase order, used to gate digest-driven recovery.
    const fn rank(self) -> u8 {
        match self {
            Self::Begun => 0,
            Self::Staged => 1,
            Self::SlotWritten | Self::SlotSkipped => 2,
            Self::PrevKept => 3,
            Self::Published => 4,
            Self::Flipped => 5,
            Self::Verified => 6,
        }
    }

    /// Whether this phase is at or after `other` in the R1–R7 sequence.
    #[must_use]
    pub const fn at_or_after(self, other: Self) -> bool {
        self.rank() >= other.rank()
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
    pub identity: Zeroizing<Vec<u8>>,
    /// New passphrase, typed by a human (min 12 is the CLI's check).
    pub new_passphrase: Zeroizing<Vec<u8>>,
    /// Slot mode from the state record.
    pub slot_mode: SlotMode,
    /// Active slot before rotation, if any.
    pub old_slot: Option<u8>,
    /// Spare slot named by the journal for `migrated`.
    pub spare_slot: Option<u8>,
}

/// Fault-injection hook called after each R1–R7 step. Production engines have
/// none; tests inject `Code::FaultInjected` to model a kill at that exact
/// boundary and then run real startup recovery.
pub type FaultHook = dyn Fn(&str) -> HkResult<()> + Send + Sync;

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

/// `flock`-based exclusive lock with a bounded acquisition deadline. The lock
/// file is permanent metadata: it is never unlinked. An opener that raced a
/// previous holder must always land on the same inode, so exclusion cannot be
/// defeated by a stale fd plus an unlink/recreate (N-2).
pub(crate) struct FileLock {
    pub(crate) file: fs::File,
}

impl FileLock {
    pub(crate) fn acquire(path: &Path) -> HkResult<Self> {
        let file = open_lock_file(path)?;
        let deadline = Instant::now() + LOCK_DEADLINE;
        loop {
            match flock(file.as_fd(), FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    return Ok(Self { file });
                }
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

    pub(crate) fn try_acquire(path: &Path) -> HkResult<Option<Self>> {
        let file = open_lock_file(path)?;
        match flock(file.as_fd(), FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Self { file })),
            Err(error) if error == Errno::WOULDBLOCK || error == Errno::AGAIN => Ok(None),
            Err(_) => Err(HkError::new(Code::Io)),
        }
    }
}

/// Opens a 0600 lock with the platform's real `O_NOFOLLOW`: a symlink must
/// fail rather than redirect the lock outside the vault (M-7).
fn open_lock_file(path: &Path) -> HkResult<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let owned =
            openat(CWD, path, flags, Mode::from(0o600)).map_err(|_| HkError::new(Code::Io))?;
        Ok(fs::File::from(owned))
    }
    #[cfg(not(unix))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true);
        Ok(options.open(path)?)
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = flock(self.file.as_fd(), FlockOperation::Unlock);
    }
}

/// Decision F: hold the real `.lock` from a second process. The marker file
/// lets the parent observe that the child owns the lock before racing.
///
/// Issue #1646: a crash/lock-ordering seam, not product API. Compiled only for
/// a debug build with `rotation-test-hooks`, so neither the release CLI nor the
/// FFI staticlib can carry it.
#[cfg(all(debug_assertions, feature = "rotation-test-hooks"))]
pub fn debug_hold_vault_lock(vault: &Path, marker: &Path, hold: Duration) -> HkResult<()> {
    let _lock = FileLock::acquire(&vault.join(VAULT_LOCK))?;
    std::fs::write(marker, b"held").map_err(|_| HkError::new(Code::Io))?;
    std::thread::sleep(hold);
    Ok(())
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

/// UTC RFC 3339-like timestamp from the real wall clock. The session clock is
/// monotonic and has no epoch, so formatting it produced 1970 dates (M-8);
/// callers still pass it only to keep the injection seam stable.
fn stable_now(_clock: &dyn Clock) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    format_unix_ms(millis)
}

fn format_unix_ms(millis: u128) -> String {
    let seconds = i64::try_from(millis / 1000).unwrap_or(i64::MAX);
    let fraction = millis % 1000;
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{fraction:03}Z",
        second_of_day / 3600,
        second_of_day / 60 % 60,
        second_of_day % 60
    )
}

/// Howard Hinnant's proleptic-Gregorian conversion, days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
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

/// Validity rule of §4.2.10c: a journal is metadata-only, internally coherent
/// and consistent with the state record. A forged journal must not be able to
/// name the live slot as the spare and make recovery delete it.
fn journal_valid<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    state: &StateRecord,
    backend: &B,
) -> bool {
    if journal.schema_version != JOURNAL_SCHEMA {
        return false;
    }
    let slots = [journal.old_slot, journal.spare_slot].into_iter().flatten();
    if slots.clone().any(|slot| slot == 0 || slot > 2)
        || (journal.old_slot.is_some() && journal.old_slot == journal.spare_slot)
    {
        return false;
    }
    let expected_presence = match journal.slot_mode {
        SlotMode::Migrated => PassphrasePresence::Migrated,
        SlotMode::Absent => PassphrasePresence::Absent,
        SlotMode::Declined => PassphrasePresence::Declined,
    };
    if state.passphrase_presence != expected_presence {
        return false;
    }
    if journal.slot_mode != SlotMode::Migrated
        && (journal.old_slot.is_some()
            || journal.spare_slot.is_some()
            || state.active_slot.is_some())
    {
        return false;
    }
    if journal.slot_mode == SlotMode::Migrated {
        let Some(spare) = journal.spare_slot else {
            return false;
        };
        if journal.old_slot.is_none() {
            return false;
        }
        if !journal.phase.at_or_after(Phase::Flipped) && state.active_slot != journal.old_slot {
            // The R6 state write may precede the R6 journal write by one crash.
            if state.generation != journal.generation.saturating_add(1)
                || state.active_slot != Some(spare)
            {
                return false;
            }
        }
        if journal.phase.at_or_after(Phase::Flipped) && state.active_slot != Some(spare) {
            return false;
        }
        if journal.phase.at_or_after(Phase::SlotWritten)
            && !backend
                .exists(&ItemRef::new(vault, ItemClass::PassphraseSlot(spare)))
                .unwrap_or(false)
        {
            return false;
        }
    }
    if journal.phase.at_or_after(Phase::Published) && journal.canary != Canary::Passed {
        return false;
    }
    if journal.phase.at_or_after(Phase::Staged)
        && !journal
            .new_digest
            .as_deref()
            .is_some_and(|value| value.len() == 64)
    {
        return false;
    }
    true
}

fn rollback_outcome<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
    state: &StateRecord,
    lock: &mut FileLock,
) -> HkResult<RecoveryOutcome> {
    rollback(vault, journal, store, state, lock)?;
    Ok(RecoveryOutcome::RolledBack)
}

/// N-3: every recovery state write reloads and saves under the same `.lock`
/// the migration engines use, so a concurrent writer cannot lose the marker.
fn write_state_under_lock(vault: &Path, mutate: impl FnOnce(&mut StateRecord)) -> HkResult<()> {
    let Some(_lock) = FileLock::try_acquire(&vault.join(VAULT_LOCK))? else {
        return Err(HkError::new(Code::RotationInProgress));
    };
    let mut state = read_state(vault)?.unwrap_or_default();
    mutate(&mut state);
    write_state(vault, &state)
}

fn mark_incomplete(vault: &Path, phase: &str) -> HkResult<RecoveryOutcome> {
    let phase = phase.to_owned();
    write_state_under_lock(vault, |state| {
        state.rotation.state = RotationState::Incomplete;
        state.rotation.phase = phase.clone();
    })?;
    Ok(RecoveryOutcome::Incomplete { phase })
}

/// Records an R8 postcheck failure without ever marking the rotation
/// `incomplete`: the rotation itself is complete and repairable (§4.2.10c R8).
pub fn mark_postcheck_failed(vault: &Path, reason: &str) -> HkResult<()> {
    let reason = reason.chars().take(64).collect::<String>();
    write_state_under_lock(vault, |state| {
        state.rotation.state = RotationState::PostcheckFailed;
        state.rotation.phase = reason.clone();
        state.rotation.at = Some(stable_now(&SystemClock));
    })
}

fn rollback<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
    state: &StateRecord,
    // Kept as a parameter so callers must hold the guard for the whole write.
    _lock: &mut FileLock,
) -> HkResult<()> {
    remove_if_present(&vault.join(NEW_FILE))?;
    remove_if_present(&vault.join(PREV_FILE))?;
    // C3/C4/C5-old: the spare is journal-named from R1 onwards. Delete it on
    // every rollback arm, but never delete the state record's active slot.
    if journal.slot_mode == SlotMode::Migrated
        && let Some(spare) = journal.spare_slot
        && state.active_slot != Some(spare)
    {
        store.delete_slot(vault, spare)?;
    }
    let mut state = state.clone();
    state.clear_marker();
    write_state(vault, &state)?;
    remove_if_present(&vault.join(JOURNAL_FILE))?;
    sync_directory(vault);
    Ok(())
}

/// R7 cleanup: an idempotent delete-if-present list. `hook` is `None` in
/// recovery and a fault injector in engine tests (I-10).
fn cleanup<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
    state: &StateRecord,
    // Kept as a parameter so callers must hold the guard for the whole write.
    _lock: &mut FileLock,
    hook: Option<&FaultHook>,
) -> HkResult<()> {
    if journal.slot_mode == SlotMode::Migrated
        && let Some(old) = journal.old_slot
        && state.active_slot != Some(old)
    {
        store.delete_slot(vault, old)?;
        if let Some(hook) = hook {
            hook("cleanup-old-slot")?;
        }
    }
    remove_if_present(&vault.join(PREV_FILE))?;
    if let Some(hook) = hook {
        hook("cleanup-prev")?;
    }
    let mut state = state.clone();
    state.clear_marker();
    write_state(vault, &state)?;
    if let Some(hook) = hook {
        hook("cleanup-marker")?;
    }
    remove_if_present(&vault.join(JOURNAL_FILE))?;
    if let Some(hook) = hook {
        hook("cleanup-journal")?;
    }
    sync_directory(vault);
    Ok(())
}

fn roll_forward<B: KeychainBackend>(
    vault: &Path,
    journal: &Journal,
    store: &PresenceStore<B>,
    state: &StateRecord,
    lock: &mut FileLock,
) -> HkResult<RecoveryOutcome> {
    let mut next = state.clone();
    // The journal holds the pre-rotation generation. A crash after the R6 state
    // write but before the R6 journal write must not bump it a second time.
    next.generation = if journal.phase.at_or_after(Phase::Flipped) {
        state.generation
    } else {
        journal.generation.saturating_add(1)
    };
    if journal.slot_mode == SlotMode::Migrated {
        next.active_slot = journal.spare_slot;
        next.passphrase_presence = PassphrasePresence::Migrated;
        next.presence_slots = 1;
    }
    write_state(vault, &next)?;
    sync_directory(vault);
    let mut verified = journal.clone();
    verified.phase = Phase::Verified;
    write_journal(vault, &verified)?;
    cleanup(vault, &verified, store, &next, lock, None)?;
    Ok(RecoveryOutcome::Complete {
        postcheck_required: journal.slot_mode == SlotMode::Migrated,
    })
}

/// Startup recovery for every prefix C0–C11. Never decrypts, never prompts.
/// The lock is taken before the journal is read; both are re-read under it so
/// a rotator that finishes between the two cannot be acted on twice.
pub fn recover<B: KeychainBackend>(vault: &Path, backend: &B) -> HkResult<RecoveryOutcome> {
    let lock_path = vault.join(ROTATION_LOCK);
    let Some(mut lock) = FileLock::try_acquire(&lock_path)? else {
        return Ok(RecoveryOutcome::InProgress);
    };
    let Some(journal) = read_journal(vault)? else {
        // M-3: a marker without a journal is a stale in-progress record, not a
        // permanent refusal. R1 always writes the journal before the marker.
        // A corrupt record cannot carry a trustworthy marker, but it must not
        // prevent `status`/`lock`/repair from being answered (M-D). Strict
        // callers still fail on their own locked state read.
        if let Some(mut state) = read_state(vault).ok().flatten()
            && state.rotation.state == RotationState::InProgress
        {
            state.clear_marker();
            write_state(vault, &state)?;
        }
        sync_directory(vault);
        return Ok(RecoveryOutcome::None);
    };
    let state = read_state(vault)?.unwrap_or_default();
    if !journal_valid(vault, &journal, &state, backend) {
        return mark_incomplete(vault, journal.phase.as_str());
    }
    let store = PresenceStore::new(backend);
    let have_new = vault.join(NEW_FILE).exists();
    let have_prev = vault.join(PREV_FILE).exists();

    // C10: `identity.age` absent (the r7 hole). Both arms need a phase that can
    // have removed the live file, an exact digest match and a passed canary.
    if !vault.join(IDENTITY_FILE).exists() && !journal.phase.at_or_after(Phase::Flipped) {
        if have_new
            && journal.phase.at_or_after(Phase::PrevKept)
            && journal.canary == Canary::Passed
            && live_digest(vault, NEW_FILE).as_deref() == journal.new_digest.as_deref()
        {
            fs::rename(vault.join(NEW_FILE), vault.join(IDENTITY_FILE))?;
            sync_directory(vault);
            return roll_forward(vault, &journal, &store, &state, &mut lock);
        }
        if have_prev
            && journal.phase.at_or_after(Phase::PrevKept)
            && live_digest(vault, PREV_FILE).as_deref() == Some(journal.old_digest.as_str())
        {
            fs::rename(vault.join(PREV_FILE), vault.join(IDENTITY_FILE))?;
            sync_directory(vault);
            return rollback_outcome(vault, &journal, &store, &state, &mut lock);
        }
        return mark_incomplete(vault, journal.phase.as_str());
    }

    let live = live_digest(vault, IDENTITY_FILE);
    match journal.phase {
        Phase::Begun
        | Phase::Staged
        | Phase::SlotWritten
        | Phase::SlotSkipped
        | Phase::PrevKept => {
            // C5: from R4 onwards the digest of the live file decides, never
            // the journal phase. A NEW digest here is a kill inside R5.
            // M-A: a roll-forward (unlike a rollback) still needs the canary
            // to have passed; digests alone cannot authorise promotion.
            if live.as_deref() == journal.new_digest.as_deref()
                && journal.phase.at_or_after(Phase::PrevKept)
                && journal.canary == Canary::Passed
            {
                roll_forward(vault, &journal, &store, &state, &mut lock)
            } else if live.as_deref() == Some(journal.old_digest.as_str()) {
                rollback_outcome(vault, &journal, &store, &state, &mut lock)
            } else {
                mark_incomplete(vault, journal.phase.as_str())
            }
        }
        Phase::Published => {
            if live.as_deref() == journal.new_digest.as_deref() {
                roll_forward(vault, &journal, &store, &state, &mut lock)
            } else if live.as_deref() == Some(journal.old_digest.as_str()) {
                rollback_outcome(vault, &journal, &store, &state, &mut lock)
            } else {
                mark_incomplete(vault, journal.phase.as_str())
            }
        }
        Phase::Flipped | Phase::Verified => {
            if live.as_deref() != journal.new_digest.as_deref() {
                return mark_incomplete(vault, journal.phase.as_str());
            }
            cleanup(vault, &journal, &store, &state, &mut lock, None)?;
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
    fault: Option<Arc<FaultHook>>,
    session_end: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// R0 inputs must agree with the state record read under both locks. A forged
/// or stale `old_slot`/`spare_slot` otherwise overwrites the live passphrase.
fn input_valid(input: &RotationInput, state: &StateRecord) -> bool {
    match input.slot_mode {
        SlotMode::Migrated => {
            state.passphrase_presence == PassphrasePresence::Migrated
                && input
                    .old_slot
                    .is_some_and(|slot| Some(slot) == state.active_slot)
                && input.spare_slot.is_some_and(|slot| (1..=2).contains(&slot))
                && input.old_slot != input.spare_slot
        }
        SlotMode::Absent | SlotMode::Declined => {
            let expected = if input.slot_mode == SlotMode::Absent {
                PassphrasePresence::Absent
            } else {
                PassphrasePresence::Declined
            };
            state.passphrase_presence == expected
                && state.active_slot.is_none()
                && input.old_slot.is_none()
                && input.spare_slot.is_none()
        }
    }
}

impl<B: KeychainBackend, C: IdentityCrypto> RotationEngine<B, C> {
    /// Builds an engine with injected backend, crypto and clock.
    #[must_use]
    pub fn new(backend: B, crypto: C, clock: Arc<dyn Clock>) -> Self {
        Self {
            store: PresenceStore::new(backend),
            crypto,
            clock,
            fault: None,
            session_end: None,
        }
    }

    /// Installs a step-boundary fault hook for deterministic crash tests.
    ///
    /// Issue #1646: a crash-injection seam, not product API. Compiled only with
    /// `rotation-test-hooks` in a debug build, which a release build refuses to
    /// enable and a debug-assertions-off profile never compiles.
    #[cfg(all(debug_assertions, feature = "rotation-test-hooks"))]
    #[must_use]
    pub fn with_fault_hook(mut self, hook: Arc<FaultHook>) -> Self {
        self.fault = Some(hook);
        self
    }

    /// Installs the R1 "end every session" hook (§4.2.10b). Production wiring
    /// belongs to the CLI slice; the seam and its test belong here.
    #[must_use]
    pub fn with_session_end_hook(mut self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.session_end = Some(hook);
        self
    }

    fn checkpoint(&self, label: &str) -> HkResult<()> {
        match &self.fault {
            Some(hook) => hook(label),
            None => Ok(()),
        }
    }

    /// Runs R0–R7. R8/R9 are the CLI's postcheck/report steps (§4.2.10c).
    pub fn rotate(&self, input: RotationInput) -> HkResult<RotationReport> {
        let vault = &input.vault;
        let early = read_state(vault)?.unwrap_or_default();
        if early.rotation.state != RotationState::None
            || vault.join(JOURNAL_FILE).exists()
            || vault.join(NEW_FILE).exists()
        {
            return Err(HkError::new(Code::RotationInProgress));
        }
        self.store.probe()?; // R0 DP probe; no write before this succeeds
        let result = {
            // Both locks are dropped before any rollback recovery runs.
            let _write_lock = FileLock::acquire(&vault.join(VAULT_LOCK))?;
            let mut rotation_lock = FileLock::acquire(&vault.join(ROTATION_LOCK))?;
            // Re-read under the locks: a concurrent state change must not be
            // overwritten by a stale R0 clone (I-5).
            let state = read_state(vault)?.unwrap_or_default();
            // R0 preflight: rotation is not a bootstrap or a migration repair.
            // A pre-cutover vault must finish HK3 first (N-3).
            if state.state != MigrationState::Complete {
                return Err(HkError::new(Code::HardeningMigrationRequired));
            }
            if state.rotation.state != RotationState::None
                || vault.join(JOURNAL_FILE).exists()
                || vault.join(NEW_FILE).exists()
                || !input_valid(&input, &state)
            {
                return Err(HkError::new(Code::RotationFailed));
            }
            self.rotate_locked(&input, &state, &mut rotation_lock)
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
        lock: &mut FileLock,
    ) -> HkResult<RotationReport> {
        let vault = &input.vault;
        let old_bytes = Zeroizing::new(
            fs::read(vault.join(IDENTITY_FILE)).map_err(|_| HkError::new(Code::Io))?,
        );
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
        if let Some(end_sessions) = &self.session_end {
            end_sessions();
        }
        self.checkpoint("begun")?;

        // R2: stage and canary against the in-memory identity from R0.
        let new_bytes = Zeroizing::new(
            self.crypto
                .encrypt(&input.identity, &input.new_passphrase)?,
        );
        atomic_write(&vault.join(NEW_FILE), &new_bytes)?;
        journal.phase = Phase::Staged;
        journal.new_digest = Some(digest(&new_bytes));
        write_journal(vault, &journal)?;
        self.checkpoint("staged")?;
        let roundtrip = Zeroizing::new(self.crypto.decrypt(&new_bytes, &input.new_passphrase)?);
        let canary_ok = constant_time_equal(roundtrip.as_slice(), input.identity.as_slice())
            && constant_time_equal(
                self.crypto.recipient(&roundtrip)?.as_bytes(),
                recipient.as_bytes(),
            );
        if !canary_ok {
            return Err(HkError::new(Code::RotationFailed));
        }
        journal.canary = Canary::Passed;
        write_journal(vault, &journal)?;
        self.checkpoint("staged-canary")?;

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
        self.checkpoint("slot")?;

        // R4: preserve the old identity and verify its digest.
        atomic_write(&vault.join(PREV_FILE), &old_bytes)?;
        if live_digest(vault, PREV_FILE).as_deref() != Some(old_digest.as_str()) {
            return Err(HkError::new(Code::RotationFailed));
        }
        journal.phase = Phase::PrevKept;
        write_journal(vault, &journal)?;
        self.checkpoint("prev")?;

        // R5: one atomic publication rename; no interval without identity.age.
        fs::rename(vault.join(NEW_FILE), vault.join(IDENTITY_FILE))?;
        sync_directory(vault);
        journal.phase = Phase::Published;
        write_journal(vault, &journal)?;
        self.checkpoint("published")?;

        // R6: one atomic state write, then its journal entry. The journal
        // retains the pre-rotation generation for idempotent recovery.
        let mut flipped = state.clone();
        flipped.generation = journal.generation.saturating_add(1);
        if input.slot_mode == SlotMode::Migrated {
            flipped.active_slot = input.spare_slot;
            flipped.passphrase_presence = PassphrasePresence::Migrated;
            flipped.presence_slots = 1;
        }
        write_state(vault, &flipped)?;
        sync_directory(vault);
        self.checkpoint("flipped-state")?;
        journal.phase = Phase::Flipped;
        write_journal(vault, &journal)?;
        self.checkpoint("flipped")?;

        // R7: verify by metadata only, journal `verified`, then cleanup.
        if live_digest(vault, IDENTITY_FILE).as_deref() != journal.new_digest.as_deref()
            || live_digest(vault, PREV_FILE).as_deref() != Some(old_digest.as_str())
        {
            return Err(HkError::new(Code::RotationFailed));
        }
        journal.phase = Phase::Verified;
        write_journal(vault, &journal)?;
        self.checkpoint("verified")?;
        cleanup(
            vault,
            &journal,
            &self.store,
            &flipped,
            lock,
            self.fault.as_deref(),
        )?;
        Ok(RotationReport::Complete {
            generation: flipped.generation,
            postcheck_required: input.slot_mode == SlotMode::Migrated,
        })
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::{format_unix_ms, stable_now};
    use crate::session::FakeClock;

    #[test]
    fn unix_zero_and_a_known_instant_are_real_timestamps() {
        assert_eq!(format_unix_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_unix_ms(1_700_006_400_000),
            "2023-11-15T00:00:00.000Z"
        );
    }

    #[test]
    fn journal_timestamps_are_wall_clock_even_with_a_fake_session_clock() {
        let stamp = stable_now(&FakeClock::new(7));
        let year: u32 = stamp[..4].parse().expect("four-digit year");
        assert!(
            year >= 2024,
            "a monotonic session clock must never be formatted as an epoch date: {stamp}"
        );
    }
}

#[cfg(test)]
mod lock_tests {
    use super::{FileLock, ROTATION_LOCK, RecoveryOutcome, recover};
    use crate::store::FakeKeychain;
    use rustix::fs::FlockOperation;
    use std::{fs::OpenOptions, os::fd::AsFd};

    #[test]
    fn recovery_never_unlinks_a_lock_another_opener_may_hold() {
        let dir = tempfile::tempdir().expect("temp vault");
        let path = dir.path().join(ROTATION_LOCK);
        // This opener gets its fd BEFORE recovery takes and releases the lock.
        let preopened = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .expect("pre-opened lock");

        let outcome = recover(dir.path(), &FakeKeychain::new()).expect("recover");
        assert_eq!(outcome, RecoveryOutcome::None);
        assert!(
            path.exists(),
            "a completed recovery must not unlink the lock"
        );

        rustix::fs::flock(preopened.as_fd(), FlockOperation::NonBlockingLockExclusive)
            .expect("pre-opened fd can be locked");
        assert!(
            FileLock::try_acquire(&path).expect("try_acquire").is_none(),
            "exclusion must hold on the same inode after recovery"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_rotation_lock_is_refused() {
        let dir = tempfile::tempdir().expect("temp vault");
        let outside = dir.path().join("outside.lock");
        std::fs::write(&outside, b"").expect("outside file");
        std::os::unix::fs::symlink(&outside, dir.path().join(ROTATION_LOCK))
            .expect("symlinked lock");

        assert!(
            FileLock::acquire(&dir.path().join(ROTATION_LOCK)).is_err(),
            "O_NOFOLLOW must refuse a lock path that leaves the vault"
        );
    }
}
