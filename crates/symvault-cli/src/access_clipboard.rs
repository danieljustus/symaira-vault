//! The copy ledger, its lock and the detached clearer (design §6.4, §10.1 row S9).
//!
//! A copy puts one released value on the general pasteboard with the concealed
//! marker and remembers **which** write it was: a `copy_id`, the pasteboard's
//! change count at that moment and the instant the value should be gone. That
//! record is what makes the clear recoverable — the detached clearer, a later
//! `access clipboard-clear --copy-id`, and the next `access copy` all read the
//! same ledger, and each of them clears only when the pasteboard's change count
//! still equals the recorded one ([`symvault_platform::concealed_clipboard`]).
//! A killed clearer therefore leaves a record, not a secret that nobody can
//! find: the next copy re-checks every expired record before it takes the
//! pasteboard.
//!
//! The ledger lives at `<vault>/.runtime-access.clipboard.json` (0600, atomic
//! replace). The name is deliberate: it is runtime state, not vault content, and
//! the S15 deny-list glob `.runtime-access.*` already keeps it out of commits,
//! out of backups and out of the pre-push scan without adding a second rule for
//! the same kind of file (the approval limiter owns `.runtime-access.json`).
//!
//! **Every read-modify-write of the ledger runs under an exclusive lock**
//! (`<vault>.runtime-access.clipboard.lock`, the pattern the value gate uses for
//! `.runtime-access.lock`). Without it two actors that each load, edit and
//! replace the whole document can lose one another's records: a clearer that
//! loaded the ledger before a newer copy saved it would write its stale copy
//! back and delete the newer record, so the newer value would lose its TTL and
//! its recovery handle (review S9/S10 I2). The lock is never held across the
//! detached clearer's `--ttl` sleep.
//!
//! Nothing here holds a value: a record carries an id, a counter, an instant and
//! the entry path and field name the person saw — never the copied text.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use symvault_platform::concealed_clipboard::{
    ConcealedPasteboard, PasteboardClear, PasteboardWrite,
};

/// The ledger file inside the vault, covered by the `.runtime-access.*` deny
/// rule (design §5.9.1).
pub const LEDGER_FILE: &str = ".runtime-access.clipboard.json";

/// The ledger's exclusive lock, next to the ledger and next to the value gate's
/// own `.runtime-access.lock`.
pub const LEDGER_LOCK_FILE: &str = ".runtime-access.clipboard.lock";

/// The default copy lifetime (design §6.1 `[--ttl 30s]`).
pub const DEFAULT_TTL: Duration = Duration::from_secs(30);

/// The longest copy lifetime this build accepts.
///
/// Design §6.1 names the default but no ceiling. A copied secret is a short-lived
/// convenience, so the accepted range is one second to five minutes: an unbounded
/// `--ttl` would turn a copy into an indefinite pasteboard secret that only a
/// change-count match could ever take back.
pub const MAX_TTL: Duration = Duration::from_secs(300);

/// Hex characters of a [`CopyRecord::copy_id`].
pub const COPY_ID_HEX_LEN: usize = 16;

/// Records kept in the ledger; older ones are dropped once they are cleared.
const MAX_RECORDS: usize = 16;

/// Seconds a cleared record is kept for a late `--copy-id` re-query.
const RETAIN_CLEARED_SECONDS: i64 = 60 * 60;

const LEDGER_SCHEMA: u32 = 1;

/// One concealed write this vault made and has not finished clearing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CopyRecord {
    /// Opaque id the caller uses to re-check or clear this copy.
    pub copy_id: String,
    /// The pasteboard change count immediately after the write.
    ///
    /// `None` is a record whose write has not been confirmed yet: the entry is
    /// written **before** the pasteboard so that a ledger that cannot be saved
    /// refuses before a secret exists (review S9/S10 I1). Such a record is
    /// cleared by the copy id the pasteboard carries, not by a counter, because
    /// the write stores that id before the value (review fix-2 N2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_count: Option<i64>,
    /// Unix seconds after which the value must be gone.
    pub expires_at: i64,
    /// The lifetime the caller asked for, in seconds. The detached clearer
    /// bounds its wall-clock wait by this, so a backward clock change cannot
    /// stretch the wait beyond the TTL the person approved (review S9/S10 M2).
    #[serde(default)]
    pub ttl_seconds: u64,
    /// The entry path the person approved.
    pub path: String,
    /// The field the person approved.
    pub field: String,
    /// `None` while the value may still be on the pasteboard, `Some(..)` once a
    /// clearer reported a result (`false` = this vault did not clear it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<bool>,
}

impl CopyRecord {
    /// A record for one write that has not reached the pasteboard yet.
    #[must_use]
    pub fn pending(
        copy_id: String,
        expires_at: i64,
        ttl: Duration,
        path: &str,
        field: &str,
    ) -> Self {
        Self {
            copy_id,
            change_count: None,
            expires_at,
            ttl_seconds: ttl.as_secs(),
            path: path.to_owned(),
            field: field.to_owned(),
            cleared: None,
        }
    }

    /// A record for a write the pasteboard confirmed.
    ///
    /// The production path builds a [`CopyRecord::pending`] record and adds the
    /// count with [`CopyLedger::confirm`]; this constructor is for tests and for
    /// a ledger written by hand.
    #[cfg(test)]
    #[must_use]
    pub fn new(
        copy_id: String,
        change_count: Option<i64>,
        expires_at: i64,
        path: &str,
        field: &str,
    ) -> Self {
        Self {
            copy_id,
            change_count,
            expires_at,
            ttl_seconds: 0,
            path: path.to_owned(),
            field: field.to_owned(),
            cleared: None,
        }
    }

    /// Whether the clear deadline has passed.
    #[must_use]
    pub const fn is_expired(&self, now: i64) -> bool {
        self.expires_at <= now
    }

    /// How long a clearer may still wait at wall-clock `now`.
    ///
    /// The remainder of the deadline, clamped to the lifetime the caller asked
    /// for: after a backward clock change `expires_at - now` can be larger than
    /// the TTL, and a secret must not outlive the TTL because of it (review
    /// S9/S10 M2). A record without a stored lifetime (an older ledger) waits at
    /// most [`MAX_TTL`].
    #[must_use]
    pub fn remaining_wait(&self, now: i64) -> Duration {
        let by_deadline = self.expires_at.saturating_sub(now).max(0);
        let ceiling = if self.ttl_seconds == 0 {
            i64::try_from(MAX_TTL.as_secs()).unwrap_or(i64::MAX)
        } else {
            i64::try_from(self.ttl_seconds).unwrap_or(i64::MAX)
        };
        Duration::from_secs(u64::try_from(by_deadline.min(ceiling)).unwrap_or(0))
    }
}

/// The ledger document.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CopyLedger {
    /// Document version; a foreign value loads as an empty ledger.
    #[serde(default)]
    pub schema_version: u32,
    /// Newest last.
    #[serde(default)]
    pub records: Vec<CopyRecord>,
}

impl CopyLedger {
    /// Appends a record.
    pub fn insert(&mut self, record: CopyRecord) {
        self.schema_version = LEDGER_SCHEMA;
        self.records.push(record);
    }

    /// The record of one copy id.
    #[must_use]
    pub fn find(&self, copy_id: &str) -> Option<&CopyRecord> {
        self.records.iter().find(|record| record.copy_id == copy_id)
    }

    /// The most recent record, which is the only one that can still own the
    /// pasteboard.
    #[must_use]
    pub fn newest(&self) -> Option<&CopyRecord> {
        self.records.last()
    }

    /// Records the outcome of one clear.
    pub fn mark(&mut self, copy_id: &str, cleared: bool) {
        if let Some(record) = self
            .records
            .iter_mut()
            .find(|record| record.copy_id == copy_id)
        {
            record.cleared = Some(cleared);
        }
    }

    /// Records the change count a confirmed write produced.
    pub fn confirm(&mut self, copy_id: &str, change_count: i64) {
        if let Some(record) = self
            .records
            .iter_mut()
            .find(|record| record.copy_id == copy_id)
        {
            record.change_count = Some(change_count);
        }
    }

    /// Drops the record of a copy that never reached the pasteboard.
    pub fn remove(&mut self, copy_id: &str) {
        self.records.retain(|record| record.copy_id != copy_id);
    }

    /// Drops records no caller can still be interested in: a settled record
    /// older than [`RETAIN_CLEARED_SECONDS`] and anything beyond [`MAX_RECORDS`].
    ///
    /// An **uncleared** record is kept regardless of age and regardless of
    /// whether it has a change count: it is the only evidence that a value may
    /// still be on the pasteboard. A record without a count is actionable now
    /// that every write stores its copy id on the pasteboard (review fix-2 N2)
    /// — the clearer verifies ownership instead of trusting a counter.
    pub fn prune(&mut self, now: i64) {
        self.records.retain(|record| {
            record.cleared.is_none()
                || now.saturating_sub(record.expires_at) < RETAIN_CLEARED_SECONDS
        });
        if self.records.len() > MAX_RECORDS {
            let drop = self.records.len().saturating_sub(MAX_RECORDS);
            self.records.drain(..drop);
        }
    }
}

/// The ledger as the copy tail needs it: load, save and the lock are seams so
/// the failure branches (a ledger that cannot be written) are testable.
pub trait LedgerStore: Send + Sync {
    /// The ledger of `vault`; a missing, unreadable or foreign document is the
    /// empty ledger.
    fn load(&self, vault: &Path) -> CopyLedger;
    /// Replaces the ledger atomically.
    ///
    /// # Errors
    /// A sentence for the refusal envelope.
    fn save(&self, vault: &Path, ledger: &CopyLedger) -> Result<(), String>;
}

/// The production ledger: the JSON document next to the approval limiter.
#[derive(Debug, Default)]
pub struct FileLedger;

impl LedgerStore for FileLedger {
    /// Loads the ledger of `vault`.
    ///
    /// A missing, unreadable or foreign document is the empty ledger: the ledger
    /// is a recovery aid, not a lock by itself, and refusing a copy because its
    /// bookkeeping is damaged would leave the pasteboard unwatched instead of
    /// watched. Every guard consequence of a lost record is the safe one — a
    /// clear that does not happen is re-attempted by the next copy, and no
    /// record can clear a pasteboard it did not write.
    fn load(&self, vault: &Path) -> CopyLedger {
        let Ok(bytes) = fs::read(vault.join(LEDGER_FILE)) else {
            return CopyLedger::default();
        };
        match serde_json::from_slice::<CopyLedger>(&bytes) {
            Ok(ledger) if ledger.schema_version == LEDGER_SCHEMA => ledger,
            _ => CopyLedger::default(),
        }
    }

    fn save(&self, vault: &Path, ledger: &CopyLedger) -> Result<(), String> {
        let bytes = serde_json::to_vec(ledger).map_err(|error| error.to_string())?;
        write_private(&vault.join(LEDGER_FILE), &bytes).map_err(|error| error.to_string())
    }
}

/// The exclusive lock of the ledger, held for one load → change → save
/// transaction and dropped with this value.
#[derive(Debug)]
pub struct LedgerLock {
    _file: File,
}

impl LedgerLock {
    /// Takes the ledger lock of `vault`.
    ///
    /// The lock is a separate file (never the ledger inode): the ledger is
    /// replaced by a rename on every save, so an inode lock would let the next
    /// actor lock the new file while another still holds the old one.
    ///
    /// # Errors
    /// A sentence when the lock file cannot be opened or locked.
    pub fn acquire(vault: &Path) -> Result<Self, String> {
        let path = vault.join(LEDGER_LOCK_FILE);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|error| format!("open the clipboard ledger lock: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        file.lock()
            .map_err(|error| format!("lock the clipboard ledger: {error}"))?;
        Ok(Self { _file: file })
    }
}

/// Replaces one file atomically with 0600 permissions (the pattern
/// `.runtime-access.json` uses, `value_gate::write_state`).
///
/// A save is only reported as successful when the directory entry is durable:
/// the ledger promises a TTL before the value is published, so a rename whose
/// directory `fsync` failed is a **failure** — the caller then refuses before
/// the pasteboard instead of promising a deadline nobody can recover (review
/// fix-2 N2).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_private_with(path, bytes, sync_directory)
}

/// `fsync` of a directory: makes the rename that created or replaced the entry
/// durable.
fn sync_directory(directory: &Path) -> std::io::Result<()> {
    File::open(directory)?.sync_all()
}

/// [`write_private`] with an injectable directory `fsync`, so the fail-closed
/// path is testable without a filesystem that can be made to lose a rename.
fn write_private_with(
    path: &Path,
    bytes: &[u8],
    sync_directory: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().map_or_else(
        || LEDGER_FILE.to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let temp: PathBuf = directory.join(format!(
        "{file_name}.tmp.{}.{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    sync_directory(directory)
}

/// The OS random source behind a copy id.
pub trait CopyIdSource: Send + Sync {
    /// A fresh copy id.
    ///
    /// # Errors
    /// A sentence when the OS refuses random bytes.
    fn new_id(&self) -> Result<String, String>;
}

/// The production copy id: 16 hex characters from the OS source.
#[derive(Debug, Default)]
pub struct OsCopyIds;

impl CopyIdSource for OsCopyIds {
    fn new_id(&self) -> Result<String, String> {
        new_copy_id()
    }
}

/// A fresh copy id: 16 hex characters from the OS source.
///
/// # Errors
/// A sentence when the OS refuses random bytes. A copy without an id cannot be
/// re-checked, so the caller must fail **before** it touches the pasteboard
/// rather than write an unaddressable value.
pub fn new_copy_id() -> Result<String, String> {
    let mut bytes = [0_u8; COPY_ID_HEX_LEN / 2];
    getrandom::fill(&mut bytes).map_err(|error| format!("generate a copy id: {error}"))?;
    let mut id = String::with_capacity(COPY_ID_HEX_LEN);
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    Ok(id)
}

/// The wall clock the ledger and the TTL are measured against.
pub trait CopyClock: Send + Sync {
    /// Unix seconds.
    fn now_unix(&self) -> i64;
}

/// The system clock.
#[derive(Debug, Default)]
pub struct SystemCopyClock;

impl CopyClock for SystemCopyClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or_default()
    }
}

/// The waiting half of the detached clearer, injectable so an automated test can
/// assert the deadline without sleeping.
pub trait CopySleeper: Send + Sync {
    /// Waits for `duration`.
    fn sleep(&self, duration: Duration);
}

/// The system sleeper.
#[derive(Debug, Default)]
pub struct SystemSleeper;

impl CopySleeper for SystemSleeper {
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Starts the process that clears one copy when its TTL elapses.
pub trait ClearerSpawner: Send + Sync {
    /// Starts the clearer for `copy_id` and returns without waiting for it.
    ///
    /// # Errors
    ///
    /// A sentence for the receipt when the process cannot be started.
    fn spawn(&self, vault: &Path, copy_id: &str) -> Result<(), String>;
}

/// The production spawner: the same binary, the same vault, a new process.
///
/// The child inherits the environment (it needs the same keyring selection and
/// the same `CI` decision the parent had), but none of the parent's streams: the
/// clearer writes nothing to the caller's stdout, so the one JSON document of
/// the copy stays the only thing on that stream.
#[derive(Debug, Default)]
pub struct ProcessClearerSpawner;

impl ClearerSpawner for ProcessClearerSpawner {
    fn spawn(&self, vault: &Path, copy_id: &str) -> Result<(), String> {
        let executable = std::env::current_exe()
            .map_err(|error| format!("resolve the symvault binary: {error}"))?;
        Command::new(executable)
            .arg("access")
            .arg("clipboard-clear")
            .arg("--vault")
            .arg(vault)
            .arg("--copy-id")
            .arg(copy_id)
            .arg("--clearer")
            .arg("--json")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_child| ())
            .map_err(|error| format!("start the clipboard clearer: {error}"))
    }
}

/// One guarded clear of a recorded write (design §6.4).
///
/// The guard is best effort: the change count is read and the clear is sent in
/// two platform calls, so a foreign write between them is still lost
/// (ADR 0048 decision 22). Everything the guard *can* see — a write that landed
/// before the check — leaves the pasteboard untouched and reports
/// `cleared: false`.
///
/// # Errors
/// The platform message when the pasteboard cannot be reached; nothing was
/// cleared in that case.
pub fn guarded_clear(
    pasteboard: &dyn ConcealedPasteboard,
    change_count: i64,
) -> Result<PasteboardClear, String> {
    pasteboard
        .clear_if_unchanged(PasteboardWrite { change_count })
        .map_err(|error| error.message)
}

/// The clear of a record whose change count was never recorded, verified by the
/// copy id the pasteboard carries (review fix-2 N2).
///
/// A crash after the value reached the pasteboard and before the ledger learned
/// its count leaves a record that the counter guard cannot check. Every write
/// stores its copy id on the pasteboard **before** the value for exactly this
/// case: when the pasteboard still reports our id the value is ours and is
/// cleared; when it reports another id, or none, nothing is cleared — a foreign
/// clipboard is never destroyed. An unreadable pasteboard is an error, so the
/// record survives for the next attempt.
///
/// # Errors
/// The platform message when the pasteboard cannot be read or cleared; nothing
/// was proven in that case.
pub fn guarded_clear_owned(
    pasteboard: &dyn ConcealedPasteboard,
    copy_id: &str,
) -> Result<PasteboardClear, String> {
    let owner = pasteboard.copy_owner().map_err(|error| error.message)?;
    if owner.as_deref() != Some(copy_id) {
        let change_count = pasteboard.change_count().map_err(|error| error.message)?;
        return Ok(PasteboardClear {
            cleared: false,
            change_count,
        });
    }
    let after = pasteboard
        .clear_unconditional()
        .map_err(|error| error.message)?;
    Ok(PasteboardClear {
        cleared: true,
        change_count: after,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        COPY_ID_HEX_LEN, CopyIdSource, CopyLedger, CopyRecord, DEFAULT_TTL, FileLedger, LedgerLock,
        LedgerStore, MAX_RECORDS, MAX_TTL, OsCopyIds, new_copy_id, write_private,
    };
    use std::sync::mpsc;
    use std::time::Duration;
    use symvault_core::platform::PlatformError;
    use symvault_platform::ConcealedPasteboard;
    use symvault_platform::concealed_clipboard::{
        PasteboardBackend, PasteboardClear, SystemPasteboard,
    };

    fn record(id: &str, change_count: i64, expires_at: i64) -> CopyRecord {
        CopyRecord::new(
            id.to_owned(),
            Some(change_count),
            expires_at,
            "a/b",
            "password",
        )
    }

    #[test]
    fn the_default_ttl_is_the_documented_thirty_seconds_and_the_ceiling_is_five_minutes() {
        assert_eq!(DEFAULT_TTL.as_secs(), 30);
        assert_eq!(MAX_TTL.as_secs(), 300);
        assert_eq!(COPY_ID_HEX_LEN, 16);
        let id = new_copy_id().expect("id");
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(id, new_copy_id().expect("second id"));
        assert_eq!(OsCopyIds.new_id().expect("seam").len(), 16);
    }

    #[test]
    fn a_record_carries_no_value_only_the_target_and_the_counter() {
        let record = record("0011223344556677", 7, 1_700_000_030);
        let document = serde_json::to_string(&record).expect("json");
        assert!(document.contains("\"copy_id\":\"0011223344556677\""));
        assert!(document.contains("\"change_count\":7"));
        assert!(!document.contains("value"));
        assert!(!record.is_expired(1_700_000_029));
        assert!(record.is_expired(1_700_000_030));
    }

    /// Review S9/S10 M2: the clearer may not wait longer than the TTL it was
    /// started for, however far the wall clock has moved backwards.
    #[test]
    fn the_wait_is_bounded_by_the_requested_ttl_not_by_the_wall_clock() {
        let mut record = CopyRecord::pending(
            "0011223344556677".to_owned(),
            1_030,
            Duration::from_secs(30),
            "a/b",
            "password",
        );
        // The copy was taken at wall-clock 1_000 with a 30 s TTL.
        assert_eq!(record.remaining_wait(1_000), Duration::from_secs(30));
        // A backward clock change (now 0) would otherwise ask for 1_030 s.
        assert_eq!(
            record.remaining_wait(0),
            Duration::from_secs(30),
            "the requested ttl bounds the wait"
        );
        // A forward change makes it already expired: no wait at all.
        assert_eq!(record.remaining_wait(5_000), Duration::ZERO);
        record.ttl_seconds = 0;
        assert_eq!(
            record.remaining_wait(0),
            MAX_TTL,
            "an older record without a stored ttl is bounded by the ceiling"
        );
    }

    #[test]
    fn prune_keeps_an_uncleared_record_and_drops_old_settled_or_unaddressable_ones() {
        let mut ledger = CopyLedger::default();
        ledger.insert(record("0000000000000001", 1, 100));
        ledger.insert(record("0000000000000002", 2, 200));
        ledger.mark("0000000000000001", true);

        // The uncleared record survives far beyond its deadline: it is the only
        // evidence that a value may still be on the pasteboard.
        ledger.prune(100_000);
        assert_eq!(ledger.records.len(), 1);
        assert_eq!(ledger.records[0].copy_id, "0000000000000002");

        let mut cleared = CopyLedger::default();
        cleared.insert(record("0000000000000003", 3, 100));
        cleared.mark("0000000000000003", false);
        cleared.prune(100 + super::RETAIN_CLEARED_SECONDS - 1);
        assert_eq!(cleared.records.len(), 1, "a late re-query still answers");
        cleared.prune(100 + super::RETAIN_CLEARED_SECONDS);
        assert!(cleared.records.is_empty());

        // A record that never received a change count is still the evidence
        // that a value may be on the pasteboard, and the ownership id on the
        // pasteboard makes it actionable — it is kept, not bounded like a
        // settled one (review fix-2 N2).
        let mut pending = CopyLedger::default();
        pending.insert(CopyRecord::pending(
            "0000000000000004".to_owned(),
            100,
            Duration::from_secs(30),
            "a/b",
            "password",
        ));
        pending.prune(100 + super::RETAIN_CLEARED_SECONDS);
        assert_eq!(pending.records.len(), 1, "an unknown count is actionable");
        pending.mark("0000000000000004", false);
        pending.prune(100 + super::RETAIN_CLEARED_SECONDS - 1);
        assert_eq!(pending.records.len(), 1, "a late re-query still answers");
        pending.prune(100 + super::RETAIN_CLEARED_SECONDS);
        assert!(pending.records.is_empty(), "a settled record expires");
    }

    #[test]
    fn prune_never_keeps_more_than_the_cap() {
        let mut ledger = CopyLedger::default();
        for index in 0..(MAX_RECORDS + 5) {
            ledger.insert(record(&format!("{index:016x}"), index as i64, 100));
        }
        ledger.prune(0);
        assert_eq!(ledger.records.len(), MAX_RECORDS);
        // The newest survive: the oldest ids are the ones dropped.
        assert_eq!(ledger.records[0].copy_id, format!("{:016x}", 5));
    }

    #[test]
    fn a_foreign_or_corrupt_ledger_loads_as_empty_and_a_round_trip_keeps_the_records() {
        let directory = tempfile::tempdir().expect("temporary vault");
        let vault = directory.path();
        let ledger = FileLedger;

        assert!(ledger.load(vault).records.is_empty(), "absent file");
        std::fs::write(vault.join(super::LEDGER_FILE), b"{not json").expect("corrupt");
        assert!(ledger.load(vault).records.is_empty(), "corrupt file");
        std::fs::write(
            vault.join(super::LEDGER_FILE),
            br#"{"schema_version":99,"records":[{"copy_id":"x"}]}"#,
        )
        .expect("foreign schema");
        assert!(ledger.load(vault).records.is_empty(), "foreign schema");

        let mut written = CopyLedger::default();
        written.insert(record("0011223344556677", 4, 1_700_000_030));
        ledger.save(vault, &written).expect("save");
        let reloaded = ledger.load(vault);
        assert_eq!(reloaded.records.len(), 1);
        assert_eq!(reloaded.schema_version, super::LEDGER_SCHEMA);
        assert_eq!(reloaded.find("0011223344556677"), Some(&written.records[0]));
        assert!(reloaded.find("absent").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(vault.join(super::LEDGER_FILE))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the ledger is private");
        }
    }

    #[test]
    fn a_save_leaves_no_temporary_file_behind() {
        let directory = tempfile::tempdir().expect("temporary vault");
        let target = directory.path().join("ledger.json");
        write_private(&target, b"{}").expect("first");
        write_private(&target, b"{\"schema_version\":1,\"records\":[]}").expect("second");
        assert_eq!(
            std::fs::read(&target).expect("read"),
            b"{\"schema_version\":1,\"records\":[]}"
        );
        let leftovers: Vec<String> = std::fs::read_dir(directory.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// Review fix-2 N2: the ledger promises a TTL before the value is
    /// published, so a save whose directory entry is not known-durable is a
    /// failure. The caller then refuses before touching the pasteboard instead
    /// of promising a deadline it cannot recover.
    #[test]
    fn a_save_whose_directory_fsync_fails_is_an_error() {
        let directory = tempfile::tempdir().expect("temporary vault");
        let target = directory.path().join("ledger.json");
        let error = super::write_private_with(&target, b"{}", |_| {
            Err(std::io::Error::other("injected directory fsync failure"))
        })
        .expect_err("a rename nobody fsynced is not a durable save");
        assert!(
            error
                .to_string()
                .contains("injected directory fsync failure"),
            "{error}"
        );
        let leftovers: Vec<String> = std::fs::read_dir(directory.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// A pasteboard carrying one ownership id, for the unknown-count clear.
    #[derive(Debug, Default)]
    struct OwnerBackend {
        owner: std::sync::Mutex<Option<String>>,
        count: std::sync::atomic::AtomicI64,
        clears: std::sync::atomic::AtomicUsize,
    }

    impl PasteboardBackend for OwnerBackend {
        fn write_concealed(
            &self,
            _: &str,
            copy_id: &str,
        ) -> Result<i64, symvault_platform::concealed_clipboard::PasteboardWriteFailure> {
            *self.owner.lock().expect("owner") = Some(copy_id.to_owned());
            Ok(self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
        fn change_count(&self) -> Result<i64, PlatformError> {
            Ok(self.count.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn clear(&self) -> Result<i64, PlatformError> {
            self.clears
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *self.owner.lock().expect("owner") = None;
            Ok(self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
        fn copy_owner(&self) -> Result<Option<String>, PlatformError> {
            Ok(self.owner.lock().expect("owner").clone())
        }
    }

    /// Review fix-2 N2: a record without a change count is actionable because
    /// the pasteboard itself carries the copy id.
    #[test]
    fn an_unknown_count_record_is_cleared_when_the_pasteboard_carries_its_id() {
        let backend = OwnerBackend::default();
        let pasteboard = SystemPasteboard::new(backend);
        pasteboard.write("ours", "0011223344556677").expect("write");
        let result =
            super::guarded_clear_owned(&pasteboard, "0011223344556677").expect("ownership clear");
        assert!(result.cleared);
        assert_eq!(
            pasteboard
                .backend()
                .clears
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// Review fix-2 N2: an unknown owner's pasteboard is never cleared.
    #[test]
    fn an_unknown_count_record_never_clears_a_foreign_pasteboard() {
        let backend = OwnerBackend::default();
        let pasteboard = SystemPasteboard::new(backend);
        pasteboard
            .write("theirs", "ffeeddccbbaa9988")
            .expect("write");
        let result =
            super::guarded_clear_owned(&pasteboard, "0011223344556677").expect("ownership clear");
        assert!(!result.cleared, "another copy owns the pasteboard");
        assert_eq!(
            pasteboard
                .backend()
                .clears
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // A pasteboard with no copy id at all is not ours either.
        let empty = SystemPasteboard::new(OwnerBackend::default());
        let result = super::guarded_clear_owned(&empty, "0011223344556677").expect("ownership");
        assert!(!result.cleared);
        assert_eq!(
            empty
                .backend()
                .clears
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// Review S9/S10 I2: the lock is exclusive across two holders, so a second
    /// load → change → save transaction cannot start while one is in flight.
    #[test]
    fn the_ledger_lock_is_exclusive_across_transactions() {
        let directory = tempfile::tempdir().expect("temporary vault");
        let vault = directory.path().to_path_buf();
        let held = LedgerLock::acquire(&vault).expect("first holder");
        let (done_tx, done_rx) = mpsc::channel();
        let contender = {
            let vault = vault.clone();
            std::thread::spawn(move || {
                let lock = LedgerLock::acquire(&vault).expect("second holder");
                let _ = done_tx.send(());
                drop(lock);
            })
        };
        assert!(
            done_rx.recv_timeout(Duration::from_millis(150)).is_err(),
            "a second transaction must not start while the first holds the lock"
        );
        drop(held);
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the contender proceeds after the release");
        contender.join().expect("contender");
    }

    /// A backend whose change count the test moves, so the guard rule is
    /// exercised against the real [`SystemPasteboard`] wrapping.
    #[derive(Debug, Default)]
    struct ScriptedBackend {
        count: std::sync::atomic::AtomicI64,
        cleared: std::sync::atomic::AtomicUsize,
        owner: std::sync::Mutex<Option<(String, String)>>,
    }

    impl PasteboardBackend for ScriptedBackend {
        fn write_concealed(
            &self,
            text: &str,
            copy_id: &str,
        ) -> Result<i64, symvault_platform::concealed_clipboard::PasteboardWriteFailure> {
            let count = self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            *self.owner.lock().expect("owner") = Some((copy_id.to_owned(), text.to_owned()));
            Ok(count)
        }
        fn change_count(&self) -> Result<i64, PlatformError> {
            Ok(self.count.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn clear(&self) -> Result<i64, PlatformError> {
            self.cleared
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *self.owner.lock().expect("owner") = None;
            Ok(self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
        fn copy_owner(&self) -> Result<Option<String>, PlatformError> {
            Ok(self
                .owner
                .lock()
                .expect("owner")
                .as_ref()
                .map(|(copy_id, _)| copy_id.clone()))
        }
    }

    #[test]
    fn a_guarded_clear_does_nothing_when_a_newer_clipboard_write_happened() {
        let backend = ScriptedBackend::default();
        let pasteboard = SystemPasteboard::new(backend);

        let write = pasteboard
            .write("first", "0011223344556677")
            .expect("write");
        // Someone else copies after us: the change count moves on.
        let newer = pasteboard
            .write("second", "8899aabbccddeeff")
            .expect("second write");
        assert_ne!(write.change_count, newer.change_count);

        let refused: PasteboardClear =
            super::guarded_clear(&pasteboard, write.change_count).expect("guarded clear");
        assert!(!refused.cleared, "a newer clipboard is not destroyed");
        assert_eq!(
            pasteboard
                .backend()
                .cleared
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // Our own write is still clearable.
        let ours = super::guarded_clear(&pasteboard, newer.change_count).expect("guarded clear");
        assert!(ours.cleared);
        assert_eq!(
            pasteboard
                .backend()
                .cleared
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn an_unreachable_pasteboard_is_a_message_not_a_clear() {
        let backend = symvault_platform::concealed_clipboard::UnavailablePasteboard;
        let pasteboard = SystemPasteboard::new(backend);
        let error = super::guarded_clear(&pasteboard, 1).expect_err("unavailable");
        assert!(error.contains("unavailable"), "{error}");
    }
}
