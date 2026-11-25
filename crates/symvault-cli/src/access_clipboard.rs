//! The copy ledger and the detached clearer (design §6.4, §10.1 row S9).
//!
//! A copy puts one released value on the general pasteboard with the concealed
//! marker and remembers **which** write it was: a `copy_id`, the pasteboard's
//! change count at that moment and the instant the value should be gone. That
//! record is what makes the clear recoverable — the detached clearer, a later
//! `access clipboard-clear --copy-id`, and the next `access copy` all read the
//! same ledger, and each of them clears only when the pasteboard's change count
//! still equals the recorded one ([`symvault_platform::concealed_pasteboard`]).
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
//! Nothing here holds a value: a record carries an id, a counter, an instant and
//! the entry path and field name the person saw — never the copied text.

use std::fs::{self, OpenOptions};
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
    pub change_count: i64,
    /// Unix seconds after which the value must be gone.
    pub expires_at: i64,
    /// The entry path the person approved.
    pub path: String,
    /// The field the person approved.
    pub field: String,
    /// `None` while the value may still be on the pasteboard, `Some(..)` once a
    /// clearer reported a result (`false` = someone else owns the pasteboard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<bool>,
}

impl CopyRecord {
    /// A record for one write.
    #[must_use]
    pub fn new(
        copy_id: String,
        change_count: i64,
        expires_at: i64,
        path: &str,
        field: &str,
    ) -> Self {
        Self {
            copy_id,
            change_count,
            expires_at,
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
    /// Loads the ledger of `vault`.
    ///
    /// A missing, unreadable or foreign document is the empty ledger: the ledger
    /// is a recovery aid, not a lock, and refusing a copy because its bookkeeping
    /// is damaged would leave the pasteboard unwatched instead of watched. Every
    /// guard consequence of a lost record is the safe one — a clear that does not
    /// happen is re-attempted by the next copy, and no record can clear a
    /// pasteboard it did not write.
    #[must_use]
    pub fn load(vault: &Path) -> Self {
        let Ok(bytes) = fs::read(vault.join(LEDGER_FILE)) else {
            return Self::default();
        };
        match serde_json::from_slice::<Self>(&bytes) {
            Ok(ledger) if ledger.schema_version == LEDGER_SCHEMA => ledger,
            _ => Self::default(),
        }
    }

    /// Replaces the ledger atomically (same-directory temp, fsync, rename).
    ///
    /// # Errors
    /// The I/O error of the temporary file, the rename or the parent fsync.
    pub fn save(&self, vault: &Path) -> std::io::Result<()> {
        write_private(&vault.join(LEDGER_FILE), &serde_json::to_vec(self)?)
    }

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

    /// Drops records no caller can still be interested in: a cleared record
    /// older than [`RETAIN_CLEARED_SECONDS`] and anything beyond [`MAX_RECORDS`].
    ///
    /// An uncleared record is kept regardless of age: it is the only evidence
    /// that a value may still be on the pasteboard, and it is what the next copy
    /// and the next `clipboard-clear` act on.
    pub fn prune(&mut self, now: i64) {
        self.records.retain(|record| match record.cleared {
            Some(_) => now.saturating_sub(record.expires_at) < RETAIN_CLEARED_SECONDS,
            None => true,
        });
        if self.records.len() > MAX_RECORDS {
            let drop = self.records.len().saturating_sub(MAX_RECORDS);
            self.records.drain(..drop);
        }
    }
}

/// Replaces one file atomically with 0600 permissions (the pattern
/// `.runtime-access.json` uses, `value_gate::write_state`).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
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
    if let Ok(directory) = fs::File::open(directory) {
        let _ = directory.sync_all();
    }
    Ok(())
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

/// A fresh copy id: 16 hex characters from the OS source.
///
/// # Errors
/// A sentence when the OS refuses random bytes. A copy without an id cannot be
/// re-checked, so the caller must fail rather than write an unaddressable value.
pub fn new_copy_id() -> Result<String, String> {
    let mut bytes = [0_u8; COPY_ID_HEX_LEN / 2];
    getrandom::fill(&mut bytes).map_err(|error| format!("generate a copy id: {error}"))?;
    let mut id = String::with_capacity(COPY_ID_HEX_LEN);
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::{
        COPY_ID_HEX_LEN, CopyLedger, CopyRecord, DEFAULT_TTL, MAX_RECORDS, MAX_TTL, new_copy_id,
        write_private,
    };
    use symvault_core::platform::PlatformError;
    use symvault_platform::ConcealedPasteboard;
    use symvault_platform::concealed_clipboard::{
        PasteboardBackend, PasteboardClear, SystemPasteboard,
    };

    fn record(id: &str, change_count: i64, expires_at: i64) -> CopyRecord {
        CopyRecord::new(id.to_owned(), change_count, expires_at, "a/b", "password")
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

    #[test]
    fn prune_keeps_an_uncleared_record_forever_and_drops_old_cleared_ones() {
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

        assert!(CopyLedger::load(vault).records.is_empty(), "absent file");
        std::fs::write(vault.join(super::LEDGER_FILE), b"{not json").expect("corrupt");
        assert!(CopyLedger::load(vault).records.is_empty(), "corrupt file");
        std::fs::write(
            vault.join(super::LEDGER_FILE),
            br#"{"schema_version":99,"records":[{"copy_id":"x"}]}"#,
        )
        .expect("foreign schema");
        assert!(CopyLedger::load(vault).records.is_empty(), "foreign schema");

        let mut ledger = CopyLedger::default();
        ledger.insert(record("0011223344556677", 4, 1_700_000_030));
        ledger.save(vault).expect("save");
        let reloaded = CopyLedger::load(vault);
        assert_eq!(reloaded.records.len(), 1);
        assert_eq!(reloaded.schema_version, super::LEDGER_SCHEMA);
        assert_eq!(reloaded.find("0011223344556677"), Some(&ledger.records[0]));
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

    /// A backend whose change count the test moves, so the guard rule is
    /// exercised against the real [`SystemPasteboard`] wrapping.
    #[derive(Debug, Default)]
    struct ScriptedBackend {
        count: std::sync::atomic::AtomicI64,
        cleared: std::sync::atomic::AtomicUsize,
    }

    impl PasteboardBackend for ScriptedBackend {
        fn write_concealed(&self, _: &str) -> Result<i64, PlatformError> {
            Ok(self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
        fn change_count(&self) -> Result<i64, PlatformError> {
            Ok(self.count.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn clear(&self) -> Result<i64, PlatformError> {
            self.cleared
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
        }
    }

    #[test]
    fn a_guarded_clear_does_nothing_when_a_newer_clipboard_write_happened() {
        let backend = ScriptedBackend::default();
        let pasteboard = SystemPasteboard::new(backend);

        let write = pasteboard.write("first").expect("write");
        // Someone else copies after us: the change count moves on.
        let newer = pasteboard.write("second").expect("second write");
        assert_ne!(write.change_count, newer.change_count);

        let refused: PasteboardClear =
            super::guarded_clear(&pasteboard, write.change_count).expect("guarded clear");
        assert!(!refused.cleared, "a newer clipboard is never destroyed");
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
