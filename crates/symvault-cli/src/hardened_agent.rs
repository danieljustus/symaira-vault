//! Issue #1648 (round 2), design r9 §4.5 and C-2: the hardened **agent**
//! vault's headless data-protection session.
//!
//! An agent vault (`vault_kind: agent`, state `complete`, no rotation marker)
//! has no helper and no presence item. Its session lives in three presence-free
//! DP items that the migration's agent bootstrap writes (§4.4.5a):
//! `agent-wrap-key`, `agent-identity-cache` (the identity, encrypted under that
//! wrap key) and `agent-session` (the session window). A headless CLI process
//! reads them directly — no helper, no XPC, no prompt.
//!
//! The window is eight hours from the last `unlock`, with no idle lock and no
//! extension (C-2, mirroring D8). Outside it every read answers typed `locked`
//! (exit 4) *before* any item is decrypted, exactly like a missing helper
//! session; `symvault unlock` starts a new window and `symvault lock` ends it.
//!
//! No code path of this vault touches the legacy login-keychain classes
//! (`symvault:<vault>|session|identity|wrap-key`, `symvault-biometric:`).
//!
//! Pre-migration agent vaults, other kinds and non-macOS builds keep the
//! shipping path; a debug build only takes the DP path when a test asked for
//! the double explicitly.

#[cfg(all(target_os = "macos", debug_assertions))]
use std::collections::BTreeMap;
use std::path::Path;
#[cfg(all(target_os = "macos", debug_assertions))]
use std::path::PathBuf;
use std::time::Duration;

use symvault_crypto::Identity;
#[cfg(all(target_os = "macos", debug_assertions))]
use symvault_hk::HkResult;
use symvault_hk::{
    Clock, Code, HkError, ItemClass, ItemRef, KeychainBackend, KeychainContext, MigrationState,
    PresenceStore, RotationState, StateRecord, VaultKind,
};
#[cfg(all(target_os = "macos", debug_assertions))]
use zeroize::Zeroizing;

/// Fixed session maximum of the agent vault (C-2): start + 8 h, no idle lock.
pub(crate) const SESSION_TTL: Duration = symvault_hk::SESSION_TTL;
/// C-2: the agent session, like the helper session, never locks on idle.
pub(crate) const IDLE_LOCK: &str = symvault_hk::IDLE_LOCK;

/// Version marker of the `agent-session` value the CLI writes. A value without
/// it (the migration's 32 random bytes) counts as "no window": fail closed and
/// let `symvault unlock` start one.
const SESSION_MAGIC: &[u8] = b"symvault-agent-session.v1";
/// `SESSION_MAGIC` + `started_at_ms` (u64, big endian).
const SESSION_LEN: usize = SESSION_MAGIC.len() + 8;

/// The stable `locked` text of the agent vault (typed, exit 4).
const LOCKED_TEXT: &str =
    "agent vault session locked: run 'symvault unlock' to start a new 8-hour session";

/// What one agent-session read found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AgentSession {
    /// A window is open; this many seconds remain.
    Active { expires_in_s: u64 },
    /// No item, an unknown item format, or an expired window.
    Locked,
}

/// What `unlock` reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UnlockOutcome {
    /// A window was already open; it was not extended.
    pub already_unlocked: bool,
    /// Seconds left before the fixed eight-hour maximum.
    pub expires_in_s: u64,
}

/// Pure branch selection for the agent vault (design §4.5). Only an agent vault
/// with a completed, non-rotating state on a build that has a DP store reads
/// the agent items itself.
#[must_use]
pub(crate) fn agent_source(
    state: Option<&StateRecord>,
    macos_build: bool,
    dp_platform: bool,
) -> bool {
    if !macos_build || !dp_platform {
        return false;
    }
    matches!(
        state,
        Some(record)
            if record.vault_kind == VaultKind::Agent
                && record.state == MigrationState::Complete
                && record.rotation.state == RotationState::None
    )
}

/// Whether `vault` must take its identity from the presence-free agent items.
/// An unreadable state record refuses instead of falling back to the legacy
/// items (the same M-1 rule as the helper branch).
pub(crate) fn required(vault: &Path) -> Result<bool, String> {
    if dp_backend().is_none() {
        return Ok(false);
    }
    let state =
        symvault_hk::read_state(vault).map_err(crate::hardened_session::unreadable_state)?;
    Ok(agent_source(
        state.as_ref(),
        cfg!(target_os = "macos"),
        true,
    ))
}

/// The identity of this invocation, or `Ok(None)` when the vault is not a
/// hardened agent vault (the caller keeps the shipping path). Never prompts;
/// `locked` is exit 4.
pub(crate) fn identity(vault: &Path) -> Result<Option<Identity>, String> {
    if !required(vault)? {
        return Ok(None);
    }
    let backend = dp_backend().ok_or_else(|| {
        crate::hardened_session::refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE)
    })?;
    identity_with(backend.as_ref(), vault, symvault_hk::SystemClock.now_ms()).map(Some)
}

/// Identity through an injected backend and clock; the seam every test uses.
pub(crate) fn identity_with(
    backend: &dyn KeychainBackend,
    vault: &Path,
    now_ms: u128,
) -> Result<Identity, String> {
    if status_with(backend, vault, now_ms)? == AgentSession::Locked {
        return Err(crate::hardened_session::refusal(4, LOCKED_TEXT));
    }
    decrypt_identity(backend, vault)
}

/// The session window of `vault` through this build's DP store.
pub(crate) fn status(vault: &Path) -> Result<AgentSession, String> {
    let backend = dp_backend().ok_or_else(|| {
        crate::hardened_session::refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE)
    })?;
    status_with(backend.as_ref(), vault, symvault_hk::SystemClock.now_ms())
}

/// The session window of `vault`: `Active` only for a readable, unexpired
/// `agent-session` item. Zero decrypts on the locked path.
pub(crate) fn status_with(
    backend: &dyn KeychainBackend,
    vault: &Path,
    now_ms: u128,
) -> Result<AgentSession, String> {
    let item = ItemRef::new(vault, ItemClass::AgentSession);
    let store = PresenceStore::new(backend);
    let started = match store.read_item(&item, KeychainContext::none()) {
        Ok(bytes) => session_start(&bytes),
        // A missing item is a closed window, never an error.
        Err(error) if error.code() == Code::Locked => None,
        Err(error) => return Err(refusal_for(error)),
    };
    let Some(started_ms) = started else {
        return Ok(AgentSession::Locked);
    };
    let ttl_ms = SESSION_TTL.as_millis();
    let expires = started_ms.saturating_add(ttl_ms);
    if now_ms >= expires {
        return Ok(AgentSession::Locked);
    }
    let remaining = expires - now_ms;
    Ok(AgentSession::Active {
        // Round up so a window that still has time never reports 0 seconds.
        expires_in_s: u64::try_from(remaining.div_ceil(1000)).unwrap_or(u64::MAX),
    })
}

/// Starts a new window (or reports the running one without extending it). The
/// identity is proved before the window is written, so a damaged cache cannot
/// mint a session that no command can use.
pub(crate) fn unlock_with(
    backend: &dyn KeychainBackend,
    vault: &Path,
    now_ms: u128,
) -> Result<UnlockOutcome, String> {
    if let AgentSession::Active { expires_in_s } = status_with(backend, vault, now_ms)? {
        return Ok(UnlockOutcome {
            already_unlocked: true,
            expires_in_s,
        });
    }
    decrypt_identity(backend, vault)?;
    let item = ItemRef::new(vault, ItemClass::AgentSession);
    let store = PresenceStore::new(backend);
    let value = encode_session(now_ms);
    store.write_item(&item, &value).map_err(refusal_for)?;
    let read_back = store
        .read_item(&item, KeychainContext::none())
        .map_err(refusal_for)?;
    if read_back.as_slice() != value.as_slice() {
        return Err("read agent session: the written window did not read back".to_owned());
    }
    Ok(UnlockOutcome {
        already_unlocked: false,
        expires_in_s: SESSION_TTL.as_secs(),
    })
}

/// Ends the window. Deleting an absent item is success, so `lock` on a locked
/// agent vault stays idempotent.
pub(crate) fn lock_with(backend: &dyn KeychainBackend, vault: &Path) -> Result<(), String> {
    let item = ItemRef::new(vault, ItemClass::AgentSession);
    backend.delete(&item).map_err(refusal_for)
}

/// `symvault lock` for an agent vault, using this build's DP store.
pub(crate) fn lock(vault: &Path) -> Result<(), String> {
    let backend = dp_backend().ok_or_else(|| {
        crate::hardened_session::refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE)
    })?;
    lock_with(backend.as_ref(), vault)
}

/// `symvault unlock` for an agent vault, using this build's DP store.
pub(crate) fn unlock(vault: &Path) -> Result<UnlockOutcome, String> {
    let backend = dp_backend().ok_or_else(|| {
        crate::hardened_session::refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE)
    })?;
    unlock_with(backend.as_ref(), vault, symvault_hk::SystemClock.now_ms())
}

/// Decrypts `agent-identity-cache` with `agent-wrap-key` (§4.5). Both items are
/// presence-free, so the context is `none` and nothing can prompt.
fn decrypt_identity(backend: &dyn KeychainBackend, vault: &Path) -> Result<Identity, String> {
    let store = PresenceStore::new(backend);
    let cache = ItemRef::new(vault, ItemClass::AgentIdentityCache);
    let key = ItemRef::new(vault, ItemClass::AgentWrapKey);
    let blob = store
        .read_item(&cache, KeychainContext::none())
        .map_err(|error| missing_item(error, "agent-identity-cache"))?;
    let plaintext = store
        .decrypt_under(&key, &blob, KeychainContext::none())
        .map_err(|error| missing_item(error, "agent-wrap-key"))?;
    let text = std::str::from_utf8(&plaintext).map_err(|_| {
        crate::hardened_session::refusal(9, "the agent identity cache is not UTF-8")
    })?;
    symvault_crypto::parse_identity(text)
        .map_err(|_| crate::hardened_session::refusal(9, "the agent identity cache is invalid"))
}

/// A `complete` agent vault whose items are unreadable is damage, not a locked
/// session: refuse with the hardening class and name the one repair path.
fn missing_item(error: HkError, item: &str) -> String {
    if error.code() == Code::Locked || error.code() == Code::Io {
        return crate::hardened_session::refusal(
            5,
            &format!(
                "the hardened agent vault's {item} item is missing or unreadable (#1648); re-run 'symvault hardening migrate' to restore it"
            ),
        );
    }
    refusal_for(error)
}

fn refusal_for(error: HkError) -> String {
    match error.code() {
        Code::Locked => crate::hardened_session::refusal(4, LOCKED_TEXT),
        Code::KeychainHardeningUnavailable => {
            crate::hardened_session::refusal(5, symvault_hk::KEYCHAIN_HARDENING_MESSAGE)
        }
        other => crate::hardened_session::refusal(other.exit_code(), other.as_str()),
    }
}

fn encode_session(now_ms: u128) -> Vec<u8> {
    let started = u64::try_from(now_ms).unwrap_or(u64::MAX);
    let mut value = Vec::with_capacity(SESSION_LEN);
    value.extend_from_slice(SESSION_MAGIC);
    value.extend_from_slice(&started.to_be_bytes());
    value
}

fn session_start(bytes: &[u8]) -> Option<u128> {
    if bytes.len() != SESSION_LEN || !bytes.starts_with(SESSION_MAGIC) {
        return None;
    }
    let started = u64::from_be_bytes(bytes[SESSION_MAGIC.len()..].try_into().ok()?);
    Some(u128::from(started))
}

/// The DP store of this build. A release macOS binary always has the real one;
/// a debug binary only when a test asked for the double, and a non-macOS build
/// never does (decision D: no debug binary reads or writes DP items).
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub(crate) fn dp_backend() -> Option<Box<dyn KeychainBackend>> {
    Some(Box::new(symvault_hk::macos::SecurityKeychain))
}

#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn dp_backend() -> Option<Box<dyn KeychainBackend>> {
    debug_dp_backend()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn dp_backend() -> Option<Box<dyn KeychainBackend>> {
    None
}

/// Debug doubles of the DP store, selected by `SYMVAULT_HK2B_DP`. Never
/// compiled into a release binary; without the variable a debug build keeps
/// the shipping path, so no developer run can reach a real DP item by accident.
///
/// `locked` answers every read with `locked` and drops writes; `dir:<path>`
/// keeps the items in one JSON file (`{"<service>|<account>": "<hex>"}`), so a
/// process test can pre-seed the three agent items without a keychain.
#[cfg(all(target_os = "macos", debug_assertions))]
fn debug_dp_backend() -> Option<Box<dyn KeychainBackend>> {
    match std::env::var("SYMVAULT_HK2B_DP").ok()?.as_str() {
        "locked" => Some(Box::new(LockedDp)),
        other => other
            .strip_prefix("dir:")
            .map(|path| Box::new(JsonDp::new(PathBuf::from(path))) as Box<dyn KeychainBackend>),
    }
}

#[cfg(all(target_os = "macos", debug_assertions))]
struct LockedDp;

#[cfg(all(target_os = "macos", debug_assertions))]
impl KeychainBackend for LockedDp {
    fn read(&self, _item: &ItemRef, _context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>> {
        Err(HkError::new(Code::Locked))
    }
    fn write(&self, _item: &ItemRef, _value: &[u8]) -> HkResult<()> {
        Err(HkError::new(Code::Locked))
    }
    fn delete(&self, _item: &ItemRef) -> HkResult<()> {
        Ok(())
    }
    fn exists(&self, _item: &ItemRef) -> HkResult<bool> {
        Ok(false)
    }
}

#[cfg(all(target_os = "macos", debug_assertions))]
struct JsonDp {
    path: PathBuf,
}

#[cfg(all(target_os = "macos", debug_assertions))]
impl JsonDp {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn key(item: &ItemRef) -> String {
        format!("{}\u{1}{}", item.service, item.account)
    }

    fn load(&self) -> BTreeMap<String, String> {
        std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    fn save(&self, map: &BTreeMap<String, String>) -> HkResult<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| HkError::new(Code::Io))?;
        }
        let text = serde_json::to_string(map).map_err(|_| HkError::new(Code::Io))?;
        std::fs::write(&self.path, text).map_err(|_| HkError::new(Code::Io))
    }
}

#[cfg(all(target_os = "macos", debug_assertions))]
impl KeychainBackend for JsonDp {
    fn read(&self, item: &ItemRef, _context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>> {
        let map = self.load();
        let value = map
            .get(&Self::key(item))
            .ok_or_else(|| HkError::new(Code::Locked))?;
        from_hex(value)
            .map(Zeroizing::new)
            .ok_or_else(|| HkError::new(Code::Io))
    }

    fn write(&self, item: &ItemRef, value: &[u8]) -> HkResult<()> {
        let mut map = self.load();
        map.insert(Self::key(item), to_hex(value));
        self.save(&map)
    }

    fn delete(&self, item: &ItemRef) -> HkResult<()> {
        let mut map = self.load();
        if map.remove(&Self::key(item)).is_some() {
            self.save(&map)?;
        }
        Ok(())
    }

    fn exists(&self, item: &ItemRef) -> HkResult<bool> {
        Ok(self.load().contains_key(&Self::key(item)))
    }
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use symvault_hk::FakeKeychain;

    const WRAP: [u8; 32] = [0x42; 32];
    const NOW: u128 = 1_700_000_000_000;

    /// A vault path plus the two presence-free items every agent vault has
    /// after the bootstrap: `agent-wrap-key` and the identity cache under it.
    fn seeded() -> (tempfile::TempDir, FakeKeychain, Vec<u8>) {
        let dir = tempfile::TempDir::new().expect("tmp");
        let vault = dir.path();
        let identity = symvault_crypto::generate_identity();
        let text = symvault_crypto::identity_string(&identity)
            .as_bytes()
            .to_vec();
        let backend = FakeKeychain::new();
        backend.seed(&ItemRef::new(vault, ItemClass::AgentWrapKey), &WRAP);
        let store = PresenceStore::new(&backend);
        let cache = store
            .encrypt_under(
                &ItemRef::new(vault, ItemClass::AgentWrapKey),
                &text,
                KeychainContext::none(),
            )
            .expect("encrypt identity cache");
        backend.seed(&ItemRef::new(vault, ItemClass::AgentIdentityCache), &cache);
        (dir, backend, text)
    }

    fn seed_window(backend: &FakeKeychain, vault: &Path, started_ms: u128) {
        backend.seed(
            &ItemRef::new(vault, ItemClass::AgentSession),
            &encode_session(started_ms),
        );
    }

    fn refusal_code(error: &str) -> Option<u8> {
        crate::hardened_session::split_refusal(error).map(|(code, _)| code)
    }

    /// §4.5: the identity comes from the two presence-free items, with no
    /// prompt and no helper.
    #[test]
    fn an_agent_vault_reads_its_presence_free_identity_without_a_prompt() {
        let (dir, backend, expected) = seeded();
        let vault = dir.path();
        seed_window(&backend, vault, NOW);
        let identity = identity_with(&backend, vault, NOW + 60_000).expect("identity");
        assert_eq!(
            symvault_crypto::identity_string(&identity).as_bytes(),
            &expected[..]
        );
        assert_eq!(backend.prompts(), 0, "the agent vault never prompts");
    }

    /// C-2: an expired window answers typed `locked` (exit 4) *before* the
    /// identity cache is read, so an expired session decrypts nothing.
    #[test]
    fn an_expired_agent_window_is_locked_before_any_decrypt() {
        let (dir, backend, _) = seeded();
        let vault = dir.path();
        seed_window(&backend, vault, NOW);
        let reads_before = backend.reads().len();
        let after = NOW + SESSION_TTL.as_millis() + 1;
        let error = identity_with(&backend, vault, after).expect_err("expired");
        assert_eq!(refusal_code(&error), Some(4), "{error}");
        let reads = backend.reads();
        assert!(
            reads[reads_before..]
                .iter()
                .all(|account| account.ends_with("|agent-session")),
            "an expired window must decrypt nothing: {:?}",
            &reads[reads_before..]
        );
    }

    /// C-2: `unlock` starts the window once and never extends a running one.
    #[test]
    fn an_agent_unlock_starts_the_window_and_never_extends_it() {
        let (dir, backend, _) = seeded();
        let vault = dir.path();
        let first = unlock_with(&backend, vault, NOW).expect("unlock");
        assert!(!first.already_unlocked);
        assert_eq!(first.expires_in_s, 8 * 60 * 60);

        let later = unlock_with(&backend, vault, NOW + 3_600_000).expect("status");
        assert!(later.already_unlocked, "{later:?}");
        assert_eq!(later.expires_in_s, 7 * 60 * 60);

        let writes = backend.writes();
        assert_eq!(
            writes
                .iter()
                .filter(|account| account.ends_with("|agent-session"))
                .count(),
            1,
            "one unlock, one write: {writes:?}"
        );
        assert_eq!(
            status_with(&backend, vault, NOW + 3_600_000).expect("status"),
            AgentSession::Active {
                expires_in_s: 7 * 60 * 60
            }
        );
        lock_with(&backend, vault).expect("lock");
        assert_eq!(
            status_with(&backend, vault, NOW + 3_600_000).expect("status"),
            AgentSession::Locked
        );
        // `lock` on a locked vault stays idempotent.
        lock_with(&backend, vault).expect("lock twice");
    }

    /// The migration writes 32 random bytes. That is not a window the CLI can
    /// honour, so it fails closed and the next `unlock` replaces it.
    #[test]
    fn a_legacy_shaped_session_item_is_locked_until_the_next_unlock() {
        let (dir, backend, _) = seeded();
        let vault = dir.path();
        backend.seed(&ItemRef::new(vault, ItemClass::AgentSession), &[7_u8; 32]);
        assert_eq!(
            status_with(&backend, vault, NOW).expect("status"),
            AgentSession::Locked
        );
        assert_eq!(
            refusal_code(&identity_with(&backend, vault, NOW).expect_err("locked")),
            Some(4)
        );
        let outcome = unlock_with(&backend, vault, NOW).expect("unlock");
        assert!(!outcome.already_unlocked);
        assert_eq!(
            status_with(&backend, vault, NOW + 1_000).expect("status"),
            AgentSession::Active {
                expires_in_s: 8 * 60 * 60 - 1
            }
        );
    }

    /// A `complete` agent vault whose items are gone is damage, not a locked
    /// session: exit 5 with the one repair path, never a prompt.
    #[test]
    fn a_missing_agent_identity_cache_refuses_with_the_hardening_class() {
        let dir = tempfile::TempDir::new().expect("tmp");
        let vault = dir.path();
        let backend = FakeKeychain::new();
        seed_window(&backend, vault, NOW);
        let error = identity_with(&backend, vault, NOW).expect_err("missing cache");
        assert_eq!(refusal_code(&error), Some(5), "{error}");
        assert_eq!(backend.prompts(), 0);
    }

    /// §4.5: only a complete, non-rotating agent vault on a DP-capable build
    /// takes the presence-free path; everything else keeps the shipping path.
    #[test]
    fn only_a_complete_agent_vault_takes_the_dp_session() {
        let complete = StateRecord {
            vault_kind: VaultKind::Agent,
            state: MigrationState::Complete,
            ..Default::default()
        };
        assert!(agent_source(Some(&complete), true, true));
        assert!(
            !agent_source(Some(&complete), true, false),
            "a build without a DP store keeps the shipping path"
        );
        assert!(
            !agent_source(Some(&complete), false, true),
            "non-macOS keeps the shipping path"
        );
        let main = StateRecord {
            vault_kind: VaultKind::Main,
            state: MigrationState::Complete,
            ..Default::default()
        };
        assert!(
            !agent_source(Some(&main), true, true),
            "the main vault belongs to the helper branch"
        );
        for state in [
            MigrationState::None,
            MigrationState::Prepared,
            MigrationState::Written,
            MigrationState::Verified,
        ] {
            let partial = StateRecord {
                vault_kind: VaultKind::Agent,
                state,
                ..Default::default()
            };
            assert!(!agent_source(Some(&partial), true, true), "{state:?}");
        }
        let mut rotating = complete.clone();
        rotating.rotation.state = RotationState::InProgress;
        assert!(
            !agent_source(Some(&rotating), true, true),
            "a rotation marker keeps the shipping path"
        );
        assert!(!agent_source(None, true, true));
    }
}
