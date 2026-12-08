//! HK3 migration and bootstrap engine (design §4.4, §4.4.5a, §4.5, §4.4.6).
//!
//! The engine is platform-independent: every Keychain side effect crosses
//! [`KeychainBackend`], every human decision crosses a named seam, and every
//! step boundary can be faulted. No item value is ever written to the state
//! record, a response, a log or a diagnostic. The shipped gate-seal seam is
//! fail-closed until HK4 joins the branch.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::Duration,
};

#[cfg(unix)]
use std::os::fd::AsFd;

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use symvault_core::config::{ApprovalFallback, Config, GateConfig, ValueApproval};

use crate::{
    error::{Code, HkError, HkResult},
    protocol::PresencePrompt,
    rotation::{AgeCrypto, IdentityCrypto},
    state::{
        MigrationState, PassphrasePresence, RotationState, StateRecord, VaultKind, atomic_write,
        read_state, write_state,
    },
    store::{
        Accessibility, ItemClass, ItemRef, KeychainBackend, KeychainContext, PresenceStore,
        SERVICE, vault_id,
    },
};

// Issue #1689: the `hk-test-hooks` in-memory legacy store mirrors a fake DP
// backend, so the import is as narrow as its users (the seam and the unit
// tests, which run without the feature).
#[cfg(any(test, all(debug_assertions, feature = "hk-test-hooks")))]
use crate::store::FakeKeychain;

/// Main-vault DP targets in write order (§4.1, §4.4.5).
#[must_use]
pub fn main_targets() -> Vec<ItemClass> {
    vec![
        ItemClass::WrapKey,
        ItemClass::IdentityCache,
        ItemClass::PassphraseSlot(1),
        ItemClass::GateKey,
        ItemClass::GateCounter,
    ]
}

/// Agent-vault DP targets. There is deliberately no presence item (§4.5).
#[must_use]
pub fn agent_targets() -> Vec<ItemClass> {
    vec![
        ItemClass::AgentWrapKey,
        ItemClass::AgentIdentityCache,
        ItemClass::AgentSession,
        ItemClass::AgentGateKey,
        ItemClass::AgentGateCounter,
    ]
}

/// Stable labels of the legacy item classes of §4.4.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyId {
    L1,
    L2,
    L3,
    L4,
    L5,
    L6,
}

impl LegacyId {
    /// Stable label used in the state record.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
            Self::L5 => "L5",
            Self::L6 => "L6",
        }
    }
}

/// A legacy item address. `service` and `account` are metadata; the value is
/// never held in this struct.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct LegacyItem {
    pub id: LegacyId,
    pub service: String,
    pub account: String,
}

impl LegacyItem {
    /// Value-free name recorded in `legacy_pending`/`legacy_conflict`.
    #[must_use]
    pub fn name(&self) -> String {
        format!("{}:{}|{}", self.id.as_str(), self.service, self.account)
    }

    /// Opaque item reference for the metadata-only backend operations. The
    /// `Probe` class is reused only as an untyped carrier; this is not the
    /// shared DP probe item and never receives the probe service.
    #[must_use]
    pub fn item_ref(&self) -> ItemRef {
        ItemRef {
            vault_id: String::new(),
            class: ItemClass::Probe,
            service: self.service.clone(),
            account: self.account.clone(),
            presence: false,
            accessibility: Accessibility::WhenPasscodeSetThisDeviceOnly,
        }
    }
}

/// Metadata-only enumeration (§4.4.1 P0). The production adapter can replace
/// the candidate list with Security attribute enumeration; the fake backend
/// answers `exists` for the same addresses.
pub trait LegacyInventory: Send + Sync {
    /// All candidate addresses, present or absent.
    fn candidates(&self, vault: &Path) -> Vec<LegacyItem>;
}

/// The shipping addresses: L1–L3, L4, L5 and the three stale-path families.
#[derive(Debug, Default)]
pub struct DefaultInventory;

impl LegacyInventory for DefaultInventory {
    fn candidates(&self, vault: &Path) -> Vec<LegacyItem> {
        // M-K: shipped keys use the canonical path spelling, even when the
        // caller passed a relative path or a symlink. Enumerate both spellings
        // so an older install that used the raw path remains visible.
        let canonical = std::fs::canonicalize(vault).unwrap_or_else(|_| vault.to_path_buf());
        let raw = vault.to_string_lossy();
        let canonical_text = canonical.to_string_lossy();
        let mut items = Self::for_path(&canonical_text);
        if canonical_text != raw {
            for item in Self::for_path(&raw) {
                if !items.iter().any(|existing| {
                    existing.service == item.service && existing.account == item.account
                }) {
                    items.push(item);
                }
            }
        }
        items
    }
}

impl DefaultInventory {
    fn for_path(path: &str) -> Vec<LegacyItem> {
        let service = format!("symvault:{path}");
        let biometric = format!("symvault-biometric:{path}");
        let openpass = format!("openpass-biometric:{path}");
        let mut items = vec![
            LegacyItem {
                id: LegacyId::L1,
                service: service.clone(),
                account: "session".to_owned(),
            },
            LegacyItem {
                id: LegacyId::L2,
                service: service.clone(),
                account: "identity".to_owned(),
            },
            LegacyItem {
                id: LegacyId::L3,
                service,
                account: "wrap-key".to_owned(),
            },
            LegacyItem {
                id: LegacyId::L4,
                service: biometric,
                account: "passphrase".to_owned(),
            },
            LegacyItem {
                id: LegacyId::L5,
                service: openpass,
                account: "passphrase".to_owned(),
            },
        ];
        for stale in ["/tmp", "/var/folders", "/private/tmp"] {
            let service = format!("symvault:{stale}");
            for account in ["session", "identity", "wrap-key"] {
                items.push(LegacyItem {
                    id: LegacyId::L6,
                    service: service.clone(),
                    account: account.to_owned(),
                });
            }
        }
        items
    }
}

/// Metadata-only enumeration (§4.4.1 P0) and the three value-bearing legacy
/// operations, on a backend separate from the DP keychain. The login-keychain
/// adapter enumerates Security attributes by service prefix (never `-d`/`-w`);
/// the fake backend answers from its own, distinct item store.
pub trait LegacyKeychain: Send + Sync {
    /// Present L1–L6 items, including `symvault:/tmp/…` prefixes and every
    /// `openpass-biometric:*` address. Metadata only.
    fn enumerate(&self, vault: &Path) -> HkResult<Vec<LegacyItem>>;
    /// Reads one item; `None` means a refused sheet or a read failure, which
    /// must skip the source instead of aborting the run (Befund 12).
    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>>;
    /// Deletes one named item; `false` means it is still present.
    fn delete(&self, item: &LegacyItem) -> bool;
}

/// Production default until HK5 installs the login-keychain adapter. Failing
/// enumeration closed keeps a real legacy vault from looking "fresh".
pub struct UnavailableLegacyKeychain;

impl LegacyKeychain for UnavailableLegacyKeychain {
    fn enumerate(&self, _: &Path) -> HkResult<Vec<LegacyItem>> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
    fn read(&self, _: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
    fn delete(&self, _: &LegacyItem) -> bool {
        false
    }
}

/// A distinct in-memory legacy store for tests. It deliberately shares no
/// item table with the DP backend, so a domain confusion is observable.
///
/// Issue #1689: a test double, not product API. Compiled only with the
/// `hk-test-hooks` feature in a debug build; a release build refuses to enable
/// that feature, so no shipped artefact can be wired to an in-memory legacy
/// store.
#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
pub struct FakeLegacyKeychain {
    store: LegacyStore,
    reads: AtomicUsize,
    deletes: AtomicUsize,
}

#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
impl Default for FakeLegacyKeychain {
    fn default() -> Self {
        Self {
            store: LegacyStore::Owned(std::sync::Mutex::new(BTreeMap::new())),
            reads: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
        }
    }
}

#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
enum LegacyStore {
    Owned(std::sync::Mutex<BTreeMap<(String, String), Vec<u8>>>),
    Mirrored(FakeKeychain),
}

#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
impl FakeLegacyKeychain {
    /// Creates an empty legacy store distinct from any DP backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Test-only adapter over a fake DP store already seeded with legacy
    /// items. Production always uses the separate login-keychain adapter.
    #[must_use]
    pub fn mirroring(backend: FakeKeychain) -> Self {
        Self {
            store: LegacyStore::Mirrored(backend),
            reads: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
        }
    }

    /// Installs one legacy item without counting a prompt (owned store only).
    pub fn seed(&self, item: &LegacyItem, value: &[u8]) {
        if let LegacyStore::Owned(items) = &self.store {
            items
                .lock()
                .expect("legacy mutex")
                .insert((item.service.clone(), item.account.clone()), value.to_vec());
        }
    }

    /// Number of value reads (each one foreign-ACL sheet).
    #[must_use]
    pub fn read_count(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }

    /// Number of delete attempts (each one foreign-ACL sheet on macOS).
    #[must_use]
    pub fn delete_count(&self) -> usize {
        self.deletes.load(Ordering::Relaxed)
    }
}

#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
impl LegacyKeychain for FakeLegacyKeychain {
    fn enumerate(&self, vault: &Path) -> HkResult<Vec<LegacyItem>> {
        let candidates = DefaultInventory.candidates(vault);
        match &self.store {
            LegacyStore::Owned(items) => {
                let items = items.lock().expect("legacy mutex");
                Ok(candidates
                    .into_iter()
                    .filter(|item| {
                        items.contains_key(&(item.service.clone(), item.account.clone()))
                    })
                    .collect())
            }
            LegacyStore::Mirrored(backend) => Ok(candidates
                .into_iter()
                .filter(|item| backend.exists(&item.item_ref()).unwrap_or(false))
                .collect()),
        }
    }
    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        match &self.store {
            LegacyStore::Owned(items) => items
                .lock()
                .expect("legacy mutex")
                .get(&(item.service.clone(), item.account.clone()))
                .map(|value| Zeroizing::new(value.clone())),
            LegacyStore::Mirrored(backend) => {
                backend.read(&item.item_ref(), KeychainContext::none()).ok()
            }
        }
    }
    fn delete(&self, item: &LegacyItem) -> bool {
        self.deletes.fetch_add(1, Ordering::Relaxed);
        match &self.store {
            LegacyStore::Owned(items) => items
                .lock()
                .expect("legacy mutex")
                .remove(&(item.service.clone(), item.account.clone()))
                .is_some(),
            LegacyStore::Mirrored(backend) => backend.delete(&item.item_ref()).is_ok(),
        }
    }
}

/// Reads each legacy item at most once per run, including refusals, and
/// counts every foreign-ACL sheet (read *or* delete) for HK0 Befund 12.
pub trait LegacyReader: Send + Sync {
    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>>;
    fn delete(&self, item: &LegacyItem) -> bool;
    fn prompts(&self) -> usize;
    fn reads(&self) -> usize;
}

struct MemoReader<'a> {
    keychain: &'a dyn LegacyKeychain,
    cache: std::sync::RwLock<BTreeMap<String, Option<Zeroizing<Vec<u8>>>>>,
    prompts: AtomicUsize,
    reads: AtomicUsize,
}

impl<'a> MemoReader<'a> {
    fn new(keychain: &'a dyn LegacyKeychain) -> Self {
        Self {
            keychain,
            cache: std::sync::RwLock::new(BTreeMap::new()),
            prompts: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        }
    }
}

impl LegacyReader for MemoReader<'_> {
    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(cached) = self.cache.read().expect("memo lock").get(&item.name()) {
            return cached.clone();
        }
        self.prompts.fetch_add(1, Ordering::Relaxed);
        self.reads.fetch_add(1, Ordering::Relaxed);
        let value = self.keychain.read(item);
        self.cache
            .write()
            .expect("memo lock")
            .insert(item.name(), value.clone());
        value
    }
    fn delete(&self, item: &LegacyItem) -> bool {
        self.prompts.fetch_add(1, Ordering::Relaxed);
        self.keychain.delete(item)
    }
    fn prompts(&self) -> usize {
        self.prompts.load(Ordering::Relaxed)
    }
    fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }
}

/// One injected failure at a named step boundary. `FaultInjected` marks a
/// simulated crash: state written before the boundary is kept for resume,
/// whereas a real backend failure before cutover rolls back this run's targets.
pub trait StepFault: Send + Sync {
    fn after(&self, step: &str) -> HkResult<()>;
}

/// No fault injection.
pub struct NoFault;

impl StepFault for NoFault {
    fn after(&self, _: &str) -> HkResult<()> {
        Ok(())
    }
}

impl<F: Fn(&str) -> HkResult<()> + Send + Sync> StepFault for F {
    fn after(&self, step: &str) -> HkResult<()> {
        self(step)
    }
}

/// Hidden passphrase entry. `None` means declined or no TTY.
pub trait PassphraseSource: Send + Sync {
    fn next(&self) -> Option<Zeroizing<Vec<u8>>>;
}

/// Fail-closed default: no hidden prompt implementation in this slice.
pub struct NoPassphrase;

impl PassphraseSource for NoPassphrase {
    fn next(&self) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

impl PassphraseSource for Zeroizing<Vec<u8>> {
    fn next(&self) -> Option<Zeroizing<Vec<u8>>> {
        Some(self.clone())
    }
}

/// Legacy test-only wire string from HK3's original seam. It is **not** a
/// gate-state MAC input; P6/B6 uses the canonical §4.3 state instead.
#[must_use]
pub fn cutover_state(vault: &Path, kind: VaultKind, value_approval: &str, counter: u64) -> String {
    format!(
        "hk3-cutover-v1|{}|{}|{}|{counter}",
        vault_id(vault),
        kind.as_str(),
        value_approval
    )
}

/// The canonical §4.3 gate state sealed by the cutover, returned to HK3 so
/// it can be persisted atomically with the cutover state record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedCutover {
    /// `GateState::canonical_hex()` handed to the helper's `gate_check`.
    pub canonical: String,
    /// Lowercase hex HMAC over that canonical state.
    pub mac: String,
    /// Authoritative counter stored in config and the DP `gate-counter` item.
    pub counter: u64,
}

/// The narrow HK4 cutover seam (review I-6). `can_seal` is side-effect free;
/// `seal_cutover` produces one canonical §4.3 state and never a preflight MAC.
pub trait GateCutoverSeal: Send + Sync {
    fn can_seal(&self) -> bool;
    fn seal_cutover(
        &self,
        vault: &Path,
        kind: VaultKind,
        state: &symvault_core::gate::GateState,
    ) -> HkResult<SealedCutover>;
}

/// Fail-closed production default until a real gate adapter is installed.
pub struct UnavailableGateSeal;

impl GateCutoverSeal for UnavailableGateSeal {
    fn can_seal(&self) -> bool {
        false
    }
    fn seal_cutover(
        &self,
        _: &Path,
        _: VaultKind,
        _: &symvault_core::gate::GateState,
    ) -> HkResult<SealedCutover> {
        Err(HkError::new(Code::GateSeamUnavailable))
    }
}

/// HK4 adapter over the DP gate key. It consumes HK4's real
/// `ApprovedGateState::for_cutover` and returns the canonical state, MAC and
/// counter; no HK3-specific canonical string is invented.
pub struct Hk2GateSeal<B: KeychainBackend> {
    backend: B,
}

impl<B: KeychainBackend> Hk2GateSeal<B> {
    /// Wraps the presence-free keychain backend used for gate reads.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }
}

impl<B: KeychainBackend> GateCutoverSeal for Hk2GateSeal<B> {
    fn can_seal(&self) -> bool {
        true
    }

    fn seal_cutover(
        &self,
        vault: &Path,
        kind: VaultKind,
        state: &symvault_core::gate::GateState,
    ) -> HkResult<SealedCutover> {
        use symvault_core::gate::{ApprovedGateState, GateMacKey};
        let class = if kind == VaultKind::Agent {
            ItemClass::AgentGateKey
        } else {
            ItemClass::GateKey
        };
        let key_bytes = self
            .backend
            .read(&ItemRef::new(vault, class), KeychainContext::none())?;
        let key = GateMacKey::new(key_bytes.to_vec())
            .ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        let sealed = ApprovedGateState::for_cutover(
            state.clone(),
            &key,
            symvault_core::gate::issue_cutover_capability(),
        );
        Ok(SealedCutover {
            canonical: sealed.canonical_hex(),
            mac: sealed.seal().to_owned(),
            counter: sealed.counter(),
        })
    }
}

/// Values of one `auth_change` decision, carried from the hardening command
/// through the HK3 seam to the HK4 ValueGate (round-3 fix).
#[derive(Clone, Debug, Default)]
pub struct ApprovalValues {
    pub config: Vec<u8>,
    pub key: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

thread_local! {
    static PENDING_APPROVAL_VALUES: std::cell::RefCell<ApprovalValues> =
        const { std::cell::RefCell::new(ApprovalValues { config: Vec::new(), key: String::new(), old: None, new: None }) };
}

/// Sets the config and old/new values for the next `auth_change` approval on
/// this thread. An empty config fails closed in the ValueGate.
pub fn set_auth_change_values(values: ApprovalValues) {
    PENDING_APPROVAL_VALUES.with(|slot| *slot.borrow_mut() = values);
}

/// One `auth_change` or `hardening_purge` approval for destructive repair
/// (§4.4.6). Fail-closed until HK4's ValueGate is wired into this group.
pub trait DestructiveApproval: Send + Sync {
    fn approve(&self, operation: &str, item: &str) -> bool;
}

/// Fail-closed default: no destructive repair is authorized.
pub struct NoApproval;

impl DestructiveApproval for NoApproval {
    fn approve(&self, _: &str, _: &str) -> bool {
        false
    }
}

/// One ValueGate grant callback: operation and item to a boolean decision.
pub type ApprovalCallback = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;
/// Extended callback: the second form receives the current `auth_change`
/// config bytes and old/new values.
pub type ApprovalCallbackWithValues =
    Arc<dyn Fn(&str, &str, &ApprovalValues) -> bool + Send + Sync>;

/// A `DestructiveApproval` backed by a real HK4 ValueGate decision. The
/// closure returns the gate's grant for exactly one operation/item pair;
/// anything outside `auth_change` / `hardening_purge` is refused.
pub struct ValueGateApproval {
    approve: ApprovalCallbackWithValues,
}

impl ValueGateApproval {
    #[must_use]
    pub fn new(approve: ApprovalCallback) -> Self {
        Self {
            approve: Arc::new(move |operation, item, _values| approve(operation, item)),
        }
    }

    #[must_use]
    pub fn with_values(approve: ApprovalCallbackWithValues) -> Self {
        Self { approve }
    }
}

impl DestructiveApproval for ValueGateApproval {
    fn approve(&self, operation: &str, item: &str) -> bool {
        match operation {
            "auth_change" | "hardening_purge" => {
                let values = PENDING_APPROVAL_VALUES.with(|slot| slot.borrow().clone());
                (self.approve)(operation, item, &values)
            }
            _ => false,
        }
    }
}

/// Ends open sessions at P1/B1 before any legacy read (§4.4.4, §4.4.5).
/// HK5 wires the HK2 `SessionManager::lock(vault)` here; the engine does not
/// own session state, so the default is a no-op and never fabricates a lock.
pub trait SessionTerminator: Send + Sync {
    fn end_open_sessions(&self, vault: &Path);
}

/// Default terminator used when no HK2 session manager is supplied.
pub struct NoSessions;

impl SessionTerminator for NoSessions {
    fn end_open_sessions(&self, _: &Path) {}
}

/// Identity canary. The default checks the recipient against the vault's
/// recipients file; HK5 replaces it with a one-entry/manifest decrypt through
/// the production store without changing this engine.
pub trait IdentityCanary: Send + Sync {
    fn verify(&self, vault: &Path, identity: &[u8], crypto: &dyn IdentityCrypto) -> HkResult<bool>;
}

/// Recipient comparison only; kept for tests with a deterministic crypto
/// double. A missing or mismatched recipients file fails closed.
pub struct RecipientsCanary;

impl IdentityCanary for RecipientsCanary {
    fn verify(&self, vault: &Path, identity: &[u8], crypto: &dyn IdentityCrypto) -> HkResult<bool> {
        let recipient = crypto.recipient(identity)?;
        match fs::read_to_string(vault.join("recipients.txt")) {
            Ok(contents) => Ok(contents.lines().any(|line| line.trim() == recipient)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(HkError::new(Code::Io)),
        }
    }
}

/// Shipped canary: decrypts one real ciphertext (the manifest, or one stored
/// entry when the vault has no manifest) with the candidate identity. A
/// recipient-file comparison alone is not a canary and a missing file is not
/// a pass (§4.4.3, review I-7).
pub struct StoreCanary;

impl IdentityCanary for StoreCanary {
    #[allow(
        clippy::disallowed_methods,
        reason = "the HK3 canary decrypts one manifest or entry with the candidate identity; no plaintext is returned"
    )]
    fn verify(&self, vault: &Path, identity: &[u8], crypto: &dyn IdentityCrypto) -> HkResult<bool> {
        let Ok(text) = std::str::from_utf8(identity) else {
            return Ok(false);
        };
        let Ok(parsed) = symvault_crypto::parse_identity(text) else {
            return Ok(false);
        };
        let recipient = crypto.recipient(identity)?;
        let Ok(contents) = fs::read_to_string(vault.join("recipients.txt")) else {
            return Ok(false);
        };
        // Recipient files carry comments and per-line annotations; a whole
        // line match silently rejects the shipped format (N-9).
        let listed = contents.lines().any(|line| {
            line.split('#')
                .next()
                .is_some_and(|value| value.trim() == recipient)
        });
        if !listed {
            return Ok(false);
        }
        if let Some(ciphertext) = one_ciphertext(vault) {
            let plaintext = Zeroizing::new(ciphertext);
            return Ok(symvault_crypto::decrypt(&plaintext, &parsed).is_ok());
        }
        // Empty vault: the identity file is the only ciphertext. The candidate
        // recipient is already bound above, so there is no second raw lookup.
        Ok(vault.join("identity.age").is_file())
    }
}

/// Canary for a vault created milliseconds ago by `init`/`init_vault`, where
/// writing `recipients.txt` would break the frozen Go process recordings.
/// `identity_from_passphrase` has already decrypted `identity.age` with the
/// user passphrase; this canary only checks that a fresh envelope exists and
/// the candidate is a parseable identity. It is not used by `hardening
/// migrate`, which still uses `StoreCanary` for legacy vaults (§4.4.3).
pub struct NewVaultCanary;

impl IdentityCanary for NewVaultCanary {
    #[allow(
        clippy::disallowed_methods,
        reason = "reads the identity file created by init to bind the passphrase-derived identity"
    )]
    fn verify(&self, vault: &Path, identity: &[u8], crypto: &dyn IdentityCrypto) -> HkResult<bool> {
        let Ok(bytes) = fs::read(vault.join(crate::rotation::IDENTITY_FILE)) else {
            return Ok(false);
        };
        let plaintext = Zeroizing::new(bytes);
        let Ok(text) = std::str::from_utf8(identity) else {
            return Ok(false);
        };
        if symvault_crypto::parse_identity(text).is_err() {
            return Ok(false);
        }
        let recipient = crypto.recipient(identity)?;
        Ok(!plaintext.is_empty() && !recipient.is_empty())
    }
}

/// Finds one ciphertext using the store's own entry-path rule. The walk is
/// recursive so nested logical names and pseudonymized `entries/aa/bb.age`
/// layouts are found without assuming a directory shape (N-9).
fn one_ciphertext(vault: &Path) -> Option<Vec<u8>> {
    let manifest = vault.join("manifest.age");
    if manifest.is_file() {
        return fs::read(manifest).ok();
    }
    let mut pending = vec![vault.join("entries")];
    while let Some(directory) = pending.pop() {
        for child in fs::read_dir(directory).ok()?.flatten() {
            let path = child.path();
            let Ok(file_type) = child.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                pending.push(path);
                continue;
            }
            let relative = path.strip_prefix(vault).unwrap_or(&path);
            if symvault_store::is_entry_path(relative)
                && let Ok(bytes) = fs::read(path)
            {
                return Some(bytes);
            }
        }
    }
    None
}

/// One migration or bootstrap request. `helper_registered` is supplied by the
/// caller because the engine cannot contact the Mach service itself.
/// `Debug` is redacted: passphrase bytes are never printable.
pub struct MigrationInput {
    pub vault: PathBuf,
    pub kind: VaultKind,
    pub helper_registered: bool,
    /// Passphrase typed at `init` or the migration prompt, if any.
    pub user_passphrase: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for MigrationInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MigrationInput")
            .field("vault", &self.vault)
            .field("kind", &self.kind)
            .field("helper_registered", &self.helper_registered)
            .field(
                "user_passphrase",
                &self.user_passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Value-free result of a migration or bootstrap run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub state: MigrationState,
    pub origin: String,
    pub identity_source: String,
    pub passphrase_source: String,
    pub passphrase_presence: PassphrasePresence,
    pub presence_slots: u8,
    pub generation: u64,
    pub migration_prompts: usize,
    pub legacy_pending: Vec<String>,
    pub legacy_ignored: Vec<String>,
}

/// The only operations allowed while the state blocks normal service (§4.4.6).
pub const REPAIR_OPERATIONS: [&str; 7] = [
    "hardening status",
    "hardening migrate",
    "hardening purge-legacy",
    "hardening verify-presence",
    "doctor",
    "lock",
    "--help",
];

/// Decision for an arbitrary command from the authoritative state record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandDecision {
    Allow,
    MigrationRequired,
    LegacyItemsPending,
    RotationIncomplete,
    /// A rotation owns the vault; no prompt and no keychain read (exit 5).
    RotationInProgress,
}

impl CommandDecision {
    /// Stable reason for a refusal.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Allow => "ok",
            Self::MigrationRequired => "hardening_migration_required",
            Self::LegacyItemsPending => "legacy_items_pending",
            Self::RotationIncomplete => "rotation_incomplete",
            Self::RotationInProgress => "rotation_in_progress",
        }
    }

    /// Process exit class.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::MigrationRequired => 5,
            Self::LegacyItemsPending | Self::RotationIncomplete => 1,
            Self::RotationInProgress => 5,
        }
    }
}

/// Pure policy: `operation` is the stable command name shown to the human.
#[must_use]
pub fn command_decision(state: Option<&StateRecord>, operation: &str) -> CommandDecision {
    // `status` and `lock` are diagnostic/lifecycle operations and stay
    // available in every state (§4.4.6, §4.2.10b).
    if matches!(operation, "status" | "lock" | "--help") {
        return CommandDecision::Allow;
    }
    let Some(state) = state else {
        return if REPAIR_OPERATIONS.contains(&operation) || operation == "hardening migrate" {
            CommandDecision::Allow
        } else {
            CommandDecision::MigrationRequired
        };
    };
    if state.rotation.state == RotationState::InProgress {
        // A rotator owns the vault, but the diagnostic/repair surface stays
        // reachable exactly as under C11 (I-2, §4.4.6): those verbs re-check
        // the marker under their own lock before touching any material.
        return if REPAIR_OPERATIONS.contains(&operation) {
            CommandDecision::Allow
        } else {
            CommandDecision::RotationInProgress
        };
    }
    if state.rotation.state == RotationState::Incomplete {
        return if REPAIR_OPERATIONS.contains(&operation) {
            CommandDecision::Allow
        } else {
            CommandDecision::RotationIncomplete
        };
    }
    if state.state == MigrationState::None || state.state == MigrationState::Prepared {
        return if REPAIR_OPERATIONS.contains(&operation) {
            CommandDecision::Allow
        } else {
            CommandDecision::MigrationRequired
        };
    }
    if state.state == MigrationState::Written || state.state == MigrationState::Verified {
        return CommandDecision::MigrationRequired;
    }
    // A crash between P6 and P7 leaves `Cutover` with no bookkeeping of the
    // still-present L-items: it is blocked until P7/P8 actually ran.
    let cutover_unfinished = state.state == MigrationState::Cutover
        && !state.error_codes.iter().any(|code| code == "p8_complete");
    let blocked = state.state == MigrationState::NeedsAttention
        || !state.legacy_pending.is_empty()
        || cutover_unfinished;
    if blocked && !REPAIR_OPERATIONS.contains(&operation) {
        CommandDecision::LegacyItemsPending
    } else {
        CommandDecision::Allow
    }
}

/// `doctor` verdict lines for the terminal state (§4.4.6). The CLI doctor
/// surface is owned by HK5; this library function is the value-free policy it
/// must call, so tests can assert the FAIL independent of a shipped binary.
#[must_use]
pub fn doctor_failure(state: Option<&StateRecord>) -> Option<String> {
    let state = state?;
    doctor_failure_with_items(Some(state), &state.legacy_pending)
}

/// `doctor` verdict with a fresh keychain enumeration: bookkeeping alone can
/// never overrule a still-present legacy item (§4.4.4 P8, T-HK17).
#[must_use]
pub fn doctor_failure_with_items(
    state: Option<&StateRecord>,
    remaining: &[String],
) -> Option<String> {
    let state = state?;
    if !remaining.is_empty() {
        return Some(format!(
            "keychain_hardening: FAIL (legacy items pending: {})",
            remaining.join(", ")
        ));
    }
    if state.rotation.state == RotationState::Incomplete {
        return Some("hardening_state: rotation incomplete".to_owned());
    }
    if state.rotation.state == RotationState::PostcheckFailed {
        return Some(format!(
            "rotation: postcheck_failed ({})",
            state.rotation.phase.clone(),
        ));
    }
    if state.state == MigrationState::NeedsAttention || !state.legacy_pending.is_empty() {
        return Some(format!(
            "keychain_hardening: FAIL (legacy items pending: {})",
            state.legacy_pending.join(", ")
        ));
    }
    None
}

/// Typed state policy for the HK2 helper service. It reads the record at every
/// operation, so a cutover or repair in another process takes effect at once.
pub struct StatePolicy;

impl crate::protocol::HkStatePolicy for StatePolicy {
    fn check(&self, vault: &Path, operation: &str) -> HkResult<()> {
        let state = read_state(vault)?;
        let decision = command_decision(state.as_ref(), operation);
        match decision {
            CommandDecision::Allow => Ok(()),
            CommandDecision::MigrationRequired => {
                Err(HkError::new(Code::HardeningMigrationRequired))
            }
            CommandDecision::LegacyItemsPending => Err(HkError::new(Code::LegacyItemsPending)),
            CommandDecision::RotationIncomplete => Err(HkError::new(Code::RotationIncomplete)),
            CommandDecision::RotationInProgress => Err(HkError::new(Code::RotationInProgress)),
        }
    }
}

/// The engine. Every external decision or side effect is injected; the
/// production backend is the macOS DP adapter, tests use [`FakeKeychain`].
pub struct MigrationEngine<B: KeychainBackend> {
    backend: B,
    crypto: Arc<dyn IdentityCrypto>,
    prompt: Arc<dyn PresencePrompt>,
    gate: Arc<dyn GateCutoverSeal>,
    approval: Arc<dyn DestructiveApproval>,
    inventory: Arc<dyn LegacyInventory>,
    legacy: Arc<dyn LegacyKeychain>,
    fault: Arc<dyn StepFault>,
    passphrase: Arc<dyn PassphraseSource>,
    canary: Arc<dyn IdentityCanary>,
    sessions: Arc<dyn SessionTerminator>,
    prompt_grants: AtomicUsize,
}

use std::sync::Arc;

impl<B: KeychainBackend + 'static> MigrationEngine<B> {
    /// Production-shaped engine with fail-closed seams.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            crypto: Arc::new(AgeCrypto::shipping()),
            prompt: Arc::new(crate::protocol::NoPrompt),
            gate: Arc::new(UnavailableGateSeal),
            approval: Arc::new(NoApproval),
            inventory: Arc::new(DefaultInventory),
            legacy: Arc::new(UnavailableLegacyKeychain),
            fault: Arc::new(NoFault),
            passphrase: Arc::new(NoPassphrase),
            canary: Arc::new(StoreCanary),
            sessions: Arc::new(NoSessions),
            prompt_grants: AtomicUsize::new(0),
        }
    }

    /// Injects the identity crypto (tests use the cheap deterministic double).
    #[must_use]
    pub fn with_crypto(mut self, crypto: Arc<dyn IdentityCrypto>) -> Self {
        self.crypto = crypto;
        self
    }

    /// Injects the presence decision (one call per `begin_unlock`).
    #[must_use]
    pub fn with_prompt(mut self, prompt: Arc<dyn PresencePrompt>) -> Self {
        self.prompt = prompt;
        self
    }

    /// Injects the HK3→HK4 cutover seam.
    #[must_use]
    pub fn with_gate(mut self, gate: Arc<dyn GateCutoverSeal>) -> Self {
        self.gate = gate;
        self
    }

    /// Injects approval for destructive repair.
    #[must_use]
    pub fn with_approval(mut self, approval: Arc<dyn DestructiveApproval>) -> Self {
        self.approval = approval;
        self
    }

    /// Injects metadata enumeration.
    #[must_use]
    pub fn with_inventory(mut self, inventory: Arc<dyn LegacyInventory>) -> Self {
        self.inventory = inventory;
        self
    }

    /// Injects the legacy (login-keychain) store. It is separate from the DP
    /// backend; production must install the Security attribute adapter here.
    ///
    /// Issue #1689: a test seam, not product API. A debug build compiles it only
    /// with `hk-test-hooks`; a release build has only the typed
    /// [`Self::with_login_keychain`] below.
    #[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
    #[must_use]
    pub fn with_legacy_keychain(mut self, legacy: Arc<dyn LegacyKeychain>) -> Self {
        self.legacy = legacy;
        self
    }

    /// Installs the shipped login-keychain adapter at cutover.
    ///
    /// Issue #1689: release builds accept only this concrete adapter, so a
    /// shipped engine cannot be wired to an arbitrary `LegacyKeychain` (a test
    /// double included); the trait-object setter above exists only for the
    /// `hk-test-hooks` tests.
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    #[must_use]
    pub fn with_login_keychain(
        mut self,
        legacy: Arc<
            crate::legacy_adapter::SecurityLegacyKeychain<
                crate::legacy_adapter::FileLoginKeychainBackend,
            >,
        >,
    ) -> Self {
        self.legacy = legacy;
        self
    }

    /// Injects a step-boundary fault.
    ///
    /// Issue #1689: `StepFault` injection is a crash-injection seam, not product
    /// API. Compiled only with `hk-test-hooks` in a debug build.
    #[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
    #[must_use]
    pub fn with_fault(mut self, fault: Arc<dyn StepFault>) -> Self {
        self.fault = fault;
        self
    }

    /// Injects hidden passphrase entry.
    #[must_use]
    pub fn with_passphrase(mut self, passphrase: Arc<dyn PassphraseSource>) -> Self {
        self.passphrase = passphrase;
        self
    }

    /// Injects the identity canary (HK5 supplies a real entry decrypt).
    #[must_use]
    pub fn with_canary(mut self, canary: Arc<dyn IdentityCanary>) -> Self {
        self.canary = canary;
        self
    }

    /// Injects open-session termination (HK5 supplies `SessionManager::lock`).
    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<dyn SessionTerminator>) -> Self {
        self.sessions = sessions;
        self
    }

    /// The exclusive vault lock: 0600, no symlink follow and a 30 s
    /// acquisition deadline (§4.4.4 P1, review M-5).
    fn lock(&self, vault: &Path) -> HkResult<File> {
        let path = vault.join(crate::rotation::VAULT_LOCK);
        #[cfg(unix)]
        let file = {
            use rustix::fs::{CWD, Mode, OFlags, openat};
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let owned =
                openat(CWD, &path, flags, Mode::from(0o600)).map_err(|_| HkError::new(Code::Io))?;
            std::fs::File::from(owned)
        };
        #[cfg(not(unix))]
        let file = File::create(path).map_err(|_| HkError::new(Code::Io))?;
        let started = std::time::Instant::now();
        loop {
            #[cfg(unix)]
            let locked = flock(file.as_fd(), FlockOperation::NonBlockingLockExclusive).is_ok();
            #[cfg(not(unix))]
            let locked = true;
            if locked {
                return Ok(file);
            }
            if started.elapsed() >= Duration::from_secs(30) {
                return Err(HkError::new(Code::Io));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// N-3: a command decision taken before the lock is not sufficient. Every
    /// engine entry re-reads the marker after acquiring `.lock`, so a rotator
    /// that claimed the vault in between cannot be overwritten.
    fn recheck_rotation(&self, vault: &Path) -> HkResult<()> {
        let state = read_state(vault)?.unwrap_or_default();
        match state.rotation.state {
            RotationState::InProgress => Err(HkError::new(Code::RotationInProgress)),
            RotationState::Incomplete => Err(HkError::new(Code::RotationIncomplete)),
            RotationState::None | RotationState::PostcheckFailed => Ok(()),
        }
    }

    fn present(&self, vault: &Path) -> HkResult<Vec<LegacyItem>> {
        self.legacy.enumerate(vault)
    }

    fn save(&self, vault: &Path, state: &StateRecord, step: &str) -> HkResult<()> {
        write_state(vault, state)?;
        self.fault.after(step)
    }

    fn rollback(&self, vault: &Path, state: &StateRecord, generation_at_start: u64) {
        // M-F: the journal names the *spare* slot, which can be either 1 or 2.
        // Both classes are enumerated so an exactly-named written target is
        // removed whichever slot the run used; the active slot is never in
        // `written_targets` of that run.
        let mut classes = if state.vault_kind == VaultKind::Agent {
            agent_targets()
        } else {
            let mut classes = main_targets();
            classes.push(ItemClass::PassphraseSlot(2));
            classes
        };
        classes.sort_by_key(|class| format!("{class:?}"));
        classes.dedup();
        for class in classes {
            let item = ItemRef::new(vault, class);
            if state.written_targets.contains(&item.account) {
                let _ = self.backend.delete(&item);
            }
        }
        let mut clean = state.clone();
        clean.written_targets.clear();
        clean.state = MigrationState::None;
        clean.identity_source.clear();
        clean.passphrase_source.clear();
        clean.canary.clear();
        // A rolled-back slot must not be inherited by the next run (I-10).
        clean.active_slot = None;
        clean.presence_slots = 0;
        clean.passphrase_presence = PassphrasePresence::Absent;
        // M-I: only undo a generation bump made by *this* run; a resumed run
        // that failed before P3.5 must not decrement an older generation.
        clean.generation = if state.generation > generation_at_start {
            state.generation.saturating_sub(1)
        } else {
            state.generation
        };
        let _ = write_state(vault, &clean);
    }

    fn report(&self, state: &StateRecord, prompts: usize) -> MigrationReport {
        MigrationReport {
            state: state.state,
            origin: state.origin.clone(),
            identity_source: state.identity_source.clone(),
            passphrase_source: state.passphrase_source.clone(),
            passphrase_presence: state.passphrase_presence,
            presence_slots: state.presence_slots,
            generation: state.generation,
            migration_prompts: prompts.max(state.migration_prompts),
            legacy_pending: state.legacy_pending.clone(),
            legacy_ignored: state.legacy_ignored.clone(),
        }
    }

    fn grant_presence(&self) -> bool {
        self.prompt_grants.fetch_add(1, Ordering::Relaxed);
        self.prompt.grant(crate::protocol::PROMPT_REASON)
    }

    /// Reads the cached identity through the presence decision. Only the
    /// unlock path may build `granted()`; the engine asks the injected prompt
    /// first. No test-double introspection is used in production code (I-12).
    fn cached_identity_with_presence(
        &self,
        vault: &Path,
        kind: VaultKind,
    ) -> HkResult<Option<Zeroizing<Vec<u8>>>> {
        if kind == VaultKind::Main
            && self
                .backend
                .exists(&ItemRef::new(vault, ItemClass::IdentityCache))?
            && !self.grant_presence()
        {
            return Err(HkError::new(Code::InteractionNotAllowed));
        }
        self.cached_identity(vault, kind)
    }

    /// Reads the authoritative DP counter. A missing item means 0 (fresh
    /// vault); any real read failure or malformed value is an error, never a
    /// silent 0 that would reuse a counter (N-4).
    fn dp_gate_counter(&self, vault: &Path, kind: VaultKind) -> HkResult<u64> {
        let counter_class = if kind == VaultKind::Agent {
            ItemClass::AgentGateCounter
        } else {
            ItemClass::GateCounter
        };
        match self
            .backend
            .read(&ItemRef::new(vault, counter_class), KeychainContext::none())
        {
            Ok(bytes) => {
                let array: [u8; 8] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| HkError::new(Code::GateStateInvalid))?;
                Ok(u64::from_be_bytes(array))
            }
            Err(error) if error.code() == Code::Locked => Ok(0),
            Err(error) => Err(error),
        }
    }

    /// Canonical §4.3 state for the cutover: the next counter is one past
    /// the larger of the DP counter and the config counter (HK4 join note).
    fn gate_state(
        &self,
        vault: &Path,
        kind: VaultKind,
    ) -> HkResult<symvault_core::gate::GateState> {
        let dp_counter = self.dp_gate_counter(vault, kind)?;
        let path = vault.join("config.yaml");
        let config_counter = if path.exists() {
            Config::load(&path)
                .map_err(|_| HkError::new(Code::Io))?
                .security
                .and_then(|security| security.gate)
                .map_or(0, |gate| gate.counter)
        } else {
            0
        };
        Ok(symvault_core::gate::GateState {
            vault_id: crate::store::vault_id(vault),
            value_approval: Some(if kind == VaultKind::Agent {
                ValueApproval::Off
            } else {
                ValueApproval::Required
            }),
            approval_fallback: Some(ApprovalFallback::DevicePassword),
            counter: dp_counter
                .max(config_counter)
                .checked_add(1)
                .ok_or_else(|| HkError::new(Code::GateStateInvalid))?,
        })
    }

    /// Whether the persisted config seal agrees with the authoritative DP
    /// counter and its key. A MAC alone is not enough: a crash between the two
    /// writes leaves a valid-looking seal at a stale counter (N-4).
    fn seal_is_current(&self, vault: &Path, kind: VaultKind, gate: &GateConfig) -> bool {
        use symvault_core::gate::{GateMacKey, GateState};

        let key_class = if kind == VaultKind::Agent {
            ItemClass::AgentGateKey
        } else {
            ItemClass::GateKey
        };
        let Ok(key_bytes) = self
            .backend
            .read(&ItemRef::new(vault, key_class), KeychainContext::none())
        else {
            return false;
        };
        let Some(key) = GateMacKey::new(key_bytes.to_vec()) else {
            return false;
        };
        let Ok(dp_counter) = self.dp_gate_counter(vault, kind) else {
            return false;
        };
        if dp_counter != gate.counter {
            return false;
        }
        let Some(mac) = gate.mac.as_deref() else {
            return false;
        };
        let state = GateState {
            vault_id: crate::store::vault_id(vault),
            value_approval: Some(if kind == VaultKind::Agent {
                ValueApproval::Off
            } else {
                ValueApproval::Required
            }),
            approval_fallback: Some(ApprovalFallback::DevicePassword),
            counter: gate.counter,
        };
        state.verify(&key, mac, dp_counter)
    }

    /// Persists the sealed state. The authoritative DP counter moves first,
    /// then a fault boundary, then config.yaml (fix4's write order). A kill
    /// between them leaves no MAC in the file, so resume re-seals instead of
    /// carrying a valid-looking seal at a stale counter (N-4).
    fn persist_seal(&self, vault: &Path, kind: VaultKind, sealed: &SealedCutover) -> HkResult<()> {
        let counter_class = if kind == VaultKind::Agent {
            ItemClass::AgentGateCounter
        } else {
            ItemClass::GateCounter
        };
        self.backend.write(
            &ItemRef::new(vault, counter_class),
            &sealed.counter.to_be_bytes(),
        )?;
        self.fault.after("cutover-counter")?;
        self.write_gate_config(vault, kind, sealed)
    }

    /// Edits only `security.*` with the same format-preserving writer the
    /// CLI's `config set` uses: comments, unknown keys and ordering survive
    /// the cutover (N-11). A malformed config is an error, never a reason to
    /// replace the file with defaults.
    fn write_gate_config(
        &self,
        vault: &Path,
        kind: VaultKind,
        sealed: &SealedCutover,
    ) -> HkResult<()> {
        use std::str::FromStr;
        use yaml_edit::path::YamlPath;

        let path = vault.join("config.yaml");
        let source = match std::fs::read_to_string(&path) {
            Ok(source) => source,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                "security: {}\n".to_owned()
            }
            Err(_) => return Err(HkError::new(Code::Io)),
        };
        Config::load_from_bytes(source.as_bytes()).map_err(|_| HkError::new(Code::Io))?;
        let file = yaml_edit::YamlFile::from_str(&source).map_err(|_| HkError::new(Code::Io))?;
        let document = file
            .documents()
            .next()
            .ok_or_else(|| HkError::new(Code::Io))?;
        for prefix in ["security", "security.gate"] {
            if let Ok(node) = document.try_get_path(prefix)
                && !node.is_mapping()
            {
                document
                    .try_set_path(
                        prefix,
                        yaml_edit::YamlNode::Mapping(yaml_edit::Mapping::new()),
                    )
                    .map_err(|_| HkError::new(Code::Io))?;
            }
        }
        let value = if kind == VaultKind::Agent {
            "off"
        } else {
            "required"
        };
        document
            .try_set_path(
                "security.value_approval",
                yaml_edit::ScalarValue::parse(value),
            )
            .map_err(|_| HkError::new(Code::Io))?;
        document
            .try_set_path(
                "security.approval_fallback",
                yaml_edit::ScalarValue::parse("device_password"),
            )
            .map_err(|_| HkError::new(Code::Io))?;
        document
            .try_set_path(
                "security.gate.counter",
                yaml_edit::ScalarValue::parse(sealed.counter.to_string()),
            )
            .map_err(|_| HkError::new(Code::Io))?;
        document
            .try_set_path(
                "security.gate.mac",
                yaml_edit::ScalarValue::double_quoted(&sealed.mac),
            )
            .map_err(|_| HkError::new(Code::Io))?;
        let mut rendered = document.to_string();
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        Config::load_from_bytes(rendered.as_bytes()).map_err(|_| HkError::new(Code::Io))?;
        atomic_write(&path, rendered.as_bytes())
    }

    fn seal_cutover(&self, vault: &Path, kind: VaultKind) -> HkResult<()> {
        let state = self.gate_state(vault, kind)?;
        let sealed = self.gate.seal_cutover(vault, kind, &state)?;
        self.persist_seal(vault, kind, &sealed)
    }

    fn write_context(kind: VaultKind) -> KeychainContext {
        // P3.5 already obtained presence for this run; writing the cache at
        // P4/B4 reuses that decision and never asks a second time.
        if kind == VaultKind::Agent {
            KeychainContext::none()
        } else {
            KeychainContext::granted()
        }
    }

    /// The recorded kind is immutable: a repair or migration may never relabel a
    /// vault (V-I3). Checked before any state mutation, prompt or write.
    fn ensure_kind_matches(recorded: VaultKind, requested: VaultKind) -> HkResult<()> {
        if recorded == requested {
            Ok(())
        } else {
            Err(HkError::new(Code::VaultKindMismatch))
        }
    }

    /// Runs P0–P8 or B0–B7, resuming from any recorded step.
    pub fn run(&self, input: MigrationInput) -> HkResult<MigrationReport> {
        let _guard = self.lock(&input.vault)?;
        self.recheck_rotation(&input.vault)?;
        self.backend.probe()?;
        self.fault.after(if input.kind == VaultKind::Agent {
            "B0"
        } else {
            "P0"
        })?;
        if input.kind == VaultKind::Main && !input.helper_registered {
            return Err(HkError::new(Code::KeychainHardeningUnavailable));
        }
        // Capability probe only: no MAC, counter or filesystem write here.
        if !self.gate.can_seal() {
            return Err(HkError::new(Code::GateSeamUnavailable));
        }

        let existing = read_state(&input.vault)?;
        // V-I3: an existing record's kind is immutable. A fresh vault has no
        // record; its default Main label is not an earlier choice.
        if let Some(record) = &existing {
            Self::ensure_kind_matches(record.vault_kind, input.kind)?;
        }
        let mut state = existing.unwrap_or_default();
        let generation_at_start = state.generation;
        state.vault_kind = input.kind;
        // No hidden prompt before P3: a legacy source or the passphrase
        // supplied by `init` may already be sufficient (review M-2). The
        // engine never creates an identity; `init` owns that file (C-1).
        let effective = MigrationInput {
            vault: input.vault.clone(),
            kind: input.kind,
            helper_registered: input.helper_registered,
            user_passphrase: input.user_passphrase.clone(),
        };
        let legacy = self.present(&input.vault)?;
        if input.kind == VaultKind::Agent {
            for item in &legacy {
                if input.kind == VaultKind::Agent
                    && matches!(item.id, LegacyId::L4 | LegacyId::L5 | LegacyId::L6)
                    && !state.legacy_ignored.contains(&item.name())
                {
                    state.legacy_ignored.push(item.name());
                }
            }
        }
        // The agent engine never reads or deletes L4/L5: they belong to the
        // main vault and are only reported as ignored.
        let relevant: Vec<LegacyItem> = legacy
            .iter()
            .filter(|item| {
                input.kind != VaultKind::Agent
                    || !matches!(item.id, LegacyId::L4 | LegacyId::L5 | LegacyId::L6)
            })
            .cloned()
            .collect();
        let prompts_at_start = state.migration_prompts;
        if state.state == MigrationState::None {
            let has_relevant = if input.kind == VaultKind::Agent {
                !relevant.is_empty()
            } else {
                !legacy.is_empty()
            };
            state.origin = if has_relevant { "legacy" } else { "fresh" }.to_owned();
            state.state = MigrationState::Prepared;
            self.save(
                &input.vault,
                &state,
                if input.kind == VaultKind::Agent {
                    "B1"
                } else {
                    "P1"
                },
            )?;
        }
        // P1/B1 also ends any open session before a legacy read or repair.
        self.sessions.end_open_sessions(&input.vault);

        // Crash between the cutover state write and either persisted value:
        // re-seal unless the config seal still matches the DP counter, key
        // and canonical state. A present-but-stale MAC is not sufficient (N-4).
        if state.state == MigrationState::Cutover {
            let path = input.vault.join("config.yaml");
            let current = Config::load(&path)
                .ok()
                .and_then(|config| config.security.and_then(|security| security.gate))
                .is_some_and(|gate| self.seal_is_current(&input.vault, input.kind, &gate));
            if !current {
                self.seal_cutover(&input.vault, input.kind)?;
            }
        }
        // After cutover the record is authoritative; only P7/P8 repair remains.
        if matches!(
            state.state,
            MigrationState::Cutover | MigrationState::Complete | MigrationState::NeedsAttention
        ) {
            return self.finish(&effective, &mut state, prompts_at_start, &relevant);
        }

        let result = self.prepare(&effective, &mut state, &relevant, prompts_at_start);
        if let Err(error) = result {
            if error.code() != Code::FaultInjected && state.state != MigrationState::Cutover {
                self.rollback(&input.vault, &state, generation_at_start);
            }
            return Err(error);
        }
        self.finish(&effective, &mut state, prompts_at_start, &relevant)
    }

    fn prepare(
        &self,
        input: &MigrationInput,
        state: &mut StateRecord,
        legacy: &[LegacyItem],
        prompts_at_start: usize,
    ) -> HkResult<()> {
        let reader = MemoReader::new(self.legacy.as_ref());
        let (identity, identity_source) = self.choose_identity(input, state, legacy, &reader)?;
        state.identity_source = identity_source;
        state.migration_prompts = prompts_at_start + reader.prompts();
        self.save(
            &input.vault,
            state,
            if input.kind == VaultKind::Agent {
                "B2"
            } else {
                "P2"
            },
        )?;

        let presence = self.choose_passphrase(input, state, legacy, &reader, &identity)?;
        state.passphrase_presence = presence.0;
        state.passphrase_source = presence.1;
        state.migration_prompts = prompts_at_start + reader.prompts();
        self.save(
            &input.vault,
            state,
            if input.kind == VaultKind::Agent {
                "B3"
            } else {
                "P3.5"
            },
        )?;

        self.write_targets(input, state, &identity)?;
        self.save(
            &input.vault,
            state,
            if input.kind == VaultKind::Agent {
                "B4"
            } else {
                "P4"
            },
        )?;

        if !self.verify_targets(input, state, &identity, prompts_at_start, reader.prompts())? {
            // No verified protected copy: stay out of cutover and never
            // delete a legacy item (review I-4).
            state.error_codes.push("verify_skipped".to_owned());
            state.state = MigrationState::NeedsAttention;
            state.legacy_pending = legacy.iter().map(LegacyItem::name).collect();
            write_state(&input.vault, state)?;
            return Ok(());
        }
        self.save(
            &input.vault,
            state,
            if input.kind == VaultKind::Agent {
                "B5"
            } else {
                "P5"
            },
        )?;

        // State first, then the gate MAC/counter (§4.4.4 P6). A crash in
        // between is repaired by re-sealing on resume.
        state.state = MigrationState::Cutover;
        self.save(
            &input.vault,
            state,
            if input.kind == VaultKind::Agent {
                "B6"
            } else {
                "P6"
            },
        )?;
        self.seal_cutover(&input.vault, input.kind)
    }

    fn finish(
        &self,
        input: &MigrationInput,
        state: &mut StateRecord,
        prompts_at_start: usize,
        legacy: &[LegacyItem],
    ) -> HkResult<MigrationReport> {
        // P7: delete legacy one at a time, each followed by a metadata check.
        // L4/L5 are retained when presence is declined; every survivor is
        // named in legacy_pending, never deleted by pattern.
        let unverified_before = state
            .error_codes
            .iter()
            .any(|code| code == "verify_skipped");
        let deletion_reader = MemoReader::new(self.legacy.as_ref());
        if state.state != MigrationState::Complete && !unverified_before {
            for item in legacy {
                if matches!(item.id, LegacyId::L4 | LegacyId::L5)
                    && state.passphrase_presence == PassphrasePresence::Declined
                {
                    Self::push_unique(&mut state.legacy_pending, item.name());
                    continue;
                }
                let mut deleted = false;
                for attempt in 0..3 {
                    if deletion_reader.delete(item)
                        && !self
                            .present(&input.vault)
                            .unwrap_or_default()
                            .iter()
                            .any(|present| present == item)
                    {
                        deleted = true;
                        break;
                    }
                    // Three attempts with a bounded backoff (review M-9).
                    if attempt < 2 {
                        thread::sleep(Duration::from_millis(4 * (attempt as u64 + 1)));
                    }
                }
                if !deleted {
                    Self::push_unique(&mut state.legacy_pending, item.name());
                }
            }
            self.fault.after(if input.kind == VaultKind::Agent {
                "B7"
            } else {
                "P7"
            })?;
        }
        // P8: fresh enumeration on every run. Bookkeeping is never the sole
        // authority: a legacy item that reappears after `complete` forces
        // `needs_attention` even when `legacy_pending` was empty.
        let remaining: Vec<LegacyItem> = self
            .present(&input.vault)?
            .into_iter()
            .filter(|item| !state.legacy_ignored.contains(&item.name()))
            .collect();
        state.legacy_pending.clear();
        for item in &remaining {
            Self::push_unique(&mut state.legacy_pending, item.name());
        }
        state.migration_prompts =
            prompts_at_start.max(state.migration_prompts) + deletion_reader.prompts();
        let unverified = state
            .error_codes
            .iter()
            .any(|code| code == "verify_skipped");
        state.state = if remaining.is_empty() && !unverified {
            MigrationState::Complete
        } else {
            MigrationState::NeedsAttention
        };
        Self::push_unique(&mut state.error_codes, "p8_complete".to_owned());
        write_state(&input.vault, state)?;
        self.fault.after(if input.kind == VaultKind::Agent {
            "B8"
        } else {
            "P8"
        })?;
        Ok(self.report(state, prompts_at_start))
    }

    fn push_unique(list: &mut Vec<String>, name: String) {
        if !list.contains(&name) {
            list.push(name);
        }
    }

    fn choose_identity(
        &self,
        input: &MigrationInput,
        state: &mut StateRecord,
        legacy: &[LegacyItem],
        reader: &dyn LegacyReader,
    ) -> HkResult<(Zeroizing<Vec<u8>>, String)> {
        if !state.identity_source.is_empty()
            && let Some(identity) = self.cached_identity_with_presence(&input.vault, input.kind)?
        {
            return Ok((identity, state.identity_source.clone()));
        }
        let l1 = legacy.iter().find(|item| item.id == LegacyId::L1);
        let l2 = legacy.iter().find(|item| item.id == LegacyId::L2);
        let l3 = legacy.iter().find(|item| item.id == LegacyId::L3);
        let legacy_key = l3
            .and_then(|item| reader.read(item))
            .and_then(|raw| decode_legacy_wrap_key(&raw));
        let mut candidates: Vec<(Zeroizing<Vec<u8>>, String)> = Vec::new();
        // §4.4.3 precedence: L2 (with L3), then L1's cached passphrase with
        // L3, then L4, L5 and finally the user's hidden entry.
        if let (Some(l2), Some(key)) = (l2, legacy_key.as_ref())
            && let Some(raw) = reader.read(l2)
            && let Some(identity) = legacy_identity(&raw, Some(key))
            && self
                .canary
                .verify(&input.vault, &identity, self.crypto.as_ref())?
        {
            candidates.push((identity, "L2".to_owned()));
        }
        let mut known = BTreeSet::new();
        for (identity, _) in &candidates {
            known.insert(self.crypto.recipient(identity)?);
        }
        let mut passphrase_sources: Vec<(&str, Zeroizing<Vec<u8>>)> = Vec::new();
        if let (Some(l1), Some(key)) = (l1, legacy_key.as_ref())
            && let Some(raw) = reader.read(l1)
            && let Some(passphrase) = legacy_passphrase(&raw, Some(key))
        {
            passphrase_sources.push(("L1", passphrase));
        }
        for (id, source) in [(LegacyId::L4, "L4"), (LegacyId::L5, "L5")] {
            if let Some(item) = legacy.iter().find(|item| item.id == id)
                && let Some(passphrase) = reader.read(item)
            {
                passphrase_sources.push((source, passphrase));
            }
        }
        if let Some(passphrase) = input.user_passphrase.as_ref() {
            passphrase_sources.push(("user", passphrase.clone()));
        }
        for (source, passphrase) in passphrase_sources {
            if let Some(identity) =
                self.identity_from_passphrase(input, state, &passphrase, &known, source)?
            {
                candidates.push((identity, source.to_owned()));
            }
        }
        if candidates.is_empty() {
            state.legacy_conflict = legacy.iter().map(LegacyItem::name).collect();
            if state.legacy_conflict.is_empty() {
                state.legacy_conflict.push("identity.age".to_owned());
            }
            return Err(HkError::new(Code::MigrationUnsupported));
        }
        // Conflict rule: prefer the source that decrypts the live
        // `identity.age` now (review M-4). Passphrase-derived candidates have
        // already been checked against that file; L2 wins only when its
        // recipient agrees with one of them.
        let l2_recipient = candidates
            .first()
            .filter(|(_, source)| source == "L2")
            .and_then(|(identity, _)| self.crypto.recipient(identity).ok());
        let l2_agrees = l2_recipient.as_ref().is_some_and(|recipient| {
            candidates.iter().skip(1).any(|(identity, _)| {
                self.crypto.recipient(identity).ok().as_ref() == Some(recipient)
            })
        });
        let chosen = if l2_agrees {
            candidates.first().cloned()
        } else {
            candidates
                .iter()
                .find(|(_, source)| source != "L2")
                .cloned()
                .or_else(|| candidates.first().cloned())
        }
        .ok_or_else(|| HkError::new(Code::MigrationUnsupported))?;
        Ok(chosen)
    }

    fn identity_from_passphrase(
        &self,
        input: &MigrationInput,
        state: &mut StateRecord,
        passphrase: &[u8],
        known: &BTreeSet<String>,
        source: &str,
    ) -> HkResult<Option<Zeroizing<Vec<u8>>>> {
        let _ = state;
        let Ok(bytes) = fs::read(input.vault.join(crate::rotation::IDENTITY_FILE)) else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(bytes);
        // HK3 M-8: wrap the plaintext immediately on every path, including a
        // failed decrypt; a bare `Vec` here would linger on the error path.
        let identity = match self.crypto.decrypt(&bytes, passphrase) {
            Ok(plaintext) => Zeroizing::new(plaintext),
            Err(_) => return Ok(None),
        };
        if !self
            .canary
            .verify(&input.vault, &identity, self.crypto.as_ref())?
        {
            return Ok(None);
        }
        let recipient = self.crypto.recipient(&identity)?;
        if !known.is_empty() && !known.contains(&recipient) {
            state
                .legacy_conflict
                .push(format!("identity_conflict:{source}"));
        }
        Ok(Some(identity))
    }

    fn choose_passphrase(
        &self,
        input: &MigrationInput,
        state: &mut StateRecord,
        legacy: &[LegacyItem],
        reader: &dyn LegacyReader,
        identity: &[u8],
    ) -> HkResult<(PassphrasePresence, String)> {
        if !state.passphrase_source.is_empty() {
            return Ok((state.passphrase_presence, state.passphrase_source.clone()));
        }
        if input.kind == VaultKind::Agent {
            let source = if input.user_passphrase.is_some() {
                "user"
            } else {
                "absent"
            };
            state.canary = if input.user_passphrase.is_some() {
                "passed"
            } else {
                "failed"
            }
            .to_owned();
            return Ok((PassphrasePresence::Absent, source.to_owned()));
        }
        let legacy_key = legacy
            .iter()
            .find(|item| item.id == LegacyId::L3)
            .and_then(|item| reader.read(item))
            .and_then(|raw| decode_legacy_wrap_key(&raw));
        let mut candidates: Vec<(&str, Zeroizing<Vec<u8>>)> = Vec::new();
        for (id, source) in [
            (LegacyId::L4, "L4"),
            (LegacyId::L5, "L5"),
            (LegacyId::L1, "L1"),
        ] {
            if let Some(item) = legacy.iter().find(|item| item.id == id)
                && let Some(raw) = reader.read(item)
            {
                let passphrase = if id == LegacyId::L1 {
                    legacy_passphrase(&raw, legacy_key.as_ref())
                } else {
                    Some(raw)
                };
                if let Some(passphrase) = passphrase {
                    candidates.push((source, passphrase));
                }
            }
        }
        if let Some(value) = input.user_passphrase.as_ref() {
            candidates.push(("user", value.clone()));
        }
        // The hidden prompt is a fallback, never a precondition: ask only
        // when an earlier candidate has not already supplied the passphrase.
        let mut hidden_used = false;
        let mut hidden_declined = false;
        let mut sheet_declined = false;
        for (source, passphrase) in candidates {
            let passphrase = if source == "user" && input.user_passphrase.is_none() {
                if hidden_used {
                    continue;
                }
                hidden_used = true;
                let Some(typed) = self.passphrase.next() else {
                    hidden_declined = true;
                    continue;
                };
                typed
            } else {
                passphrase
            };
            if !self.passphrase_canary(&input.vault, &passphrase, identity)? {
                state.error_codes.push(format!("canary_failed:{source}"));
                continue;
            }
            let slot = if state.active_slot == Some(1) { 2 } else { 1 };
            let store = PresenceStore::new(&self.backend);
            store.write_slot(&input.vault, slot, &passphrase)?;
            // One presence prompt for the slot read-back of each candidate;
            // a refusal ends that candidate, never a retry loop (HK0 Befund 12).
            if input.kind == VaultKind::Main && !self.grant_presence() {
                let _ = store.delete_slot(&input.vault, slot);
                state.error_codes.push(format!("prompt_denied:{source}"));
                // A cancelled sheet ends P3.5 as declined; never prompt
                // again for the next candidate (review I-3).
                sheet_declined = true;
                break;
            }
            let Ok(back) = store.read_slot(&input.vault, slot, KeychainContext::granted()) else {
                let _ = store.delete_slot(&input.vault, slot);
                state.error_codes.push(format!("slot_unreadable:{source}"));
                continue;
            };
            if !ct_eq(&back, &passphrase)
                || !self.passphrase_canary(&input.vault, &back, identity)?
            {
                let _ = store.delete_slot(&input.vault, slot);
                state.error_codes.push(format!("slot_mismatch:{source}"));
                continue;
            }
            state.active_slot = Some(slot);
            state.presence_slots = 1;
            state.generation = state.generation.saturating_add(1);
            state.canary = "passed".to_owned();
            let slot_item = ItemRef::new(&input.vault, ItemClass::PassphraseSlot(slot));
            if !state.written_targets.contains(&slot_item.account) {
                state.written_targets.push(slot_item.account);
            }
            return Ok((PassphrasePresence::Migrated, source.to_owned()));
        }
        let declined = sheet_declined || hidden_declined || input.user_passphrase.is_none();
        state.canary = "skipped".to_owned();
        Ok((
            if declined {
                PassphrasePresence::Declined
            } else {
                PassphrasePresence::Absent
            },
            "none".to_owned(),
        ))
    }

    fn passphrase_canary(
        &self,
        vault: &Path,
        passphrase: &[u8],
        identity: &[u8],
    ) -> HkResult<bool> {
        let Ok(bytes) = fs::read(vault.join(crate::rotation::IDENTITY_FILE)) else {
            return Ok(false);
        };
        let bytes = Zeroizing::new(bytes);
        let Ok(decrypted) = self.crypto.decrypt(&bytes, passphrase) else {
            return Ok(false);
        };
        let decrypted = Zeroizing::new(decrypted);
        Ok(ct_eq(&decrypted, identity)
            && self.canary.verify(vault, identity, self.crypto.as_ref())?)
    }

    fn cached_identity(
        &self,
        vault: &Path,
        kind: VaultKind,
    ) -> HkResult<Option<Zeroizing<Vec<u8>>>> {
        let store = PresenceStore::new(&self.backend);
        if kind == VaultKind::Agent {
            let item = ItemRef::new(vault, ItemClass::AgentIdentityCache);
            let key = ItemRef::new(vault, ItemClass::AgentWrapKey);
            if !self.backend.exists(&item).unwrap_or(false) {
                return Ok(None);
            }
            let blob = store.read_item(&item, KeychainContext::none())?;
            return Ok(Some(store.decrypt_under(
                &key,
                &blob,
                KeychainContext::none(),
            )?));
        }
        if !store.has_identity_cache(vault)? {
            return Ok(None);
        }
        Ok(Some(
            store.cached_identity(vault, KeychainContext::granted())?,
        ))
    }

    fn write_targets(
        &self,
        input: &MigrationInput,
        state: &mut StateRecord,
        identity: &[u8],
    ) -> HkResult<()> {
        let store = PresenceStore::new(&self.backend);
        let targets = if input.kind == VaultKind::Agent {
            agent_targets()
        } else {
            main_targets()
        };
        let granted = Self::write_context(input.kind);
        // Write-ahead: name the intended targets before the first write, so a
        // real process kill in the middle of P4/B4 leaves no untracked item
        // (review I-10, T-HK14).
        for class in &targets {
            let item = ItemRef::new(&input.vault, *class);
            if *class == ItemClass::PassphraseSlot(1)
                && state.passphrase_presence != PassphrasePresence::Migrated
            {
                continue;
            }
            Self::push_unique(&mut state.written_targets, item.account);
        }
        write_state(&input.vault, state)?;
        for class in targets {
            let item = ItemRef::new(&input.vault, class);
            if class == ItemClass::PassphraseSlot(1)
                && state.passphrase_presence != PassphrasePresence::Migrated
            {
                continue;
            }
            let value = match class {
                ItemClass::WrapKey | ItemClass::AgentWrapKey => random_wrap_key()?,
                ItemClass::IdentityCache => {
                    store.encrypt_identity(&input.vault, identity, granted)?
                }
                ItemClass::AgentIdentityCache => store.encrypt_under(
                    &ItemRef::new(&input.vault, ItemClass::AgentWrapKey),
                    identity,
                    granted,
                )?,
                ItemClass::AgentSession => crate::store::random_bytes(32)?.to_vec(),
                ItemClass::GateKey | ItemClass::AgentGateKey => {
                    crate::store::random_bytes(32)?.to_vec()
                }
                ItemClass::GateCounter | ItemClass::AgentGateCounter => {
                    state.generation.to_be_bytes().to_vec()
                }
                ItemClass::PassphraseSlot(_) => continue,
                ItemClass::Probe => continue,
            };
            store.write_item(&item, &value)?;
            let read_back = store.read_item(&item, granted)?;
            if !ct_eq(&read_back, &value) {
                return Err(HkError::new(Code::Io));
            }
            Self::push_unique(&mut state.written_targets, item.account);
        }
        Ok(())
    }

    fn verify_targets(
        &self,
        input: &MigrationInput,
        state: &StateRecord,
        identity: &[u8],
        prompts_at_start: usize,
        legacy_prompts: usize,
    ) -> HkResult<bool> {
        let prompts_before = self.prompt_count();
        // Declined presence ends P3.5: do not ask another sheet here. The
        // copy stays unverified, so no cutover and no legacy deletion.
        if input.kind == VaultKind::Main
            && state.passphrase_presence == PassphrasePresence::Declined
        {
            return Ok(false);
        }
        // Every other P5 asks exactly once (review I-4). A refusal is a hard
        // failure: no cutover and no deletion from an unverified copy.
        if input.kind == VaultKind::Main && !self.grant_presence() {
            return Err(HkError::new(Code::InteractionNotAllowed));
        }
        let verified = self.cached_identity(&input.vault, input.kind)?;
        let Some(verified) = verified else {
            return Err(HkError::new(Code::Io));
        };
        if !ct_eq(&verified, identity)
            || !self
                .canary
                .verify(&input.vault, &verified, self.crypto.as_ref())?
        {
            return Err(HkError::new(Code::Io));
        }
        let extra = self.prompt_count().saturating_sub(prompts_before);
        if input.kind == VaultKind::Agent && extra > 0 {
            return Err(HkError::new(Code::UnexpectedPrompt));
        }
        let _ = (prompts_at_start, legacy_prompts);
        Ok(true)
    }

    fn prompt_count(&self) -> usize {
        self.prompt_grants.load(Ordering::Relaxed)
    }

    /// `hardening migrate --passphrase-presence`: re-runs P3.5 and P7/P8 on
    /// an already-cutover vault. This is the repair path out of
    /// `needs_attention`; it never rewrites DP targets or identity files.
    pub fn repair_presence(&self, input: &MigrationInput) -> HkResult<MigrationReport> {
        let _guard = self.lock(&input.vault)?;
        self.recheck_rotation(&input.vault)?;
        self.sessions.end_open_sessions(&input.vault);
        let mut state = read_state(&input.vault)?
            .ok_or_else(|| HkError::new(Code::HardeningMigrationRequired))?;
        Self::ensure_kind_matches(state.vault_kind, input.kind)?;
        // M-G: a crash between the P6 state write and the gate MAC leaves a
        // cutover record without a verifiable seal. Re-seal before any repair
        // proceeds; DP remains authoritative.
        if state.state == MigrationState::Cutover {
            let current = Config::load(input.vault.join("config.yaml"))
                .ok()
                .and_then(|config| config.security.and_then(|security| security.gate))
                .is_some_and(|gate| self.seal_is_current(&input.vault, input.kind, &gate));
            if !current {
                self.seal_cutover(&input.vault, input.kind)?;
            }
        }
        if !matches!(
            state.state,
            MigrationState::Cutover | MigrationState::Complete | MigrationState::NeedsAttention
        ) {
            return Err(HkError::new(Code::HardeningMigrationRequired));
        }
        state.vault_kind = input.kind;
        state.passphrase_source.clear();
        state
            .error_codes
            .retain(|code| !code.starts_with("canary_failed"));
        state.error_codes.retain(|code| code != "verify_skipped");
        // After cutover no legacy *reader* is reachable (T-HK7): the repair
        // re-runs P3.5 from the hidden typed passphrase only. P7 may still
        // delete the already-pending items by name, using metadata only.
        let pending = state.legacy_pending.clone();
        let legacy: Vec<LegacyItem> = self
            .present(&input.vault)?
            .into_iter()
            .filter(|item| pending.contains(&item.name()))
            .collect();
        let reader = MemoReader::new(self.legacy.as_ref());
        let identity = self
            .cached_identity(&input.vault, input.kind)?
            .ok_or_else(|| HkError::new(Code::Locked))?;
        let presence = self.choose_passphrase(input, &mut state, &[], &reader, &identity)?;
        state.passphrase_presence = presence.0;
        state.passphrase_source = presence.1;
        state.migration_prompts += reader.prompts();
        write_state(&input.vault, &state)?;
        if !self.verify_targets(
            input,
            &state,
            &identity,
            state.migration_prompts,
            reader.prompts(),
        )? {
            state.error_codes.push("verify_skipped".to_owned());
        }
        write_state(&input.vault, &state)?;
        let prompts = state.migration_prompts;
        self.finish(input, &mut state, prompts, &legacy)
    }

    /// `hardening verify-presence [--recover]`; value-free, no passphrase
    /// leaves this process. `--recover` runs HK2's digest-driven recovery.
    pub fn verify_presence(
        &self,
        vault: &Path,
        kind: VaultKind,
        recover: bool,
    ) -> HkResult<String> {
        if recover {
            match crate::rotation::startup(vault, &self.backend)? {
                crate::rotation::RecoveryOutcome::Incomplete { .. } => {
                    // C11: `--recover` is the typed-passphrase recovery path;
                    // it must not report `rotation_incomplete` when a source
                    // is available.
                    self.repair_presence(&MigrationInput {
                        vault: vault.to_path_buf(),
                        kind,
                        helper_registered: false,
                        user_passphrase: None,
                    })?;
                }
                crate::rotation::RecoveryOutcome::InProgress => {
                    return Err(HkError::new(Code::RotationInProgress));
                }
                _ => {}
            }
        }
        let _guard = self.lock(vault)?;
        self.recheck_rotation(vault)?;
        let state =
            read_state(vault)?.ok_or_else(|| HkError::new(Code::HardeningMigrationRequired))?;
        let identity = self
            .cached_identity(vault, kind)?
            .ok_or_else(|| HkError::new(Code::Locked))?;
        if !self.canary.verify(vault, &identity, self.crypto.as_ref())? {
            return Err(HkError::new(Code::MigrationUnsupported));
        }
        Ok(format!(
            "generation={} source={}",
            state.generation, state.canary
        ))
    }

    /// `hardening forget-passphrase`: both slots after one `auth_change`
    /// approval. Never deletes a legacy item or the identity cache.
    pub fn forget_passphrase(&self, vault: &Path) -> HkResult<()> {
        let _guard = self.lock(vault)?;
        self.recheck_rotation(vault)?;
        let mut state = read_state(vault)?.unwrap_or_default();
        if !self.approval.approve("auth_change", "passphrase-presence") {
            return Err(HkError::new(Code::ApprovalDenied));
        }
        let store = PresenceStore::new(&self.backend);
        store.delete_slot(vault, 1)?;
        store.delete_slot(vault, 2)?;
        state.passphrase_presence = PassphrasePresence::Absent;
        state.presence_slots = 0;
        state.active_slot = None;
        state.canary = "skipped".to_owned();
        write_state(vault, &state)
    }

    /// `hardening purge-legacy --item <name> --confirm`: exactly one named
    /// item after one `hardening_purge` approval.
    pub fn purge_legacy(&self, vault: &Path, name: &str) -> HkResult<()> {
        let _guard = self.lock(vault)?;
        self.recheck_rotation(vault)?;
        // Purge is a repair path after cutover, never a way to strip a
        // never-migrated vault (review C-3, §4.4.6).
        let mut state =
            read_state(vault)?.ok_or_else(|| HkError::new(Code::HardeningMigrationRequired))?;
        if !matches!(
            state.state,
            MigrationState::Cutover | MigrationState::NeedsAttention | MigrationState::Complete
        ) {
            return Err(HkError::new(Code::HardeningMigrationRequired));
        }
        let item = self
            .present(vault)?
            .into_iter()
            .find(|item| item.name() == name)
            .ok_or_else(|| HkError::new(Code::MigrationUnsupported))?;
        if !self.approval.approve("hardening_purge", &item.name()) {
            return Err(HkError::new(Code::ApprovalDenied));
        }
        if !self.legacy.delete(&item) {
            return Err(HkError::new(Code::Io));
        }
        // Shared P8 conditions: fresh enumeration and the verify gate decide
        // the terminal state; no direct `Complete` write here.
        let remaining: Vec<String> = self
            .present(vault)?
            .into_iter()
            .filter(|present| !state.legacy_ignored.contains(&present.name()))
            .map(|item| item.name())
            .collect();
        state.legacy_pending = remaining.clone();
        let unverified = state
            .error_codes
            .iter()
            .any(|code| code == "verify_skipped");
        state.state = if remaining.is_empty() && !unverified {
            MigrationState::Complete
        } else {
            MigrationState::NeedsAttention
        };
        write_state(vault, &state)
    }
}

fn random_wrap_key() -> HkResult<Vec<u8>> {
    Ok(crate::store::random_bytes(crate::store::WRAP_KEY_LEN)?.to_vec())
}

/// Constant-time equality over two byte strings (length is public metadata).
fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    let length = left.len().max(right.len());
    let mut difference = (left.len() ^ right.len()) as u64;
    for index in 0..length {
        difference |= u64::from(
            left.get(index).copied().unwrap_or(0) ^ right.get(index).copied().unwrap_or(0),
        );
    }
    subtle::ConstantTimeEq::ct_eq(&difference, &0_u64).into()
}

/// Decodes the shipped legacy L3 record: standard base64 text of 32 key
/// bytes (`symvault-core::session::load_wrap_key`, review C-2).
fn decode_legacy_wrap_key(raw: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let decoded = Zeroizing::new(b64_decode(raw)?);
    if decoded.len() != 32 {
        return None;
    }
    Some(decoded)
}

/// Canonical standard base64 decoder for the fields written by the shipping
/// session manager (M-H). `base64::STANDARD` rejects non-canonical padding
/// bits and trailing bytes after `=`, both accepted by the old hand-rolled
/// decoder. `Zeroizing` wrappers at the call sites wipe the decoded bytes.
fn b64_decode(input: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(input).ok()
}

/// Decrypts a base64 `{encrypted_*, nonce}` field under the legacy wrap key.
/// The shipping `StoredSession`/`StoredIdentity` use AES-GCM with no AAD.
fn decrypt_legacy_field(key: &[u8], encrypted: &str, nonce: &str) -> Option<Zeroizing<Vec<u8>>> {
    let encrypted = Zeroizing::new(b64_decode(encrypted.as_bytes())?);
    let nonce_bytes = Zeroizing::new(b64_decode(nonce.as_bytes())?);
    let key = aes_gcm::Key::<Aes256Gcm>::try_from(key).ok()?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice()).ok()?;
    let mut plaintext = Aes256Gcm::new(&key)
        .decrypt(&nonce, encrypted.as_slice())
        .ok()?;
    crate::store::lock_memory(&mut plaintext);
    Some(Zeroizing::new(plaintext))
}

/// Reads a legacy `StoredSession` (L1) and returns its passphrase. Both the
/// encrypted form and the older plaintext `passphrase` form are accepted,
/// exactly as `session.rs` writes/reads them.
fn legacy_passphrase(raw: &[u8], key: Option<&Zeroizing<Vec<u8>>>) -> Option<Zeroizing<Vec<u8>>> {
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    if let Some(plain) = value.get("passphrase").and_then(serde_json::Value::as_str)
        && !plain.is_empty()
    {
        return Some(Zeroizing::new(plain.as_bytes().to_vec()));
    }
    let encrypted = value.get("encrypted_passphrase")?.as_str()?;
    let nonce = value.get("nonce")?.as_str()?;
    decrypt_legacy_field(key?.as_slice(), encrypted, nonce)
}

/// Reads a legacy `StoredIdentity` (L2) and returns the age identity string.
fn legacy_identity(raw: &[u8], key: Option<&Zeroizing<Vec<u8>>>) -> Option<Zeroizing<Vec<u8>>> {
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let encrypted = value.get("encrypted_identity")?.as_str()?;
    let nonce = value.get("nonce")?.as_str()?;
    decrypt_legacy_field(key?.as_slice(), encrypted, nonce)
}

/// Stable service constant for legacy item addresses.
pub const LEGACY_SERVICE: &str = SERVICE;

#[cfg(test)]
mod hk2b_rollback_tests {
    use super::*;

    fn seeded() -> (tempfile::TempDir, FakeKeychain, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().to_path_buf();
        let backend = FakeKeychain::new();
        for slot in [1, 2] {
            backend
                .write(
                    &ItemRef::new(&vault, ItemClass::PassphraseSlot(slot)),
                    format!("slot-{slot}").as_bytes(),
                )
                .expect("seed slot");
        }
        (dir, backend, vault)
    }

    #[test]
    fn base64_decoding_is_canonical_and_rejects_non_canonical_padding_bits() {
        assert_eq!(b64_decode(b"YQ==").as_deref(), Some(&b"a"[..]));
        // `YR==` has non-zero trailing padding bits; Go's encoder never emits
        // it and the canonical decoder must refuse it (M-H).
        assert_eq!(b64_decode(b"YR=="), None);
        assert_eq!(b64_decode(b"YQ==\n"), None);
    }

    #[test]
    fn rollback_deletes_exactly_the_named_spare_slot_two_and_keeps_slot_one() {
        let (_dir, backend, vault) = seeded();
        let spare = ItemRef::new(&vault, ItemClass::PassphraseSlot(2));
        let active = ItemRef::new(&vault, ItemClass::PassphraseSlot(1));
        let state = StateRecord {
            written_targets: vec![spare.account.clone()],
            active_slot: Some(1),
            presence_slots: 2,
            passphrase_presence: PassphrasePresence::Migrated,
            ..StateRecord::default()
        };
        MigrationEngine::new(backend.clone()).rollback(&vault, &state, state.generation);
        assert!(
            !backend.exists(&spare).expect("slot metadata"),
            "the journal-named spare slot must be deleted"
        );
        assert_eq!(
            backend
                .read(&active, KeychainContext::granted())
                .expect("the active slot survives")
                .as_slice(),
            b"slot-1"
        );
    }

    #[test]
    fn rollback_deletes_exactly_the_named_spare_slot_one_and_keeps_slot_two() {
        let (_dir, backend, vault) = seeded();
        let spare = ItemRef::new(&vault, ItemClass::PassphraseSlot(1));
        let active = ItemRef::new(&vault, ItemClass::PassphraseSlot(2));
        let state = StateRecord {
            written_targets: vec![spare.account.clone()],
            active_slot: Some(2),
            presence_slots: 2,
            passphrase_presence: PassphrasePresence::Migrated,
            ..StateRecord::default()
        };
        MigrationEngine::new(backend.clone()).rollback(&vault, &state, state.generation);
        assert!(!backend.exists(&spare).expect("slot metadata"));
        assert_eq!(
            backend
                .read(&active, KeychainContext::granted())
                .expect("the active slot survives")
                .as_slice(),
            b"slot-2"
        );
    }

    #[test]
    fn rollback_never_decrements_a_generation_the_run_did_not_bump() {
        let (_dir, backend, vault) = seeded();
        let state = StateRecord {
            generation: 7,
            ..StateRecord::default()
        };
        MigrationEngine::new(backend).rollback(&vault, &state, 7);
        assert_eq!(
            read_state(&vault)
                .expect("state")
                .expect("record")
                .generation,
            7
        );
    }

    #[test]
    fn rollback_decrements_a_generation_bumped_by_the_run_exactly_once() {
        let (_dir, backend, vault) = seeded();
        let state = StateRecord {
            generation: 8,
            ..StateRecord::default()
        };
        MigrationEngine::new(backend).rollback(&vault, &state, 7);
        assert_eq!(
            read_state(&vault)
                .expect("state")
                .expect("record")
                .generation,
            7
        );
    }
}
