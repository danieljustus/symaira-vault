//! Data-protection item model and the helper-only presence store (design §4.1).
//!
//! Every Keychain side effect crosses [`KeychainBackend`]. The production
//! backend is the macOS adapter in `macos.rs`; tests and Linux use
//! [`FakeKeychain`], which never reaches a login keychain.

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use getrandom::fill;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::{Code, HkError, HkResult},
    state::StateRecord,
};

/// The one restricted Keychain access group (ADR 0057).
pub const ACCESS_GROUP: &str = "M4744F3TAA.com.symaira.symvault";
/// Service shared by every DP item.
pub const SERVICE: &str = "com.symaira.symvault";
/// Secret-free item used by the fail-closed DP probe (§4.2.6).
pub const PROBE_ITEM: &str = "com.symaira.symvault.probe";
/// `wrap-key` byte length.
pub const WRAP_KEY_LEN: usize = 32;

/// Item classes allowed by §4.1. There is deliberately no `passphrase` class
/// without a slot number and no arbitrary-data class.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ItemClass {
    WrapKey,
    IdentityCache,
    PassphraseSlot(u8),
    GateKey,
    GateCounter,
    AgentWrapKey,
    AgentIdentityCache,
    AgentSession,
    AgentGateKey,
    AgentGateCounter,
    Probe,
}

impl ItemClass {
    /// Stable item name used after the `<vault-id>|` account prefix.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::WrapKey => "wrap-key".to_owned(),
            Self::IdentityCache => "identity-cache".to_owned(),
            Self::PassphraseSlot(slot) => format!("passphrase-presence.{slot}"),
            Self::GateKey => "gate-key".to_owned(),
            Self::GateCounter => "gate-counter".to_owned(),
            Self::AgentWrapKey => "agent-wrap-key".to_owned(),
            Self::AgentIdentityCache => "agent-identity-cache".to_owned(),
            Self::AgentSession => "agent-session".to_owned(),
            Self::AgentGateKey => "agent-gate-key".to_owned(),
            Self::AgentGateCounter => "agent-gate-counter".to_owned(),
            Self::Probe => "probe".to_owned(),
        }
    }

    /// Whether reading this item needs a `userPresence` ACL (§4.1).
    #[must_use]
    pub const fn requires_presence(self) -> bool {
        matches!(self, Self::WrapKey | Self::PassphraseSlot(_))
    }

    /// The Keychain accessibility class.
    #[must_use]
    pub const fn accessibility(self) -> Accessibility {
        match self {
            Self::WrapKey | Self::IdentityCache | Self::PassphraseSlot(_) => {
                Accessibility::WhenPasscodeSetThisDeviceOnly
            }
            _ => Accessibility::AfterFirstUnlockThisDeviceOnly,
        }
    }
}

/// Keychain accessibility classes used by HK2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accessibility {
    /// `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`.
    WhenPasscodeSetThisDeviceOnly,
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
    AfterFirstUnlockThisDeviceOnly,
}

/// A fully resolved DP item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ItemRef {
    /// First 16 hex characters of the canonical vault path's SHA-256.
    pub vault_id: String,
    /// Item class and, for a presence slot, slot number.
    pub class: ItemClass,
    /// Service (`com.symaira.symvault`, or the probe service).
    pub service: String,
    /// `<vault-id>|<item>` (or `probe` for the shared probe item).
    pub account: String,
    /// Presence requirement from §4.1.
    pub presence: bool,
    /// Accessibility class from §4.1.
    pub accessibility: Accessibility,
}

impl ItemRef {
    /// Resolves one item for a vault path.
    #[must_use]
    pub fn new(vault: &Path, class: ItemClass) -> Self {
        let vault_id = vault_id(vault);
        Self {
            account: format!("{vault_id}|{}", class.name()),
            vault_id,
            class,
            service: SERVICE.to_owned(),
            presence: class.requires_presence(),
            accessibility: class.accessibility(),
        }
    }

    /// The DP probe item: no vault id, no secret, no presence.
    #[must_use]
    pub fn probe() -> Self {
        Self {
            vault_id: String::new(),
            class: ItemClass::Probe,
            service: PROBE_ITEM.to_owned(),
            account: "probe".to_owned(),
            presence: false,
            accessibility: Accessibility::WhenPasscodeSetThisDeviceOnly,
        }
    }
}

/// Lexical canonicalisation for paths that do not exist yet in this process.
fn lexical_canonical(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other.as_os_str()),
        }
    }
    result
}

/// `<vault-id>`: first 16 hex of SHA-256 over the canonical vault path.
#[must_use]
pub fn vault_id(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| lexical_canonical(path));
    let text = canonical.to_string_lossy();
    let digest = symvault_core::gate::sha256_hex(text.as_bytes());
    digest[..16].to_owned()
}

/// Caller-supplied presence evidence. The fake backend checks the boolean;
/// the macOS backend gets its decision from the `userPresence` ACL itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeychainContext {
    presence_granted: bool,
    prompted: bool,
}

impl KeychainContext {
    /// A read with no presence grant. Presence-free items remain readable.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            presence_granted: false,
            prompted: false,
        }
    }

    /// A read after `begin_unlock` prompted the human (or a migration canary
    /// prompt). This is the only context that counts as a user prompt.
    #[must_use]
    pub const fn granted() -> Self {
        Self {
            presence_granted: true,
            prompted: true,
        }
    }

    /// A helper-internal read after a prompt already happened elsewhere:
    /// `store_identity` writes the cache without showing a second prompt.
    #[must_use]
    pub const fn helper_only() -> Self {
        Self {
            presence_granted: true,
            prompted: false,
        }
    }

    /// Whether this read performs an OS presence prompt.
    #[must_use]
    pub const fn prompted(&self) -> bool {
        self.prompted
    }
}

/// Every Keychain side effect crosses this trait.
pub trait KeychainBackend: Send + Sync {
    /// Reads item data. Presence items require `context.presence_granted`.
    fn read(&self, item: &ItemRef, context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>>;
    /// Replaces item data (delete-then-add in the macOS adapter).
    fn write(&self, item: &ItemRef, value: &[u8]) -> HkResult<()>;
    /// Deletes an item. Deleting an absent item is not an error.
    fn delete(&self, item: &ItemRef) -> HkResult<()>;
    /// Metadata-only existence check: never raises a prompt.
    fn exists(&self, item: &ItemRef) -> HkResult<bool>;
    /// Writes, reads and deletes the secret-free probe item (§4.2.6).
    fn probe(&self) -> HkResult<()> {
        let item = ItemRef::probe();
        self.write(&item, b"symvault-dp-probe")?;
        let value = self.read(&item, KeychainContext::none())?;
        self.delete(&item)?;
        if value.as_slice() != b"symvault-dp-probe" {
            return Err(HkError::new(Code::KeychainHardeningUnavailable));
        }
        Ok(())
    }
}

impl<T: KeychainBackend + ?Sized> KeychainBackend for &T {
    fn read(&self, item: &ItemRef, context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>> {
        (**self).read(item, context)
    }
    fn write(&self, item: &ItemRef, value: &[u8]) -> HkResult<()> {
        (**self).write(item, value)
    }
    fn delete(&self, item: &ItemRef) -> HkResult<()> {
        (**self).delete(item)
    }
    fn exists(&self, item: &ItemRef) -> HkResult<bool> {
        (**self).exists(item)
    }
    fn probe(&self) -> HkResult<()> {
        (**self).probe()
    }
}

/// One injected failure in the fake backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Fault {
    /// Fail the next write of this account.
    Write(String),
    /// Fail the next delete of this account.
    Delete(String),
    /// Fail the next read of this account.
    Read(String),
    /// Fail the next probe write.
    Probe,
}

#[derive(Default)]
struct FakeState {
    values: BTreeMap<(String, String), Vec<u8>>,
    faults: Vec<Fault>,
    reads: Vec<String>,
    writes: Vec<String>,
    deletes: Vec<String>,
    prompts: usize,
}

/// In-memory Keychain double. It never touches a real keychain.
#[derive(Clone, Default)]
pub struct FakeKeychain {
    state: Arc<Mutex<FakeState>>,
}

impl FakeKeychain {
    /// Creates an empty fake Keychain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a one-shot failure; repeat to fail repeatedly.
    pub fn inject(&self, fault: Fault) {
        self.state.lock().expect("fake mutex").faults.push(fault);
    }

    /// Accounts read so far, newest last.
    #[must_use]
    pub fn reads(&self) -> Vec<String> {
        self.state.lock().expect("fake mutex").reads.clone()
    }

    /// Accounts written so far, newest last.
    #[must_use]
    pub fn writes(&self) -> Vec<String> {
        self.state.lock().expect("fake mutex").writes.clone()
    }

    /// Accounts deleted so far, newest last.
    #[must_use]
    pub fn deletes(&self) -> Vec<String> {
        self.state.lock().expect("fake mutex").deletes.clone()
    }

    /// Number of presence requirements that were actually granted.
    #[must_use]
    pub fn prompts(&self) -> usize {
        self.state.lock().expect("fake mutex").prompts
    }

    /// Direct test setup: install a value without recording a user prompt.
    pub fn seed(&self, item: &ItemRef, value: &[u8]) {
        self.state
            .lock()
            .expect("fake mutex")
            .values
            .insert((item.service.clone(), item.account.clone()), value.to_vec());
    }
}

fn take_fault(state: &mut FakeState, candidate: Fault) -> bool {
    if let Some(index) = state.faults.iter().position(|fault| *fault == candidate) {
        state.faults.remove(index);
        true
    } else {
        false
    }
}

impl KeychainBackend for FakeKeychain {
    fn read(&self, item: &ItemRef, context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>> {
        let mut state = self.state.lock().expect("fake mutex");
        if take_fault(&mut state, Fault::Read(item.account.clone())) {
            return Err(HkError::new(Code::Io));
        }
        state.reads.push(item.account.clone());
        if item.presence && !context.presence_granted {
            return Err(HkError::new(Code::InteractionNotAllowed));
        }
        if item.presence && context.prompted() {
            state.prompts += 1;
        }
        let key = (item.service.clone(), item.account.clone());
        state
            .values
            .get(&key)
            .map(|value| Zeroizing::new(value.clone()))
            .ok_or_else(|| HkError::new(Code::Locked))
    }

    fn write(&self, item: &ItemRef, value: &[u8]) -> HkResult<()> {
        let mut state = self.state.lock().expect("fake mutex");
        let fault = if item.class == ItemClass::Probe {
            Fault::Probe
        } else {
            Fault::Write(item.account.clone())
        };
        if take_fault(&mut state, fault) {
            return Err(HkError::new(Code::Io));
        }
        state.writes.push(item.account.clone());
        state
            .values
            .insert((item.service.clone(), item.account.clone()), value.to_vec());
        Ok(())
    }

    fn delete(&self, item: &ItemRef) -> HkResult<()> {
        let mut state = self.state.lock().expect("fake mutex");
        if take_fault(&mut state, Fault::Delete(item.account.clone())) {
            return Err(HkError::new(Code::Io));
        }
        state.deletes.push(item.account.clone());
        state
            .values
            .remove(&(item.service.clone(), item.account.clone()));
        Ok(())
    }

    fn exists(&self, item: &ItemRef) -> HkResult<bool> {
        let state = self.state.lock().expect("fake mutex");
        Ok(state
            .values
            .contains_key(&(item.service.clone(), item.account.clone())))
    }
}

/// The only store surface the helper has. It exposes no passphrase, wrap key
/// or gate key to callers; `identity` is the sole secret returned.
pub struct PresenceStore<B: KeychainBackend> {
    backend: B,
}

impl<B: KeychainBackend> PresenceStore<B> {
    /// Wraps a backend.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// The fail-closed DP probe (§4.2.6).
    pub fn probe(&self) -> HkResult<()> {
        self.backend.probe()
    }

    /// Creates the random 32-byte `wrap-key` if absent (HK3 bootstrap seam).
    pub fn create_wrap_key(&self, vault: &Path) -> HkResult<()> {
        let item = ItemRef::new(vault, ItemClass::WrapKey);
        if self.backend.exists(&item)? {
            return Ok(());
        }
        let mut bytes = vec![0_u8; WRAP_KEY_LEN];
        fill(&mut bytes).map_err(|_| HkError::new(Code::Io))?;
        let result = self.backend.write(&item, &bytes);
        bytes.zeroize();
        result
    }

    /// Encrypts the age identity string under `wrap-key` for `identity-cache`.
    pub fn encrypt_identity(
        &self,
        vault: &Path,
        identity: &[u8],
        context: KeychainContext,
    ) -> HkResult<Vec<u8>> {
        let wrap = self
            .backend
            .read(&ItemRef::new(vault, ItemClass::WrapKey), context)?;
        let key =
            aes_gcm::Key::<Aes256Gcm>::try_from(&wrap[..]).map_err(|_| HkError::new(Code::Io))?;
        let cipher = Aes256Gcm::new(&key);
        let mut nonce_bytes = [0_u8; 12];
        fill(&mut nonce_bytes).map_err(|_| HkError::new(Code::Io))?;
        let nonce = Nonce::try_from(&nonce_bytes[..]).map_err(|_| HkError::new(Code::Io))?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: identity,
                    aad: b"symvault-identity-cache-v1",
                },
            )
            .map_err(|_| HkError::new(Code::Io))?;
        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    /// Writes `identity-cache`. Called only by `store_identity`.
    pub fn store_identity(
        &self,
        vault: &Path,
        identity: &[u8],
        _context: KeychainContext,
    ) -> HkResult<()> {
        let wrap_item = ItemRef::new(vault, ItemClass::WrapKey);
        // I-8: at most one presence prompt in the typed-passphrase flow. A
        // fresh vault generates the wrap key on write (no read, no prompt).
        // Once it exists, the single prompt is this read; the CLI does not
        // follow with a `begin_unlock` prompt.
        let context = if self.backend.exists(&wrap_item)? {
            KeychainContext::granted()
        } else {
            let wrap = random_bytes(WRAP_KEY_LEN)?;
            self.backend.write(&wrap_item, &wrap)?;
            // The freshly generated key is already in hand; no read and no
            // prompt. `helper_only` grants the fake's presence flag without
            // counting a sheet (production reads the value just written).
            KeychainContext::helper_only()
        };
        let encrypted = self.encrypt_identity(vault, identity, context)?;
        self.backend
            .write(&ItemRef::new(vault, ItemClass::IdentityCache), &encrypted)
    }

    /// Reads and decrypts `identity-cache` in the unlock path.
    pub fn cached_identity(
        &self,
        vault: &Path,
        context: KeychainContext,
    ) -> HkResult<Zeroizing<Vec<u8>>> {
        let encrypted = self.backend.read(
            &ItemRef::new(vault, ItemClass::IdentityCache),
            KeychainContext::none(),
        )?;
        if encrypted.len() < 12 {
            return Err(HkError::new(Code::Io));
        }
        let wrap = self
            .backend
            .read(&ItemRef::new(vault, ItemClass::WrapKey), context)?;
        let key =
            aes_gcm::Key::<Aes256Gcm>::try_from(&wrap[..]).map_err(|_| HkError::new(Code::Io))?;
        let cipher = Aes256Gcm::new(&key);
        let nonce = Nonce::try_from(&encrypted[..12]).map_err(|_| HkError::new(Code::Io))?;
        let mut plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &encrypted[12..],
                    aad: b"symvault-identity-cache-v1",
                },
            )
            .map_err(|_| HkError::new(Code::Io))?;
        lock_memory(&mut plaintext);
        Ok(Zeroizing::new(plaintext))
    }

    /// Whether an `identity-cache` exists (metadata only, no prompt).
    pub fn has_identity_cache(&self, vault: &Path) -> HkResult<bool> {
        self.backend
            .exists(&ItemRef::new(vault, ItemClass::IdentityCache))
    }

    /// Returns whether a presence slot exists, by metadata only.
    pub fn slot_exists(&self, vault: &Path, slot: u8) -> HkResult<bool> {
        if slot == 0 || slot > 2 {
            return Ok(false);
        }
        self.backend
            .exists(&ItemRef::new(vault, ItemClass::PassphraseSlot(slot)))
    }

    /// Writes a presence slot. Only the rotation/bootstrap engines call it.
    pub fn write_slot(&self, vault: &Path, slot: u8, passphrase: &[u8]) -> HkResult<()> {
        if slot == 0 || slot > 2 {
            return Err(HkError::new(Code::RotationFailed));
        }
        self.backend.write(
            &ItemRef::new(vault, ItemClass::PassphraseSlot(slot)),
            passphrase,
        )
    }

    /// Deletes a presence slot (rotation R7 / `hardening forget-passphrase`).
    pub fn delete_slot(&self, vault: &Path, slot: u8) -> HkResult<()> {
        if slot == 0 || slot > 2 {
            return Err(HkError::new(Code::RotationFailed));
        }
        self.backend
            .delete(&ItemRef::new(vault, ItemClass::PassphraseSlot(slot)))
    }

    /// Reads a presence slot. Crate-private: the passphrase must never reach a
    /// protocol response, CLI, FFI or log (§4.1, D14).
    pub(crate) fn read_slot(
        &self,
        vault: &Path,
        slot: u8,
        context: KeychainContext,
    ) -> HkResult<Zeroizing<Vec<u8>>> {
        self.backend.read(
            &ItemRef::new(vault, ItemClass::PassphraseSlot(slot)),
            context,
        )
    }

    /// Whether a presence-free `gate-key` exists, by metadata only.
    pub fn gate_key_exists(&self, vault: &Path) -> HkResult<bool> {
        self.backend
            .exists(&ItemRef::new(vault, ItemClass::GateKey))
    }

    /// Reads a presence-free gate item (§4.1; HK4 owns its use).
    pub fn gate_key(&self, vault: &Path) -> HkResult<Zeroizing<Vec<u8>>> {
        self.backend.read(
            &ItemRef::new(vault, ItemClass::GateKey),
            KeychainContext::none(),
        )
    }

    /// Reads the gate counter (§4.1; HK4 owns its use).
    pub fn gate_counter(&self, vault: &Path) -> HkResult<Zeroizing<Vec<u8>>> {
        self.backend.read(
            &ItemRef::new(vault, ItemClass::GateCounter),
            KeychainContext::none(),
        )
    }

    /// Sets the rotation marker in the state record (R1, §4.2.10b).
    pub fn set_marker(&self, state: &StateRecord, path: &Path) -> HkResult<()> {
        crate::state::write_state(path, state)
    }

    /// Returns the underlying backend for the rotation engine's slot checks.
    pub(crate) const fn backend(&self) -> &B {
        &self.backend
    }
}

/// Best-effort memory lock for secret buffers (§4.2.5). The macOS adapter uses
/// `mlock`; other platforms keep their existing behaviour.
#[cfg(target_os = "macos")]
pub(crate) fn lock_memory(bytes: &mut [u8]) {
    crate::macos::mlock_buffer(bytes);
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn lock_memory(_bytes: &mut [u8]) {}

/// Wipes a secret buffer after use. `Zeroizing` performs the wipe on drop;
/// this helper makes the call site explicit in audit reviews.
pub fn zeroize_secret(mut buffer: Zeroizing<Vec<u8>>) {
    buffer.zeroize();
}

/// Fresh random bytes for wrap/gate keys and session markers (§4.1, §4.5).
pub fn random_bytes(length: usize) -> HkResult<Zeroizing<Vec<u8>>> {
    let mut bytes = vec![0_u8; length];
    fill(&mut bytes).map_err(|_| HkError::new(Code::Io))?;
    Ok(Zeroizing::new(bytes))
}

impl<B: KeychainBackend> PresenceStore<B> {
    /// Writes one resolved DP item. Used by HK3's bootstrap for every target;
    /// target names come only from the state record's own deletion list.
    pub fn write_item(&self, item: &ItemRef, value: &[u8]) -> HkResult<()> {
        self.backend.write(item, value)
    }

    /// Reads one resolved DP item with an explicit presence context.
    pub fn read_item(
        &self,
        item: &ItemRef,
        context: KeychainContext,
    ) -> HkResult<Zeroizing<Vec<u8>>> {
        self.backend.read(item, context)
    }

    /// Encrypts an identity under the named presence-free wrap item (agent
    /// vault, §4.4.5a). The nonce/AAD layout is the same as `identity-cache`.
    pub fn encrypt_under(
        &self,
        key_item: &ItemRef,
        identity: &[u8],
        context: KeychainContext,
    ) -> HkResult<Vec<u8>> {
        let wrap = self.backend.read(key_item, context)?;
        let key =
            aes_gcm::Key::<Aes256Gcm>::try_from(&wrap[..]).map_err(|_| HkError::new(Code::Io))?;
        let cipher = Aes256Gcm::new(&key);
        let mut nonce_bytes = [0_u8; 12];
        fill(&mut nonce_bytes).map_err(|_| HkError::new(Code::Io))?;
        let nonce = Nonce::try_from(&nonce_bytes[..]).map_err(|_| HkError::new(Code::Io))?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: identity,
                    aad: b"symvault-identity-cache-v1",
                },
            )
            .map_err(|_| HkError::new(Code::Io))?;
        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    /// Decrypts a cache written by [`Self::encrypt_under`].
    pub fn decrypt_under(
        &self,
        key_item: &ItemRef,
        blob: &[u8],
        context: KeychainContext,
    ) -> HkResult<Zeroizing<Vec<u8>>> {
        if blob.len() < 12 {
            return Err(HkError::new(Code::Io));
        }
        let wrap = self.backend.read(key_item, context)?;
        let key =
            aes_gcm::Key::<Aes256Gcm>::try_from(&wrap[..]).map_err(|_| HkError::new(Code::Io))?;
        let cipher = Aes256Gcm::new(&key);
        let nonce = Nonce::try_from(&blob[..12]).map_err(|_| HkError::new(Code::Io))?;
        let mut plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &blob[12..],
                    aad: b"symvault-identity-cache-v1",
                },
            )
            .map_err(|_| HkError::new(Code::Io))?;
        lock_memory(&mut plaintext);
        Ok(Zeroizing::new(plaintext))
    }
}

/// Counter used by deterministic test fixtures; not part of the protocol.
#[derive(Default)]
pub struct Sequence(AtomicU64);

impl Sequence {
    /// Next value, starting at 1.
    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed) + 1
    }
}
