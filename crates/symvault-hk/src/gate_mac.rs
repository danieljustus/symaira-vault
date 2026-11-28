//! Real gate-state MAC handler for the helper (design §4.2.3, §4.3, slice HK4).
//!
//! `K_gate` and `gate-counter` are presence-free data-protection items (§4.1).
//! The helper only reads them; sealing never returns the key, and only a
//! canonical state produced by a gated path can be sealed. The helper cannot
//! verify that an OS approval actually happened — residual §3.5 row 9.

use std::path::Path;

use symvault_core::gate::{CanonicalGateState, GateMacKey};

use crate::{
    error::{Code, HkError, HkResult},
    protocol::GateMacVerifier,
    state::{VaultKind, read_state},
    store::{ItemClass, ItemRef, KeychainBackend, KeychainContext},
};

/// The shipped verifier: reads the DP gate items and uses the HK4 MAC.
pub struct HkGateMac<B: KeychainBackend> {
    backend: B,
    agent: bool,
}

impl<B: KeychainBackend> HkGateMac<B> {
    /// Wraps the presence-free keychain backend used for gate reads.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            agent: false,
        }
    }

    /// The agent vault has no presence items; only its agent gate items are
    /// read, so an unattended `off` can be verified headlessly (§4.5).
    #[must_use]
    pub const fn for_agent(backend: B) -> Self {
        Self {
            backend,
            agent: true,
        }
    }
}

fn decode_counter(bytes: &[u8]) -> Option<u64> {
    let array: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(array))
}

/// M3: a canonical state is only meaningful for the vault named in the
/// request. Reject a state carrying another vault's id before touching the
/// material or comparing the MAC.
fn bind_state(state: &CanonicalGateState, vault: &Path) -> HkResult<()> {
    if state.state().vault_id == crate::vault_id(vault) {
        Ok(())
    } else {
        Err(HkError::new(Code::GateStateInvalid))
    }
}

/// True when HK3's metadata marks the request's vault as an agent vault. This
/// lets the one production verifier constructed by the C ABI read agent gate
/// items without a second service or a caller-supplied flag (M5).
fn is_agent_vault(vault: &Path) -> bool {
    read_state(vault)
        .ok()
        .flatten()
        .is_some_and(|record| record.vault_kind == VaultKind::Agent)
}

impl<B: KeychainBackend> GateMacVerifier for HkGateMac<B> {
    fn check(&self, vault: &Path, state: &str, mac: &str) -> HkResult<bool> {
        let Some(parsed) = CanonicalGateState::from_hex(state) else {
            return Ok(false);
        };
        if bind_state(&parsed, vault).is_err() {
            return Ok(false);
        }
        let (key, counter) = self.material(vault)?;
        Ok(parsed.verify(&key, mac, counter))
    }

    fn check_with_key(&self, vault: &Path, state: &str, mac: &str, key: &[u8]) -> HkResult<bool> {
        let Some(parsed) = CanonicalGateState::from_hex(state) else {
            return Ok(false);
        };
        if bind_state(&parsed, vault).is_err() {
            return Ok(false);
        }
        let key =
            GateMacKey::new(key.to_vec()).ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        Ok(parsed.verify(&key, mac, self.counter(vault)?))
    }

    fn seal(&self, vault: &Path, state: &str) -> HkResult<String> {
        let parsed = CanonicalGateState::from_hex(state)
            .ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        bind_state(&parsed, vault)?;
        let (key, counter) = self.material(vault)?;
        if parsed.state().counter != counter {
            return Err(HkError::new(Code::GateStateInvalid));
        }
        Ok(parsed.seal(&key))
    }
}

/// True when DP custody is in play for this vault. A backend error, a single
/// present gate item, a cutover-or-later record, or a configured gate all
/// tighten the verdict to DP-only (I-5). "Authoritative" does not mean "off is
/// trusted": missing/unreadable material yields `NoMaterial` ⇒ `required`.
#[must_use]
pub fn dp_authoritative_from_presence(key: bool, counter: bool) -> bool {
    key || counter
}

fn record_authoritative(vault: &Path) -> bool {
    read_state(vault).ok().flatten().is_some_and(|record| {
        matches!(
            record.state,
            crate::MigrationState::Cutover
                | crate::MigrationState::Complete
                | crate::MigrationState::NeedsAttention
        )
    })
}

fn config_authoritative(vault: &Path) -> bool {
    symvault_core::config::Config::load(vault.join("config.yaml"))
        .ok()
        .and_then(|config| config.security)
        .and_then(|security| security.gate)
        .is_some()
}

/// Reads item existence from the DP backend only; no runtime keyring and no
/// unauthenticated `off`. Errors and partial material fail closed.
#[must_use]
pub fn dp_authoritative<B: KeychainBackend>(vault: &Path, backend: &B) -> bool {
    let main = (
        ItemRef::new(vault, ItemClass::GateKey),
        ItemRef::new(vault, ItemClass::GateCounter),
    );
    let agent = (
        ItemRef::new(vault, ItemClass::AgentGateKey),
        ItemRef::new(vault, ItemClass::AgentGateCounter),
    );
    for (key, counter) in [main, agent] {
        let key = backend.exists(&key);
        let counter = backend.exists(&counter);
        if key.is_err() || counter.is_err() {
            return true;
        }
        if dp_authoritative_from_presence(
            key.expect("checked above"),
            counter.expect("checked above"),
        ) {
            return true;
        }
    }
    record_authoritative(vault) || config_authoritative(vault)
}

/// The legacy fixture reading: only a complete pair of DP items grants
/// authority. Debug fixture backends use this so frozen verdicts stay
/// byte-identical; release builds always use [`dp_authoritative`].
#[cfg(debug_assertions)]
#[must_use]
pub fn dp_authoritative_for_fixture<B: KeychainBackend>(vault: &Path, backend: &B) -> bool {
    let pairs = [
        (
            ItemRef::new(vault, ItemClass::GateKey),
            ItemRef::new(vault, ItemClass::GateCounter),
        ),
        (
            ItemRef::new(vault, ItemClass::AgentGateKey),
            ItemRef::new(vault, ItemClass::AgentGateCounter),
        ),
    ];
    pairs.iter().any(|(key, counter)| {
        matches!(backend.exists(key), Ok(true)) && matches!(backend.exists(counter), Ok(true))
    })
}

/// Reads K_gate and the counter from the DP items, never the legacy runtime
/// keyring (decision 2). `None` means the material is absent or unreadable.
#[must_use]
pub fn gate_material_from_dp<B: KeychainBackend>(
    vault: &Path,
    backend: &B,
) -> (Option<GateMacKey>, Option<u64>) {
    let agent = read_state(vault)
        .ok()
        .flatten()
        .is_some_and(|record| record.vault_kind == VaultKind::Agent);
    let (key_class, counter_class) = if agent {
        (ItemClass::AgentGateKey, ItemClass::AgentGateCounter)
    } else {
        (ItemClass::GateKey, ItemClass::GateCounter)
    };
    let key = backend
        .read(&ItemRef::new(vault, key_class), KeychainContext::none())
        .ok()
        .and_then(|bytes| GateMacKey::new(bytes.to_vec()));
    let counter = backend
        .read(&ItemRef::new(vault, counter_class), KeychainContext::none())
        .ok()
        .and_then(|bytes| decode_counter(&bytes));
    (key, counter)
}

/// N-I3: the one DP-custody decision for long-running servers (MCP HTTP).
/// `None` means this process is a frozen fixture or has no DP authority; a
/// DP-authoritative process must produce a DP key or fail closed. The runtime
/// keyring is never recreated here.
pub fn gate_key_for_server_with<B: KeychainBackend>(
    vault: &Path,
    backend: &B,
    fixture_backed: bool,
) -> HkResult<Option<GateMacKey>> {
    if !fixture_backed && dp_authoritative(vault, backend) {
        let (key, _) = gate_material_from_dp(vault, backend);
        return key
            .map(Some)
            .ok_or_else(|| HkError::new(Code::KeychainHardeningUnavailable));
    }
    Ok(None)
}

/// Writes only the DP counter after a gated `config set` on macOS (I-4).
/// The gate key is never created here: cutover installs it, and a missing key
/// fails closed. The runtime keyring is not touched.
pub fn write_dp_gate_counter<B: KeychainBackend>(
    vault: &Path,
    backend: &B,
    counter: u64,
) -> HkResult<()> {
    let agent = read_state(vault)
        .ok()
        .flatten()
        .is_some_and(|record| record.vault_kind == VaultKind::Agent);
    backend.write(
        &ItemRef::new(
            vault,
            if agent {
                ItemClass::AgentGateCounter
            } else {
                ItemClass::GateCounter
            },
        ),
        &counter.to_be_bytes(),
    )
}

/// Writes gate material for disposable backends and the HK3 cutover seam.
/// Never returns the key; `gate-counter` is an eight-byte big-endian integer.
pub fn install_gate_material<B: KeychainBackend>(
    backend: &B,
    vault: &Path,
    key: &[u8],
    counter: u64,
) -> HkResult<()> {
    backend.write(&ItemRef::new(vault, ItemClass::GateKey), key)?;
    backend.write(
        &ItemRef::new(vault, ItemClass::GateCounter),
        &counter.to_be_bytes(),
    )
}

/// Writes the agent vault's two presence-free gate items (§4.5).
pub fn install_agent_gate_material<B: KeychainBackend>(
    backend: &B,
    vault: &Path,
    key: &[u8],
    counter: u64,
) -> HkResult<()> {
    backend.write(&ItemRef::new(vault, ItemClass::AgentGateKey), key)?;
    backend.write(
        &ItemRef::new(vault, ItemClass::AgentGateCounter),
        &counter.to_be_bytes(),
    )
}

impl<B: KeychainBackend> HkGateMac<B> {
    fn counter(&self, vault: &Path) -> HkResult<u64> {
        let agent = self.agent || is_agent_vault(vault);
        let counter_item = ItemRef::new(
            vault,
            if agent {
                ItemClass::AgentGateCounter
            } else {
                ItemClass::GateCounter
            },
        );
        let bytes = self.backend.read(&counter_item, KeychainContext::none())?;
        decode_counter(&bytes).ok_or_else(|| HkError::new(Code::GateStateInvalid))
    }

    /// Reads both presence-free items with no grant and no output path.
    fn material(&self, vault: &Path) -> HkResult<(GateMacKey, u64)> {
        // `for_agent` forces the agent items for headless fixtures; the
        // production verifier discovers the kind from HK3 metadata per vault.
        let agent = self.agent || is_agent_vault(vault);
        let key_item = ItemRef::new(
            vault,
            if agent {
                ItemClass::AgentGateKey
            } else {
                ItemClass::GateKey
            },
        );
        let context = KeychainContext::none();
        let key = self.backend.read(&key_item, context)?;
        let key =
            GateMacKey::new(key.to_vec()).ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        Ok((key, self.counter(vault)?))
    }
}
