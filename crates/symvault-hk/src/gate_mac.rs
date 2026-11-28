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

impl<B: KeychainBackend> GateMacVerifier for HkGateMac<B> {
    fn check(&self, vault: &Path, state: &str, mac: &str) -> HkResult<bool> {
        let Some(parsed) = CanonicalGateState::from_hex(state) else {
            return Ok(false);
        };
        let (key, counter) = self.material(vault)?;
        Ok(parsed.verify(&key, mac, counter))
    }

    fn seal(&self, vault: &Path, state: &str) -> HkResult<String> {
        let parsed = CanonicalGateState::from_hex(state)
            .ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        let (key, counter) = self.material(vault)?;
        if parsed.state().counter != counter {
            return Err(HkError::new(Code::GateStateInvalid));
        }
        Ok(parsed.seal(&key))
    }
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
    /// Reads both presence-free items with no grant and no output path.
    fn material(&self, vault: &Path) -> HkResult<(GateMacKey, u64)> {
        let key_item = ItemRef::new(
            vault,
            if self.agent {
                ItemClass::AgentGateKey
            } else {
                ItemClass::GateKey
            },
        );
        let counter_item = ItemRef::new(
            vault,
            if self.agent {
                ItemClass::AgentGateCounter
            } else {
                ItemClass::GateCounter
            },
        );
        let context = KeychainContext::none();
        let key = self.backend.read(&key_item, context)?;
        let key =
            GateMacKey::new(key.to_vec()).ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        let counter = self.backend.read(&counter_item, context)?;
        let counter =
            decode_counter(&counter).ok_or_else(|| HkError::new(Code::GateStateInvalid))?;
        Ok((key, counter))
    }
}
