//! XPC protocol v1: typed requests/responses and the marker gate
//! (design §4.2.3, §4.2.10b).
//!
//! The Mach transport is an Objective-C adapter. Every decision is here and is
//! unit-testable without XPC, a signed binary or a keychain.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::{Code, HkError, HkResult},
    rotation::{IdentityCrypto, recover},
    session::{Clock, SessionEndEvent, SessionStatus, SessionTable, SystemClock},
    state::{RotationState, StateRecord, read_state},
    store::{KeychainBackend, KeychainContext, PresenceStore},
};

/// Protocol version. No other version is accepted in any release.
pub const PROTOCOL_VERSION: u32 = 1;
/// The one executable identifier from HK1's ADR 0057. No component accepts an
/// alternative (`symvault` remains only the CLI command name).
pub const WRAPPER_IDENTIFIER: &str = symvault_platform::bundle_path::WRAPPER_IDENTIFIER;
/// Prompt reason composed by symvault, naming the wrapper (§4.2.8).
pub const PROMPT_REASON: &str = "Symaira Vault needs presence to unlock this vault";

/// Hex encoding for identity bytes in the reply. No binary XPC blob is needed.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unhex(text: &str) -> HkResult<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(HkError::new(Code::UnknownOperation));
    }
    let bytes = text.as_bytes();
    let mut result = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or(HkError::new(Code::UnknownOperation))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or(HkError::new(Code::UnknownOperation))?;
        result.push(
            u8::try_from((high << 4) | low).map_err(|_| HkError::new(Code::UnknownOperation))?,
        );
    }
    Ok(result)
}

/// Exactly the seven operations offered by protocol v1 (§4.2.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Session and rotation status. Never prompts.
    Status { vault: String },
    /// The only operation that prompts.
    BeginUnlock { vault: String },
    /// Stores the age identity in `identity-cache`; no passphrase crosses XPC.
    StoreIdentity { vault: String, identity: String },
    /// Returns the identity for one CLI invocation, or `locked`.
    Identity { vault: String },
    /// HK4 seam: verify a gate MAC (§4.3).
    GateCheck {
        vault: String,
        state: String,
        mac: String,
    },
    /// HK4 seam: seal a canonical gate state after in-CLI ValueGate approval.
    GateSeal { vault: String, state: String },
    /// Destroys the session. Served while the rotation marker is set.
    Lock { vault: String },
}

impl Request {
    /// Vault path named by the request.
    #[must_use]
    pub fn vault(&self) -> &str {
        match self {
            Self::Status { vault }
            | Self::BeginUnlock { vault }
            | Self::StoreIdentity { vault, .. }
            | Self::Identity { vault }
            | Self::GateCheck { vault, .. }
            | Self::GateSeal { vault, .. }
            | Self::Lock { vault } => vault,
        }
    }

    /// Stable operation name.
    #[must_use]
    pub const fn op(&self) -> &'static str {
        match self {
            Self::Status { .. } => "status",
            Self::BeginUnlock { .. } => "begin_unlock",
            Self::StoreIdentity { .. } => "store_identity",
            Self::Identity { .. } => "identity",
            Self::GateCheck { .. } => "gate_check",
            Self::GateSeal { .. } => "gate_seal",
            Self::Lock { .. } => "lock",
        }
    }
}

/// A versioned request envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Protocol version; must be 1.
    pub version: u32,
    /// The typed operation.
    #[serde(flatten)]
    pub request: Request,
}

/// A versioned response envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Protocol version of this reply.
    pub version: u32,
    /// Typed result.
    pub response: Response,
}

/// Every possible reply. No variant can carry a passphrase, wrap key, gate
/// key, presence-slot content or a raw session key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    /// Status of one vault.
    Status {
        unlocked: bool,
        expires_in_s: u64,
        idle_lock: String,
        ttl_s: u64,
        rotation: String,
        phase: String,
        generation: u64,
        presence_slots: u8,
        passphrase_presence: String,
    },
    /// `begin_unlock` result.
    BeginUnlock {
        already_unlocked: bool,
        expires_in_s: u64,
        idle_lock: String,
    },
    /// `store_identity` result.
    StoreIdentity { stored: bool },
    /// The only secret reply: the age identity string as hex.
    Identity { identity: String },
    /// HK4 seam result.
    GateCheck { allowed: bool },
    /// HK4 seam result.
    GateSeal { mac: String },
    /// `lock` result.
    Lock { unlocked_before: bool },
    /// Stable failure. No state change is implied.
    Error { code: String, exit_code: u8 },
}

impl Response {
    /// Builds a failure reply from a stable code.
    #[must_use]
    pub fn error(code: Code) -> Self {
        Self::Error {
            code: code.as_str().to_owned(),
            exit_code: code.exit_code(),
        }
    }

    /// Failure code, if this is one.
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Self::Error { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// Operations deliberately absent from **every** protocol version (§4.2.3).
pub const NOT_OFFERED: [&str; 10] = [
    "wrap_key",
    "gate_key",
    "passphrase",
    "presence_slot",
    "session_key",
    "file_read",
    "file_write",
    "encrypt",
    "decrypt",
    "sign",
];

/// Decodes a request. Unknown operations and wrong shapes are errors with no
/// state change; the caller must not open a store for them.
pub fn decode_request(json: &str) -> HkResult<RequestEnvelope> {
    let envelope: RequestEnvelope =
        serde_json::from_str(json).map_err(|_| HkError::new(Code::UnknownOperation))?;
    if envelope.version != PROTOCOL_VERSION {
        return Err(HkError::new(Code::UnknownOperation));
    }
    Ok(envelope)
}

/// Encodes a reply.
pub fn encode_response(reply: &ResponseEnvelope) -> HkResult<String> {
    serde_json::to_string(reply).map_err(|_| HkError::new(Code::Io))
}

/// HK4 seam: the MAC internals belong to HK4 (§4.3). A verifier is injected
/// so the protocol operations, gating and response shapes can be proven now.
pub trait GateMacVerifier: Send + Sync {
    /// Verifies `mac` over canonical `state` for one vault.
    fn check(&self, vault: &Path, state: &str, mac: &str) -> HkResult<bool>;
    /// Seals canonical `state` for one vault.
    fn seal(&self, vault: &Path, state: &str) -> HkResult<String>;
}

/// Fail-closed test verifier: HK4's shipped helper uses
/// [`crate::gate_mac::HkGateMac`]; this type remains for the explicit
/// unavailable seam and its frozen contract test.
pub struct UnavailableGate;

impl GateMacVerifier for UnavailableGate {
    fn check(&self, _: &Path, _: &str, _: &str) -> HkResult<bool> {
        Err(HkError::new(Code::GateSeamUnavailable))
    }

    fn seal(&self, _: &Path, _: &str) -> HkResult<String> {
        Err(HkError::new(Code::GateSeamUnavailable))
    }
}

/// HK3 terminal-state policy for the helper. The helper reads the record at
/// every operation; `status` and `lock` stay available for repair.
pub trait HkStatePolicy: Send + Sync {
    /// Returns `Ok(())` if the operation may proceed, else a typed refusal.
    fn check(&self, vault: &Path, operation: &str) -> HkResult<()>;
}

/// Presence decision seam. The production helper supplies the OS prompt;
/// tests supply a deterministic grant/refusal.
pub trait PresencePrompt: Send + Sync {
    /// Ask the human once; reason text is composed by symvault.
    fn grant(&self, reason: &str) -> bool;
}

/// Fail-closed default: no prompt implementation means no grant.
pub struct NoPrompt;

impl PresencePrompt for NoPrompt {
    fn grant(&self, _: &str) -> bool {
        false
    }
}

/// The helper service: protocol, session and marker gate in one place.
pub struct HelperService<B: KeychainBackend, G: GateMacVerifier> {
    store: PresenceStore<B>,
    sessions: SessionTable,
    gate: G,
    prompt: Arc<dyn PresencePrompt>,
    crypto: Arc<dyn IdentityCrypto>,
    state_policy: Option<Arc<dyn HkStatePolicy>>,
}

impl<B: KeychainBackend, G: GateMacVerifier> HelperService<B, G> {
    /// Builds a service with all seams injected.
    #[must_use]
    pub fn new(
        backend: B,
        gate: G,
        prompt: Arc<dyn PresencePrompt>,
        crypto: Arc<dyn IdentityCrypto>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store: PresenceStore::new(backend),
            sessions: SessionTable::new(clock.clone()),
            gate,
            prompt,
            crypto,
            state_policy: None,
        }
    }

    /// Installs the HK3 state policy without changing HK2's default behaviour.
    #[must_use]
    pub fn with_state_policy(mut self, policy: Arc<dyn HkStatePolicy>) -> Self {
        self.state_policy = Some(policy);
        self
    }

    /// System-clock constructor for the shipped helper.
    #[must_use]
    pub fn with_defaults(backend: B, gate: G) -> Self {
        Self::new(
            backend,
            gate,
            Arc::new(NoPrompt),
            Arc::new(crate::rotation::AgeCrypto::shipping()),
            Arc::new(SystemClock),
        )
    }

    /// Startup recovery runs before any session request is answered (§4.2.2).
    fn recover_first(&self, vault: &Path) -> HkResult<Option<StateRecord>> {
        let outcome = recover(vault, self.store.backend())?;
        match outcome {
            crate::rotation::RecoveryOutcome::InProgress => {
                return Err(HkError::new(Code::RotationInProgress));
            }
            crate::rotation::RecoveryOutcome::Incomplete { .. } => {
                return Err(HkError::new(Code::RotationIncomplete));
            }
            _ => {}
        }
        read_state(vault)
    }

    /// Handles one decoded request. Unknown operations are rejected by
    /// [`decode_request`] before this method, so no state can change.
    pub fn dispatch(&self, envelope: RequestEnvelope) -> ResponseEnvelope {
        let response = match self.dispatch_inner(envelope.request) {
            Ok(response) => response,
            Err(err) => Response::error(err.code()),
        };
        ResponseEnvelope {
            version: PROTOCOL_VERSION,
            response,
        }
    }

    fn dispatch_inner(&self, request: Request) -> HkResult<Response> {
        let vault = PathBuf::from(request.vault());
        let state = self.recover_first(&vault)?;
        let rotation = state
            .as_ref()
            .map(|record| record.rotation.state)
            .unwrap_or(RotationState::None);
        let phase = state
            .as_ref()
            .map(|record| record.rotation.phase.clone())
            .unwrap_or_default();
        let allowed = match request {
            Request::Status { .. } | Request::Lock { .. } => true,
            _ => rotation == RotationState::None,
        };
        if !allowed {
            return Err(HkError::new(if rotation == RotationState::InProgress {
                Code::RotationInProgress
            } else {
                Code::RotationIncomplete
            }));
        }
        if let Some(policy) = &self.state_policy {
            policy.check(&vault, request.op())?;
        }
        match request {
            Request::Status { .. } => {
                let status: SessionStatus = self.sessions.status(&vault);
                Ok(Response::Status {
                    unlocked: status.unlocked,
                    expires_in_s: status.expires_in_s,
                    idle_lock: status.idle_lock.to_owned(),
                    ttl_s: status.ttl_s,
                    rotation: rotation.as_str().to_owned(),
                    phase,
                    generation: state.as_ref().map_or(0, |record| record.generation),
                    presence_slots: state.as_ref().map_or(0, |record| record.presence_slots),
                    passphrase_presence: state.as_ref().map_or(
                        crate::state::PassphrasePresence::Absent.as_str().to_owned(),
                        |record| record.passphrase_presence.as_str().to_owned(),
                    ),
                })
            }
            Request::BeginUnlock { .. } => {
                if self.sessions.status(&vault).unlocked {
                    return Ok(Response::BeginUnlock {
                        already_unlocked: true,
                        expires_in_s: self.sessions.status(&vault).expires_in_s,
                        idle_lock: "none".to_owned(),
                    });
                }
                // Re-read the marker immediately before activating a session
                // (T-HK18): a rotation that raced R1 must still be refused.
                if self
                    .recover_first(&vault)?
                    .is_some_and(|record| record.blocks_sessions())
                {
                    return Err(HkError::new(Code::RotationInProgress));
                }
                let context = if self.prompt.grant(PROMPT_REASON) {
                    KeychainContext::granted()
                } else {
                    return Err(HkError::new(Code::InteractionNotAllowed));
                };
                let identity = if self.store.has_identity_cache(&vault)? {
                    self.store.cached_identity(&vault, context)?
                } else {
                    let slot = state
                        .as_ref()
                        .and_then(|record| record.active_slot)
                        .ok_or_else(|| HkError::new(Code::Locked))?;
                    let passphrase = self.store.read_slot(&vault, slot, context)?;
                    let ciphertext = std::fs::read(vault.join("identity.age"))
                        .map_err(|_| HkError::new(Code::Locked))?;
                    Zeroizing::new(self.crypto.decrypt(&ciphertext, &passphrase)?)
                };
                let already = self
                    .sessions
                    .begin_unlock(&vault, identity.as_slice().to_vec())?;
                let status = self.sessions.status(&vault);
                Ok(Response::BeginUnlock {
                    already_unlocked: already,
                    expires_in_s: status.expires_in_s,
                    idle_lock: status.idle_lock.to_owned(),
                })
            }
            Request::StoreIdentity { vault: _, identity } => {
                let bytes = unhex(&identity)?;
                let context = KeychainContext::granted();
                self.store.store_identity(&vault, &bytes, context)?;
                Ok(Response::StoreIdentity { stored: true })
            }
            Request::Identity { .. } => {
                let identity = self.sessions.identity(&vault)?;
                Ok(Response::Identity {
                    identity: hex(&identity),
                })
            }
            Request::GateCheck {
                vault: _,
                state,
                mac,
            } => {
                let allowed = self.gate.check(&vault, &state, &mac)?;
                Ok(Response::GateCheck { allowed })
            }
            Request::GateSeal { vault: _, state } => {
                let mac = self.gate.seal(&vault, &state)?;
                Ok(Response::GateSeal { mac })
            }
            Request::Lock { .. } => {
                let unlocked_before =
                    self.sessions.lock(&vault) || self.sessions.status(&vault).unlocked;
                self.sessions.on_event(SessionEndEvent::Explicit);
                Ok(Response::Lock { unlocked_before })
            }
        }
    }
}

/// The exact operation vocabulary, for a contract test.
#[must_use]
pub fn offered_operations() -> BTreeSet<&'static str> {
    BTreeSet::from([
        "status",
        "begin_unlock",
        "store_identity",
        "identity",
        "gate_check",
        "gate_seal",
        "lock",
    ])
}
