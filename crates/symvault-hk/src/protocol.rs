//! XPC protocol v1: typed requests/responses and the marker gate
//! (design §4.2.3, §4.2.10b).
//!
//! The Mach transport is an Objective-C adapter. Every decision is here and is
//! unit-testable without XPC, a signed binary or a keychain.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::{Code, HkError, HkResult},
    rotation::{IdentityCrypto, recover},
    session::{Clock, SessionEndEvent, SessionStatus, SessionTable, SystemClock},
    state::{RotationState, StateRecord, VaultKind, read_state},
    store::{KeychainBackend, KeychainContext, PresenceStore},
};

/// Protocol version. No other version is accepted in any release.
pub const PROTOCOL_VERSION: u32 = 1;
/// The one executable identifier from HK1's ADR 0057. No component accepts an
/// alternative (`symvault` remains only the CLI command name).
pub const WRAPPER_IDENTIFIER: &str = symvault_platform::bundle_path::WRAPPER_IDENTIFIER;
/// Prompt reason composed by symvault, naming the wrapper (§4.2.8).
pub const PROMPT_REASON: &str = "Symaira Vault needs presence to unlock this vault";
/// Hard ceiling on one XPC request (M-2).
pub const MAX_REQUEST_BYTES: usize = 65_536;
/// An age identity string is far smaller than this; reject oversized payloads.
pub const MAX_IDENTITY_HEX: usize = 16_384;

/// Hex encoding for identity bytes in the reply. No binary XPC blob is needed.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unhex(text: &str) -> HkResult<Zeroizing<Vec<u8>>> {
    if text.len() > MAX_IDENTITY_HEX || !text.len().is_multiple_of(2) {
        return Err(HkError::new(Code::InvalidIdentity));
    }
    let bytes = text.as_bytes();
    let mut result = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or(HkError::new(Code::InvalidIdentity))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or(HkError::new(Code::InvalidIdentity))?;
        result.push(
            u8::try_from((high << 4) | low).map_err(|_| HkError::new(Code::InvalidIdentity))?,
        );
    }
    Ok(Zeroizing::new(result))
}

/// `store_identity` accepts only a canonical age secret key, never arbitrary
/// bytes (I-8). The check is format-level; the helper never returns the payload.
fn validate_identity(bytes: &Zeroizing<Vec<u8>>) -> HkResult<()> {
    let text = std::str::from_utf8(bytes).map_err(|_| HkError::new(Code::InvalidIdentity))?;
    symvault_crypto::parse_identity(text).map_err(|_| HkError::new(Code::InvalidIdentity))?;
    Ok(())
}

/// Peer-supplied vault paths must be absolute, free of `..` and bounded (M-2).
/// An existing path is canonicalised so its spelling matches `vault_id` and
/// the state record; a path that does not exist yet stays absolute and lexical.
fn validate_vault_path(text: &str) -> HkResult<PathBuf> {
    if text.is_empty() || text.len() > 4096 {
        return Err(HkError::new(Code::UnknownOperation));
    }
    let path = Path::new(text);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(HkError::new(Code::UnknownOperation));
    }
    Ok(fs::canonicalize(path).unwrap_or_else(|_| path.to_owned()))
}

/// Exactly the seven operations offered by protocol v1 (§4.2.3).
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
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

/// Redacted Debug: a `store_identity` request carries the private age key as
/// hex, so neither `{:?}` nor a failing `assert_eq!` may print it (N-12).
impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("op", &self.op())
            .field("vault", &self.vault())
            .field("secret", &"<redacted>")
            .finish()
    }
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

    /// One canonical sample per variant. `offered_operations()` is derived
    /// from this list, so adding a protocol variant cannot silently leave the
    /// advertised set (or its test) behind (I-10).
    #[must_use]
    pub fn all() -> [Self; 7] {
        let vault = "/vault".to_owned();
        [
            Self::Status {
                vault: vault.clone(),
            },
            Self::BeginUnlock {
                vault: vault.clone(),
            },
            Self::StoreIdentity {
                vault: vault.clone(),
                identity: "AGE-SECRET".to_owned(),
            },
            Self::Identity {
                vault: vault.clone(),
            },
            Self::GateCheck {
                vault: vault.clone(),
                state: "{}".to_owned(),
                mac: "00".to_owned(),
            },
            Self::GateSeal {
                vault: vault.clone(),
                state: "{}".to_owned(),
            },
            Self::Lock { vault },
        ]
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
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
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

    /// Wipes the identity/MAC strings once the reply has been encoded (I-9).
    pub fn zeroize_secrets(&mut self) {
        match self {
            Self::Identity { identity } => identity.zeroize(),
            Self::GateSeal { mac } => mac.zeroize(),
            _ => {}
        }
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity { .. } => formatter.write_str("Identity { identity: <redacted> }"),
            Self::GateSeal { .. } => formatter.write_str("GateSeal { mac: <redacted> }"),
            Self::Status {
                unlocked,
                expires_in_s,
                idle_lock,
                ttl_s,
                rotation,
                phase,
                generation,
                presence_slots,
                passphrase_presence,
            } => formatter
                .debug_struct("Status")
                .field("unlocked", unlocked)
                .field("expires_in_s", expires_in_s)
                .field("idle_lock", idle_lock)
                .field("ttl_s", ttl_s)
                .field("rotation", rotation)
                .field("phase", phase)
                .field("generation", generation)
                .field("presence_slots", presence_slots)
                .field("passphrase_presence", passphrase_presence)
                .finish(),
            Self::BeginUnlock {
                already_unlocked,
                expires_in_s,
                idle_lock,
            } => formatter
                .debug_struct("BeginUnlock")
                .field("already_unlocked", already_unlocked)
                .field("expires_in_s", expires_in_s)
                .field("idle_lock", idle_lock)
                .finish(),
            Self::StoreIdentity { stored } => formatter
                .debug_struct("StoreIdentity")
                .field("stored", stored)
                .finish(),
            Self::GateCheck { allowed } => formatter
                .debug_struct("GateCheck")
                .field("allowed", allowed)
                .finish(),
            Self::Lock { unlocked_before } => formatter
                .debug_struct("Lock")
                .field("unlocked_before", unlocked_before)
                .finish(),
            Self::Error { code, exit_code } => formatter
                .debug_struct("Error")
                .field("code", code)
                .field("exit_code", exit_code)
                .finish(),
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
    if json.len() > MAX_REQUEST_BYTES {
        return Err(HkError::new(Code::UnknownOperation));
    }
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
    /// Verifies with the gate key already loaded into the unlock session.
    /// Implementations that cannot use a caller-supplied key must fail closed
    /// rather than silently re-reading DP material (N-13).
    fn check_with_key(
        &self,
        _vault: &Path,
        _state: &str,
        _mac: &str,
        _key: &[u8],
    ) -> HkResult<bool> {
        Err(HkError::new(Code::GateSeamUnavailable))
    }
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

/// Severity of one presence prompt's outcome (issue #1655).
///
/// `grant`/`grant_for_read` used to report only `bool`, so a human pressing
/// Cancel was indistinguishable from a Mac that cannot show a sheet at all:
/// `begin_unlock` answered both with `interaction_not_allowed`. A cancel is a
/// denial (`approval_denied`, exit 5) and must not be retried; an unavailable
/// method keeps `interaction_not_allowed` (exit 5).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresenceGrant {
    /// The person approved the sheet.
    Approved,
    /// The sheet was shown and cancelled or refused by the person.
    Denied,
    /// No sheet could be shown: lockout, no enrolled biometry, no
    /// interactive session, or an implementation that cannot tell the two
    /// failures apart.
    Unavailable,
}

impl PresenceGrant {
    /// A bool-only answer read as a decision. `false` maps to
    /// [`Self::Unavailable`] — an implementation that only reports a bool has
    /// no evidence of a human cancel, so the stricter `approval_denied` class
    /// is never invented for it.
    #[must_use]
    pub const fn from_granted(granted: bool) -> Self {
        if granted {
            Self::Approved
        } else {
            Self::Unavailable
        }
    }

    /// Whether the prompt produced an approval.
    #[must_use]
    pub const fn approved(self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// Presence decision seam. The production helper supplies the OS prompt;
/// tests supply a deterministic grant/refusal.
pub trait PresencePrompt: Send + Sync {
    /// Ask the human once; reason text is composed by symvault.
    fn grant(&self, reason: &str) -> bool;

    /// Ask once for a `begin_unlock` whose presence-protected Keychain read
    /// must not ask again (T-HK5: exactly one sheet). The macOS prompt hands
    /// the approved `LAContext` to that read; the default is a plain grant.
    fn grant_for_read(&self, reason: &str) -> bool {
        self.grant(reason)
    }

    /// [`Self::grant_for_read`] with the outcome the caller can classify.
    ///
    /// The default reads the bool-only path through
    /// [`PresenceGrant::from_granted`], so an implementor that cannot
    /// distinguish a cancel from an unusable method keeps
    /// `interaction_not_allowed`. The macOS prompt overrides this with the
    /// `LAError` mapping, where a cancel is [`PresenceGrant::Denied`].
    fn grant_for_read_decision(&self, reason: &str) -> PresenceGrant {
        PresenceGrant::from_granted(self.grant_for_read(reason))
    }

    /// Drops whatever `grant_for_read` left for the read. `begin_unlock` calls
    /// it on every exit, so an approval never serves a later request.
    fn end_read_grant(&self) {}
}

/// Ends a `grant_for_read` scope on every return path of `begin_unlock`.
struct ReadGrantScope<'a>(&'a dyn PresencePrompt);

impl Drop for ReadGrantScope<'_> {
    fn drop(&mut self) {
        self.0.end_read_grant();
    }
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
    sessions: Arc<SessionTable>,
    gate: G,
    prompt: Arc<dyn PresencePrompt>,
    crypto: Arc<dyn IdentityCrypto>,
    state_policy: Option<Arc<dyn HkStatePolicy>>,
    /// Per-vault critical section covering "re-read marker → insert session"
    /// and `lock` (T-HK18).
    vault_gates: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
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
        let sessions = Arc::new(SessionTable::new(clock));
        SessionTable::register(&sessions);
        Self {
            store: PresenceStore::new(backend),
            sessions,
            gate,
            prompt,
            crypto,
            state_policy: None,
            vault_gates: Mutex::new(BTreeMap::new()),
        }
    }

    fn vault_gate(&self, vault: &Path) -> Arc<Mutex<()>> {
        let key = crate::store::vault_id(vault);
        let mut gates = self.vault_gates.lock().expect("vault gate mutex");
        gates
            .entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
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

    /// `status` never fails: an in-progress or undecidable rotation is reported
    /// as a state, not as an error (I-2).
    fn status_state(&self, vault: &Path) -> (String, String, Option<StateRecord>) {
        let mut override_label: Option<&str> = None;
        match recover(vault, self.store.backend()) {
            Ok(crate::rotation::RecoveryOutcome::InProgress) => {
                override_label = Some("in_progress");
            }
            Ok(crate::rotation::RecoveryOutcome::Incomplete { phase }) => {
                return (
                    "incomplete".to_owned(),
                    phase,
                    read_state(vault).ok().flatten(),
                );
            }
            Ok(_) => {}
            Err(_) => override_label = Some("incomplete"),
        }
        let state = read_state(vault).ok().flatten();
        let label = override_label.unwrap_or_else(|| {
            state
                .as_ref()
                .map_or(RotationState::None.as_str(), |record| {
                    record.rotation.state.as_str()
                })
        });
        let phase = state
            .as_ref()
            .map(|record| record.rotation.phase.clone())
            .unwrap_or_default();
        (label.to_owned(), phase, state)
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
        let vault = validate_vault_path(request.vault())?;

        // I-2: `lock` is always served, even with a live rotator or a broken
        // journal. It takes the same per-vault gate as session activation.
        if let Request::Lock { .. } = request {
            let guard = self.vault_gate(&vault);
            let _active = guard.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(policy) = &self.state_policy {
                policy.check(&vault, request.op())?;
            }
            let unlocked_before =
                self.sessions.lock(&vault) || self.sessions.status(&vault).unlocked;
            self.sessions
                .on_event_for(SessionEndEvent::Explicit, &vault);
            return Ok(Response::Lock { unlocked_before });
        }

        // I-2: `status` reports rotation state instead of failing.
        if let Request::Status { .. } = request {
            if let Some(policy) = &self.state_policy {
                policy.check(&vault, request.op())?;
            }
            let (rotation, phase, state) = self.status_state(&vault);
            let status: SessionStatus = self.sessions.status(&vault);
            return Ok(Response::Status {
                unlocked: status.unlocked,
                expires_in_s: status.expires_in_s,
                idle_lock: status.idle_lock.to_owned(),
                ttl_s: status.ttl_s,
                rotation,
                phase,
                generation: state.as_ref().map_or(0, |record| record.generation),
                presence_slots: state.as_ref().map_or(0, |record| record.presence_slots),
                passphrase_presence: state.as_ref().map_or(
                    crate::state::PassphrasePresence::Absent.as_str().to_owned(),
                    |record| record.passphrase_presence.as_str().to_owned(),
                ),
            });
        }

        let state = self.recover_first(&vault)?;
        let rotation = state
            .as_ref()
            .map(|record| record.rotation.state)
            .unwrap_or(RotationState::None);
        if rotation == RotationState::InProgress {
            return Err(HkError::new(Code::RotationInProgress));
        }
        if rotation == RotationState::Incomplete {
            return Err(HkError::new(Code::RotationIncomplete));
        }
        if let Some(policy) = &self.state_policy {
            policy.check(&vault, request.op())?;
        }
        match request {
            Request::BeginUnlock { .. } => {
                // T-HK18: hold the per-vault gate from the marker re-read
                // through session insertion; `lock` takes the same gate.
                let guard = self.vault_gate(&vault);
                let _active = guard.lock().unwrap_or_else(|error| error.into_inner());
                if self.sessions.status(&vault).unlocked {
                    return Ok(Response::BeginUnlock {
                        already_unlocked: true,
                        expires_in_s: self.sessions.status(&vault).expires_in_s,
                        idle_lock: "none".to_owned(),
                    });
                }
                let _grant_scope = ReadGrantScope(self.prompt.as_ref());
                let context = match self.prompt.grant_for_read_decision(PROMPT_REASON) {
                    PresenceGrant::Approved => KeychainContext::granted(),
                    // A shown sheet the human cancelled is a denial, not a
                    // missing method (#1655).
                    PresenceGrant::Denied => return Err(HkError::new(Code::ApprovalDenied)),
                    PresenceGrant::Unavailable => {
                        return Err(HkError::new(Code::InteractionNotAllowed));
                    }
                };
                // T-HK18: the marker is re-read *after* the prompt, still under
                // the per-vault gate that `lock` also takes.
                let state = self.recover_first(&vault)?;
                if state
                    .as_ref()
                    .is_some_and(|record| record.blocks_sessions())
                {
                    return Err(HkError::new(Code::RotationInProgress));
                }
                let identity = if self.store.has_identity_cache(&vault)? {
                    self.store.cached_identity(&vault, context)?
                } else {
                    let slot = state
                        .as_ref()
                        .and_then(|record| record.active_slot)
                        .ok_or_else(|| HkError::new(Code::Locked))?;
                    let passphrase = self.store.read_slot(&vault, slot, context)?;
                    let ciphertext = fs::read(vault.join("identity.age"))
                        .map_err(|_| HkError::new(Code::Locked))?;
                    Zeroizing::new(self.crypto.decrypt(&ciphertext, &passphrase)?)
                };
                // §4.2.2: load gate material at unlock; HK4 owns its use.
                let mut gate_key = Zeroizing::new(Vec::new());
                if self.store.gate_key_exists(&vault)? {
                    gate_key = self.store.gate_key(&vault)?;
                }
                // Final re-read immediately before activation, still under the
                // gate: a rotator cannot slip between decrypt and insertion.
                if self
                    .recover_first(&vault)?
                    .is_some_and(|record| record.blocks_sessions())
                {
                    return Err(HkError::new(Code::RotationInProgress));
                }
                let already = self.sessions.begin_unlock_with_gate_key(
                    &vault,
                    identity.as_slice().to_vec(),
                    gate_key,
                )?;
                let status = self.sessions.status(&vault);
                Ok(Response::BeginUnlock {
                    already_unlocked: already,
                    expires_in_s: status.expires_in_s,
                    idle_lock: status.idle_lock.to_owned(),
                })
            }
            Request::StoreIdentity {
                vault: _,
                mut identity,
            } => {
                // I-8: no prompt here; only `begin_unlock` prompts.
                let outcome = (|| {
                    let bytes = unhex(&identity)?;
                    validate_identity(&bytes)?;
                    self.store
                        .store_identity(&vault, &bytes, KeychainContext::helper_only())?;
                    Ok(Response::StoreIdentity { stored: true })
                })();
                identity.zeroize();
                outcome
            }
            Request::Identity { .. } => {
                let identity = self.sessions.identity(&vault)?;
                let encoded = Zeroizing::new(hex(&identity));
                Ok(Response::Identity {
                    identity: encoded.as_str().to_owned(),
                })
            }
            Request::GateCheck {
                vault: _,
                state,
                mac,
            } => {
                // The helper verifies with the key loaded by `begin_unlock`,
                // never with a fresh unauthenticated DP read. Dropping the
                // session on lock leaves no key and refuses the check (N-13).
                // The agent vault has no presence session by design (§4.5);
                // its headless verifier remains the direct HK4 path.
                let agent = read_state(&vault)
                    .ok()
                    .flatten()
                    .is_some_and(|record| record.vault_kind == VaultKind::Agent);
                let allowed = if agent {
                    self.gate.check(&vault, &state, &mac)?
                } else {
                    let key = self
                        .sessions
                        .gate_key_for_verification(&vault)
                        .ok_or_else(|| HkError::new(Code::Locked))?;
                    self.gate
                        .check_with_key(&vault, &state, &mac, key.as_slice())?
                };
                Ok(Response::GateCheck { allowed })
            }
            Request::GateSeal { vault: _, state } => {
                let mac = self.gate.seal(&vault, &state)?;
                Ok(Response::GateSeal { mac })
            }
            Request::Status { .. } | Request::Lock { .. } => unreachable!("handled above"),
        }
    }
}

/// The exact operation vocabulary, for a contract test.
#[must_use]
pub fn offered_operations() -> BTreeSet<&'static str> {
    Request::all().iter().map(Request::op).collect()
}
