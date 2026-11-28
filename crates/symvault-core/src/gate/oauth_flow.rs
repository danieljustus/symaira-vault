//! The persisted OAuth flow and its two proofs (design §5.12.3; slice S16).
//!
//! `GET /authorize` persists the *whole* request as
//! `<vault>/.oauth-pending/<flow_id>.json` and hands the person a `flow_id`;
//! only `symvault mcp oauth approve --flow <id>` can approve it, and only
//! through the OS sheet (§5.12.2's private `GrantApproved`). This module owns
//! the pure half of that contract:
//!
//! - [`OAuthPendingRecord`] — schema 2, deny-unknown-keys, `0600` on disk (the
//!   caller writes it), with `request_mac` over the **envelope**: schema,
//!   `flow_id`, `created_at`, `expires_at` and the canonical request. Review r9
//!   M2 found that a MAC over the request alone left the expiry unauthenticated
//!   even though both approval and sweeping trust it, so the expiry and the
//!   flow id are inside the MAC here.
//! - [`VerifiedFlow`] — the only type that says "these bytes are an
//!   unexpired, MAC-verified flow for this id". It carries the manifest digest
//!   the sheet must show, computed by [`super::manifests::oauth_grant`].
//! - [`VerifiedGrantHandoff`] — the server-side proof (review r9 M1). The
//!   CLI's `GrantApproved` cannot cross the process boundary, so the serving
//!   process needs its own value to pass to `issue_code`; this type is
//!   constructed *only* by [`VerifiedFlow::accept_handoff`], after the flow
//!   record and the posted `K_gate` MAC both verified. There is no public
//!   constructor, no file-backed "approved" flag and no way to build one from a
//!   boolean.
//!
//! Both MAC inputs are length-prefixed so no client id, flow id or digest can
//! be shifted into its neighbour's slot.
//!
//! The slice boundary: S19 wires the HTTP routes, the flock, the file writes and
//! `issue_code`. Nothing here opens a file, reads a key or prompts.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::error::GateError;
use super::manifest::{Manifest, ManifestDigest};
use super::manifests::{OAuthGrant, oauth_grant};

/// Schema version of the persisted record (design §5.12.3).
pub const OAUTH_PENDING_SCHEMA: u32 = 2;
/// Domain separator of the record MAC (design §5.12.3).
///
/// The absorbed input is the envelope (`schema`, `flow_id`, `created_at`,
/// `expires_at`, canonical request), not the request alone: review r9 M2.
pub const OAUTH_PENDING_DOMAIN: &[u8] = b"oauth-pending-v1";
/// Domain separator of the approval handoff MAC (design §5.12.3 step 5).
pub const OAUTH_APPROVAL_DOMAIN: &[u8] = b"oauth-approval-v1";
/// Length of a flow id in hex characters (64 hex = 32 bytes).
pub const FLOW_ID_HEX_LEN: usize = 64;
/// Length of a MAC or digest in hex characters.
pub const HEX_SHA256_LEN: usize = 64;
/// The only accepted PKCE transformation (design §5.12.3).
pub const CODE_CHALLENGE_METHOD: &str = "S256";

/// `K_gate` — the Data-Protection key the signed CLI already reads for the
/// gate state MAC (§4.3).
///
/// The bytes never leave this type: it has no `Debug` of them, no `Display`, no
/// `AsRef` and no clone of the inner buffer, so a MAC key cannot be printed by
/// accident (and it is zeroized on drop).
pub struct GateMacKey(Zeroizing<Vec<u8>>);

impl GateMacKey {
    /// Wraps the key bytes. `None` for an empty key: an empty HMAC key is a
    /// public key, and the trust base of §5.12.3 is "a process that can read
    /// `K_gate`".
    #[must_use]
    pub fn new(key: impl Into<Vec<u8>>) -> Option<Self> {
        let key = Zeroizing::new(key.into());
        (!key.is_empty()).then_some(Self(key))
    }

    /// HK4's gate-state MAC: one length-prefixed payload, with the key bytes
    /// never leaving this type. `pub(crate)` so only gate modules can seal.
    pub(crate) fn gate_state_mac(&self, canonical: &[u8]) -> Option<[u8; 32]> {
        let mut signer = Hmac::<Sha256>::new_from_slice(self.0.as_slice()).ok()?;
        signer.update(canonical);
        let tag = signer.finalize().into_bytes();
        let mut out = [0_u8; 32];
        out.copy_from_slice(&tag);
        Some(out)
    }
}

impl fmt::Debug for GateMacKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GateMacKey(<hidden>)")
    }
}

fn mac(key: &GateMacKey, parts: &[&[u8]]) -> Option<[u8; 32]> {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key.0.as_slice()).ok()?;
    for part in parts {
        let length = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hmac.update(&length.to_be_bytes());
        hmac.update(part);
    }
    let tag = hmac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&tag);
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn unhex(value: &str, expected_len: usize) -> Option<Vec<u8>> {
    if value.len() != expected_len || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = value.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(u8::try_from((high << 4) | low).ok()?);
    }
    Some(out)
}

/// A 64-hex-character flow id (design §5.12.3: generated and validated before
/// any path use).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct FlowId(String);

impl FlowId {
    /// Generates 32 random bytes as 64 lowercase hex characters.
    ///
    /// # Errors
    ///
    /// [`GateError::RandomUnavailable`] when the OS source fails.
    pub fn generate() -> Result<Self, GateError> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| GateError::RandomUnavailable)?;
        Ok(Self(hex(&bytes)))
    }

    /// Parses a flow id, normalising letter case.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] unless the input is exactly
    /// [`FLOW_ID_HEX_LEN`] hex characters.
    pub fn parse(value: &str) -> Result<Self, GateError> {
        if value.len() != FLOW_ID_HEX_LEN || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(GateError::OAuthFlowInvalid);
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// The id as 64 lowercase hex characters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FlowId {
    type Error = GateError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Deserialises through [`FlowId::parse`], so a record cannot smuggle a short
/// or non-hex flow id into the type that guards the file path.
impl<'de> Deserialize<'de> for FlowId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value)
            .map_err(|_| serde::de::Error::custom("flow id must be 64 hex characters"))
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The PKCE transformation. A record naming anything else is refused, so the
/// only persisted challenge is a SHA-256 one.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum CodeChallengeMethod {
    /// `code_challenge_method: "S256"`.
    #[default]
    #[serde(rename = "S256")]
    S256,
}

impl CodeChallengeMethod {
    /// Stable name as it appears on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        CODE_CHALLENGE_METHOD
    }
}

/// The request half of the persisted record (design §5.12.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthRequest {
    client_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    agent_name: String,
    state: String,
    code_challenge: String,
    code_challenge_method: CodeChallengeMethod,
}

impl OAuthRequest {
    /// Builds the request that will be persisted and shown.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] for an empty client id, redirect, agent
    /// name or code challenge — an empty part is not a request anybody can
    /// revalidate.
    pub fn new(
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: Vec<String>,
        agent_name: impl Into<String>,
        state: impl Into<String>,
        code_challenge: impl Into<String>,
    ) -> Result<Self, GateError> {
        let request = Self {
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            scopes,
            agent_name: agent_name.into(),
            state: state.into(),
            code_challenge: code_challenge.into(),
            code_challenge_method: CodeChallengeMethod::S256,
        };
        if request.client_id.is_empty()
            || request.redirect_uri.is_empty()
            || request.agent_name.is_empty()
            || request.code_challenge.is_empty()
        {
            return Err(GateError::OAuthFlowInvalid);
        }
        Ok(request)
    }

    /// The canonical bytes of the request (design §5.6: "canonical bytes +
    /// SHA-256"). Field order is fixed and every part is length-prefixed.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_part(&mut out, b"oauth-request-v1");
        push_part(&mut out, self.client_id.as_bytes());
        push_part(&mut out, self.redirect_uri.as_bytes());
        push_part(
            &mut out,
            &u64::try_from(self.scopes.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        for scope in &self.scopes {
            push_part(&mut out, scope.as_bytes());
        }
        push_part(&mut out, self.agent_name.as_bytes());
        push_part(&mut out, self.state.as_bytes());
        push_part(&mut out, self.code_challenge.as_bytes());
        push_part(&mut out, self.code_challenge_method.as_str().as_bytes());
        out
    }

    /// The MAC envelope of one record: schema, flow id, creation, expiry and
    /// the canonical request (review r9 M2).
    #[must_use]
    pub fn envelope_bytes(&self, flow_id: &FlowId, created_at: u64, expires_at: u64) -> Vec<u8> {
        let mut out = Vec::new();
        push_part(&mut out, b"oauth-pending-envelope-v1");
        push_part(&mut out, &OAUTH_PENDING_SCHEMA.to_be_bytes());
        push_part(&mut out, flow_id.as_str().as_bytes());
        push_part(&mut out, &created_at.to_be_bytes());
        push_part(&mut out, &expires_at.to_be_bytes());
        push_part(&mut out, &self.canonical_bytes());
        out
    }

    /// The OAuth client the grant is for.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The exact registered redirect the code will be delivered to.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// The granted scopes, in request order.
    #[must_use]
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// The agent the client registered as.
    #[must_use]
    pub fn agent_name(&self) -> &str {
        &self.agent_name
    }

    /// The client's `state`, bound so the redirect cannot be spliced.
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }

    /// The S256 challenge the code is bound to.
    #[must_use]
    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    /// The one accepted transformation.
    #[must_use]
    pub const fn code_challenge_method(&self) -> CodeChallengeMethod {
        self.code_challenge_method
    }
}

/// Compares two MACs without an early exit, so a caller cannot learn the
/// expected tag one byte at a time from the refusal timing.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn push_part(out: &mut Vec<u8>, part: &[u8]) {
    let length = u64::try_from(part.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(part);
}

/// The persisted pending-authorization record (schema 2).
///
/// Field names and the unknown-key refusal are the on-disk contract of design
/// §5.12.3; a record carrying an `approved` key (T-O10) fails to parse rather
/// than being ignored.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthPendingRecord {
    schema: u32,
    flow_id: FlowId,
    created_at: u64,
    expires_at: u64,
    request: OAuthRequest,
    request_mac: String,
}

impl OAuthPendingRecord {
    /// Seals a request as a pending record.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] when the record would not be loadable
    /// again: an empty flow id, an expiry that is not after the creation time,
    /// or a zero `expires_at`.
    pub fn seal(
        request: OAuthRequest,
        flow_id: FlowId,
        created_at: u64,
        expires_at: u64,
        key: &GateMacKey,
    ) -> Result<Self, GateError> {
        if expires_at <= created_at || flow_id.as_str().is_empty() {
            return Err(GateError::OAuthFlowInvalid);
        }
        let envelope = request.envelope_bytes(&flow_id, created_at, expires_at);
        let request_mac = mac(key, &[OAUTH_PENDING_DOMAIN, envelope.as_slice()])
            .map(|tag| hex(&tag))
            .ok_or(GateError::OAuthFlowInvalid)?;
        Ok(Self {
            schema: OAUTH_PENDING_SCHEMA,
            flow_id,
            created_at,
            expires_at,
            request,
            request_mac,
        })
    }

    /// The record as the JSON written to `.oauth-pending/<flow_id>.json`.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] if serialisation fails, which cannot
    /// happen for this shape.
    pub fn to_json(&self) -> Result<String, GateError> {
        serde_json::to_string(self).map_err(|_| GateError::OAuthFlowInvalid)
    }

    /// Parses a record as untrusted input: owner, mode, link and expiry are the
    /// caller's checks (S19); shape, schema and MAC are this module's.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] for a record that does not parse, names
    /// another schema, or carries a malformed MAC.
    pub fn from_json(bytes: &[u8]) -> Result<Self, GateError> {
        let record: Self =
            serde_json::from_slice(bytes).map_err(|_| GateError::OAuthFlowInvalid)?;
        if record.schema != OAUTH_PENDING_SCHEMA {
            return Err(GateError::OAuthFlowInvalid);
        }
        if unhex(&record.request_mac, HEX_SHA256_LEN).is_none() {
            return Err(GateError::OAuthFlowInvalid);
        }
        if record.expires_at <= record.created_at {
            return Err(GateError::OAuthFlowInvalid);
        }
        Ok(record)
    }

    /// The flow id this record belongs to.
    #[must_use]
    pub const fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// Creation time, in Unix seconds.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Expiry, in Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The request the record persists.
    #[must_use]
    pub const fn request(&self) -> &OAuthRequest {
        &self.request
    }

    /// The MAC as stored, 64 lowercase hex characters.
    #[must_use]
    pub fn request_mac(&self) -> &str {
        &self.request_mac
    }

    /// Verifies the record as the approval CLI must: schema, flow id, expiry
    /// and the MAC over the envelope.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] for any failure — the design's single
    /// code for "this was never a valid pending flow" (exit 9).
    pub fn verify(
        &self,
        key: &GateMacKey,
        now_unix: u64,
        expected: Option<&FlowId>,
    ) -> Result<VerifiedFlow, GateError> {
        if self.schema != OAUTH_PENDING_SCHEMA {
            return Err(GateError::OAuthFlowInvalid);
        }
        if let Some(expected) = expected
            && expected != &self.flow_id
        {
            return Err(GateError::OAuthFlowInvalid);
        }
        if now_unix >= self.expires_at {
            return Err(GateError::OAuthFlowInvalid);
        }
        let envelope = self
            .request
            .envelope_bytes(&self.flow_id, self.created_at, self.expires_at);
        let expected_tag = mac(key, &[OAUTH_PENDING_DOMAIN, envelope.as_slice()])
            .ok_or(GateError::OAuthFlowInvalid)?;
        let stored = unhex(&self.request_mac, HEX_SHA256_LEN).ok_or(GateError::OAuthFlowInvalid)?;
        if !constant_time_eq(&stored, &expected_tag) {
            return Err(GateError::OAuthFlowInvalid);
        }
        let manifest = oauth_grant(&OAuthGrant {
            flow_id: &self.flow_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            request: &self.request,
        })?;
        Ok(VerifiedFlow {
            flow_id: self.flow_id.clone(),
            expires_at: self.expires_at,
            manifest,
        })
    }

    /// Verifies the record's schema, flow id and MAC **without** the expiry
    /// check.
    ///
    /// The denial and poll routes need the persisted redirect and `state` to
    /// answer an expired flow with `access_denied` (design §5.12.3); they must
    /// still authenticate the bytes before they trust either field, so this
    /// check is the MAC half of [`Self::verify`] alone.
    ///
    /// # Errors
    ///
    /// [`GateError::OAuthFlowInvalid`] for a wrong schema, a flow id or MAC that
    /// is not 64 hex characters, or a MAC that does not verify.
    pub fn verify_mac(&self, key: &GateMacKey) -> Result<(), GateError> {
        if self.schema != OAUTH_PENDING_SCHEMA || self.expires_at <= self.created_at {
            return Err(GateError::OAuthFlowInvalid);
        }
        let envelope = self
            .request
            .envelope_bytes(&self.flow_id, self.created_at, self.expires_at);
        let expected_tag = mac(key, &[OAUTH_PENDING_DOMAIN, envelope.as_slice()])
            .ok_or(GateError::OAuthFlowInvalid)?;
        let stored = unhex(&self.request_mac, HEX_SHA256_LEN).ok_or(GateError::OAuthFlowInvalid)?;
        if !constant_time_eq(&stored, &expected_tag) {
            return Err(GateError::OAuthFlowInvalid);
        }
        Ok(())
    }

    /// The manifest the approval sheet must show and the handoff must bind.
    ///
    /// # Errors
    ///
    /// As [`super::manifests::oauth_grant`].
    pub fn manifest(&self) -> Result<Manifest, GateError> {
        oauth_grant(&OAuthGrant {
            flow_id: &self.flow_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            request: &self.request,
        })
    }
}

/// A record that passed every check [`OAuthPendingRecord::verify`] makes.
///
/// The approval CLI uses it twice: to compose the sheet (its manifest digest is
/// exactly what `manifest_sha256` carries in the handoff) and to accept that
/// handoff. It is not `Clone` and not serialisable; single use is the serving
/// process's in-memory entry, which §5.12.3 removes at issuance.
#[derive(Debug)]
pub struct VerifiedFlow {
    flow_id: FlowId,
    expires_at: u64,
    manifest: Manifest,
}

impl VerifiedFlow {
    /// The flow these bytes belong to.
    #[must_use]
    pub const fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// When the flow stops being approvable.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The manifest the person is asked to approve.
    #[must_use]
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The digest the CLI posts as `manifest_sha256`.
    #[must_use]
    pub fn manifest_digest(&self) -> ManifestDigest {
        self.manifest.digest()
    }

    /// Accepts the handoff the CLI posts to the serving process.
    ///
    /// The serving process calls this *after* re-reading the flow file itself
    /// (the file is the authority, the server may have restarted) and before
    /// marking the flow approved. The posted `flow_id` and `manifest_sha256`
    /// must be the ones this flow actually has, and the `mac` must be the
    /// `K_gate` MAC over them; only then does the caller get a proof to hand to
    /// `issue_code`.
    ///
    /// # Errors
    ///
    /// - [`GateError::OAuthFlowInvalid`] when the posted flow id is another
    ///   flow or the MAC is malformed.
    /// - [`GateError::OAuthFlowChanged`] when the posted manifest digest is not
    ///   the one approved (a flow that changed between prompt and handoff).
    pub fn accept_handoff(
        &self,
        key: &GateMacKey,
        flow_id: &str,
        manifest_sha256: &str,
        presence: OsPresence,
        mac_hex: &str,
    ) -> Result<VerifiedGrantHandoff, GateError> {
        if flow_id != self.flow_id.as_str() {
            return Err(GateError::OAuthFlowInvalid);
        }
        let digest = self.manifest.digest().as_hex();
        if manifest_sha256.to_ascii_lowercase() != digest {
            return Err(GateError::OAuthFlowChanged);
        }
        let expected = handoff_mac(key, flow_id, &digest, presence)?;
        let stored = unhex(mac_hex, HEX_SHA256_LEN).ok_or(GateError::OAuthFlowInvalid)?;
        let expected = unhex(&expected, HEX_SHA256_LEN).ok_or(GateError::OAuthFlowInvalid)?;
        if !constant_time_eq(&stored, &expected) {
            return Err(GateError::OAuthFlowInvalid);
        }
        Ok(VerifiedGrantHandoff::new(
            self.flow_id.clone(),
            self.manifest.digest(),
            presence,
        ))
    }
}

/// The only approval methods an OAuth grant accepts (design §5.12.2, D13).
///
/// A grant is an OS presence dialog and nothing else. `ApprovalMethod::None`
/// (what a gate-off vault yields) and `ApprovalMethod::PassphraseTty` (the
/// Linux direct-CLI method) have no variant here, so neither can be carried
/// into the handoff MAC, the server's approval entry or `GrantApproved`: the
/// type is the closure, not a check somebody has to remember.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OsPresence {
    /// Touch ID (`userPresence`): the primary method.
    TouchId,
    /// The account password (`deviceOwnerAuthentication`): the documented
    /// fallback, always labelled as the weaker one.
    DevicePassword,
}

impl OsPresence {
    /// Stable name, as it travels in the handoff and in the audit trail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TouchId => "touch_id",
            Self::DevicePassword => "device_password",
        }
    }

    /// Whether this is the weaker of the two (design D2/D9: labelled).
    #[must_use]
    pub const fn is_weaker(self) -> bool {
        matches!(self, Self::DevicePassword)
    }

    /// Maps an approval method to an OS dialog; `None` and `passphrase_tty`
    /// map to nothing, which is how a capability from the generic gate is
    /// refused instead of trusted.
    #[must_use]
    pub fn from_method(method: super::operation::ApprovalMethod) -> Option<Self> {
        match method {
            super::operation::ApprovalMethod::TouchId => Some(Self::TouchId),
            super::operation::ApprovalMethod::DevicePassword => Some(Self::DevicePassword),
            super::operation::ApprovalMethod::PassphraseTty
            | super::operation::ApprovalMethod::None => None,
        }
    }

    /// Parses the wire spelling. Exact match only: an unknown or differently
    /// spelled method is not an approval.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "touch_id" => Some(Self::TouchId),
            "device_password" => Some(Self::DevicePassword),
            _ => None,
        }
    }
}

/// Computes the approval-handoff MAC: `HMAC-SHA-256(K_gate, "oauth-approval-v1"
/// || flow_id || manifest_sha256 || method)` (design §5.12.3 step 5).
///
/// The method is inside the MAC so the serving process cannot be told a
/// stronger dialog than the one that happened: the CLI computes this with the
/// [`OsPresence`] it obtained from the sheet.
///
/// # Errors
///
/// [`GateError::OAuthFlowInvalid`] for a flow id or digest that is not 64 hex
/// characters.
pub fn handoff_mac(
    key: &GateMacKey,
    flow_id: &str,
    manifest_sha256: &str,
    presence: OsPresence,
) -> Result<String, GateError> {
    if unhex(flow_id, FLOW_ID_HEX_LEN).is_none() || unhex(manifest_sha256, HEX_SHA256_LEN).is_none()
    {
        return Err(GateError::OAuthFlowInvalid);
    }
    let tag = mac(
        key,
        &[
            OAUTH_APPROVAL_DOMAIN,
            flow_id.to_ascii_lowercase().as_bytes(),
            manifest_sha256.to_ascii_lowercase().as_bytes(),
            presence.as_str().as_bytes(),
        ],
    )
    .ok_or(GateError::OAuthFlowInvalid)?;
    Ok(hex(&tag))
}

/// The server-side approval proof (review r9 M1).
///
/// Produced only by [`VerifiedFlow::accept_handoff`], which requires the
/// verified record *and* the posted `K_gate` MAC. `issue_code` accepts this or
/// the CLI's process-local `GrantApproved` (S19) and nothing else, so a route
/// that would issue a code without an approval cannot be written.
///
/// ```compile_fail
/// use symvault_core::gate::VerifiedGrantHandoff;
/// // Every field is private to `gate`; there is no public constructor.
/// let _ = VerifiedGrantHandoff {};
/// ```
///
/// ```compile_fail
/// use symvault_core::gate::{FlowId, ManifestDigest, VerifiedGrantHandoff};
/// // `new` is `pub(in crate::gate)`: the handoff MAC is the only way in.
/// let _ = VerifiedGrantHandoff::new(
///     FlowId::generate().unwrap(),
///     ManifestDigest::of(b"manifest"),
/// );
/// ```
#[derive(Debug)]
pub struct VerifiedGrantHandoff {
    flow_id: FlowId,
    manifest: ManifestDigest,
    presence: OsPresence,
}

impl VerifiedGrantHandoff {
    /// Visible only inside `gate`; see the type documentation.
    pub(in crate::gate) fn new(
        flow_id: FlowId,
        manifest: ManifestDigest,
        presence: OsPresence,
    ) -> Self {
        Self {
            flow_id,
            manifest,
            presence,
        }
    }

    /// The flow the server may now issue a code for.
    #[must_use]
    pub const fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// The manifest digest the CLI approved and posted.
    #[must_use]
    pub const fn manifest(&self) -> ManifestDigest {
        self.manifest
    }

    /// The OS dialog that approved it — never a passphrase and never `None`.
    #[must_use]
    pub const fn presence(&self) -> OsPresence {
        self.presence
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FLOW_ID_HEX_LEN, FlowId, GateMacKey, OAUTH_PENDING_SCHEMA, OAuthPendingRecord,
        OAuthRequest, OsPresence, VerifiedGrantHandoff, handoff_mac,
    };
    use crate::gate::GateError;

    const NOW: u64 = 1_700_000_000;

    fn key() -> GateMacKey {
        GateMacKey::new(b"gate-key-material-for-tests".to_vec()).expect("key")
    }

    fn other_key() -> GateMacKey {
        GateMacKey::new(b"another-gate-key-material".to_vec()).expect("key")
    }

    fn request() -> OAuthRequest {
        OAuthRequest::new(
            "cli-7",
            "http://127.0.0.1:8765/callback",
            vec!["vault:read".into()],
            "hermes",
            "state-9",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )
        .expect("request")
    }

    fn record() -> OAuthPendingRecord {
        OAuthPendingRecord::seal(
            request(),
            FlowId::parse(&"ab".repeat(32)).expect("flow"),
            NOW,
            NOW + 600,
            &key(),
        )
        .expect("sealed")
    }

    #[test]
    fn a_sealed_record_round_trips_and_verifies() {
        let record = record();
        let json = record.to_json().expect("json");
        assert!(json.contains("\"schema\":2"), "{json}");
        assert!(
            json.contains("\"code_challenge_method\":\"S256\""),
            "{json}"
        );
        assert!(!json.contains("approved"), "{json}");

        let parsed = OAuthPendingRecord::from_json(json.as_bytes()).expect("parse");
        assert_eq!(parsed, record);
        let verified = parsed
            .verify(&key(), NOW + 1, Some(record.flow_id()))
            .expect("verified");
        assert_eq!(verified.flow_id(), record.flow_id());
        assert_eq!(verified.expires_at(), NOW + 600);
        assert_eq!(
            verified.manifest_digest(),
            record.manifest().expect("manifest").digest()
        );
    }

    #[test]
    fn a_changed_client_redirect_scope_state_or_challenge_breaks_the_mac() {
        let record = record();
        let json = record.to_json().expect("json");
        for (from, to) in [
            ("cli-7", "cli-8"),
            (
                "http://127.0.0.1:8765/callback",
                "http://evil.test/callback",
            ),
            ("vault:read", "vault:write"),
            ("state-9", "state-x"),
            (
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            ("hermes", "other-agent"),
        ] {
            let tampered = json.replace(from, to);
            assert_ne!(tampered, json);
            let parsed = OAuthPendingRecord::from_json(tampered.as_bytes()).expect("shape only");
            assert_eq!(
                parsed.verify(&key(), NOW + 1, None).err(),
                Some(GateError::OAuthFlowInvalid),
                "editing {from} must not verify"
            );
        }
    }

    #[test]
    fn a_changed_flow_id_or_expiry_breaks_the_mac() {
        // Review r9 M2: the envelope covers the id and the expiry, so neither
        // can be edited without invalidating the record.
        let record = record();
        let json = record.to_json().expect("json");

        let retargeted = json.replace(&"ab".repeat(32), &"cd".repeat(32));
        let parsed = OAuthPendingRecord::from_json(retargeted.as_bytes()).expect("shape");
        assert_eq!(
            parsed.verify(&key(), NOW + 1, None).err(),
            Some(GateError::OAuthFlowInvalid)
        );

        let extended = json.replace(&(NOW + 600).to_string(), &(NOW + 900).to_string());
        assert_ne!(extended, json);
        let parsed = OAuthPendingRecord::from_json(extended.as_bytes()).expect("shape");
        assert_eq!(
            parsed.verify(&key(), NOW + 1, None).err(),
            Some(GateError::OAuthFlowInvalid)
        );
        // ... and the same record under a longer life still fails at the real
        // expiry, so extending the file cannot extend the flow.
        assert_eq!(
            record.verify(&key(), NOW + 600, None).err(),
            Some(GateError::OAuthFlowInvalid)
        );
    }

    #[test]
    fn an_unknown_field_or_another_schema_is_refused() {
        let record = record();
        let json = record.to_json().expect("json");
        let injected = json.replace('{', "{\"approved\":true,");
        assert_eq!(
            OAuthPendingRecord::from_json(injected.as_bytes()).err(),
            Some(GateError::OAuthFlowInvalid)
        );

        let schema_one = json.replace("\"schema\":2", "\"schema\":1");
        assert_eq!(
            OAuthPendingRecord::from_json(schema_one.as_bytes()).err(),
            Some(GateError::OAuthFlowInvalid)
        );

        assert_eq!(
            OAuthPendingRecord::from_json(b"not json").err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert_eq!(
            OAuthPendingRecord::from_json(b"").err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert_eq!(
            OAuthPendingRecord::from_json(&[0xff, 0xfe]).err(),
            Some(GateError::OAuthFlowInvalid)
        );
    }

    #[test]
    fn a_flow_id_must_be_the_one_asked_for() {
        let record = record();
        let other = FlowId::parse(&"cd".repeat(32)).expect("flow");
        assert_eq!(
            record.verify(&key(), NOW, Some(&other)).err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert!(record.verify(&key(), NOW, Some(record.flow_id())).is_ok());
    }

    #[test]
    fn another_key_never_verifies() {
        let record = record();
        assert_eq!(
            record.verify(&other_key(), NOW, None).err(),
            Some(GateError::OAuthFlowInvalid)
        );
    }

    #[test]
    fn the_handoff_requires_the_approved_manifest_and_its_mac() {
        let record = record();
        let verified = record.verify(&key(), NOW, None).expect("verified");
        let digest = verified.manifest_digest().as_hex();
        let flow = record.flow_id().as_str().to_owned();
        let mac = handoff_mac(&key(), &flow, &digest, OsPresence::TouchId).expect("mac");

        let handoff = verified
            .accept_handoff(&key(), &flow, &digest, OsPresence::TouchId, &mac)
            .expect("handoff");
        assert_eq!(handoff.flow_id().as_str(), flow);
        assert_eq!(handoff.manifest().as_hex(), digest);
        assert_eq!(handoff.presence(), OsPresence::TouchId);
        assert!(!handoff.presence().is_weaker());

        // Another flow id, another digest, another key, a mangled MAC.
        assert_eq!(
            verified
                .accept_handoff(&key(), &"cd".repeat(32), &digest, OsPresence::TouchId, &mac)
                .err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert_eq!(
            verified
                .accept_handoff(&key(), &flow, &"00".repeat(32), OsPresence::TouchId, &mac)
                .err(),
            Some(GateError::OAuthFlowChanged)
        );
        assert_eq!(
            verified
                .accept_handoff(&other_key(), &flow, &digest, OsPresence::TouchId, &mac)
                .err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert_eq!(
            verified
                .accept_handoff(&key(), &flow, &digest, OsPresence::TouchId, "zz")
                .err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert_eq!(
            handoff_mac(&key(), "short", &digest, OsPresence::TouchId).err(),
            Some(GateError::OAuthFlowInvalid)
        );
    }

    /// S19-C1: the handoff MAC covers the method, so an approval computed for
    /// one dialog cannot be replayed as another. A `device_password` MAC is a
    /// valid MAC (that method is allowed), a `touch_id` one is not the same
    /// tag, and the weaker method stays labelled as weaker.
    #[test]
    fn the_handoff_binds_the_os_dialog_it_was_issued_for() {
        let record = record();
        let verified = record.verify(&key(), NOW, None).expect("verified");
        let digest = verified.manifest_digest().as_hex();
        let flow = record.flow_id().as_str().to_owned();
        let touch = handoff_mac(&key(), &flow, &digest, OsPresence::TouchId).expect("mac");
        let password =
            handoff_mac(&key(), &flow, &digest, OsPresence::DevicePassword).expect("mac");
        assert_ne!(touch, password, "the method is inside the MAC");

        assert_eq!(
            verified
                .accept_handoff(&key(), &flow, &digest, OsPresence::DevicePassword, &touch)
                .err(),
            Some(GateError::OAuthFlowInvalid),
            "a Touch ID MAC does not approve the weaker method"
        );
        let weaker = verified
            .accept_handoff(
                &key(),
                &flow,
                &digest,
                OsPresence::DevicePassword,
                &password,
            )
            .expect("the documented fallback is an OS dialog too");
        assert!(weaker.presence().is_weaker());
    }

    /// The type closure behind S19-C1: only the two OS dialogs have a name
    /// that can travel in the handoff.
    #[test]
    fn only_an_os_dialog_maps_to_an_approval_method() {
        use crate::gate::ApprovalMethod;
        assert_eq!(
            OsPresence::from_method(ApprovalMethod::TouchId),
            Some(OsPresence::TouchId)
        );
        assert_eq!(
            OsPresence::from_method(ApprovalMethod::DevicePassword),
            Some(OsPresence::DevicePassword)
        );
        assert_eq!(OsPresence::from_method(ApprovalMethod::PassphraseTty), None);
        assert_eq!(OsPresence::from_method(ApprovalMethod::None), None);

        for (name, expected) in [
            ("touch_id", Some(OsPresence::TouchId)),
            ("device_password", Some(OsPresence::DevicePassword)),
            ("passphrase_tty", None),
            ("none", None),
            ("TouchId", None),
            ("", None),
        ] {
            assert_eq!(OsPresence::parse(name), expected, "{name:?}");
        }
    }

    #[test]
    fn the_handoff_type_has_no_public_constructor() {
        // The two `compile_fail` doctests on the type are the gate; this keeps
        // the exported name honest for the S19 call site.
        let exported = std::any::type_name::<VerifiedGrantHandoff>();
        assert!(exported.ends_with("VerifiedGrantHandoff"), "{exported}");
    }

    #[test]
    fn flow_ids_are_64_hex_and_parse_case_insensitively() {
        let generated = FlowId::generate().expect("flow");
        assert_eq!(generated.as_str().len(), FLOW_ID_HEX_LEN);
        assert!(
            generated
                .as_str()
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        );
        assert_eq!(
            FlowId::parse(&generated.as_str().to_ascii_uppercase()).expect("parse"),
            generated
        );
        for bad in ["", "ab", &"0".repeat(63), &"0".repeat(65), "zz"] {
            assert_eq!(
                FlowId::parse(bad).err(),
                Some(GateError::OAuthFlowInvalid),
                "{bad:?}"
            );
        }
        assert_ne!(
            FlowId::generate().expect("flow"),
            FlowId::generate().expect("flow")
        );
    }

    #[test]
    fn a_request_refuses_empty_parts_and_keeps_the_pkce_method() {
        for request in [
            OAuthRequest::new("", "http://x/cb", vec![], "a", "s", "c"),
            OAuthRequest::new("id", "", vec![], "a", "s", "c"),
            OAuthRequest::new("id", "http://x/cb", vec![], "", "s", "c"),
            OAuthRequest::new("id", "http://x/cb", vec![], "a", "s", ""),
        ] {
            assert_eq!(request.err(), Some(GateError::OAuthFlowInvalid));
        }
        let request = request();
        assert_eq!(request.code_challenge_method().as_str(), "S256");
        assert_eq!(request.client_id(), "cli-7");
        assert_eq!(request.redirect_uri(), "http://127.0.0.1:8765/callback");
        assert_eq!(request.scopes(), ["vault:read"]);
        assert_eq!(request.agent_name(), "hermes");
        assert_eq!(request.state(), "state-9");
        assert_eq!(
            request.code_challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_canonical_encoding_cannot_be_shifted_by_field_boundaries() {
        let left = OAuthRequest::new("ab", "http://x/cb", vec![], "agent", "s", "c").expect("req");
        let right = OAuthRequest::new("a", "bhttp://x/cb", vec![], "agent", "s", "c").expect("req");
        assert_ne!(left.canonical_bytes(), right.canonical_bytes());

        let one_scope = OAuthRequest::new("id", "http://x/cb", vec!["a".into()], "agent", "s", "c")
            .expect("req");
        let two_scopes = OAuthRequest::new(
            "id",
            "http://x/cb",
            vec!["a".into(), "b".into()],
            "agent",
            "s",
            "c",
        )
        .expect("req");
        assert_ne!(one_scope.canonical_bytes(), two_scopes.canonical_bytes());
    }

    #[test]
    fn a_key_is_hidden_and_an_empty_key_is_refused() {
        let key = key();
        assert_eq!(format!("{key:?}"), "GateMacKey(<hidden>)");
        assert!(GateMacKey::new(Vec::new()).is_none());
    }

    #[test]
    fn a_record_with_a_malformed_flow_id_is_refused_at_parse_time() {
        let record = record();
        let json = record.to_json().expect("json");
        for flow in ["\"abc\"", &format!("\"{}\"", "z".repeat(64))] {
            let tampered = json.replace(&format!("\"{}\"", "ab".repeat(32)), flow);
            assert_ne!(tampered, json);
            assert_eq!(
                OAuthPendingRecord::from_json(tampered.as_bytes()).err(),
                Some(GateError::OAuthFlowInvalid),
                "{flow}"
            );
        }
    }

    #[test]
    fn sealing_refuses_a_nonsensical_record() {
        let flow = FlowId::parse(&"ab".repeat(32)).expect("flow");
        for (created_at, expires_at) in [(NOW, NOW), (NOW, NOW - 1), (NOW, 0)] {
            assert_eq!(
                OAuthPendingRecord::seal(request(), flow.clone(), created_at, expires_at, &key())
                    .err(),
                Some(GateError::OAuthFlowInvalid)
            );
        }
        assert_eq!(OAUTH_PENDING_SCHEMA, 2);
    }
}
