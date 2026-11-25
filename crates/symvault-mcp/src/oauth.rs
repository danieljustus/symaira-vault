use std::{collections::HashMap, path::PathBuf, sync::Arc, sync::Mutex};

use serde::Deserialize;
use symvault_core::gate::{
    FlowId, GateError, GateMacKey, OAuthPendingRecord, OAuthRequest, OsPresence,
    VerifiedGrantHandoff,
};
use symvault_store::token_registry::{self, NewToken};
use time::{Duration, OffsetDateTime};

use crate::http::HttpResponse;
use crate::oauth_pending::{
    is_allowed_redirect_uri, live_count, read_record_bytes, read_verified, remove_record,
    revalidate_request, sweep_expired_except, unix_seconds, valid_client_id, write_record,
};

const AUTH_CODE_TTL: Duration = Duration::minutes(5);
const ACCESS_TOKEN_TTL: Duration = Duration::hours(24);
const REFRESH_TOKEN_TTL: Duration = Duration::hours(720);
const MAX_BROWSER_CONSENTS: usize = 256;
/// How long an approved flow waits for its one poll (design §5.12.3 step 5).
const APPROVAL_TTL: Duration = Duration::seconds(60);

type ConsentFn = dyn Fn(&str, &str) -> crate::http::OAuthConsentDecision + Send + Sync;

#[derive(Deserialize)]
struct RegistrationRequest {
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
}

#[derive(Clone)]
struct PendingCode {
    client_id: String,
    /// The approved redirect: `/token` must name exactly this (design §5.12.3
    /// step 6).
    redirect_uri: String,
    code_challenge: String,
    expires_at: OffsetDateTime,
    /// The digest of the grant that approved this code. It becomes the issued
    /// token's `approved_manifest_hash`, which every refresh must carry
    /// unchanged (design §5.12.1 row 6, review S19-I2).
    approved_manifest_hash: String,
}

/// The in-memory approval an approve POST puts in place: the verified handoff
/// and the moment it stops waiting for its poll.
///
/// The record on disk never carries approval state, so there is no
/// `approved_*` field to forge; this entry is the only place an approval
/// exists, it is single use (removed by the poll that issues) and it expires.
struct StoredApproval {
    handoff: VerifiedGrantHandoff,
    expires_at: OffsetDateTime,
}

pub(super) struct OAuthState {
    root: PathBuf,
    agent_name: String,
    codes: Mutex<HashMap<String, PendingCode>>,
    approvals: Mutex<HashMap<String, StoredApproval>>,
    consent: Box<ConsentFn>,
    /// `K_gate`, the Data-Protection key the signed CLI reads (§4.3). Without
    /// it no flow can be persisted and `GET /authorize` answers `server_error`:
    /// a flow that no process could approve is worse than no flow.
    gate_key: Option<Arc<GateMacKey>>,

    access_token_ttl: Duration,
    refresh_token_ttl: Duration,
}

pub(super) enum OAuthResponse {
    Http(HttpResponse),
    Redirect(String),
}

impl OAuthState {
    pub(super) fn new(root: PathBuf, agent_name: String, consent: Box<ConsentFn>) -> Self {
        Self {
            root,
            agent_name,
            codes: Mutex::new(HashMap::new()),
            approvals: Mutex::new(HashMap::new()),
            consent,
            gate_key: None,
            access_token_ttl: ACCESS_TOKEN_TTL,
            refresh_token_ttl: REFRESH_TOKEN_TTL,
        }
    }

    /// Supplies `K_gate`; the only way a flow can be persisted and approved.
    #[must_use]
    pub(super) fn with_gate_key(mut self, key: Option<Arc<GateMacKey>>) -> Self {
        self.gate_key = key;
        self
    }

    pub(super) fn with_token_ttls(
        mut self,
        ttls: crate::http::OAuthTokenTtls,
    ) -> Result<Self, std::io::Error> {
        let convert = |ttl: std::time::Duration| {
            if ttl.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "OAuth token TTL must be positive",
                ));
            }
            Duration::try_from(ttl)
                .ok()
                .filter(|ttl| OffsetDateTime::now_utc().checked_add(*ttl).is_some())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "OAuth token TTL exceeds supported duration",
                    )
                })
        };
        self.access_token_ttl = convert(ttls.access_token_ttl)?;
        self.refresh_token_ttl = convert(ttls.refresh_token_ttl)?;
        Ok(self)
    }

    /// Drops expired approval entries; called on every route that reads them.
    fn purge_approvals(&self, now: OffsetDateTime) {
        if let Ok(mut approvals) = self.approvals.lock() {
            approvals.retain(|_, approval| approval.expires_at >= now);
        }
    }
}

/// Handles the Go-backed DCR, authorization-code, PKCE, token, refresh, and
/// authorization-server discovery routes. The caller supplies human consent.
#[allow(clippy::too_many_arguments)]
pub(super) fn handle(
    state: &OAuthState,
    method: &str,
    path_and_query: &str,
    content_type: &str,
    origin: &str,
    host: &str,
    body: &str,
    local: std::net::SocketAddr,
    secure: bool,
) -> Option<OAuthResponse> {
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, ""), |(path, query)| (path, query));
    let head_only = method == "HEAD";
    let method = if head_only
        && matches!(
            path,
            "/.well-known/oauth-authorization-server" | "/mcp/oauth/authorize"
        ) {
        "GET"
    } else {
        method
    };
    let now = OffsetDateTime::now_utc();
    if path == "/.well-known/oauth-authorization-server" {
        return Some(if matches!(method, "GET" | "HEAD") {
            OAuthResponse::Http(discovery_response(local, secure))
        } else {
            OAuthResponse::Http(super::http::method_not_allowed("GET, HEAD"))
        });
    }
    if !matches!(
        path,
        "/oauth/register"
            | "/mcp/oauth/authorize"
            | "/mcp/oauth/authorize/confirm"
            | "/mcp/oauth/authorize/poll"
            | "/mcp/oauth/approval"
            | "/mcp/oauth/token"
    ) {
        return None;
    }
    let required_method = if matches!(path, "/mcp/oauth/authorize" | "/mcp/oauth/authorize/poll") {
        "GET"
    } else {
        "POST"
    };
    if method != required_method {
        return Some(OAuthResponse::Http(super::http::method_not_allowed(
            if required_method == "GET" {
                "GET, HEAD"
            } else {
                "POST"
            },
        )));
    }
    if !super::http::allowed_origin_for_transport(origin, host, secure) {
        return Some(OAuthResponse::Http(origin_error()));
    }
    match (path, method) {
        ("/oauth/register", "POST") => Some(register(state, content_type, body, now)),
        ("/mcp/oauth/authorize", "GET" | "HEAD") => {
            Some(authorize_request(state, query, now, head_only))
        }
        ("/mcp/oauth/authorize/confirm", "POST") => Some(confirm(state, content_type, body, now)),
        ("/mcp/oauth/authorize/poll", "GET" | "HEAD") => Some(poll(state, query, now)),
        ("/mcp/oauth/approval", "POST") => Some(approval(state, content_type, body, now)),
        ("/mcp/oauth/token", "POST") => Some(token(state, body, now)),
        _ => Some(OAuthResponse::Http(error(405, "invalid_request"))),
    }
}

fn register(
    state: &OAuthState,
    content_type: &str,
    body: &str,
    now: OffsetDateTime,
) -> OAuthResponse {
    let redirects = match validate_registration(content_type, body) {
        Ok(redirects) => redirects,
        Err(error_name) => return OAuthResponse::Http(error(400, error_name)),
    };
    let client = match token_registry::register_oauth_client(&state.root, redirects, now) {
        Ok(client) => client,
        Err(symvault_store::StoreError::Limit { .. }) => {
            return OAuthResponse::Http(error(429, "server_error"));
        }
        Err(_) => return OAuthResponse::Http(error(500, "server_error")),
    };
    let body = serde_json::json!({
        "client_id": client.client_id,
        "client_id_issued_at": now.unix_timestamp(),
        "client_secret_expires_at": 0,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "redirect_uris": client.redirect_uris,
    });
    OAuthResponse::Http(json_response(201, body))
}

#[cfg(test)]
fn authorize(state: &OAuthState, query: &str, now: OffsetDateTime) -> OAuthResponse {
    authorize_request(state, query, now, false)
}

fn authorize_request(
    state: &OAuthState,
    query: &str,
    now: OffsetDateTime,
    head_only: bool,
) -> OAuthResponse {
    let Some(parameters) = parse_form(query) else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let client_id = parameters.get("client_id").map_or("", String::as_str);
    let redirect_uri = parameters.get("redirect_uri").map_or("", String::as_str);
    let challenge = parameters.get("code_challenge").map_or("", String::as_str);
    let state_value = parameters.get("state").map_or("", String::as_str);
    if parameters.get("response_type").map(String::as_str) != Some("code")
        || client_id.is_empty()
        || redirect_uri.is_empty()
        || challenge.is_empty()
    {
        return OAuthResponse::Http(error_description(
            400,
            "invalid_request",
            "response_type=code, client_id, redirect_uri and code_challenge are required",
        ));
    }
    if parameters.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return OAuthResponse::Http(error_description(
            400,
            "invalid_request",
            "only S256 code_challenge_method is supported",
        ));
    }
    if parameters
        .get("scope")
        .is_some_and(|requested| !requested.is_empty())
    {
        return OAuthResponse::Http(error(400, "invalid_scope"));
    }
    let client = match token_registry::get_oauth_client(&state.root, client_id, now) {
        Ok(Some(client)) => client,
        Ok(None) | Err(_) => {
            let mut response = error_description(
                400,
                "invalid_client",
                "unknown client_id; register via POST /oauth/register first",
            );
            response.headers.push(("WWW-Authenticate", "Bearer realm=\"symaira\",error=\"invalid_client\",error_description=\"unknown client_id; register via POST /oauth/register first\""));
            return OAuthResponse::Http(response);
        }
    };
    if client.client_id != client_id || !valid_client_id(client_id) {
        return OAuthResponse::Http(error(400, "invalid_client"));
    }
    if !is_allowed_redirect_uri(redirect_uri, &client.redirect_uris) {
        return OAuthResponse::Http(error_description(
            400,
            "invalid_redirect_uri",
            "redirect_uri does not match registered redirect URIs",
        ));
    }
    // HEAD inspects the validated route without prompting, registering a
    // browser ticket or issuing an authorization code. HTML HEAD framing
    // omits Content-Length because this route supplies no representation.
    if head_only {
        return OAuthResponse::Http(html_response(200, ""));
    }
    // The consent hook can deny or hand the request to the browser page; it
    // cannot approve, so this path never issues a code (design §5.12.2).
    match (state.consent)(client_id, redirect_uri) {
        crate::http::OAuthConsentDecision::Denied => {
            OAuthResponse::Http(error(403, "access_denied"))
        }
        crate::http::OAuthConsentDecision::Pending => {
            start_browser_consent(state, client_id, redirect_uri, state_value, challenge, now)
        }
    }
}

/// The capability `issue_code` accepts (design §5.12.2; review r9 M1).
///
/// Built only from a [`VerifiedGrantHandoff`] — which only
/// `VerifiedFlow::accept_handoff` produces, after the record MAC, the approved
/// manifest digest, the **OS-dialog method** and the posted `K_gate` MAC all
/// verified — together with the record the serving process re-read. There is no
/// boolean constructor, no serialisation and no public accessor that yields this
/// type, so a route that would issue a code without an approval cannot be
/// written. S19-C1: the method it carries can only be `touch_id` or
/// `device_password`, so a gate-off `none` or a `passphrase_tty` answer can
/// never reach `issue_code`.
///
/// ```compile_fail
/// use symvault_mcp::oauth::GrantApproved;
/// let _ = GrantApproved;
/// ```
pub(super) struct GrantApproved {
    flow_id: FlowId,
    request: OAuthRequest,
    presence: OsPresence,
    /// Hex of the manifest digest the handoff proved; carried into the issued
    /// token as its `approved_manifest_hash` (review S19-I2).
    manifest_sha256: String,
}

impl GrantApproved {
    /// Binds the verified handoff to the record it was computed from.
    fn from_handoff(
        record: &OAuthPendingRecord,
        handoff: VerifiedGrantHandoff,
    ) -> Result<Self, GateError> {
        if handoff.flow_id() != record.flow_id() {
            return Err(GateError::OAuthFlowInvalid);
        }
        if record.manifest()?.digest() != handoff.manifest() {
            return Err(GateError::OAuthFlowChanged);
        }
        Ok(Self {
            flow_id: handoff.flow_id().clone(),
            request: record.request().clone(),
            presence: handoff.presence(),
            manifest_sha256: handoff.manifest().as_hex(),
        })
    }

    /// The persisted request the code is issued for — never a caller's copy.
    fn request(&self) -> &OAuthRequest {
        &self.request
    }

    /// The flow this code consumes.
    fn flow_id(&self) -> &FlowId {
        &self.flow_id
    }

    /// The OS dialog the person answered (never `none`, never a passphrase).
    #[allow(dead_code)] // read by the audit-facing tests and the next slice
    fn presence(&self) -> OsPresence {
        self.presence
    }

    /// The digest of the manifest the handoff proved: what the issued token
    /// records as its approved grant (design §5.12.1 row 6, review S19-I2).
    fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
}

/// Issues one authorization code for an approved flow.
///
/// The only caller is the poll that redeems an approval, and the only argument
/// it can pass is a [`GrantApproved`]. Everything the code is bound to — client,
/// redirect, `state`, S256 challenge — comes from the persisted record, so no
/// other source can contribute a challenge (design §5.12.3 steps 5–6).
fn issue_code(state: &OAuthState, approved: &GrantApproved, now: OffsetDateTime) -> OAuthResponse {
    let request = approved.request();
    let mut random = [0_u8; 16];
    if getrandom::fill(&mut random).is_err() {
        return OAuthResponse::Http(error(500, "server_error"));
    }
    let code = encode_hex(&random);
    let Ok(mut codes) = state.codes.lock() else {
        return OAuthResponse::Http(error(500, "server_error"));
    };
    codes.insert(
        code.clone(),
        PendingCode {
            client_id: request.client_id().to_owned(),
            redirect_uri: request.redirect_uri().to_owned(),
            code_challenge: request.code_challenge().to_owned(),
            expires_at: now + AUTH_CODE_TTL,
            approved_manifest_hash: approved.manifest_sha256().to_owned(),
        },
    );
    OAuthResponse::Redirect(redirect_uri_with_code(
        request.redirect_uri(),
        &code,
        request.state(),
    ))
}

/// Persists the whole request and renders the page that waits for approval
/// (design §5.12.3). Nothing in memory outlives the request.
fn start_browser_consent(
    state: &OAuthState,
    client_id: &str,
    redirect_uri: &str,
    state_value: &str,
    challenge: &str,
    now: OffsetDateTime,
) -> OAuthResponse {
    let Some(key) = state.gate_key.as_deref() else {
        // Without `K_gate` no record can be sealed or verified, so no flow can
        // exist; refusing is the fail-closed answer (see the field comment).
        return OAuthResponse::Http(error(503, "server_error"));
    };
    let now_unix = unix_seconds(now);
    if live_count(&state.root, now_unix) >= MAX_BROWSER_CONSENTS {
        return OAuthResponse::Http(error(503, "server_error"));
    }
    let Ok(flow_id) = FlowId::generate() else {
        return OAuthResponse::Http(error(500, "server_error"));
    };
    let Ok(request) = OAuthRequest::new(
        client_id,
        redirect_uri,
        Vec::new(),
        state.agent_name.as_str(),
        state_value,
        challenge,
    ) else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let Ok(expires_at) = u64::try_from((now + AUTH_CODE_TTL).unix_timestamp()) else {
        return OAuthResponse::Http(error(500, "server_error"));
    };
    let Ok(record) = OAuthPendingRecord::seal(request, flow_id.clone(), now_unix, expires_at, key)
    else {
        return OAuthResponse::Http(error(500, "server_error"));
    };
    if write_record(&state.root, &record).is_err() {
        return OAuthResponse::Http(error(500, "server_error"));
    }
    OAuthResponse::Http(html_response(200, &consent_page(&flow_id, &record, "")))
}

/// The poll the consent page runs every 2 s (design §5.12.3).
///
/// `202` while the flow waits, one `302` with the code when an approval exists,
/// and `400 invalid_request` for every flow that is unknown, consumed or no
/// longer authenticated. An expired flow is answered with `access_denied` and
/// swept.
fn poll(state: &OAuthState, query: &str, now: OffsetDateTime) -> OAuthResponse {
    state.purge_approvals(now);
    let Some(parameters) = parse_form(query) else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let flow_id = match parameters
        .get("flow_id")
        .map(|flow| FlowId::parse(flow))
        .transpose()
    {
        Ok(Some(flow_id)) => flow_id,
        Ok(None) | Err(_) => return OAuthResponse::Http(error(400, "invalid_request")),
    };
    let Some(key) = state.gate_key.as_deref() else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    // Review S19-M4: every poll sweeps the directory of expired and unparseable
    // flows, not only the one it was asked about (design §5.12.3). The target
    // stays: an expired flow still owes its own `access_denied` answer.
    sweep_expired_except(&state.root, unix_seconds(now), Some(&flow_id));
    // Single use: the approval is taken before anything can fail, so a second
    // poll — or a poll racing the first — finds nothing to issue from.
    let approval = state
        .approvals
        .lock()
        .ok()
        .and_then(|mut approvals| approvals.remove(flow_id.as_str()));

    let bytes = match read_record_bytes(&state.root, &flow_id) {
        Ok(bytes) => bytes,
        Err(_) => {
            let _ = remove_record(&state.root, &flow_id);
            return OAuthResponse::Http(error(400, "invalid_request"));
        }
    };
    let Ok(record) = OAuthPendingRecord::from_json(&bytes) else {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    // The redirect and the `state` are only answerable once the bytes are
    // authenticated; otherwise an edited file would choose where the browser
    // goes.
    if record.verify_mac(key).is_err() || record.flow_id() != &flow_id {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Http(error(400, "invalid_request"));
    }
    if record.expires_at() <= unix_seconds(now) {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Redirect(redirect_uri_with_error(
            record.request().redirect_uri(),
            "access_denied",
            record.request().state(),
        ));
    }
    // Review S19-I4: the persisted request is revalidated against the live
    // client registry on every poll, not only by the approval CLI before the
    // prompt. A client removed, expired or re-registered with another redirect
    // after the handoff can therefore not receive a code.
    if let Err(refusal) = revalidate_request(&state.root, record.request(), now) {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Http(error(400, refusal.reason()));
    }
    let Some(approval) = approval else {
        return OAuthResponse::Http(pending_response());
    };
    let approved = match GrantApproved::from_handoff(&record, approval.handoff) {
        Ok(approved) => approved,
        Err(refusal) => {
            // The bytes changed between the approval and the poll: the flow is
            // consumed and no code exists.
            let _ = remove_record(&state.root, &flow_id);
            return OAuthResponse::Http(error(409, refusal.reason()));
        }
    };
    // Consume the file before issuing so a losing race cannot issue twice.
    if remove_record(&state.root, approved.flow_id()).is_err() {
        return OAuthResponse::Http(error(500, "server_error"));
    }
    issue_code(state, &approved, now)
}

/// `POST /mcp/oauth/approval`: the serving process's half of the handoff
/// (design §5.12.3 step 5).
///
/// The record is re-read from disk — the server may have restarted since the
/// `GET` — and the posted `K_gate` MAC must verify over the approved digest.
/// Only then does an approval exist, in memory, for one poll.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalPost {
    flow_id: String,
    manifest_sha256: String,
    /// The OS dialog the person answered (`touch_id` / `device_password`).
    /// Required: a handoff that does not name a dialog approves nothing.
    method: String,
    mac: String,
}

fn approval(
    state: &OAuthState,
    content_type: &str,
    body: &str,
    now: OffsetDateTime,
) -> OAuthResponse {
    if !super::http::is_json_content_type(content_type) {
        return OAuthResponse::Http(error(400, "invalid_request"));
    }
    let Ok(post) = serde_json::from_str::<ApprovalPost>(body) else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let Ok(flow_id) = FlowId::parse(&post.flow_id) else {
        return OAuthResponse::Http(error(400, "oauth_flow_invalid"));
    };
    // S19-C1: an OAuth grant is an OS presence dialog and nothing else. A
    // handoff naming `none` (a gate-off vault) or `passphrase_tty` (the Linux
    // direct-CLI method) approves nothing and leaves the flow pending, so the
    // person can approve it at a Mac that can show the sheet.
    let Some(presence) = OsPresence::parse(&post.method) else {
        return OAuthResponse::Http(error(403, "approval_unavailable"));
    };
    let Some(key) = state.gate_key.as_deref() else {
        return OAuthResponse::Http(error(400, "oauth_flow_invalid"));
    };
    let (record, verified) = match read_verified(&state.root, &flow_id, key, unix_seconds(now)) {
        Ok(pair) => pair,
        Err(_) => {
            let _ = remove_record(&state.root, &flow_id);
            return OAuthResponse::Http(error(400, "oauth_flow_invalid"));
        }
    };
    // Review S19-I4: the server revalidates the request it is about to approve
    // itself (client still registered and unexpired, the exact registered
    // redirect, the scope rule) instead of trusting the CLI's earlier verdict.
    if let Err(refusal) = revalidate_request(&state.root, record.request(), now) {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Http(error(400, refusal.reason()));
    }
    let handoff = match verified.accept_handoff(
        key,
        &post.flow_id,
        &post.manifest_sha256,
        presence,
        &post.mac,
    ) {
        Ok(handoff) => handoff,
        Err(GateError::OAuthFlowChanged) => {
            // The CLI approved a digest these bytes do not have: the flow is
            // consumed and will never issue.
            let _ = remove_record(&state.root, &flow_id);
            return OAuthResponse::Http(error(409, "oauth_flow_changed"));
        }
        Err(_) => {
            // A POST MAC that does not verify approves nothing; the flow stays
            // pending so the person can run the approval again (nothing was
            // granted and no poll can issue without an approval entry).
            return OAuthResponse::Http(error(400, "oauth_flow_invalid"));
        }
    };
    state.purge_approvals(now);
    let Ok(mut approvals) = state.approvals.lock() else {
        return OAuthResponse::Http(error(500, "server_error"));
    };
    approvals.insert(
        flow_id.as_str().to_owned(),
        StoredApproval {
            handoff,
            expires_at: now + APPROVAL_TTL,
        },
    );
    OAuthResponse::Http(json_response(
        200,
        serde_json::json!({ "status": "approved" }),
    ))
}

/// `202` + `Cache-Control: no-store` for a flow that is still waiting.
fn pending_response() -> HttpResponse {
    HttpResponse {
        status: 202,
        headers: vec![
            ("Content-Type", "application/json"),
            ("Cache-Control", "no-store"),
        ],
        body: b"{\"status\":\"pending\"}\n".to_vec(),
    }
}

fn confirm(
    state: &OAuthState,
    content_type: &str,
    body: &str,
    now: OffsetDateTime,
) -> OAuthResponse {
    if !content_type.split(';').next().is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    }) {
        return OAuthResponse::Http(error(400, "invalid_request"));
    }
    let Some(parameters) = parse_form(body) else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let decision = parameters.get("decision").map(String::as_str);
    if decision.is_some_and(|decision| !matches!(decision, "approve" | "deny")) {
        return OAuthResponse::Http(error(400, "invalid_request"));
    }
    let flow_id = match parameters
        .get("flow_id")
        .map(|flow| FlowId::parse(flow))
        .transpose()
    {
        Ok(Some(flow_id)) => flow_id,
        Ok(None) | Err(_) => return OAuthResponse::Http(error(400, "invalid_request")),
    };
    let Some(key) = state.gate_key.as_deref() else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let bytes = match read_record_bytes(&state.root, &flow_id) {
        Ok(bytes) => bytes,
        Err(_) => return OAuthResponse::Http(error(400, "invalid_request")),
    };
    let Ok(record) = OAuthPendingRecord::from_json(&bytes) else {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    if record.verify_mac(key).is_err() || record.flow_id() != &flow_id {
        let _ = remove_record(&state.root, &flow_id);
        return OAuthResponse::Http(error(400, "invalid_request"));
    }
    if decision != Some("deny") {
        // Design §5.12.2/§5.12.3: this route can never approve. It says how a
        // person can approve, and issues nothing.
        return OAuthResponse::Http(error_description(
            403,
            "access_denied",
            "grant approval needs the Symaira Vault approval prompt; run `symvault mcp oauth approve --flow <id>` in a terminal. This page can only deny.",
        ));
    }
    let _ = remove_record(&state.root, &flow_id);
    if record.expires_at() <= unix_seconds(now) {
        return OAuthResponse::Redirect(redirect_uri_with_error(
            record.request().redirect_uri(),
            "access_denied",
            record.request().state(),
        ));
    }
    OAuthResponse::Redirect(redirect_uri_with_error(
        record.request().redirect_uri(),
        "access_denied",
        record.request().state(),
    ))
}

/// The consent page: what is being authorized, the `flow_id`, the command that
/// approves it, a deny button and the poll (design §5.12.3).
fn consent_page(flow_id: &FlowId, record: &OAuthPendingRecord, error_text: &str) -> String {
    let request = record.request();
    let poll = format!("/mcp/oauth/authorize/poll?flow_id={flow_id}");
    let script = CONSENT_POLL_SCRIPT.replace("{poll}", &poll);
    // No passphrase field: only the vault's own approval prompt may approve a
    // grant (design §5.12.4), so this page can only deny.
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Symaira Vault consent</title></head><body><main><h1>Authorize MCP client</h1><p>Client: {}</p><p>Agent: {}</p><p>Redirect: {}</p><p>Flow: {}</p><p>This client requests full access to this agent's tools.</p><p>{}</p><p>Approving needs the Symaira Vault approval prompt (Touch ID or your account password), which this server cannot show. In a terminal on this Mac, run:</p><pre>symvault mcp oauth approve --flow {}</pre><p>This page continues on its own once the request is approved.</p><form method=\"POST\" action=\"/mcp/oauth/authorize/confirm\"><input type=\"hidden\" name=\"flow_id\" value=\"{}\"><button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>{}</main></body></html>",
        html_escape(request.client_id()),
        html_escape(request.agent_name()),
        html_escape(&redirect_host(request.redirect_uri())),
        html_escape(flow_id.as_str()),
        html_escape(error_text),
        html_escape(flow_id.as_str()),
        html_escape(flow_id.as_str()),
        script
    )
}

/// The page's 2-s poll. `{poll}` is a validated 64-hex flow id, so nothing a
/// user typed reaches the script.
const CONSENT_POLL_SCRIPT: &str = "<script>(function(){var u='{poll}';var t=setInterval(function(){fetch(u,{cache:'no-store',redirect:'manual'}).then(function(r){if(r.status===202){return;}clearInterval(t);if(r.status===0||r.type==='opaqueredirect'){window.location=u;}}).catch(function(){clearInterval(t);});},2000);})();</script>";

/// The redirect's host[:port] only — never a path, a query or a fragment, so the
/// page cannot be used to show or leak an arbitrary target (design §5.12.3).
fn redirect_host(uri: &str) -> String {
    let rest = uri.split_once(':').map_or(uri, |(_, rest)| rest);
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    authority.to_owned()
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn html_response(status: u16, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![
            ("Content-Type", "text/html; charset=utf-8"),
            ("Cache-Control", "no-store"),
        ],
        body: body.as_bytes().to_vec(),
    }
}

fn token(state: &OAuthState, body: &str, now: OffsetDateTime) -> OAuthResponse {
    let Some(parameters) = parse_form(body) else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    match parameters.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(code) = parameters.get("code") else {
                return OAuthResponse::Http(error(400, "invalid_grant"));
            };
            // Like Go's code store, take before verifier checks: every attempt is single-use.
            let Ok(mut codes) = state.codes.lock() else {
                return OAuthResponse::Http(error(500, "server_error"));
            };
            let Some(pending) = codes.remove(code) else {
                return OAuthResponse::Http(error(400, "invalid_grant"));
            };
            // Design §5.12.3 step 6: redemption is bound to the approved
            // redirect as well as the persisted challenge.
            let Some(redirect_uri) = parameters
                .get("redirect_uri")
                .filter(|redirect_uri| !redirect_uri.is_empty())
            else {
                return OAuthResponse::Http(error(400, "invalid_grant"));
            };
            if redirect_uri != &pending.redirect_uri
                || now > pending.expires_at
                || !parameters.get("code_verifier").is_some_and(|verifier| {
                    token_registry::verify_s256_code_verifier(verifier, &pending.code_challenge)
                })
            {
                return OAuthResponse::Http(error(400, "invalid_grant"));
            }
            let label = format!("oauth-{}", &pending.client_id[..8]);
            // Go's CreateWithRefresh stamps CurrentToolRegistryHash.
            let Ok(registry_hash) = crate::toolhash::current_tool_registry_hash() else {
                return OAuthResponse::Http(error(500, "server_error"));
            };
            let new = NewToken {
                label: &label,
                allowed_tools: vec!["*".into()],
                agent_name: &state.agent_name,
                ttl: Some(state.access_token_ttl),
                tool_registry_hash: &registry_hash,
                // The token descends from the grant that approved its code, and
                // every later refresh must keep this digest (T-O8).
                approved_manifest_hash: Some(&pending.approved_manifest_hash),
            };
            match token_registry::create_with_refresh(
                &state.root,
                &new,
                Some(state.refresh_token_ttl),
                now,
            ) {
                Ok((record, access, refresh)) => {
                    OAuthResponse::Http(token_response(&record, access, refresh, now))
                }
                Err(_) => OAuthResponse::Http(error(500, "server_error")),
            }
        }
        Some("refresh_token") => {
            let Some(refresh) = parameters
                .get("refresh_token")
                .filter(|refresh| !refresh.is_empty())
            else {
                return OAuthResponse::Http(error_description(
                    400,
                    "invalid_request",
                    "refresh_token is required",
                ));
            };
            let Ok(registry_hash) = crate::toolhash::current_tool_registry_hash() else {
                return OAuthResponse::Http(error(500, "server_error"));
            };
            // Only a pair that descends from an approved grant refreshes here;
            // the lineage is carried over unchanged (review S19-I2).
            match token_registry::rotate_oauth_refresh_token_with_access_ttl(
                &state.root,
                refresh,
                state.access_token_ttl,
                &registry_hash,
                now,
            ) {
                Ok((record, access, refresh)) => {
                    OAuthResponse::Http(token_response(&record, access, refresh, now))
                }
                Err(_) => OAuthResponse::Http(json_response(
                    400,
                    serde_json::json!({
                        "error": "invalid_grant",
                        "error_description": "invalid or expired refresh token",
                    }),
                )),
            }
        }
        _ => OAuthResponse::Http(error(400, "unsupported_grant_type")),
    }
}

fn token_response(
    token: &token_registry::TokenRecord,
    access: String,
    refresh: String,
    now: OffsetDateTime,
) -> HttpResponse {
    let expires_in = token
        .expires_at
        .as_deref()
        .and_then(|value| {
            OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
        })
        .map_or(0, |expires_at| (expires_at - now).whole_seconds().max(0));
    json_response(
        200,
        serde_json::json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_token": refresh,
        }),
    )
}

fn validate_registration(content_type: &str, body: &str) -> Result<Vec<String>, &'static str> {
    if !super::http::is_json_content_type(content_type) {
        return Err("invalid_client_metadata");
    }
    let mut decoder = serde_json::Deserializer::from_str(body);
    let request =
        RegistrationRequest::deserialize(&mut decoder).map_err(|_| "invalid_client_metadata")?;
    let redirect_uris = request.redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty() || !redirect_uris.iter().all(|uri| allowed_redirect_uri(uri)) {
        return Err("invalid_redirect_uri");
    }
    Ok(redirect_uris)
}

fn allowed_redirect_uri(value: &str) -> bool {
    if value.is_empty()
        || value.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
        || invalid_percent_escape(value)
    {
        return false;
    }
    let Some((scheme, remainder)) = value.split_once(':') else {
        return false;
    };
    let mut scheme_bytes = scheme.bytes();
    if !scheme_bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        || !scheme_bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        || value
            .split_once('#')
            .is_some_and(|(_, fragment)| !fragment.is_empty())
    {
        return false;
    }
    if let Some(authority) = remainder.strip_prefix("//") {
        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return false;
        }
    }
    if scheme == "http" || scheme == "https" {
        let Some(authority) = remainder.strip_prefix("//") else {
            return false;
        };
        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some((host, suffix)) = bracketed.split_once(']') else {
                return false;
            };
            if !valid_port_suffix(suffix) {
                return false;
            }
            host
        } else {
            let (host, suffix) = authority
                .split_once(':')
                .map_or((authority, ""), |(host, suffix)| (host, suffix));
            if suffix.contains(':') || (!suffix.is_empty() && !valid_port_number(suffix)) {
                return false;
            }
            host
        };
        matches!(host, "localhost" | "127.0.0.1" | "::1")
    } else {
        scheme.starts_with("symvault") || scheme.starts_with("symaira")
    }
}

fn valid_port_suffix(suffix: &str) -> bool {
    if suffix.is_empty() {
        return true;
    }
    let Some(port) = suffix.strip_prefix(':') else {
        return false;
    };
    valid_port_number(port)
}

fn valid_port_number(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn discovery_response(local: std::net::SocketAddr, secure: bool) -> HttpResponse {
    let scheme = if secure { "https" } else { "http" };
    let issuer = format!("{scheme}://{local}");
    json_response(
        200,
        serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/mcp/oauth/authorize"),
            "token_endpoint": format!("{issuer}/mcp/oauth/token"),
            "registration_endpoint": format!("{issuer}/oauth/register"),
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
        }),
    )
}

fn origin_error() -> HttpResponse {
    HttpResponse {
        status: 403,
        headers: vec![("Content-Type", "application/json")],
        body: b"{\"error\":{\"message\":\"invalid Origin header\",\"code\":-32600},\"jsonrpc\":\"2.0\"}\n".to_vec(),
    }
}

fn error(status: u16, message: &str) -> HttpResponse {
    json_response(status, serde_json::json!({ "error": message }))
}

fn error_description(status: u16, message: &str, description: &str) -> HttpResponse {
    json_response(
        status,
        serde_json::json!({ "error": message, "error_description": description }),
    )
}

fn json_response(status: u16, body: serde_json::Value) -> HttpResponse {
    let mut body = serde_json::to_vec(&body).expect("JSON values serialize");
    body.push(b'\n');
    HttpResponse {
        status,
        headers: vec![("Content-Type", "application/json")],
        body,
    }
}

fn parse_form(value: &str) -> Option<HashMap<String, String>> {
    let mut fields = HashMap::new();
    for pair in value.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = form_decode(key)?;
        let value = form_decode(value)?;
        fields.entry(key).or_insert(value);
    }
    Some(fields)
}

fn form_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                decoded.push((hex_value(high)? << 4) | hex_value(low)?);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

fn form_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'*') {
            encoded.push(char::from(byte));
        } else if byte == b' ' {
            encoded.push('+');
        } else {
            encoded.push('%');
            encoded.push(char::from(b"0123456789ABCDEF"[(byte >> 4) as usize]));
            encoded.push(char::from(b"0123456789ABCDEF"[(byte & 0x0f) as usize]));
        }
    }
    encoded
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn redirect_uri_with_code(uri: &str, code: &str, state: &str) -> String {
    let mut parameters = vec![("code", code)];
    if !state.is_empty() {
        parameters.push(("state", state));
    }
    redirect_uri_with_parameters(uri, &parameters)
}

fn redirect_uri_with_error(uri: &str, error_name: &str, state: &str) -> String {
    let mut parameters = vec![("error", error_name)];
    if !state.is_empty() {
        parameters.push(("state", state));
    }
    redirect_uri_with_parameters(uri, &parameters)
}

fn redirect_uri_with_parameters(uri: &str, parameters: &[(&str, &str)]) -> String {
    let (without_fragment, fragment) = uri
        .split_once('#')
        .map_or((uri, None), |(uri, fragment)| (uri, Some(fragment)));
    let separator = if without_fragment.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut redirected = without_fragment.to_owned();
    for (index, (name, value)) in parameters.iter().enumerate() {
        redirected.push(if index == 0 { separator } else { '&' });
        redirected.push_str(name);
        redirected.push('=');
        redirected.push_str(&form_encode(value));
    }
    if let Some(fragment) = fragment {
        redirected.push('#');
        redirected.push_str(fragment);
    }
    redirected
}

fn invalid_percent_escape(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return true;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    false
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

#[cfg(test)]
mod support {
    //! Shared fixtures for the OAuth server tests: the `K_gate` of a test vault,
    //! a state that renders the real browser flow, and the exact calls the CLI
    //! approve makes over HTTP.

    use std::sync::Arc;

    use symvault_core::gate::{FlowId, GateMacKey, OsPresence, handoff_mac};
    use time::OffsetDateTime;

    use super::{
        OAuthResponse, OAuthState, approval, parse_form, poll, read_verified, unix_seconds,
    };

    pub(super) const REDIRECT: &str = "http://localhost/callback";
    pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    pub(super) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    pub(super) fn gate_key() -> Arc<GateMacKey> {
        Arc::new(GateMacKey::new(b"gate-key-material-for-tests".to_vec()).expect("key"))
    }

    pub(super) fn pending_state(directory: &std::path::Path) -> OAuthState {
        OAuthState::new(
            directory.to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Pending),
        )
        .with_gate_key(Some(gate_key()))
    }

    pub(super) fn state_with_ttls(
        directory: &std::path::Path,
        access: std::time::Duration,
        refresh: std::time::Duration,
    ) -> OAuthState {
        pending_state(directory)
            .with_token_ttls(crate::http::OAuthTokenTtls {
                access_token_ttl: access,
                refresh_token_ttl: refresh,
            })
            .expect("ttls")
    }

    /// One browser authorization; returns the flow id the page carries.
    pub(super) fn open_flow(
        state: &OAuthState,
        client_id: &str,
        at: OffsetDateTime,
        state_value: &str,
    ) -> String {
        flow_id_string(open_flow_response(state, client_id, at, state_value))
    }

    pub(super) fn open_flow_response(
        state: &OAuthState,
        client_id: &str,
        at: OffsetDateTime,
        state_value: &str,
    ) -> OAuthResponse {
        let query = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&state={state_value}&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        super::authorize(state, &query, at)
    }

    pub(super) fn flow_id_string(response: OAuthResponse) -> String {
        flow_id_of(&page_html(response))
    }

    pub(super) fn page_html(response: OAuthResponse) -> String {
        let OAuthResponse::Http(page) = response else {
            panic!("browser consent renders a page");
        };
        assert_eq!(page.status, 200, "browser consent renders the flow page");
        String::from_utf8(page.body).expect("the page is UTF-8")
    }

    pub(super) fn flow_id_of(html: &str) -> String {
        html.split("name=\"flow_id\" value=\"")
            .nth(1)
            .expect("the page names its flow")
            .split('"')
            .next()
            .expect("the flow id is quoted")
            .to_owned()
    }

    /// The server half of `symvault mcp oauth approve`: the posted body the CLI
    /// computes from the verified record.
    pub(super) fn approve(state: &OAuthState, flow_id: &str, at: OffsetDateTime) -> OAuthResponse {
        let key = state.gate_key.clone().expect("gate key");
        let flow = FlowId::parse(flow_id).expect("flow");
        let (_, verified) =
            read_verified(&state.root, &flow, &key, unix_seconds(at)).expect("verified");
        let digest = verified.manifest_digest().as_hex();
        let method = OsPresence::TouchId;
        let mac = handoff_mac(&key, flow.as_str(), &digest, method).expect("mac");
        let body = serde_json::json!({
            "flow_id": flow.as_str(),
            "manifest_sha256": digest,
            "method": method.as_str(),
            "mac": mac,
        })
        .to_string();
        approval(state, "application/json", &body, at)
    }

    pub(super) fn poll_flow(
        state: &OAuthState,
        flow_id: &str,
        at: OffsetDateTime,
    ) -> OAuthResponse {
        poll(state, &format!("flow_id={flow_id}"), at)
    }

    pub(super) fn code_of(response: OAuthResponse) -> String {
        let OAuthResponse::Redirect(location) = response else {
            panic!("an approved flow redirects");
        };
        parse_form(location.split_once('?').unwrap().1)
            .unwrap()
            .remove("code")
            .expect("code in the redirect")
    }

    /// Approves one flow and redeems it, returning the code.
    pub(super) fn approve_and_redeem(
        state: &OAuthState,
        client_id: &str,
        at: OffsetDateTime,
    ) -> String {
        let flow_id = open_flow(state, client_id, at, "state-1");
        let approved = approve(state, &flow_id, at);
        assert!(
            matches!(&approved, OAuthResponse::Http(response) if response.status == 200),
            "the approval must be accepted"
        );
        code_of(poll_flow(state, &flow_id, at))
    }
}

#[cfg(test)]
mod expiry_replay;

#[cfg(test)]
mod tests {
    use super::support::{
        self, CHALLENGE, REDIRECT, VERIFIER, approve, approve_and_redeem, gate_key, open_flow,
        open_flow_response, pending_state, poll_flow, state_with_ttls,
    };
    use super::*;
    use crate::oauth_pending;
    use std::fs;

    fn register(state: &OAuthState) -> String {
        let response = super::register(
            state,
            "application/json",
            r#"{"redirect_uris":["http://localhost/callback"]}"#,
            OffsetDateTime::now_utc(),
        );
        let OAuthResponse::Http(response) = response else {
            panic!("registration must return JSON");
        };
        assert_eq!(response.status, 201);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        body["client_id"].as_str().unwrap().to_owned()
    }

    fn response_body(response: OAuthResponse) -> (u16, serde_json::Value) {
        let OAuthResponse::Http(response) = response else {
            panic!("expected JSON response");
        };
        (
            response.status,
            serde_json::from_slice(&response.body).unwrap(),
        )
    }

    fn exchange_request(code: &str, verifier: &str, redirect: Option<&str>) -> String {
        let mut request =
            format!("grant_type=authorization_code&code={code}&code_verifier={verifier}");
        if let Some(redirect) = redirect {
            request.push_str("&redirect_uri=");
            request.push_str(redirect);
        }
        request
    }

    fn exchange(state: &OAuthState, code: &str, at: OffsetDateTime) -> (u16, serde_json::Value) {
        response_body(token(
            state,
            &exchange_request(code, VERIFIER, Some(REDIRECT)),
            at,
        ))
    }

    #[test]
    fn token_ttls_with_unrepresentable_expiry_are_rejected() {
        let huge = std::time::Duration::from_secs(i64::MAX as u64);
        let ok = std::time::Duration::from_secs(60);
        for (access_token_ttl, refresh_token_ttl) in [(huge, ok), (ok, huge)] {
            let directory = tempfile::tempdir().unwrap();
            let error = pending_state(directory.path())
                .with_token_ttls(crate::http::OAuthTokenTtls {
                    access_token_ttl,
                    refresh_token_ttl,
                })
                .err()
                .expect("unrepresentable expiry must be rejected");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn an_authorize_without_a_gate_key_persists_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Pending),
        );
        let client_id = register(&state);
        let query = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let (status, body) = response_body(authorize(&state, &query, OffsetDateTime::now_utc()));
        assert_eq!(status, 503);
        assert_eq!(body, serde_json::json!({"error": "server_error"}));
        assert!(
            !directory.path().join(".oauth-pending").exists(),
            "no flow file exists without K_gate"
        );
        assert!(state.codes.lock().unwrap().is_empty());
        assert!(state.approvals.lock().unwrap().is_empty());
    }

    #[test]
    fn consent_pkce_access_and_refresh_are_connected_and_single_use() {
        let directory = tempfile::tempdir().unwrap();
        let state = state_with_ttls(
            directory.path(),
            std::time::Duration::from_secs(42),
            std::time::Duration::from_secs(84),
        );
        let client_id = register(&state);
        let code = approve_and_redeem(&state, &client_id, OffsetDateTime::now_utc());

        let token_request = exchange_request(&code, VERIFIER, Some(REDIRECT));
        let (status, token_body) =
            response_body(token(&state, &token_request, OffsetDateTime::now_utc()));
        assert_eq!(status, 200);
        let access = token_body["access_token"].as_str().unwrap();
        let refresh = token_body["refresh_token"].as_str().unwrap();
        let registry =
            fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE)).unwrap();
        assert!(!registry.contains(access));
        assert!(!registry.contains(refresh));
        let registry: serde_json::Value = serde_json::from_str(&registry).unwrap();
        let access_hash = symvault_store::sha256_hex(access.as_bytes());
        let access_record = registry["tokens"]
            .as_object()
            .unwrap()
            .values()
            .find(|record| record["hash"] == access_hash)
            .expect("OAuth access token persisted by its Go token ID");
        assert_eq!(access_record["agent_name"], "default");
        assert_eq!(access_record["allowed_tools"], serde_json::json!(["*"]));
        // Go's CreateWithRefresh stamps CurrentToolRegistryHash on the code exchange.
        let current_hash = crate::toolhash::current_tool_registry_hash().unwrap();
        assert!(!current_hash.is_empty());
        assert_eq!(
            access_record["tool_registry_hash"],
            serde_json::Value::String(current_hash.clone()),
            "code exchange must stamp the current tool-registry hash"
        );
        let parse_time = |field: &str| {
            OffsetDateTime::parse(
                access_record[field].as_str().unwrap(),
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
        };
        assert_eq!(
            parse_time("expires_at") - parse_time("created_at"),
            Duration::seconds(42)
        );
        assert_eq!(
            parse_time("refresh_expires_at") - parse_time("created_at"),
            Duration::seconds(84)
        );

        assert_eq!(
            response_body(token(&state, &token_request, OffsetDateTime::now_utc())).0,
            400,
            "authorization codes are single use"
        );

        let refresh_request = format!("grant_type=refresh_token&refresh_token={refresh}");
        let (status, rotated) =
            response_body(token(&state, &refresh_request, OffsetDateTime::now_utc()));
        assert_eq!(status, 200);
        assert_ne!(rotated["access_token"].as_str(), Some(access));
        assert_ne!(rotated["refresh_token"].as_str(), Some(refresh));
        // Rotation re-stamps the current hash (Go: RotateViaRefreshToken → CreateWithRefresh).
        let registry: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE))
                .unwrap(),
        )
        .unwrap();
        let rotated_hash =
            symvault_store::sha256_hex(rotated["access_token"].as_str().unwrap().as_bytes());
        let rotated_record = registry["tokens"]
            .as_object()
            .unwrap()
            .values()
            .find(|record| record["hash"] == rotated_hash)
            .expect("rotated OAuth access token persisted");
        assert_eq!(
            rotated_record["tool_registry_hash"],
            serde_json::Value::String(current_hash),
            "refresh rotation must stamp the current tool-registry hash"
        );
        assert_eq!(
            response_body(token(&state, &refresh_request, OffsetDateTime::now_utc())).0,
            400,
            "refresh tokens are single use"
        );
    }

    /// T-O13: the original verifier succeeds (above); a substituted or missing
    /// `redirect_uri` is `invalid_grant` and mints nothing.
    #[test]
    fn redemption_requires_the_exact_approved_redirect_uri() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let code = approve_and_redeem(&state, &client_id, OffsetDateTime::now_utc());
        for request in [
            exchange_request(&code, VERIFIER, None),
            exchange_request(&code, VERIFIER, Some("http://localhost/other")),
        ] {
            let (status, body) = response_body(token(&state, &request, OffsetDateTime::now_utc()));
            assert_eq!(status, 400, "{request}");
            assert_eq!(body, serde_json::json!({"error": "invalid_grant"}));
        }
        assert!(
            fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE)).is_err(),
            "a mismatched redirect mints no token"
        );
        // The first mismatch consumed the code, exactly like every other attempt.
        assert_eq!(exchange(&state, &code, OffsetDateTime::now_utc()).0, 400);
    }

    #[test]
    fn a_substituted_challenge_never_reaches_issue_code() {
        // The challenge the code is bound to is the persisted one; a verifier for
        // anything else is invalid_grant.
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let code = approve_and_redeem(&state, &client_id, OffsetDateTime::now_utc());
        let (status, body) = response_body(token(
            &state,
            &exchange_request(&code, "substituted-verifier", Some(REDIRECT)),
            OffsetDateTime::now_utc(),
        ));
        assert_eq!(status, 400, "{body}");
    }

    #[test]
    fn consent_denial_and_failed_pkce_never_mint_tokens() {
        let directory = tempfile::tempdir().unwrap();
        let denied = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Denied),
        )
        .with_gate_key(Some(gate_key()));
        let client_id = register(&denied);
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        assert_eq!(
            response_body(authorize(
                &denied,
                &authorization,
                OffsetDateTime::now_utc(),
            ))
            .0,
            403
        );
        assert!(denied.codes.lock().unwrap().is_empty());
        assert!(!directory.path().join(".oauth-pending").exists());

        let state = pending_state(directory.path());
        let client_id = register(&state);
        let code = approve_and_redeem(&state, &client_id, OffsetDateTime::now_utc());
        assert_eq!(
            response_body(token(
                &state,
                &exchange_request(&code, "wrong", Some(REDIRECT)),
                OffsetDateTime::now_utc(),
            ))
            .0,
            400
        );
        assert!(
            fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE)).is_err()
        );
    }

    /// T-O1: one prompt per new grant, none on refresh — the poll is the only
    /// issuance site, and a refresh never touches a flow.
    #[test]
    fn a_code_is_issued_once_per_approved_flow_and_never_by_a_poll_alone() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let now = OffsetDateTime::now_utc();
        let flow_id = open_flow(&state, &client_id, now, "s");

        // Pending: no code, no token, the page keeps waiting.
        let pending = poll_flow(&state, &flow_id, now);
        let OAuthResponse::Http(response) = pending else {
            panic!("a pending flow answers 202");
        };
        assert_eq!(response.status, 202);
        assert!(response.headers.contains(&("Cache-Control", "no-store")));
        assert!(state.codes.lock().unwrap().is_empty());

        // An approval makes exactly one code.
        assert!(
            matches!(approve(&state, &flow_id, now), OAuthResponse::Http(r) if r.status == 200)
        );
        let code = support::code_of(poll_flow(&state, &flow_id, now));
        assert_eq!(state.codes.lock().unwrap().len(), 1);
        let (status, body) = exchange(&state, &code, now);
        assert_eq!(status, 200);
        let refresh = body["refresh_token"].as_str().unwrap().to_owned();

        // ... and a refreshed grant asks nothing again (T-O1: no prompt, no flow).
        assert!(state.codes.lock().unwrap().is_empty());
        let (status, _) = response_body(token(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh}"),
            now,
        ));
        assert_eq!(status, 200);
        assert!(state.approvals.lock().unwrap().is_empty());
    }

    /// T-O8 (review S19-I2): the token minted from an approved code records the
    /// grant's manifest digest, two refreshes carry it unchanged, and a pair
    /// whose record has no lineage cannot refresh over `/token`.
    #[test]
    fn a_code_minted_token_records_the_approved_grant_and_every_refresh_keeps_it() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let now = OffsetDateTime::now_utc();
        let flow_id = open_flow(&state, &client_id, now, "s");
        // The digest is only readable before the poll consumes the record.
        let bytes = oauth_pending::read_record_bytes(
            directory.path(),
            &FlowId::parse(&flow_id).expect("flow"),
        )
        .expect("bytes");
        let expected = OAuthPendingRecord::from_json(&bytes)
            .expect("record")
            .manifest()
            .expect("manifest")
            .digest()
            .as_hex();
        assert!(
            matches!(approve(&state, &flow_id, now), OAuthResponse::Http(r) if r.status == 200)
        );
        let code = support::code_of(poll_flow(&state, &flow_id, now));
        let (status, body) = exchange(&state, &code, now);
        assert_eq!(status, 200);
        let mut refresh = body["refresh_token"].as_str().expect("refresh").to_owned();

        let live = |root: &std::path::Path| -> serde_json::Value {
            let registry: serde_json::Value = serde_json::from_slice(
                &fs::read(root.join(token_registry::TOKEN_REGISTRY_FILE)).expect("registry"),
            )
            .expect("json");
            registry["tokens"]
                .as_object()
                .expect("tokens")
                .values()
                .find(|token| token["revoked"] != true)
                .expect("one live record")
                .clone()
        };
        let issued = live(directory.path());
        assert_eq!(issued["approved_manifest_hash"], expected.as_str());
        assert_eq!(issued["allowed_tools"], serde_json::json!(["*"]));

        for rotation in 1..=2 {
            let (status, body) = response_body(token(
                &state,
                &format!("grant_type=refresh_token&refresh_token={refresh}"),
                now,
            ));
            assert_eq!(status, 200, "rotation {rotation}: {body}");
            refresh = body["refresh_token"].as_str().expect("refresh").to_owned();
            let current = live(directory.path());
            assert_eq!(
                current["approved_manifest_hash"],
                expected.as_str(),
                "rotation {rotation}: the approved grant is carried unchanged"
            );
            assert_eq!(
                current["allowed_tools"],
                serde_json::json!(["*"]),
                "rotation {rotation}: the scope set is the old one"
            );
        }

        // A record with no granted lineage is refused even though it is active:
        // `/token` only rotates pairs an approved grant minted.
        let registry: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.path().join(token_registry::TOKEN_REGISTRY_FILE))
                .expect("registry"),
        )
        .expect("json");
        let mut without_lineage = registry.clone();
        for token in without_lineage["tokens"]
            .as_object_mut()
            .expect("tokens")
            .values_mut()
        {
            token
                .as_object_mut()
                .expect("record")
                .remove("approved_manifest_hash");
        }
        fs::write(
            directory.path().join(token_registry::TOKEN_REGISTRY_FILE),
            serde_json::to_vec(&without_lineage).expect("json"),
        )
        .expect("write");
        let (status, body) = response_body(token(
            &state,
            &format!("grant_type=refresh_token&refresh_token={refresh}"),
            now,
        ));
        assert_eq!(status, 400, "no lineage, no refresh: {body}");
        assert_eq!(body["error"], "invalid_grant");
    }

    /// T-O5: a consumed, unknown or already-issued flow id is `invalid_request`,
    /// and the poll issues exactly one code.
    #[test]
    fn a_consumed_or_unknown_flow_id_is_invalid_request_everywhere() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let now = OffsetDateTime::now_utc();
        let flow_id = open_flow(&state, &client_id, now, "s");
        assert!(
            matches!(approve(&state, &flow_id, now), OAuthResponse::Http(r) if r.status == 200)
        );
        let code = support::code_of(poll_flow(&state, &flow_id, now));
        assert_eq!(exchange(&state, &code, now).0, 200, "the one code redeems");

        for query in [
            format!("flow_id={flow_id}"),
            format!("flow_id={}", "cd".repeat(32)),
            "flow_id=short".to_owned(),
        ] {
            let (status, body) = response_body(poll(&state, &query, now));
            assert_eq!(status, 400, "{query}");
            assert_eq!(body, serde_json::json!({"error": "invalid_request"}));
        }
        // The replay of the record's confirmation route is refused too.
        let (status, _) = response_body(confirm(
            &state,
            "application/x-www-form-urlencoded",
            &format!("flow_id={flow_id}&decision=deny"),
            now,
        ));
        assert_eq!(status, 400);
        assert_eq!(state.codes.lock().unwrap().len(), 0);
    }

    /// T-O11: the file and `K_gate` are the authority, so a server restart before
    /// the approval loses nothing.
    #[test]
    fn a_restart_before_approval_keeps_the_flow_approvable() {
        let directory = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let flow_id = {
            let first = pending_state(directory.path());
            let client_id = register(&first);
            open_flow(&first, &client_id, now, "s")
        };
        // A brand-new state is exactly what a restarted process has: no memory
        // and the same vault.
        let restarted = pending_state(directory.path());
        assert!(restarted.codes.lock().unwrap().is_empty());
        assert!(restarted.approvals.lock().unwrap().is_empty());
        assert!(matches!(
            approve(&restarted, &flow_id, now),
            OAuthResponse::Http(r) if r.status == 200
        ));
        let code = support::code_of(poll_flow(&restarted, &flow_id, now));
        assert_eq!(exchange(&restarted, &code, now).0, 200);
    }

    /// T-O10 (server half): an approval POST must carry a `K_gate` MAC for the
    /// digest of these bytes. A bad MAC approves nothing and leaves the flow
    /// pending; a digest that is not these bytes' digest consumes it.
    #[test]
    fn an_approval_post_must_carry_a_k_gate_mac_for_the_approved_digest() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        // (label, digest follows the record?, mac, expected status, flow survives)
        let cases = [
            ("wrong mac", true, "00".repeat(32), 400, true),
            ("foreign digest", false, "00".repeat(32), 409, false),
            ("malformed mac", true, "zz".to_owned(), 400, true),
        ];
        for (label, digest_matches, mac, expected, survives) in cases {
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            let flow_id = open_flow(&state, &client_id, now, "s");
            let key = state.gate_key.clone().unwrap();
            let flow = FlowId::parse(&flow_id).unwrap();
            let (_, verified) =
                read_verified(directory.path(), &flow, &key, unix_seconds(now)).expect("verified");
            let digest = if digest_matches {
                verified.manifest_digest().as_hex()
            } else {
                "11".repeat(32)
            };
            let body = serde_json::json!({
                "flow_id": flow_id.clone(),
                "manifest_sha256": digest,
                "method": "touch_id",
                "mac": mac,
            })
            .to_string();
            let (status, response) =
                response_body(approval(&state, "application/json", &body, now));
            assert_eq!(status, expected, "{label}: {response}");
            assert!(state.approvals.lock().unwrap().is_empty(), "{label}");
            assert_eq!(
                oauth_pending::exists(directory.path(), &flow),
                survives,
                "{label}"
            );
            let (status, _) = response_body(poll_flow(&state, &flow_id, now));
            assert_eq!(
                status,
                if survives { 202 } else { 400 },
                "{label}: nothing was approved"
            );
            assert!(state.codes.lock().unwrap().is_empty(), "{label}");
        }
    }

    /// Review S19-I4: the approval and the poll revalidate the persisted request
    /// against the live client registry, so a client that was removed, expired,
    /// re-registered with another redirect or left behind a corrupt store after
    /// the CLI's earlier verdict cannot receive a code.
    #[test]
    fn a_client_store_change_after_the_cli_verdict_is_refused_at_approval_and_at_poll() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();

        fn stored(client_id: &str, redirect: &str, expires_at: Option<&str>) -> String {
            let mut entry = serde_json::json!({
                "client_id": client_id,
                "redirect_uris": [redirect],
                "created_at": "2027-01-15T08:00:00Z",
            });
            if let Some(expires_at) = expires_at {
                entry["expires_at"] = serde_json::Value::String(expires_at.to_owned());
            }
            serde_json::json!({ "version": 1, "clients": { client_id: entry } }).to_string()
        }

        /// The store body for one case, and the error the refusal must name.
        fn case(label: &str, client_id: &str) -> (&'static str, String) {
            let cases = [
                (
                    "client removed",
                    r#"{"version":1,"clients":{}}"#.to_owned(),
                    "invalid_client",
                ),
                (
                    "redirect changed",
                    stored(client_id, "http://localhost/other", None),
                    "invalid_redirect_uri",
                ),
                (
                    "client expired",
                    stored(client_id, REDIRECT, Some("2020-01-01T00:00:00Z")),
                    "invalid_client",
                ),
                ("store corrupt", "not json".to_owned(), "invalid_client"),
            ];
            cases
                .into_iter()
                .find(|(name, _, _)| *name == label)
                .map(|(_, body, error)| (error, body))
                .expect("the case is listed")
        }

        fn rewrite(directory: &std::path::Path, label: &str, client_id: &str) -> &'static str {
            let (expected_error, body) = case(label, client_id);
            std::fs::write(directory.join("mcp-oauth-clients.json"), body).expect("rewrite");
            expected_error
        }

        for label in [
            "client removed",
            "redirect changed",
            "client expired",
            "store corrupt",
        ] {
            // (a) the client changed between the CLI's read and the approval POST.
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            let flow_id = open_flow(&state, &client_id, now, "s");
            let expected_error = rewrite(directory.path(), label, &client_id);
            let (status, response) = response_body(approve(&state, &flow_id, now));
            assert_eq!(status, 400, "approval, {label}: {response}");
            assert_eq!(response["error"], expected_error, "approval, {label}");
            assert!(
                state.approvals.lock().unwrap().is_empty(),
                "approval, {label}: nothing is approved"
            );
            assert!(
                state.codes.lock().unwrap().is_empty(),
                "approval, {label}: no code"
            );
            assert!(
                !oauth_pending::exists(directory.path(), &FlowId::parse(&flow_id).unwrap()),
                "approval, {label}: the flow is consumed"
            );

            // (b) the client changed between a successful handoff and the poll.
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            let flow_id = open_flow(&state, &client_id, now, "s");
            let (status, response) = response_body(approve(&state, &flow_id, now));
            assert_eq!(
                status, 200,
                "poll, {label}: the control approval succeeds {response}"
            );
            let expected_error = rewrite(directory.path(), label, &client_id);
            let (status, response) = response_body(poll_flow(&state, &flow_id, now));
            assert_eq!(status, 400, "poll, {label}: {response}");
            assert_eq!(response["error"], expected_error, "poll, {label}");
            assert!(
                state.codes.lock().unwrap().is_empty(),
                "poll, {label}: no code is minted"
            );
            assert!(
                !oauth_pending::exists(directory.path(), &FlowId::parse(&flow_id).unwrap()),
                "poll, {label}: the flow is consumed"
            );
            // ... and a second poll finds nothing at all.
            let (status, _) = response_body(poll_flow(&state, &flow_id, now));
            assert_eq!(status, 400, "poll, {label}: single use");
        }
    }

    /// Every answer that could issue a token is gone once the record's bytes stop
    /// authenticating (T-O10/T-O12 at the server boundary).
    #[test]
    fn a_tampered_record_is_consumed_and_issues_nothing() {
        for (label, from, to) in [
            ("state", "\"state\":\"s\"", "\"state\":\"other\""),
            (
                "injected key",
                "\"request\":{",
                "\"approved\":true,\"request\":{",
            ),
            (
                "agent",
                "\"agent_name\":\"default\"",
                "\"agent_name\":\"other\"",
            ),
            ("challenge", CHALLENGE, "c3Vic3RpdHV0ZWQtY2hhbGxlbmdl"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            let now = OffsetDateTime::now_utc();
            let flow_id = open_flow(&state, &client_id, now, "s");
            let path =
                oauth_pending::record_path(directory.path(), &FlowId::parse(&flow_id).unwrap());
            let json = fs::read_to_string(&path).unwrap();
            let tampered = json.replace(from, to);
            assert_ne!(
                tampered, json,
                "{label}: the tamper case must change the file"
            );
            fs::write(&path, tampered.as_bytes()).unwrap();
            let (status, _) = response_body(poll_flow(&state, &flow_id, now));
            assert_eq!(status, 400, "{label}: a tampered record is never answered");
            assert!(!path.exists(), "{label}: the flow is consumed");
            assert!(state.codes.lock().unwrap().is_empty(), "{label}");
        }
    }

    /// T-O2: a deny leaves no code and no token.
    #[test]
    fn the_deny_button_removes_the_flow_and_redirects_with_access_denied() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let flow_id = open_flow(
            &state,
            &client_id,
            OffsetDateTime::now_utc(),
            "browser-state",
        );
        let path = oauth_pending::record_path(directory.path(), &FlowId::parse(&flow_id).unwrap());
        assert!(path.exists());

        let denied = confirm(
            &state,
            "application/x-www-form-urlencoded",
            &format!("flow_id={flow_id}&decision=deny"),
            OffsetDateTime::now_utc(),
        );
        assert!(
            matches!(denied, OAuthResponse::Redirect(location) if location.contains("state=browser-state") && location.contains("access_denied"))
        );
        assert!(!path.exists(), "the deny consumes the flow");
        assert!(state.codes.lock().unwrap().is_empty());
        assert!(
            fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE)).is_err()
        );
    }

    #[test]
    fn browser_consent_page_names_the_flow_and_cannot_approve() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&state=browser-state&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let head_state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| panic!("HEAD must not request human consent")),
        )
        .with_gate_key(Some(gate_key()));
        assert!(matches!(
            handle(
                &head_state,
                "HEAD",
                &format!("/mcp/oauth/authorize?{authorization}"),
                "",
                "",
                "localhost",
                "",
                "127.0.0.1:8787".parse().unwrap(),
                false,
            ).unwrap(),
            OAuthResponse::Http(response) if response.status == 200 && response.body.is_empty()
        ));
        assert!(!directory.path().join(".oauth-pending").exists());
        assert!(head_state.codes.lock().unwrap().is_empty());

        let html = support::page_html(authorize(&state, &authorization, OffsetDateTime::now_utc()));
        assert!(html.contains("Agent: default"), "{html}");
        assert!(html.contains("Redirect: localhost"), "{html}");
        assert!(
            html.contains("symvault mcp oauth approve --flow"),
            "the page tells the person how to approve: {html}"
        );
        assert!(
            html.contains("/mcp/oauth/authorize/poll?flow_id="),
            "the page polls: {html}"
        );
        // Design §5.12.4: no passphrase field, and this route alone can only deny.
        assert!(!html.contains("type=\"password\""), "{html}");
        assert!(!html.contains("Vault passphrase"), "{html}");
        let flow_id = support::flow_id_of(&html);
        let approve_answer = confirm(
            &state,
            "application/x-www-form-urlencoded",
            &format!("flow_id={flow_id}&decision=approve&passphrase=approved-passphrase"),
            OffsetDateTime::now_utc(),
        );
        assert!(
            matches!(&approve_answer, OAuthResponse::Http(response) if response.status == 403),
            "an approve answer must not issue a grant"
        );
        assert!(state.codes.lock().unwrap().is_empty(), "no code exists");
        // The flow is still pending and can be denied normally.
        let denied = confirm(
            &state,
            "application/x-www-form-urlencoded",
            &format!("flow_id={flow_id}&decision=deny"),
            OffsetDateTime::now_utc(),
        );
        assert!(
            matches!(denied, OAuthResponse::Redirect(location) if location.contains("state=browser-state") && location.contains("access_denied"))
        );
    }

    /// The approval entry is a 60-s waiter; after it expires the flow is pending
    /// again (and no code exists).
    #[test]
    fn an_unredeemed_approval_expires_without_issuing_a_code() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let flow_id = open_flow(&state, &client_id, now, "s");
        assert!(
            matches!(approve(&state, &flow_id, now), OAuthResponse::Http(r) if r.status == 200)
        );
        let later = now + APPROVAL_TTL + Duration::seconds(1);
        assert_eq!(
            APPROVAL_TTL,
            Duration::seconds(60),
            "design §5.12.3: 60-s TTL"
        );
        let (status, _) = response_body(poll_flow(&state, &flow_id, later));
        assert_eq!(status, 202, "the approval expired, the flow did not");
        assert!(state.codes.lock().unwrap().is_empty());
    }

    /// T-O6: a client registration alone yields no code and no token.
    #[test]
    fn a_registration_alone_yields_no_code_and_no_token() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        assert!(
            valid_client_id(&client_id),
            "registration returns the DCR client id"
        );
        assert!(state.codes.lock().unwrap().is_empty(), "no code exists");
        assert!(
            state.approvals.lock().unwrap().is_empty(),
            "nothing is approved"
        );
        assert!(
            !directory.path().join(".oauth-pending").exists(),
            "no flow exists"
        );
        assert!(
            fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE)).is_err(),
            "no token store exists"
        );
    }

    #[test]
    fn registration_rejects_custom_scheme_userinfo_like_go() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let response = super::register(
            &state,
            "application/json",
            r#"{"redirect_uris":["symvault://user@vault/callback"]}"#,
            OffsetDateTime::now_utc(),
        );
        assert_eq!(response_body(response).0, 400);
    }

    #[test]
    fn authorization_rejects_unimplemented_scope_requests() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256&scope=read"
        );
        assert_eq!(
            response_body(authorize(&state, &authorization, OffsetDateTime::now_utc(),)).0,
            400
        );
        assert!(state.codes.lock().unwrap().is_empty());
        assert!(!directory.path().join(".oauth-pending").exists());
    }

    #[test]
    fn redirect_validation_matches_go_loopback_and_userinfo_boundaries() {
        for uri in [
            "http://user@localhost/callback",
            "symvault://user@vault/callback",
            "https://example.com/callback",
            "http://localhost:abc/callback",
            "http://localhost:65536/callback",
        ] {
            let body = format!("{{\"redirect_uris\":[\"{uri}\"]}}");
            assert!(
                validate_registration("application/json", &body).is_err(),
                "{uri}"
            );
        }
        for uri in [
            "http://localhost:8080/callback",
            "https://127.0.0.1/callback",
            "http://[::1]:9000/callback",
            "symvault:callback",
        ] {
            let body = format!("{{\"redirect_uris\":[\"{uri}\"]}}");
            assert!(
                validate_registration("application/json", &body).is_ok(),
                "{uri}"
            );
        }
    }

    #[test]
    fn registration_metadata_errors_match_go_handler_cases() {
        assert_eq!(
            validate_registration("application/json", "not json"),
            Err("invalid_client_metadata")
        );
        assert_eq!(
            validate_registration("application/json", "{}"),
            Err("invalid_redirect_uri")
        );
        assert_eq!(
            validate_registration("application/json", r#"{"redirect_uris":null}"#),
            Err("invalid_redirect_uri")
        );
        assert_eq!(
            validate_registration("application/json", r#"{"redirect_uris":[]}"#),
            Err("invalid_redirect_uri")
        );
        assert_eq!(
            validate_registration("text/plain", r#"{"redirect_uris":["http://localhost/cb"]}"#),
            Err("invalid_client_metadata")
        );
    }

    #[test]
    fn repeated_registration_stops_before_client_store_exceeds_one_mib() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let body =
            serde_json::json!({"redirect_uris": [format!("symvault:{}", "a".repeat(32_768))]})
                .to_string();
        let path = directory.path().join(token_registry::OAUTH_CLIENTS_FILE);
        let mut denied = false;
        for _ in 0..40 {
            let (status, _) = response_body(super::register(
                &state,
                "application/json",
                &body,
                OffsetDateTime::now_utc(),
            ));
            if status == 429 {
                denied = true;
                break;
            }
            assert_eq!(status, 201);
        }
        assert!(denied, "registration must reach the store limit");
        let before = fs::read(&path).unwrap();
        assert!(before.len() <= 1024 * 1024);
        assert_eq!(
            response_body(super::register(
                &state,
                "application/json",
                &body,
                OffsetDateTime::now_utc()
            ))
            .0,
            429
        );
        assert_eq!(fs::read(path).unwrap(), before);
    }

    // ---- HTTP-003 expiry boundaries -------------------------------------
    //
    // Go compares with `time.Now().After(expiresAt)` everywhere
    // (`handleOAuthToken` for the code, `oauthClientStore.get`/`cleanupExpired`
    // for DCR clients): a value is still valid at exactly its expiry and
    // expired one nanosecond later. Rust's injected `now` makes the boundary
    // testable; `>` below must stay strict.

    #[test]
    fn authorization_code_ttl_is_five_minutes_valid_at_the_boundary() {
        assert_eq!(AUTH_CODE_TTL, Duration::minutes(5));
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        for (offset, status) in [
            (Duration::ZERO, 200),
            (AUTH_CODE_TTL - Duration::nanoseconds(1), 200),
            (AUTH_CODE_TTL, 200),
            (AUTH_CODE_TTL + Duration::nanoseconds(1), 400),
            (AUTH_CODE_TTL + Duration::seconds(1), 400),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            let code = approve_and_redeem(&state, &client_id, t0);
            let (got, body) = exchange(&state, &code, t0 + offset);
            assert_eq!(got, status, "offset {offset:?}: {body}");
            if status == 400 {
                assert_eq!(body, serde_json::json!({"error": "invalid_grant"}));
                assert!(
                    fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE))
                        .is_err(),
                    "an expired code must not mint a token"
                );
            }
            // Single use either way: the code was taken before the expiry check.
            assert_eq!(exchange(&state, &code, t0).0, 400, "offset {offset:?}");
        }
    }

    #[test]
    fn browser_flow_is_live_at_exactly_its_ttl_and_answers_access_denied_after_it() {
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        for (offset, live) in [
            (Duration::ZERO, true),
            (AUTH_CODE_TTL - Duration::nanoseconds(1), true),
            (AUTH_CODE_TTL, false),
            (AUTH_CODE_TTL + Duration::nanoseconds(1), false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            let flow_id = open_flow(&state, &client_id, t0, "s");
            let path =
                oauth_pending::record_path(directory.path(), &FlowId::parse(&flow_id).unwrap());
            let response = poll_flow(&state, &flow_id, t0 + offset);
            match (live, response) {
                (true, OAuthResponse::Http(response)) => {
                    assert_eq!(response.status, 202, "offset {offset:?}");
                }
                (false, OAuthResponse::Redirect(location)) => {
                    assert!(location.contains("access_denied"), "{location}");
                    assert!(location.contains("state=s"), "{location}");
                    assert!(!path.exists(), "an expired flow is swept");
                }
                (_, other) => panic!(
                    "offset {offset:?}: unexpected {:?}",
                    match other {
                        OAuthResponse::Redirect(location) => location,
                        OAuthResponse::Http(response) => format!("HTTP {}", response.status),
                    }
                ),
            }
        }
    }

    /// The 256-flow cap is a Rust hardening with no Go counterpart. Pin the
    /// refusal bytes and that expired flows are purged strictly after their TTL.
    #[test]
    fn browser_consent_cap_answers_503_until_flows_expire_strictly_after_their_ttl() {
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        for _ in 0..MAX_BROWSER_CONSENTS {
            open_flow(&state, &client_id, t0, "s");
        }
        assert_eq!(
            oauth_pending::live_count(directory.path(), unix_seconds(t0)),
            MAX_BROWSER_CONSENTS
        );
        for at in [t0, t0 + AUTH_CODE_TTL - Duration::nanoseconds(1)] {
            let OAuthResponse::Http(full) = open_flow_response(&state, &client_id, at, "s") else {
                panic!("a full table answers JSON");
            };
            assert_eq!(full.status, 503, "at {at}");
            assert_eq!(full.body, b"{\"error\":\"server_error\"}\n");
            assert!(full.headers.contains(&("Content-Type", "application/json")));
            assert_eq!(
                oauth_pending::live_count(directory.path(), unix_seconds(at)),
                MAX_BROWSER_CONSENTS
            );
        }
        // A flow is not approvable at its expiry (`verify` refuses `now >=
        // expires_at`), so the table frees exactly then.
        let after = t0 + AUTH_CODE_TTL;
        open_flow(&state, &client_id, after, "s");
        assert_eq!(
            oauth_pending::live_count(directory.path(), unix_seconds(after)),
            1,
            "expired flows purged"
        );
    }

    fn set_client_expiry(root: &std::path::Path, client_id: &str, fields: serde_json::Value) {
        let path = root.join(token_registry::OAUTH_CLIENTS_FILE);
        let mut file: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let client = file["clients"][client_id].as_object_mut().unwrap();
        for (key, value) in fields.as_object().unwrap() {
            client.insert(key.clone(), value.clone());
        }
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    }

    #[test]
    fn dcr_client_with_expires_at_is_known_until_one_nanosecond_after_it() {
        let expiry = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let authorization = |client_id: &str| {
            format!(
                "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256"
            )
        };
        for (offset, known) in [
            (-Duration::seconds(1), true),
            (Duration::ZERO, true),
            (Duration::nanoseconds(1), false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let state = pending_state(directory.path());
            let client_id = register(&state);
            set_client_expiry(
                directory.path(),
                &client_id,
                serde_json::json!({"ttl_seconds": 60, "expires_at": "2027-01-15T08:00:00Z"}),
            );
            assert!(
                matches!(
                    authorize(
                        &state,
                        &authorization(&client_id),
                        expiry - Duration::days(1)
                    ),
                    OAuthResponse::Http(response) if response.status == 200
                ),
                "a live client renders the consent page"
            );
            let response = authorize(&state, &authorization(&client_id), expiry + offset);
            match (known, response) {
                (true, OAuthResponse::Http(response)) => assert_eq!(response.status, 200),
                (false, OAuthResponse::Http(response)) => {
                    assert_eq!(response.status, 400);
                    assert!(
                        String::from_utf8(response.body)
                            .unwrap()
                            .contains("unknown client_id; register via POST /oauth/register first")
                    );
                }
                _ => panic!("offset {offset:?} known={known}"),
            }
        }
    }

    /// Go's `ttl_seconds` is metadata only: the deadline is `expires_at`, so a
    /// record with a TTL and no deadline never expires.
    #[test]
    fn dcr_client_ttl_seconds_without_expires_at_never_expires() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        set_client_expiry(
            directory.path(),
            &client_id,
            serde_json::json!({"ttl_seconds": 1}),
        );
        let far = OffsetDateTime::from_unix_timestamp(4_000_000_000).unwrap();
        approve_and_redeem(&state, &client_id, far);
    }
    /// Review S19-M4: a poll sweeps every expired or unparseable flow in the
    /// directory — not only the flow it was asked about (design §5.12.3) — and
    /// still answers for its own target, including the `access_denied` redirect
    /// an expired target owes.
    #[test]
    fn a_poll_sweeps_the_other_expired_flows_and_still_answers_its_own() {
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let live = open_flow(&state, &client_id, now, "live");
        let stale_flow = FlowId::parse(&"ef".repeat(32)).unwrap();
        let stale = OAuthPendingRecord::seal(
            OAuthRequest::new(
                &client_id,
                REDIRECT,
                Vec::new(),
                "default",
                "stale",
                CHALLENGE,
            )
            .expect("request"),
            stale_flow.clone(),
            unix_seconds(now) - 600,
            unix_seconds(now) - 1,
            &gate_key(),
        )
        .expect("sealed");
        write_record(directory.path(), &stale).expect("write");
        let garbage = directory.path().join(oauth_pending::OAUTH_PENDING_DIR);
        // A flow-id-named file that is not a record can never be approved, so the
        // sweep removes it; a file the sweep could not have written is left alone,
        // because the directory is not a general-purpose scratch space.
        let unreadable = garbage.join(format!("{}.json", "12".repeat(32)));
        std::fs::write(&unreadable, b"{}").unwrap();
        let foreign = garbage.join("notes.txt");
        std::fs::write(&foreign, b"keep").unwrap();
        assert!(oauth_pending::exists(directory.path(), &stale_flow));

        let (status, _) = response_body(poll_flow(&state, &live, now));
        assert_eq!(status, 202, "the requested flow is answered");
        assert!(
            !oauth_pending::exists(directory.path(), &stale_flow),
            "the poll swept the expired sibling"
        );
        assert!(
            !unreadable.exists(),
            "the poll swept the unreadable flow-named entry"
        );
        assert!(
            foreign.exists(),
            "an unrelated file is not the sweep's business"
        );
        assert!(
            oauth_pending::exists(directory.path(), &FlowId::parse(&live).unwrap()),
            "the requested flow is kept: it is still waiting for its approval"
        );
        assert_eq!(
            oauth_pending::live_count(directory.path(), unix_seconds(now)),
            1,
            "nothing but the requested flow is left"
        );

        // The requested flow itself is never swept before it is read: an expired
        // target still answers its own `access_denied` redirect.
        let directory = tempfile::tempdir().unwrap();
        let state = pending_state(directory.path());
        let client_id = register(&state);
        let expired = open_flow(&state, &client_id, now - time::Duration::minutes(6), "late");
        assert!(oauth_pending::exists(
            directory.path(),
            &FlowId::parse(&expired).unwrap()
        ));
        let OAuthResponse::Redirect(location) = poll_flow(&state, &expired, now) else {
            panic!("an expired flow redirects");
        };
        assert!(location.contains("error=access_denied"), "{location}");
        assert!(!oauth_pending::exists(
            directory.path(),
            &FlowId::parse(&expired).unwrap()
        ));
    }
}
