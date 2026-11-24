use std::{collections::HashMap, path::PathBuf, sync::Mutex};

use serde::Deserialize;
use symvault_store::token_registry::{self, NewToken};
use time::{Duration, OffsetDateTime};

use crate::http::HttpResponse;

const AUTH_CODE_TTL: Duration = Duration::minutes(5);
const ACCESS_TOKEN_TTL: Duration = Duration::hours(24);
const REFRESH_TOKEN_TTL: Duration = Duration::hours(720);
const MAX_BROWSER_CONSENTS: usize = 256;

type ConsentFn = dyn Fn(&str, &str) -> crate::http::OAuthConsentDecision + Send + Sync;

#[derive(Deserialize)]
struct RegistrationRequest {
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
}

#[derive(Clone)]
struct PendingCode {
    client_id: String,
    code_challenge: String,
    expires_at: OffsetDateTime,
}

pub(super) struct OAuthState {
    root: PathBuf,
    agent_name: String,
    codes: Mutex<HashMap<String, PendingCode>>,
    browser_requests: Mutex<HashMap<String, BrowserRequest>>,
    consent: Box<ConsentFn>,

    access_token_ttl: Duration,
    refresh_token_ttl: Duration,
}

#[derive(Clone)]
struct BrowserRequest {
    client_id: String,
    redirect_uri: String,
    state: String,
    /// Redeemed by `issue_code`, which only the S19 approval route reaches.
    #[allow(dead_code)]
    code_challenge: String,
    expires_at: OffsetDateTime,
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
            browser_requests: Mutex::new(HashMap::new()),
            consent,
            access_token_ttl: ACCESS_TOKEN_TTL,
            refresh_token_ttl: REFRESH_TOKEN_TTL,
        }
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
            | "/mcp/oauth/token"
    ) {
        return None;
    }
    let required_method = if path == "/mcp/oauth/authorize" {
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
        // Test-only: stands in for the S19 approval route so the token
        // endpoint keeps a code to redeem (see `OAuthConsentDecision`).
        #[cfg(test)]
        crate::http::OAuthConsentDecision::Approved => {
            issue_code(state, client_id, redirect_uri, state_value, challenge, now)
        }
    }
}

/// Issues one authorization code for an approved flow.
///
/// Slice S6 removed every consent path that reached this function: it is
/// called only from the `#[cfg(test)]` stand-in today, and S19 wires it to the
/// `GrantApproved` capability of `ValueGate::require(oauth_grant, …)`.
#[allow(dead_code)]
fn issue_code(
    state: &OAuthState,
    client_id: &str,
    redirect_uri: &str,
    state_value: &str,
    challenge: &str,
    now: OffsetDateTime,
) -> OAuthResponse {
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
            client_id: client_id.to_owned(),
            code_challenge: challenge.to_owned(),
            expires_at: now + AUTH_CODE_TTL,
        },
    );
    OAuthResponse::Redirect(redirect_uri_with_code(redirect_uri, &code, state_value))
}

fn start_browser_consent(
    state: &OAuthState,
    client_id: &str,
    redirect_uri: &str,
    state_value: &str,
    challenge: &str,
    now: OffsetDateTime,
) -> OAuthResponse {
    let mut random = [0_u8; 32];
    if getrandom::fill(&mut random).is_err() {
        return OAuthResponse::Http(error(500, "server_error"));
    }
    let flow_id = encode_hex(&random);
    let request = BrowserRequest {
        client_id: client_id.to_owned(),
        redirect_uri: redirect_uri.to_owned(),
        state: state_value.to_owned(),
        code_challenge: challenge.to_owned(),
        expires_at: now + AUTH_CODE_TTL,
    };
    let Ok(mut requests) = state.browser_requests.lock() else {
        return OAuthResponse::Http(error(500, "server_error"));
    };
    requests.retain(|_, request| request.expires_at >= now);
    if requests.len() >= MAX_BROWSER_CONSENTS {
        return OAuthResponse::Http(error(503, "server_error"));
    }
    requests.insert(flow_id.clone(), request);
    OAuthResponse::Http(html_response(
        200,
        &consent_page(&flow_id, client_id, redirect_uri, &state.agent_name, ""),
    ))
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
    let flow_id = parameters.get("flow_id").map_or("", String::as_str);
    let decision = parameters.get("decision").map(String::as_str);
    if decision.is_some_and(|decision| !matches!(decision, "approve" | "deny")) {
        return OAuthResponse::Http(error(400, "invalid_request"));
    }
    let denied = decision == Some("deny");
    let Some(request) = state
        .browser_requests
        .lock()
        .ok()
        .and_then(|requests| requests.get(flow_id).cloned())
        .filter(|request| request.expires_at >= now)
    else {
        return OAuthResponse::Http(error(400, "invalid_request"));
    };
    let client = match token_registry::get_oauth_client(&state.root, &request.client_id, now) {
        Ok(Some(client)) if client.client_id == request.client_id => client,
        _ => return OAuthResponse::Http(error(400, "invalid_client")),
    };
    if !is_allowed_redirect_uri(&request.redirect_uri, &client.redirect_uris) {
        return OAuthResponse::Http(error(400, "invalid_redirect_uri"));
    }
    if denied {
        let Ok(mut requests) = state.browser_requests.lock() else {
            return OAuthResponse::Http(error(500, "server_error"));
        };
        if requests.remove(flow_id).is_none() {
            return OAuthResponse::Http(error(400, "invalid_request"));
        }
        return OAuthResponse::Redirect(redirect_uri_with_error(
            &request.redirect_uri,
            "access_denied",
            &request.state,
        ));
    }
    // Design §5.12.2/§5.12.3: this route can never approve. The passphrase
    // field and its verifier are gone, and the only approval route is the OS
    // prompt of `ValueGate::require(oauth_grant, …)` in a separate CLI process
    // (slice S19). Until that route exists, an `approve` answer issues nothing:
    // the flow stays pending until it expires, and no code or token exists.
    OAuthResponse::Http(error_description(
        403,
        "access_denied",
        "grant approval requires the Symaira Vault approval prompt; no code is issued",
    ))
}

fn consent_page(
    flow_id: &str,
    client_id: &str,
    redirect_uri: &str,
    agent_name: &str,
    error_text: &str,
) -> String {
    // No passphrase field: only the vault's own approval prompt may approve a
    // grant (design §5.12.4), so this page can only deny.
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Symaira Vault consent</title></head><body><main><h1>Authorize MCP client</h1><p>Client: {}</p><p>Redirect URI: {}</p><p>Agent: {}</p><p>This client requests full access to this agent's tools.</p><p>{}</p><p>Approving needs the Symaira Vault approval prompt (Touch ID or your account password), which this server cannot show. Ask the vault owner to approve the request; this page can only deny it.</p><form method=\"POST\" action=\"/mcp/oauth/authorize/confirm\"><input type=\"hidden\" name=\"flow_id\" value=\"{}\"><button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form></main></body></html>",
        html_escape(client_id),
        html_escape(redirect_uri),
        html_escape(agent_name),
        html_escape(error_text),
        html_escape(flow_id)
    )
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
            if now > pending.expires_at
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
            match token_registry::rotate_via_refresh_token_with_access_ttl(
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

fn is_allowed_redirect_uri(uri: &str, allowed: &[String]) -> bool {
    let normalized = uri.strip_suffix('/').unwrap_or(uri);
    allowed
        .iter()
        .any(|candidate| candidate.strip_suffix('/').unwrap_or(candidate) == normalized)
}

fn valid_client_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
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

#[allow(dead_code)] // reached only with `issue_code` (S19)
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
mod expiry_replay;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const REDIRECT: &str = "http://localhost/callback";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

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

    #[test]
    fn token_ttls_with_unrepresentable_expiry_are_rejected() {
        let huge = std::time::Duration::from_secs(i64::MAX as u64);
        let ok = std::time::Duration::from_secs(60);
        for (access_token_ttl, refresh_token_ttl) in [(huge, ok), (ok, huge)] {
            let directory = tempfile::tempdir().unwrap();
            let error = OAuthState::new(
                directory.path().to_path_buf(),
                "default".into(),
                Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
            )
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
    fn consent_pkce_access_and_refresh_are_connected_and_single_use() {
        let directory = tempfile::tempdir().unwrap();
        let state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
        )
        .with_token_ttls(crate::http::OAuthTokenTtls {
            access_token_ttl: std::time::Duration::from_secs(42),
            refresh_token_ttl: std::time::Duration::from_secs(84),
        })
        .unwrap();
        let client_id = register(&state);
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&state=st-1&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let OAuthResponse::Redirect(location) =
            authorize(&state, &authorization, OffsetDateTime::now_utc())
        else {
            panic!("approved request must redirect");
        };
        let code = parse_form(location.split_once('?').unwrap().1)
            .unwrap()
            .remove("code")
            .unwrap();

        let token_request =
            format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}");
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
            response_body(token(&state, &token_request, OffsetDateTime::now_utc(),)).0,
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
            response_body(token(&state, &refresh_request, OffsetDateTime::now_utc(),)).0,
            400,
            "refresh tokens are single use"
        );
    }

    #[test]
    fn consent_denial_and_failed_pkce_never_mint_tokens() {
        let directory = tempfile::tempdir().unwrap();
        let denied = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Denied),
        );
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

        let approved = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
        );
        let OAuthResponse::Redirect(location) =
            authorize(&approved, &authorization, OffsetDateTime::now_utc())
        else {
            panic!("approved request must redirect");
        };
        let code = parse_form(location.split_once('?').unwrap().1)
            .unwrap()
            .remove("code")
            .unwrap();
        assert_eq!(
            response_body(token(
                &approved,
                &format!("grant_type=authorization_code&code={code}&code_verifier=wrong"),
                OffsetDateTime::now_utc(),
            ))
            .0,
            400
        );
        assert!(
            fs::read_to_string(directory.path().join(token_registry::TOKEN_REGISTRY_FILE)).is_err()
        );
    }

    #[test]
    fn browser_consent_requires_the_vault_passphrase_before_issuing_a_code() {
        let directory = tempfile::tempdir().unwrap();
        let state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Pending),
        );
        let client_id = register(&state);
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&state=browser-state&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let head_state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| panic!("HEAD must not request human consent")),
        );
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
        assert!(head_state.browser_requests.lock().unwrap().is_empty());
        assert!(head_state.codes.lock().unwrap().is_empty());
        let OAuthResponse::Http(page) =
            authorize(&state, &authorization, OffsetDateTime::now_utc())
        else {
            panic!("daemon authorization should render a consent page");
        };
        assert_eq!(page.status, 200);
        let html = String::from_utf8(page.body).unwrap();
        assert!(html.contains("Agent: default"));
        let flow_id = html
            .split("name=\"flow_id\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        // Design §5.12.4: the page carries no passphrase field, and an
        // `approve` answer issues no code — only the S19 approval prompt may.
        assert!(!html.contains("type=\"password\""), "{html}");
        assert!(!html.contains("Vault passphrase"), "{html}");
        let approve = confirm(
            &state,
            "application/x-www-form-urlencoded",
            &format!("flow_id={flow_id}&decision=approve&passphrase=approved-passphrase"),
            OffsetDateTime::now_utc(),
        );
        assert!(
            matches!(&approve, OAuthResponse::Http(response) if response.status == 403),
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

    #[test]
    fn registration_rejects_custom_scheme_userinfo_like_go() {
        let directory = tempfile::tempdir().unwrap();
        let state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
        );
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
        let state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
        );
        let client_id = register(&state);
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256&scope=read"
        );
        assert_eq!(
            response_body(authorize(&state, &authorization, OffsetDateTime::now_utc(),)).0,
            400
        );
        assert!(state.codes.lock().unwrap().is_empty());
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
        let state = OAuthState::new(
            directory.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
        );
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

    fn approving_state(directory: &std::path::Path) -> OAuthState {
        OAuthState::new(
            directory.to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Approved),
        )
    }

    fn issue_code_at(state: &OAuthState, client_id: &str, at: OffsetDateTime) -> String {
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let OAuthResponse::Redirect(location) = authorize(state, &authorization, at) else {
            panic!("approved request must redirect");
        };
        parse_form(location.split_once('?').unwrap().1)
            .unwrap()
            .remove("code")
            .unwrap()
    }

    fn exchange(state: &OAuthState, code: &str, at: OffsetDateTime) -> (u16, serde_json::Value) {
        response_body(token(
            state,
            &format!("grant_type=authorization_code&code={code}&code_verifier={VERIFIER}"),
            at,
        ))
    }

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
            let state = approving_state(directory.path());
            let client_id = register(&state);
            let code = issue_code_at(&state, &client_id, t0);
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

    fn browser_state(directory: &std::path::Path) -> OAuthState {
        OAuthState::new(
            directory.to_path_buf(),
            "default".into(),
            Box::new(|_, _| crate::http::OAuthConsentDecision::Pending),
        )
    }

    fn open_flow(state: &OAuthState, client_id: &str, at: OffsetDateTime) -> OAuthResponse {
        let authorization = format!(
            "response_type=code&client_id={client_id}&redirect_uri={REDIRECT}&state=s&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        authorize(state, &authorization, at)
    }

    fn flow_id_of(response: OAuthResponse) -> String {
        let OAuthResponse::Http(page) = response else {
            panic!("browser consent renders a page");
        };
        assert_eq!(page.status, 200);
        String::from_utf8(page.body)
            .unwrap()
            .split("name=\"flow_id\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn browser_ticket_is_live_at_exactly_its_ttl_and_gone_one_nanosecond_later() {
        // Without the S19 approval route a live ticket can only be denied; the
        // test pins the ticket's own lifetime, which is what expiry governs.
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        for (offset, live) in [
            (Duration::ZERO, true),
            (AUTH_CODE_TTL, true),
            (AUTH_CODE_TTL + Duration::nanoseconds(1), false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let state = browser_state(directory.path());
            let client_id = register(&state);
            let flow_id = flow_id_of(open_flow(&state, &client_id, t0));
            let response = confirm(
                &state,
                "application/x-www-form-urlencoded",
                &format!("flow_id={flow_id}&decision=deny"),
                t0 + offset,
            );
            match (live, response) {
                (true, OAuthResponse::Redirect(location)) => {
                    assert!(location.contains("access_denied"), "{location}");
                }
                (false, OAuthResponse::Http(response)) => {
                    assert_eq!(response.status, 400);
                    assert_eq!(response.body, b"{\"error\":\"invalid_request\"}\n");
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

    /// The 256-ticket cap is a Rust hardening with no Go counterpart (Go's
    /// consent page is stateless: the form carries the request). Pin the
    /// refusal bytes and that expired tickets are purged strictly after their
    /// TTL, so a full table recovers exactly then.
    #[test]
    fn browser_consent_cap_answers_503_until_tickets_expire_strictly_after_their_ttl() {
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let state = browser_state(directory.path());
        let client_id = register(&state);
        for _ in 0..MAX_BROWSER_CONSENTS {
            flow_id_of(open_flow(&state, &client_id, t0));
        }
        assert_eq!(
            state.browser_requests.lock().unwrap().len(),
            MAX_BROWSER_CONSENTS
        );
        for at in [t0, t0 + AUTH_CODE_TTL] {
            let OAuthResponse::Http(full) = open_flow(&state, &client_id, at) else {
                panic!("a full table answers JSON");
            };
            assert_eq!(full.status, 503, "at {at}");
            assert_eq!(full.body, b"{\"error\":\"server_error\"}\n");
            assert!(full.headers.contains(&("Content-Type", "application/json")));
            assert_eq!(
                state.browser_requests.lock().unwrap().len(),
                MAX_BROWSER_CONSENTS
            );
        }
        let after = t0 + AUTH_CODE_TTL + Duration::nanoseconds(1);
        flow_id_of(open_flow(&state, &client_id, after));
        assert_eq!(
            state.browser_requests.lock().unwrap().len(),
            1,
            "expired tickets purged"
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
            let state = approving_state(directory.path());
            let client_id = register(&state);
            set_client_expiry(
                directory.path(),
                &client_id,
                serde_json::json!({"ttl_seconds": 60, "expires_at": "2027-01-15T08:00:00Z"}),
            );
            let OAuthResponse::Redirect(_) = authorize(
                &state,
                &authorization(&client_id),
                expiry - Duration::days(1),
            ) else {
                panic!("a live client authorizes");
            };
            let response = authorize(&state, &authorization(&client_id), expiry + offset);
            match (known, response) {
                (true, OAuthResponse::Redirect(_)) => {}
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
        let state = approving_state(directory.path());
        let client_id = register(&state);
        set_client_expiry(
            directory.path(),
            &client_id,
            serde_json::json!({"ttl_seconds": 1}),
        );
        let far = OffsetDateTime::from_unix_timestamp(4_000_000_000).unwrap();
        issue_code_at(&state, &client_id, far);
    }
}
