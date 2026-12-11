//! Minimal Streamable HTTP request adapter for the existing MCP protocol handler.
//! The socket listener stays with the caller; this module owns `/mcp` request
//! checks and response framing for bounded HTTP/1.x connections.

#[path = "http_envelope.rs"]
mod envelope;
#[path = "http_shutdown.rs"]
pub(crate) mod shutdown;
pub use shutdown::HttpShutdown;

use crate::approval::{
    ApprovalQueue, handle_device_request, handle_local_request, is_device_route, is_local_route,
};
use crate::enroll::{
    PairingCodes, handle_enroll_code_request, handle_enroll_request, is_enroll_route,
};
use crate::ratelimit::{REFUSED_BODY, RateLimiter, remote_addr_string};
use crate::{Error, Message, ProtocolHandler, error_code, is_supported_protocol_version};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use serde::Deserialize;
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub content_type: &'a str,
    pub accept: &'a str,
    pub protocol_version: &'a str,
    pub body: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: Vec<u8>,
}

struct HttpStream {
    transport: HttpTransport,
    head_response: bool,
    http10_response: bool,
    /// Set for a registered connection of a stoppable server.
    lifecycle: Option<shutdown::ConnectionLifecycle>,
}

enum HttpTransport {
    Tcp(DeadlineSocket, Option<HttpShutdown>),
    Tls(Box<StreamOwned<ServerConnection, DeadlineSocket>>),
}

/// Largest slice handed to the OS socket per `write`; bounds bytes that can
/// outlive an absolute write deadline inside the kernel send path.
const MAX_SOCKET_WRITE: usize = 64 * 1024;

fn bounded_write_slice(buffer: &[u8]) -> &[u8] {
    &buffer[..buffer.len().min(MAX_SOCKET_WRITE)]
}

struct DeadlineSocket {
    stream: TcpStream,
    nonblocking: Cell<bool>,
    configured_timeout: Cell<Option<Duration>>,
    deadline: Cell<Option<Instant>>,
    configured_write_timeout: Cell<Option<Duration>>,
    write_deadline: Cell<Option<Instant>>,
}

impl DeadlineSocket {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            nonblocking: Cell::new(false),
            configured_timeout: Cell::new(None),
            deadline: Cell::new(None),
            configured_write_timeout: Cell::new(None),
            write_deadline: Cell::new(None),
        }
    }

    fn peer_addr(&self) -> Result<std::net::SocketAddr, std::io::Error> {
        self.stream.peer_addr()
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr, std::io::Error> {
        self.stream.local_addr()
    }

    fn set_nonblocking(&self, value: bool) -> Result<(), std::io::Error> {
        self.stream.set_nonblocking(value)?;
        self.nonblocking.set(value);
        Ok(())
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), std::io::Error> {
        self.stream.set_read_timeout(timeout)?;
        self.configured_timeout.set(timeout);
        Ok(())
    }

    fn read_timeout(&self) -> Result<Option<Duration>, std::io::Error> {
        Ok(self.configured_timeout.get())
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<(), std::io::Error> {
        self.stream.set_write_timeout(timeout)?;
        self.configured_write_timeout.set(timeout);
        Ok(())
    }

    fn write_timeout(&self) -> Result<Option<Duration>, std::io::Error> {
        Ok(self.configured_write_timeout.get())
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let timeout = match self.deadline.get() {
            Some(deadline) => {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                    .ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP read deadline")
                    })?;
                Some(
                    self.configured_timeout
                        .get()
                        .map_or(remaining, |timeout| timeout.min(remaining)),
                )
            }
            None => self.configured_timeout.get(),
        };
        self.stream.set_read_timeout(timeout)?;
        self.stream.read(buffer)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, buffer: &[u8]) -> Result<usize, std::io::Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // Windows AFD accepts one arbitrarily large nonblocking send whole,
        // even when the peer never reads, so the kernel keeps transmitting
        // after the absolute deadline. Hand the stack at most one bounded
        // slice per call; `write_all` re-checks the deadline between slices
        // (TLS already writes record-sized slices, which is why only plain
        // TCP resumed after expiry).
        let buffer = bounded_write_slice(buffer);
        let timeout = match self.write_deadline.get() {
            Some(deadline) => {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                    .ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP write deadline")
                    })?;
                Some(
                    self.configured_write_timeout
                        .get()
                        .map_or(remaining, |timeout| timeout.min(remaining)),
                )
            }
            None => self.configured_write_timeout.get(),
        };
        self.stream.set_write_timeout(timeout)?;
        if self.nonblocking.get() {
            // HttpShutdown owns cancellable retry waits; retain its WouldBlock.
            return self.stream.write(buffer);
        }
        // A progressing blocking send can outlive SO_SNDTIMEO on Darwin.
        // ponytail: reuse bounded socket polling, not another reactor; upgrade
        // to platform readiness waits if measured polling overhead warrants it.
        self.stream.set_nonblocking(true)?;
        let deadline = self
            .write_deadline
            .get()
            .or_else(|| timeout.and_then(|timeout| Instant::now().checked_add(timeout)));
        let result = loop {
            let remaining =
                deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if remaining.is_some_and(|remaining| remaining.is_zero()) {
                break Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP write deadline",
                ));
            }
            match self.stream.write(buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    let poll = Duration::from_millis(10);
                    thread::sleep(remaining.map_or(poll, |remaining| poll.min(remaining)));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => break result,
            }
        };
        let restored = self.stream.set_nonblocking(false);
        match result {
            Ok(count) => restored.map(|()| count),
            Err(error) => Err(error),
        }
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        self.stream.flush()
    }
}

impl HttpStream {
    fn new(stream: TcpStream, tls: Option<Arc<ServerConfig>>) -> Result<Self, std::io::Error> {
        let stream = DeadlineSocket::new(stream);
        let transport = match tls {
            Some(config) => ServerConnection::new(config)
                .map(|connection| {
                    HttpTransport::Tls(Box::new(StreamOwned::new(connection, stream)))
                })
                .map_err(std::io::Error::other),
            None => Ok(HttpTransport::Tcp(stream, None)),
        }?;
        let stream = Self {
            transport,
            head_response: false,
            http10_response: false,
            lifecycle: None,
        };
        let timeouts = HttpTimeouts::default();
        stream.set_read_timeout(Some(timeouts.initial_read))?;
        stream.set_write_timeout(Some(timeouts.write))?;
        Ok(stream)
    }

    fn peer_addr(&self) -> Result<std::net::SocketAddr, std::io::Error> {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.peer_addr(),
            HttpTransport::Tls(stream) => stream.sock.peer_addr(),
        }
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr, std::io::Error> {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.local_addr(),
            HttpTransport::Tls(stream) => stream.sock.local_addr(),
        }
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), std::io::Error> {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.set_read_timeout(timeout),
            HttpTransport::Tls(stream) => stream.sock.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<(), std::io::Error> {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.set_write_timeout(timeout),
            HttpTransport::Tls(stream) => stream.sock.set_write_timeout(timeout),
        }
    }

    fn is_tls(&self) -> bool {
        matches!(&self.transport, HttpTransport::Tls(_))
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.deadline.set(deadline),
            HttpTransport::Tls(stream) => stream.sock.deadline.set(deadline),
        }
    }

    fn read_deadline(&self) -> Option<Instant> {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.deadline.get(),
            HttpTransport::Tls(stream) => stream.sock.deadline.get(),
        }
    }

    fn set_write_deadline(&self, deadline: Option<Instant>) {
        match &self.transport {
            HttpTransport::Tcp(stream, _) => stream.write_deadline.set(deadline),
            HttpTransport::Tls(stream) => stream.sock.write_deadline.set(deadline),
        }
    }

    fn complete_tls_handshake(&mut self, timeouts: HttpTimeouts) -> Result<(), std::io::Error> {
        let HttpTransport::Tls(stream) = &mut self.transport else {
            return Ok(());
        };
        let budget = timeouts
            .initial_read
            .min(timeouts.request_read)
            .min(timeouts.write);
        let deadline = Instant::now().checked_add(budget).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "TLS handshake deadline")
        })?;
        stream.sock.deadline.set(Some(deadline));
        stream.sock.write_deadline.set(Some(deadline));
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        stream.sock.deadline.set(None);
        stream.sock.write_deadline.set(None);
        Ok(())
    }
}

impl From<TcpStream> for HttpStream {
    fn from(stream: TcpStream) -> Self {
        Self {
            transport: HttpTransport::Tcp(DeadlineSocket::new(stream), None),
            head_response: false,
            http10_response: false,
            lifecycle: None,
        }
    }
}

impl Read for HttpStream {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        match &mut self.transport {
            HttpTransport::Tcp(stream, Some(shutdown)) => {
                shutdown.socket_io(stream.read_timeout()?, || stream.read(buffer))
            }
            HttpTransport::Tcp(stream, None) => stream.read(buffer),
            HttpTransport::Tls(stream) => stream.read(buffer),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buffer: &[u8]) -> Result<usize, std::io::Error> {
        match &mut self.transport {
            HttpTransport::Tcp(stream, Some(shutdown)) => {
                shutdown.socket_io(stream.write_timeout()?, || stream.write(buffer))
            }
            HttpTransport::Tcp(stream, None) => stream.write(buffer),
            HttpTransport::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        match &mut self.transport {
            HttpTransport::Tcp(stream, _) => stream.flush(),
            HttpTransport::Tls(stream) => stream.flush(),
        }
    }
}

/// Loads the PEM server identity and optional client CA used by the HTTP
/// listener. A CA file enables mandatory client-certificate verification.
pub fn load_tls_server_config(
    certificate_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    client_ca_path: Option<&Path>,
) -> Result<Arc<ServerConfig>, String> {
    let certificates = CertificateDer::pem_file_iter(certificate_path.as_ref())
        .map_err(|error| format!("read TLS certificate: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("parse TLS certificate: {error}"))?;
    if certificates.is_empty() {
        return Err("TLS certificate file contains no certificates".into());
    }
    let key = PrivateKeyDer::from_pem_file(key_path.as_ref())
        .map_err(|error| format!("read TLS private key: {error}"))?;
    let crypto_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&crypto_provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("configure TLS protocol versions: {error}"))?;
    let builder = if let Some(path) = client_ca_path {
        let certificates = CertificateDer::pem_file_iter(path)
            .map_err(|error| format!("read TLS client CA: {error}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("parse TLS client CA: {error}"))?;
        if certificates.is_empty() {
            return Err("TLS client CA file contains no certificates".into());
        }
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots
                .add(certificate)
                .map_err(|error| format!("add TLS client CA: {error}"))?;
        }
        builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider)
                .build()
                .map_err(|error| format!("configure TLS client authentication: {error}"))?,
        )
    } else {
        builder.with_no_client_auth()
    };
    builder
        .with_single_cert(certificates, key)
        .map(Arc::new)
        .map_err(|error| format!("configure TLS server identity: {error}"))
}

/// What a consent hook may answer (design §5.12.2, §5.12.4).
///
/// There is deliberately no `Approved` variant: only the OS approval of
/// `ValueGate::require(oauth_grant, …)` may issue a grant, and it reaches the
/// server as a `K_gate`-MAC'd handoff that the poll redeems. A hook can deny,
/// or ask for the browser flow, and nothing more — so a caller, a TTY answer or
/// a script cannot authorize an authorization code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthConsentDecision {
    Denied,
    Pending,
}

#[derive(Clone)]
struct DeviceEnrollment {
    codes: Arc<PairingCodes>,
    fingerprint: String,
}

#[derive(Clone)]
pub struct LocalApprovalApi {
    queue: Arc<ApprovalQueue>,
    secret: Vec<u8>,
    device_sessions: Option<Arc<symvault_sync::DeviceSessionStore>>,
    enrollment: Option<DeviceEnrollment>,
    active_mcp_requests: Arc<AtomicUsize>,
}

impl LocalApprovalApi {
    pub fn new(queue: Arc<ApprovalQueue>, secret: Vec<u8>) -> Self {
        Self {
            queue,
            secret,
            device_sessions: None,
            enrollment: None,
            active_mcp_requests: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Mounts Go's device enrollment routes (`/api/v1/devices/enroll-code`
    /// and `/api/v1/devices/enroll`) beside the approval API. `codes` is the
    /// process-wide pairing-code store; `fingerprint` is the SHA-256 of the
    /// certificate a pairing QR code pins (empty when TLS is unavailable,
    /// which refuses every mint with 503). Enrolment issues sessions into the
    /// store given to [`Self::with_device_sessions`], so the routes stay
    /// unmounted (404, unlimited) until that store is set too.
    #[must_use]
    pub fn with_device_enrollment(
        mut self,
        codes: Arc<PairingCodes>,
        fingerprint: impl Into<String>,
    ) -> Self {
        self.enrollment = Some(DeviceEnrollment {
            codes,
            fingerprint: fingerprint.into(),
        });
        self
    }

    /// The enrollment routes' state, when they are mounted.
    fn enrollment_routes(&self) -> Option<(&DeviceEnrollment, &symvault_sync::DeviceSessionStore)> {
        Some((self.enrollment.as_ref()?, self.device_sessions.as_deref()?))
    }

    /// Mounts Go's device-token approval transport (`/api/v1/approvals`)
    /// beside the loopback CLI API, validating bearers against `sessions`.
    /// Go always mounts both; without a store the route stays unmounted (404).
    #[must_use]
    pub fn with_device_sessions(
        mut self,
        sessions: Arc<symvault_sync::DeviceSessionStore>,
    ) -> Self {
        self.device_sessions = Some(sessions);
        self
    }

    fn try_acquire_mcp_request(&self) -> Option<ActiveMcpRequest> {
        self.active_mcp_requests
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_HTTP_MCP_REQUESTS).then_some(count + 1)
            })
            .ok()
            .map(|_| ActiveMcpRequest(Arc::clone(&self.active_mcp_requests)))
    }
}

const MAX_HTTP_HEADERS: usize = 16 * 1024;
const MAX_HTTP_CHUNK_LINE: usize = 4096;
const MAX_HTTP_CHUNK_OVERHEAD: usize = 16 * 1024;
const MAX_HTTP_BODY: usize = 1_048_576;
const MAX_HTTP_SESSIONS: usize = 256;
const MAX_HTTP_REQUEST_LINE: usize = 8 * 1024;
// ponytail: eight workers bound thread/socket use; revisit if real concurrent demand exceeds this.
const MAX_HTTP_CONNECTIONS: usize = 8;
// Keep two workers available for the local approval API while MCP calls run.
const MAX_HTTP_MCP_REQUESTS: usize = MAX_HTTP_CONNECTIONS - 2;

#[derive(Clone, Copy)]
struct HttpTimeouts {
    initial_read: Duration,
    request_read: Duration,
    keep_alive_idle: Duration,
    write: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            // Match Go's five-second initial/header admission wait. Body reads
            // retain ten seconds; an idle keep-alive has its separate bound.
            initial_read: Duration::from_secs(5),
            request_read: Duration::from_secs(10),
            keep_alive_idle: Duration::from_secs(120),
            write: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Deserialize)]
struct TokenRegistry {
    #[serde(default)]
    tokens: Option<BTreeMap<String, Option<symvault_store::token_registry::TokenRecord>>>,
}

/// Last successfully parsed registry per path. Go keeps its in-memory registry
/// when a reload fails or the file disappears mid-run (`StartFileWatcher`), so a
/// request-time failure falls back to the last good state instead of denying.
/// The cache is refreshed by every successful read, by requests and by the
/// background poller (`watch_registry`); a failed read never replaces it. The
/// poller is what keeps a revocation from being lost to a later corruption or
/// deletion when no request arrives in between.
static LAST_GOOD_REGISTRY: std::sync::Mutex<BTreeMap<std::path::PathBuf, TokenRegistry>> =
    std::sync::Mutex::new(BTreeMap::new());

static LEGACY_BEARER: std::sync::OnceLock<Arc<str>> = std::sync::OnceLock::new();

/// Registers the process-wide legacy single bearer token that Go's token
/// system returns next to the scoped registry. It authenticates without a
/// registry entry: no agent binding, unrestricted tool scope. The first call wins.
pub fn set_legacy_bearer(token: &str) {
    let _ = LEGACY_BEARER.set(Arc::from(token));
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for (index, byte) in left.iter().enumerate() {
        difference |= usize::from(byte ^ right.get(index).copied().unwrap_or(0));
    }
    difference == 0
}

/// Serves authenticated HTTP requests on a loopback-only listener. The caller
/// supplies a runtime factory so each authenticated agent gets its own handler.
/// Encrypted Go registries are rejected until the caller can supply their age
/// identity; a missing or unreadable token registry never opens the endpoint.
pub fn serve_loopback<F>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
{
    serve_loopback_inner(
        listener,
        registry_path.as_ref(),
        handler_for_agent,
        None,
        None,
        None,
    )
}

/// Serves MCP HTTP and the consent-gated OAuth code/PKCE/refresh flow. OAuth
/// tokens are bound to `oauth_agent_name`. The caller supplies the
/// human-consent callback; there is no passphrase verifier and browser consent
/// cannot approve: `/confirm` answers `403 access_denied` and issues no code
/// until S19 wires the `oauth_grant` approval (design §5.12.3, ADR 0042 row 10).
/// A grant, when it exists, covers the agent's full tool scope, which the
/// consent callback should state clearly.
pub fn serve_loopback_with_oauth<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    let root = registry_path
        .as_ref()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    serve_loopback_inner(
        listener,
        registry_path.as_ref(),
        handler_for_agent,
        Some(crate::oauth::OAuthState::new(
            root,
            oauth_agent_name.into(),
            Box::new(consent),
        )),
        None,
        None,
    )
}

/// Serves MCP and OAuth HTTP over TLS. TLS permits a non-loopback listener;
/// cleartext entry points retain their loopback-only restriction.
pub fn serve_with_tls_and_oauth<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    tls: Arc<ServerConfig>,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    let root = registry_path
        .as_ref()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    serve_loopback_inner(
        listener,
        registry_path.as_ref(),
        handler_for_agent,
        Some(crate::oauth::OAuthState::new(
            root,
            oauth_agent_name.into(),
            Box::new(consent),
        )),
        Some(tls),
        None,
    )
}

/// Serves the local approval CLI API beside MCP and OAuth over loopback TLS.
/// The queue is shared with the caller's agent runtimes; `secret` is the
/// vault-directory ownership key used for the Go-compatible HMAC proof.
pub fn serve_loopback_with_oauth_and_approval<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    local_approval_api: LocalApprovalApi,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    serve_loopback_with_oauth_and_approval_ttls(
        listener,
        registry_path,
        handler_for_agent,
        oauth_agent_name,
        consent,
        local_approval_api,
        OAuthTokenTtls::default(),
    )
}

/// Positive OAuth lifetimes supplied by the owning CLI/config boundary.
#[derive(Clone, Copy, Debug)]
pub struct OAuthTokenTtls {
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
}

impl Default for OAuthTokenTtls {
    fn default() -> Self {
        Self {
            access_token_ttl: Duration::from_secs(24 * 60 * 60),
            refresh_token_ttl: Duration::from_secs(720 * 60 * 60),
        }
    }
}

/// Explicit transport input/write budgets and OAuth lifetimes.
/// Zero network budgets retain the built-in defaults; keep-alive idle remains
/// the Go-compatible 120 seconds. Shutdown is owned by the caller's lifecycle.
#[derive(Clone, Debug)]
pub struct HttpServerOptions {
    pub token_ttls: OAuthTokenTtls,
    pub read_header_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    /// `mcp.rate_limit`: requests per minute and client on `/mcp` and the
    /// local approval API. Negative selects Go's default of 60, `0` disables.
    pub rate_limit: i64,
    /// `mcp.trusted_proxy_ips`: peers whose `X-Forwarded-For` / `X-Real-IP`
    /// name the rate-limit client.
    pub trusted_proxy_ips: Vec<String>,
    /// `K_gate` for the persisted OAuth flow record (design §5.12.3). Without
    /// it `GET /authorize` cannot persist a request and answers `server_error`;
    /// the CLI supplies it from the vault's Data-Protection item.
    pub gate_key: Option<std::sync::Arc<symvault_core::gate::GateMacKey>>,
}

impl Default for HttpServerOptions {
    fn default() -> Self {
        let timeouts = HttpTimeouts::default();
        Self {
            token_ttls: OAuthTokenTtls::default(),
            read_header_timeout: timeouts.initial_read,
            read_timeout: timeouts.request_read,
            write_timeout: timeouts.write,
            rate_limit: crate::ratelimit::DEFAULT_LIMIT,
            trusted_proxy_ips: Vec::new(),
            gate_key: None,
        }
    }
}

impl HttpServerOptions {
    fn timeouts(&self) -> Result<HttpTimeouts, std::io::Error> {
        let mut result = HttpTimeouts::default();
        for (configured, target) in [
            (self.read_header_timeout, &mut result.initial_read),
            (self.read_timeout, &mut result.request_read),
            (self.write_timeout, &mut result.write),
        ] {
            if configured > Duration::from_nanos(i64::MAX as u64) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "HTTP timeout exceeds Go time.Duration range",
                ));
            }
            if !configured.is_zero() {
                *target = configured;
            }
        }
        Ok(result)
    }
}

/// Serves MCP/OAuth/approval with explicit transport budgets and optional TLS.
/// Cleartext retains the loopback restriction; TLS client verification stays
/// in the supplied server config. This entry point preserves the older APIs.
#[allow(clippy::too_many_arguments)]
pub fn serve_with_oauth_and_approval_options<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    tls: Option<Arc<ServerConfig>>,
    local_approval_api: LocalApprovalApi,
    options: HttpServerOptions,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    serve_with_oauth_and_approval_options_until(
        listener,
        registry_path,
        handler_for_agent,
        oauth_agent_name,
        consent,
        tls,
        local_approval_api,
        options,
        None,
    )
}

/// Like [`serve_with_oauth_and_approval_options`], stoppable through `shutdown`.
/// `HttpShutdown::drain` stops admission, closes idle transports, lets requests
/// in flight finish and force-closes what remains at its deadline; the call
/// returns once every worker has finished.
#[allow(clippy::too_many_arguments)]
pub fn serve_with_oauth_and_approval_options_until<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    tls: Option<Arc<ServerConfig>>,
    local_approval_api: LocalApprovalApi,
    options: HttpServerOptions,
    shutdown: Option<HttpShutdown>,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    serve_with_oauth_and_approval_on_until(
        listener,
        None,
        registry_path,
        handler_for_agent,
        oauth_agent_name,
        consent,
        tls,
        local_approval_api,
        options,
        shutdown,
    )
}

/// Like [`serve_with_oauth_and_approval_options_until`], plus an optional
/// loopback `companion` listener serving the same state. A server bound off
/// loopback needs it: pairing-code minting answers loopback peers only, and
/// the local CLI clients (`device approval-pair`, the OAuth approval) reach
/// the server at `127.0.0.1` (#1740).
#[allow(clippy::too_many_arguments)]
pub fn serve_with_oauth_and_approval_on_until<F, C>(
    listener: TcpListener,
    companion: Option<TcpListener>,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    tls: Option<Arc<ServerConfig>>,
    local_approval_api: LocalApprovalApi,
    options: HttpServerOptions,
    shutdown: Option<HttpShutdown>,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    let timeouts = options.timeouts()?;
    let rate_limiter =
        RateLimiter::from_config(options.rate_limit, &options.trusted_proxy_ips).map(Arc::new);
    let root = registry_path
        .as_ref()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    serve_loopback_inner_with_shutdown(
        listener,
        companion,
        registry_path.as_ref(),
        handler_for_agent,
        Some(
            crate::oauth::OAuthState::new(root, oauth_agent_name.into(), Box::new(consent))
                .with_gate_key(options.gate_key.clone())
                .with_token_ttls(options.token_ttls)?,
        ),
        tls,
        Some(Arc::new(local_approval_api)),
        shutdown,
        timeouts,
        rate_limiter,
    )
}

/// Loopback MCP/OAuth/approval with explicit bounded token lifetimes.
#[allow(clippy::too_many_arguments)]
pub fn serve_loopback_with_oauth_and_approval_ttls<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    local_approval_api: LocalApprovalApi,
    token_ttls: OAuthTokenTtls,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    let root = registry_path
        .as_ref()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    serve_loopback_inner(
        listener,
        registry_path.as_ref(),
        handler_for_agent,
        Some(
            crate::oauth::OAuthState::new(root, oauth_agent_name.into(), Box::new(consent))
                .with_token_ttls(token_ttls)?,
        ),
        None,
        Some(Arc::new(local_approval_api)),
    )
}

/// Serves MCP, OAuth, and the local approval CLI API over TLS.
#[allow(clippy::too_many_arguments)]
pub fn serve_with_tls_oauth_and_approval<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    tls: Arc<ServerConfig>,
    local_approval_api: LocalApprovalApi,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    serve_with_tls_oauth_and_approval_ttls(
        listener,
        registry_path,
        handler_for_agent,
        oauth_agent_name,
        consent,
        tls,
        local_approval_api,
        OAuthTokenTtls::default(),
    )
}

/// TLS MCP/OAuth/approval with explicit bounded token lifetimes.
#[allow(clippy::too_many_arguments)]
pub fn serve_with_tls_oauth_and_approval_ttls<F, C>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    oauth_agent_name: impl Into<String>,
    consent: C,
    tls: Arc<ServerConfig>,
    local_approval_api: LocalApprovalApi,
    token_ttls: OAuthTokenTtls,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
    C: Fn(&str, &str) -> OAuthConsentDecision + Send + Sync + 'static,
{
    let root = registry_path
        .as_ref()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    serve_loopback_inner(
        listener,
        registry_path.as_ref(),
        handler_for_agent,
        Some(
            crate::oauth::OAuthState::new(root, oauth_agent_name.into(), Box::new(consent))
                .with_token_ttls(token_ttls)?,
        ),
        Some(tls),
        Some(Arc::new(local_approval_api)),
    )
}

/// Serves the same authenticated loopback transport with explicit cancellation.
/// Cancellation interrupts socket I/O and cooperative API network callbacks.
/// Other callbacks must finish before return. This is not a graceful-drain API.
pub fn serve_loopback_until_cancelled<F>(
    listener: TcpListener,
    registry_path: impl AsRef<Path>,
    handler_for_agent: F,
    shutdown: HttpShutdown,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
{
    serve_loopback_inner_with_shutdown(
        listener,
        None,
        registry_path.as_ref(),
        handler_for_agent,
        None,
        None,
        None,
        Some(shutdown),
        HttpTimeouts::default(),
        None,
    )
}

fn serve_loopback_inner<F>(
    listener: TcpListener,
    registry_path: &Path,
    handler_for_agent: F,
    oauth: Option<crate::oauth::OAuthState>,
    tls: Option<Arc<ServerConfig>>,
    local_approval: Option<Arc<LocalApprovalApi>>,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
{
    serve_loopback_inner_with_shutdown(
        listener,
        None,
        registry_path,
        handler_for_agent,
        oauth,
        tls,
        local_approval,
        None,
        HttpTimeouts::default(),
        None,
    )
}

#[allow(clippy::too_many_arguments)] // Existing transport inputs plus explicit lifecycle.
fn serve_loopback_inner_with_shutdown<F>(
    listener: TcpListener,
    companion: Option<TcpListener>,
    registry_path: &Path,
    handler_for_agent: F,
    oauth: Option<crate::oauth::OAuthState>,
    tls: Option<Arc<ServerConfig>>,
    local_approval: Option<Arc<LocalApprovalApi>>,
    shutdown: Option<HttpShutdown>,
    timeouts: HttpTimeouts,
    rate_limiter: Option<Arc<RateLimiter>>,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String> + Send,
{
    validate_listener_security(listener.local_addr()?, tls.is_some())?;
    if let Some(companion) = &companion
        && !companion.local_addr()?.ip().is_loopback()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the companion listener must be bound to loopback",
        ));
    }
    load_token_registry(registry_path)?;
    let listeners: Vec<TcpListener> = std::iter::once(listener).chain(companion).collect();
    // A single listener without shutdown keeps its blocking accept; several
    // listeners are polled like the cooperative shutdown path.
    let polling = shutdown.is_some() || listeners.len() > 1;
    for listener in &listeners {
        listener.set_nonblocking(polling)?;
    }
    let cooperative_io = shutdown.as_ref().is_some_and(HttpShutdown::cooperative_io);
    let registry_path = registry_path.to_path_buf();
    let state = Arc::new(Mutex::new(HttpServerState {
        handler_for_agent,
        handlers: HashMap::new(),
        sessions: HashMap::new(),
    }));
    let oauth = oauth.map(Arc::new);
    let active = Arc::new(AtomicUsize::new(0));
    thread::scope(|scope| {
        // Drop inside the scope, before scoped threads are joined, including
        // listener/setup errors. Otherwise idle reads can delay error returns.
        let _cleanup = shutdown.clone().map(shutdown::CancelOnDrop);
        // Go's `StartFileWatcher`: reload on change, keep the last good state.
        let watcher_stop = Arc::new(AtomicBool::new(false));
        let watcher = {
            let stop = Arc::clone(&watcher_stop);
            let path = registry_path.clone();
            thread::Builder::new().spawn_scoped(scope, move || {
                watch_registry(&path, &stop, REGISTRY_POLL_INTERVAL);
            })?
        };
        let _watcher_stop = RegistryWatcherStop {
            stop: watcher_stop,
            thread: watcher.thread().clone(),
        };
        // Owned here so a drain releases the endpoint before it waits for the
        // in-flight requests: Go's `Shutdown` closes its listeners first.
        let listeners = listeners;
        let mut next_listener = 0;
        loop {
            if let Some(shutdown) = &shutdown
                && shutdown.is_stopping()?
            {
                break;
            }
            let socket = match accept_any(&listeners, &mut next_listener) {
                Ok(socket) => socket,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(shutdown) = &shutdown {
                        shutdown.wait_for_activity()?;
                        continue;
                    }
                    if listeners.len() > 1 {
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    return Err(error);
                }
                Err(error) => {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "HTTP listener accept failed: kind={:?}, os={:?}",
                        error.kind(),
                        error.raw_os_error()
                    );
                    return Err(error);
                }
            };
            // Non-cancellable transports retain their existing blocking mode.
            socket.set_nonblocking(false)?;
            // Finish socket timeout/TLS setup before exposing it to cancel().
            // On macOS, configuring a socket concurrently shut down through a
            // clone can fail with EINVAL even though cancellation succeeded.
            let cancellation_socket = shutdown.as_ref().map(|_| socket.try_clone()).transpose()?;
            let mut stream = HttpStream::new(socket, tls.clone())?;
            stream.set_read_timeout(Some(timeouts.initial_read))?;
            stream.set_write_timeout(Some(timeouts.write))?;
            if let (HttpTransport::Tcp(socket, cancellation), Some(shutdown), true) =
                (&mut stream.transport, &shutdown, cooperative_io)
            {
                socket.set_nonblocking(true)?;
                *cancellation = Some(shutdown.clone());
            }
            let connection = match (&shutdown, &cancellation_socket) {
                (Some(shutdown), Some(socket)) => match shutdown.register(socket)? {
                    Some(connection) => Some(connection),
                    None => break,
                },
                _ => None,
            };
            if active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    (count < MAX_HTTP_CONNECTIONS).then_some(count + 1)
                })
                .is_err()
            {
                if let Err(error) = write_plain_error(&mut stream, 503, "server busy") {
                    if let Some(shutdown) = &shutdown
                        && shutdown.is_cancelled()?
                    {
                        break;
                    }
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "HTTP busy response write failed: kind={:?}, os={:?}",
                        error.kind(),
                        error.raw_os_error()
                    );
                    // Like worker-owned I/O, an overflow peer write failure
                    // belongs to that connection, not the whole listener.
                }
                continue;
            }
            let state = Arc::clone(&state);
            let oauth = oauth.clone();
            let active_for_thread = Arc::clone(&active);
            let registry_path = registry_path.clone();
            let local_approval = local_approval.clone();
            let rate_limiter = rate_limiter.clone();
            let request_context = shutdown
                .as_ref()
                .map(HttpShutdown::request_context)
                .unwrap_or_default();
            stream.lifecycle = connection
                .as_ref()
                .map(shutdown::ConnectionGuard::lifecycle);
            if let Err(error) = thread::Builder::new().spawn_scoped(scope, move || {
                let _connection = connection;
                let _active = ActiveHttpConnection(active_for_thread);
                let _ = serve_connection_shared_with_context(
                    stream,
                    &registry_path,
                    &state,
                    oauth.as_deref(),
                    local_approval.as_deref(),
                    timeouts,
                    request_context,
                    rate_limiter.as_deref(),
                );
            }) {
                active.fetch_sub(1, Ordering::AcqRel);
                return Err(error);
            }
        }
        drop(listeners);
        Ok(())
    })
}

/// A pending connection of `listeners`, or the last `WouldBlock`. The scan
/// starts after the listener that served the previous connection, so a busy
/// LAN listener cannot starve the loopback companion. One blocking listener
/// blocks here exactly as a plain `accept` would.
fn accept_any(listeners: &[TcpListener], next: &mut usize) -> std::io::Result<TcpStream> {
    let mut idle = None;
    for offset in 0..listeners.len() {
        let index = (*next + offset) % listeners.len();
        match listeners[index].accept() {
            Ok((socket, _)) => {
                *next = (index + 1) % listeners.len();
                return Ok(socket);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => idle = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(idle.unwrap_or_else(|| std::io::ErrorKind::WouldBlock.into()))
}

fn validate_listener_security(
    address: std::net::SocketAddr,
    tls_enabled: bool,
) -> Result<(), std::io::Error> {
    if address.ip().is_unspecified() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP HTTP wildcard binds cannot publish a trusted OAuth origin; bind a concrete IP",
        ));
    }
    if !address.ip().is_loopback() && !tls_enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP HTTP listener must use TLS when binding off loopback",
        ));
    }
    Ok(())
}

struct HttpServerState<F> {
    handler_for_agent: F,
    handlers: HashMap<String, ProtocolHandler>,
    sessions: HashMap<String, Arc<Mutex<ProtocolHandler>>>,
}

#[cfg(test)]
fn serve_connection_shared<F>(
    stream: impl Into<HttpStream>,
    registry_path: &Path,
    state: &Mutex<HttpServerState<F>>,
    oauth_state: Option<&crate::oauth::OAuthState>,
    local_approval: Option<&LocalApprovalApi>,
    timeouts: HttpTimeouts,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String>,
{
    serve_connection_shared_with_context(
        stream,
        registry_path,
        state,
        oauth_state,
        local_approval,
        timeouts,
        crate::RequestContext::default(),
        None,
    )
}

#[allow(clippy::too_many_arguments)] // Existing transport inputs plus the server-owned limiter.
fn serve_connection_shared_with_context<F>(
    stream: impl Into<HttpStream>,
    registry_path: &Path,
    state: &Mutex<HttpServerState<F>>,
    oauth_state: Option<&crate::oauth::OAuthState>,
    local_approval: Option<&LocalApprovalApi>,
    timeouts: HttpTimeouts,
    request_context: crate::RequestContext,
    rate_limiter: Option<&RateLimiter>,
) -> Result<(), std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String>,
{
    let stream = stream.into();
    let secure = stream.is_tls();
    serve_connection_with_timeouts(stream, timeouts, |reader, request, keep_alive| {
        let request_path = request
            .path
            .split_once('?')
            .map_or(request.path.as_str(), |(path, _)| path);
        if let Some(oauth_state) = oauth_state.filter(|_| {
            matches!(
                request_path,
                "/.well-known/oauth-authorization-server"
                    | "/oauth/register"
                    | "/mcp/oauth/authorize"
                    | "/mcp/oauth/authorize/confirm"
                    | "/mcp/oauth/authorize/poll"
                    | "/mcp/oauth/approval"
                    | "/mcp/oauth/token"
            )
        }) {
            let local = reader.get_ref().local_addr()?;
            if let Some(response) = crate::oauth::handle(
                oauth_state,
                &request.method,
                &request.path,
                &request.content_type,
                &request.origin,
                &request.host,
                &request.body,
                local,
                secure,
            ) {
                match response {
                    crate::oauth::OAuthResponse::Http(response) => write_http_response(
                        reader.get_mut(),
                        response,
                        &request.http_version,
                        keep_alive,
                        request.method == "HEAD",
                    )?,
                    crate::oauth::OAuthResponse::Redirect(location) => write_http_redirect(
                        reader.get_mut(),
                        &location,
                        &request.http_version,
                        keep_alive,
                    )?,
                }
                return Ok(keep_alive);
            }
        }
        serve_one_authenticated(
            reader,
            request,
            keep_alive,
            registry_path,
            state,
            local_approval,
            &request_context,
            rate_limiter,
        )
    })
}

struct ActiveHttpConnection(Arc<AtomicUsize>);

impl Drop for ActiveHttpConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ActiveMcpRequest(Arc<AtomicUsize>);

impl Drop for ActiveMcpRequest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_connection_with_timeouts<F>(
    stream: impl Into<HttpStream>,
    timeouts: HttpTimeouts,
    mut serve_request: F,
) -> Result<(), std::io::Error>
where
    F: FnMut(&mut BufReader<HttpStream>, WireRequest, bool) -> Result<bool, std::io::Error>,
{
    let mut stream = stream.into();
    let peer = stream.peer_addr()?;
    let local = stream.local_addr()?;
    if (!peer.ip().is_loopback() || !local.ip().is_loopback()) && !stream.is_tls() {
        return write_plain_error(&mut stream, 403, "forbidden");
    }
    stream.set_write_timeout(Some(timeouts.write))?;
    stream.complete_tls_handshake(timeouts)?;
    let mut reader = BufReader::new(stream);
    let mut first_request = true;
    loop {
        if !first_request
            && let Some(lifecycle) = &reader.get_ref().lifecycle
            && !lifecycle.wait_for_next_request()
        {
            // Draining: Go closes the idle keep-alive transport.
            return Ok(());
        }
        let first_byte_timeout = if first_request {
            timeouts.initial_read
        } else {
            timeouts.keep_alive_idle
        };
        let request =
            match read_wire_request(&mut reader, first_byte_timeout, timeouts, first_request) {
                Ok(Some(request)) => request,
                Ok(None) => return Ok(()),
                Err(read_error) if read_error.kind() == std::io::ErrorKind::InvalidData => {
                    if read_error.to_string().contains("request body too large") {
                        let response =
                            error(413, None, error_code::PARSE_ERROR, "request body too large")
                                .map_err(std::io::Error::other)?;
                        write_http_response(reader.get_mut(), response, "HTTP/1.1", false, false)?;
                        return Ok(());
                    }
                    if read_error.to_string() == "expectation failed" {
                        let response = HttpResponse {
                            status: 417,
                            headers: Vec::new(),
                            body: Vec::new(),
                        };
                        write_http_response(reader.get_mut(), response, "HTTP/1.1", false, false)?;
                        return Ok(());
                    }
                    if read_error.to_string() == "invalid JSON" {
                        let response = error(400, None, error_code::PARSE_ERROR, "invalid JSON")
                            .map_err(std::io::Error::other)?;
                        write_http_response(reader.get_mut(), response, "HTTP/1.1", false, false)?;
                        return Ok(());
                    }
                    let (status, message) = if read_error.to_string().contains("too large") {
                        (413, "request too large")
                    } else {
                        (400, "bad request")
                    };
                    write_http_error(reader.get_mut(), status, message)?;
                    return Ok(());
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
        first_request = false;
        let connection_tokens = request
            .connection
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>();
        let closes = connection_tokens
            .iter()
            .any(|value| value.eq_ignore_ascii_case("close"));
        let requested_keep_alive = request.http_version == "HTTP/1.1"
            || connection_tokens
                .iter()
                .any(|value| value.eq_ignore_ascii_case("keep-alive"));
        // A rejected bounded body may leave unsent/unread bytes. Never treat
        // those bytes as a subsequent keep-alive request.
        let keep_alive = requested_keep_alive && !closes && request.body_error.is_none();
        let mut request = request;
        match route_path(&request.path) {
            Route::Invalid => {
                write_http_error(reader.get_mut(), 400, "bad request")?;
                return Ok(());
            }
            Route::Redirect(location) => {
                write_mux_redirect(
                    reader.get_mut(),
                    &location,
                    &request.method,
                    &request.http_version,
                    keep_alive,
                )?;
                if !keep_alive {
                    return Ok(());
                }
                continue;
            }
            Route::Path(path) => request.path = path,
        }
        if let Some(response) = builtin_route_response(&request, local) {
            write_http_response(
                reader.get_mut(),
                response,
                &request.http_version,
                keep_alive,
                request.method == "HEAD",
            )?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        if let Some(response) = well_known_response(&request, local, reader.get_ref().is_tls()) {
            write_http_response(
                reader.get_mut(),
                response,
                &request.http_version,
                keep_alive,
                request.method == "HEAD",
            )?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }
        if !serve_request(&mut reader, request, keep_alive)? {
            return Ok(());
        }
    }
}

#[allow(clippy::too_many_arguments)] // Existing transport inputs plus the server-owned limiter.
fn serve_one_authenticated<F>(
    reader: &mut BufReader<HttpStream>,
    request: WireRequest,
    keep_alive: bool,
    registry_path: &Path,
    state: &Mutex<HttpServerState<F>>,
    local_approval: Option<&LocalApprovalApi>,
    request_context: &crate::RequestContext,
    rate_limiter: Option<&RateLimiter>,
) -> Result<bool, std::io::Error>
where
    F: FnMut(&str) -> Result<ProtocolHandler, String>,
{
    let stream = reader.get_mut();
    let secure = stream.is_tls();
    let response_version = request.http_version.as_str();
    // Go wraps exactly these mux entries in `RateLimiterMiddleware`, outside
    // the Origin, bearer and body checks: `/mcp`, the local approval API and
    // (only when mounted) the device approval API and the two device
    // enrollment routes. A refused request is answered before any of them
    // runs.
    let request_path = request.path.split('?').next().unwrap_or_default();
    let limited_route = request_path == "/mcp"
        || local_approval.is_some_and(|api| {
            is_local_route(request_path)
                || (api.device_sessions.is_some() && is_device_route(request_path))
                || (api.enrollment_routes().is_some() && is_enroll_route(request_path))
        });
    if let Some(limiter) = rate_limiter
        && limited_route
    {
        let key = limiter.client_key(
            &remote_addr_string(stream.peer_addr()?),
            &request.forwarded_for,
            &request.real_ip,
        );
        if !limiter.allow(&key) {
            write_http_response(
                stream,
                HttpResponse {
                    status: 429,
                    headers: vec![
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("X-Content-Type-Options", "nosniff"),
                    ],
                    body: REFUSED_BODY.as_bytes().to_vec(),
                },
                response_version,
                keep_alive,
                false,
            )?;
            return Ok(keep_alive);
        }
    }
    if let Some(local_approval) = local_approval
        && let Some(approval_response) = handle_local_request(
            &local_approval.queue,
            &local_approval.secret,
            stream.peer_addr()?.ip(),
            &request.method,
            &request.path,
            &request.enroll_timestamp,
            &request.enroll_proof,
        )
    {
        write_http_response(
            stream,
            HttpResponse {
                status: approval_response.status,
                headers: vec![("Content-Type", approval_response.content_type)],
                body: approval_response.body,
            },
            response_version,
            keep_alive,
            false,
        )?;
        return Ok(keep_alive);
    }
    if let Some(local_approval) = local_approval
        && let Some(sessions) = local_approval.device_sessions.as_deref()
        && let Some(approval_response) = handle_device_request(
            &local_approval.queue,
            sessions,
            &request.method,
            &request.path,
            &request.authorization,
        )
    {
        write_http_response(
            stream,
            HttpResponse {
                status: approval_response.status,
                headers: vec![("Content-Type", approval_response.content_type)],
                body: approval_response.body,
            },
            response_version,
            keep_alive,
            false,
        )?;
        return Ok(keep_alive);
    }
    if let Some(local_approval) = local_approval
        && let Some((enrollment, sessions)) = local_approval.enrollment_routes()
        && let Some(enroll_response) = handle_enroll_code_request(
            &enrollment.codes,
            &enrollment.fingerprint,
            &local_approval.secret,
            stream.peer_addr()?.ip(),
            &request.method,
            &request.path,
            &request.enroll_timestamp,
            &request.enroll_proof,
        )
        .or_else(|| {
            handle_enroll_request(
                &enrollment.codes,
                sessions,
                &request.method,
                &request.path,
                &request.body,
            )
        })
    {
        write_http_response(
            stream,
            HttpResponse {
                status: enroll_response.status,
                headers: vec![("Content-Type", enroll_response.content_type)],
                body: enroll_response.body,
            },
            response_version,
            keep_alive,
            false,
        )?;
        return Ok(keep_alive);
    }
    if request.path.split('?').next() != Some("/mcp") {
        write_http_response(
            stream,
            HttpResponse {
                status: 404,
                headers: vec![
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                body: b"404 page not found\n".to_vec(),
            },
            response_version,
            keep_alive,
            false,
        )?;
        return Ok(keep_alive);
    }
    let _mcp_request = match local_approval {
        Some(local_approval) => match local_approval.try_acquire_mcp_request() {
            Some(request) => Some(request),
            None => {
                write_request_error(stream, 503, "server busy", response_version, false)?;
                return Ok(false);
            }
        },
        None => None,
    };
    if !allowed_origin_for_transport(&request.origin, &request.host, secure) {
        write_json_error_for_request(
            stream,
            403,
            "invalid Origin header",
            response_version,
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    let Some(bearer) = request.authorization.strip_prefix("Bearer ") else {
        write_request_error(stream, 401, "unauthorized", response_version, keep_alive)?;
        return Ok(keep_alive);
    };
    let legacy = LEGACY_BEARER
        .get()
        .is_some_and(|legacy| constant_time_eq(legacy.as_bytes(), bearer.as_bytes()));
    let token = if legacy {
        None
    } else {
        match lookup_token(registry_path, bearer) {
            Ok(Some(token)) => Some(token),
            Ok(None) | Err(_) => {
                write_request_error(stream, 401, "unauthorized", response_version, keep_alive)?;
                return Ok(keep_alive);
            }
        }
    };
    if request.agent.is_empty() {
        write_request_error(
            stream,
            403,
            "forbidden: missing X-Symaira-Agent header",
            response_version,
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    if token
        .as_ref()
        .is_some_and(|token| !token.agent_name.is_empty() && token.agent_name != request.agent)
    {
        write_request_error(
            stream,
            403,
            "forbidden: token agent does not match X-Symaira-Agent header",
            response_version,
            keep_alive,
        )?;
        return Ok(keep_alive);
    }
    let http_request = HttpRequest {
        method: &request.method,
        path: &request.path,
        content_type: &request.content_type,
        accept: &request.accept,
        protocol_version: &request.protocol_version,
        body: &request.body,
    };
    let response = if let Some(response) =
        request_metadata_error(&http_request).map_err(std::io::Error::other)?
    {
        Some(response)
    } else if let Some((status, message)) = request.body_error {
        Some(error(status, None, error_code::PARSE_ERROR, message).map_err(std::io::Error::other)?)
    } else {
        None
    };
    if let Some(response) = response {
        write_http_response(stream, response, response_version, keep_alive, false)?;
        return Ok(keep_alive);
    }
    let decoded = envelope::decode(&request.body).ok();
    let version = request.protocol_version.trim();
    if !version.is_empty()
        && !is_supported_protocol_version(version)
        && let Some(message) = decoded.as_ref()
    {
        let response = error(
            400,
            message.id.clone(),
            error_code::INVALID_REQUEST,
            "unsupported MCP-Protocol-Version",
        )
        .map_err(std::io::Error::other)?;
        write_http_response(stream, response, response_version, keep_alive, false)?;
        return Ok(keep_alive);
    }
    if let Some(message) = request_context.go_err() {
        // Go's handlerForAgent checks the serving context first.
        let response = error(
            403,
            decoded.as_ref().and_then(|decoded| decoded.id.clone()),
            error_code::INTERNAL_ERROR,
            message,
        )
        .map_err(std::io::Error::other)?;
        write_http_response(stream, response, response_version, keep_alive, false)?;
        return Ok(keep_alive);
    }
    let handler = {
        let mut state = state
            .lock()
            .map_err(|_| std::io::Error::other("MCP HTTP state poisoned"))?;
        let HttpServerState {
            handler_for_agent,
            handlers,
            sessions,
        } = &mut *state;
        if !handlers.contains_key(&request.agent) {
            match handler_for_agent(&request.agent) {
                Ok(handler) if handlers.len() < MAX_HTTP_SESSIONS => {
                    handlers.insert(request.agent.clone(), handler);
                }
                Ok(_) => {
                    write_request_error(
                        stream,
                        503,
                        "too many MCP agent handlers",
                        response_version,
                        keep_alive,
                    )?;
                    return Ok(keep_alive);
                }
                Err(message) => {
                    // Go writes the handler-creation failure as an internal
                    // JSON-RPC error carrying the request id.
                    let response = error(
                        403,
                        decoded.and_then(|decoded| decoded.id),
                        error_code::INTERNAL_ERROR,
                        &message,
                    )
                    .map_err(std::io::Error::other)?;
                    write_http_response(stream, response, response_version, keep_alive, false)?;
                    return Ok(keep_alive);
                }
            }
        }
        let session_key = format!(
            "{}:{}",
            token
                .as_ref()
                .map_or("legacy-bearer", |token| token.id.as_str()),
            request.agent
        );
        if !sessions.contains_key(&session_key) && sessions.len() >= MAX_HTTP_SESSIONS {
            write_request_error(
                stream,
                503,
                "too many MCP sessions",
                response_version,
                keep_alive,
            )?;
            return Ok(keep_alive);
        }
        Arc::clone(sessions.entry(session_key).or_insert_with(|| {
            Arc::new(Mutex::new(
                handlers
                    .get(&request.agent)
                    .expect("agent handler inserted")
                    .new_session(),
            ))
        }))
    };
    let response = {
        let mut handler = handler
            .lock()
            .map_err(|_| std::io::Error::other("MCP HTTP session poisoned"))?;
        match token.as_ref() {
            Some(token) => {
                handler.set_token_scope(token.allowed_tools.as_deref().unwrap_or_default());
                handler.set_token_registry_hash(&token.tool_registry_hash);
                handler.set_token_id(&token.id);
            }
            None => {
                handler.set_token_scope(&["*".to_owned()]);
                handler.set_token_registry_hash("");
                handler.set_token_id("");
            }
        }
        handler.set_request_context(request_context.clone());
        handle_request(http_request, &mut handler)
            .map_err(|error| std::io::Error::other(error.to_string()))?
    };
    write_http_response(stream, response, response_version, keep_alive, false)?;
    Ok(keep_alive)
}

struct WireRequest {
    method: String,
    path: String,
    http_version: String,
    host: String,
    origin: String,
    authorization: String,
    agent: String,
    content_type: String,
    accept: String,
    protocol_version: String,
    enroll_timestamp: String,
    enroll_proof: String,
    forwarded_for: String,
    real_ip: String,
    connection: String,
    body: String,
    body_error: Option<(u16, &'static str)>,
}

/// Headers whose interpretation drives framing, routing or authentication.
/// A repeated occurrence is rejected (request-smuggling ambiguity); repeats of
/// every other field are accepted with Go's first-value semantics.
const DUPLICATE_SENSITIVE_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "x-symaira-agent",
    "content-type",
    "content-length",
    "transfer-encoding",
    "origin",
    "mcp-protocol-version",
    "x-enroll-timestamp",
    "x-enroll-proof",
    "connection",
    "expect",
];

fn read_wire_request(
    reader: &mut BufReader<HttpStream>,
    first_byte_timeout: Duration,
    timeouts: HttpTimeouts,
    first_request: bool,
) -> Result<Option<WireRequest>, std::io::Error> {
    let waiting_started = Instant::now();
    reader.get_mut().head_response = false;
    reader.get_mut().http10_response = false;
    reader.get_mut().set_write_deadline(None);
    reader
        .get_mut()
        .set_read_timeout(Some(first_byte_timeout))?;
    reader
        .get_mut()
        .set_read_deadline(waiting_started.checked_add(first_byte_timeout));
    let has_first_byte = !reader.fill_buf()?.is_empty();
    if has_first_byte && let Some(lifecycle) = &reader.get_ref().lifecycle {
        lifecycle.request_started();
    }
    let request_started = if first_request {
        waiting_started
    } else {
        Instant::now()
    };
    if has_first_byte {
        reader
            .get_mut()
            .set_read_timeout(Some(timeouts.initial_read))?;
        // Go (net/http `readRequest`): the header deadline is ReadHeaderTimeout
        // alone, even when it exceeds ReadTimeout; the whole-request deadline
        // only replaces it once the headers are complete (ADR 0037 R17).
        reader
            .get_mut()
            .set_read_deadline(request_started.checked_add(timeouts.initial_read));
    }
    let Some(first) = read_bounded_line(reader, MAX_HTTP_REQUEST_LINE)? else {
        return Ok(None);
    };
    let request_line = parse_crlf_line(&first)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    reader.get_mut().head_response = method == "HEAD";
    reader.get_mut().http10_response = version == "HTTP/1.0";
    if method.is_empty()
        || path.is_empty()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
        || !method.bytes().all(is_http_token)
        || !path.starts_with('/')
        || path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(invalid_http("invalid HTTP request line"));
    }
    let method = method.to_owned();
    let path = path.to_owned();
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut header_bytes = first.len();
    loop {
        let Some(line) = read_bounded_line(reader, MAX_HTTP_HEADERS)? else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "incomplete HTTP headers",
            ));
        };
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HTTP_HEADERS {
            return Err(invalid_http("HTTP headers too large"));
        }
        if line == b"\r\n" {
            break;
        }
        let line = parse_crlf_line(&line)?;
        let Some((name, value)) = line.split_once(':') else {
            return Err(invalid_http("malformed HTTP header"));
        };
        if name.is_empty() || !name.bytes().all(is_http_token) {
            return Err(invalid_http("invalid HTTP header name"));
        }
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(invalid_http("invalid HTTP header value"));
        }
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        if let Some(previous) = headers.get_mut(&name) {
            if name == "accept" {
                previous.push(',');
                previous.push_str(value);
            } else if DUPLICATE_SENSITIVE_HEADERS.contains(&name.as_str()) {
                return Err(invalid_http("duplicate HTTP header"));
            }
            // Any other repeated field is not interpreted; like Header.Get the
            // first value stays authoritative.
        } else {
            headers.insert(name, value.to_owned());
        }
    }
    if headers.get("host").is_none_or(String::is_empty) {
        return Err(invalid_http("missing Host header"));
    }
    if version == "HTTP/1.1"
        && headers
            .get("expect")
            .is_some_and(|expect| !expect.eq_ignore_ascii_case("100-continue"))
    {
        return Err(invalid_http("expectation failed"));
    }
    reader
        .get_mut()
        .set_read_timeout(Some(timeouts.request_read))?;
    reader
        .get_mut()
        .set_read_deadline(request_started.checked_add(timeouts.request_read));
    reader.get_mut().set_write_deadline(
        Instant::now()
            .checked_add(timeouts.write)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "HTTP write deadline")
            })
            .map(Some)?,
    );
    let (body, body_error) = if let Some(encoding) = headers.get("transfer-encoding") {
        if version != "HTTP/1.1"
            || !encoding.eq_ignore_ascii_case("chunked")
            || headers.contains_key("content-length")
        {
            return Err(invalid_http("ambiguous or unsupported transfer encoding"));
        }
        let body = read_chunked_body(reader)?;
        let body = String::from_utf8(body).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "request body is not UTF-8")
        })?;
        (body, None)
    } else {
        let length = match headers.get("content-length") {
            // net/http accepts only unsigned decimal digits (no sign, hex or
            // separators) that fit 63 bits.
            Some(value) => Some(value)
                .filter(|value| {
                    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value <= i64::MAX as u64)
                .and_then(|value| usize::try_from(value).ok())
                .ok_or_else(|| invalid_http("invalid Content-Length"))?,
            None => 0,
        };
        if length > MAX_HTTP_BODY {
            // Only MCP owns the measured streaming body classification. Other
            // routes keep accepted main's immediate invalid-JSON 400, without
            // waiting for oversized input or changing their error envelope.
            if path.split('?').next() != Some("/mcp") {
                return Err(invalid_http("invalid JSON"));
            }
            // Let the existing streaming parser reject definitive syntax errors
            // without waiting for an oversized peer to send the remaining body.
            // Take still bounds consumption; incomplete/valid prefixes need the
            // same lookahead before Go's measured 413 can be returned.
            let failure = match envelope::parse_reader(reader.take(MAX_HTTP_BODY as u64)) {
                Err(error) if error.is_io() => return Err(error.into()),
                Err(error) if !error.is_eof() => (400, "invalid JSON"),
                _ => {
                    // Consume one lookahead byte, like Go's MaxBytesReader. The
                    // one-byte-over response must not race an unread TCP byte.
                    let mut lookahead = [0; 1];
                    reader.read_exact(&mut lookahead)?;
                    (413, "request body too large")
                }
            };
            // Defer MCP body errors until its existing admission/content checks.
            (String::new(), Some(failure))
        } else {
            let mut body = vec![0; length];
            reader.read_exact(&mut body)?;
            let body = String::from_utf8(body).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "request body is not UTF-8")
            })?;
            (body, None)
        }
    };
    // Absolute input deadlines bound the read phases only; clear the socket
    // deadline once the complete request has been consumed.
    reader.get_mut().set_read_deadline(None);
    let get = |name: &str| headers.get(name).cloned().unwrap_or_default();
    Ok(Some(WireRequest {
        method,
        path,
        http_version: version.to_owned(),
        host: get("host"),
        origin: get("origin"),
        authorization: get("authorization"),
        agent: get("x-symaira-agent"),
        content_type: get("content-type"),
        accept: get("accept"),
        protocol_version: get("mcp-protocol-version"),
        enroll_timestamp: get("x-enroll-timestamp"),
        enroll_proof: get("x-enroll-proof"),
        forwarded_for: get("x-forwarded-for"),
        real_ip: get("x-real-ip"),
        connection: get("connection"),
        body,
        body_error,
    }))
}

fn read_chunked_body(reader: &mut BufReader<HttpStream>) -> Result<Vec<u8>, std::io::Error> {
    let mut body = Vec::new();
    let mut excess = 0_usize;
    loop {
        let line = read_bounded_line(reader, MAX_HTTP_CHUNK_LINE)
            .map_err(chunk_read_error)?
            .ok_or_else(|| invalid_http("incomplete chunk header"))?;
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or_else(|| invalid_http("invalid chunk header terminator"))?;
        let size = line
            .trim_ascii_end()
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or_default();
        if size.is_empty() || size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid_http("invalid chunk length"));
        }
        let size = u64::from_str_radix(
            std::str::from_utf8(size).map_err(|_| invalid_http("invalid chunk length"))?,
            16,
        )
        .map_err(|_| invalid_http("invalid chunk length"))?;
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        excess = excess
            .saturating_add(line.len().saturating_add(2))
            .saturating_sub(16_usize.saturating_add(size.saturating_mul(2)));
        if excess > MAX_HTTP_CHUNK_OVERHEAD {
            return Err(invalid_http("excessive chunk overhead"));
        }
        if size == 0 {
            break;
        }
        let retained = size.min(MAX_HTTP_BODY + 1 - body.len());
        let offset = body.len();
        body.resize(offset + retained, 0);
        reader
            .read_exact(&mut body[offset..])
            .map_err(chunk_read_error)?;
        if body.len() > MAX_HTTP_BODY {
            // One bounded prefetch consumes a short chunk terminator/final
            // chunk already sent by a just-over-limit peer. Closing with
            // those bytes unread in the TCP receive queue can erase the 413
            // response with a reset. Never drain an arbitrary oversized body.
            let previous_timeout = match &reader.get_ref().transport {
                HttpTransport::Tcp(socket, _) => socket.read_timeout()?,
                HttpTransport::Tls(stream) => stream.sock.read_timeout()?,
            };
            reader
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(10)))?;
            let previous_deadline = reader.get_ref().read_deadline();
            let prefetch_deadline = Instant::now().checked_add(Duration::from_millis(10));
            reader
                .get_mut()
                .set_read_deadline(match (previous_deadline, prefetch_deadline) {
                    (Some(request), Some(prefetch)) => Some(request.min(prefetch)),
                    (request, prefetch) => request.or(prefetch),
                });
            let _ = reader.fill_buf();
            reader.get_mut().set_read_timeout(previous_timeout)?;
            reader.get_mut().set_read_deadline(previous_deadline);
            let invalid = envelope::prefix_is_definitively_invalid(&body[..MAX_HTTP_BODY]);
            return Err(invalid_http(if invalid {
                "invalid JSON"
            } else {
                "request body too large"
            }));
        }
        let mut terminator = [0; 2];
        reader
            .read_exact(&mut terminator)
            .map_err(chunk_read_error)?;
        if terminator != *b"\r\n" {
            return Err(invalid_http("invalid chunk data terminator"));
        }
    }
    let mut trailer_bytes = 0_usize;
    loop {
        let line = read_bounded_line(reader, MAX_HTTP_HEADERS)
            .map_err(chunk_read_error)?
            .ok_or_else(|| invalid_http("incomplete chunk trailers"))?;
        trailer_bytes = trailer_bytes.saturating_add(line.len());
        if trailer_bytes > MAX_HTTP_HEADERS {
            return Err(invalid_http("chunk trailers too large"));
        }
        if line == b"\r\n" {
            break;
        }
        let (name, value) = parse_crlf_line(&line)?
            .split_once(':')
            .ok_or_else(|| invalid_http("invalid chunk trailer"))?;
        if name.is_empty()
            || !name.bytes().all(is_http_token)
            || value
                .bytes()
                .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
            || [
                "host",
                "authorization",
                "origin",
                "cookie",
                "proxy-authorization",
                "content-type",
                "accept",
                "mcp-protocol-version",
                "connection",
                "upgrade",
                "trailer",
                "te",
                "content-length",
                "transfer-encoding",
                "x-symaira-agent",
                "x-enroll-timestamp",
                "x-enroll-proof",
            ]
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
        {
            return Err(invalid_http("invalid or security-sensitive chunk trailer"));
        }
        // Ordinary trailers are validated and discarded; they never replace
        // the original route, authentication or enrollment metadata.
    }
    Ok(body)
}

fn chunk_read_error(error: std::io::Error) -> std::io::Error {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => invalid_http("incomplete chunk framing"),
        _ => error,
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "incomplete HTTP line",
                ))
            };
        }
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        if line.len().saturating_add(count) > max_bytes {
            return Err(invalid_http("HTTP line too large"));
        }
        let complete = available[count - 1] == b'\n';
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if complete {
            return Ok(Some(line));
        }
    }
}

fn parse_crlf_line(bytes: &[u8]) -> Result<&str, std::io::Error> {
    let Some(line) = bytes.strip_suffix(b"\r\n") else {
        return Err(invalid_http("HTTP lines must end in CRLF"));
    };
    std::str::from_utf8(line).map_err(|_| invalid_http("HTTP headers must be UTF-8"))
}

fn is_http_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn invalid_http(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn lookup_token(
    registry_path: &Path,
    bearer: &str,
) -> Result<Option<symvault_store::token_registry::TokenRecord>, std::io::Error> {
    let registry = match load_token_registry(registry_path) {
        Ok(registry) => registry,
        Err(error) => LAST_GOOD_REGISTRY
            .lock()
            .ok()
            .and_then(|cache| cache.get(registry_path).cloned())
            .ok_or(error)?,
    };
    let now = time::OffsetDateTime::now_utc();
    let tokens = registry
        .tokens
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(id, token)| token.map(|token| (id, token)))
        .collect::<BTreeMap<_, _>>();
    let Some(token) = symvault_store::token_registry::lookup_raw_bearer(&tokens, bearer, now)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?
    else {
        return Ok(None);
    };
    Ok(Some(token.clone()))
}

fn load_token_registry(registry_path: &Path) -> Result<TokenRegistry, std::io::Error> {
    // The read and the cache update happen under one lock so a slow reader can
    // never overwrite a newer state published by the poller (or a request).
    let mut cache = LAST_GOOD_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let registry = read_token_registry(registry_path)?;
    cache.insert(registry_path.to_path_buf(), registry.clone());
    Ok(registry)
}

/// How often the background poller stats the registry. Go polls every 2 s
/// (`http_setup.go`: `StartFileWatcher(ctx, 2*time.Second)`); polling faster is
/// never more permissive than Go, because it only ever publishes a newer
/// successfully parsed state sooner, which narrows (never widens) the window in
/// which a revoked token survives a later corrupt or deleted file.
const REGISTRY_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Go's `os.SameFile` + mtime + size identity of the registry file.
#[derive(PartialEq, Eq)]
struct RegistryFileId {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    modified: Option<std::time::SystemTime>,
    len: u64,
}

fn registry_file_id(registry_path: &Path) -> Option<RegistryFileId> {
    let metadata = fs::metadata(registry_path).ok()?;
    #[cfg(unix)]
    let (device, inode) = {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), metadata.ino())
    };
    Some(RegistryFileId {
        #[cfg(unix)]
        device,
        #[cfg(unix)]
        inode,
        modified: metadata.modified().ok(),
        len: metadata.len(),
    })
}

/// One tick of Go's `StartFileWatcher`: a failed stat is ignored (the in-memory
/// registry is retained); a changed file is reloaded, and the new state replaces
/// the cache only when it parses. The identity is recorded before the reload, so
/// a file that fails to parse is not retried until it changes again.
fn poll_registry_once(registry_path: &Path, last: &mut Option<RegistryFileId>) {
    let Some(current) = registry_file_id(registry_path) else {
        return;
    };
    if last.as_ref() == Some(&current) {
        return;
    }
    *last = Some(current);
    if let Err(error) = load_token_registry(registry_path) {
        let _ = writeln!(
            std::io::stderr().lock(),
            "error reloading token registry from {}: {error}",
            registry_path.display()
        );
    }
}

/// Stops the registry poller when the serving scope ends.
struct RegistryWatcherStop {
    stop: Arc<AtomicBool>,
    thread: thread::Thread,
}

impl Drop for RegistryWatcherStop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

fn watch_registry(registry_path: &Path, stop: &AtomicBool, interval: Duration) {
    // No initial identity: the first tick re-reads once, which only closes the
    // window between the startup load and the watcher start.
    let mut last = None;
    while !stop.load(Ordering::Acquire) {
        thread::park_timeout(interval);
        if stop.load(Ordering::Acquire) {
            break;
        }
        poll_registry_once(registry_path, &mut last);
    }
}

fn read_token_registry(registry_path: &Path) -> Result<TokenRegistry, std::io::Error> {
    let encrypted = registry_path.with_file_name("registry.age");
    if encrypted.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "encrypted token registry is unsupported",
        ));
    }
    let metadata = fs::symlink_metadata(registry_path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "token registry must be a regular file",
        ));
    }
    let bytes = fs::read(registry_path)?;
    if bytes.len() > 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token registry too large",
        ));
    }
    let value = symvault_store::go_registry::decode_go_registry(&bytes)?;
    let registry: TokenRegistry = serde_json::from_value(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    Ok(registry)
}

/// Whether the registry file holds at least one hashed entry (Go's
/// `len(reg.entries) > 0` after `Load`). A missing file is an empty registry;
/// every other load failure is fatal, as for Go's `LoadTokenSystem`.
pub fn registry_has_entries(registry_path: &Path) -> Result<bool, std::io::Error> {
    match fs::symlink_metadata(registry_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    Ok(load_token_registry(registry_path)?
        .tokens
        .unwrap_or_default()
        .values()
        .flatten()
        .any(|token| !token.hash.is_empty()))
}

pub(super) fn allowed_origin(origin: &str, request_host: &str) -> bool {
    let Some((request_host, _)) = validated_authority(request_host, 80) else {
        return false;
    };
    if !loopback_host(&request_host) {
        return false;
    }
    if origin.trim().is_empty() {
        return true;
    }
    let Some((scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80
    } else if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        return false;
    };
    validated_authority(authority, default_port).is_some_and(|(host, _)| loopback_host(&host))
}

pub(super) fn allowed_origin_for_transport(origin: &str, request_host: &str, secure: bool) -> bool {
    if !secure {
        return allowed_origin(origin, request_host);
    }
    if origin.trim().is_empty() {
        return tls_authority(request_host).is_some();
    }
    let Some((scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    if scheme != "https" {
        return false;
    }
    let Some(origin_authority) = tls_authority(authority) else {
        return false;
    };
    tls_authority(request_host)
        .is_some_and(|request_authority| request_authority == origin_authority)
}

fn tls_authority(authority: &str) -> Option<(String, u16)> {
    validated_authority(authority, 443)
}

fn validated_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty()
        || authority.bytes().any(|byte| {
            byte <= 0x20 || byte >= 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b'?' | b'#' | b'%')
        })
    {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let address = host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match suffix {
            "" => default_port,
            suffix => parse_http_port(suffix.strip_prefix(':')?)?,
        };
        (address.to_string(), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                if host.contains(':') {
                    return None;
                }
                (host, parse_http_port(port)?)
            }
            None => (authority, default_port),
        };
        let host = if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
            address.to_string()
        } else {
            let host = host.to_ascii_lowercase();
            if host.len() > 253
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            {
                return None;
            }
            host
        };
        (host, port)
    };
    (port != 0).then_some((host, port))
}

fn parse_http_port(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u16>().ok().filter(|port| *port != 0)
}

fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|address| match address {
            IpAddr::V4(address) => address.is_loopback(),
            IpAddr::V6(address) => {
                address.is_loopback()
                    || address
                        .to_ipv4_mapped()
                        .is_some_and(|address| address.is_loopback())
            }
        })
}

fn write_http_response(
    stream: &mut HttpStream,
    response: HttpResponse,
    version: &str,
    keep_alive: bool,
    head: bool,
) -> Result<(), std::io::Error> {
    // Parsed HEAD applies to every route, including admission and parser errors.
    let head = head || stream.head_response;
    let reason = match response.status {
        200 => "OK",
        401 => "Unauthorized",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        307 => "Temporary Redirect",
        406 => "Not Acceptable",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        501 => "Not Implemented",
        _ => "Internal Server Error",
    };
    write!(stream, "{version} {} {reason}\r\n", response.status)?;
    for (name, value) in &response.headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    let chunked = !head && version == "HTTP/1.1" && response.body.len() > 2048;
    if chunked {
        stream.write_all(b"Transfer-Encoding: chunked\r\n")?;
    } else if !(head
        && response
            .headers
            .iter()
            .any(|(name, value)| *name == "Content-Type" && value.starts_with("text/html")))
    {
        // HEAD consent markup keeps Go's wire shape: no Content-Length row.
        write!(stream, "Content-Length: {}\r\n", response.body.len())?;
    }
    write_connection_header(stream, version, keep_alive)?;
    stream.write_all(b"\r\n")?;
    if head {
        return Ok(());
    }
    if chunked {
        write!(stream, "{:x}\r\n", response.body.len())?;
        stream.write_all(&response.body)?;
        stream.write_all(b"\r\n0\r\n\r\n")
    } else {
        stream.write_all(&response.body)
    }
}

fn write_http_redirect(
    stream: &mut HttpStream,
    location: &str,
    version: &str,
    keep_alive: bool,
) -> Result<(), std::io::Error> {
    write!(
        stream,
        "{version} 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n"
    )?;
    write_connection_header(stream, version, keep_alive)?;
    stream.write_all(b"\r\n")
}

fn write_connection_header(
    stream: &mut HttpStream,
    version: &str,
    keep_alive: bool,
) -> Result<(), std::io::Error> {
    // A response written while the server drains closes the connection.
    let keep_alive = keep_alive
        && stream
            .lifecycle
            .as_ref()
            .is_none_or(shutdown::ConnectionLifecycle::keep_alive_allowed);
    match (version, keep_alive) {
        ("HTTP/1.0", true) => stream.write_all(b"Connection: keep-alive\r\n"),
        ("HTTP/1.1", false) => stream.write_all(b"Connection: close\r\n"),
        _ => Ok(()),
    }
}

static HEALTH_VERSION: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// Sets the version string reported by `GET /health`. The first call wins;
/// the default is `dev`, as in an unstamped Go build.
pub fn set_health_version(version: &'static str) {
    let _ = HEALTH_VERSION.set(version);
}

enum Route {
    Invalid,
    Redirect(String),
    Path(String),
}

/// `http.ServeMux` request-path handling (Go 1.22+): clean the *escaped* path
/// with `path.Clean` (keeping a trailing slash) and redirect when that changes
/// it, then match each segment after percent-decoding. A segment that decodes
/// to a separator or an escape can never name a plain route.
fn route_path(raw: &str) -> Route {
    let (path, query) = match raw.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (raw, None),
    };
    if percent_decode_path(path).is_none() {
        return Route::Invalid;
    }
    let cleaned = clean_route_path(path);
    if cleaned != path {
        let mut location = escape_route_path(&cleaned);
        if let Some(query) = query {
            location.push('?');
            location.push_str(query);
        }
        return Route::Redirect(location);
    }
    let mut decoded = String::new();
    for segment in cleaned.split('/').skip(1) {
        let Some(segment) = percent_decode_path(segment) else {
            return Route::Invalid;
        };
        if segment.contains(['/', '?', '%']) {
            return Route::Path("/\u{0}unroutable".to_owned());
        }
        decoded.push('/');
        decoded.push_str(&segment);
    }
    Route::Path(match query {
        Some(query) => format!("{decoded}?{query}"),
        None => decoded,
    })
}

fn percent_decode_path(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = bytes.get(index + 1..index + 3)?;
            let value = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            decoded.push(value);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

fn clean_route_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let rooted = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut stack = Vec::new();
    for segment in rooted.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            segment => stack.push(segment),
        }
    }
    let mut cleaned = format!("/{}", stack.join("/"));
    if rooted.ends_with('/') && cleaned != "/" {
        cleaned.push('/');
    }
    cleaned
}

/// `url.URL{Path: p}.String()` for a rooted path: escape everything except
/// unreserved characters and `$&+,/:;=@`.
fn escape_route_path(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_'
                    | b'.'
                    | b'~'
                    | b'$'
                    | b'&'
                    | b'+'
                    | b','
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'@'
            )
        {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

fn write_mux_redirect(
    stream: &mut HttpStream,
    location: &str,
    method: &str,
    version: &str,
    keep_alive: bool,
) -> Result<(), std::io::Error> {
    let location: String = location
        .bytes()
        .map(|byte| {
            if byte >= 0x80 {
                format!("%{byte:02X}")
            } else {
                char::from(byte).to_string()
            }
        })
        .collect();
    write!(
        stream,
        "{version} 307 Temporary Redirect\r\nLocation: {location}\r\n"
    )?;
    let body = if method == "GET" {
        let html = location
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;");
        format!("<a href=\"{html}\">Temporary Redirect</a>.\n\n").into_bytes()
    } else {
        Vec::new()
    };
    if matches!(method, "GET" | "HEAD") {
        stream.write_all(b"Content-Type: text/html; charset=utf-8\r\n")?;
    }
    if method != "HEAD" {
        write!(stream, "Content-Length: {}\r\n", body.len())?;
    }
    write_connection_header(stream, version, keep_alive)?;
    stream.write_all(b"\r\n")?;
    stream.write_all(&body)
}

/// Unauthenticated Go mux routes that exist independent of OAuth/MCP: the
/// health document and the metrics stub of a build without metrics support.
fn builtin_route_response(
    request: &WireRequest,
    local: std::net::SocketAddr,
) -> Option<HttpResponse> {
    match request.path.split('?').next() {
        Some("/health") => {
            let timestamp = time::OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .ok()?
                .format(&time::format_description::well_known::Rfc3339)
                .ok()?;
            let mut body = serde_json::to_vec(&serde_json::json!({
                "port": local.port(),
                "status": "healthy",
                "timestamp": timestamp,
                "version": HEALTH_VERSION.get().copied().unwrap_or("dev"),
            }))
            .ok()?;
            body.push(b'\n');
            Some(HttpResponse {
                status: 200,
                headers: vec![("Content-Type", "application/json")],
                body,
            })
        }
        Some("/metrics") => Some(HttpResponse {
            status: 501,
            headers: vec![("Content-Type", "text/plain; charset=utf-8")],
            body: b"metrics not compiled in (build with -tags metrics)\n".to_vec(),
        }),
        _ => None,
    }
}

fn well_known_response(
    request: &WireRequest,
    local: std::net::SocketAddr,
    secure: bool,
) -> Option<HttpResponse> {
    if request.path.split('?').next() != Some("/.well-known/oauth-protected-resource") {
        return None;
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return Some(method_not_allowed("GET, HEAD"));
    }
    let scheme = if secure { "https" } else { "http" };
    let resource = format!("{scheme}://{local}/mcp");
    let mut body = serde_json::to_vec(&serde_json::json!({
        "resource": resource,
        "bearer_methods_supported": ["header"],
        "resource_name": "Symaira Vault MCP Server",
    }))
    .ok()?;
    body.push(b'\n');
    Some(HttpResponse {
        status: 200,
        headers: vec![("Content-Type", "application/json")],
        body,
    })
}

pub(super) fn method_not_allowed(allow: &'static str) -> HttpResponse {
    HttpResponse {
        status: 405,
        headers: vec![
            ("Allow", allow),
            ("Content-Type", "text/plain; charset=utf-8"),
            ("X-Content-Type-Options", "nosniff"),
        ],
        body: b"Method Not Allowed\n".to_vec(),
    }
}

fn write_plain_error(
    stream: &mut HttpStream,
    status: u16,
    message: &str,
) -> Result<(), std::io::Error> {
    write_http_error(stream, status, message)
}

fn write_http_error(
    stream: &mut HttpStream,
    status: u16,
    message: &str,
) -> Result<(), std::io::Error> {
    let body = format!("{message}\n");
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let version = if stream.http10_response {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    write!(
        stream,
        "{version} {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n",
        body.len()
    )?;
    write_connection_header(stream, version, false)?;
    stream.write_all(b"\r\n")?;
    if stream.head_response {
        Ok(())
    } else {
        stream.write_all(body.as_bytes())
    }
}

fn write_request_error(
    stream: &mut HttpStream,
    status: u16,
    message: &str,
    version: &str,
    keep_alive: bool,
) -> Result<(), std::io::Error> {
    let body = format!("{message}\n");
    let reason = match status {
        401 => "Unauthorized",
        403 => "Forbidden",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write!(
        stream,
        "{version} {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n",
        body.len()
    )?;
    write_connection_header(stream, version, keep_alive)?;
    stream.write_all(b"\r\n")?;
    if stream.head_response {
        Ok(())
    } else {
        stream.write_all(body.as_bytes())
    }
}

fn write_json_error_for_request(
    stream: &mut HttpStream,
    status: u16,
    message: &str,
    version: &str,
    keep_alive: bool,
) -> Result<(), std::io::Error> {
    let body = format!(
        "{{\"error\":{{\"message\":{},\"code\":-32600}},\"jsonrpc\":\"2.0\"}}\n",
        serde_json::to_string(message).unwrap_or_else(|_| "\"invalid request\"".into())
    );
    write!(
        stream,
        "{version} {status} Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    )?;
    write_connection_header(stream, version, keep_alive)?;
    stream.write_all(b"\r\n")?;
    if stream.head_response {
        Ok(())
    } else {
        stream.write_all(body.as_bytes())
    }
}

fn request_metadata_error(request: &HttpRequest<'_>) -> Result<Option<HttpResponse>, Error> {
    if request.method != "POST" {
        return error(405, None, error_code::INVALID_REQUEST, "method not allowed").map(Some);
    }
    if request.path.split('?').next() != Some("/mcp") {
        return Ok(Some(HttpResponse {
            status: 404,
            headers: vec![
                ("Content-Type", "text/plain; charset=utf-8"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            body: b"404 page not found\n".to_vec(),
        }));
    }
    if !is_json_content_type(request.content_type) {
        return error(
            415,
            None,
            error_code::INVALID_REQUEST,
            "Content-Type must be application/json",
        )
        .map(Some);
    }
    if !accepts_response(request.accept) {
        return error(
            406,
            None,
            error_code::INVALID_REQUEST,
            "Accept must include application/json and text/event-stream",
        )
        .map(Some);
    }
    Ok(None)
}

/// Handles the initialize-sized `/mcp` HTTP slice using the shared JSON-RPC
/// handler. The caller owns TCP, authentication, and connection lifecycle.
pub fn handle_request(
    request: HttpRequest<'_>,
    handler: &mut ProtocolHandler,
) -> Result<HttpResponse, Error> {
    if let Some(response) = request_metadata_error(&request)? {
        return Ok(response);
    }
    if request.body.len() > MAX_HTTP_BODY {
        // Match the socket parser's bounded prefix classification. Byte slicing
        // also remains safe when the budget ends within a UTF-8 character.
        if envelope::prefix_is_definitively_invalid(&request.body.as_bytes()[..MAX_HTTP_BODY]) {
            return self::error(400, None, error_code::PARSE_ERROR, "invalid JSON");
        }
        return error(413, None, error_code::PARSE_ERROR, "request body too large");
    }
    // Go decodes into transport.Message without the stdio loop's jsonrpc and
    // method guards; reproduce that envelope, then dispatch the message as is.
    let Ok(message) = envelope::decode(request.body) else {
        return error(400, None, error_code::PARSE_ERROR, "invalid JSON");
    };
    if request.body.len() > MAX_HTTP_BODY {
        return error(413, None, error_code::PARSE_ERROR, "request body too large");
    }

    let version = request.protocol_version.trim();
    if !version.is_empty() && !is_supported_protocol_version(version) {
        return error(
            400,
            message.id,
            error_code::INVALID_REQUEST,
            "unsupported MCP-Protocol-Version",
        );
    }

    match handler.handle_message(&message)? {
        Some(response) => {
            let mut body = crate::encode(&response)?;
            body.push('\n');
            Ok(HttpResponse {
                status: 200,
                headers: vec![("Content-Type", "application/json")],
                body: body.into_bytes(),
            })
        }
        None => Ok(HttpResponse {
            status: 202,
            headers: Vec::new(),
            body: Vec::new(),
        }),
    }
}

fn error(
    status: u16,
    id: Option<Box<serde_json::value::RawValue>>,
    code: i32,
    message: &str,
) -> Result<HttpResponse, Error> {
    let mut body = crate::encode(&Message::error_response(id, code, message, None))?;
    body.push('\n');
    let mut headers = vec![("Content-Type", "application/json")];
    if status == 405 {
        headers.push(("Allow", "POST"));
    }
    Ok(HttpResponse {
        status,
        headers,
        body: body.into_bytes(),
    })
}

pub(super) fn is_json_content_type(value: &str) -> bool {
    parse_mime_media_type(value).is_some_and(|media_type| media_type == "application/json")
}

fn accepts_response(value: &str) -> bool {
    let mut json = false;
    let mut event_stream = false;
    for part in value.split(',') {
        match parse_mime_media_type(part).as_deref() {
            Some("*/*" | "application/*" | "application/json") => json = true,
            Some("text/event-stream") => event_stream = true,
            _ => {}
        }
    }
    json && event_stream
}

fn parse_mime_media_type(value: &str) -> Option<String> {
    let parts = split_mime_parts(value, ';')?;
    let media = parts.first()?.trim();
    let (top, sub) = media.split_once('/')?;
    if media.matches('/').count() != 1 || !is_mime_token(top) || !is_mime_token(sub) {
        return None;
    }
    let mut parameters = std::collections::HashSet::new();
    for (index, parameter) in parts.iter().enumerate().skip(1) {
        // mime.ParseMediaType ignores one trailing semicolon.
        if index == parts.len() - 1 && parameter.trim().is_empty() {
            continue;
        }
        let (name, value) = parameter.split_once('=')?;
        let name = name.trim();
        let value = value.trim();
        if !is_mime_token(name) || !parameters.insert(name.to_ascii_lowercase()) {
            return None;
        }
        if value.starts_with('"') {
            let bytes = value.as_bytes();
            if bytes.len() < 2 || bytes.last() != Some(&b'"') {
                return None;
            }
            let mut escaped = false;
            for byte in &bytes[1..bytes.len() - 1] {
                if escaped {
                    if *byte < 0x20 || *byte == 0x7f {
                        return None;
                    }
                    escaped = false;
                } else if *byte == b'\\' {
                    escaped = true;
                } else if *byte == b'"' || *byte < 0x20 || *byte == 0x7f {
                    return None;
                }
            }
            if escaped {
                return None;
            }
        } else if !is_mime_token(value) {
            return None;
        }
    }
    Some(media.to_ascii_lowercase())
}

fn split_mime_parts(value: &str, separator: char) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if character == separator && !quoted {
            parts.push(&value[start..index]);
            start = index + character.len_utf8();
        }
    }
    if quoted || escaped {
        return None;
    }
    parts.push(&value[start..]);
    Some(parts)
}

fn is_mime_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

#[cfg(test)]
mod tests {
    // The socket, poll and channel bounds below are setup bounds, not the
    // behavior under test: generous so load and coverage instrumentation
    // cannot win the race (#1564-#1567). The HttpTimeouts tests that pin Go's
    // idle/read behavior keep their short values.
    use super::*;
    use serde::Deserialize;
    use std::{io::BufRead, thread};

    const BEARER: &str = "http001-rust-loopback-token";
    const BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1"}}}"#;

    type TestState = Mutex<HttpServerState<fn(&str) -> Result<ProtocolHandler, String>>>;

    fn test_handler(_: &str) -> Result<ProtocolHandler, String> {
        Ok(ProtocolHandler::new("symaira", "1.0.0"))
    }

    fn test_state() -> TestState {
        Mutex::new(HttpServerState {
            handler_for_agent: test_handler,
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        })
    }

    /// The `K_gate` a test vault's flow records are sealed with (design §5.12.3).
    fn test_gate_key() -> std::sync::Arc<symvault_core::gate::GateMacKey> {
        std::sync::Arc::new(
            symvault_core::gate::GateMacKey::new(b"http-test-gate-key".to_vec()).expect("gate key"),
        )
    }

    /// A HEAD request to an unrouted path gets the status and headers of the GET
    /// 404 (`404 page not found`, same Content-Length) with the body suppressed.
    #[test]
    fn head_to_an_unrouted_path_returns_404_with_a_suppressed_body() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("accept");
                let state = test_state();
                serve_connection_shared(
                    stream,
                    Path::new("missing-token-registry.json"),
                    &state,
                    None,
                    None,
                    HttpTimeouts::default(),
                )
                .expect("serve unrouted request");
            }
        });
        let raw = |method: &str| {
            let mut stream = TcpStream::connect(address).expect("connect");
            write!(
                stream,
                "{method} /no-such-route HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
            )
            .expect("send request");
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).expect("read until close");
            String::from_utf8(bytes).expect("HTTP response UTF-8")
        };
        let get = raw("GET");
        let head = raw("HEAD");
        server.join().expect("server thread");

        assert_eq!(raw_status(&get), 404, "{get}");
        assert_eq!(raw_body(&get), "404 page not found\n");
        assert_eq!(raw_status(&head), 404, "{head}");
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
        assert!(head.contains("Content-Length: 19\r\n"), "{head}");
        assert_eq!(raw_body(&head), "", "HEAD must not carry a body: {head:?}");
        assert_eq!(
            head.split_once("\r\n\r\n").map(|(headers, _)| headers),
            get.split_once("\r\n\r\n").map(|(headers, _)| headers),
            "HEAD and GET must send the same status line and headers"
        );
    }

    #[test]
    fn local_approval_route_is_mounted_without_mcp_bearer_auth() {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        use time::{OffsetDateTime, format_description::well_known::Rfc3339};

        let go_local =
            include_str!("../../../testdata/port/go-snapshots/internal/approval/local.go.txt");
        assert!(go_local.contains("/api/v1/local/approvals"));
        assert!(go_local.contains("/api/v1/local/approvals/"));

        let queue = Arc::new(ApprovalQueue::default());
        let id = queue
            .enqueue("agent", "notes/file", true, "write")
            .expect("enqueue approval");
        let secret = b"go-contract-secret".to_vec();
        let timestamp = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .expect("whole second")
            .format(&Rfc3339)
            .expect("format proof timestamp");
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).expect("HMAC key");
        mac.update(timestamp.as_bytes());
        let proof = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let local_approval = LocalApprovalApi::new(queue, secret);
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("accept");
                let state = test_state();
                serve_connection_shared(
                    stream,
                    Path::new("missing-token-registry.json"),
                    &state,
                    None,
                    Some(&local_approval),
                    HttpTimeouts::default(),
                )
                .expect("serve local approval API");
            }
        });
        let mut stream = TcpStream::connect(address).expect("connect unauthorized client");
        write!(
            stream,
            "GET /api/v1/local/approvals HTTP/1.1\r\nHost: {address}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .expect("send unauthenticated request");
        let unauthorized = read_http_response(&mut BufReader::new(stream));
        assert_eq!(raw_status(&unauthorized), 401, "{unauthorized}");

        let mut stream = TcpStream::connect(address).expect("connect authorized client");
        write!(
            stream,
            "GET /api/v1/local/approvals HTTP/1.1\r\nHost: {address}\r\nX-Enroll-Timestamp: {timestamp}\r\nX-Enroll-Proof: {proof}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .expect("send request");
        let response = read_http_response(&mut BufReader::new(stream));
        server.join().expect("server thread");
        assert_eq!(raw_status(&response), 200, "{response}");
        let listed: serde_json::Value =
            serde_json::from_str(raw_body(&response)).expect("approval list JSON");
        assert_eq!(listed["requests"][0]["id"], id);
        assert_eq!(listed["requests"][0]["status"], "pending");
    }

    #[test]
    fn waiting_mcp_approval_does_not_block_local_decision_on_same_server() {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        use time::{OffsetDateTime, format_description::well_known::Rfc3339};

        struct WaitingApprovalRuntime(Arc<ApprovalQueue>);

        impl crate::ToolCallRuntime for WaitingApprovalRuntime {
            fn authorize(
                &self,
                _name: &str,
                _arguments: &serde_json::Value,
            ) -> Result<(), crate::ToolCallResult> {
                Ok(())
            }

            fn call(
                &self,
                _name: &str,
                _arguments: &serde_json::Value,
            ) -> Result<crate::ToolCallResult, String> {
                let outcome = self.0.request_and_wait(
                    "http-test",
                    "notes/file",
                    true,
                    "MCP HTTP concurrency test",
                )?;
                Ok(crate::ToolCallResult::text(outcome.status))
            }
        }

        fn signed_request(
            address: std::net::SocketAddr,
            secret: &[u8],
            method: &str,
            path: &str,
        ) -> String {
            let timestamp = OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .expect("whole second")
                .format(&Rfc3339)
                .expect("format proof timestamp");
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
            mac.update(timestamp.as_bytes());
            let proof = mac
                .finalize()
                .into_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {address}\r\nX-Enroll-Timestamp: {timestamp}\r\nX-Enroll-Proof: {proof}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        }

        let queue = Arc::new(ApprovalQueue::default());
        let secret = b"same-server-approval-proof".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let registry_dir = tempfile::tempdir().expect("token registry directory");
        let registry_path = registry(registry_dir.path());
        let handler_queue = Arc::clone(&queue);
        let local_approval = LocalApprovalApi::new(Arc::clone(&queue), secret.clone());

        // This is the production accept loop. Each connection is dispatched to
        // its own worker, so a pending tools/call can coexist with the local API.
        let _server = thread::spawn(move || {
            serve_loopback_inner(
                listener,
                &registry_path,
                move |_| {
                    Ok(ProtocolHandler::with_tool_call_runtime(
                        "symaira",
                        "1.0.0",
                        Arc::new(WaitingApprovalRuntime(Arc::clone(&handler_queue))),
                    ))
                },
                None,
                None,
                Some(Arc::new(local_approval)),
            )
            .expect("serve production loopback accept loop");
        });

        let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1"}}}"#;
        let initialize_request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{initialize}",
            initialize.len()
        );
        let mut stream = TcpStream::connect(address).expect("connect initialize request");
        stream
            .write_all(initialize_request.as_bytes())
            .expect("send initialize request");
        let initialized = read_http_response(&mut BufReader::new(stream));
        assert_eq!(raw_status(&initialized), 200, "{initialized}");

        let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"set_entry_field","arguments":{"path":"notes/file","field":"title","value":"updated"}}}"#;
        let call_request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call}",
            call.len()
        );
        let mut pending_call = TcpStream::connect(address).expect("connect MCP call");
        pending_call
            .write_all(call_request.as_bytes())
            .expect("send MCP call");

        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let pending = loop {
            let requests = queue.pending().expect("list pending approvals");
            if let Some(request) = requests.into_iter().next() {
                break request;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "MCP tools/call did not reach approval queue"
            );
            thread::sleep(Duration::from_millis(5));
        };

        let list_request = signed_request(address, &secret, "GET", "/api/v1/local/approvals");
        let mut local_list = TcpStream::connect(address).expect("connect local approval list");
        local_list
            .write_all(list_request.as_bytes())
            .expect("send local approval list");
        let listed = read_http_response(&mut BufReader::new(local_list));
        assert_eq!(raw_status(&listed), 200, "{listed}");
        let listed: serde_json::Value =
            serde_json::from_str(raw_body(&listed)).expect("approval list JSON");
        assert_eq!(listed["requests"][0]["id"], pending.id);
        assert_eq!(listed["requests"][0]["status"], "pending");

        let approve_path = format!("/api/v1/local/approvals/{}/approve", pending.id);
        let approve_request = signed_request(address, &secret, "POST", &approve_path);
        let mut local_decision =
            TcpStream::connect(address).expect("connect local approval decision");
        local_decision
            .write_all(approve_request.as_bytes())
            .expect("send local approval decision");
        let decided = read_http_response(&mut BufReader::new(local_decision));
        assert_eq!(raw_status(&decided), 200, "{decided}");

        pending_call
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set MCP response timeout");
        let response = read_http_response(&mut BufReader::new(pending_call));
        assert_eq!(raw_status(&response), 200, "{response}");
        let response: serde_json::Value =
            serde_json::from_str(raw_body(&response)).expect("MCP response JSON");
        assert_eq!(response["result"]["content"][0]["text"], "approved");
    }

    #[test]
    fn mcp_request_admission_reserves_two_workers_for_local_approval() {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        use time::{OffsetDateTime, format_description::well_known::Rfc3339};

        struct WaitingApprovalRuntime(Arc<ApprovalQueue>);

        impl crate::ToolCallRuntime for WaitingApprovalRuntime {
            fn authorize(
                &self,
                _name: &str,
                _arguments: &serde_json::Value,
            ) -> Result<(), crate::ToolCallResult> {
                Ok(())
            }

            fn call(
                &self,
                _name: &str,
                _arguments: &serde_json::Value,
            ) -> Result<crate::ToolCallResult, String> {
                let outcome = self.0.request_and_wait(
                    "default",
                    "notes/file",
                    true,
                    "MCP HTTP saturation test",
                )?;
                Ok(crate::ToolCallResult::text(outcome.status))
            }
        }

        fn signed_request(
            address: std::net::SocketAddr,
            secret: &[u8],
            method: &str,
            path: &str,
        ) -> String {
            let timestamp = OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .expect("whole second")
                .format(&Rfc3339)
                .expect("format proof timestamp");
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
            mac.update(timestamp.as_bytes());
            let proof = mac
                .finalize()
                .into_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {address}\r\nX-Enroll-Timestamp: {timestamp}\r\nX-Enroll-Proof: {proof}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        }

        fn mcp_request(address: std::net::SocketAddr, id: usize, bearer: &str) -> String {
            let call = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"set_entry_field","arguments":{{"path":"notes/file","field":"title","value":"updated-{id}"}}}}}}"#
            );
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call}",
                call.len()
            )
        }

        let queue = Arc::new(ApprovalQueue::default());
        let secret = b"approval-saturation-proof".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let registry_dir = tempfile::tempdir().expect("token registry directory");
        let bearer_tokens = (0..MAX_HTTP_MCP_REQUESTS)
            .map(|index| format!("http-approval-worker-{index}"))
            .collect::<Vec<_>>();
        let tokens = bearer_tokens
            .iter()
            .enumerate()
            .map(|(index, bearer)| {
                (
                    format!("token-{index}"),
                    serde_json::json!({
                        "id": format!("token-{index}"),
                        "hash": symvault_store::sha256_hex(bearer.as_bytes()),
                        "prefix": "http",
                        "allowed_tools": ["*"],
                        "agent_name": "default",
                        "created_at": "2026-01-01T00:00:00Z"
                    }),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        let registry_path = registry_dir.path().join("mcp-tokens.json");
        fs::write(
            &registry_path,
            serde_json::to_vec(&serde_json::json!({"version": 2, "tokens": tokens}))
                .expect("serialize worker token registry"),
        )
        .expect("write worker token registry");
        let handler_queue = Arc::clone(&queue);
        let local_approval = Arc::new(LocalApprovalApi::new(Arc::clone(&queue), secret.clone()));
        let admission_counter = Arc::clone(&local_approval.active_mcp_requests);

        let shutdown = HttpShutdown::default();
        let worker_shutdown = shutdown.clone();
        let wait_for_retired_responses = |maximum| {
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while shutdown.registered_connection_count() > maximum {
                assert!(
                    std::time::Instant::now() < deadline,
                    "completed response workers did not release their connection slots"
                );
                thread::sleep(Duration::from_millis(5));
            }
        };
        let server = thread::spawn(move || {
            serve_loopback_inner_with_shutdown(
                listener,
                None,
                &registry_path,
                move |_| {
                    Ok(ProtocolHandler::with_tool_call_runtime(
                        "symaira",
                        "1.0.0",
                        Arc::new(WaitingApprovalRuntime(Arc::clone(&handler_queue))),
                    ))
                },
                None,
                None,
                Some(local_approval),
                Some(worker_shutdown),
                HttpTimeouts::default(),
                None,
            )
            .expect("serve production loopback accept loop");
        });

        for bearer in &bearer_tokens {
            let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"http-test","version":"1"}}}"#;
            let initialize_request = format!(
                "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{initialize}",
                initialize.len()
            );
            let mut stream = TcpStream::connect(address).expect("connect initialize request");
            stream
                .write_all(initialize_request.as_bytes())
                .expect("send initialize request");
            let initialized = read_http_response(&mut BufReader::new(stream));
            assert_eq!(raw_status(&initialized), 200, "{initialized}");
            wait_for_retired_responses(0);
        }

        let mut calls = Vec::new();
        for (id, bearer) in (2..(2 + MAX_HTTP_MCP_REQUESTS)).zip(bearer_tokens.iter().cloned()) {
            let wire = mcp_request(address, id, &bearer);
            calls.push(thread::spawn(move || {
                let mut stream = TcpStream::connect(address).expect("connect MCP prompt call");
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .expect("set MCP response timeout");
                stream
                    .write_all(wire.as_bytes())
                    .expect("send MCP prompt call");
                read_http_response(&mut BufReader::new(stream))
            }));
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while admission_counter.load(Ordering::Acquire) < MAX_HTTP_MCP_REQUESTS {
            assert!(
                std::time::Instant::now() < deadline,
                "MCP prompt calls did not occupy the reserved admission limit"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while queue.pending().expect("list pending approvals").len() < MAX_HTTP_MCP_REQUESTS {
            assert!(
                std::time::Instant::now() < deadline,
                "prompt calls did not fill the pending queue"
            );
            thread::sleep(Duration::from_millis(5));
        }

        for id in (2 + MAX_HTTP_MCP_REQUESTS)..(2 + MAX_HTTP_MCP_REQUESTS + 2) {
            let wire = mcp_request(address, id, &bearer_tokens[0]);
            let mut stream = TcpStream::connect(address).expect("connect excess MCP call");
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .expect("set excess MCP response timeout");
            stream
                .write_all(wire.as_bytes())
                .expect("send excess MCP call");
            let response = read_http_response(&mut BufReader::new(stream));
            assert_eq!(raw_status(&response), 503, "excess call should fail closed");
            assert!(raw_body(&response).contains("server busy"), "{response}");
            // Reading Content-Length bytes does not join the responding worker.
            // Wait for rejected MCP requests to retire before measuring the two
            // slots reserved alongside the six still-blocked approval calls.
            wait_for_retired_responses(MAX_HTTP_MCP_REQUESTS);
        }

        let list_request = signed_request(address, &secret, "GET", "/api/v1/local/approvals");
        let mut local_list = TcpStream::connect(address).expect("connect local approval list");
        local_list
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set local list timeout");
        local_list
            .write_all(list_request.as_bytes())
            .expect("send local approval list");
        let listed = read_http_response(&mut BufReader::new(local_list));
        assert_eq!(
            raw_status(&listed),
            200,
            "reserved local list slot: {listed}"
        );

        wait_for_retired_responses(MAX_HTTP_MCP_REQUESTS);

        let mut decided = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while decided < calls.len() {
            assert!(
                std::time::Instant::now() < deadline,
                "only {decided} of {} prompt calls were released",
                calls.len()
            );
            let pending = queue.pending().expect("list pending approvals");
            if let Some(request) = pending.first() {
                let approve_path = format!("/api/v1/local/approvals/{}/approve", request.id);
                let wire = signed_request(address, &secret, "POST", &approve_path);
                let mut local_decision =
                    TcpStream::connect(address).expect("connect local approval decision");
                local_decision
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .expect("set local decision timeout");
                local_decision
                    .write_all(wire.as_bytes())
                    .expect("send local approval decision");
                let response = read_http_response(&mut BufReader::new(local_decision));
                assert_eq!(raw_status(&response), 200, "local decision: {response}");
                wait_for_retired_responses(MAX_HTTP_MCP_REQUESTS);
                decided += 1;
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }

        for call in calls {
            let response = call.join().expect("join released MCP prompt call");
            assert_eq!(raw_status(&response), 200, "{response}");
            let response: serde_json::Value =
                serde_json::from_str(raw_body(&response)).expect("MCP response JSON");
            assert_eq!(response["result"]["content"][0]["text"], "approved");
        }
        shutdown
            .cancel()
            .expect("cancel completed saturation server");
        server.join().expect("join saturation server");
        assert_eq!(shutdown.registered_connection_count(), 0);
    }

    #[test]
    fn corrupt_or_deleted_registry_keeps_last_good_state_like_go_watcher() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = registry(dir.path());
        assert!(
            lookup_token(&path, BEARER).expect("good load").is_some(),
            "token is valid before the registry breaks"
        );
        fs::write(&path, b"{corrupt").expect("corrupt registry");
        assert!(
            lookup_token(&path, BEARER).expect("last good").is_some(),
            "Go keeps the in-memory registry after a failed reload"
        );
        fs::remove_file(&path).expect("delete registry");
        assert!(lookup_token(&path, BEARER).expect("last good").is_some());
        let unseen = dir.path().join("never-loaded").join("mcp-tokens.json");
        assert!(
            lookup_token(&unseen, BEARER).is_err(),
            "no last-good state exists for a registry that never loaded"
        );
    }

    fn lookup_in_document(document: &str) -> Option<bool> {
        lookup_in_bytes(document)
    }

    fn lookup_in_bytes(document: impl AsRef<[u8]>) -> Option<bool> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mcp-tokens.json");
        fs::write(&path, document).expect("write registry");
        match lookup_token(&path, BEARER) {
            Ok(found) => Some(found.is_some()),
            Err(_) => None,
        }
    }

    /// Go's `json.Unmarshal` binds struct fields case-insensitively (with
    /// Unicode simple folding); an unmatched key here would be silently dropped
    /// and, for `REVOKED`/`EXPIRES_AT`, would make Rust MORE permissive than Go.
    #[test]
    fn registry_field_names_bind_case_insensitively_like_go() {
        let hash = symvault_store::sha256_hex(BEARER.as_bytes());
        let doc = |extra: &str, root_tokens: &str| {
            format!(
                r#"{{"VERSION":2,"{root_tokens}":{{"t":{{"ID":"t","HASH":"{hash}","Prefix":"http","ALLOWED_TOOLS":["*"],"Agent_Name":"default","CREATED_AT":"2026-01-01T00:00:00Z"{extra}}}}}}}"#
            )
        };
        assert_eq!(
            lookup_in_document(&doc("", "TOKENS")),
            Some(true),
            "control: folded names bind"
        );
        assert_eq!(
            lookup_in_document(&doc(r#","REVOKED":true"#, "TOKENS")),
            Some(false)
        );
        assert_eq!(
            lookup_in_document(&doc(r#","Revoked":true"#, "tokens")),
            Some(false)
        );
        assert_eq!(
            lookup_in_document(&doc(r#","EXPIRES_AT":"2000-01-01T00:00:00Z""#, "tokens")),
            Some(false)
        );
        // U+017F (long s) and U+212A (Kelvin sign) fold to `s` and `k`.
        assert_eq!(
            lookup_in_document(&doc(
                r#","expire\u017f_at":"2000-01-01T00:00:00Z""#,
                "tokens"
            )),
            Some(false)
        );
        assert_eq!(
            lookup_in_document(&doc("", "TO\u{212a}EN\u{17f}")),
            Some(true),
            "control: the folded root key binds"
        );
        assert_eq!(
            lookup_in_document(&doc(r#","REVOKED":true"#, "TO\u{212a}EN\u{17f}")),
            Some(false)
        );
        // Repeated case variants: the later member wins, as in Go.
        assert_eq!(
            lookup_in_document(&doc(r#","revoked":true,"REVOKED":false"#, "tokens")),
            Some(true)
        );
        assert_eq!(
            lookup_in_document(&doc(r#","REVOKED":false,"revoked":true"#, "tokens")),
            Some(false)
        );
        // `null` leaves a Go scalar field untouched, including after a value.
        assert_eq!(
            lookup_in_document(&doc(
                r#","HASH":null,"revoked":null,"Label":null"#,
                "tokens"
            )),
            Some(true)
        );
        // Type errors still fail the whole registry under any casing.
        assert_eq!(
            lookup_in_document(&doc(r#","REVOKED":"yes""#, "tokens")),
            None
        );
    }

    /// Go's `json.Unmarshal` decodes every duplicate occurrence into the same
    /// field and fails the whole document on the first type error, so a bad
    /// earlier value must not be forgiven by a good later one. Negative control
    /// for the previous last-duplicate-wins folding, which served all of these.
    #[test]
    fn duplicate_member_with_a_type_error_fails_the_document_like_go() {
        let hash = symvault_store::sha256_hex(BEARER.as_bytes());
        let entry = |extra: &str| {
            format!(
                r#"{{"id":"t","hash":"{hash}","prefix":"http","allowed_tools":["*"],"agent_name":"default","created_at":"2026-01-01T00:00:00Z"{extra}}}"#
            )
        };
        let one = |extra: &str| format!(r#"{{"version":2,"tokens":{{"t":{}}}}}"#, entry(extra));
        assert_eq!(lookup_in_bytes(one("")), Some(true), "control");
        for (extra, name) in [
            (r#","revoked":"yes","revoked":false"#, "revoked"),
            (r#","REVOKED":"yes","revoked":false"#, "revoked folded"),
            (r#","expires_at":"bad","expires_at":null"#, "expires_at"),
            (
                r#","allowed_tools":[5],"allowed_tools":["*"]"#,
                "allowed_tools",
            ),
            (r#","hash":5,"hash":"x""#, "hash"),
            (
                r#","created_at":"bad","created_at":"2026-01-01T00:00:00Z""#,
                "created_at",
            ),
            (r#","revoked":false,"revoked":"yes""#, "bad last"),
        ] {
            assert_eq!(lookup_in_bytes(one(extra)), None, "{name}");
        }
        // Duplicate root members.
        assert_eq!(
            lookup_in_bytes(format!(
                r#"{{"version":"a","version":2,"tokens":{{"t":{}}}}}"#,
                entry("")
            )),
            None
        );
        assert_eq!(
            lookup_in_bytes(format!(
                r#"{{"version":2,"tokens":{{"u":{{"revoked":"yes"}}}},"tokens":{{"t":{}}}}}"#,
                entry("")
            )),
            None
        );
        assert_eq!(
            lookup_in_bytes(format!(
                r#"{{"version":2,"tokens":[],"tokens":{{"t":{}}}}}"#,
                entry("")
            )),
            None
        );
        // A superseded duplicate id with the wrong type, and a bad nested entry.
        assert_eq!(
            lookup_in_bytes(format!(
                r#"{{"version":2,"tokens":{{"t":"x","t":{}}}}}"#,
                entry("")
            )),
            None
        );
        assert_eq!(
            lookup_in_bytes(format!(
                r#"{{"version":2,"tokens":{{"t":{},"t":{}}}}}"#,
                entry(r#","revoked":"yes""#),
                entry("")
            )),
            None
        );
        // A type error inside an unknown member is skipped by Go, not decoded.
        assert_eq!(
            lookup_in_bytes(one(r#","unknown":"yes","unknown":5"#)),
            Some(true)
        );
        // Valid duplicates keep the later value (null leaves a scalar alone).
        assert_eq!(
            lookup_in_bytes(one(r#","revoked":true,"revoked":false"#)),
            Some(true)
        );
        assert_eq!(
            lookup_in_bytes(one(r#","revoked":true,"revoked":null"#)),
            Some(false)
        );
        // A repeated allowed_tools array overlays the previous slice in Go (a
        // null element keeps the earlier one), so Go adopts these documents and
        // a revocation in them applies (ADR 0034 item 19).
        assert_eq!(
            lookup_in_bytes(one(r#","allowed_tools":["a"],"allowed_tools":[null]"#)),
            Some(true)
        );
        assert_eq!(
            lookup_in_bytes(one(r#","allowed_tools":[],"allowed_tools":[null]"#)),
            Some(true)
        );
        assert_eq!(
            lookup_in_bytes(one(
                r#","allowed_tools":["a"],"allowed_tools":[null],"revoked":true"#
            )),
            Some(false),
            "a revocation inside an overlaid document must apply"
        );
    }

    /// Go decodes a repeated root `tokens` object into the same map: ids merge,
    /// a repeated id replaces the whole entry, and `null` resets the map.
    #[test]
    fn duplicate_root_tokens_merge_like_go() {
        let hash = symvault_store::sha256_hex(BEARER.as_bytes());
        let entry = |id: &str, extra: &str| {
            format!(
                r#""{id}":{{"id":"{id}","hash":"{hash}","prefix":"http","allowed_tools":["*"],"agent_name":"default","created_at":"2026-01-01T00:00:00Z"{extra}}}"#
            )
        };
        let other = r#""o":{"id":"o","hash":"ab"}"#;
        let doc = |first: &str, second: &str| {
            format!(r#"{{"version":2,"tokens":{{{first}}},"tokens":{{{second}}}}}"#)
        };
        assert_eq!(
            lookup_in_bytes(doc(&entry("t", ""), other)),
            Some(true),
            "earlier ids survive a later tokens object"
        );
        assert_eq!(lookup_in_bytes(doc(other, &entry("t", ""))), Some(true));
        assert_eq!(
            lookup_in_bytes(doc(&entry("t", ""), &entry("t", r#","revoked":true"#))),
            Some(false),
            "a repeated id replaces the whole entry"
        );
        assert_eq!(
            lookup_in_bytes(doc(&entry("t", r#","revoked":true"#), &entry("t", ""))),
            Some(true),
            "the replacement entry does not inherit the earlier revoked flag"
        );
        let with_null = format!(
            r#"{{"version":2,"tokens":{{{}}},"tokens":null}}"#,
            entry("t", "")
        );
        assert_eq!(lookup_in_bytes(with_null), Some(false), "null resets");
        let null_then_map = format!(
            r#"{{"version":2,"tokens":null,"tokens":{{{}}}}}"#,
            entry("t", "")
        );
        assert_eq!(lookup_in_bytes(null_then_map), Some(true));
    }

    /// Go replaces each invalid UTF-8 byte inside a string with U+FFFD and
    /// accepts the document; the Rust loader must not treat it as corrupt.
    #[test]
    fn invalid_utf8_inside_strings_is_replaced_like_go() {
        let hash = symvault_store::sha256_hex(BEARER.as_bytes());
        let mut document = format!(
            r#"{{"version":2,"tokens":{{"t":{{"id":"t","hash":"{hash}","prefix":"http","allowed_tools":["*"],"agent_name":"default","created_at":"2026-01-01T00:00:00Z","label":"a"#
        )
        .into_bytes();
        document.extend_from_slice(&[0xff, 0xe2, 0x82]);
        document.extend_from_slice(br#"z"}}}"#);
        assert_eq!(lookup_in_bytes(&document), Some(true));
        // An invalid byte outside a string is still a syntax error.
        let mut outside = document.clone();
        outside.push(0xff);
        assert_eq!(lookup_in_bytes(&outside), None);
    }

    fn revoke_in_file(path: &Path) {
        let mut document: serde_json::Value =
            serde_json::from_slice(&fs::read(path).expect("read registry")).expect("registry json");
        document["tokens"]["tok-test"]["revoked"] = serde_json::json!(true);
        fs::write(path, serde_json::to_vec(&document).expect("serialize")).expect("revoke");
    }

    /// A revocation must survive a later corrupt/deleted file even when no
    /// request arrives between the revocation and the corruption: Go's watcher
    /// (and the Rust poller) publish the revoked state on their own.
    #[test]
    fn polled_revocation_survives_later_corruption_or_deletion() {
        for delete in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = registry(dir.path());
            load_token_registry(&path).expect("startup load");
            revoke_in_file(&path);
            // No request here: only the poller can observe the revocation.
            let mut last = None;
            poll_registry_once(&path, &mut last);
            if delete {
                fs::remove_file(&path).expect("delete registry");
            } else {
                fs::write(&path, b"{corrupt").expect("corrupt registry");
            }
            poll_registry_once(&path, &mut last);
            assert!(
                lookup_token(&path, BEARER).expect("last good").is_none(),
                "revoked token must stay revoked after corrupt/delete (delete={delete})"
            );
        }
    }

    /// Negative control: without the poller (the previous behaviour, cache
    /// refreshed only by requests) the same sequence keeps the token valid.
    #[test]
    fn without_polling_the_stale_cache_keeps_a_revoked_token_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = registry(dir.path());
        load_token_registry(&path).expect("startup load");
        revoke_in_file(&path);
        fs::write(&path, b"{corrupt").expect("corrupt registry");
        assert!(
            lookup_token(&path, BEARER).expect("stale cache").is_some(),
            "control: with no poll and no request the stale entry is served"
        );
    }

    #[test]
    fn failed_reload_does_not_replace_the_cache_and_is_not_retried_until_changed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = registry(dir.path());
        load_token_registry(&path).expect("startup load");
        let mut last = None;
        poll_registry_once(&path, &mut last);
        fs::write(&path, b"{corrupt").expect("corrupt registry");
        poll_registry_once(&path, &mut last);
        let recorded = last.as_ref().map(|id| id.len);
        assert_eq!(recorded, Some(8), "identity recorded even for a bad file");
        assert!(lookup_token(&path, BEARER).expect("last good").is_some());
    }

    #[test]
    fn background_watcher_publishes_a_revocation_without_requests() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = registry(dir.path());
        load_token_registry(&path).expect("startup load");
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let (path, stop) = (path.clone(), Arc::clone(&stop));
            thread::spawn(move || watch_registry(&path, &stop, Duration::from_millis(20)))
        };
        revoke_in_file(&path);
        let started = Instant::now();
        loop {
            let revoked = LAST_GOOD_REGISTRY
                .lock()
                .expect("cache")
                .get(&path)
                .and_then(|registry| registry.tokens.as_ref())
                .and_then(|tokens| tokens.get("tok-test"))
                .and_then(Option::as_ref)
                .is_some_and(|token| token.revoked);
            if revoked {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "poller never published the revocation"
            );
            thread::sleep(Duration::from_millis(10));
        }
        fs::write(&path, b"{corrupt").expect("corrupt registry");
        assert!(lookup_token(&path, BEARER).expect("last good").is_none());
        stop.store(true, Ordering::Release);
        handle.thread().unpark();
        handle.join().expect("watcher exits");
    }

    fn registry(dir: &Path) -> std::path::PathBuf {
        let hash = symvault_store::sha256_hex(BEARER.as_bytes());
        let bytes = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "tokens": {
                "tok-test": {
                    "id": "tok-test",
                    "hash": hash,
                    "prefix": "http",
                    "allowed_tools": ["*"],
                    "agent_name": "default",
                    "created_at": "2026-01-01T00:00:00Z"
                }
            }
        }))
        .expect("serialize token registry fixture");
        let path = dir.join("mcp-tokens.json");
        fs::write(&path, bytes).expect("write token registry");
        path
    }

    #[test]
    fn oversized_body_errors_follow_admission_without_creating_sessions() {
        let directory = tempfile::tempdir().expect("temporary registry");
        let registry_path = registry(directory.path());
        let state = Mutex::new(HttpServerState {
            handler_for_agent: |_: &str| -> Result<ProtocolHandler, String> {
                panic!("rejected body must not create an agent handler")
            },
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        });
        let valid = format!("Authorization: Bearer {BEARER}\r\n");
        for (auth, origin, agent, content_type, accept, expected) in [
            (
                "",
                "",
                "default",
                "application/json",
                "application/json, text/event-stream",
                401,
            ),
            (
                "Authorization: Bearer public-invalid\r\n",
                "",
                "default",
                "application/json",
                "application/json, text/event-stream",
                401,
            ),
            (
                valid.as_str(),
                "Origin: https://foreign.example\r\n",
                "default",
                "application/json",
                "application/json, text/event-stream",
                403,
            ),
            (
                "",
                "Origin: https://foreign.example\r\n",
                "default",
                "application/json",
                "application/json, text/event-stream",
                403,
            ),
            (
                valid.as_str(),
                "",
                "",
                "application/json",
                "application/json, text/event-stream",
                403,
            ),
            (
                valid.as_str(),
                "",
                "other",
                "application/json",
                "application/json, text/event-stream",
                403,
            ),
            (
                valid.as_str(),
                "",
                "default",
                "text/plain",
                "application/json, text/event-stream",
                415,
            ),
            (
                valid.as_str(),
                "",
                "default",
                "application/json",
                "text/html",
                406,
            ),
            (
                valid.as_str(),
                "",
                "default",
                "application/json",
                "application/json, text/event-stream",
                400,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
            let address = listener.local_addr().unwrap();
            thread::scope(|scope| {
                let server = scope.spawn(|| {
                    let (stream, _) = listener.accept().unwrap();
                    serve_connection_shared(
                        stream,
                        &registry_path,
                        &state,
                        None,
                        None,
                        HttpTimeouts::default(),
                    )
                    .unwrap();
                });
                let mut client = TcpStream::connect(address).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                write!(client, "POST /mcp HTTP/1.1\r\nHost: {address}\r\n{auth}{origin}X-Symaira-Agent: {agent}\r\nContent-Type: {content_type}\r\nAccept: {accept}\r\nContent-Length: 1048577\r\nConnection: keep-alive\r\n\r\nx").unwrap();
                let mut response = String::new();
                client
                    .read_to_string(&mut response)
                    .expect("prompt complete response and EOF without remainder");
                assert_eq!(raw_status(&response), expected, "{response}");
                assert!(response.contains("Connection: close\r\n"), "{response}");
                server.join().unwrap();
            });
        }
        let state = state.lock().unwrap();
        assert!(state.handlers.is_empty() && state.sessions.is_empty());
    }

    #[test]
    fn nonmcp_oversized_prefixes_preserve_accepted_main_wire_response() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/nonmcp-oversized-main.json"))
                .expect("real accepted-main capture");
        assert_eq!(
            fixture["source_commit"],
            "746c7c66f84cf322b85e3ebeba5b9ea1036ab3b7"
        );
        let expected = fixture["wire_response"].as_str().unwrap();
        assert_eq!(
            symvault_store::sha256_hex(expected.as_bytes()),
            "14462e4afd734b60846ac8d8fc376427fb8a043bcb2efe1ebb34930de2575271"
        );
        assert_eq!(fixture["declared_body_bytes"], MAX_HTTP_BODY + 1);
        let observations = fixture["observations"].as_array().unwrap();
        assert_eq!(observations.len(), 2);
        let state = Mutex::new(HttpServerState {
            handler_for_agent: |_: &str| -> Result<ProtocolHandler, String> {
                panic!("non-MCP rejected body must not create a handler")
            },
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        });
        for (observation, expected_path) in observations
            .iter()
            .zip(["/oauth/register", "/public-missing"])
        {
            let path = observation["path"].as_str().unwrap();
            assert_eq!(path, expected_path);
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
            let address = listener.local_addr().unwrap();
            thread::scope(|scope| {
                let server = scope.spawn(|| {
                    let (stream, _) = listener.accept().unwrap();
                    serve_connection_shared(
                        stream,
                        Path::new("nonmcp-unused-token-registry.json"),
                        &state,
                        None,
                        None,
                        HttpTimeouts::default(),
                    )
                    .unwrap();
                });
                let mut client = TcpStream::connect(address).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                // Match the capture's contiguous send buffer. Formatting into
                // the socket writes the prefix after complete headers, racing
                // the accepted immediate rejection with unread late bytes.
                let request = format!(
                    "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    fixture["declared_body_bytes"].as_u64().unwrap(),
                    fixture["sent_body"].as_str().unwrap()
                );
                client
                    .write_all(request.as_bytes())
                    .expect("send complete preregistered prefix without remaining body");
                let mut response = String::new();
                client.read_to_string(&mut response).expect(
                    "complete baseline response and EOF without waiting for remaining body",
                );
                assert_eq!(response, expected, "{path}");
                server.join().unwrap();
            });
        }
        let state = state.lock().unwrap();
        assert!(state.handlers.is_empty() && state.sessions.is_empty());
    }

    fn round_trip_wire(request: &str) -> String {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let state = test_state();
            serve_connection_shared(
                stream,
                &registry_path,
                &state,
                None,
                None,
                HttpTimeouts::default(),
            )
            .expect("serve connection");
        });
        let mut stream = TcpStream::connect(address).expect("connect");
        stream.write_all(request.as_bytes()).expect("write request");
        let response = read_http_response(&mut BufReader::new(
            stream.try_clone().expect("clone stream"),
        ));
        drop(stream);
        server.join().expect("server thread");
        response
    }

    /// ADR 0037 R16 (access-token leg): `testdata/port/mcp/http-oauth-expiry.json`
    /// holds Go's observation through `BearerAuthMiddlewareWithRateLimit` with a
    /// 400 ms access TTL, observed before and after expiry. Offset the fixture
    /// issue times so the real HTTP check doesn't depend on runner scheduling.
    #[test]
    fn access_token_expiry_matches_the_go_recording() {
        use symvault_store::token_registry::{NewToken, TOKEN_REGISTRY_FILE, create};
        let recording: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/port/mcp/http-oauth-expiry.json"
        ))
        .expect("parse Go OAuth expiry recording");
        let go = |id: &str| {
            recording["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["id"] == id)
                .unwrap_or_else(|| panic!("missing Go case {id}"))
                .clone()
        };
        let call = |root: &Path, raw: &str| {
            let registry_path = root.join(TOKEN_REGISTRY_FILE);
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
            let address = listener.local_addr().expect("listener address");
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept");
                let state = test_state();
                serve_connection_shared(
                    stream,
                    &registry_path,
                    &state,
                    None,
                    None,
                    HttpTimeouts::default(),
                )
                .expect("serve connection");
            });
            let request = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {raw}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            );
            let mut stream = TcpStream::connect(address).expect("connect");
            stream.write_all(request.as_bytes()).expect("write request");
            let response = read_http_response(&mut BufReader::new(
                stream.try_clone().expect("clone stream"),
            ));
            drop(stream);
            server.join().expect("server thread");
            response
        };
        let token = |root: &Path, ttl, issued_at| {
            create(
                root,
                &NewToken {
                    label: "r16",
                    allowed_tools: vec!["*".into()],
                    agent_name: "default",
                    ttl,
                    tool_registry_hash: "r16",
                    approved_manifest_hash: None,
                },
                issued_at,
            )
            .expect("create token")
            .1
        };

        let now = time::OffsetDateTime::now_utc();
        let ttl = Some(time::Duration::minutes(10));
        let dir = tempfile::tempdir().expect("temp dir");
        let raw = token(dir.path(), ttl, now);
        let before = call(dir.path(), &raw);
        assert_eq!(
            u64::from(raw_status(&before)),
            go("access-short-immediate")["status"].as_u64().unwrap(),
            "{before}"
        );
        let raw = token(dir.path(), ttl, now - time::Duration::hours(1));
        let after = call(dir.path(), &raw);
        let want = go("access-short-after-wait");
        assert_eq!(
            u64::from(raw_status(&after)),
            want["status"].as_u64().unwrap(),
            "{after}"
        );
        assert!(
            after.contains(&format!(
                "Content-Type: {}\r\n",
                want["headers"]["content_type"].as_str().unwrap()
            )),
            "{after}"
        );
        assert_eq!(raw_body(&after), want["body"].as_str().unwrap());

        let dir = tempfile::tempdir().expect("temp dir");
        let raw = token(dir.path(), None, now - time::Duration::hours(1));
        let forever = call(dir.path(), &raw);
        assert_eq!(
            u64::from(raw_status(&forever)),
            go("access-no-ttl-never-expires")["status"]
                .as_u64()
                .unwrap(),
            "{forever}"
        );
    }

    fn round_trip_oauth_wire(request: &str) -> String {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let state = Arc::new(Mutex::new(HttpServerState {
            handler_for_agent: |_: &str| Ok(ProtocolHandler::new("symaira", "1.0.0")),
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        }));
        let oauth_state = crate::oauth::OAuthState::new(
            dir.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| OAuthConsentDecision::Pending),
        );
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            serve_connection_shared(
                stream,
                &registry_path,
                &state,
                Some(&oauth_state),
                None,
                HttpTimeouts::default(),
            )
            .expect("serve OAuth HTTP connection");
        });
        let mut stream = TcpStream::connect(address).expect("connect");
        stream.write_all(request.as_bytes()).expect("write request");
        let response = read_http_response(&mut BufReader::new(
            stream.try_clone().expect("clone stream"),
        ));
        drop(stream);
        server.join().expect("server thread");
        response
    }

    #[test]
    fn protected_resource_discovery_matches_go_response_without_authentication() {
        let response = round_trip_wire(
            "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(
            response.contains("Content-Type: application/json\r\n"),
            "{response}"
        );
        let body: serde_json::Value = serde_json::from_str(raw_body(&response)).unwrap();
        let resource = body["resource"].as_str().expect("resource URL");
        assert!(resource.starts_with("http://127.0.0.1:"), "{resource}");
        assert!(resource.ends_with("/mcp"), "{resource}");
        assert_eq!(
            body["bearer_methods_supported"],
            serde_json::json!(["header"])
        );
        assert_eq!(body["resource_name"], "Symaira Vault MCP Server");
        assert!(body.get("authorization_servers").is_none());
    }

    #[test]
    fn tls_listener_accepts_remote_origin_and_publishes_https_endpoints() {
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let certificate_path = fixture_dir.join("tls-server.pem");
        let ca_path = fixture_dir.join("tls-ca.pem");
        let key_path = fixture_dir.join("tls-server.key");
        let tls = load_tls_server_config(&certificate_path, &key_path, None)
            .expect("load test TLS server identity");
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(&ca_path)
            .expect("read TLS test certificate")
            .collect::<Result<Vec<_>, _>>()
            .expect("parse TLS test certificate")
        {
            roots.add(certificate).expect("trust test certificate");
        }
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("ring supports safe protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );

        let directory = tempfile::tempdir().expect("temporary vault");
        let registry_path = registry(directory.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("concrete TLS bind");
        let listen_address = listener.local_addr().expect("listener address");
        assert!(validate_listener_security(listen_address, true).is_ok());
        assert!(
            validate_listener_security(
                std::net::SocketAddr::new(std::net::Ipv4Addr::new(192, 0, 2, 1).into(), 8443),
                false,
            )
            .is_err()
        );
        assert!(
            validate_listener_security(
                std::net::SocketAddr::new(
                    std::net::Ipv4Addr::UNSPECIFIED.into(),
                    listen_address.port()
                ),
                true,
            )
            .is_err()
        );
        let connection_address = ("127.0.0.1", listen_address.port());
        let oauth_root = directory.path().to_path_buf();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept TLS client");
            let stream = HttpStream::new(stream, Some(tls)).expect("create TLS stream");
            let state = Mutex::new(HttpServerState {
                handler_for_agent: |_: &str| Ok(ProtocolHandler::new("symaira", "1.0.0")),
                handlers: HashMap::new(),
                sessions: HashMap::new(),
            });
            let oauth = crate::oauth::OAuthState::new(
                oauth_root,
                "default".into(),
                Box::new(|_, _| OAuthConsentDecision::Denied),
            );
            serve_connection_shared(
                stream,
                &registry_path,
                &state,
                Some(&oauth),
                None,
                HttpTimeouts::default(),
            )
            .expect("serve TLS requests");
        });

        let server_name = "vault.example.test"
            .to_owned()
            .try_into()
            .expect("valid TLS server name");
        let connection = rustls::ClientConnection::new(client_config, server_name)
            .expect("create TLS client connection");
        let socket = TcpStream::connect(connection_address).expect("connect TLS client");
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set TLS test read timeout");
        let mut reader = BufReader::new(StreamOwned::new(connection, socket));
        let authority = format!("vault.example.test:{}", listen_address.port());
        let origin = format!("https://{authority}");
        reader
            .get_mut()
            .write_all(
                format!(
                    "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write protected-resource discovery request");
        let protected_resource = read_http_response(&mut reader);
        assert_eq!(raw_status(&protected_resource), 200, "{protected_resource}");
        let protected_body: serde_json::Value =
            serde_json::from_str(raw_body(&protected_resource)).expect("parse protected resource");
        assert!(
            protected_body["resource"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );

        reader
            .get_mut()
            .write_all(
                format!(
                    "GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write OAuth discovery request");
        let oauth_discovery = read_http_response(&mut reader);
        assert_eq!(raw_status(&oauth_discovery), 200, "{oauth_discovery}");
        let oauth_body: serde_json::Value =
            serde_json::from_str(raw_body(&oauth_discovery)).expect("parse OAuth discovery");
        assert!(
            oauth_body["issuer"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
        assert!(
            oauth_body["token_endpoint"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );

        reader
            .get_mut()
            .write_all(
                format!(
                    "POST /mcp HTTP/1.1\r\nHost: {authority}\r\nOrigin: {origin}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write MCP request with remote HTTPS origin");
        let mcp_response = read_http_response(&mut reader);
        assert_eq!(raw_status(&mcp_response), 401, "{mcp_response}");
        drop(reader);
        server.join().expect("TLS server thread");
    }

    #[test]
    fn tls_origin_must_be_https_and_match_host_and_port() {
        assert!(allowed_origin_for_transport(
            "",
            "vault.example.test:8443",
            true,
        ));
        assert!(!allowed_origin_for_transport("", "bad/host", true));
        assert!(allowed_origin_for_transport(
            "https://vault.example.test:8443",
            "vault.example.test:8443",
            true,
        ));
        assert!(allowed_origin_for_transport(
            "https://vault.example.test",
            "VAULT.EXAMPLE.TEST:443",
            true,
        ));
        for (origin, host) in [
            ("http://vault.example.test:8443", "vault.example.test:8443"),
            ("https://attacker.example:8443", "vault.example.test:8443"),
            ("https://vault.example.test:443", "vault.example.test:8443"),
            ("https://vault.example.test/path", "vault.example.test"),
        ] {
            assert!(!allowed_origin_for_transport(origin, host, true));
        }
        assert!(!allowed_origin_for_transport(
            "https://vault.example.test:8443",
            "vault.example.test:8443",
            false,
        ));
    }

    #[test]
    fn tls_server_configuration_fails_closed_on_invalid_ca_and_identity() {
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let certificate_path = fixture_dir.join("tls-server.pem");
        let ca_path = fixture_dir.join("tls-ca.pem");
        let key_path = fixture_dir.join("tls-server.key");
        assert!(
            load_tls_server_config(&certificate_path, &key_path, Some(&ca_path)).is_ok(),
            "valid client CA config must enable mTLS"
        );
        let directory = tempfile::tempdir().expect("temporary CA directory");
        let empty_ca = directory.path().join("empty-ca.pem");
        fs::write(&empty_ca, b"not a certificate").expect("write invalid client CA");
        assert!(load_tls_server_config(&certificate_path, &key_path, Some(&empty_ca)).is_err());
        assert!(
            load_tls_server_config(directory.path().join("missing-cert.pem"), &key_path, None,)
                .is_err()
        );
        assert!(
            load_tls_server_config(
                &certificate_path,
                directory.path().join("missing-key.pem"),
                None,
            )
            .is_err()
        );
    }

    /// Drives a complete in-memory TLS handshake and returns the key exchange
    /// group both sides agreed on.
    fn negotiated_group(
        server_config: Arc<ServerConfig>,
        client_provider: rustls::crypto::CryptoProvider,
    ) -> (rustls::NamedGroup, rustls::NamedGroup) {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(fixtures.join("tls-ca.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        {
            roots.add(certificate).unwrap();
        }
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = "vault.example.test".to_owned().try_into().unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut server = ServerConnection::new(server_config).unwrap();
        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            let mut records = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut records).unwrap();
            }
            let mut pending = records.as_slice();
            while !pending.is_empty() {
                server.read_tls(&mut pending).unwrap();
                server
                    .process_new_packets()
                    .expect("server accepts client flight");
            }
            records.clear();
            while server.wants_write() {
                server.write_tls(&mut records).unwrap();
            }
            let mut pending = records.as_slice();
            while !pending.is_empty() {
                client.read_tls(&mut pending).unwrap();
                client
                    .process_new_packets()
                    .expect("client accepts server flight");
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        (
            server.negotiated_key_exchange_group().unwrap().name(),
            client.negotiated_key_exchange_group().unwrap().name(),
        )
    }

    #[test]
    fn tls_listener_negotiates_hybrid_post_quantum_key_exchange() {
        // Harvest-now-decrypt-later protection for remote listeners: a current
        // client must end up on the ML-KEM-768 + X25519 hybrid group, and a
        // classical-only client must still connect.
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let server_config = load_tls_server_config(
            fixtures.join("tls-server.pem"),
            fixtures.join("tls-server.key"),
            None,
        )
        .expect("load test TLS server identity");

        let hybrid = negotiated_group(
            Arc::clone(&server_config),
            rustls::crypto::aws_lc_rs::default_provider(),
        );
        assert_eq!(
            hybrid,
            (
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519MLKEM768
            )
        );

        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        assert_eq!(
            negotiated_group(server_config, classical),
            (rustls::NamedGroup::X25519, rustls::NamedGroup::X25519)
        );
    }

    #[test]
    fn mtls_listener_requires_valid_client_certificate() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        for authorized in [false, true] {
            let tls = load_tls_server_config(
                fixtures.join("tls-server.pem"),
                fixtures.join("tls-server.key"),
                Some(&fixtures.join("tls-client-ca.pem")),
            )
            .expect("load mTLS identity");
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (socket, _) = listener.accept().expect("accept test client");
                socket
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                let mut stream = StreamOwned::new(ServerConnection::new(tls).unwrap(), socket);
                let mut byte = [0];
                if authorized {
                    stream
                        .read_exact(&mut byte)
                        .expect("authorized TLS handshake");
                    assert_eq!(byte, [b'G']);
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                } else {
                    assert!(
                        stream.read(&mut byte).is_err(),
                        "anonymous client reached HTTP"
                    );
                }
            });
            let mut roots = RootCertStore::empty();
            for certificate in CertificateDer::pem_file_iter(fixtures.join("tls-ca.pem"))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
            {
                roots.add(certificate).unwrap();
            }
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let client = if authorized {
                let certificates = CertificateDer::pem_file_iter(fixtures.join("tls-client.pem"))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let key = PrivateKeyDer::from_pem_file(fixtures.join("tls-client.key")).unwrap();
                builder.with_client_auth_cert(certificates, key).unwrap()
            } else {
                builder.with_no_client_auth()
            };
            let name = "vault.example.test".to_owned().try_into().unwrap();
            let connection = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
            let socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            let mut stream = StreamOwned::new(connection, socket);
            stream
                .write_all(b"GET /mcp HTTP/1.1\r\nHost: vault.example.test\r\n\r\n")
                .unwrap();
            let mut response = [0; 1];
            if authorized {
                stream
                    .read_exact(&mut response)
                    .expect("authorized response");
                assert_eq!(response, [b'H']);
            } else {
                assert!(stream.read(&mut response).is_err());
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn authorization_server_discovery_is_reachable_through_oauth_listener() {
        let response = round_trip_oauth_wire(
            "GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        let body: serde_json::Value = serde_json::from_str(raw_body(&response)).unwrap();
        assert_eq!(
            body["response_types_supported"],
            serde_json::json!(["code"])
        );
        assert_eq!(
            body["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(
            body["grant_types_supported"],
            serde_json::json!(["authorization_code", "refresh_token"])
        );
        assert!(
            body["registration_endpoint"]
                .as_str()
                .unwrap()
                .ends_with("/oauth/register")
        );
    }

    #[test]
    fn headless_authorize_renders_passphrase_consent_without_issuing_a_code() {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let client = symvault_store::token_registry::register_oauth_client(
            dir.path(),
            vec!["http://localhost/callback".into()],
            time::OffsetDateTime::now_utc(),
        )
        .expect("persist client");
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let state = Mutex::new(HttpServerState {
            handler_for_agent: |_: &str| Ok(ProtocolHandler::new("symaira", "1.0.0")),
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        });
        let oauth_state = crate::oauth::OAuthState::new(
            dir.path().to_path_buf(),
            "default".into(),
            Box::new(|_, _| OAuthConsentDecision::Pending),
        )
        .with_gate_key(Some(test_gate_key()));
        let server_registry = registry_path.clone();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("accept");
                serve_connection_shared(
                    stream,
                    &server_registry,
                    &state,
                    Some(&oauth_state),
                    None,
                    HttpTimeouts::default(),
                )
                .expect("serve headless OAuth request");
            }
        });
        let mut authorize_stream = TcpStream::connect(address).expect("connect authorize");
        authorize_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set authorize timeout");
        let authorize_request = format!(
            "GET /mcp/oauth/authorize?response_type=code&client_id={}&redirect_uri=http://localhost/callback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            client.client_id
        );
        authorize_stream
            .write_all(authorize_request.as_bytes())
            .expect("write authorize request");
        let authorize_response = read_http_response(&mut BufReader::new(authorize_stream));
        assert_eq!(raw_status(&authorize_response), 200, "{authorize_response}");
        let flow_id = raw_body(&authorize_response)
            .split("name=\"flow_id\" value=\"")
            .nth(1)
            .expect("flow ID in consent page")
            .split('"')
            .next()
            .expect("flow ID value");
        // Design §5.12.4: no passphrase field on the page …
        assert!(!raw_body(&authorize_response).contains("Vault passphrase"));
        assert!(!raw_body(&authorize_response).contains("type=\"password\""));

        // … and an approve answer issues nothing at all.
        let form = format!("flow_id={flow_id}&decision=approve&passphrase=wrong");
        let mut confirm_stream = TcpStream::connect(address).expect("connect confirm");
        confirm_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set confirm timeout");
        write!(
            confirm_stream,
            "POST /mcp/oauth/authorize/confirm HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            form.len(),
            form
        )
        .expect("write confirmation request");
        let confirm_response = read_http_response(&mut BufReader::new(confirm_stream));
        assert_eq!(raw_status(&confirm_response), 403, "{confirm_response}");
        assert!(raw_body(&confirm_response).contains("access_denied"));
        assert!(!confirm_response.starts_with("HTTP/1.1 302 Found"));
        assert!(!raw_body(&confirm_response).contains("code="));
        server.join().expect("server thread");
    }

    #[test]
    fn oauth_and_mcp_routes_remain_responsive_during_consent() {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let client = symvault_store::token_registry::register_oauth_client(
            dir.path(),
            vec!["http://localhost/callback".into()],
            time::OffsetDateTime::now_utc(),
        )
        .expect("persist OAuth client");
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let (consent_started, started) = std::sync::mpsc::channel();
        let (release_consent, release) = std::sync::mpsc::channel();
        let release = Arc::new(Mutex::new(release));
        let consent_calls = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(Mutex::new(HttpServerState {
            handler_for_agent: |_: &str| Ok(ProtocolHandler::new("symaira", "1.0.0")),
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        }));
        let release = Arc::clone(&release);
        let consent_calls = Arc::clone(&consent_calls);
        let oauth_state = Arc::new(
            crate::oauth::OAuthState::new(
                dir.path().to_path_buf(),
                "default".into(),
                Box::new(move |_, _| {
                    if consent_calls.fetch_add(1, Ordering::AcqRel) != 0 {
                        return OAuthConsentDecision::Denied;
                    }
                    let _ = consent_started.send(());
                    // The hook can only hand the request to the browser page; the
                    // grant itself needs the approval prompt (design §5.12.2).
                    let _ = release
                        .lock()
                        .expect("release mutex")
                        .recv_timeout(Duration::from_secs(10));
                    OAuthConsentDecision::Pending
                }),
            )
            .with_gate_key(Some(test_gate_key())),
        );
        let shared_state = Arc::clone(&state);
        let server = thread::spawn(move || {
            let mut connections = Vec::new();
            for _ in 0..6 {
                let (stream, _) = listener.accept().expect("accept");
                let state = Arc::clone(&shared_state);
                let oauth_state = Arc::clone(&oauth_state);
                let registry_path = registry_path.clone();
                connections.push(thread::spawn(move || {
                    serve_connection_shared(
                        stream,
                        &registry_path,
                        &state,
                        Some(&oauth_state),
                        None,
                        HttpTimeouts::default(),
                    )
                    .expect("serve concurrent request");
                }));
            }
            for connection in connections {
                connection.join().expect("connection thread");
            }
        });
        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set client timeout");
        let request = format!(
            "GET /mcp/oauth/authorize?response_type=code&client_id={}&redirect_uri=http://localhost/callback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            client.client_id
        );
        stream.write_all(request.as_bytes()).expect("write request");
        started
            .recv_timeout(Duration::from_secs(30))
            .expect("consent callback starts");
        assert!(state.try_lock().is_ok(), "MCP state lock remains available");
        let mut duplicate_authorize =
            TcpStream::connect(address).expect("connect second authorize");
        duplicate_authorize
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set duplicate authorize timeout");
        let request = format!(
            "GET /mcp/oauth/authorize?response_type=code&client_id={}&redirect_uri=http://localhost/callback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            client.client_id
        );
        duplicate_authorize
            .write_all(request.as_bytes())
            .expect("write second authorize request");
        let duplicate_response = read_http_response(&mut BufReader::new(duplicate_authorize));
        assert_eq!(raw_status(&duplicate_response), 403, "{duplicate_response}");
        let mut mcp_stream = TcpStream::connect(address).expect("connect regular MCP request");
        mcp_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set MCP client timeout");
        mcp_stream
            .write_all(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("write regular MCP request");
        let mcp_response = read_http_response(&mut BufReader::new(mcp_stream));
        assert_eq!(raw_status(&mcp_response), 401, "{mcp_response}");
        let mut discovery_stream = TcpStream::connect(address).expect("connect discovery request");
        discovery_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set discovery client timeout");
        discovery_stream
            .write_all(b"GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("write discovery request");
        let discovery_response = read_http_response(&mut BufReader::new(discovery_stream));
        assert_eq!(raw_status(&discovery_response), 200, "{discovery_response}");
        let registration_body = r#"{"redirect_uris":["http://localhost/other"]}"#;
        let mut registration_stream = TcpStream::connect(address).expect("connect registration");
        registration_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set registration timeout");
        write!(
            registration_stream,
            "POST /oauth/register HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            registration_body.len(),
            registration_body
        )
        .expect("write registration request");
        let registration_response = read_http_response(&mut BufReader::new(registration_stream));
        assert_eq!(
            raw_status(&registration_response),
            201,
            "{registration_response}"
        );
        let mut token_stream = TcpStream::connect(address).expect("connect token endpoint");
        token_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set token timeout");
        token_stream
            .write_all(b"POST /mcp/oauth/token HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\nConnection: close\r\n\r\ngrant_type=unsupported")
            .expect("write token request");
        let token_response = read_http_response(&mut BufReader::new(token_stream));
        assert_eq!(raw_status(&token_response), 400, "{token_response}");
        release_consent.send(()).expect("release consent");
        let response = read_http_response(&mut BufReader::new(
            stream.try_clone().expect("clone stream"),
        ));
        assert_eq!(raw_status(&response), 200, "{response}");
        assert!(
            raw_body(&response).contains("Authorize MCP client"),
            "{response}"
        );
        drop(stream);
        server.join().expect("server thread");
    }

    #[test]
    fn dynamic_registration_persists_client_metadata() {
        let body = r#"{"redirect_uris":["http://localhost/callback"]}"#;
        let request = format!(
            "POST /oauth/register HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let response = round_trip_oauth_wire(&request);
        assert_eq!(raw_status(&response), 201, "{response}");
        let payload: serde_json::Value = serde_json::from_str(raw_body(&response)).unwrap();
        assert_eq!(payload["token_endpoint_auth_method"], "none");
        assert_eq!(payload["redirect_uris"][0], "http://localhost/callback");
        assert_eq!(payload["client_id"].as_str().unwrap().len(), 32);
    }

    fn round_trip_wire_sequence(request: &str, count: usize) -> Vec<String> {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let state = test_state();
            serve_connection_shared(
                stream,
                &registry_path,
                &state,
                None,
                None,
                HttpTimeouts::default(),
            )
            .expect("serve connection sequence");
        });
        let stream = TcpStream::connect(address).expect("connect");
        let mut reader = BufReader::new(stream);
        let mut responses = Vec::with_capacity(count);
        for _ in 0..count {
            reader
                .get_mut()
                .write_all(request.as_bytes())
                .expect("write request");
            responses.push(read_http_response(&mut reader));
        }
        drop(reader);
        server.join().expect("server thread");
        responses
    }

    #[test]
    fn absolute_write_deadline_rejects_expired_bytes_and_recovers_after_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let (socket, _) = listener.accept().unwrap();
        let mut stream = DeadlineSocket::new(socket);
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        stream
            .write_deadline
            .set(Some(Instant::now() + Duration::from_secs(30)));
        stream.write_all(b"before-expiry").unwrap();
        let mut before = [0; 13];
        client.read_exact(&mut before).unwrap();
        assert_eq!(&before, b"before-expiry");
        // Kernel send-buffer capacity is platform-dependent. Force the phase
        // boundary after actual progress; native backpressure is owned by the
        // full Go/Rust output control with an explicitly bounded receive window.
        stream.write_deadline.set(Some(Instant::now()));
        assert_eq!(
            stream
                .write_all(b"expired-bytes")
                .expect_err("partial progress must not reset an expired deadline")
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        stream.write_deadline.set(None);
        stream.write_all(b"after-reset").unwrap();
        let mut after = [0; 11];
        client.read_exact(&mut after).unwrap();
        assert_eq!(
            &after, b"after-reset",
            "expired bytes must never reach the peer"
        );
    }

    #[test]
    fn write_slice_is_bounded_on_every_platform() {
        let payload = vec![0; 4 * 1024 * 1024];
        assert_eq!(bounded_write_slice(&payload).len(), MAX_SOCKET_WRITE);
        assert_eq!(bounded_write_slice(b"short"), b"short");
    }

    #[test]
    fn socket_write_hands_the_kernel_at_most_one_bounded_slice() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let mut stream = DeadlineSocket::new(socket);
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let payload = vec![0x5a; 4 * 1024 * 1024];
        let accepted = stream.write(&payload).expect("first slice");
        assert!(
            (1..=MAX_SOCKET_WRITE).contains(&accepted),
            "one write must not hand the stack {accepted} bytes that can outlive the deadline"
        );
    }

    /// Deterministic twin of the `http-write-contract` TLS output probe: a
    /// stalled TLS reader holds the response past the absolute write deadline,
    /// then drains as fast as it can. Like Go's `WriteTimeout`, the expired
    /// write must fail for good: rustls' buffered plaintext must not flush,
    /// the next write must fail at once and the drain must see a truncated body.
    /// No wall-clock race: the reader stays stalled until the server reports
    /// the expiry, and the payload exceeds every loopback socket buffer.
    #[test]
    fn tls_write_deadline_expiry_is_final_even_if_client_drains_fast_afterwards() {
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let tls = load_tls_server_config(
            fixture_dir.join("tls-server.pem"),
            fixture_dir.join("tls-server.key"),
            None,
        )
        .expect("load test TLS server identity");
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(fixture_dir.join("tls-ca.pem"))
            .expect("read TLS test certificate")
            .collect::<Result<Vec<_>, _>>()
            .expect("parse TLS test certificate")
        {
            roots.add(certificate).expect("trust test certificate");
        }
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("ring supports safe protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let payload_len = 64 * 1024 * 1024;
        let (expired_tx, expired_rx) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept TLS client");
            let mut stream = HttpStream::new(socket, Some(tls)).expect("create TLS stream");
            stream
                .complete_tls_handshake(HttpTimeouts::default())
                .expect("TLS handshake");
            stream.set_write_deadline(Some(Instant::now() + Duration::from_millis(400)));
            let payload = vec![0x5a; payload_len];
            let started = Instant::now();
            let first = stream
                .write_all(&payload)
                .expect_err("a stalled reader must exhaust the absolute write deadline");
            let elapsed = started.elapsed();
            let second = stream
                .write_all(b"after-expiry")
                .expect_err("an expired write deadline must not recover");
            let flushed = stream.flush();
            expired_tx.send(()).expect("report expiry to the reader");
            // Closing without a graceful TLS shutdown mirrors Go closing the
            // connection once its write deadline has passed.
            drop(stream);
            (first.kind(), elapsed, second.kind(), flushed.is_err())
        });

        let server_name = "vault.example.test"
            .to_owned()
            .try_into()
            .expect("valid TLS server name");
        let connection = rustls::ClientConnection::new(client_config, server_name)
            .expect("create TLS client connection");
        let socket = TcpStream::connect(address).expect("connect TLS client");
        socket
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("set TLS test read timeout");
        let mut client = StreamOwned::new(connection, socket);
        while client.conn.is_handshaking() {
            client
                .conn
                .complete_io(&mut client.sock)
                .expect("client TLS handshake");
        }
        // Stalled reader: not one application byte is consumed until the
        // server has seen its write deadline expire.
        expired_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("server must report write-deadline expiry");
        let mut drained = 0_usize;
        let mut buffer = vec![0; 256 * 1024];
        loop {
            match client.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => drained += count,
            }
        }
        let (first, elapsed, second, flush_failed) = server.join().expect("TLS server thread");
        assert_eq!(first, std::io::ErrorKind::TimedOut);
        assert_eq!(second, std::io::ErrorKind::TimedOut);
        assert!(
            flush_failed,
            "buffered TLS records must not flush after expiry"
        );
        assert!(
            elapsed < Duration::from_secs(30),
            "the write must fail at its deadline, not drain the whole payload: {elapsed:?}"
        );
        assert!(
            drained < payload_len,
            "expired write resumed after fast client drain: {drained}/{payload_len} bytes"
        );
    }

    #[test]
    fn keep_alive_idle_timeout_matches_go_source_and_closes_socket() {
        let go_http = include_str!(
            "../../../testdata/port/go-snapshots/internal/mcp/serverbootstrap/http.go.txt"
        );
        let compact_go = go_http
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        assert!(compact_go.contains("IdleTimeout:120*time.Second"));
        assert_eq!(
            HttpTimeouts::default().keep_alive_idle,
            Duration::from_secs(120)
        );

        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let state = test_state();
            serve_connection_shared(
                stream,
                &registry_path,
                &state,
                None,
                None,
                HttpTimeouts {
                    initial_read: Duration::from_secs(30),
                    request_read: Duration::from_secs(30),
                    keep_alive_idle: Duration::from_millis(100),
                    write: Duration::from_secs(30),
                },
            )
            .expect("serve connection with short test idle timeout");
        });

        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .write_all(b"GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
            .expect("write discovery request");
        let mut reader = BufReader::new(stream);
        let response = read_http_response(&mut reader);
        assert_eq!(raw_status(&response), 200);
        reader
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("set test read timeout");
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte).expect("read connection close"), 0);
        drop(reader);
        server.join().expect("server thread");
    }

    #[test]
    fn idle_connection_does_not_block_twenty_keep_alive_requests() {
        let source = include_str!(
            "../../../testdata/port/go-snapshots/internal/mcp/serverbootstrap/http.go.txt"
        );
        assert!(source.contains("IdleTimeout:       120 * time.Second"));
        fn test_handler(_: &str) -> Result<ProtocolHandler, String> {
            Ok(ProtocolHandler::new("symaira", "1.0.0"))
        }
        let state = Arc::new(Mutex::new(HttpServerState {
            handler_for_agent: test_handler,
            handlers: HashMap::new(),
            sessions: HashMap::new(),
        }));
        let registry_dir = tempfile::tempdir().expect("temporary token registry");
        let registry_path = registry(registry_dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        // Config of the non-blocking property only: the client read (15 s) stays
        // below the idle connection's initial_read (60 s), so a serialized
        // implementation would still fail, but load cannot expire either first.
        let timeouts = HttpTimeouts {
            initial_read: Duration::from_secs(60),
            request_read: Duration::from_secs(30),
            keep_alive_idle: Duration::from_secs(30),
            write: Duration::from_secs(30),
        };

        let idle_client = TcpStream::connect(address).expect("connect idle client");
        let (idle_server, _) = listener.accept().expect("accept idle client");
        let idle_registry = registry_path.clone();
        let idle_state = Arc::clone(&state);
        let idle = thread::spawn(move || {
            serve_connection_shared(
                idle_server,
                &idle_registry,
                &idle_state,
                None,
                None,
                timeouts,
            )
            .expect("serve idle client")
        });

        let mut client = TcpStream::connect(address).expect("connect active client");
        client
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("set bounded client read");
        let (active_server, _) = listener.accept().expect("accept active client");
        let active_registry = registry_path;
        let active_state = Arc::clone(&state);
        let active = thread::spawn(move || {
            serve_connection_shared(
                active_server,
                &active_registry,
                &active_state,
                None,
                None,
                timeouts,
            )
            .expect("serve active client")
        });

        for index in 0..20 {
            let connection = if index == 19 {
                "Connection: close\r\n"
            } else {
                ""
            };
            write!(
                client,
                "GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {address}\r\nContent-Length: 0\r\n{connection}\r\n"
            )
            .expect("write sequential keep-alive request");
            let response = read_http_response(&mut BufReader::new(
                client.try_clone().expect("clone active client"),
            ));
            assert_eq!(raw_status(&response), 200, "request {index}");
        }
        drop(client);
        active.join().expect("active connection worker");
        drop(idle_client);
        idle.join().expect("idle connection worker");
    }

    fn read_http_response(reader: &mut impl BufRead) -> String {
        let mut response = Vec::new();
        let mut line = Vec::new();
        reader
            .read_until(b'\n', &mut line)
            .expect("read response line");
        assert!(line.ends_with(b"\r\n"), "invalid response status line");
        response.extend_from_slice(&line);
        let mut content_length = None;
        loop {
            line.clear();
            reader
                .read_until(b'\n', &mut line)
                .expect("read response header");
            assert!(line.ends_with(b"\r\n"), "invalid response header line");
            if line == b"\r\n" {
                break;
            }
            if let Some((name, value)) = std::str::from_utf8(&line)
                .expect("response header UTF-8")
                .trim_end_matches("\r\n")
                .split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = Some(value.trim().parse::<usize>().expect("content length"));
            }
            response.extend_from_slice(&line);
        }
        response.extend_from_slice(b"\r\n");
        let mut body = vec![0; content_length.expect("response Content-Length")];
        reader.read_exact(&mut body).expect("read response body");
        response.extend_from_slice(&body);
        String::from_utf8(response).expect("HTTP response UTF-8")
    }

    fn round_trip(auth: bool, origin: &str) -> String {
        let address = "127.0.0.1";
        let auth = if auth {
            format!("Authorization: Bearer {BEARER}\r\n")
        } else {
            String::new()
        };
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\n{auth}X-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
            BODY.len()
        );
        round_trip_wire(&request)
    }

    fn go_http_case(name: &str) -> serde_json::Value {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/port/mcp/http-initialize.json"
        ))
        .expect("parse Go HTTP oracle fixture");
        fixture["cases"]
            .as_array()
            .expect("fixture cases")
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("missing Go HTTP case {name}"))
            .clone()
    }

    #[test]
    fn public_http_adapter_bounds_oversized_json_before_deserialization() {
        let prefix = r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":{"payload":""#;
        let large = format!("{prefix}{}\"}}}}", "x".repeat(2 * MAX_HTTP_BODY));
        let mut invalid_after_limit = large.clone();
        invalid_after_limit.pop();
        invalid_after_limit.push('x');
        let invalid_prefix = format!("x{}", " ".repeat(MAX_HTTP_BODY));
        let split_utf8 = format!(
            "{prefix}{}é\"}}}}",
            "x".repeat(MAX_HTTP_BODY - prefix.len() - 1)
        );
        assert!(!split_utf8.is_char_boundary(MAX_HTTP_BODY));
        let accept = "application/json, text/event-stream";
        let mut handler = ProtocolHandler::new("diagnostic", "0");
        for (name, body, path, content_type, accepted, status) in [
            (
                "large params",
                large.as_str(),
                "/mcp",
                "application/json",
                accept,
                413,
            ),
            (
                "invalid beyond budget",
                invalid_after_limit.as_str(),
                "/mcp",
                "application/json",
                accept,
                413,
            ),
            (
                "invalid prefix",
                invalid_prefix.as_str(),
                "/mcp",
                "application/json",
                accept,
                400,
            ),
            (
                "split UTF-8 prefix",
                split_utf8.as_str(),
                "/mcp",
                "application/json",
                accept,
                413,
            ),
            (
                "query variant",
                large.as_str(),
                "/mcp?control=1",
                "application/json",
                accept,
                413,
            ),
            (
                "content before body",
                invalid_prefix.as_str(),
                "/mcp",
                "text/plain",
                accept,
                415,
            ),
            (
                "accept before body",
                invalid_prefix.as_str(),
                "/mcp",
                "application/json",
                "text/html",
                406,
            ),
            (
                "route before body",
                invalid_prefix.as_str(),
                "/other",
                "application/json",
                accept,
                404,
            ),
        ] {
            assert!(body.len() > MAX_HTTP_BODY);
            let response = handle_request(
                HttpRequest {
                    method: "POST",
                    path,
                    content_type,
                    accept: accepted,
                    protocol_version: "",
                    body,
                },
                &mut handler,
            )
            .expect("bounded public adapter request");
            assert_eq!(response.status, status, "{name}");
            assert!(
                !handler.initialized,
                "rejected body must not initialize a session"
            );
        }
    }

    #[test]
    fn source_bound_notification_returns_202_and_keeps_session_initialized() {
        let mut handler = ProtocolHandler::new("symaira", "1.0.0");
        for name in [
            "initialize",
            "authenticated_initialized_notification_accepted",
            "authenticated_prompts_list_after_initialized_notification",
        ] {
            let case = go_http_case(name);
            let request = &case["request"];
            let response = handle_request(
                HttpRequest {
                    method: request["method"].as_str().expect("fixture method"),
                    path: request["path"].as_str().expect("fixture path"),
                    content_type: request["content_type"]
                        .as_str()
                        .expect("fixture content type"),
                    accept: request["accept"].as_str().expect("fixture Accept"),
                    protocol_version: request["protocol_version"]
                        .as_str()
                        .expect("fixture protocol version"),
                    body: request["body"].as_str().expect("fixture body"),
                },
                &mut handler,
            )
            .expect("handle fixture request");
            assert_eq!(
                response.status,
                case["response"]["status"].as_u64().expect("fixture status") as u16,
                "{name} status"
            );
            assert_eq!(
                String::from_utf8(response.body).expect("UTF-8 response"),
                case["response"]["body"]
                    .as_str()
                    .expect("fixture response body"),
                "{name} body"
            );
        }
    }

    #[test]
    fn source_bound_authenticated_sse_get_matches_go_method_rejection() {
        let go = go_http_case("authenticated_sse_get_rejected_with_allow_post");
        assert_eq!(go["response"]["status"], 405);
        assert_eq!(go["response"]["headers"]["Allow"], "POST");
        let response = round_trip_wire(&format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: 0\r\n\r\n"
        ));
        assert_eq!(
            raw_status(&response),
            go["response"]["status"].as_u64().expect("Go status") as u16
        );
        assert!(response.contains("Allow: POST\r\n"), "{response}");
        assert!(
            response.contains("Content-Type: application/json\r\n"),
            "{response}"
        );
        assert_eq!(
            raw_body(&response),
            go["response"]["body"].as_str().expect("Go response body")
        );
    }

    #[test]
    fn source_bound_post_sse_negotiation_matches_go_json_or_406_paths() {
        let wire_request = |case: &serde_json::Value| {
            let request = &case["request"];
            let body = request["body"].as_str().expect("fixture request body");
            format!(
                "{} {} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {}\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: {}\r\nContent-Type: {}\r\nAccept: {}\r\nMCP-Protocol-Version: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                request["method"].as_str().expect("fixture method"),
                request["path"].as_str().expect("fixture path"),
                request["origin"].as_str().expect("fixture origin"),
                request["agent"].as_str().expect("fixture agent"),
                request["content_type"]
                    .as_str()
                    .expect("fixture content type"),
                request["accept"].as_str().expect("fixture Accept"),
                request["protocol_version"]
                    .as_str()
                    .expect("fixture protocol version"),
                body.len(),
                body,
            )
        };

        let initialized = go_http_case("initialize");
        assert_eq!(
            initialized["request"]["accept"],
            "text/event-stream, application/json"
        );
        assert_eq!(initialized["response"]["status"], 200);
        assert_eq!(
            initialized["response"]["headers"]["Content-Type"],
            "application/json"
        );
        let rust_initialized = round_trip_wire(&wire_request(&initialized));
        assert_eq!(raw_status(&rust_initialized), 200);
        assert!(rust_initialized.contains("Content-Type: application/json\r\n"));
        assert_eq!(
            raw_body(&rust_initialized),
            initialized["response"]["body"]
                .as_str()
                .expect("Go initialize body")
        );

        for name in [
            "authenticated_sse_only_prompts_list_rejected",
            "authenticated_sse_only_health_tool_rejected",
        ] {
            let go = go_http_case(name);
            assert_eq!(go["request"]["accept"], "text/event-stream");
            assert_eq!(go["response"]["status"], 406);
            assert_eq!(
                go["response"]["headers"]["Content-Type"],
                "application/json"
            );
            let rust = round_trip_wire(&wire_request(&go));
            assert_eq!(raw_status(&rust), 406, "{name} status");
            assert!(
                rust.contains("Content-Type: application/json\r\n"),
                "{rust}"
            );
            assert_eq!(
                raw_body(&rust),
                go["response"]["body"]
                    .as_str()
                    .expect("Go negotiation body"),
                "{name} body"
            );
            assert!(!rust.contains("Content-Type: text/event-stream\r\n"));
        }
    }

    #[test]
    fn source_bound_go_keep_alive_reuses_authenticated_session_on_rust_connection() {
        let go_initial = go_http_case("initialize");
        let go_continuation = go_http_case("authenticated_prompts_list_after_initialize");
        assert!(
            !go_initial["response"]["connection_reused"]
                .as_bool()
                .unwrap_or(false)
        );
        assert!(
            go_continuation["response"]["connection_reused"]
                .as_bool()
                .unwrap()
        );

        let wire_request = |case: &serde_json::Value| {
            let request = &case["request"];
            let body = request["body"].as_str().expect("fixture body");
            format!(
                "{} {} HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {}\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: {}\r\nContent-Type: {}\r\nAccept: {}\r\nMCP-Protocol-Version: {}\r\nContent-Length: {}\r\n\r\n{}",
                request["method"].as_str().expect("fixture method"),
                request["path"].as_str().expect("fixture path"),
                request["origin"].as_str().expect("fixture origin"),
                request["agent"].as_str().expect("fixture agent"),
                request["content_type"]
                    .as_str()
                    .expect("fixture content type"),
                request["accept"].as_str().expect("fixture Accept"),
                request["protocol_version"]
                    .as_str()
                    .expect("fixture protocol version"),
                body.len(),
                body,
            )
        };

        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let state = test_state();
            serve_connection_shared(
                stream,
                &registry_path,
                &state,
                None,
                None,
                HttpTimeouts::default(),
            )
            .expect("serve keep-alive connection");
        });
        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .write_all(wire_request(&go_initial).as_bytes())
            .expect("send initialize");
        let mut reader = BufReader::new(stream);
        let rust_initial = read_http_response(&mut reader);
        assert_eq!(raw_status(&rust_initial), 200);
        assert!(!rust_initial.contains("Connection: close\r\n"));
        assert_eq!(
            raw_body(&rust_initial),
            go_initial["response"]["body"]
                .as_str()
                .expect("Go initialize body")
        );

        reader
            .get_mut()
            .write_all(wire_request(&go_continuation).as_bytes())
            .expect("send session continuation");
        let rust_continuation = read_http_response(&mut reader);
        assert_eq!(raw_status(&rust_continuation), 200);
        assert!(!rust_continuation.contains("Connection: close\r\n"));
        assert_eq!(
            raw_body(&rust_continuation),
            go_continuation["response"]["body"]
                .as_str()
                .expect("Go continuation body")
        );
        drop(reader);
        server.join().expect("server thread");
    }

    fn raw_status(response: &str) -> u16 {
        response
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse().ok())
            .expect("HTTP response status")
    }

    fn raw_body(response: &str) -> &str {
        response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .expect("HTTP response body")
    }

    #[test]
    fn source_bound_duplicate_authorization_is_rejected_before_authentication() {
        let go = go_http_case("duplicate_authorization_first_value_reaches_handler");
        assert_eq!(go["response"]["status"], 200);
        // Go's Header.Get uses the first duplicate value. Rust rejects duplicate
        // headers before auth so request-smuggling ambiguities fail closed.
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nAuthorization: Bearer invalid-second-value\r\nContent-Length: {}\r\n\r\n{BODY}",
            BODY.len()
        );
        let response = round_trip_wire(&request);
        assert_eq!(raw_status(&response), 400);
        assert_eq!(raw_body(&response), "bad request\n");
    }

    #[test]
    fn source_bound_duplicate_content_length_matches_go_rejection_status() {
        let go = go_http_case("duplicate_content_length_rejected_by_go_parser");
        assert_eq!(go["response"]["status"], 400);
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n{BODY}",
            BODY.len(),
            BODY.len() + 1
        );
        let response = round_trip_wire(&request);
        assert_eq!(raw_status(&response), 400);
        // Go's net/http parser owns its generated error page; the Rust listener
        // deliberately keeps a small stable parser-error body.
        assert_eq!(raw_body(&response), "bad request\n");
    }

    #[test]
    fn source_bound_http_10_initialize_matches_go_and_closes_connection() {
        let go = go_http_case("http_10_initialize_accepted");
        assert!(
            !go["response"]["connection_reused"]
                .as_bool()
                .unwrap_or(false)
        );
        let request = &go["request"];
        let body = request["body"].as_str().expect("Go request body");
        let request = format!(
            "{} {} HTTP/1.0\r\nHost: 127.0.0.1\r\nOrigin: {}\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: {}\r\nContent-Type: {}\r\nAccept: {}\r\nMCP-Protocol-Version: {}\r\nContent-Length: {}\r\n\r\n{}",
            request["method"].as_str().expect("Go method"),
            request["path"].as_str().expect("Go path"),
            request["origin"].as_str().expect("Go origin"),
            request["agent"].as_str().expect("Go agent"),
            request["content_type"].as_str().expect("Go content type"),
            request["accept"].as_str().expect("Go Accept"),
            request["protocol_version"]
                .as_str()
                .expect("Go protocol version"),
            body.len(),
            body,
        );
        let response = round_trip_wire(&request);
        assert!(response.starts_with("HTTP/1.0 200 OK\r\n"), "{response}");
        assert!(!response.contains("Connection:"), "{response}");
        assert_eq!(
            raw_status(&response),
            go["response"]["status"].as_u64().expect("Go status") as u16
        );
        assert_eq!(
            raw_body(&response),
            go["response"]["body"].as_str().expect("Go response body")
        );
        assert!(
            response.contains(&format!(
                "Content-Length: {}\r\n",
                go["response"]["headers"]["Content-Length"]
                    .as_str()
                    .expect("Go Content-Length")
            )),
            "{response}"
        );
        assert!(response.contains("Content-Type: application/json\r\n"));
    }

    #[test]
    fn source_bound_http_10_error_framing_and_explicit_keep_alive_match_go() {
        let default_close = "POST /mcp HTTP/1.0\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nX-Symaira-Agent: default\r\nContent-Length: 0\r\n\r\n";
        let response = round_trip_wire(default_close);
        assert!(
            response.starts_with("HTTP/1.0 401 Unauthorized\r\n"),
            "{response}"
        );
        assert!(response.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(response.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(response.contains("Content-Length: 13\r\n"));
        assert!(!response.contains("Connection:"), "{response}");
        assert_eq!(raw_body(&response), "unauthorized\n");

        let keep_alive = "POST /mcp HTTP/1.0\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nX-Symaira-Agent: default\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
        let responses = round_trip_wire_sequence(keep_alive, 2);
        assert_eq!(responses.len(), 2);
        for response in responses {
            assert!(
                response.starts_with("HTTP/1.0 401 Unauthorized\r\n"),
                "{response}"
            );
            assert!(
                response.contains("Connection: keep-alive\r\n"),
                "{response}"
            );
            assert!(response.contains("Content-Length: 13\r\n"));
            assert_eq!(raw_body(&response), "unauthorized\n");
        }
    }

    #[test]
    fn source_bound_request_line_limit_is_stricter_than_go_server_limit() {
        let go = go_http_case("oversized_request_line_reaches_handler");
        assert_eq!(go["response"]["status"], 200);
        let line = format!("POST /mcp?x={} HTTP/1.1\r\n", "x".repeat(16 * 1024));
        let error = read_bounded_line(&mut std::io::Cursor::new(line), MAX_HTTP_REQUEST_LINE)
            .expect_err("Rust rejects the Go request line before allocation");
        assert_eq!(error.to_string(), "HTTP line too large");
    }

    #[test]
    fn authenticated_loopback_listener_dispatches_initialize() {
        let response = round_trip(true, "http://127.0.0.1");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.contains("\"protocolVersion\":\"2025-11-25\""));
    }

    #[test]
    fn authenticated_loopback_listener_accepts_missing_origin() {
        let response = round_trip(true, "");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    }

    #[test]
    fn blocked_session_does_not_hold_the_global_http_state() {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry_path = registry(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let address = listener.local_addr().expect("listener address");
        let session = Arc::new(Mutex::new(ProtocolHandler::new("symaira", "1.0.0")));
        let held_session = session.lock().expect("hold one MCP session");
        let (selected_tx, selected_rx) = std::sync::mpsc::channel();
        let state = Arc::new(Mutex::new(HttpServerState {
            handler_for_agent: move |_: &str| {
                selected_tx.send(()).expect("signal handler selection");
                Ok(ProtocolHandler::new("symaira", "1.0.0"))
            },
            handlers: HashMap::new(),
            sessions: HashMap::from([("tok-test:default".into(), Arc::clone(&session))]),
        }));
        let server_state = Arc::clone(&state);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept request");
            serve_connection_shared(
                stream,
                &registry_path,
                &server_state,
                None,
                None,
                HttpTimeouts::default(),
            )
            .expect("serve request");
        });
        let mut client = TcpStream::connect(address).expect("connect");
        write!(
            client,
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
            BODY.len()
        )
        .expect("send request");
        selected_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("agent handler selected");
        let state_released = (0..100).any(|_| {
            if state.try_lock().is_ok() {
                true
            } else {
                thread::sleep(Duration::from_millis(10));
                false
            }
        });
        drop(held_session);
        let mut response = String::new();
        client.read_to_string(&mut response).expect("read response");
        server.join().expect("join server");
        assert!(state_released, "blocked session held the global HTTP state");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    }

    #[test]
    fn loopback_listener_rejects_missing_bearer() {
        let response = round_trip(false, "http://127.0.0.1");
        #[derive(Deserialize)]
        struct Fixture {
            cases: Vec<FixtureCase>,
        }
        #[derive(Deserialize)]
        struct FixtureCase {
            name: String,
            response: FixtureResponse,
        }
        #[derive(Deserialize)]
        struct FixtureResponse {
            status: u16,
            headers: BTreeMap<String, String>,
            body: String,
        }

        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../testdata/port/mcp/http-initialize.json"
        ))
        .expect("parse Go HTTP fixture");
        let expected = fixture
            .cases
            .into_iter()
            .find(|case| case.name == "missing_bearer_rejected")
            .expect("Go missing bearer case")
            .response;
        let mut lines = response.split("\r\n");
        assert_eq!(
            lines.next().unwrap_or_default(),
            format!("HTTP/1.1 {} Unauthorized", expected.status)
        );
        let headers = lines
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
            .collect::<BTreeMap<_, _>>();
        for (name, value) in expected.headers {
            assert_eq!(
                headers.get(&name.to_ascii_lowercase()),
                Some(&value),
                "Go header {name}"
            );
        }
        assert!(response.ends_with(&format!("\r\n\r\n{}", expected.body)));
    }

    #[test]
    fn loopback_listener_rejects_foreign_origin_before_authentication() {
        for invalid in [
            "http://[::1]public",
            "http://[::1]:public",
            "http://[::1]:",
            "http://[::1]:0",
            "http://[::1]:65536",
            "http://[::1]:+80",
            "http://[::1]:-1",
            "http://[127.0.0.1]",
            "http://localhost:",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:+80",
            "http://localhost:-1",
            "http://localhost/path",
            "http://localhost?public=fixture",
            "http://localhost#public",
            "http://foreign.example@localhost",
            "ftp://localhost",
        ] {
            assert!(!allowed_origin(invalid, "127.0.0.1:8080"), "{invalid}");
        }
        for invalid in [
            "[::1]public",
            "[::1]:public",
            "[::1]:",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:+80",
            "[::1]:-1",
            "[127.0.0.1]",
            "localhost:",
            "localhost:0",
            "localhost:65536",
            "localhost:+80",
            "localhost:-1",
        ] {
            assert!(!allowed_origin("", invalid), "{invalid}");
        }
        for valid in [
            "HTTP://LOCALHOST:8080",
            "https://[::1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://127.2.3.4:8080",
        ] {
            assert!(allowed_origin(valid, "[::ffff:127.0.0.1]:8080"), "{valid}");
        }
        let response = round_trip(false, "https://attacker.example");
        assert!(
            response.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "{response}"
        );
        assert!(response.contains("invalid Origin header"), "{response}");
    }

    #[test]
    fn raw_loopback_origin_rejections_match_source_bound_go_cases() {
        for (case_name, origin) in [
            ("foreign_origin_rejected", "https://attacker.example"),
            ("malformed_origin_rejected", "http://%"),
        ] {
            let case = go_http_case(case_name);
            let response = round_trip_wire(&format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nContent-Length: 0\r\n\r\n"
            ));
            assert_eq!(
                raw_status(&response),
                case["response"]["status"].as_u64().unwrap() as u16
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(raw_body(&response)).unwrap(),
                serde_json::from_str::<serde_json::Value>(
                    case["response"]["body"].as_str().unwrap()
                )
                .unwrap(),
                "{case_name} body"
            );
        }
    }

    #[test]
    fn raw_loopback_rejects_spoofed_host_even_when_go_same_host_origin_reaches_auth() {
        let case = go_http_case("matching_host_and_origin_reaches_authentication");
        assert_eq!(case["response"]["status"], 401);
        let response = round_trip_wire(
            "POST /mcp HTTP/1.1\r\nHost: attacker.example\r\nOrigin: https://attacker.example\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(
            raw_status(&response),
            403,
            "Rust should reject non-loopback host"
        );
        assert!(raw_body(&response).contains("invalid Origin header"));
    }

    #[test]
    fn raw_loopback_caps_headers_at_the_documented_rust_limit() {
        let case = go_http_case("oversized_header_reaches_mcp_handler");
        assert_eq!(case["response"]["status"], 200);
        assert_eq!(case["request"]["header_repeat"], 17 * 1024);
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nX-Rust-Port-Fixture: {}\r\nContent-Length: 0\r\n\r\n",
            "x".repeat(17 * 1024)
        );
        let response = round_trip_wire(&request);
        assert_eq!(raw_status(&response), 413);
        assert_eq!(raw_body(&response), "request too large\n");
    }

    #[test]
    fn loopback_parser_rejects_duplicate_authorization_with_http_error() {
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {BEARER}\r\nAuthorization: Bearer {BEARER}\r\n\r\n"
        );
        let response = round_trip_wire(&request);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
        assert!(
            response.contains("X-Content-Type-Options: nosniff\r\n"),
            "{response}"
        );
        assert!(response.ends_with("\r\n\r\nbad request\n"), "{response}");
    }

    #[test]
    fn loopback_parser_rejects_duplicate_content_length_with_http_error() {
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n{BODY}",
            BODY.len(),
            BODY.len()
        );
        let response = round_trip_wire(&request);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
        assert!(response.ends_with("\r\n\r\nbad request\n"), "{response}");
    }

    #[test]
    fn loopback_parser_rejects_unsupported_version_before_authentication() {
        let response = round_trip_wire("POST /mcp HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{response}"
        );
        assert!(response.ends_with("\r\n\r\nbad request\n"), "{response}");
    }

    #[test]
    fn loopback_parser_bounds_request_line_before_allocation() {
        let request = format!("POST /{} HTTP/1.1\r\n", "x".repeat(MAX_HTTP_REQUEST_LINE));
        let response = round_trip_wire(&request);
        assert!(
            response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "{response}"
        );
        assert!(
            response.ends_with("\r\n\r\nrequest too large\n"),
            "{response}"
        );
    }
}
