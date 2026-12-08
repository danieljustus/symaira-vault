//! `symvault mcp oauth approve --flow <id>` — the only OAuth grant approval
//! path (design §5.12.3, slice S19).
//!
//! The command is deliberately a separate process from the serving one, always.
//! It
//!
//! 1. takes an exclusive lock on `<vault>/.oauth-pending/<flow_id>.json`,
//! 2. re-reads that file as **untrusted** input (owner, `0600`, no symlink,
//!    schema 2, unexpired, `flow_id` matches, `request_mac` verifies),
//! 3. revalidates the request against the client registry — exact registered
//!    redirect, no scope — instead of trusting the verdict of the original
//!    `GET /authorize`,
//! 4. runs `ValueGate::require(oauth_grant, …)`: the OS sheet names the client,
//!    the agent, the scope wording and the redirect host, and nothing but that
//!    prompt can yield the capability,
//! 5. re-reads the file and requires the same bytes, then
//! 6. hands the approved digest to the running server with a `K_gate` MAC, so
//!    the server's poll can issue the one code for the persisted request.
//!
//! A failure at 2 consumes the flow (`oauth_flow_invalid`, exit 9); a change at
//! 5 consumes it too (`oauth_flow_changed`, exit 9); a refusal or an
//! unavailable prompt leaves it pending so the person can try again.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use symvault_core::error::ExitCode;
use symvault_core::gate::{
    FlowId, GateError, GateMacKey, ManifestSource, OAUTH_SUBJECT, OAuthPendingRecord, OAuthRequest,
    OsPresence, VerifiedFlow, commit_check, handoff_mac,
};
use symvault_core::session::{Keyring, SessionError};
use time::OffsetDateTime;

use deps::{ApprovalDeps, HandoffPoster};

/// Why an approval did not happen.
#[derive(Debug)]
pub(crate) enum ApprovalError {
    /// The gate refused (unavailable, denied, timed out, ...).
    Gate(GateError),
    /// The persisted request is no longer acceptable on its own terms.
    Request(&'static str),
    /// The running server could not be reached or refused the handoff.
    Transport(String),
    /// The vault's gate key or the flow file could not be read.
    Storage(String),
}

impl ApprovalError {
    pub(crate) fn code(&self) -> String {
        match self {
            Self::Gate(error) => error.reason().to_owned(),
            Self::Request(reason) => (*reason).to_owned(),
            Self::Transport(_) => "approval_handoff_failed".to_owned(),
            Self::Storage(_) => "oauth_flow_invalid".to_owned(),
        }
    }

    pub(crate) fn message(&self) -> String {
        match self {
            Self::Gate(error) => error.to_string(),
            Self::Request(reason) => format!("the pending OAuth request is not valid: {reason}"),
            Self::Transport(message) | Self::Storage(message) => message.clone(),
        }
    }

    pub(crate) fn exit_code(&self) -> ExitCode {
        match self {
            Self::Gate(error) => error.exit_code(),
            Self::Request(_) | Self::Storage(_) => ExitCode::InvalidInput,
            Self::Transport(_) => ExitCode::General,
        }
    }
}

/// What one successful approval produced, for the human and the `--json` shape.
#[derive(Debug)]
pub(crate) struct ApprovalSummary {
    pub(crate) flow_id: String,
    pub(crate) client_id: String,
    pub(crate) agent_name: String,
    pub(crate) manifest_sha256: String,
    pub(crate) method: OsPresence,
}

impl ApprovalSummary {
    /// The dialog as the wire and `--json` spell it. There is no third answer:
    /// the approval cannot be a passphrase or a gate-off `none` (S19-C1).
    fn method_name(&self) -> &'static str {
        self.method.as_str()
    }
}

/// The keyring item name for one vault: `symvault:<vault>|gate-key`.
///
/// Design §4.3 names one DP item, `gate-key`, read by the signed CLI for MAC
/// checks; the flow record (`§5.12.3`) and the approval handoff are two of those
/// checks. The path is canonicalised so the serving process and this command
/// agree even when one of them was started with a relative path or through a
/// symlink.
#[must_use]
pub(crate) fn gate_key_item(vault: &Path) -> String {
    symvault_core::session::gate_key_item(&canonical_vault_string(vault))
}

/// The vault's path as both processes must spell it in the keyring item.
#[must_use]
pub(crate) fn canonical_vault_string(vault: &Path) -> String {
    let resolved = std::fs::canonicalize(vault).unwrap_or_else(|_| vault.to_path_buf());
    resolved.to_string_lossy().into_owned()
}

/// Reads the vault's `K_gate`, creating it on first use.
///
/// In a test or CI process the runtime keyring is the in-memory one, so this
/// never reaches the login keychain there (`SYMVAULT_TEST_KEYRING=memory`).
///
/// # Errors
///
/// A message naming the keyring item when it cannot be read, created or is
/// malformed.
pub(crate) fn gate_mac_key(vault: &Path) -> Result<Arc<GateMacKey>, String> {
    let runtime = crate::runtime_session_manager();
    let keyring = runtime
        .keyring
        .as_deref()
        .ok_or_else(|| "the approval key is unavailable in this process".to_owned())?;
    gate_mac_key_for_server(vault, keyring)
}

/// The key for the long-running MCP server, which already owns a keyring
/// handle. Uses DP custody after cutover, the legacy item otherwise.
pub(crate) fn gate_mac_key_for_server(
    vault: &Path,
    keyring: &dyn Keyring,
) -> Result<Arc<GateMacKey>, String> {
    #[cfg(target_os = "macos")]
    if crate::value_gate::dp_custody_active(vault) {
        let (key, _) =
            symvault_hk::gate_material_from_dp(vault, &symvault_hk::macos::SecurityKeychain);
        return key
            .ok_or_else(|| "the protected approval key is unavailable in this process".to_owned())
            .map(Arc::new);
    }
    gate_mac_key_from(keyring, vault)
}

fn gate_mac_key_from(keyring: &dyn Keyring, vault: &Path) -> Result<Arc<GateMacKey>, String> {
    let item = gate_key_item(vault);
    symvault_core::session::load_or_create_gate_key(keyring, &item)
        .map(Arc::new)
        .map_err(|error| match error {
            SessionError::Malformed(message) => {
                format!("the vault's approval key is malformed ({message}); delete the gate-key item and retry")
            }
            _ => "the vault's approval key could not be read or stored".to_owned(),
        })
}

/// A [`ManifestSource`] that answers the `oauth_grant` subject by re-reading the
/// pending file.
///
/// `ValueGate::require` hashes the subject before the prompt and re-reads it
/// after; this source refuses (`None`) whenever the file stopped being an
/// authenticated record, which the manifest reports as `oauth_flow_changed`.
struct PendingFlowSource<'a> {
    root: &'a Path,
    flow_id: &'a FlowId,
    key: &'a GateMacKey,
}

impl PendingFlowSource<'_> {
    /// The envelope bytes of the current file, if it is still an authenticated
    /// record for this flow.
    fn envelope(&self) -> Option<Vec<u8>> {
        let bytes = symvault_mcp::oauth_pending::read_record_bytes(self.root, self.flow_id).ok()?;
        let record = OAuthPendingRecord::from_json(&bytes).ok()?;
        if record.flow_id() != self.flow_id || record.verify_mac(self.key).is_err() {
            return None;
        }
        Some(record.request().envelope_bytes(
            record.flow_id(),
            record.created_at(),
            record.expires_at(),
        ))
    }
}

impl ManifestSource for PendingFlowSource<'_> {
    fn ciphertext(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        (label == OAUTH_SUBJECT).then(|| self.envelope()).flatten()
    }

    fn paths(&mut self) -> Vec<String> {
        Vec::new()
    }
}

/// The one approval, with its seams injected so a test can drive it without a
/// sheet and without a network.
pub(crate) fn approve_flow(
    root: &Path,
    flow: &FlowId,
    deps: &ApprovalDeps<'_>,
    now: OffsetDateTime,
) -> Result<ApprovalSummary, ApprovalError> {
    // (1) Exclusive from the first read through the handoff: two approvers
    // cannot both spend one flow.
    let _lock = lock_flow(root, flow)?;

    // (2) The file as untrusted input, together with the exact bytes that were
    // authenticated: step (5) compares those bytes again after the prompt.
    let (bytes, record, verified) = read_flow(root, flow, deps.key, now)?;

    // (3) Revalidate independently of the original GET.
    if let Err(refusal) =
        symvault_mcp::oauth_pending::revalidate_request(root, record.request(), now)
    {
        // A flow whose client, redirect or scope no longer holds can never be
        // approved; consuming it keeps the directory honest.
        consume(root, flow);
        return Err(ApprovalError::Request(refusal.reason()));
    }

    // (4) The OS sheet, over the manifest the record's bytes produce. The gate
    // here is presence-only: `security.value_approval: off` and the Linux
    // passphrase method cannot approve a grant (S19-C1).
    let manifest = verified.manifest().clone();
    let line = prompt_line(record.request());
    let spec = crate::value_gate::PromptSpec::new()
        .reason(&line)
        // The rows of this operation name the client, the flow and the scopes
        // (design §5.12.3, review S19-I6).
        .oauth(flow.as_str(), record.request());
    let mut source = PendingFlowSource {
        root,
        flow_id: flow,
        key: deps.key,
    };
    let (approved, presence) = match deps.gate.authorize(&manifest, &mut source, &spec) {
        Ok(approved) => approved,
        Err(GateError::OAuthFlowChanged) => {
            // The bytes changed while the sheet was up: the post-prompt re-hash
            // refused, and the flow is consumed (design §5.12.3 step 4).
            consume(root, flow);
            return Err(ApprovalError::Gate(GateError::OAuthFlowChanged));
        }
        Err(error) => return Err(ApprovalError::Gate(error)),
    };

    // (5) Post-grant re-check: the bytes the sheet described are still the bytes
    // on disk, and the capability is for this manifest.
    if approved.manifest_digest() != manifest.digest() {
        consume(root, flow);
        return Err(ApprovalError::Gate(GateError::OAuthFlowInvalid));
    }
    // Design §5.12.3 step 4 compares the *file*: the bytes read before the
    // prompt must still be the bytes on disk. The manifest check above is
    // semantic, so on its own it would accept a record re-spelled into an
    // equivalent JSON form (review S19-M1).
    if let Err(refusal) = byte_check(root, flow, &bytes) {
        consume(root, flow);
        return Err(ApprovalError::Gate(refusal));
    }
    if let Err(refusal) = commit_check(&manifest, &mut source) {
        consume(root, flow);
        return Err(ApprovalError::Gate(refusal));
    }

    // (6) The handoff: the digest the person approved and the dialog they
    // answered, under `K_gate`.
    let digest = manifest.digest().as_hex();
    let mac =
        handoff_mac(deps.key, flow.as_str(), &digest, presence).map_err(ApprovalError::Gate)?;
    deps.poster
        .post(flow.as_str(), &digest, presence, &mac)
        .map_err(ApprovalError::Transport)?;

    Ok(ApprovalSummary {
        flow_id: flow.as_str().to_owned(),
        client_id: record.request().client_id().to_owned(),
        agent_name: record.request().agent_name().to_owned(),
        manifest_sha256: digest,
        method: presence,
    })
}

/// Opens the flow file and takes the exclusive lock; a missing or unreadable
/// file is an invalid flow, a held lock is `approval_busy`.
fn lock_flow(root: &Path, flow: &FlowId) -> Result<File, ApprovalError> {
    let path = symvault_mcp::oauth_pending::record_path(root, flow);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(&path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ApprovalError::Gate(GateError::OAuthFlowInvalid)
        } else {
            ApprovalError::Storage(format!("read the pending flow: {error}"))
        }
    })?;
    symvault_core::gate::try_lock_with_grace(&file)
        .map_err(|_| ApprovalError::Gate(GateError::ApprovalBusy))?;
    Ok(file)
}

/// Re-reads and verifies the record; a failure consumes the flow.
fn read_flow(
    root: &Path,
    flow: &FlowId,
    key: &GateMacKey,
    now: OffsetDateTime,
) -> Result<(Vec<u8>, OAuthPendingRecord, VerifiedFlow), ApprovalError> {
    match symvault_mcp::oauth_pending::read_verified_with_bytes(root, flow, key, unix(now)) {
        Ok(pair) => Ok(pair),
        Err(error) => {
            consume(root, flow);
            Err(ApprovalError::Gate(error))
        }
    }
}

/// Design §5.12.3 step 4, literally: the post-prompt re-read must return the
/// same bytes the prompt was decided on.
///
/// A whitespace change, a reordered key, an equivalent `\u` escape or an
/// upper-cased MAC is `oauth_flow_changed` even though the record still
/// authenticates, because the file is the thing the person approved.
fn byte_check(root: &Path, flow: &FlowId, approved: &[u8]) -> Result<(), GateError> {
    match symvault_mcp::oauth_pending::read_record_bytes(root, flow) {
        Ok(current) if current == approved => Ok(()),
        _ => Err(GateError::OAuthFlowChanged),
    }
}

fn consume(root: &Path, flow: &FlowId) {
    let _ = symvault_mcp::oauth_pending::remove_record(root, flow);
}

fn unix(now: OffsetDateTime) -> u64 {
    u64::try_from(now.unix_timestamp()).unwrap_or(0)
}

/// The sheet's context line: client, agent, scope wording and the redirect
/// **host** only (design §5.12.3 step 3).
fn prompt_line(request: &OAuthRequest) -> String {
    format!(
        "Client \"{}\" for agent \"{}\" — full tool access — redirect: {}",
        request.client_id(),
        request.agent_name(),
        redirect_host(request.redirect_uri())
    )
}

/// The redirect's `host[:port]`, never a path, query or fragment.
fn redirect_host(uri: &str) -> String {
    let rest = uri.split_once(':').map_or(uri, |(_, rest)| rest);
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_owned()
}

/// Runs the command: reads the key, builds the production gate and poster, and
/// prints the result (or the refusal).
pub(crate) fn run(vault: &Path, flow: &str, json: bool) -> std::process::ExitCode {
    let report = (|| -> Result<ApprovalSummary, ApprovalError> {
        let flow =
            FlowId::parse(flow).map_err(|_| ApprovalError::Gate(GateError::OAuthFlowInvalid))?;
        let key = gate_mac_key(vault).map_err(ApprovalError::Storage)?;
        let gate = crate::value_gate::PresenceApproval::new(vault);
        let poster = match RuntimePortPoster::for_vault(vault) {
            Ok(poster) => poster,
            Err(message) => return Err(ApprovalError::Transport(message)),
        };
        let deps = ApprovalDeps {
            gate: &gate,
            key: key.as_ref(),
            poster: &poster,
        };
        let new_now = || OffsetDateTime::now_utc();
        approve_flow(vault, &flow, &deps, new_now())
    })();
    match report {
        Ok(summary) => {
            if json {
                let body = serde_json::json!({
                    "flow_id": summary.flow_id,
                    "client_id": summary.client_id,
                    "agent_name": summary.agent_name,
                    "manifest_sha256": summary.manifest_sha256,
                    "method": summary.method_name(),
                    "status": "approved",
                });
                println!("{}", serde_json::to_string(&body).unwrap_or_default());
            } else {
                println!(
                    "Approved OAuth flow {} for client {} (agent {}); the browser completes the grant.",
                    summary.flow_id, summary.client_id, summary.agent_name
                );
            }
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            if json {
                let body = serde_json::json!({
                    "error": error.code(),
                    "error_description": error.message(),
                    "exit_code": error.exit_code().value(),
                });
                println!("{}", serde_json::to_string(&body).unwrap_or_default());
            } else {
                eprintln!("Error: {}", error.message());
            }
            std::process::ExitCode::from(error.exit_code().value())
        }
    }
}

/// The serving process's port and TLS identity, read from the runtime records
/// the CLI publishes next to the vault.
#[derive(Debug)]
struct RuntimePortPoster {
    port: u16,
    certificate: Option<PathBuf>,
}

impl RuntimePortPoster {
    fn for_vault(vault: &Path) -> Result<Self, String> {
        let port = runtime_port(vault)?;
        Ok(Self {
            port,
            certificate: runtime_certificate(vault),
        })
    }
}

impl HandoffPoster for RuntimePortPoster {
    fn post(
        &self,
        flow_id: &str,
        manifest_sha256: &str,
        presence: OsPresence,
        mac: &str,
    ) -> Result<(), String> {
        let body = serde_json::json!({
            "flow_id": flow_id,
            "manifest_sha256": manifest_sha256,
            "method": presence.as_str(),
            "mac": mac,
        })
        .to_string();
        let mut builder = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        let url = match &self.certificate {
            Some(path) => {
                let certificate = symvault_sync::safeio::read_bounded(path, 1024 * 1024)
                    .map_err(|_| "read the server TLS certificate".to_owned())?
                    .ok_or_else(|| "read the server TLS certificate".to_owned())?;
                let pinned = reqwest::Certificate::from_pem(&certificate)
                    .map_err(|_| "parse the server TLS certificate".to_owned())?;
                builder = builder
                    .tls_backend_rustls()
                    .tls_certs_only([pinned])
                    .https_only(true);
                format!("https://127.0.0.1:{}/mcp/oauth/approval", self.port)
            }
            None => format!("http://127.0.0.1:{}/mcp/oauth/approval", self.port),
        };
        let client = builder
            .build()
            .map_err(|error| format!("create the approval HTTP client: {error}"))?;
        let response = client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .map_err(|error| {
                format!("call the running server (is `symvault mcp` running?): {error}")
            })?;
        let status = response.status();
        let bytes = response
            .bytes()
            .map_err(|error| format!("read the approval answer: {error}"))?;
        if status.is_success() {
            return Ok(());
        }
        let description = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|body| {
                body["error"]
                    .as_str()
                    .map(|error| error.to_owned())
                    .or_else(|| {
                        body["error_description"]
                            .as_str()
                            .map(|error| error.to_owned())
                    })
            })
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        Err(format!(
            "the running server refused the approval: {description}"
        ))
    }
}

fn runtime_port(vault: &Path) -> Result<u16, String> {
    let path = vault.join(".runtime-port");
    let data = symvault_sync::safeio::read_bounded(&path, 4096)
        .map_err(|error| format!("read the running server port: {error}"))?
        .ok_or_else(|| {
            "could not find the running server's port — is `symvault mcp` running?".to_owned()
        })?;
    #[derive(serde::Deserialize)]
    struct Record {
        port: u16,
    }
    if let Ok(record) = serde_json::from_slice::<Record>(&data)
        && record.port > 0
    {
        return Ok(record.port);
    }
    std::str::from_utf8(&data)
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port > 0)
        .ok_or_else(|| {
            "could not find the running server's port — is `symvault mcp` running?".to_owned()
        })
}

fn runtime_certificate(vault: &Path) -> Option<PathBuf> {
    #[derive(serde::Deserialize)]
    struct Record {
        certificate: String,
    }
    let data = symvault_sync::safeio::read_bounded(&vault.join(".runtime-tls-cert"), 64 * 1024)
        .ok()
        .flatten()?;
    let record = serde_json::from_slice::<Record>(&data).ok()?;
    (!record.certificate.trim().is_empty()).then(|| PathBuf::from(record.certificate.trim()))
}

/// The seams of one approval (design §5.12.3 steps 3–5).
pub(crate) mod deps {
    use symvault_core::gate::{GateMacKey, OsPresence};

    /// The poster that carries an approval to the serving process.
    pub(crate) trait HandoffPoster {
        /// Posts `{flow_id, manifest_sha256, method, mac}` and returns the
        /// server's answer.
        ///
        /// # Errors
        ///
        /// A message naming the server's refusal or the transport failure.
        fn post(
            &self,
            flow_id: &str,
            manifest_sha256: &str,
            presence: OsPresence,
            mac: &str,
        ) -> Result<(), String>;
    }

    /// One approval's injected pieces.
    pub(crate) struct ApprovalDeps<'a> {
        pub(crate) gate: &'a crate::value_gate::PresenceApproval,
        pub(crate) key: &'a GateMacKey,
        pub(crate) poster: &'a dyn HandoffPoster,
    }
}

#[cfg(test)]
mod tests;
