//! MCP transport assembly for the CLI-owned vault and session boundary.
//!
//! `main.rs` owns argument parsing and process exit codes. This module owns
//! only the explicit construction of the MCP runtime from an already resolved
//! vault and unlocked identity. HTTP selects its configured agent per request;
//! stdio uses the CLI-selected agent. It performs no keychain lookup.

#[path = "mcp_shutdown.rs"]
mod mcp_shutdown;
#[path = "mcp_tls_cert.rs"]
mod mcp_tls_cert;

use std::io::{BufRead, Write};
#[cfg(unix)]
use std::sync::OnceLock;
use std::{
    fs,
    io::{self, BufReader, IsTerminal},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::run_commands::McpCommandExecutor;
use symvault_core::{
    config::{AgentProfile, Config, McpConfig},
    platform::Clipboard,
    policy::{Engine, Policy},
    session::Keyring,
};
use symvault_crypto::{Identity, SecretBytes};
use symvault_mcp::{
    ProtocolHandler, ReadOnlyRuntimeConfig, SharedAuditLogger, StoreReadOnlyRuntime,
    ToolListConfig, VaultIdentity, read_only_tool_names, run_stdio_until, unavailable_tool,
};
use symvault_platform::approval::is_tty_present;

/// Biometric seams for the MCP runtimes this process builds: the Touch ID
/// authenticator behind Go's `authguard.Challenger` (`require_biometry`
/// policies, `set_auth_method`) and the session/keychain side of
/// `set_auth_method`. Installed once by the dispatcher; when nothing is
/// installed (library-style callers, contract tests) every runtime keeps its
/// fail-closed defaults: no authenticator, no Touch ID store.
#[derive(Clone)]
pub struct AuthGuardSeams {
    pub touch_id: Arc<dyn symvault_core::platform::TouchId>,
    pub backend: Arc<dyn symvault_mcp::authguard::AuthMethodBackend>,
}

static AUTH_GUARD: std::sync::OnceLock<AuthGuardSeams> = std::sync::OnceLock::new();

/// Installs the process-wide biometric seams (first call wins).
#[allow(dead_code)] // The contract-test harness includes this file without a dispatcher.
pub fn install_auth_guard(seams: AuthGuardSeams) {
    let _ = AUTH_GUARD.set(seams);
}

/// Go's locked stdio bootstrap owns no vault runtime. Keep protocol input
/// intact and deny every tool call through the existing locked handler.
///
/// Go subscribes SIGINT/SIGTERM/SIGQUIT in `serve` before it branches on the
/// vault, so a locked stdio server shuts down like an unlocked one (real Go
/// process: exit 0, SIGQUIT warns first, SIGHUP keeps its default action).
pub fn run_locked_stdio(root: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        symvault_platform::approval::install_stdio_secure_input_signal_router()
            .map_err(|error| format!("install MCP stdio signal router: {error}"))?;
        mcp_shutdown::install_stdio(root.to_path_buf())?;
    }
    #[cfg(not(unix))]
    let _ = root;
    // Go lists host-capable secure input metadata even with a nil vault. This
    // handler still owns no tool runtime: listing cannot enable a prompt/read.
    let available = locked_secure_input_metadata_available();
    let mut handler = ProtocolHandler::with_tool_list_config(
        "symaira",
        "1.0.0",
        ToolListConfig {
            secure_input_available: available,
            request_credential_available: available,
            ..ToolListConfig::default()
        },
    );
    handler.set_request_preflight(Arc::new(HkRequestPreflight {
        root: root.to_path_buf(),
    }));
    let stdin = io::stdin();
    let stdout = io::stdout();
    let result = run_stdio_until(
        BufReader::new(stdin.lock()),
        stdout.lock(),
        &mut handler,
        mcp_shutdown::requested,
    );
    mcp_shutdown::stdio_finished();
    // A signal-driven shutdown is a success and finishes in its own thread.
    mcp_shutdown::park_if_requested();
    result.map_err(|error| format!("MCP stdio: {error}"))
}

fn locked_secure_input_metadata_available() -> bool {
    let mode = std::env::var("SYMVAULT_SECUREUI").unwrap_or_default();
    if mode == "none" {
        return false;
    }
    if mode != "gui" && is_tty_present() {
        return true;
    }
    if mode == "tty" {
        return false;
    }
    let names: &[&str] = if cfg!(target_os = "macos") {
        &["osascript"]
    } else {
        &["zenity", "kdialog"]
    };
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| {
            names.iter().any(|name| {
                let candidate = directory.join(name);
                let Ok(metadata) = candidate.metadata() else {
                    return false;
                };
                if !metadata.is_file() {
                    return false;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    true
                }
            })
        })
    })
}

/// Starts the bounded native MCP server for an already unlocked vault.
///
/// The caller supplies the identity and keyring obtained through the
/// CLI/session boundary. This function never reads a platform keychain,
/// prompts for credentials, or discovers a vault from the environment.
#[allow(clippy::too_many_arguments)] // These inputs are owned by the CLI boundary.
pub fn run(
    vault: impl AsRef<Path>,
    agent: Option<&str>,
    identity: VaultIdentity,
    keyring: &dyn Keyring,
    stdio: bool,
    bind: &str,
    port: u16,
    tls_cert: &str,
    tls_key: &str,
    tls_ca: &str,
    status: impl FnOnce() -> (bool, String, bool, String),
) -> Result<(), String> {
    let root = vault.as_ref();
    let config = Config::load(root.join("config.yaml"))
        .map_err(|error| format!("load vault config: {error}"))?;
    // Go hands the configured value to the handlers unchanged (a negative one
    // starts no timer and is reported as is by `generate_totp`).
    let clipboard_auto_clear_seconds = config
        .clipboard
        .as_ref()
        .map_or(30, |clipboard| clipboard.auto_clear_duration);
    let clipboard = clipboard_backend();
    let (touch_id_available, backend, persistent, message) = status();
    // Go clears a stale TLS discovery record for every transport before
    // publishing its own (HTTP) or none (stdio).
    let _ = fs::remove_file(root.join(".runtime-tls-cert"));
    if !stdio {
        if config
            .mcp
            .as_ref()
            .is_some_and(|mcp| mcp.allow_insecure_bind)
        {
            confirm_insecure_bind(io::stdin().lock(), &mut io::stderr().lock())?;
        }
        // Go subscribes SIGINT/SIGTERM/SIGQUIT here, after the cleartext
        // confirmation and before the listener exists.
        let runtime_metadata = Arc::new(Mutex::new(RuntimeMetadataGuard::new(root)));
        // Go drains for MCP.shutdown_timeout (5 s unless configured positive).
        #[cfg(unix)]
        let drain = {
            let drain = symvault_mcp::http::HttpShutdown::for_process();
            let timeout = config
                .mcp
                .as_ref()
                .map(|mcp| mcp.shutdown_timeout)
                .filter(|timeout| !timeout.is_zero())
                .unwrap_or(Duration::from_secs(5));
            mcp_shutdown::install_http(
                drain.clone(),
                timeout,
                http_signal_cleanup(&runtime_metadata),
            )?;
            Some(drain)
        };
        #[cfg(not(unix))]
        let drain: Option<symvault_mcp::http::HttpShutdown> = None;
        let (tls_cert, tls_key, tls_ca, mtls_enabled) =
            effective_tls(config.mcp.as_ref(), tls_cert, tls_key, tls_ca);
        let generated = if !config
            .mcp
            .as_ref()
            .is_some_and(|mcp| mcp.allow_insecure_bind)
            && (tls_cert.is_empty() || tls_key.is_empty())
        {
            Some(mcp_tls_cert::ensure_tls_cert(root)?)
        } else {
            None
        };
        // Go caches the vault certificate for device pairing even when it
        // serves cleartext or a configured certificate, and hands its SHA-256
        // fingerprint (computed once, here) to every minted pairing code;
        // failure only disables pairing (an empty fingerprint refuses mints).
        let vault_certificate = match generated.as_ref() {
            Some((cert, _)) => Ok(cert.clone()),
            None => mcp_tls_cert::ensure_tls_cert(root).map(|(cert, _)| cert),
        };
        let pairing_fingerprint = vault_certificate
            .and_then(|cert| mcp_tls_cert::certificate_fingerprint(&cert))
            .unwrap_or_else(|error| {
                eprintln!(
                    "could not compute TLS certificate fingerprint; device pairing is disabled: {error}"
                );
                String::new()
            });
        let (tls_cert, tls_key) = match generated.as_ref() {
            Some((cert, key)) => (
                cert.to_str()
                    .ok_or("MCP TLS certificate path is not UTF-8")?,
                key.to_str().ok_or("MCP TLS key path is not UTF-8")?,
            ),
            None => (tls_cert, tls_key),
        };
        // Go returns every `RunHTTPServer` error wrapped as `http server: %w`.
        validate_tls(config.mcp.as_ref(), tls_cert, tls_key, tls_ca, mtls_enabled)
            .map_err(|error| format!("http server: {error}"))?;
        let tls = if tls_cert.is_empty() {
            None
        } else if mtls_enabled {
            Some(load_mtls_server_config(tls_cert, tls_key, tls_ca)?)
        } else {
            Some(
                symvault_mcp::http::load_tls_server_config(tls_cert, tls_key, None)
                    .map_err(|error| format!("MCP HTTP TLS: {error}"))?,
            )
        };
        let address = if bind == "localhost" {
            "127.0.0.1"
                .parse::<std::net::IpAddr>()
                .expect("literal loopback IP")
        } else {
            bind.parse::<std::net::IpAddr>()
                .map_err(|_| "MCP HTTP bind address must be an IP".to_owned())?
        };
        if address.is_unspecified() {
            return Err("MCP HTTP wildcard binds are unavailable; choose a concrete IP".to_owned());
        }
        if !address.is_loopback() && tls.is_none() {
            return Err("MCP HTTP listener requires TLS when binding off loopback".to_owned());
        }
        // Go creates the vault-ownership secret while building the server's
        // dependencies, before it binds and announces the port, so a client that
        // waits for "listening" always finds the secret on disk.
        let enroll_secret = ensure_enroll_secret(root)?;
        let listener = TcpListener::bind((address, port))
            .map_err(|error| format!("bind MCP HTTP loopback {address}:{port}: {error}"))?;
        // #1740: pairing codes are minted for loopback peers only, and the
        // local clients (`device approval-pair`, the OAuth approval) call
        // 127.0.0.1. A server bound anywhere else therefore also listens there,
        // on the same port and with the same TLS and state.
        let companion = if let Some(loopback) = loopback_companion_address(address) {
            let bound = listener
                .local_addr()
                .map_err(|error| format!("inspect MCP HTTP listener: {error}"))?
                .port();
            match TcpListener::bind((loopback, bound)) {
                Ok(companion) => Some(companion),
                Err(error) => {
                    eprintln!(
                        "Warning: could not also listen on {loopback}:{bound} ({error}); 'symvault device approval-pair' cannot mint pairing codes"
                    );
                    None
                }
            }
        } else {
            None
        };
        // Go saves the runtime port (`cli.SaveRuntimePort`) before it prints
        // "listening", so a client started on that line finds the server.
        let server_working_dir = std::env::current_dir()
            .map_err(|error| format!("inspect server working directory: {error}"))?;
        let (approval_client_cert, approval_client_key) =
            configured_approval_tls_identity(root, mtls_enabled)?;
        runtime_metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .publish(RuntimeMetadata {
                bind: address.to_string(),
                port: listener
                    .local_addr()
                    .map_err(|error| format!("inspect MCP HTTP listener: {error}"))?
                    .port(),
                certificate: tls_cert.to_owned(),
                client_ca: tls_ca.to_owned(),
                client_auth_required: mtls_enabled,
                approval_client_certificate: approval_client_cert,
                approval_client_key,
                server_working_dir,
            })?;
        eprintln!(
            "MCP server listening on {bind}:{}",
            listener
                .local_addr()
                .map_err(|error| format!("inspect MCP HTTP listener: {error}"))?
                .port()
        );
        // Go opens the approval-device store before serving; this creates the
        // private empty store on first start.
        ensure_device_session_store(root).map_err(|error| format!("MCP HTTP: {error}"))?;
        let device_sessions = Arc::new(
            symvault_sync::DeviceSessionStore::new(Some(root))
                .map_err(|error| format!("MCP HTTP: load device session store: {error}"))?,
        );
        if tls.is_none() {
            let loopback_note = if address.is_loopback() {
                " Even on loopback, a local attacker or compromised process on the same machine can sniff traffic."
            } else {
                ""
            };
            eprintln!(
                "MCP server is binding \"{address}\" without TLS; bearer tokens travel in cleartext (MCP.allow_insecure_bind=true).{loopback_note}"
            );
        }
        let approval_queue = Arc::new(symvault_mcp::approval::ApprovalQueue::default());
        let handler_identity = HandlerIdentity::new(identity);
        let auth_method = config.effective_auth_method().as_str().to_owned();
        let oauth_agent_name = oauth_agent(&config).to_owned();
        let oauth = config.mcp.as_ref().and_then(|mcp| mcp.oauth.as_ref());
        let token_ttls = oauth.map_or_else(symvault_mcp::http::OAuthTokenTtls::default, |oauth| {
            symvault_mcp::http::OAuthTokenTtls {
                access_token_ttl: oauth.access_token_ttl,
                refresh_token_ttl: oauth.refresh_token_ttl,
            }
        });
        let legacy_token = load_token_system(
            root,
            config
                .mcp
                .as_ref()
                .map_or("", |mcp| mcp.http_token_file.as_str()),
        )?;
        if let Some(token) = legacy_token.as_deref() {
            symvault_mcp::http::set_legacy_bearer(token);
        }
        symvault_mcp::http::set_health_version(option_env!("SYMVAULT_VERSION").unwrap_or("dev"));
        let mut http_options = symvault_mcp::http::HttpServerOptions {
            token_ttls,
            ..symvault_mcp::http::HttpServerOptions::default()
        };
        // `K_gate` for the persisted OAuth flow record (§5.12.3). After
        // cutover it comes from DP custody and a missing DP key is an error,
        // never a runtime-keyring fallback (N-I3). The frozen fixture switch
        // is the one shared core helper (N-M3).
        let resolved = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let gate_item = symvault_core::session::gate_key_item(&resolved.to_string_lossy());
        #[cfg(target_os = "macos")]
        let dp_key = symvault_hk::gate_key_for_server_with(
            root,
            &symvault_hk::macos::SecurityKeychain,
            symvault_core::gate::fixture_backed_gate(),
        )
        .map_err(|error| {
            format!(
                "MCP HTTP: protected gate key unavailable: {}",
                error.reason()
            )
        })?;
        #[cfg(not(target_os = "macos"))]
        let dp_key: Option<symvault_core::gate::GateMacKey> = None;
        let gate_key = match dp_key {
            Some(key) => std::sync::Arc::new(key),
            None => std::sync::Arc::new(
                symvault_core::session::load_or_create_gate_key(keyring, &gate_item).map_err(
                    |error| format!("MCP HTTP: prepare the OAuth approval key: {error}"),
                )?,
            ),
        };
        http_options.gate_key = Some(gate_key);
        if let Some(mcp) = config.mcp.as_ref() {
            http_options.read_header_timeout = mcp.read_header_timeout;
            http_options.read_timeout = mcp.read_timeout;
            http_options.write_timeout = mcp.write_timeout;
            http_options.rate_limit = mcp.rate_limit;
            http_options
                .trusted_proxy_ips
                .clone_from(&mcp.trusted_proxy_ips);
        }
        let runtime_status = (touch_id_available, backend, persistent, message);
        let approval_queue_for_agent = approval_queue.clone();
        let handler_for_agent = move |agent: &str| {
            let identity = handler_identity.next()?;
            let profile = config
                .agents
                .get(agent)
                .ok_or_else(|| format!("agent {agent:?} not found"))?;
            build_handler(
                root,
                agent,
                profile,
                identity,
                keyring,
                "http",
                &auth_method,
                &runtime_status,
                Some(approval_queue_for_agent.clone()),
                clipboard_auto_clear_seconds,
                clipboard.clone(),
            )
        };
        let registry_path = root.join("mcp-tokens.json");
        let consent_agent_name = oauth_agent_name.clone();
        let consent = move |client_id: &str, redirect_uri: &str| {
            oauth_consent(client_id, redirect_uri, &consent_agent_name)
        };
        // There is no passphrase verifier any more (design §5.12.4): a grant is
        // approved only by the S19 approval prompt, never by typed text here.
        let result = symvault_mcp::http::serve_with_oauth_and_approval_on_until(
            listener,
            companion,
            registry_path,
            handler_for_agent,
            oauth_agent_name,
            consent,
            tls,
            symvault_mcp::http::LocalApprovalApi::new(approval_queue, enroll_secret)
                .with_device_sessions(device_sessions)
                .with_device_enrollment(
                    Arc::new(symvault_mcp::enroll::PairingCodes::new()),
                    pairing_fingerprint,
                ),
            http_options,
            drain,
        );
        // A signal-driven shutdown is a success and finishes in its own thread:
        // it clears the runtime records after the drain and exits 0.
        mcp_shutdown::park_if_requested();
        result.map_err(|error| format!("MCP HTTP: {error}"))
    } else {
        #[cfg(unix)]
        {
            symvault_platform::approval::install_stdio_clipboard_signal_router(clipboard.clone())
                .map_err(|error| format!("install MCP stdio signal router: {error}"))?;
            mcp_shutdown::install_stdio(root.to_path_buf())?;
        }
        let agent_name = agent
            .filter(|name| !name.is_empty())
            .unwrap_or(config.default_agent.as_str());
        let profile = config.agents.get(agent_name).ok_or_else(|| {
            format!("failed to create MCP server: agent {agent_name:?} not found")
        })?;
        let mut handler = build_handler(
            root,
            agent_name,
            profile,
            identity,
            keyring,
            "stdio",
            config.effective_auth_method().as_str(),
            &(touch_id_available, backend, persistent, message),
            None,
            clipboard_auto_clear_seconds,
            clipboard,
        )
        .map_err(|error| format!("failed to create MCP server: {error}"))?;
        let stdin = io::stdin();
        let stdout = io::stdout();
        let result = run_stdio_until(
            BufReader::new(stdin.lock()),
            stdout.lock(),
            &mut handler,
            mcp_shutdown::requested,
        );
        mcp_shutdown::stdio_finished();
        // A signal-driven shutdown is a success and finishes in its own thread.
        mcp_shutdown::park_if_requested();
        result.map_err(|error| format!("MCP stdio: {error}"))
    }
}

struct RuntimeMetadataGuard {
    port_path: PathBuf,
    port_record: Option<Vec<u8>>,
    tls_path: PathBuf,
    tls_record: Option<Vec<u8>>,
}

struct RuntimeMetadata {
    bind: String,
    port: u16,
    certificate: String,
    client_ca: String,
    client_auth_required: bool,
    approval_client_certificate: String,
    approval_client_key: String,
    server_working_dir: PathBuf,
}

impl RuntimeMetadataGuard {
    fn new(root: &Path) -> Self {
        Self {
            port_path: root.join(".runtime-port"),
            port_record: None,
            tls_path: root.join(".runtime-tls-cert"),
            tls_record: None,
        }
    }

    fn publish(&mut self, metadata: RuntimeMetadata) -> Result<(), String> {
        let port_record = serde_json::to_vec(
            &serde_json::json!({ "port": metadata.port, "bind": metadata.bind }),
        )
        .map_err(|error| format!("encode MCP runtime port: {error}"))?;
        symvault_sync::safeio::write_atomic(&self.port_path, &port_record)
            .map_err(|error| format!("write MCP runtime port: {error}"))?;
        self.port_record = Some(port_record);
        if metadata.certificate.is_empty() {
            // A prior TLS server may have exited without running Drop. Match
            // the Go startup contract: a cleartext listener has no TLS record.
            let _ = fs::remove_file(&self.tls_path);
        } else {
            let certificate =
                effective_absolute_path(&metadata.server_working_dir, &metadata.certificate);
            let client_ca_file =
                effective_absolute_path(&metadata.server_working_dir, &metadata.client_ca);
            let client_certificate = effective_absolute_path(
                &metadata.server_working_dir,
                &metadata.approval_client_certificate,
            );
            let client_key = effective_absolute_path(
                &metadata.server_working_dir,
                &metadata.approval_client_key,
            );
            let tls_record = serde_json::to_vec(&serde_json::json!({
                "certificate": certificate,
                "client_ca_file": client_ca_file,
                "client_auth_required": metadata.client_auth_required,
                "client_certificate": client_certificate,
                "client_key": client_key,
            }))
            .map_err(|error| format!("encode MCP runtime TLS metadata: {error}"))?;
            symvault_sync::safeio::write_atomic(&self.tls_path, &tls_record)
                .map_err(|error| format!("write MCP runtime TLS metadata: {error}"))?;
            self.tls_record = Some(tls_record);
        }
        Ok(())
    }
}

/// Creates `<vault>/.symvault/device-sessions.json` (`{}`) when it is absent,
/// matching Go's `NewDeviceSessionStore` on first start. An existing store is
/// left to the approval commands that own its schema and migration.
/// A non-empty scoped registry is used as is; a real legacy file is migrated
/// and removed, while an environment token stays in memory. Without either,
/// initialize an empty registry instead of minting an undisclosed bearer.
fn load_token_system(
    root: &Path,
    configured_file: &str,
) -> Result<Option<zeroize::Zeroizing<String>>, String> {
    use zeroize::Zeroizing;

    let registry_path = root.join("mcp-tokens.json");
    if symvault_mcp::http::registry_has_entries(&registry_path)
        .map_err(|error| format!("load token system: {error}"))?
    {
        return Ok(None);
    }
    let legacy_path = if configured_file.is_empty() || configured_file == "auto" {
        root.join("mcp-token")
    } else {
        PathBuf::from(configured_file)
    };
    let env_token = std::env::var("SYMVAULT_MCP_TOKEN")
        .ok()
        .filter(|token| !token.is_empty())
        .map(Zeroizing::new);
    let file_token = fs::read(&legacy_path)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| Zeroizing::new(text.trim().to_owned()))
        .filter(|token| !token.is_empty());
    let token = match (file_token, env_token) {
        (Some(token), env) => {
            if env.is_some() {
                eprintln!(
                    "Warning: SYMVAULT_MCP_TOKEN is set but file token exists at {}; using file token",
                    legacy_path.display()
                );
            }
            token
        }
        // The environment token serves only this process: Go neither writes
        // it to the registry nor to a file.
        (None, Some(token)) => return Ok(Some(token)),
        (None, None) => {
            symvault_store::token_registry::ensure_registry(root)
                .map_err(|error| format!("load token system: load legacy token: {error}"))?;
            return Ok(None);
        }
    };
    let migrated = symvault_store::token_registry::import_legacy(
        root,
        &token,
        time::OffsetDateTime::now_utc(),
    )
    .map_err(|error| format!("load token system: load legacy token: {error}"))?;
    if let Some(id) = migrated {
        eprintln!(
            "WARNING: legacy MCP token migrated to scoped registry with wildcard (*) tool access (id={id}).\n         To restrict scope, run: symvault agent token new <agent> --label <label> --tools <list>\n         Then revoke the legacy token: symvault agent token revoke legacy {id}"
        );
        if let Err(error) = fs::remove_file(&legacy_path)
            && error.kind() != io::ErrorKind::NotFound
        {
            eprintln!(
                "failed to remove legacy token file {} after migration: {error}",
                legacy_path.display()
            );
        }
    }
    Ok(Some(token))
}

fn ensure_device_session_store(root: &Path) -> Result<(), String> {
    let path = root.join(".symvault").join("device-sessions.json");
    let existing = symvault_sync::safeio::read(&path)
        .map_err(|error| format!("load device session store: {error}"))?;
    if existing.is_some() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        symvault_sync::safeio::create_dir_all(parent)
            .map_err(|error| format!("load device session store: {error}"))?;
    }
    symvault_sync::safeio::write_atomic(&path, b"{}")
        .map_err(|error| format!("load device session store: {error}"))
}

fn effective_absolute_path(server_working_dir: &Path, value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let value = Path::new(value);
    let path = if value.is_absolute() {
        value.to_path_buf()
    } else {
        server_working_dir.join(value)
    };
    fs::canonicalize(&path)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

#[derive(serde::Deserialize, Default)]
struct ApprovalTlsConfig {
    mcp: Option<ApprovalTlsClientConfig>,
}

#[derive(serde::Deserialize, Default)]
struct ApprovalTlsClientConfig {
    #[serde(default)]
    approval_tls_cert_file: String,
    #[serde(default)]
    approval_tls_key_file: String,
}

fn configured_approval_tls_identity(
    root: &Path,
    mtls_enabled: bool,
) -> Result<(String, String), String> {
    if !mtls_enabled {
        return Ok((String::new(), String::new()));
    }
    let config_path = root.join("config.yaml");
    let data = symvault_sync::safeio::read_bounded(&config_path, 1024 * 1024)
        .map_err(|error| format!("read approval client TLS config: {error}"))?
        .ok_or_else(|| "read approval client TLS config: config.yaml not found".to_owned())?;
    let config: ApprovalTlsConfig = serde_yaml_ng::from_slice(&data)
        .map_err(|error| format!("parse approval client TLS config: {error}"))?;
    let mcp = config.mcp.unwrap_or_default();
    Ok((
        mcp.approval_tls_cert_file.trim().to_owned(),
        mcp.approval_tls_key_file.trim().to_owned(),
    ))
}

impl RuntimeMetadataGuard {
    /// Removes only the records this guard published. Idempotent, so a signal
    /// shutdown and the normal drop cannot remove a successor's records.
    fn release(&mut self) {
        remove_if_unchanged(&self.port_path, self.port_record.take().as_deref());
        remove_if_unchanged(&self.tls_path, self.tls_record.take().as_deref());
    }

    /// Go's signal shutdown clears both records unconditionally once the
    /// server returned (`ClearRuntimePort` / `ClearRuntimeTLSCert`).
    fn clear_all(&mut self) {
        self.release();
        let _ = fs::remove_file(&self.port_path);
        let _ = fs::remove_file(&self.tls_path);
    }
}

/// Signal-time cleanup for the HTTP transport.
///
/// The listener thread lives for the whole process, so it must hold only a
/// `Weak`: the local `Arc` in `run` stays the sole strong owner and the guard's
/// `Drop` still removes the records on every non-signal return. The lock is
/// intentionally kept until the process exits so the main thread cannot publish
/// a record between this release and `process::exit`.
#[cfg_attr(not(unix), allow(dead_code))]
fn http_signal_cleanup(
    runtime_metadata: &Arc<Mutex<RuntimeMetadataGuard>>,
) -> Arc<dyn Fn() + Send + Sync> {
    let weak = Arc::downgrade(runtime_metadata);
    Arc::new(move || {
        if let Some(runtime_metadata) = weak.upgrade() {
            let mut guard = runtime_metadata
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clear_all();
            // ponytail: leaking the guard keeps the mutex locked until the
            // imminent process::exit; only the signal path calls this.
            std::mem::forget(guard);
        }
    })
}

impl Drop for RuntimeMetadataGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn remove_if_unchanged(path: &Path, expected: Option<&[u8]>) {
    let Some(expected) = expected else {
        return;
    };
    if symvault_sync::safeio::read_bounded(path, 4096)
        .ok()
        .flatten()
        .as_deref()
        == Some(expected)
    {
        let _ = fs::remove_file(path);
    }
}

/// The loopback address a server bound to `address` also listens on (#1740),
/// or `None` when `address` already is IPv4 loopback. Always `127.0.0.1`: the
/// local clients (`device approval-pair`, the OAuth approval) dial it, and an
/// IPv6 bind (`::1` included) leaves the IPv4 loopback port free.
fn loopback_companion_address(address: std::net::IpAddr) -> Option<std::net::IpAddr> {
    match address {
        std::net::IpAddr::V4(v4) if v4.is_loopback() => None,
        _ => Some(std::net::Ipv4Addr::LOCALHOST.into()),
    }
}

fn ensure_enroll_secret(root: &Path) -> Result<Vec<u8>, String> {
    let path = root.join("mcp-server.enroll-secret");
    if let Some(secret) = symvault_sync::safeio::read_bounded(&path, 4096)
        .map_err(|error| format!("read approval ownership secret: {error}"))?
    {
        if secret.len() != 32 {
            return Err("approval ownership secret: invalid secret length".to_owned());
        }
        return Ok(secret);
    }
    let mut secret = vec![0; 32];
    getrandom::fill(&mut secret)
        .map_err(|error| format!("generate approval ownership secret: {error}"))?;
    symvault_sync::safeio::write_atomic(&path, &secret)
        .map_err(|error| format!("write approval ownership secret: {error}"))?;
    Ok(secret)
}

fn effective_tls<'a>(
    config: Option<&'a McpConfig>,
    cert_flag: &'a str,
    key_flag: &'a str,
    ca_flag: &'a str,
) -> (&'a str, &'a str, &'a str, bool) {
    let cert = if cert_flag.is_empty() {
        config.map_or("", |mcp| mcp.tls_cert_file.trim())
    } else {
        cert_flag
    };
    let key = if key_flag.is_empty() {
        config.map_or("", |mcp| mcp.tls_key_file.trim())
    } else {
        key_flag
    };
    let ca = if ca_flag.is_empty() {
        config.map_or("", |mcp| mcp.tls_client_ca_file.trim())
    } else {
        ca_flag
    };
    let mtls = !ca_flag.is_empty() || config.is_some_and(|mcp| mcp.mtls_enabled);
    (cert, key, ca, mtls)
}

fn confirm_insecure_bind(input: impl BufRead, output: &mut impl Write) -> Result<(), String> {
    writeln!(output, "MCP.allow_insecure_bind is enabled. Bearer tokens will travel in cleartext and are vulnerable to loopback sniffing by local processes.")
        .map_err(|error| format!("write insecure bind confirmation: {error}"))?;
    write!(output, "Bind MCP server without TLS? Bearer tokens will travel in cleartext and are vulnerable to loopback sniffing by local processes. [y/N] ")
        .and_then(|()| output.flush())
        .map_err(|error| format!("write insecure bind confirmation: {error}"))?;
    // Bound confirmation input independently of the HTTP request limits.
    let mut reply = String::new();
    let count = input
        .take(256)
        .read_line(&mut reply)
        .map_err(|error| format!("read insecure bind confirmation: {error}"))?;
    if count == 256 && !reply.ends_with('\n') {
        return Err("read insecure bind confirmation: input exceeds 256 bytes".to_owned());
    }
    if count == 0 || !reply.ends_with('\n') {
        return Err("read insecure bind confirmation: EOF".to_owned());
    }
    if !matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err("insecure bind not confirmed; set MCP.allow_insecure_bind=false to use TLS (auto-generated self-signed certificate)".to_owned());
    }
    Ok(())
}

/// Loads the mTLS listener identity in the order and wording of Go's
/// `RunHTTPServerOnListener`: the client CA is read, then parsed, then the
/// server key pair is loaded, and each failure is `http server: <text>`. The
/// key pair failure deliberately carries no cause, as in Go.
fn load_mtls_server_config(
    cert: &str,
    key: &str,
    ca: &str,
) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let ca = ca.trim();
    let ca_path = Path::new(ca);
    let ca_pem = fs::read(ca_path).map_err(|error| {
        // Go's `*fs.PathError`: `open <path>: <errno text>`. (This file is also
        // compiled into a test crate without the `config` module, so the
        // wording of the common causes is spelled out here.)
        let cause = match error.kind() {
            io::ErrorKind::NotFound => "no such file or directory".to_owned(),
            io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
            io::ErrorKind::IsADirectory => "is a directory".to_owned(),
            _ => error.to_string(),
        };
        let verb = if error.kind() == io::ErrorKind::IsADirectory {
            "read"
        } else {
            "open"
        };
        format!(
            "http server: read client CA certificate: {verb} {}: {cause}",
            ca_path.display()
        )
    })?;
    let has_certificate = CertificateDer::pem_slice_iter(&ca_pem).any(|item| item.is_ok());
    if !has_certificate {
        return Err(format!(
            "http server: parse client CA certificate: no valid PEM block found in {ca:?}"
        ));
    }
    symvault_mcp::http::load_tls_server_config(cert, key, None)
        .map_err(|_| "http server: load server TLS key pair failed".to_owned())?;
    symvault_mcp::http::load_tls_server_config(cert, key, Some(ca_path))
        .map_err(|error| format!("http server: configure TLS client authentication: {error}"))
}

fn validate_tls(
    config: Option<&McpConfig>,
    cert: &str,
    key: &str,
    ca: &str,
    mtls: bool,
) -> Result<(), String> {
    let allow_insecure = config.is_some_and(|mcp| mcp.allow_insecure_bind);
    let tls_enabled = !cert.trim().is_empty() && !key.trim().is_empty();
    // Keep the source order from Go's validateTLSSettings so a mixed-invalid
    // configuration reports the same fail-closed reason on both runtimes.
    if mtls && allow_insecure {
        return Err(
            "refusing MCP.allow_insecure_bind=true with MCP.mtls_enabled=true: mTLS requires TLS"
                .to_owned(),
        );
    }
    if mtls && !tls_enabled {
        return Err(
            "refusing MCP.mtls_enabled=true without a server TLS certificate and key".to_owned(),
        );
    }
    if mtls && ca.trim().is_empty() {
        return Err(
            "refusing MCP.mtls_enabled=true without MCP.tls_client_ca_file; client verification must remain enabled"
                .to_owned(),
        );
    }
    if cert.is_empty() != key.is_empty() {
        return Err("MCP HTTP requires both TLS certificate and key".to_owned());
    }
    if !tls_enabled && !allow_insecure {
        return Err(
            "MCP HTTP requires TLS certificate and key unless MCP.allow_insecure_bind=true"
                .to_owned(),
        );
    }
    Ok(())
}

fn oauth_agent(config: &Config) -> &str {
    if config.agents.contains_key("oauth") {
        "oauth"
    } else {
        &config.default_agent
    }
}

fn oauth_consent(
    client_id: &str,
    redirect_uri: &str,
    agent_name: &str,
) -> symvault_mcp::http::OAuthConsentDecision {
    if browser_consent_selected(io::stdin().is_terminal()) {
        return symvault_mcp::http::OAuthConsentDecision::Pending;
    }
    #[cfg(unix)]
    {
        static TTY_CONSENT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let Ok(_input_guard) = TTY_CONSENT_LOCK.get_or_init(|| Mutex::new(())).try_lock() else {
            return symvault_mcp::http::OAuthConsentDecision::Denied;
        };
        // The prompt only announces the browser flow: no answer here can
        // authorize a grant (design §5.12.4).
        let _ = write!(
            io::stderr(),
            "OAuth client {client_id:?} requests full tool access for agent {agent_name:?} at {redirect_uri}. Approval needs the Symaira Vault approval prompt; press enter to open the consent page, or answer n to deny. "
        );
        let _ = io::stderr().flush();
        let timeout = Duration::from_secs(60);
        read_tty_approval(timeout)
    }
    #[cfg(not(unix))]
    {
        let _ = (client_id, redirect_uri, agent_name);
        symvault_mcp::http::OAuthConsentDecision::Pending
    }
}

fn browser_consent_selected(stdin_is_terminal: bool) -> bool {
    !cfg!(unix) || !stdin_is_terminal
}

#[cfg(unix)]
fn read_tty_approval(timeout: Duration) -> symvault_mcp::http::OAuthConsentDecision {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    match wait_for_fd_readable(&reader, timeout) {
        // Readable: the answer decides, and a failed read is not an answer.
        Some(true) => read_tty_answer(&mut reader),
        // A failed poll ends the flow.
        Some(false) => {
            let _ = rustix::termios::tcflush(&reader, rustix::termios::QueueSelector::IFlush);
            symvault_mcp::http::OAuthConsentDecision::Denied
        }
        // A timed-out read maps to Deny (design §5.12.4).
        None => symvault_mcp::http::OAuthConsentDecision::Denied,
    }
}

/// One answer from the terminal (design §5.12.4; review S19-M5).
///
/// Split from the polling so the three outcomes are testable without a TTY:
///
/// * a successful read is `Pending` whatever it said — `y` included, because the
///   TTY cannot approve a grant;
/// * end of file is a *failed* read: the terminal went away mid-question, so the
///   flow is `Denied` rather than left waiting;
/// * an I/O error is `Denied` for the same reason.
#[cfg(unix)]
fn read_tty_answer(reader: &mut impl BufRead) -> symvault_mcp::http::OAuthConsentDecision {
    let mut answer = String::new();
    match reader.read_line(&mut answer) {
        Ok(0) | Err(_) => symvault_mcp::http::OAuthConsentDecision::Denied,
        Ok(_) => symvault_mcp::http::OAuthConsentDecision::Pending,
    }
}

#[cfg(unix)]
fn wait_for_fd_readable(fd: &impl std::os::fd::AsFd, timeout: Duration) -> Option<bool> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: timeout.as_secs().try_into().unwrap_or(i64::MAX),
        tv_nsec: timeout.subsec_nanos().into(),
    };
    poll(&mut fds, Some(&timeout)).ok().map(|ready| ready > 0)
}

fn identity_from_secret(secret: &SecretBytes) -> Result<Identity, String> {
    let value = std::str::from_utf8(secret.as_bytes())
        .map_err(|_| "unlocked vault identity is not valid UTF-8".to_owned())?;
    symvault_crypto::parse_identity(value)
        .map_err(|error| format!("restore unlocked vault identity: {error}"))
}

/// How one handler of this server obtains its runtime identity (issue #1649).
///
/// A plain, pre-migration or agent vault hands every handler the identity this
/// process unlocked, unchanged. A hardened main vault hands none: the runtime
/// asks the helper once per tool call and keeps nothing between calls.
enum HandlerIdentity {
    /// The process identity, re-parsed for each handler (HTTP builds one per
    /// request and agent, as before).
    Held(SecretBytes),
    /// No identity in the server: ask the helper per tool call.
    PerCall(Arc<dyn symvault_mcp::IdentitySource>),
}

impl HandlerIdentity {
    fn new(identity: VaultIdentity) -> Self {
        match identity {
            VaultIdentity::Held(identity) => {
                Self::Held(symvault_crypto::identity_string(&identity))
            }
            VaultIdentity::PerCall(source) => Self::PerCall(source),
        }
    }

    fn next(&self) -> Result<VaultIdentity, String> {
        match self {
            Self::Held(text) => Ok(VaultIdentity::Held(identity_from_secret(text)?)),
            Self::PerCall(source) => Ok(VaultIdentity::PerCall(Arc::clone(source))),
        }
    }
}

/// Decision A: the production MCP handler preflights every request on the
/// vault it was opened for. Failures are stable value-free reason strings.
struct HkRequestPreflight {
    root: PathBuf,
}

impl symvault_mcp::RequestPreflight for HkRequestPreflight {
    fn check(&self, operation: &str) -> Result<(), String> {
        symvault_hk::product_preflight(&self.root, &format!("mcp:{operation}"))
            .map(|_| ())
            .map_err(|error| error.reason().to_owned())
    }
}

#[allow(clippy::too_many_arguments)]
fn build_handler(
    root: &Path,
    agent_name: &str,
    profile: &AgentProfile,
    identity: VaultIdentity,
    keyring: &dyn Keyring,
    transport: &str,
    auth_method: &str,
    runtime_status: &(bool, String, bool, String),
    approval_queue: Option<Arc<symvault_mcp::approval::ApprovalQueue>>,
    clipboard_auto_clear_seconds: i64,
    clipboard: Arc<dyn Clipboard>,
) -> Result<ProtocolHandler, String> {
    let audit = symvault_store::audit::open_with_keyring(
        agent_name,
        root,
        keyring,
        symvault_store::audit::RotationConfig::default(),
    )
    .map_err(|error| format!("open audit logger: {error}"))?;
    let audit: SharedAuditLogger = Arc::new(Mutex::new(audit));
    let policy = load_policy_engine(root)?;
    let mut settings = runtime_config(root, profile, agent_name, transport);
    // The grant-signing key is a keyring item; it needs no vault identity, so a
    // hardened main vault (whose runtime holds none, #1649) keeps the same
    // grant behaviour as every other vault.
    let signing_key =
        symvault_store::grant_key::load_or_create_grant_signing_key(root, keyring, identity.held())
            .map_err(|error| format!("load grant signing key: {error}"))?;
    settings.transport = transport.to_owned();
    settings.auth_method = auth_method.to_owned();
    settings.touch_id_available = runtime_status.0;
    settings.cache_backend.clone_from(&runtime_status.1);
    settings.cache_persistent = runtime_status.2;
    settings.cache_message.clone_from(&runtime_status.3);
    let command_executor = Arc::new(McpCommandExecutor::new());
    let runtime =
        StoreReadOnlyRuntime::open_with_identity(root, identity, settings, policy, Some(audit))
            .map_err(|error| format!("create MCP runtime: {error}"))?
            .with_grant_signing_key(signing_key)
            .with_command_executor(command_executor)
            .with_clipboard_auto_clear_seconds(clipboard_auto_clear_seconds);
    let config_path = root.join("config.yaml");
    // Transport only (base URL, rate limit): the Perplexity API key is parsed
    // from the approved `config.yaml` bytes on every call, never cached here
    // (review S7-int4 I2).
    let mut runtime = runtime
        .with_clipboard(clipboard)
        .with_can_manage_config(profile.can_manage_config)
        .with_payment_enforcer(symvault_mcp::payment::load_enforcer(
            &config_path,
            agent_name,
            &root.to_string_lossy(),
        ))
        .with_perplexity_config(symvault_mcp::perplexity::load_perplexity_config(
            &config_path,
        ));
    if let Some(autotype) = autotype_backend() {
        runtime = runtime.with_autotype(autotype);
    }
    if let Some(seams) = AUTH_GUARD.get() {
        runtime = runtime
            .with_touch_id(seams.touch_id.clone())
            .with_auth_method_backend(seams.backend.clone());
    }
    if let Some(queue) = approval_queue {
        runtime = runtime.with_approval_queue(queue);
    }
    let mut handler =
        ProtocolHandler::with_tool_call_runtime("symaira", "1.0.0", Arc::new(runtime));
    handler.set_request_preflight(Arc::new(HkRequestPreflight {
        root: root.to_path_buf(),
    }));
    handler.set_tool_list_config(tool_list_config(profile, secure_input_capable(transport)));
    Ok(handler)
}

#[cfg(test)]
#[doc(hidden)]
#[allow(dead_code, clippy::too_many_arguments)]
pub fn build_handler_for_contract_test(
    root: &Path,
    agent_name: &str,
    profile: &AgentProfile,
    identity: Identity,
    keyring: &dyn Keyring,
    transport: &str,
    auth_method: &str,
    runtime_status: &(bool, String, bool, String),
) -> Result<ProtocolHandler, String> {
    build_handler(
        root,
        agent_name,
        profile,
        VaultIdentity::Held(identity),
        keyring,
        transport,
        auth_method,
        runtime_status,
        None,
        30,
        clipboard_backend(),
    )
}

/// Go's `autotype.DefaultAutotype()`: macOS, Linux and Windows type natively.
fn autotype_backend() -> Option<Arc<dyn symvault_core::platform::Autotype>> {
    Some(symvault_platform::native_autotype())
}

/// Go's `clipboard.DefaultClipboard()`: `pbcopy` on macOS and the atotto
/// command selection on Linux (`wl-copy`/`xclip`/`xsel`/Termux/`clip.exe`);
/// unavailable elsewhere.
fn clipboard_backend() -> Arc<dyn Clipboard> {
    symvault_platform::native_command_clipboard()
}

/// Go's `secureui.Detect()` for the tools gated on a prompt (`secure_input`,
/// `request_credential`): the `SYMVAULT_SECUREUI=none` override disables the
/// backend even with a controlling terminal. Rust has no GUI backend, so only
/// a stdio session with a terminal is capable.
fn secure_input_capable(transport: &str) -> bool {
    transport == "stdio"
        && std::env::var("SYMVAULT_SECUREUI").as_deref() != Ok("none")
        && is_tty_present()
}

fn runtime_config(
    root: &Path,
    profile: &AgentProfile,
    agent_name: &str,
    transport: &str,
) -> ReadOnlyRuntimeConfig {
    let mut available_tools = read_only_tool_names();
    // Keep direct calls subject to the same actionable capability check as
    // Go; tools/list separately hides the tool when the profile lacks access.
    available_tools.push("execute_api_request".into());
    // Go registers these without an availability predicate or capability
    // gate; tier, allowed_tools and approval remain per-call checks.
    available_tools.extend(
        ["prepare_payment", "perplexity_search", "perplexity_ask"]
            .into_iter()
            .map(str::to_owned),
    );
    if profile.can_run_commands {
        // This CLI always installs McpCommandExecutor in build_handler. Keep
        // the secret-aware command tool opt-in to the profile capability and
        // let the normal allowed_tools filter below further restrict it.
        available_tools.push("execute_with_secret".into());
    }
    let secure_input_available = secure_input_capable(transport);
    let mut unavailable_tools = Vec::new();
    if !profile.can_run_commands {
        unavailable_tools.push(unavailable_tool(
            "execute_api_request",
            "not_available",
            "tool \"execute_api_request\" is not available in the current environment",
        ));
    }
    if secure_input_available {
        available_tools.push("secure_input".into());
        available_tools.push("request_credential".into());
    } else {
        for name in ["secure_input", "request_credential"] {
            unavailable_tools.push(unavailable_tool(
                name,
                "not_available",
                format!(
                    "tool \"{name}\" is not available in the current environment (requires TTY or GUI dialog). Alternatives: set_entry_field"
                ),
            ));
        }
    }
    if !profile.allowed_tools.is_empty() {
        available_tools.retain(|name| profile.allowed_tools.iter().any(|allowed| allowed == name));
        unavailable_tools.retain(|tool| {
            profile
                .allowed_tools
                .iter()
                .any(|allowed| allowed == &tool.name)
        });
    }
    let expose_value_tools = profile.expose_value_tools;
    if !(profile.can_read_values || profile.can_use_clipboard || profile.can_use_autotype) {
        unavailable_tools.push(unavailable_tool(
            "generate_totp",
            "not_available",
            "tool \"generate_totp\" is not available in the current environment",
        ));
    }
    if !expose_value_tools {
        unavailable_tools.push(unavailable_tool(
            "get_entry_value",
            "blocked_by_agent",
            "Tool \"get_entry_value\" requires tier \"standard\"",
        ));
    }
    ReadOnlyRuntimeConfig {
        server_name: "Symaira Vault MCP".into(),
        server_version: "1.0.0".into(),
        transport: "stdio".into(),
        agent_name: agent_name.into(),
        tier: profile.tier.clone().unwrap_or_default(),
        allowed_paths: profile.allowed_paths.clone(),
        approval_mode: profile.approval_mode.clone().unwrap_or_default(),
        approval_timeout: profile.approval_timeout,
        can_write: profile.can_write,
        can_read_values: profile.can_read_values,
        require_approval: profile.require_approval,
        prompt_injection_mode: profile.prompt_injection_mode.clone(),
        auto_unseal: profile.auto_unseal,
        expose_payment_values: profile.expose_payment_values,
        can_run_commands: profile.can_run_commands,
        allowed_executables: profile.allowed_executables.clone(),
        can_use_clipboard: profile.can_use_clipboard,
        can_use_autotype: profile.can_use_autotype,
        redact_fields: (!profile.redact_fields.is_empty()).then(|| profile.redact_fields.clone()),
        max_reads_per_hour: profile.max_reads_per_hour,
        max_reads_per_day: profile.max_reads_per_day,
        max_secrets_in_session: profile.max_secrets_in_session,
        available_tools,
        unavailable_tools,
        tool_list_config: Some(tool_list_config(profile, secure_input_available)),
        vault_dir: root.to_string_lossy().into_owned(),
        vault_unlocked: true,
        ..ReadOnlyRuntimeConfig::default()
    }
}

fn tool_list_config(profile: &AgentProfile, secure_input_available: bool) -> ToolListConfig {
    let allowed = |tool: &str| {
        profile.allowed_tools.is_empty()
            || profile.allowed_tools.iter().any(|allowed| allowed == tool)
    };
    let execute_api_available = profile.can_run_commands
        && (profile.allowed_tools.is_empty()
            || profile
                .allowed_tools
                .iter()
                .any(|allowed| allowed == "execute_api_request"));
    ToolListConfig {
        tier: profile.tier.clone(),
        expose_value_tools: Some(profile.expose_value_tools),
        execute_api_available,
        secure_input_available: secure_input_available && allowed("secure_input"),
        request_credential_available: secure_input_available && allowed("request_credential"),
        generate_totp_available: profile.can_read_values
            || profile.can_use_clipboard
            || profile.can_use_autotype,
        allowed_tools: profile.allowed_tools.clone(),
    }
}

fn load_policy_engine(root: &Path) -> Result<Option<Engine>, String> {
    let directory = root.join("policies");
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("read policy directory: {error}")),
    };
    let mut paths = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<PathBuf>, _>>()
        .map_err(|error| format!("read policy directory entry: {error}"))?;
    paths.sort();
    let mut policies = Vec::new();
    for path in paths {
        let extension = path.extension().and_then(|value| value.to_str());
        if !matches!(extension, Some("yaml" | "yml")) {
            continue;
        }
        let bytes = fs::read(&path).map_err(|error| format!("read policy file: {error}"))?;
        let policy: Policy = serde_yaml_ng::from_slice(&bytes)
            .map_err(|error| format!("parse policy file: {error}"))?;
        policy
            .validate()
            .map_err(|error| format!("validate policy file: {error}"))?;
        policies.push(policy);
    }
    if policies.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Engine::new(&policies)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // #1740: the companion must be where the local clients dial, 127.0.0.1,
    // for IPv4 and IPv6 binds alike; an IPv4 loopback bind needs none.
    #[test]
    fn a_server_bound_off_loopback_also_listens_on_ipv4_loopback() {
        let v4_loopback: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        for bind in [
            "100.77.81.15",
            "192.168.178.20",
            "fd7a:115c:a1e0::1",
            "fe80::1",
            "::1",
        ] {
            assert_eq!(
                loopback_companion_address(bind.parse().unwrap()),
                Some(v4_loopback),
                "{bind}"
            );
        }
        for bind in ["127.0.0.1", "127.0.0.2"] {
            assert_eq!(
                loopback_companion_address(bind.parse().unwrap()),
                None,
                "{bind}"
            );
        }
    }

    #[test]
    fn http_cold_handler_recovers_pending_journal_without_entry_decryption() {
        use std::io::Read;
        use std::net::TcpStream;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use symvault_mcp::http::{
            HttpServerOptions, HttpShutdown, LocalApprovalApi, OAuthConsentDecision,
        };
        use symvault_store::{Entry, Store, sha256_hex, test_hooks::take_entry_read_counts};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join("entries")).unwrap();
        fs::write(
            root.join("config.yaml"),
            "vault:\n  pseudonymize_paths: true\n",
        )
        .unwrap();
        fs::write(root.join("identity.age"), b"fixture presence").unwrap();
        symvault_store::data_safety::test_support_pre_marked(&root);
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(&root, &identity).unwrap();
        store
            .write_new_entry("account", &Entry::default(), &identity)
            .unwrap();
        let target = store.configured_entry_path("account", &identity).unwrap();
        let journal = root.join(".reencrypt.journal");
        fs::write(
            &journal,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{"path": target, "digest": sha256_hex(&fs::read(&target).unwrap())}]
            }))
            .unwrap(),
        )
        .unwrap();
        let registry = root.join("mcp-tokens.json");
        let token_record = |id: &str, allowed_tools: [&str; 1]| {
            serde_json::json!({
                "id": id, "hash": sha256_hex(id.as_bytes()), "prefix": "test",
                "allowed_tools": allowed_tools, "agent_name": "default",
                "created_at": "2026-01-01T00:00:00Z"
            })
        };
        fs::write(
            &registry,
            serde_json::to_vec(&serde_json::json!({
                "version": 2, "tokens": {
                    "denied": token_record("denied", ["list_entries"]),
                    "allowed": token_record("allowed", ["*"])
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = HttpShutdown::default();
        let server_shutdown = shutdown.clone();
        let builds = AtomicUsize::new(0);
        let decrypts = AtomicUsize::new(0);
        let keyring = symvault_core::session::MemoryKeyring::new();
        let identity_text = symvault_crypto::identity_string(&identity);
        let profile = AgentProfile {
            tier: Some("standard".into()),
            can_read_values: true,
            expose_value_tools: true,
            allowed_paths: vec!["account".into()],
            ..AgentProfile::default()
        };
        std::thread::scope(|scope| {
            let factory = |agent: &str| {
                let _ = take_entry_read_counts();
                let handler = build_handler_for_contract_test(
                    &root,
                    agent,
                    &profile,
                    identity_from_secret(&identity_text).unwrap(),
                    &keyring,
                    "http",
                    "passphrase",
                    &(false, "memory".into(), false, String::new()),
                );
                decrypts.store(take_entry_read_counts().1, Ordering::SeqCst);
                builds.fetch_add(1, Ordering::SeqCst);
                handler
            };
            let server = scope.spawn(move || {
                symvault_mcp::http::serve_with_oauth_and_approval_options_until(
                    listener,
                    registry,
                    factory,
                    "default",
                    |_, _| OAuthConsentDecision::Denied,
                    None,
                    LocalApprovalApi::new(Arc::default(), b"test-only".to_vec()),
                    HttpServerOptions::default(),
                    Some(server_shutdown),
                )
            });
            let request = |token: &str, body: &str| -> io::Result<String> {
                let mut stream = TcpStream::connect(address)?;
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                write!(
                    stream,
                    "POST /mcp HTTP/1.1\r\nHost: {address}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {token}\r\nX-Symaira-Agent: default\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
                let mut response = String::new();
                stream.read_to_string(&mut response)?;
                Ok(response)
            };
            let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cold-recovery-test","version":"1"}}}"#;
            let search = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"query":"account"}}}"#;
            let denied_init = request("denied", initialize);
            let denied = request("denied", search);
            let allowed_init = request("allowed", initialize);
            let allowed = request("allowed", search);
            shutdown.cancel().unwrap();
            server.join().unwrap().unwrap();
            for initialized in [denied_init, allowed_init] {
                let initialized = initialized.unwrap();
                assert!(initialized.contains("serverInfo"), "{initialized}");
            }
            let denied = denied.unwrap();
            assert!(denied.contains("token_scope"), "{denied}");
            assert_eq!(builds.load(Ordering::SeqCst), 1);
            assert_eq!(decrypts.load(Ordering::SeqCst), 0, "cold handler recovery");
            let allowed = allowed.unwrap();
            assert!(allowed.contains("search_discovery_failed"), "{allowed}");
            assert!(allowed.contains("symvault verify --rebuild"), "{allowed}");
            assert!(!journal.exists());
            assert!(!root.join("manifest.age").exists());
        });
    }

    /// Review S19-M5: the TTY answer maps a failed read to `Denied`, so a
    /// vanished terminal cannot leave a flow waiting for an answer that will
    /// never come; `y` still only opens the consent page.
    #[cfg(unix)]
    #[test]
    fn a_failed_tty_read_denies_and_a_yes_only_opens_the_page() {
        use symvault_mcp::http::OAuthConsentDecision;

        struct Failing;
        impl std::io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the terminal went away"))
            }
        }

        let cases: [(&str, Box<dyn BufRead>, OAuthConsentDecision); 4] = [
            (
                "y",
                Box::new(std::io::Cursor::new(b"y\n".to_vec())),
                OAuthConsentDecision::Pending,
            ),
            (
                "newline only",
                Box::new(std::io::Cursor::new(b"\n".to_vec())),
                OAuthConsentDecision::Pending,
            ),
            (
                "end of file",
                Box::new(std::io::Cursor::new(Vec::new())),
                OAuthConsentDecision::Denied,
            ),
            (
                "read error",
                Box::new(std::io::BufReader::new(Failing)),
                OAuthConsentDecision::Denied,
            ),
        ];
        for (label, mut reader, expected) in cases {
            assert_eq!(
                read_tty_answer(&mut reader),
                expected,
                "{label}: a failed read is Denied, an answer is only Pending"
            );
        }
    }

    #[test]
    fn configured_tls_and_cli_overrides_keep_mtls_requirement() {
        let configured = McpConfig {
            tls_cert_file: "configured-cert.pem".into(),
            tls_key_file: "configured-key.pem".into(),
            tls_client_ca_file: "configured-ca.pem".into(),
            mtls_enabled: true,
            ..McpConfig::default()
        };
        assert_eq!(
            effective_tls(Some(&configured), "", "", ""),
            (
                "configured-cert.pem",
                "configured-key.pem",
                "configured-ca.pem",
                true
            )
        );
        assert_eq!(
            effective_tls(Some(&configured), "cli-cert.pem", "", "cli-ca.pem"),
            ("cli-cert.pem", "configured-key.pem", "cli-ca.pem", true)
        );
        assert_eq!(
            effective_tls(None, "cli-cert.pem", "cli-key.pem", "cli-ca.pem"),
            ("cli-cert.pem", "cli-key.pem", "cli-ca.pem", true)
        );
    }

    #[test]
    fn plaintext_requires_explicit_insecure_opt_in() {
        assert!(validate_tls(None, "", "", "", false).is_err());
        let mut config = McpConfig::default();
        assert!(validate_tls(Some(&config), "", "", "", false).is_err());
        config.allow_insecure_bind = true;
        assert!(validate_tls(Some(&config), "", "", "", false).is_ok());
        assert!(validate_tls(Some(&config), "", "", "ca.pem", true).is_err());
    }

    #[test]
    fn mtls_validation_matches_go_order_and_fails_closed() {
        let error = validate_tls(None, "", "", "", true).unwrap_err();
        assert!(error.contains("without a server TLS certificate and key"));

        let insecure = McpConfig {
            allow_insecure_bind: true,
            ..McpConfig::default()
        };
        let error = validate_tls(Some(&insecure), "", "", "", true).unwrap_err();
        assert!(error.contains("mTLS requires TLS"));

        let error = validate_tls(None, "cert.pem", "key.pem", " \t", true).unwrap_err();
        assert!(error.contains("client verification must remain enabled"));
        assert!(validate_tls(None, "cert.pem", "key.pem", "ca.pem", true).is_ok());
    }

    #[test]
    fn oauth_keeps_a_configured_dedicated_agent() {
        let mut config = Config::default();
        assert_eq!(oauth_agent(&config), config.default_agent);
        config
            .agents
            .insert("oauth".into(), AgentProfile::default());
        assert_eq!(oauth_agent(&config), "oauth");
    }

    #[test]
    fn runtime_config_keeps_profile_scope_and_explicit_tool_registry() {
        let profile = AgentProfile {
            tier: Some("standard".into()),
            allowed_paths: vec!["work/*".into()],
            allowed_tools: vec!["health".into()],
            allowed_executables: vec!["git".into()],
            approval_timeout: std::time::Duration::from_secs(91),
            can_read_values: true,
            auto_unseal: true,
            expose_payment_values: true,
            ..AgentProfile::default()
        };
        let config = runtime_config(Path::new("/fixture"), &profile, "agent", "http");
        assert_eq!(config.allowed_paths, ["work/*"]);
        assert_eq!(config.available_tools, ["health"]);
        assert_eq!(config.allowed_executables, ["git"]);
        assert_eq!(config.approval_timeout, std::time::Duration::from_secs(91));
        assert_eq!(config.tier, "standard");
        assert!(config.can_read_values);
        assert!(config.auto_unseal);
        assert!(config.expose_payment_values);
        assert_eq!(config.vault_dir, "/fixture");
    }

    #[test]
    fn runtime_config_preserves_clipboard_dispatch_capability_and_allowlist() {
        let capability_denied_but_named = AgentProfile {
            allowed_tools: vec!["copy_to_clipboard".into()],
            can_use_clipboard: false,
            ..AgentProfile::default()
        };
        let denied = runtime_config(
            Path::new("/fixture"),
            &capability_denied_but_named,
            "agent",
            "stdio",
        );
        assert_eq!(denied.available_tools, ["copy_to_clipboard"]);
        assert!(!denied.can_use_clipboard);

        let explicitly_excluded = AgentProfile {
            allowed_tools: vec!["health".into()],
            can_use_clipboard: true,
            ..AgentProfile::default()
        };
        let excluded = runtime_config(
            Path::new("/fixture"),
            &explicitly_excluded,
            "agent",
            "stdio",
        );
        assert_eq!(excluded.available_tools, ["health"]);
        assert!(excluded.can_use_clipboard);
    }

    #[test]
    fn runtime_config_exposes_secret_command_only_with_capability_and_allowlist() {
        let capable_but_excluded = AgentProfile {
            can_run_commands: true,
            allowed_tools: vec!["health".into()],
            ..AgentProfile::default()
        };
        assert_eq!(
            runtime_config(
                Path::new("/fixture"),
                &capable_but_excluded,
                "agent",
                "http"
            )
            .available_tools,
            ["health"],
            "explicit allowlist must exclude execute_with_secret"
        );

        let capable_and_allowed = AgentProfile {
            can_run_commands: true,
            allowed_tools: vec!["execute_with_secret".into()],
            ..AgentProfile::default()
        };
        assert_eq!(
            runtime_config(Path::new("/fixture"), &capable_and_allowed, "agent", "http")
                .available_tools,
            ["execute_with_secret"]
        );

        let no_command_capability = AgentProfile {
            allowed_tools: vec!["execute_with_secret".into()],
            ..AgentProfile::default()
        };
        assert!(
            runtime_config(
                Path::new("/fixture"),
                &no_command_capability,
                "agent",
                "http"
            )
            .available_tools
            .is_empty()
        );
    }

    #[test]
    fn api_request_tool_requires_command_capability_and_profile_allowlist() {
        let capable_and_allowed = AgentProfile {
            can_run_commands: true,
            allowed_tools: vec!["execute_api_request".into()],
            ..AgentProfile::default()
        };
        assert_eq!(
            runtime_config(Path::new("/fixture"), &capable_and_allowed, "agent", "http")
                .available_tools,
            ["execute_api_request"]
        );
        assert!(tool_list_config(&capable_and_allowed, false).execute_api_available);

        let explicitly_excluded = AgentProfile {
            can_run_commands: true,
            allowed_tools: vec!["health".into()],
            ..AgentProfile::default()
        };
        assert!(
            !runtime_config(Path::new("/fixture"), &explicitly_excluded, "agent", "http")
                .available_tools
                .contains(&"execute_api_request".into())
        );
        assert!(!tool_list_config(&explicitly_excluded, false).execute_api_available);

        let no_run_capability = AgentProfile {
            allowed_tools: vec!["execute_api_request".into()],
            ..AgentProfile::default()
        };
        assert!(
            runtime_config(Path::new("/fixture"), &no_run_capability, "agent", "http")
                .available_tools
                .contains(&"execute_api_request".into()),
            "runtime keeps the dispatch route installed so direct calls reach the capability denial"
        );
        assert!(!tool_list_config(&no_run_capability, false).execute_api_available);
    }

    #[test]
    fn released_runtime_metadata_is_removed_once_and_never_a_successors() {
        let root = tempfile::tempdir().unwrap();
        let port = root.path().join(".runtime-port");
        let metadata = |bind_port| RuntimeMetadata {
            bind: "127.0.0.1".into(),
            port: bind_port,
            certificate: String::new(),
            client_ca: String::new(),
            client_auth_required: false,
            approval_client_certificate: String::new(),
            approval_client_key: String::new(),
            server_working_dir: root.path().to_path_buf(),
        };
        let mut first = RuntimeMetadataGuard::new(root.path());
        first.publish(metadata(9001)).unwrap();
        first.release();
        assert!(!port.exists());
        // A successor publishes after the signal-time release; the late Drop of
        // the first guard must not remove the successor's record.
        let mut second = RuntimeMetadataGuard::new(root.path());
        second.publish(metadata(9002)).unwrap();
        first.release();
        drop(first);
        assert!(
            port.is_file(),
            "release is idempotent and ownership-checked"
        );
        drop(second);
        assert!(!port.exists());
    }

    #[test]
    fn signal_cleanup_does_not_keep_the_guard_alive() {
        let root = tempfile::tempdir().unwrap();
        let port = root.path().join(".runtime-port");
        let guard = Arc::new(Mutex::new(RuntimeMetadataGuard::new(root.path())));
        guard
            .lock()
            .unwrap()
            .publish(RuntimeMetadata {
                bind: "127.0.0.1".into(),
                port: 9003,
                certificate: String::new(),
                client_ca: String::new(),
                client_auth_required: false,
                approval_client_certificate: String::new(),
                approval_client_key: String::new(),
                server_working_dir: root.path().to_path_buf(),
            })
            .unwrap();
        let cleanup = http_signal_cleanup(&guard);
        assert!(port.is_file());
        // A non-signal exit drops the only strong owner; Drop must remove the
        // record even though the process-lifetime cleanup closure still exists.
        drop(guard);
        assert!(
            !port.exists(),
            "Drop must still run with the listener installed"
        );
        cleanup();
    }

    #[test]
    fn runtime_metadata_is_private_and_only_its_own_records_are_removed() {
        let root = tempfile::tempdir().unwrap();
        let port = root.path().join(".runtime-port");
        let tls = root.path().join(".runtime-tls-cert");
        let server_cwd = root.path().join("server-cwd");
        fs::create_dir(&server_cwd).unwrap();
        fs::write(
            root.path().join("config.yaml"),
            "mcp:\n  approval_tls_cert_file: certs/approval-client.pem\n  approval_tls_key_file: certs/approval-client.key\n",
        )
        .unwrap();
        let (approval_cert, approval_key) =
            configured_approval_tls_identity(root.path(), true).unwrap();
        {
            let mut metadata = RuntimeMetadataGuard::new(root.path());
            metadata
                .publish(RuntimeMetadata {
                    bind: "127.0.0.1".into(),
                    port: 9443,
                    certificate: "certs/server.pem".into(),
                    client_ca: "certs/ca.pem".into(),
                    client_auth_required: true,
                    approval_client_certificate: approval_cert.clone(),
                    approval_client_key: approval_key.clone(),
                    server_working_dir: server_cwd.clone(),
                })
                .unwrap();
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(&port).unwrap()).unwrap();
            assert_eq!(record["port"], 9443);
            assert_eq!(record["bind"], "127.0.0.1");
            assert!(tls.is_file());
            let tls_record: serde_json::Value =
                serde_json::from_slice(&fs::read(&tls).unwrap()).unwrap();
            for (field, relative) in [
                ("certificate", "certs/server.pem"),
                ("client_ca_file", "certs/ca.pem"),
                ("client_certificate", "certs/approval-client.pem"),
                ("client_key", "certs/approval-client.key"),
            ] {
                assert_eq!(
                    tls_record[field],
                    server_cwd.join(relative).to_string_lossy().as_ref()
                );
                assert!(Path::new(tls_record[field].as_str().unwrap()).is_absolute());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&port).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                assert_eq!(
                    fs::metadata(&tls).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        assert!(!port.exists());
        assert!(!tls.exists());

        fs::write(&tls, b"stale tls metadata").unwrap();
        let mut metadata = RuntimeMetadataGuard::new(root.path());
        metadata
            .publish(RuntimeMetadata {
                bind: "127.0.0.1".into(),
                port: 9445,
                certificate: String::new(),
                client_ca: String::new(),
                client_auth_required: false,
                approval_client_certificate: String::new(),
                approval_client_key: String::new(),
                server_working_dir: server_cwd.clone(),
            })
            .unwrap();
        assert!(!tls.exists());
        drop(metadata);
        assert!(!port.exists());

        let mut metadata = RuntimeMetadataGuard::new(root.path());
        metadata
            .publish(RuntimeMetadata {
                bind: "127.0.0.1".into(),
                port: 9444,
                certificate: "/tmp/server.pem".into(),
                client_ca: String::new(),
                client_auth_required: false,
                approval_client_certificate: String::new(),
                approval_client_key: String::new(),
                server_working_dir: server_cwd,
            })
            .unwrap();
        fs::write(&port, b"owned by another server").unwrap();
        drop(metadata);
        assert_eq!(fs::read(&port).unwrap(), b"owned by another server");
        assert!(!tls.exists());
    }

    #[test]
    fn existing_enroll_secret_must_match_cli_proof_size() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("mcp-server.enroll-secret");
        fs::write(&path, [0xA5; 31]).unwrap();
        assert_eq!(
            ensure_enroll_secret(root.path()).unwrap_err(),
            "approval ownership secret: invalid secret length"
        );
        fs::write(&path, [0xA5; 32]).unwrap();
        assert_eq!(ensure_enroll_secret(root.path()).unwrap().len(), 32);
    }

    #[test]
    fn totp_registry_tracks_profile_capabilities() {
        for (read, clipboard, autotype) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let profile = AgentProfile {
                can_read_values: read,
                can_use_clipboard: clipboard,
                can_use_autotype: autotype,
                ..AgentProfile::default()
            };
            assert_eq!(
                tool_list_config(&profile, false).generate_totp_available,
                read || clipboard || autotype
            );
        }
    }

    #[test]
    fn malformed_policy_is_not_silently_treated_as_unconfigured() {
        let root = std::env::temp_dir().join(format!("symvault-mcp-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("policies")).expect("policy directory");
        fs::write(root.join("policies/bad.yaml"), b"rules: [").expect("policy file");
        let error = load_policy_engine(&root).expect_err("malformed policy must fail");
        let _ = fs::remove_dir_all(&root);
        assert!(error.contains("parse policy file"));
    }

    #[cfg(unix)]
    #[test]
    fn consent_timeout_leaves_stdin_available_for_the_next_prompt() {
        let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            wait_for_fd_readable(&reader, Duration::from_millis(1)),
            Some(false)
        );
        writer.write_all(b"y\n").unwrap();
        assert_eq!(
            // Setup bound, not the behavior under test: generous so load and coverage
            // instrumentation cannot win the race (#1564-#1567).
            wait_for_fd_readable(&reader, Duration::from_secs(30)),
            Some(true)
        );
    }

    #[test]
    fn consent_selector_uses_browser_without_tty_and_on_non_unix() {
        assert!(browser_consent_selected(false));
        #[cfg(unix)]
        assert!(!browser_consent_selected(true));
        #[cfg(not(unix))]
        assert!(browser_consent_selected(true));
    }
}
