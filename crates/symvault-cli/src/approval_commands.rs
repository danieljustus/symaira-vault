//! Approval-device pairing client from Go `cmd/device_approval.go`.
//!
//! Pair codes are minted by the already-running Go server over its
//! loopback-only endpoint. The request is pinned to the server certificate
//! recorded by that process and proves access to the vault's enroll secret.

use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    time::Duration,
};

use getifaddrs::{Address, InterfaceFlags};
use hmac::{Hmac, KeyInit, Mac};
use qrcode::{Color as QrColor, EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

const RUNTIME_PORT: &str = ".runtime-port";
const RUNTIME_TLS: &str = ".runtime-tls-cert";
const ENROLL_SECRET: &str = "mcp-server.enroll-secret";
const DEVICE_ENROLL_CODE: &str = "/api/v1/devices/enroll-code";
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Deserialize)]
struct RuntimePort {
    port: u16,
    #[serde(default)]
    bind: String,
}

#[derive(Debug, Deserialize)]
struct RuntimeTls {
    certificate: String,
}

#[derive(Debug, Default, Deserialize)]
struct ConfigTlsFallback {
    mcp: Option<ConfigMcpTlsFallback>,
}

#[derive(Debug, Default, Deserialize)]
struct ConfigMcpTlsFallback {
    #[serde(default)]
    tls_cert_file: String,
    #[serde(default)]
    tls_key_file: String,
}

#[derive(Debug, Deserialize)]
struct EnrollCode {
    code: String,
    expires_at: String,
    fingerprint: String,
}

#[derive(Debug, Serialize)]
struct PairingPayload<'a> {
    host: &'a str,
    port: u16,
    code: &'a str,
    fingerprint: &'a str,
}

/// `--json` report: the same fields as [`PairingPayload`] plus the code's
/// expiry, so a graphical client needs no terminal-width or QR parsing.
#[derive(Debug, Serialize)]
struct PairingReport<'a> {
    host: &'a str,
    port: u16,
    code: &'a str,
    fingerprint: &'a str,
    expires_at: &'a str,
}

pub(crate) fn pair(
    vault: &Path,
    host: Option<&str>,
    start_server: bool,
    quiet: bool,
    json: bool,
) -> Result<(), String> {
    pair_with(
        vault,
        host,
        start_server,
        quiet,
        json,
        crate::value_gate::ManifestApproval::for_files,
        |output| print!("{output}"),
    )
}

fn pair_with(
    vault: &Path,
    host: Option<&str>,
    start_server: bool,
    quiet: bool,
    json: bool,
    make_approval: impl FnOnce(&Path) -> crate::value_gate::ManifestApproval,
    write_output: impl FnOnce(&str),
) -> Result<(), String> {
    // #1739: the one command the iPhone shows has to work on a Mac that never
    // started a server. `--start-server` reuses a reachable server, starts one
    // when the runtime record is missing or stale, and never restarts a server
    // the user already runs.
    let running = serve_start::read_runtime_server(vault)?;
    let (port, bind, started_host) =
        match serve_start::choose_server(running, start_server, serve_start::server_reachable) {
            serve_start::ServerChoice::Running(record) => (record.port, record.bind, None),
            serve_start::ServerChoice::Start => {
                let host = select_host(host, detect_lan_ipv4)?;
                let started = serve_start::start_background_server(vault, &host, quiet)?;
                (started.port, started.bind, Some(host))
            }
            serve_start::ServerChoice::Missing => {
                return Err(
                    "could not find the running server's port — is 'symvault serve' running?"
                        .to_owned(),
                );
            }
        };
    if !bind.is_empty() && is_loopback_bind(&bind) {
        return Err(format!(
            "'symvault serve' is bound to {bind} (loopback-only) — a phone on the LAN cannot reach it. Restart the server with --bind <lan-ip> (wildcard binds such as 0.0.0.0 are refused), then run 'approval-pair' again"
        ));
    }
    let host = match started_host {
        Some(host) => host,
        None => select_host(host, detect_lan_ipv4)?,
    };
    // Review S19-I3: the enrollment code enrols a device session, so minting it
    // is a grant. One `access_grant` approval comes first — binding the host,
    // the port and the pinned server certificate — and only then does this
    // process ask the server for a code. A refusal or an unavailable dialog
    // stops here: no request, no code, no session.
    let certificate = runtime_tls_certificate(vault)?;
    let (approval, call) = crate::grant_commands::approval_pair_grant(
        vault,
        &host,
        port,
        &certificate,
        make_approval,
    )?;
    crate::value_gate::record_manifest_release(vault, &approval, &call)?;
    let minted =
        mint_enroll_code(vault, port).map_err(|error| format!("mint pairing code: {error}"))?;
    if minted.code.is_empty() || minted.fingerprint.is_empty() {
        return Err("decode approval response: missing code or fingerprint".to_owned());
    }
    let payload = PairingPayload {
        host: &host,
        port,
        code: &minted.code,
        fingerprint: &minted.fingerprint,
    };
    let output = if json {
        render_pair_json(&payload, &minted.expires_at)?
    } else {
        render_pair_output(&payload, &minted.expires_at, terminal_width())?
    };
    if !quiet {
        write_output(&output);
    }
    Ok(())
}

#[cfg(test)]
mod wire_tests;

// `--start-server` (issue #1739): reuse, or start, the server a code is minted
// from.
mod serve_start;

fn is_loopback_bind(bind: &str) -> bool {
    let bind = bind.trim();
    bind.eq_ignore_ascii_case("localhost")
        || bind
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn select_pair_host(candidates: Vec<Ipv4Addr>) -> Result<String, String> {
    match candidates.as_slice() {
        [] => Err("could not auto-detect a LAN address; pass --host <ip> explicitly".to_owned()),
        [host] => Ok(host.to_string()),
        _ => {
            let mut message =
                String::from("multiple network addresses found; pass --host to pick one:\n");
            for host in candidates {
                message.push_str(&format!("  {host}\n"));
            }
            Err(message)
        }
    }
}

fn select_host(
    explicit_host: Option<&str>,
    detect: impl FnOnce() -> Result<Vec<Ipv4Addr>, String>,
) -> Result<String, String> {
    if let Some(host) = explicit_host.filter(|host| !host.trim().is_empty()) {
        return Ok(host.trim().to_owned());
    }
    select_pair_host(detect().unwrap_or_default())
}

fn detect_lan_ipv4() -> Result<Vec<Ipv4Addr>, String> {
    let interfaces = getifaddrs::InterfaceFilter::new()
        .v4()
        .get()
        .map_err(|error| error.to_string())?;
    let mut addresses = Vec::new();
    for interface in interfaces {
        if let Address::V4(address) = interface.address {
            let ip = address.address;
            if is_lan_ipv4(interface.flags, ip) {
                addresses.push(ip);
            }
        }
    }
    Ok(addresses)
}

/// `100.64.0.0/10` is RFC 6598 carrier-grade NAT space. Overlay networks such
/// as Tailscale, WireGuard and ZeroTier hand out addresses there: a phone on
/// the same Wi-Fi cannot reach them, so auto-detection must not advertise one
/// in a pairing payload. The address stays a valid explicit `--host`/`--bind`
/// target — that is how an off-LAN phone pairs (see `docs/approval-devices.md`).
fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn is_lan_ipv4(flags: InterfaceFlags, ip: Ipv4Addr) -> bool {
    flags.contains(InterfaceFlags::UP)
        && !flags.contains(InterfaceFlags::LOOPBACK)
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !is_cgnat_ipv4(ip)
}

/// The loopback client that asks the local server for an enroll code: it trusts
/// only the server's own certificate and never follows redirects or proxies.
fn pinned_enroll_client(
    pinned_certificate: reqwest::Certificate,
) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only([pinned_certificate])
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| format!("create approval HTTP client: {error:#}"))
}

fn mint_enroll_code(vault: &Path, port: u16) -> Result<EnrollCode, String> {
    let certificate_path = runtime_tls_certificate(vault)?;
    let certificate = symvault_sync::safeio::read_bounded(&certificate_path, 1024 * 1024)
        .map_err(|_| "read server TLS certificate".to_owned())?
        .ok_or_else(|| "read server TLS certificate".to_owned())?;
    let pinned_certificate = reqwest::Certificate::from_pem(&certificate)
        .map_err(|_| "parse server TLS certificate".to_owned())?;

    let secret = symvault_sync::safeio::read_bounded(&vault.join(ENROLL_SECRET), 64)
        .map_err(|error| format!("load vault-ownership proof secret: {error}"))?
        .map_or_else(|| create_enroll_secret(&vault.join(ENROLL_SECRET)), Ok)?;
    if secret.len() != 32 {
        return Err("load vault-ownership proof secret: invalid secret length".to_owned());
    }
    let secret = Zeroizing::new(secret);
    let timestamp = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|error| format!("format approval timestamp: {error}"))?
        .format(&Rfc3339)
        .map_err(|error| format!("format approval timestamp: {error}"))?;
    let proof = enroll_proof(&secret, timestamp.as_bytes());

    let client = pinned_enroll_client(pinned_certificate)?;
    let url = format!("https://127.0.0.1:{port}{DEVICE_ENROLL_CODE}");
    let mut response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-Enroll-Timestamp", &timestamp)
        .header("X-Enroll-Proof", &proof)
        .body(Vec::new())
        .send()
        .map_err(|error| {
            format!("call {DEVICE_ENROLL_CODE} (is 'symvault serve' running with TLS?): {error}")
        })?;
    let status = response.status();
    let mut body = Vec::new();
    Read::take(&mut response, MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|error| format!("decode approval response: {error}"))?;
    if body.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("decode approval response: response too large".to_owned());
    }
    if !status.is_success() {
        #[derive(Deserialize)]
        struct ApiError {
            error: String,
        }
        if let Ok(api_error) = serde_json::from_slice::<ApiError>(&body)
            && !api_error.error.trim().is_empty()
        {
            return Err(format!("approval server: {}", api_error.error));
        }
        return Err(format!("approval server returned HTTP {}", status.as_u16()));
    }
    serde_json::from_slice(&body).map_err(|error| format!("decode approval response: {error}"))
}

fn runtime_tls_certificate(vault: &Path) -> Result<PathBuf, String> {
    let runtime_path = vault.join(RUNTIME_TLS);
    if let Ok(Some(data)) = symvault_sync::safeio::read_bounded(&runtime_path, 64 * 1024)
        && let Ok(record) = serde_json::from_slice::<RuntimeTls>(&data)
        && !record.certificate.trim().is_empty()
    {
        return Ok(PathBuf::from(record.certificate));
    }

    let config_path = vault.join("config.yaml");
    let config_data = symvault_sync::safeio::read_bounded(&config_path, 1024 * 1024)
        .map_err(|_| "could not find valid running server TLS metadata or config.yaml".to_owned())?
        .ok_or_else(|| {
            "could not find valid running server TLS metadata or config.yaml".to_owned()
        })?;
    let config: ConfigTlsFallback = serde_yaml_ng::from_slice(&config_data).map_err(|_| {
        "could not find valid running server TLS metadata or config.yaml".to_owned()
    })?;
    let mcp = config.mcp.unwrap_or_default();
    if mcp.tls_cert_file.trim().is_empty() || mcp.tls_key_file.trim().is_empty() {
        return Ok(vault.join("mcp-server.crt"));
    }
    Ok(PathBuf::from(mcp.tls_cert_file.trim()))
}

fn enroll_proof(secret: &[u8], timestamp: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(timestamp);
    use std::fmt::Write as _;
    mac.finalize()
        .into_bytes()
        .iter()
        .fold(String::with_capacity(64), |mut encoded, byte| {
            let _ = write!(encoded, "{byte:02x}");
            encoded
        })
}

fn render_pair_output(
    payload: &PairingPayload<'_>,
    expires_at: &str,
    width: usize,
) -> Result<String, String> {
    let data = serde_json::to_string(payload).map_err(|error| error.to_string())?;
    let qr = render_qr_for_width(&data, width);
    let mut output = String::from("\n=== Approval Device Pairing ===\n\n");
    match qr {
        Ok(art) => {
            output.push_str(&art);
            output.push('\n');
        }
        Err(error) => output.push_str(&format!("(QR code not shown: {error})\n\n")),
    }
    output.push_str("Scan this with the Symaira Vault iOS app, or enter it manually:\n\n");
    output.push_str(&format!(
        "  Host:        {}\n  Port:        {}\n  Code:        {}\n  Fingerprint: {}\n\nExpires: {}\n",
        payload.host, payload.port, payload.code, payload.fingerprint, expires_at
    ));
    Ok(output)
}

fn render_pair_json(payload: &PairingPayload<'_>, expires_at: &str) -> Result<String, String> {
    let report = PairingReport {
        host: payload.host,
        port: payload.port,
        code: payload.code,
        fingerprint: payload.fingerprint,
        expires_at,
    };
    serde_json::to_string(&report)
        .map(|json| format!("{json}\n"))
        .map_err(|error| format!("encode pairing payload: {error}"))
}

fn render_qr_for_width(data: &str, width: usize) -> Result<String, String> {
    const MIN_QR_WIDTH: usize = 41;
    if width > 0 && width < MIN_QR_WIDTH {
        return Err(format!(
            "terminal too narrow for QR code; need at least {MIN_QR_WIDTH} columns"
        ));
    }
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|error| format!("qr encode: {error}"))?;
    let size = code.width();
    let total_size = size + 8;
    let mut output = String::new();
    for y in (0..total_size).step_by(2) {
        for x in 0..total_size {
            let top = qr_is_dark(&code, x, y, size);
            let bottom = qr_is_dark(&code, x, y + 1, size);
            output.push(match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        output.push('\n');
    }
    Ok(output)
}

fn qr_is_dark(code: &QrCode, x: usize, y: usize, size: usize) -> bool {
    x >= 4 && y >= 4 && x < size + 4 && y < size + 4 && code[(x - 4, y - 4)] == QrColor::Dark
}

fn terminal_width() -> usize {
    terminal_size::terminal_size_of(std::io::stderr())
        .map(|(terminal_size::Width(width), _)| usize::from(width))
        .unwrap_or(80)
}

// Device pairing and the local approval queue share the CLI command module
// boundary, but keep their protocol helpers isolated from each other.
mod queue;
pub(crate) use queue::{decide, list};

/// Go's `serverbootstrap.EnsureEnrollSecret`: the approval CLI creates the
/// vault-ownership secret (32 random bytes, 0600) when it is absent, and a
/// server started later reuses it.
pub(crate) fn create_enroll_secret(path: &Path) -> Result<Vec<u8>, String> {
    let mut secret = vec![0; 32];
    getrandom::fill(&mut secret).map_err(|error| {
        format!("load vault-ownership proof secret: generate enroll secret: {error}")
    })?;
    symvault_sync::safeio::write_atomic(path, &secret).map_err(|error| {
        format!("load vault-ownership proof secret: write enroll secret: {error}")
    })?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        ENROLL_SECRET, PairingPayload, RUNTIME_PORT, RUNTIME_TLS, enroll_proof, is_cgnat_ipv4,
        is_lan_ipv4, is_loopback_bind, pair, pinned_enroll_client, render_pair_json,
        render_pair_output, render_qr_for_width, select_host, select_pair_host,
    };
    use getifaddrs::InterfaceFlags;

    #[cfg(unix)]
    #[test]
    fn a_missing_enroll_secret_is_created_private_like_go_ensure_enroll_secret() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join(super::ENROLL_SECRET);
        let secret = super::create_enroll_secret(&path).expect("create secret");
        assert_eq!(secret.len(), 32);
        assert_eq!(std::fs::read(&path).expect("read secret"), secret);
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// The enroll client must build in a fresh process on every platform,
    /// before anything installs a process-wide TLS crypto provider (#1660:
    /// `create approval HTTP client: builder error` on Linux).
    #[test]
    fn the_pinned_enroll_client_builds_without_a_preinstalled_provider() {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .expect("self-signed certificate");
        let pem = certified.cert.pem();
        let pinned = reqwest::Certificate::from_pem(pem.as_bytes()).expect("pin certificate");
        if let Err(error) = pinned_enroll_client(pinned) {
            panic!("{error}");
        }
    }

    #[test]
    fn enroll_proof_matches_go_hmac_sha256_hex_contract() {
        let proof = enroll_proof(b"test-secret", b"2026-09-28T12:34:56Z");
        assert_eq!(
            proof,
            "78da2bf77a77af6b9696f5828e7a317bac893d676f767cdee7992169740cef6d"
        );
    }

    #[test]
    fn automatic_host_matches_go_single_empty_and_ambiguous_cases() {
        assert_eq!(
            select_pair_host(vec![Ipv4Addr::new(192, 168, 1, 42)]).unwrap(),
            "192.168.1.42"
        );
        assert_eq!(
            select_pair_host(Vec::new()).unwrap_err(),
            "could not auto-detect a LAN address; pass --host <ip> explicitly"
        );
        assert!(
            select_pair_host(vec![
                Ipv4Addr::new(192, 168, 1, 42),
                Ipv4Addr::new(10, 0, 0, 8)
            ])
            .unwrap_err()
            .contains("multiple network addresses found; pass --host to pick one:")
        );
    }

    #[test]
    fn explicit_host_is_trimmed_and_skips_interface_detection() {
        assert_eq!(
            select_host(Some(" 192.168.1.42 "), || {
                panic!("explicit --host must bypass interface detection")
            })
            .unwrap(),
            "192.168.1.42"
        );
    }

    #[test]
    fn only_loopback_runtime_bind_is_rejected() {
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(is_loopback_bind("localhost"));
        assert!(!is_loopback_bind("0.0.0.0"));
        assert!(!is_loopback_bind(""));
    }

    #[test]
    fn lan_detection_excludes_down_loopback_and_link_local_interfaces() {
        let up = InterfaceFlags::UP;
        assert!(is_lan_ipv4(up, Ipv4Addr::new(192, 168, 1, 42)));
        assert!(!is_lan_ipv4(
            InterfaceFlags::empty(),
            Ipv4Addr::new(192, 168, 1, 42)
        ));
        assert!(!is_lan_ipv4(
            up | InterfaceFlags::LOOPBACK,
            Ipv4Addr::new(192, 168, 1, 42)
        ));
        assert!(!is_lan_ipv4(up, Ipv4Addr::LOCALHOST));
        assert!(!is_lan_ipv4(up, Ipv4Addr::new(169, 254, 10, 2)));
    }

    /// #1681: an overlay address (Tailscale/WireGuard/ZeroTier hand out
    /// `100.64.0.0/10`) is never auto-detected — a phone on the same Wi-Fi
    /// cannot reach it. It stays valid as an explicit `--host` value, and
    /// `symvault mcp --bind` accepts it as a concrete IP.
    #[test]
    fn overlay_cgnat_addresses_are_explicit_only() {
        let up = InterfaceFlags::UP;
        for overlay in ["100.64.0.1", "100.100.100.100", "100.127.255.254"] {
            let ip: Ipv4Addr = overlay.parse().expect("IPv4");
            assert!(is_cgnat_ipv4(ip), "{overlay}");
            assert!(!is_lan_ipv4(up, ip), "{overlay} must not be auto-detected");
        }
        for lan in ["100.63.255.255", "100.128.0.1", "192.168.1.42", "10.0.0.8"] {
            let ip: Ipv4Addr = lan.parse().expect("IPv4");
            assert!(!is_cgnat_ipv4(ip), "{lan}");
            assert!(is_lan_ipv4(up, ip), "{lan}");
        }
        // The explicit flag bypasses detection, so an overlay address is still a
        // valid pairing host once the phone joins the same overlay.
        assert_eq!(
            select_host(Some(" 100.100.100.100 "), || {
                panic!("explicit --host must bypass interface detection")
            })
            .unwrap(),
            "100.100.100.100"
        );
        // Detection that sees only an overlay interface reports "no LAN address"
        // rather than selecting the overlay one.
        assert_eq!(
            select_pair_host(Vec::new()).unwrap_err(),
            "could not auto-detect a LAN address; pass --host <ip> explicitly"
        );
    }

    #[test]
    fn json_pairing_output_carries_every_field_without_terminal_art() {
        let payload = PairingPayload {
            host: "100.100.100.100",
            port: 8443,
            code: "ABCD-EFGH",
            fingerprint: "sha256:0123456789abcdef",
        };
        let json = render_pair_json(&payload, "2026-09-28T12:34:56Z").expect("encode");
        assert!(json.ends_with('\n'), "one JSON document per line");
        assert_eq!(json.trim_end().lines().count(), 1);
        let decoded: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(
            decoded,
            serde_json::json!({
                "host": "100.100.100.100",
                "port": 8443,
                "code": "ABCD-EFGH",
                "fingerprint": "sha256:0123456789abcdef",
                "expires_at": "2026-09-28T12:34:56Z",
            })
        );
        assert!(!json.contains('█'));
    }

    /// Review S19-I3: the enrollment code is a grant. In a test/CI process no OS
    /// dialog can be presented, so `pair` must stop at the approval — before any
    /// enroll-code request — instead of reaching the network as it used to.
    #[test]
    #[cfg_attr(
        not(target_os = "macos"),
        ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
    )]
    fn a_pairing_code_needs_the_access_grant_before_any_enroll_request() {
        assert!(
            crate::is_test_or_ci(),
            "run with CI=1 SYMVAULT_TEST_KEYRING=memory"
        );
        let directory = tempfile::tempdir().expect("tempdir");
        let vault = directory.path();
        std::fs::write(vault.join(RUNTIME_PORT), r#"{"port":9}"#).expect("runtime port");
        // A stand-in for the pinned server certificate: the grant binds its bytes.
        let certificate = vault.join("mcp-server.crt");
        std::fs::write(
            &certificate,
            b"-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n",
        )
        .expect("certificate");
        // The running server's own TLS metadata: the grant binds this exact file.
        std::fs::write(
            vault.join(RUNTIME_TLS),
            serde_json::json!({ "certificate": certificate }).to_string(),
        )
        .expect("runtime tls");

        let error = pair(vault, Some("192.0.2.10"), false, true, false)
            .expect_err("the approval is unavailable in a test process");
        // §6.6 exit class 5 (`approval_unavailable`): the grant ran and refused.
        // Before the fix this command had no approval at all and fell through to
        // the enroll-code request, i.e. exit 1 with the transport message.
        assert_eq!(
            error.trim_start_matches('\u{1}'),
            "reported:5",
            "the approval refuses before the mint"
        );
        assert!(
            !error.contains("is 'symvault serve' running"),
            "no enroll-code request was made: {error}"
        );
        assert!(
            !vault.join(ENROLL_SECRET).exists(),
            "no ownership proof was minted either"
        );
    }

    #[test]
    fn qr_width_failure_keeps_manual_fallback() {
        let payload = PairingPayload {
            host: "192.168.1.42",
            port: 8443,
            code: "ABCD1234",
            fingerprint: "sha256:test",
        };
        let fallback = render_pair_output(&payload, "2026-09-28T12:34:56Z", 40).unwrap();
        assert!(fallback.contains("QR code not shown: terminal too narrow"));
        assert!(fallback.contains("  Code:        ABCD1234\n"));
        let qr = render_qr_for_width(r#"{"host":"192.168.1.42"}"#, 80).unwrap();
        assert!(qr.chars().any(|glyph| matches!(glyph, '█' | '▀' | '▄')));
    }

    /// #1739: without --start-server a Mac that never started a server keeps
    /// today's refusal, byte for byte (the Go oracle recording pins this text).
    #[test]
    fn without_the_start_flag_a_missing_server_keeps_todays_refusal() {
        let directory = tempfile::tempdir().expect("tempdir");
        let error = super::pair(directory.path(), Some("192.168.1.42"), false, true, false)
            .expect_err("no server running");
        assert_eq!(
            error,
            "could not find the running server's port — is 'symvault serve' running?"
        );
        assert!(
            !directory.path().join("logs").exists(),
            "nothing was started without the flag"
        );
    }

    /// #1739: --start-server never restarts a server the user bound to loopback;
    /// the existing refusal still explains what to bind instead.
    #[test]
    fn a_loopback_only_server_keeps_its_refusal_with_the_start_flag() {
        let directory = tempfile::tempdir().expect("tempdir");
        let vault = directory.path();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("listener address").port();
        std::fs::write(
            vault.join(RUNTIME_PORT),
            format!(r#"{{"port":{port},"bind":"127.0.0.1"}}"#),
        )
        .expect("runtime port");

        let error = super::pair(vault, Some("192.168.1.42"), true, true, false)
            .expect_err("a loopback-only server cannot be paired with");
        assert!(error.contains("loopback-only"), "{error}");
        assert!(error.contains("--bind <lan-ip>"), "{error}");
        assert!(
            !vault.join("logs").exists(),
            "a running loopback-only server was not replaced"
        );
    }
}
