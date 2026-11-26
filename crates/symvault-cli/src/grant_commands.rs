//! The `access_grant` call sites of design §5.6 / §10.1 S6.
//!
//! A grant changes who can read this vault — a recipient, a paired device, an
//! MCP token — so each one asks for one approval over the target, the registry
//! it writes, every entry it re-encrypts and the facts it mints. The helpers
//! here build that manifest; the caller mutates only after they return, and
//! records the release before it prints a token or reports success.

use std::path::Path;

use sha2::Digest;
use symvault_core::gate::ApprovedCall;
use symvault_crypto::Identity;
use symvault_store::token_registry;
use symvault_sync::RecipientsFile;

use crate::value_gate::{
    self, FileSnapshot, GrantRequest, GrantSubject, ManifestApproval, PromptSpec, VaultSnapshot,
    entry_ciphertexts,
};

/// The `access_grant` a recipient change needs (design §5.6).
///
/// `reencrypt` binds every entry the change re-encrypts; a registry-only change
/// binds the recipients file alone.
///
/// # Errors
///
/// The already-reported refusal string with its §6.6 exit class, or the store's
/// error text when the entry set cannot be enumerated.
pub fn recipient_grant(
    vault: &Path,
    identity: &Identity,
    recipient: &str,
    reencrypt: bool,
    reason: &str,
) -> Result<ApprovedCall, String> {
    let registry = RecipientsFile::new(vault);
    let registry_bytes = symvault_sync::safeio::read(&registry.path())
        .map_err(|error| format!("read recipients: {error}"))?
        .unwrap_or_default();
    let store = symvault_store::Store::open_with_legacy_migration(vault, identity)
        .map_err(|error| format!("cannot open vault: {error}"))?;
    let entries = if reencrypt {
        entry_ciphertexts(&store, identity)?
    } else {
        Vec::new()
    };
    let registry_path = registry.path();
    let request = GrantRequest::new(GrantSubject::RecipientKey(recipient))
        .registry("recipients.txt", &registry_path, registry_bytes)
        .entries(entries)
        .path("recipients.txt")
        .reason(reason);
    value_gate::authorize_access_grant(vault, &store, identity, request)
        .map(|(_, call)| call)
        .map_err(|error| value_gate::gate_failure(vault, error))
}

/// The `access_grant` a pairing token needs: the token and this device's public
/// key, with no registry file and no re-encryption (design §5.6).
///
/// # Errors
///
/// The already-reported refusal string with its §6.6 exit class.
pub fn device_pair_grant(
    vault: &Path,
    identity: &Identity,
    token: &str,
    public_key: &str,
    reason: &str,
) -> Result<(ManifestApproval, ApprovedCall), String> {
    let store = symvault_store::Store::open_with_legacy_migration(vault, identity)
        .map_err(|error| format!("cannot open vault: {error}"))?;
    let request = GrantRequest::new(GrantSubject::DeviceId(token))
        .path(".symvault/pairing")
        .reason(reason)
        .statement("pairing_token", token.as_bytes().to_vec())
        .statement("public_key", public_key.as_bytes().to_vec());
    // Pairing re-encrypts nothing yet, so its bulk scope is empty.
    value_gate::authorize_access_grant(vault, &store, identity, request)
        .map_err(|error| value_gate::gate_failure(vault, error))
}

/// The `access_grant` an approval-device pairing code needs (design §5.6,
/// path 8 of §5.12; review S19-I3).
///
/// The enrollment code is a credential: the phone that redeems it can enrol a
/// device session. Minting it is therefore a grant like any other — one
/// approval before any enroll-code request, binding the host and port the code
/// is published for and the server certificate the client will pin, whose
/// *bytes* are the live subject (a swapped certificate is `entry_changed`, not
/// a grant to a certificate nobody saw).
///
/// # Errors
///
/// The already-reported refusal string with its §6.6 exit class, or the
/// certificate's read error.
pub fn approval_pair_grant(
    vault: &Path,
    host: &str,
    port: u16,
    certificate: &Path,
    make_approval: impl FnOnce(&Path) -> ManifestApproval,
) -> Result<(ManifestApproval, ApprovedCall), String> {
    let certificate_bytes = symvault_sync::safeio::read_bounded(certificate, 1024 * 1024)
        .map_err(|error| format!("read server TLS certificate: {error}"))?
        .ok_or_else(|| "read server TLS certificate: not found".to_owned())?;
    let certificate_sha256 = sha2::Sha256::digest(&certificate_bytes);
    let certificate_sha256 = certificate_sha256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let port_text = port.to_string();
    let device = format!("approval-device:{host}:{port}");
    let statements: [(&str, &[u8]); 3] = [
        ("host", host.as_bytes()),
        ("port", port_text.as_bytes()),
        ("tls_certificate_sha256", certificate_sha256.as_bytes()),
    ];
    let manifest = symvault_core::gate::access_grant(&symvault_core::gate::AccessGrant {
        subject: GrantSubject::DeviceId(&device),
        registry: Some(("server-tls.pem", certificate_bytes.as_slice())),
        reencrypted: &[],
        statements: &statements,
    })
    .map_err(|error| value_gate::gate_failure(vault, error))?;
    // Pairing re-encrypts nothing; the pinned certificate is the live subject.
    let mut snapshot = FileSnapshot::new().subject("server-tls.pem", certificate);
    let host_note = format!("Host: {host}");
    let port_note = format!("Port: {port}");
    let prompt = PromptSpec::new()
        .path("server-tls.pem")
        .reason("pair an approval device with this vault")
        .note(host_note.as_str())
        .note(port_note.as_str());
    let approval = make_approval(vault);
    let call = approval
        .authorize(&manifest, &mut snapshot, &prompt)
        .map_err(|error| value_gate::gate_failure(vault, error))?;
    Ok((approval, call))
}

/// The `access_grant` a device acceptance needs: the joining key, the recipient
/// registry and every entry the re-encryption rewrites (design §5.6).
///
/// # Errors
///
/// The already-reported refusal string with its §6.6 exit class, or the store's
/// error text when the entry set cannot be enumerated.
pub fn device_accept_grant(
    vault: &Path,
    identity: &Identity,
    public_key: &str,
    device_name: &str,
) -> Result<(ManifestApproval, ApprovedCall), String> {
    let store = symvault_store::Store::open_with_legacy_migration(vault, identity)
        .map_err(|error| format!("cannot open vault: {error}"))?;
    let registry = RecipientsFile::new(vault);
    let registry_bytes = symvault_sync::safeio::read(&registry.path())
        .map_err(|error| format!("read recipients: {error}"))?
        .unwrap_or_default();
    let entries = entry_ciphertexts(&store, identity)?;
    let referenced: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let manifest = symvault_core::gate::access_grant(&symvault_core::gate::AccessGrant {
        subject: GrantSubject::RecipientKey(public_key),
        registry: Some(("recipients.txt", registry_bytes.as_slice())),
        reencrypted: &referenced,
        statements: &[("device_name", device_name.as_bytes())],
    })
    .map_err(|error| value_gate::gate_failure(vault, error))?;
    let paths: Vec<String> = entries.into_iter().map(|(path, _)| path).collect();
    let mut snapshot =
        VaultSnapshot::entries(&store, identity, paths).subject("recipients.txt", registry.path());
    let name_note = format!("Device: {device_name}");
    let prompt = PromptSpec::new()
        .path("recipients.txt")
        .reason("accept a joining device and share every entry with it")
        .note(name_note.as_str());
    let approval = ManifestApproval::for_store(vault, &store, identity);
    let call = approval
        .authorize(&manifest, &mut snapshot, &prompt)
        .map_err(|error| value_gate::gate_failure(vault, error))?;
    Ok((approval, call))
}

/// One `access_grant` over the token store and the token's own facts
/// (design §5.6). Minting a bearer token is a grant; the raw token is printed
/// only after the approval and the release row.
///
/// # Errors
///
/// The already-reported refusal string with its §6.6 exit class.
pub fn token_grant(
    vault: &Path,
    agent: &str,
    tools: &[String],
    ttl_seconds: i64,
    label: &str,
    registry_hash: &str,
    reason: &str,
) -> Result<(ManifestApproval, ApprovedCall), String> {
    let registry = vault.join(token_registry::TOKEN_REGISTRY_FILE);
    let registry_bytes = std::fs::read(&registry).ok();
    let tools_text = tools.join(",");
    let ttl_text = ttl_seconds.to_string();
    let mut statements: Vec<(&str, Vec<u8>)> = vec![
        ("agent", agent.as_bytes().to_vec()),
        ("tools", tools_text.clone().into_bytes()),
        ("ttl_seconds", ttl_text.clone().into_bytes()),
        ("tool_registry_hash", registry_hash.as_bytes().to_vec()),
    ];
    if !label.is_empty() {
        statements.push(("label", label.as_bytes().to_vec()));
    }
    let signed: Vec<(&str, &[u8])> = statements
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    let manifest = symvault_core::gate::access_grant(&symvault_core::gate::AccessGrant {
        subject: GrantSubject::AgentName(agent),
        registry: registry_bytes
            .as_ref()
            .map(|bytes| ("mcp-tokens.json", bytes.as_slice())),
        reencrypted: &[],
        statements: &signed,
    })
    .map_err(|error| value_gate::gate_failure(vault, error))?;
    // A token grant re-encrypts no entry, so its bulk scope is empty; the
    // registry (when present) is the live subject.
    let mut snapshot = FileSnapshot::new();
    if registry_bytes.is_some() {
        snapshot = snapshot.subject("mcp-tokens.json", registry);
    }
    let agent_note = format!("Agent: {agent}");
    let tools_note = format!("Tools: {tools_text}");
    // `0` is the never-expiring token (`agent token new --ttl 0`), and the
    // install/upgrade mints carry no TTL either: the sheet says so in words
    // instead of "0s".
    let ttl_note = if ttl_seconds > 0 {
        format!("TTL: {ttl_seconds}s")
    } else {
        "TTL: never".to_owned()
    };
    let prompt = PromptSpec::new()
        .path("mcp-tokens.json")
        .reason(reason)
        .note(agent_note.as_str())
        .note(tools_note.as_str())
        .note(ttl_note.as_str());
    let approval = ManifestApproval::for_files(vault);
    let call = approval
        .authorize(&manifest, &mut snapshot, &prompt)
        .map_err(|error| value_gate::gate_failure(vault, error))?;
    Ok((approval, call))
}
