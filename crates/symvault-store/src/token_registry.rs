//! Agent-scoped MCP token registry mutations (`new`, `revoke`, `rotate`).
//!
//! Mirrors `internal/mcp/auth/token.go`'s `Create`/`Revoke`/`Save`. The Go
//! `agent token` subcommands construct `auth.NewTokenRegistry` without an age
//! identity, so `mcp-tokens.json` is always read and written in plaintext
//! here — the encrypted `registry.age` path is out of scope for this
//! no-unlock command family, matching `agent_list_commands::load_tokens` on
//! the Rust side and Go's own command wiring.
//!
//! Persistence reuses the same write lock and atomic publication primitives
//! `sharing.rs` uses. Unlike Go's single in-memory `Load`-then-`Save`, every
//! mutation here reloads the file under the write lock before mutating, so a
//! concurrent writer's entries are never clobbered by a stale snapshot — a
//! deliberate safety improvement over the Go oracle's process-local map that
//! does not change single-writer observable behavior.

use std::{collections::BTreeMap, fs, io, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{StoreError, read_open_regular_with_metadata, sha256_hex};

/// The Go token registry file name used below a vault directory.
pub const TOKEN_REGISTRY_FILE: &str = "mcp-tokens.json";
const TOKEN_REGISTRY_VERSION: i64 = 2;
pub const OAUTH_CLIENTS_FILE: &str = "mcp-oauth-clients.json";
const MAX_OAUTH_CLIENTS_BYTES: usize = 1024 * 1024;

/// One on-disk token registry entry, matching Go's `TokenData` JSON layout
/// field-for-field so unrelated entries (including fields this command
/// family never sets, like refresh tokens) round-trip unchanged.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenRecord {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(rename = "allowed_tools", default)]
    pub allowed_tools: Option<Vec<String>>,
    #[serde(
        rename = "tool_registry_hash",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub tool_registry_hash: String,
    #[serde(
        rename = "agent_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub agent_name: String,
    #[serde(rename = "created_at", default)]
    pub created_at: String,
    #[serde(
        rename = "expires_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<String>,
    #[serde(
        rename = "last_used_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(
        rename = "revoked_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub revoked_at: Option<String>,
    #[serde(
        rename = "refresh_token_hash",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub refresh_token_hash: String,
    #[serde(
        rename = "refresh_expires_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub refresh_expires_at: Option<String>,
    /// The digest of the OAuth grant this token descends from (§5.12.1 row 6).
    ///
    /// Only a token an OAuth grant mints carries it; `symvault agent token`
    /// records leave it absent, so a Go-written registry stays byte-identical.
    /// A rotation copies it unchanged, and the OAuth `/token` refresh refuses a
    /// pair that has none (review S19-I2).
    #[serde(
        rename = "approved_manifest_hash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub approved_manifest_hash: Option<String>,
}

/// Returns whether a token can authenticate at `now`.
///
/// Go's `TokenRegistry.Get` rejects revoked tokens and treats an expiry as
/// expired only when `now.After(expires_at)`, so equality remains active.
pub fn is_active_at(token: &TokenRecord, now: OffsetDateTime) -> Result<bool, time::error::Parse> {
    if token.revoked {
        return Ok(false);
    }
    token
        .expires_at
        .as_deref()
        .map(|expires_at| parse_rfc3339(expires_at).map(|expires_at| now <= expires_at))
        .unwrap_or(Ok(true))
}

/// Looks up a raw bearer without exposing a hash-at-call-site requirement.
/// The stored registry continues to contain only the SHA-256 digest.
pub fn lookup_raw_bearer<'a>(
    entries: &'a BTreeMap<String, TokenRecord>,
    bearer: &str,
    now: OffsetDateTime,
) -> Result<Option<&'a TokenRecord>, time::error::Parse> {
    let hash = sha256_hex(bearer.as_bytes());
    let mut matches = entries.values().filter(|token| token.hash == hash);
    let Some(token) = matches.next() else {
        return Ok(None);
    };
    // Go's hash-keyed loader overwrites duplicate hashes in map iteration
    // order. Never pick a potentially different scope by token-ID order.
    if matches.next().is_some() {
        return Ok(None);
    }
    if is_active_at(token, now)? {
        Ok(Some(token))
    } else {
        Ok(None)
    }
}

/// Checks one already-canonical MCP tool name against an exact scope or `*`.
/// Tool aliases are resolved by the transport/catalog layer, outside this
/// registry contract.
pub fn is_tool_allowed(token: &TokenRecord, canonical_tool_name: &str) -> bool {
    token.allowed_tools.as_deref().is_some_and(|allowed| {
        allowed
            .iter()
            .any(|name| name == "*" || name == canonical_tool_name)
    })
}

/// Inputs for a freshly minted token, shared by `create` and `rotate`.
pub struct NewToken<'a> {
    pub label: &'a str,
    pub allowed_tools: Vec<String>,
    pub agent_name: &'a str,
    /// `None` (or `Some(Duration::ZERO)`) means the token never expires,
    /// matching Go's `if ttl > 0` guard on `ExpiresAt`.
    pub ttl: Option<time::Duration>,
    pub tool_registry_hash: &'a str,
    /// The approved OAuth grant's manifest digest, for a token an OAuth grant
    /// mints. `None` for every token a local command creates.
    pub approved_manifest_hash: Option<&'a str>,
}

/// Public OAuth client metadata persisted by Go's serverbootstrap store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
struct OAuthClientFile {
    version: i64,
    clients: BTreeMap<String, Option<OAuthClient>>,
}

/// Persists a registered OAuth client under the vault's standard file lock.
pub fn register_oauth_client(
    root: &Path,
    redirect_uris: Vec<String>,
    now: OffsetDateTime,
) -> Result<OAuthClient, StoreError> {
    let root_cap = open_root(root)?;
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(OAUTH_CLIENTS_FILE);
    let mut file = read_oauth_clients(&target)?;
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random)
        .map_err(|error| StoreError::Config(format!("register oauth client: {error}")))?;
    let client_id = encode_hex(&random);
    let client = OAuthClient {
        client_id: client_id.clone(),
        redirect_uris,
        created_at: go_rfc3339(now),
        ttl_seconds: None,
        expires_at: None,
    };
    file.version = 1;
    file.clients.insert(client_id, Some(client.clone()));
    write_oauth_clients(&root_cap, &target, &file)?;
    Ok(client)
}

/// Loads a registered client, treating an expired record as unknown.
pub fn get_oauth_client(
    root: &Path,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<Option<OAuthClient>, StoreError> {
    let file = read_oauth_clients(&root.join(OAUTH_CLIENTS_FILE))?;
    let Some(Some(client)) = file.clients.get(client_id) else {
        return Ok(None);
    };
    let expired = client
        .expires_at
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .map_err(|error| StoreError::Config(format!("invalid OAuth client expiry: {error}")))?
        .is_some_and(|expires_at| now > expires_at);
    Ok((!expired).then(|| client.clone()))
}

fn read_oauth_clients(path: &Path) -> Result<OAuthClientFile, StoreError> {
    #[cfg(unix)]
    let opened = crate::open_nofollow_kind(path, false);
    #[cfg(not(unix))]
    let opened = crate::open_nofollow(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(OAuthClientFile {
                version: 1,
                clients: BTreeMap::new(),
            });
        }
        Err(error) => {
            return Err(StoreError::Read {
                path: path.to_path_buf(),
                source: error,
            });
        }
    };
    let (bytes, _) = read_open_regular_with_metadata(file, path)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| StoreError::Config(format!("parse OAuth client store: {error}")))
}

fn write_oauth_clients(
    root_cap: &fs::File,
    target: &Path,
    file: &OAuthClientFile,
) -> Result<(), StoreError> {
    let mut bytes = serde_json::to_vec_pretty(file)
        .map_err(|error| StoreError::Config(format!("marshal OAuth client store: {error}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_OAUTH_CLIENTS_BYTES {
        return Err(StoreError::Limit {
            path: target.to_path_buf(),
            limit: MAX_OAUTH_CLIENTS_BYTES as u64,
        });
    }
    crate::publication::replace(target, &bytes, root_cap)
        .map_err(|error| StoreError::Config(format!("write OAuth client store: {error}")))
}

/// Checks the OAuth PKCE S256 verifier using the RFC 7636 base64url form.
pub fn verify_s256_code_verifier(verifier: &str, challenge: &str) -> bool {
    use base64::Engine as _;

    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        || challenge.is_empty()
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    if expected.len() != challenge.len() {
        return false;
    }
    expected
        .bytes()
        .zip(challenge.bytes())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[derive(Default, Deserialize)]
struct RawFile {
    // A JSON `null` entry decodes to Go's zero value, which carries no hash
    // and is dropped like any other hash-less entry.
    #[serde(default)]
    tokens: Option<BTreeMap<String, Option<TokenRecord>>>,
}

#[derive(Serialize)]
struct WireFile<'a> {
    version: i64,
    tokens: &'a BTreeMap<String, TokenRecord>,
}

/// Creates a new scoped token and atomically persists the whole registry.
/// Mirrors Go's `newAgentTokenNewCmd`: `Load` then `Create` (append, no
/// expired-token sweep — Go's `Create` never calls `List`).
pub fn create(
    root: &Path,
    new: &NewToken<'_>,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String), StoreError> {
    let Some(root_cap) = crate::open_registry_root(root)? else {
        // Go reads the missing registry as empty and fails at the write.
        new_record(new, now)?;
        return Err(missing_root_write_error(root));
    };
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    let (record, raw_token) = new_record(new, now)?;
    entries.insert(record.id.clone(), record.clone());
    write(&root_cap, &target, &entries)?;
    Ok((record, raw_token))
}

/// Imports an existing legacy MCP token into the scoped registry when it is
/// empty. Mirrors Go's `LoadTokenSystem` migration without ever persisting the
/// raw token. Returns `false` when another registry entry already exists.
pub fn import_legacy(
    root: &Path,
    raw_token: &str,
    now: OffsetDateTime,
) -> Result<Option<String>, StoreError> {
    let root_cap = open_root(root)?;
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    entries.retain(|_, entry| !entry.hash.is_empty());
    if !entries.is_empty() {
        return Ok(None);
    }

    let prefix = raw_token
        .get(..4)
        .ok_or_else(|| StoreError::Config("legacy MCP token is shorter than 4 bytes".into()))?;
    let mut id_bytes = [0_u8; 4];
    getrandom::fill(&mut id_bytes)
        .map_err(|error| StoreError::Config(format!("migrate legacy token: {error}")))?;
    let id = format!(
        "tok-{:04}{:02}{:02}-{}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        encode_hex(&id_bytes)
    );
    let record = TokenRecord {
        id: id.clone(),
        label: "legacy (auto-migrated, unscoped)".into(),
        hash: sha256_hex(raw_token.as_bytes()),
        prefix: prefix.into(),
        allowed_tools: Some(vec!["*".into()]),
        // A legacy MCP token never came from an OAuth grant.
        approved_manifest_hash: None,
        tool_registry_hash: String::new(),
        agent_name: "legacy".into(),
        created_at: go_rfc3339(now),
        expires_at: None,
        last_used_at: None,
        revoked: false,
        revoked_at: None,
        refresh_token_hash: String::new(),
        refresh_expires_at: None,
    };
    entries.insert(id.clone(), record);
    write(&root_cap, &target, &entries)?;
    Ok(Some(id))
}

/// Initializes an absent registry without minting an unusable token.
/// Existing registries are left untouched, including empty ones.
pub fn ensure_registry(root: &Path) -> Result<(), StoreError> {
    let root_cap = open_root(root)?;
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    match std::fs::symlink_metadata(&target) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write(&root_cap, &target, &BTreeMap::new())
        }
        Err(error) => Err(StoreError::Config(format!(
            "inspect token registry: {error}"
        ))),
    }
}

/// Creates an access token and paired refresh token, persisting only hashes.
pub fn create_with_refresh(
    root: &Path,
    new: &NewToken<'_>,
    refresh_ttl: Option<time::Duration>,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String, String), StoreError> {
    let root_cap = open_root(root)?;
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    let (mut record, raw_access) = new_record(new, now)?;
    let mut refresh_bytes = [0_u8; 32];
    getrandom::fill(&mut refresh_bytes).map_err(|error| {
        StoreError::Config(format!("create token: generate refresh token: {error}"))
    })?;
    let raw_refresh = encode_hex(&refresh_bytes);
    record.refresh_token_hash = sha256_hex(raw_refresh.as_bytes());
    record.refresh_expires_at = refresh_ttl
        .filter(|ttl| *ttl > time::Duration::ZERO)
        .map(|ttl| expiry_after(now, ttl))
        .transpose()?;
    entries.insert(record.id.clone(), record.clone());
    write(&root_cap, &target, &entries)?;
    Ok((record, raw_access, raw_refresh))
}

/// Rotates a refresh token once, revoking its associated access token. As in
/// Go (`RotateViaRefreshToken` → `CreateWithRefresh`), the replacement token is
/// stamped with the caller's current tool-registry hash, not the old token's.
pub fn rotate_via_refresh_token(
    root: &Path,
    raw_refresh_token: &str,
    tool_registry_hash: &str,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String, String), StoreError> {
    rotate_via_refresh_token_inner(
        root,
        raw_refresh_token,
        None,
        tool_registry_hash,
        now,
        false,
    )
}

/// Rotates a refresh token and supplies a bounded access-token TTL when the
/// prior access token has expired but the refresh token remains valid.
pub fn rotate_via_refresh_token_with_access_ttl(
    root: &Path,
    raw_refresh_token: &str,
    access_ttl_if_expired: time::Duration,
    tool_registry_hash: &str,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String, String), StoreError> {
    if access_ttl_if_expired <= time::Duration::ZERO {
        return Err(StoreError::Config(
            "expired access-token replacement TTL must be positive".into(),
        ));
    }
    rotate_via_refresh_token_inner(
        root,
        raw_refresh_token,
        Some(access_ttl_if_expired),
        tool_registry_hash,
        now,
        false,
    )
}

/// Rotates an OAuth grant's refresh token (design §5.12.1 row 6, T-O8).
///
/// The same single-use rotation as [`rotate_via_refresh_token_with_access_ttl`],
/// with the lineage rule the OAuth endpoint owes (review S19-I2): the presented
/// pair must descend from an approved grant, and the replacement keeps that
/// digest unchanged. So a refresh can neither leave the lineage of an approved
/// grant nor enter one — a local `agent token` record, or a registry written
/// before lineage existed, cannot refresh over `/token`.
///
/// # Errors
///
/// [`StoreError::Config`] for an unknown, revoked, expired or un-lineaged pair.
pub fn rotate_oauth_refresh_token_with_access_ttl(
    root: &Path,
    raw_refresh_token: &str,
    access_ttl_if_expired: time::Duration,
    tool_registry_hash: &str,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String, String), StoreError> {
    if access_ttl_if_expired <= time::Duration::ZERO {
        return Err(StoreError::Config(
            "expired access-token replacement TTL must be positive".into(),
        ));
    }
    rotate_via_refresh_token_inner(
        root,
        raw_refresh_token,
        Some(access_ttl_if_expired),
        tool_registry_hash,
        now,
        true,
    )
}

fn rotate_via_refresh_token_inner(
    root: &Path,
    raw_refresh_token: &str,
    access_ttl_if_expired: Option<time::Duration>,
    tool_registry_hash: &str,
    now: OffsetDateTime,
    require_oauth_lineage: bool,
) -> Result<(TokenRecord, String, String), StoreError> {
    let root_cap = open_root(root)?;
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    let refresh_hash = sha256_hex(raw_refresh_token.as_bytes());
    let Some(old) = entries
        .values()
        .find(|token| token.refresh_token_hash == refresh_hash && !token.revoked)
        .cloned()
    else {
        return Err(StoreError::Config("invalid refresh token".into()));
    };
    // The OAuth endpoint only rotates pairs that descend from an approved
    // grant; the caller's own `agent token refresh` keeps the Go behaviour of
    // rotating any active pair (review S19-I2).
    if require_oauth_lineage
        && old
            .approved_manifest_hash
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Err(StoreError::Config(
            "invalid refresh token: not an approved OAuth grant".into(),
        ));
    }
    let access_expiry = old
        .expires_at
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .map_err(|error| StoreError::Config(format!("invalid token expiry: {error}")))?;
    let refresh_expiry = old
        .refresh_expires_at
        .as_deref()
        .map(parse_rfc3339)
        .transpose()
        .map_err(|error| StoreError::Config(format!("invalid refresh expiry: {error}")))?;
    if (access_expiry.is_some_and(|expiry| now >= expiry) && access_ttl_if_expired.is_none())
        || refresh_expiry.is_some_and(|expiry| now >= expiry)
    {
        return Err(StoreError::Config("invalid refresh token: expired".into()));
    }

    let allowed_tools = old.allowed_tools.clone().unwrap_or_default();
    let access_ttl = match access_expiry {
        Some(expiry) if now >= expiry => access_ttl_if_expired,
        Some(expiry) => Some(expiry - now),
        None => None,
    };
    let refresh_ttl = refresh_expiry.map(|expiry| (expiry - now).max(time::Duration::ZERO));
    let new = NewToken {
        label: &old.label,
        allowed_tools,
        agent_name: &old.agent_name,
        ttl: access_ttl,
        tool_registry_hash,
        // The lineage never widens, narrows or resets across a rotation.
        approved_manifest_hash: old.approved_manifest_hash.as_deref(),
    };
    let (mut rotated, raw_access) = new_record(&new, now)?;
    let mut refresh_bytes = [0_u8; 32];
    getrandom::fill(&mut refresh_bytes).map_err(|error| {
        StoreError::Config(format!("rotate token: generate refresh token: {error}"))
    })?;
    let raw_refresh = encode_hex(&refresh_bytes);
    rotated.refresh_token_hash = sha256_hex(raw_refresh.as_bytes());
    rotated.refresh_expires_at = refresh_ttl
        .filter(|ttl| *ttl > time::Duration::ZERO)
        .map(|ttl| expiry_after(now, ttl))
        .transpose()?;
    let old_entry = entries
        .get_mut(&old.id)
        .expect("old refresh token remains in locked registry");
    old_entry.revoked = true;
    old_entry.revoked_at = Some(go_rfc3339(now));
    entries.insert(rotated.id.clone(), rotated.clone());
    write(&root_cap, &target, &entries)?;
    Ok((rotated, raw_access, raw_refresh))
}

/// Revokes one token owned by `agent_name`. Returns `false` when no such
/// non-revoked token exists (unknown agent, unknown token ID, or a token
/// already revoked) — the caller renders Go's exact "not found or already
/// revoked" message for that case.
///
/// Mirrors Go's `newAgentTokenRevokeCmd`, which calls `reg.List()` (an
/// expired-token sweep of the in-memory map) before checking ownership; that
/// sweep is only ever persisted when the revoke itself succeeds, because Go
/// returns early without calling `Save` otherwise.
pub fn revoke(
    root: &Path,
    agent_name: &str,
    token_id: &str,
    now: OffsetDateTime,
) -> Result<bool, StoreError> {
    let Some(root_cap) = crate::open_registry_root(root)? else {
        // A missing vault root is an empty registry: nothing to revoke.
        return Ok(false);
    };
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    purge_expired(&mut entries, now);

    let owned = entries
        .values()
        .any(|entry| entry.id == token_id && entry.agent_name == agent_name);
    if !owned {
        return Ok(false);
    }
    let Some(entry) = entries
        .values_mut()
        .find(|entry| entry.id == token_id && !entry.revoked)
    else {
        return Ok(false);
    };
    entry.revoked = true;
    entry.revoked_at = Some(go_rfc3339(now));
    write(&root_cap, &target, &entries)?;
    Ok(true)
}

/// Outcome of revoking every active token owned by one agent, mirroring Go's
/// `agent uninstall` sequence: `Load` (which sweeps expired entries), revoke
/// each matching active token, then one `Save`.
pub struct RevokeAllOutcome {
    /// Tokens that were still active and are revoked now.
    pub revoked: usize,
    /// Set when the registry could not be persisted. Go only warns about this
    /// and still reports the revoke count, so the error rides along instead of
    /// aborting the command.
    pub save_error: Option<StoreError>,
}

/// Revokes every active token owned by `agent_name` under one lock.
///
/// Matches Go's `agent uninstall`: when no token matched, nothing is written
/// (the load-time expired sweep stays unpersisted, exactly like Go's early
/// return before `Save`).
pub fn revoke_all_for_agent(
    root: &Path,
    agent_name: &str,
    now: OffsetDateTime,
) -> Result<RevokeAllOutcome, StoreError> {
    let root_cap = open_root(root)?;
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    purge_expired(&mut entries, now);
    let mut revoked = 0usize;
    for entry in entries.values_mut() {
        if entry.agent_name == agent_name && !entry.revoked {
            entry.revoked = true;
            entry.revoked_at = Some(go_rfc3339(now));
            revoked += 1;
        }
    }
    let save_error = if revoked > 0 {
        write(&root_cap, &target, &entries).err()
    } else {
        None
    };
    Ok(RevokeAllOutcome {
        revoked,
        save_error,
    })
}

/// Revokes every active token owned by `agent_name`, then creates a new one,
/// all under one lock and one atomic publish. Mirrors Go's
/// `newAgentTokenRotateCmd`: `List` (expired sweep) + per-token `Revoke`,
/// then `Create` — both of which persist through the same in-memory map, so
/// collapsing them into a single write here produces the identical final
/// file Go's two sequential `Save` calls do.
pub fn rotate(
    root: &Path,
    new: &NewToken<'_>,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String), StoreError> {
    let Some(root_cap) = crate::open_registry_root(root)? else {
        // Go reads the missing registry as empty and fails at the write.
        new_record(new, now)?;
        return Err(missing_root_write_error(root));
    };
    let _lock = crate::open_root_write_lock(&root_cap, root)?;
    let target = root.join(TOKEN_REGISTRY_FILE);
    let mut entries = read(&target)?;
    purge_expired(&mut entries, now);
    for entry in entries.values_mut() {
        if entry.agent_name == new.agent_name && !entry.revoked {
            entry.revoked = true;
            entry.revoked_at = Some(go_rfc3339(now));
        }
    }
    let (record, raw_token) = new_record(new, now)?;
    entries.insert(record.id.clone(), record.clone());
    write(&root_cap, &target, &entries)?;
    Ok((record, raw_token))
}

/// The write check Go performs before it has anything to print: a vault
/// directory that cannot hold `mcp-tokens.json` fails with the registry-write
/// error, without asking for an approval (design §6.6). A token mint is an
/// `access_grant`, so an argument- or state-level failure must surface first.
pub fn precheck(root: &Path) -> Result<(), StoreError> {
    if crate::open_registry_root(root)?.is_none() {
        return Err(missing_root_write_error(root));
    }
    Ok(())
}

fn new_record(
    new: &NewToken<'_>,
    now: OffsetDateTime,
) -> Result<(TokenRecord, String), StoreError> {
    let mut token_bytes = [0_u8; 32];
    getrandom::fill(&mut token_bytes)
        .map_err(|error| StoreError::Config(format!("create token: generate token: {error}")))?;
    let raw_token = encode_hex(&token_bytes);

    let mut id_bytes = [0_u8; 4];
    getrandom::fill(&mut id_bytes)
        .map_err(|error| StoreError::Config(format!("create token: generate token: {error}")))?;
    let id = format!(
        "tok-{:04}{:02}{:02}-{}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        encode_hex(&id_bytes)
    );

    let expires_at = new
        .ttl
        .filter(|ttl| *ttl > time::Duration::ZERO)
        .map(|ttl| expiry_after(now, ttl))
        .transpose()?;

    let record = TokenRecord {
        id,
        label: new.label.to_owned(),
        hash: sha256_hex(raw_token.as_bytes()),
        prefix: raw_token[..4].to_owned(),
        allowed_tools: Some(new.allowed_tools.clone()),
        tool_registry_hash: new.tool_registry_hash.to_owned(),
        agent_name: new.agent_name.to_owned(),
        created_at: go_rfc3339(now),
        expires_at,
        last_used_at: None,
        approved_manifest_hash: new.approved_manifest_hash.map(str::to_owned),
        revoked: false,
        revoked_at: None,
        refresh_token_hash: String::new(),
        refresh_expires_at: None,
    };
    Ok((record, raw_token))
}

fn purge_expired(entries: &mut BTreeMap<String, TokenRecord>, now: OffsetDateTime) {
    entries.retain(|_, entry| !is_expired(entry, now));
}

fn is_expired(entry: &TokenRecord, now: OffsetDateTime) -> bool {
    entry
        .expires_at
        .as_deref()
        .is_some_and(|value| parse_rfc3339(value).is_ok_and(|expires_at| now > expires_at))
}

/// Parses a registry timestamp exactly as Go's `time.Time` JSON decoding does
/// (see `go_registry::parse_go_rfc3339`); anything Go rejects is an error here.
fn parse_rfc3339(value: &str) -> Result<OffsetDateTime, time::error::Parse> {
    crate::go_registry::parse_go_rfc3339(value)
        .ok_or(())
        .or_else(|()| {
            // `time` has no public constructor for its parse error; the empty
            // string always yields one.
            OffsetDateTime::parse("", &time::format_description::well_known::Rfc3339)
        })
}

fn open_root(root: &Path) -> Result<fs::File, StoreError> {
    crate::open_directory_nofollow(root).map_err(|source| StoreError::Read {
        path: root.to_path_buf(),
        source,
    })
}

/// Go's failure for a token write into a vault directory that does not exist:
/// `create token: write token registry: open <dir>/mcp-tokens.json.tmp-<n>: no
/// such file or directory`, where `<n>` is the random suffix of Go's temp file.
fn missing_root_write_error(root: &Path) -> StoreError {
    let mut suffix = [0_u8; 4];
    // The suffix only mimics Go's random temp name; a failed draw is harmless.
    let _ = getrandom::fill(&mut suffix);
    StoreError::RegistryWrite(format!(
        "create token: write token registry: open {}.tmp-{}: no such file or directory",
        root.join(TOKEN_REGISTRY_FILE).display(),
        u32::from_le_bytes(suffix)
    ))
}

fn read(path: &Path) -> Result<BTreeMap<String, TokenRecord>, StoreError> {
    #[cfg(unix)]
    let file = crate::open_nofollow_kind(path, false);
    #[cfg(not(unix))]
    let file = crate::open_nofollow(path);
    let bytes = match file {
        Ok(file) => read_open_regular_with_metadata(file, path)?.0,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => {
            return Err(StoreError::Config(format!(
                "load token registry: read token registry: {source}"
            )));
        }
    };
    if bytes.is_empty() {
        return Ok(BTreeMap::new());
    }
    // Go's json.Unmarshal semantics: duplicate members, case-insensitive field
    // names and invalid UTF-8 are accepted or rejected exactly as Go does.
    let parse_error = |error: &dyn std::fmt::Display| {
        StoreError::Config(format!(
            "load token registry: parse token registry: {error}"
        ))
    };
    let value = crate::go_registry::decode_go_registry(&bytes).map_err(|e| parse_error(&e))?;
    let raw: RawFile = serde_json::from_value(value).map_err(|e| parse_error(&e))?;
    Ok(raw
        .tokens
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(id, record)| record.map(|record| (id, record)))
        .collect())
}

fn write(
    root_cap: &fs::File,
    target: &Path,
    entries: &BTreeMap<String, TokenRecord>,
) -> Result<(), StoreError> {
    let mut bytes = serde_json::to_vec_pretty(&WireFile {
        version: TOKEN_REGISTRY_VERSION,
        tokens: entries,
    })
    .map_err(|error| StoreError::Config(format!("save token registry: {error}")))?;
    bytes.push(b'\n');
    crate::publication::replace(target, &bytes, root_cap)
        .map_err(|error| StoreError::Config(format!("save token registry: {error}")))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

/// Renders the way Go's `time.Time::MarshalJSON` does (without quotes):
/// RFC3339 with trailing fraction zeros stripped and the fraction omitted
/// entirely when it is zero. `now` is always UTC here (`time.Now().UTC()` in
/// Go), so the zone is always `Z`.
/// Formats `now + ttl`, rejecting expiries outside the representable range
/// before any registry mutation.
fn expiry_after(now: OffsetDateTime, ttl: time::Duration) -> Result<String, StoreError> {
    now.checked_add(ttl)
        .map(go_rfc3339)
        .ok_or_else(|| StoreError::Config("create token: expiry outside supported range".into()))
}

fn go_rfc3339(value: OffsetDateTime) -> String {
    let value = value.to_offset(time::UtcOffset::UTC);
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        value.year(),
        u8::from(value.month()),
        value.day(),
        value.hour(),
        value.minute(),
        value.second()
    );
    let nanosecond = value.nanosecond();
    if nanosecond != 0 {
        let mut fraction = format!("{nanosecond:09}");
        while fraction.ends_with('0') {
            fraction.pop();
        }
        out.push('.');
        out.push_str(&fraction);
    }
    out.push('Z');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::mpsc, time::Duration};

    /// A real-shaped, non-empty tool-registry hash (the stale-era Go value).
    const ROTATED_REGISTRY_HASH: &str =
        "bccf8c7e8660328030bc4e9bbc0c0d43a650278bae4b8ef60d5543d64c46455d";

    fn vault_dir() -> (tempfile::TempDir, std::path::PathBuf) {
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = root.path().to_path_buf();
        (root, path)
    }

    fn new_token<'a>(agent: &'a str) -> NewToken<'a> {
        NewToken {
            label: "work",
            allowed_tools: vec!["list_entries".into(), "get_entry".into()],
            agent_name: agent,
            ttl: Some(time::Duration::hours(24)),
            tool_registry_hash: "",
            approved_manifest_hash: None,
        }
    }

    fn assert_waits_for_write_lock(
        operation: impl FnOnce(&Path) -> Result<Option<String>, StoreError> + Send + 'static,
    ) {
        let (_root, path) = vault_dir();
        let root_cap = open_root(&path).expect("open isolated vault");
        let held_lock = crate::open_root_write_lock(&root_cap, &path).expect("hold vault lock");
        let worker_path = path.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            started_tx.send(()).expect("signal worker start");
            done_tx
                .send(operation(&worker_path).is_ok())
                .expect("send operation result");
        });

        started_rx.recv().expect("worker started");
        assert!(
            done_rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "registry mutation must wait for the existing writer lock"
        );
        drop(held_lock);
        assert!(
            done_rx
                // Setup bound, not the behavior under test: generous so load and coverage
                // instrumentation cannot win the race (#1564-#1567).
                .recv_timeout(Duration::from_secs(30))
                .expect("mutation completes after lock release")
        );
        assert!(path.join(TOKEN_REGISTRY_FILE).is_file());
    }

    /// ADR 0037 R21: Go reads a missing vault directory as an empty registry.
    /// Revoking finds nothing; creating and rotating fail at the write with Go's
    /// text. Nothing is ever created.
    #[test]
    fn missing_vault_root_reads_as_empty_registry_and_is_never_created() {
        let (root, _) = vault_dir();
        let missing = root.path().join("absent");
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

        assert!(!revoke(&missing, "agent", "tok-1", now).expect("empty registry"));
        for result in [
            create(&missing, &new_token("agent"), now),
            rotate(&missing, &new_token("agent"), now),
        ] {
            let message = result.expect_err("write into a missing root").to_string();
            let prefix = format!(
                "create token: write token registry: open {}.tmp-",
                missing.join(TOKEN_REGISTRY_FILE).display()
            );
            let suffix = message.strip_prefix(&prefix).expect("Go-shaped message");
            let digits = suffix
                .strip_suffix(": no such file or directory")
                .expect("Go-shaped message");
            assert!(!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
        }
        assert!(!missing.exists(), "the vault directory must not be created");
    }

    #[test]
    fn legacy_registry_mutations_wait_for_existing_writer() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_waits_for_write_lock(move |path| {
            import_legacy(path, "0123456789abcdef0123456789abcdef", now)
        });
        assert_waits_for_write_lock(|path| ensure_registry(path).map(|()| None::<String>));
    }

    #[test]
    fn empty_registry_is_private_idempotent_and_accepts_new_tokens() {
        let (_root, path) = vault_dir();
        let registry = path.join(TOKEN_REGISTRY_FILE);
        ensure_registry(&path).unwrap();
        let bytes = std::fs::read(&registry).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["tokens"], serde_json::json!({}));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&registry).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        ensure_registry(&path).unwrap();
        assert_eq!(std::fs::read(&registry).unwrap(), bytes);
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (record, _) = create(&path, &new_token("agent"), now).unwrap();
        let populated = std::fs::read(&registry).unwrap();
        ensure_registry(&path).unwrap();
        assert_eq!(std::fs::read(&registry).unwrap(), populated);
        assert!(read(&registry).unwrap().contains_key(&record.id));
    }

    #[test]
    fn create_persists_hashed_token_with_private_permissions_and_never_logs_raw() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (record, raw_token) = create(&path, &new_token("alpha"), now).expect("create token");
        assert_eq!(record.agent_name, "alpha");
        assert_eq!(record.hash, sha256_hex(raw_token.as_bytes()));
        assert_eq!(record.prefix, raw_token[..4]);
        assert!(!record.revoked);
        assert_eq!(
            record.expires_at.as_deref(),
            Some(go_rfc3339(now + time::Duration::hours(24))).as_deref()
        );

        let bytes = fs::read(path.join(TOKEN_REGISTRY_FILE)).expect("read registry");
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.contains(&raw_token),
            "raw token must never be persisted"
        );
        assert!(text.contains(&record.hash));
        assert!(text.contains("\"version\": 2"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path.join(TOKEN_REGISTRY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn create_appends_second_token_for_same_agent_without_touching_the_first() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (first, _) = create(&path, &new_token("alpha"), now).expect("first token");
        let (second, _) = create(&path, &new_token("alpha"), now).expect("second token");
        assert_ne!(first.id, second.id);
        assert_ne!(first.hash, second.hash);

        let stored = read(&path.join(TOKEN_REGISTRY_FILE)).expect("read back");
        assert_eq!(stored.len(), 2);
        assert!(!stored[&first.id].revoked);
        assert!(!stored[&second.id].revoked);
    }

    #[test]
    fn revoke_rejects_unknown_agent_and_unknown_or_already_revoked_token() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (record, _) = create(&path, &new_token("alpha"), now).expect("create token");

        assert!(!revoke(&path, "beta", &record.id, now).expect("unknown agent"));
        assert!(!revoke(&path, "alpha", "tok-missing", now).expect("unknown token"));
        assert!(revoke(&path, "alpha", &record.id, now).expect("revoke succeeds"));
        assert!(!revoke(&path, "alpha", &record.id, now).expect("already revoked"));

        let stored = read(&path.join(TOKEN_REGISTRY_FILE)).expect("read back");
        assert!(stored[&record.id].revoked);
        assert_eq!(
            stored[&record.id].revoked_at.as_deref(),
            Some(go_rfc3339(now)).as_deref()
        );
    }

    #[test]
    fn revoke_of_missing_registry_file_reports_no_owned_token() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert!(!revoke(&path, "alpha", "tok-missing", now).expect("empty registry"));
        assert!(!path.join(TOKEN_REGISTRY_FILE).exists());
    }

    #[test]
    fn rotate_revokes_only_the_agents_active_tokens_and_creates_one_new_token() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (alpha_first, _) = create(&path, &new_token("alpha"), now).expect("alpha token");
        let (beta_token, _) = create(&path, &new_token("beta"), now).expect("beta token");

        let later = now + time::Duration::minutes(5);
        let (rotated, raw_rotated) = rotate(&path, &new_token("alpha"), later).expect("rotate");
        assert_ne!(rotated.id, alpha_first.id);
        assert_eq!(rotated.hash, sha256_hex(raw_rotated.as_bytes()));

        let stored = read(&path.join(TOKEN_REGISTRY_FILE)).expect("read back");
        assert!(stored[&alpha_first.id].revoked, "old alpha token revoked");
        assert!(!stored[&rotated.id].revoked, "new alpha token active");
        assert!(!stored[&beta_token.id].revoked, "unrelated agent untouched");
    }

    #[test]
    fn rotate_of_agent_with_no_existing_tokens_still_creates_one() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (created, _) =
            rotate(&path, &new_token("fresh-agent"), now).expect("rotate unknown agent");
        assert_eq!(created.agent_name, "fresh-agent");
        assert!(!created.revoked);
    }

    #[test]
    fn refresh_token_creation_persists_hashes_and_rotation_is_single_use() {
        let (_root, path) = vault_dir();
        ensure_registry(&path).expect("initialize empty registry");
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let (original, raw_access, raw_refresh) = create_with_refresh(
            &path,
            &new_token("oauth"),
            Some(time::Duration::hours(2)),
            now,
        )
        .expect("create OAuth token pair");
        assert_eq!(original.hash, sha256_hex(raw_access.as_bytes()));
        assert_eq!(
            original.refresh_token_hash,
            sha256_hex(raw_refresh.as_bytes())
        );
        let on_disk = fs::read_to_string(path.join(TOKEN_REGISTRY_FILE)).expect("read registry");
        assert!(!on_disk.contains(&raw_access));
        assert!(!on_disk.contains(&raw_refresh));

        let later = now + time::Duration::minutes(5);
        let (rotated, new_access, new_refresh) =
            rotate_via_refresh_token(&path, &raw_refresh, ROTATED_REGISTRY_HASH, later)
                .expect("rotate refresh token");
        assert_ne!(new_access, raw_access);
        assert_ne!(new_refresh, raw_refresh);
        assert_eq!(
            rotated.refresh_token_hash,
            sha256_hex(new_refresh.as_bytes())
        );
        let stored = read(&path.join(TOKEN_REGISTRY_FILE)).expect("read rotated registry");
        assert!(stored[&original.id].revoked);
        assert_eq!(
            stored[&original.id].revoked_at.as_deref(),
            Some(go_rfc3339(later).as_str())
        );
        assert!(!stored[&rotated.id].revoked);
        // The replacement is stamped with the caller's hash, not the old token's.
        assert_eq!(rotated.tool_registry_hash, ROTATED_REGISTRY_HASH);
        assert_eq!(
            stored[&rotated.id].tool_registry_hash,
            ROTATED_REGISTRY_HASH
        );
        assert_ne!(
            stored[&original.id].tool_registry_hash,
            stored[&rotated.id].tool_registry_hash
        );
        assert!(rotate_via_refresh_token(&path, &raw_refresh, "", later).is_err());
        assert!(rotate_via_refresh_token(&path, &new_refresh, "", later).is_ok());
    }

    #[test]
    fn unrepresentable_expiry_is_rejected_without_registry_mutation() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert!(
            create_with_refresh(&path, &new_token("oauth"), Some(time::Duration::MAX), now)
                .is_err()
        );
        assert!(!path.join(TOKEN_REGISTRY_FILE).exists());
        let mut access = new_token("oauth");
        access.ttl = Some(time::Duration::MAX);
        assert!(create_with_refresh(&path, &access, None, now).is_err());
        assert!(!path.join(TOKEN_REGISTRY_FILE).exists());
    }

    #[test]
    fn oauth_refresh_after_access_expiry_gets_a_bounded_new_access_ttl() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let mut expiring = new_token("oauth");
        expiring.ttl = Some(time::Duration::seconds(1));
        let (_, _, refresh) =
            create_with_refresh(&path, &expiring, Some(time::Duration::hours(2)), now)
                .expect("create expiring OAuth token pair");

        let later = now + time::Duration::seconds(2);
        let (rotated, _, _) = rotate_via_refresh_token_with_access_ttl(
            &path,
            &refresh,
            time::Duration::hours(24),
            ROTATED_REGISTRY_HASH,
            later,
        )
        .expect("valid refresh can renew expired access token");
        assert_eq!(rotated.tool_registry_hash, ROTATED_REGISTRY_HASH);
        assert_eq!(
            read(&path.join(TOKEN_REGISTRY_FILE)).expect("read rotated registry")[&rotated.id]
                .tool_registry_hash,
            ROTATED_REGISTRY_HASH
        );
        assert_eq!(
            rotated.expires_at.as_deref(),
            Some(go_rfc3339(later + time::Duration::hours(24)).as_str())
        );
        assert_eq!(
            rotated.refresh_expires_at.as_deref(),
            Some(go_rfc3339(now + time::Duration::hours(2)).as_str())
        );
    }

    #[test]
    fn pkce_s256_matches_the_rfc_7636_vector_and_fails_closed() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_s256_code_verifier(verifier, challenge));
        assert!(!verify_s256_code_verifier(verifier, "wrong"));
        assert!(!verify_s256_code_verifier("", challenge));
        assert!(!verify_s256_code_verifier(&"a".repeat(42), challenge));
        assert!(!verify_s256_code_verifier(&"a".repeat(129), challenge));
        assert!(!verify_s256_code_verifier(
            &format!("{}!", "a".repeat(42)),
            challenge
        ));
    }

    #[test]
    fn oauth_clients_persist_in_go_file_shape_and_reload() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let registered = register_oauth_client(
            &path,
            vec![
                "http://localhost/callback".into(),
                "symvault:callback".into(),
            ],
            now,
        )
        .expect("register client");
        let source_file: serde_json::Value = serde_json::from_slice(
            &fs::read(path.join(OAUTH_CLIENTS_FILE)).expect("read client store"),
        )
        .expect("parse client store");
        assert_eq!(source_file["version"], 1);
        assert_eq!(
            source_file["clients"][&registered.client_id]["client_id"],
            registered.client_id
        );
        assert_eq!(
            source_file["clients"][&registered.client_id]["created_at"],
            go_rfc3339(now)
        );
        assert_eq!(
            get_oauth_client(&path, &registered.client_id, now).expect("reload client"),
            Some(registered)
        );
    }

    #[test]
    fn revoke_purges_expired_tokens_only_when_the_revoke_itself_succeeds() {
        let (_root, path) = vault_dir();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let mut expiring = new_token("alpha");
        expiring.ttl = Some(time::Duration::seconds(1));
        let (expiring_record, _) = create(&path, &expiring, now).expect("expiring token");
        let (live_record, _) = create(&path, &new_token("alpha"), now).expect("live token");

        let later = now + time::Duration::hours(1);
        assert!(
            !revoke(&path, "someone-else", "does-not-exist", later)
                .expect("failed revoke does not persist a sweep")
        );
        let unaffected = read(&path.join(TOKEN_REGISTRY_FILE)).expect("read back");
        assert!(
            unaffected.contains_key(&expiring_record.id),
            "no sweep on failure"
        );

        assert!(revoke(&path, "alpha", &live_record.id, later).expect("revoke live token"));
        let stored = read(&path.join(TOKEN_REGISTRY_FILE)).expect("read back");
        assert!(
            !stored.contains_key(&expiring_record.id),
            "expired token swept"
        );
        assert!(stored[&live_record.id].revoked);
    }

    #[test]
    fn go_rfc3339_matches_go_time_marshal_json_fraction_trimming() {
        let zero_fraction = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_eq!(go_rfc3339(zero_fraction), "2023-11-14T22:13:20Z");
        let with_fraction = zero_fraction + time::Duration::nanoseconds(120_000_000);
        assert_eq!(go_rfc3339(with_fraction), "2023-11-14T22:13:20.12Z");
    }

    #[test]
    fn token_activity_uses_explicit_clock_and_expiry_equality_is_active() {
        let mut token = TokenRecord {
            id: "tok-active".into(),
            label: String::new(),
            hash: String::new(),
            prefix: String::new(),
            allowed_tools: Some(Vec::new()),
            tool_registry_hash: String::new(),
            agent_name: "alpha".into(),
            created_at: "2026-09-23T00:00:00Z".into(),
            expires_at: Some("2026-09-23T12:00:00Z".into()),
            last_used_at: None,
            approved_manifest_hash: None,
            revoked: false,
            revoked_at: None,
            refresh_token_hash: String::new(),
            refresh_expires_at: None,
        };
        let now = parse_rfc3339("2026-09-23T12:00:00Z").unwrap();
        assert!(is_active_at(&token, now).unwrap());
        assert!(!is_active_at(&token, now + time::Duration::nanoseconds(1)).unwrap());
        token.expires_at = None;
        assert!(is_active_at(&token, now).unwrap());
        token.expires_at = Some("2026-09-23T12:00:00Z".into());

        token.revoked = true;
        assert!(!is_active_at(&token, now).unwrap());
    }

    #[test]
    fn malformed_expiry_fails_closed() {
        let mut token = TokenRecord {
            id: "tok-invalid".into(),
            label: String::new(),
            hash: String::new(),
            prefix: String::new(),
            allowed_tools: Some(Vec::new()),
            tool_registry_hash: String::new(),
            agent_name: "alpha".into(),
            created_at: "2026-09-23T00:00:00Z".into(),
            expires_at: None,
            last_used_at: None,
            approved_manifest_hash: None,
            revoked: false,
            revoked_at: None,
            refresh_token_hash: String::new(),
            refresh_expires_at: None,
        };
        token.expires_at = Some("not-rfc3339".into());
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert!(is_active_at(&token, now).is_err());
    }

    #[test]
    fn duplicate_bearer_hashes_never_select_a_scope_by_id_order() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let bearer = "fixture-bearer-not-a-credential";
        let hash = sha256_hex(bearer.as_bytes());
        let record = TokenRecord {
            id: "first".into(),
            label: String::new(),
            hash,
            prefix: String::new(),
            allowed_tools: Some(vec!["*".into()]),
            tool_registry_hash: String::new(),
            agent_name: String::new(),
            created_at: String::new(),
            expires_at: None,
            last_used_at: None,
            approved_manifest_hash: None,
            revoked: false,
            revoked_at: None,
            refresh_token_hash: String::new(),
            refresh_expires_at: None,
        };
        let mut entries = BTreeMap::new();
        entries.insert("first".into(), record.clone());
        let mut second = record;
        second.id = "second".into();
        second.revoked = true;
        entries.insert("second".into(), second);
        assert!(lookup_raw_bearer(&entries, bearer, now).unwrap().is_none());
    }

    #[test]
    fn go_generated_token_lookup_fixture_matches_bearer_validation_and_scope() {
        #[derive(Deserialize)]
        struct Fixture {
            now: String,
            registry: Registry,
            lookups: Vec<Lookup>,
            scopes: Vec<Scope>,
        }
        #[derive(Deserialize)]
        struct Registry {
            tokens: BTreeMap<String, TokenRecord>,
        }
        #[derive(Deserialize)]
        struct Lookup {
            bearer: String,
            found: bool,
            token_id: Option<String>,
        }
        #[derive(Deserialize)]
        struct Scope {
            token_id: String,
            tool: String,
            allowed: bool,
        }

        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../testdata/port/auth/token-lookup.json"
        ))
        .expect("Go token lookup fixture");
        let now = parse_rfc3339(&fixture.now).expect("fixture clock");
        for case in &fixture.lookups {
            let found = lookup_raw_bearer(&fixture.registry.tokens, &case.bearer, now)
                .expect("valid fixture expiry");
            assert_eq!(found.is_some(), case.found, "bearer {}", case.bearer);
            assert_eq!(
                found.map(|token| token.id.as_str()),
                case.token_id.as_deref(),
                "bearer {}",
                case.bearer
            );
        }
        for case in &fixture.scopes {
            let token = &fixture.registry.tokens[&case.token_id];
            assert_eq!(
                is_tool_allowed(token, &case.tool),
                case.allowed,
                "tool {} on token {}",
                case.tool,
                case.token_id
            );
        }
    }
    /// Review S19-I2: the OAuth rotation requires the approved grant and keeps
    /// it unchanged, while the generic rotation (the CLI's own
    /// `agent token refresh`) keeps Go's behaviour of rotating any active pair.
    #[test]
    fn the_oauth_rotation_requires_and_preserves_the_approved_grant() {
        let digest = "7a".repeat(32);

        // (1) a lineage pair rotates and keeps its lineage and its scope set.
        let (_root, path) = vault_dir();
        let new = NewToken {
            label: "oauth-01234567",
            allowed_tools: vec!["*".into()],
            agent_name: "oauth",
            ttl: Some(time::Duration::hours(1)),
            tool_registry_hash: "r1",
            approved_manifest_hash: Some(&digest),
        };
        let (first, _, raw) = create_with_refresh(
            &path,
            &new,
            Some(time::Duration::hours(1)),
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect("create");
        assert_eq!(
            first.approved_manifest_hash.as_deref(),
            Some(digest.as_str())
        );
        let (rotated, _, raw2) = rotate_oauth_refresh_token_with_access_ttl(
            &path,
            &raw,
            time::Duration::hours(1),
            "r2",
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect("oauth rotation");
        assert_eq!(
            rotated.approved_manifest_hash.as_deref(),
            Some(digest.as_str()),
            "the approved grant is carried unchanged"
        );
        assert_eq!(rotated.allowed_tools, Some(vec!["*".to_owned()]));
        assert_eq!(rotated.label, first.label, "no label smuggling");
        let again = rotate_oauth_refresh_token_with_access_ttl(
            &path,
            &raw2,
            time::Duration::hours(1),
            "r3",
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect("second oauth rotation");
        assert_eq!(
            again.0.approved_manifest_hash.as_deref(),
            Some(digest.as_str())
        );

        // (2) a pair with no lineage still rotates from the CLI entry point ...
        let (_root, path) = vault_dir();
        let new = NewToken {
            label: "work",
            allowed_tools: vec!["list_entries".into()],
            agent_name: "default",
            ttl: Some(time::Duration::hours(1)),
            tool_registry_hash: "r1",
            approved_manifest_hash: None,
        };
        let (_, _, raw) = create_with_refresh(
            &path,
            &new,
            Some(time::Duration::hours(1)),
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect("create");
        let (rotated, _, _) = rotate_via_refresh_token_with_access_ttl(
            &path,
            &raw,
            time::Duration::hours(1),
            "r2",
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect("the local rotation keeps Go's behaviour");
        assert_eq!(rotated.approved_manifest_hash, None);

        // (3) ... but /token refuses it, and leaves the registry untouched.
        let (_root, path) = vault_dir();
        let (old, _, raw) = create_with_refresh(
            &path,
            &new,
            Some(time::Duration::hours(1)),
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect("create");
        let error = rotate_oauth_refresh_token_with_access_ttl(
            &path,
            &raw,
            time::Duration::hours(1),
            "r2",
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )
        .expect_err("a pair without an approved grant cannot refresh over /token");
        assert!(
            format!("{error}").contains("approved OAuth grant"),
            "{error}"
        );
        let entries = read(&path.join(TOKEN_REGISTRY_FILE)).expect("registry");
        assert_eq!(entries.len(), 1, "no replacement is minted");
        assert!(!entries[&old.id].revoked, "the pair is left intact");
    }
}
