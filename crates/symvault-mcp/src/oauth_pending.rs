//! The persisted OAuth flow file on disk (design §5.12.3, slice S19).
//!
//! `symvault_core::gate::oauth_flow` owns the pure half of this contract — the
//! record shape, its `K_gate` MAC and the two proofs. This module is the I/O
//! half, shared by the two processes that touch the file:
//!
//! * the serving process writes `<vault>/.oauth-pending/<flow_id>.json` for a
//!   browser decision and re-reads it when a poll, a deny or an approval
//!   arrives (it may have restarted since; the file is the authority), and
//! * `symvault mcp oauth approve --flow <id>` re-reads the same file as
//!   **untrusted** input before the prompt and again after it.
//!
//! Every read is deliberately paranoid because the file lives in a same-user
//! writable directory: `O_NOFOLLOW` on a regular file, owner = the invoking
//! user, mode exactly `0600`, bounded size, schema/MAC/expiry through
//! [`OAuthPendingRecord`]. Any deviation is
//! [`GateError::OAuthFlowInvalid`] — "this was never a valid pending flow".
//!
//! Nothing here prompts, reads a key or issues anything. The capability that
//! does issue a code (`GrantApproved`) and the route that accepts it
//! (`issue_code`) are private to the crate, so no caller outside it can name
//! either — the negative case of design §5.12.2:
//!
//! ```compile_fail
//! // `symvault_mcp::oauth` is a private module and `GrantApproved` has no
//! // public constructor, so an outside call site cannot express issuance.
//! use symvault_mcp::oauth::GrantApproved;
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use symvault_core::gate::{
    FlowId, GateError, GateMacKey, OAuthPendingRecord, OAuthRequest, VerifiedFlow,
};
use symvault_store::token_registry;
use time::OffsetDateTime;

/// The per-vault directory that holds pending flows (design §5.12.3).
pub const OAUTH_PENDING_DIR: &str = ".oauth-pending";
/// A record larger than this is not one this build wrote.
const MAX_RECORD_BYTES: u64 = 64 * 1024;
/// Length of an OAuth client id in hex characters (shipping DCR shape).
const CLIENT_ID_HEX_LEN: usize = 32;

/// Why a persisted request is no longer acceptable (design §5.12.3 step 2).
///
/// The three names are the OAuth error codes the first `GET /authorize` answers
/// with, so a tampered record produces the same refusal an invalid request
/// would.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestRefusal {
    /// The client is unknown, expired or malformed.
    InvalidClient,
    /// The redirect is not one the client registered, exactly.
    InvalidRedirectUri,
    /// The scope rule (§5.12.3): no scope may be requested.
    InvalidScope,
}

impl RequestRefusal {
    /// The OAuth error code for this refusal.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InvalidClient => "invalid_client",
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidScope => "invalid_scope",
        }
    }
}

/// `<vault>/.oauth-pending`.
#[must_use]
pub fn pending_dir(root: &Path) -> PathBuf {
    root.join(OAUTH_PENDING_DIR)
}

/// The file one flow is persisted in. `flow_id` is a validated 64-hex value, so
/// it cannot escape the directory.
#[must_use]
pub fn record_path(root: &Path, flow_id: &FlowId) -> PathBuf {
    pending_dir(root).join(format!("{flow_id}.json"))
}

/// Unix seconds, the unit both the record and the sweep use.
#[must_use]
pub fn unix_seconds(now: OffsetDateTime) -> u64 {
    u64::try_from(now.unix_timestamp()).unwrap_or(0)
}

/// Creates `.oauth-pending` (`0700`) when it is absent and returns it.
fn ensure_dir(root: &Path) -> Result<PathBuf, GateError> {
    let dir = pending_dir(root);
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(GateError::OAuthFlowInvalid),
    }
    let metadata = fs::symlink_metadata(&dir).map_err(|_| GateError::OAuthFlowInvalid)?;
    if !metadata.is_dir() {
        return Err(GateError::OAuthFlowInvalid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| GateError::OAuthFlowInvalid)?;
    }
    Ok(dir)
}

/// Writes a sealed record atomically (`0600`) into `.oauth-pending`.
///
/// # Errors
///
/// [`GateError::OAuthFlowInvalid`] when the directory or the file cannot be
/// created; the caller answers the request with `server_error` and no flow
/// exists.
pub fn write_record(root: &Path, record: &OAuthPendingRecord) -> Result<(), GateError> {
    ensure_dir(root)?;
    let bytes = record.to_json()?;
    let path = record_path(root, record.flow_id());
    symvault_sync::safeio::write_atomic(&path, bytes.as_bytes())
        .map_err(|_| GateError::OAuthFlowInvalid)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|_| GateError::OAuthFlowInvalid)?;
    }
    Ok(())
}

/// Opens one record as untrusted input.
///
/// Refuses a symlink (`O_NOFOLLOW`), a non-regular file, a file owned by another
/// user, a mode other than exactly `0600`, and anything larger than a record.
fn open_untrusted(path: &Path) -> Result<File, GateError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .map_err(|_| GateError::OAuthFlowInvalid)?;
    let metadata = file.metadata().map_err(|_| GateError::OAuthFlowInvalid)?;
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
        return Err(GateError::OAuthFlowInvalid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        let effective_uid = unsafe { libc::geteuid() };
        if metadata.uid() != effective_uid || metadata.mode() & 0o777 != 0o600 {
            return Err(GateError::OAuthFlowInvalid);
        }
    }
    Ok(file)
}

/// The raw bytes of one record after the untrusted-file checks, without parsing.
///
/// The approval CLI uses it to compare the bytes it approved with the bytes on
/// disk after the prompt (design §5.12.3 step 4).
///
/// # Errors
///
/// [`GateError::OAuthFlowInvalid`] for every file-level failure.
pub fn read_record_bytes(root: &Path, flow_id: &FlowId) -> Result<Vec<u8>, GateError> {
    let mut file = open_untrusted(&record_path(root, flow_id))?;
    let mut bytes = Vec::new();
    Read::take(&mut file, MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| GateError::OAuthFlowInvalid)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(GateError::OAuthFlowInvalid);
    }
    Ok(bytes)
}

/// Reads one record and verifies schema, flow id, expiry and the `K_gate` MAC.
///
/// # Errors
///
/// [`GateError::OAuthFlowInvalid`] for every file, shape, MAC or expiry failure,
/// which is the one code design §5.12.3 gives a flow that was never valid.
pub fn read_verified(
    root: &Path,
    flow_id: &FlowId,
    key: &GateMacKey,
    now_unix: u64,
) -> Result<(OAuthPendingRecord, VerifiedFlow), GateError> {
    let (_, record, verified) = read_verified_with_bytes(root, flow_id, key, now_unix)?;
    Ok((record, verified))
}

/// [`read_verified`] plus the exact bytes it authenticated.
///
/// The approval command keeps these bytes across the OS prompt and compares them
/// again afterwards: design §5.12.3 step 4 compares the *file*, so re-formatting
/// one record into another spelling of itself is a change (review S19-M1).
///
/// # Errors
///
/// [`GateError::OAuthFlowInvalid`] for anything `read_verified` refuses.
pub fn read_verified_with_bytes(
    root: &Path,
    flow_id: &FlowId,
    key: &GateMacKey,
    now_unix: u64,
) -> Result<(Vec<u8>, OAuthPendingRecord, VerifiedFlow), GateError> {
    let bytes = read_record_bytes(root, flow_id)?;
    let record = OAuthPendingRecord::from_json(&bytes)?;
    let verified = record.verify(key, now_unix, Some(flow_id))?;
    Ok((bytes, record, verified))
}

/// Removes one record, ignoring an absent file (deny, consume, replay).
///
/// # Errors
///
/// [`GateError::OAuthFlowInvalid`] when an existing entry cannot be removed.
pub fn remove_record(root: &Path, flow_id: &FlowId) -> Result<(), GateError> {
    match fs::remove_file(record_path(root, flow_id)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(GateError::OAuthFlowInvalid),
    }
}

/// Deletes every expired or unparseable flow and returns how many went.
///
/// The directory is `0700` and same-user, so an entry that is not a record is
/// either a half-written file this build never produced or tampering; neither
/// can ever be approved, so both are swept.
pub fn sweep_expired(root: &Path, now_unix: u64) -> usize {
    sweep_expired_except(root, now_unix, None)
}

/// [`sweep_expired`] for a caller that is about to answer for one flow itself.
///
/// The poll sweeps on every request (design §5.12.3, review S19-M4) but must
/// keep the requested record: an expired flow still owes its `access_denied`
/// redirect, which only the record's authenticated bytes can supply.
pub fn sweep_expired_except(root: &Path, now_unix: u64, keep: Option<&FlowId>) -> usize {
    let dir = pending_dir(root);
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        let Ok(flow_id) = FlowId::parse(stem) else {
            continue;
        };
        if keep.is_some_and(|keep| keep == &flow_id) {
            continue;
        }
        let path = entry.path();
        let expired = match read_record_bytes(root, &flow_id) {
            Ok(bytes) => OAuthPendingRecord::from_json(&bytes)
                .map(|record| record.expires_at() <= now_unix)
                .unwrap_or(true),
            Err(_) => true,
        };
        if expired && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// How many flows are still live after a sweep (the `MAX_BROWSER_CONSENTS`
/// bound of design §5.12.3).
#[must_use]
pub fn live_count(root: &Path, now_unix: u64) -> usize {
    sweep_expired(root, now_unix);
    let Ok(entries) = fs::read_dir(pending_dir(root)) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .is_some_and(|stem| FlowId::parse(stem).is_ok())
        })
        .count()
}

/// Whether one record file exists.
#[must_use]
pub fn exists(root: &Path, flow_id: &FlowId) -> bool {
    record_path(root, flow_id).exists()
}

/// Revalidates a persisted request independently of the original `GET`
/// (design §5.12.3 step 2).
///
/// The client must still be registered and unexpired, the redirect must be one
/// of the client's registered redirects **exactly**, and the scope rule must
/// still hold — so a record that passed validation once cannot ride on that
/// stale verdict after the client registry changed.
///
/// # Errors
///
/// [`RequestRefusal`] naming the OAuth error the approval must refuse with.
pub fn revalidate_request(
    root: &Path,
    request: &OAuthRequest,
    now: OffsetDateTime,
) -> Result<(), RequestRefusal> {
    let client_id = request.client_id();
    if !valid_client_id(client_id) {
        return Err(RequestRefusal::InvalidClient);
    }
    let client = match token_registry::get_oauth_client(root, client_id, now) {
        Ok(Some(client)) if client.client_id == client_id => client,
        _ => return Err(RequestRefusal::InvalidClient),
    };
    if !is_allowed_redirect_uri(request.redirect_uri(), &client.redirect_uris) {
        return Err(RequestRefusal::InvalidRedirectUri);
    }
    if !request.scopes().is_empty() {
        return Err(RequestRefusal::InvalidScope);
    }
    Ok(())
}

/// The shipping DCR client-id shape: 32 hex characters.
#[must_use]
pub fn valid_client_id(value: &str) -> bool {
    value.len() == CLIENT_ID_HEX_LEN && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Byte-exact registered-redirect match (design §5.12.3; review S19-I5).
///
/// No normalisation of any kind: a trailing slash added or removed, a different
/// case, an equivalent percent-encoding or an explicit-versus-default port is a
/// different redirect. `/token` already compares the approved value exactly, so
/// `/authorize`, the approval revalidation and redemption now agree; the Go
/// implementation's trailing-slash tolerance is deliberately not inherited.
#[must_use]
pub fn is_allowed_redirect_uri(uri: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|candidate| candidate == uri)
}

#[cfg(test)]
mod tests {
    use super::{
        OAUTH_PENDING_DIR, RequestRefusal, is_allowed_redirect_uri, live_count, pending_dir,
        read_record_bytes, read_verified, record_path, remove_record, revalidate_request,
        sweep_expired, unix_seconds, valid_client_id, write_record,
    };
    use symvault_core::gate::{
        FlowId, GateError, GateMacKey, OAuthPendingRecord, OAuthRequest, VerifiedFlow,
    };
    use time::OffsetDateTime;

    const NOW: u64 = 1_800_000_000;
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const REDIRECT: &str = "http://localhost/callback";

    fn key() -> GateMacKey {
        GateMacKey::new(b"gate-key-material-for-tests".to_vec()).expect("key")
    }

    fn flow() -> FlowId {
        FlowId::parse(&"ab".repeat(32)).expect("flow")
    }

    fn request() -> OAuthRequest {
        OAuthRequest::new("x", REDIRECT, Vec::new(), "default", "state", CHALLENGE)
            .expect("request")
    }

    fn record(expires_at: u64) -> OAuthPendingRecord {
        OAuthPendingRecord::seal(request(), flow(), NOW, expires_at, &key()).expect("sealed")
    }

    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn a_written_record_is_private_and_round_trips_through_verification() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let record = record(NOW + 300);
        write_record(dir.path(), &record).expect("write");
        let path = record_path(dir.path(), &flow());
        assert_eq!(
            std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(pending_dir(dir.path()))
                .expect("stat dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777,
            0o600
        );
        let (parsed, verified) =
            read_verified(dir.path(), &flow(), &key(), NOW + 1).expect("verified");
        assert_eq!(parsed.request(), &request());
        let exported = std::any::type_name::<VerifiedFlow>();
        assert!(exported.ends_with("VerifiedFlow"));
        assert_eq!(verified.expires_at(), NOW + 300);
        assert_eq!(read_record_bytes(dir.path(), &flow()).expect("bytes"), {
            record.to_json().expect("json").into_bytes()
        });
    }

    /// Review S19-M2: the symlink case must refuse the link *for being a link*.
    ///
    /// The link is created at a flow id's own path and points at a valid,
    /// readable record, so the guarded read can only refuse it because of
    /// `O_NOFOLLOW`: a plain `fs::read` of the same path succeeds, and removing
    /// the flag makes this assertion fail (mutation-checked).
    #[test]
    fn the_read_refuses_a_symlinked_record_and_a_wide_mode() {
        let dir = tempdir();
        let record = record(NOW + 300);
        write_record(dir.path(), &record).expect("write");
        let path = record_path(dir.path(), &flow());
        let linked_flow = FlowId::parse(&"cd".repeat(32)).expect("flow");
        let link = record_path(dir.path(), &linked_flow);

        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let target_bytes = std::fs::read(&path).expect("the record is readable");
        assert_eq!(
            std::fs::read(&link).expect("the link resolves to the record"),
            target_bytes,
            "the symlink must point at a real record, so the refusal below cannot be \
             a missing file"
        );
        assert!(std::fs::metadata(&link).expect("stat").is_file());
        assert_eq!(
            read_record_bytes(dir.path(), &linked_flow).err(),
            Some(GateError::OAuthFlowInvalid),
            "a record reached through a symlink is refused (O_NOFOLLOW)"
        );
        // The link is the only thing refused: the target flow still reads.
        assert_eq!(
            read_record_bytes(dir.path(), &flow()).expect("the real record reads"),
            target_bytes
        );

        let mut permissions = std::fs::metadata(&path).expect("stat").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
        std::fs::set_permissions(&path, permissions).expect("chmod");
        assert_eq!(
            read_record_bytes(dir.path(), &flow()).err(),
            Some(GateError::OAuthFlowInvalid),
            "a mode other than 0600 is refused"
        );
    }

    #[test]
    fn the_read_refuses_an_expired_record_and_a_foreign_flow_id() {
        let dir = tempdir();
        write_record(dir.path(), &record(NOW + 60)).expect("write");
        assert_eq!(
            read_verified(dir.path(), &flow(), &key(), NOW + 60).err(),
            Some(GateError::OAuthFlowInvalid),
            "a record is no longer approvable at its expiry"
        );
        assert!(
            read_verified(dir.path(), &flow(), &key(), NOW + 59).is_ok(),
            "one second earlier it still is"
        );
        assert_eq!(
            read_verified(
                dir.path(),
                &FlowId::parse(&"cd".repeat(32)).expect("flow"),
                &key(),
                NOW + 1
            )
            .err(),
            Some(GateError::OAuthFlowInvalid)
        );
    }

    #[test]
    fn an_absent_record_is_never_a_flow_and_removal_is_idempotent() {
        let dir = tempdir();
        assert_eq!(
            read_record_bytes(dir.path(), &flow()).err(),
            Some(GateError::OAuthFlowInvalid)
        );
        assert!(!super::exists(dir.path(), &flow()));
        remove_record(dir.path(), &flow()).expect("absent removal is fine");
        remove_record(dir.path(), &flow()).expect("still fine");
    }

    #[test]
    fn the_sweep_deletes_expired_and_unparseable_entries_and_keeps_live_ones() {
        let dir = tempdir();
        write_record(dir.path(), &record(NOW + 300)).expect("live");
        let expired_flow = FlowId::parse(&"cd".repeat(32)).expect("flow");
        let expired = OAuthPendingRecord::seal(
            request(),
            expired_flow.clone(),
            NOW - 600,
            NOW - 300,
            &key(),
        )
        .expect("sealed");
        write_record(dir.path(), &expired).expect("expired");
        let garbage = pending_dir(dir.path()).join(format!("{}.json", "ef".repeat(32)));
        std::fs::write(&garbage, b"not a record").expect("garbage");

        assert_eq!(live_count(dir.path(), NOW), 1);
        assert!(!super::exists(dir.path(), &expired_flow));
        assert!(!garbage.exists());
        assert!(super::exists(dir.path(), &flow()));
        assert_eq!(sweep_expired(dir.path(), NOW), 0, "nothing left to sweep");
    }

    #[test]
    fn revalidation_needs_a_registered_client_its_exact_redirect_and_no_scope() {
        let dir = tempdir();
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        let clients = serde_json::json!({
            "version": 1,
            "clients": {
                "0123456789abcdef0123456789abcdef": {
                    "client_id": "0123456789abcdef0123456789abcdef",
                    "redirect_uris": [REDIRECT],
                    "created_at": "2027-01-15T08:00:00Z"
                }
            }
        });
        std::fs::write(
            dir.path()
                .join(symvault_store::token_registry::OAUTH_CLIENTS_FILE),
            serde_json::to_vec(&clients).expect("json"),
        )
        .expect("write registry");
        let client_id = "0123456789abcdef0123456789abcdef";

        let ok = OAuthRequest::new(client_id, REDIRECT, Vec::new(), "default", "", CHALLENGE)
            .expect("request");
        assert_eq!(revalidate_request(dir.path(), &ok, now), Ok(()));

        let unknown = OAuthRequest::new(
            "ffffffffffffffffffffffffffffffff",
            REDIRECT,
            Vec::new(),
            "default",
            "",
            CHALLENGE,
        )
        .expect("request");
        assert_eq!(
            revalidate_request(dir.path(), &unknown, now),
            Err(RequestRefusal::InvalidClient)
        );
        let other_redirect = OAuthRequest::new(
            client_id,
            "http://localhost/other",
            Vec::new(),
            "default",
            "",
            CHALLENGE,
        )
        .expect("request");
        assert_eq!(
            revalidate_request(dir.path(), &other_redirect, now),
            Err(RequestRefusal::InvalidRedirectUri)
        );
        let scoped = OAuthRequest::new(
            client_id,
            REDIRECT,
            vec!["vault:read".to_owned()],
            "default",
            "",
            CHALLENGE,
        )
        .expect("request");
        assert_eq!(
            revalidate_request(dir.path(), &scoped, now),
            Err(RequestRefusal::InvalidScope)
        );
        assert_eq!(RequestRefusal::InvalidClient.reason(), "invalid_client");
        assert_eq!(
            RequestRefusal::InvalidRedirectUri.reason(),
            "invalid_redirect_uri"
        );
        assert_eq!(RequestRefusal::InvalidScope.reason(), "invalid_scope");
    }

    #[test]
    fn the_helpers_mirror_the_shipping_client_and_redirect_shapes() {
        assert!(valid_client_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_client_id("0123456789abcdef"));
        assert!(!valid_client_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
        assert!(is_allowed_redirect_uri(
            "http://localhost/callback",
            &["http://localhost/callback".to_owned()]
        ));
        assert!(!is_allowed_redirect_uri(
            "http://localhost/callback?x=1",
            &["http://localhost/callback".to_owned()]
        ));
        assert_eq!(
            unix_seconds(OffsetDateTime::from_unix_timestamp(5).expect("time")),
            5
        );
        assert!(pending_dir(std::path::Path::new("/v")).ends_with(OAUTH_PENDING_DIR));
    }

    /// Review S19-I5: the registered-redirect comparison is byte-exact. The
    /// same helper serves `GET /authorize` and the approval revalidation, and
    /// `/token` compares the approved value exactly, so a variant that is
    /// "equivalent" to a URL parser is still a different redirect here.
    #[test]
    fn the_registered_redirect_match_is_byte_exact() {
        const REGISTERED: &str = "http://localhost/callback";
        let allowed = [REGISTERED.to_owned()];
        assert!(
            is_allowed_redirect_uri(REGISTERED, &allowed),
            "the registered value itself"
        );
        for (label, candidate) in [
            ("trailing slash added", "http://localhost/callback/"),
            ("scheme case", "HTTP://localhost/callback"),
            ("host case", "http://LOCALHOST/callback"),
            ("path case", "http://localhost/CALLBACK"),
            ("percent-encoded path", "http://localhost/%63allback"),
            ("encoded letter in the host", "http://%6cocalhost/callback"),
            ("default port spelled out", "http://localhost:80/callback"),
            ("query added", "http://localhost/callback?x=1"),
            ("fragment added", "http://localhost/callback#f"),
            ("path resolved", "http://localhost/x/../callback"),
            ("empty", ""),
        ] {
            assert!(
                !is_allowed_redirect_uri(candidate, &allowed),
                "{label}: {candidate} must not match {REGISTERED}"
            );
        }
        // ... and the reverse direction is just as strict: a registered URI with
        // a trailing slash does not accept the slash-less form either.
        let slashed = [format!("{REGISTERED}/")];
        assert!(is_allowed_redirect_uri(&format!("{REGISTERED}/"), &slashed));
        assert!(
            !is_allowed_redirect_uri(REGISTERED, &slashed),
            "a registered trailing slash is part of the value, not a normalisation"
        );
        // One of several registered values still matches exactly.
        let several = [
            "http://localhost/other".to_owned(),
            REGISTERED.to_owned(),
            "symvault:callback".to_owned(),
        ];
        assert!(is_allowed_redirect_uri(REGISTERED, &several));
        assert!(is_allowed_redirect_uri("symvault:callback", &several));
    }
}
