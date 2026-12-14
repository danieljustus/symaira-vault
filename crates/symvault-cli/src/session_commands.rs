//! Pure session command operations for the CLI dispatcher.
//!
//! The dispatcher owns vault resolution, initialization checks, and native
//! keyring construction. This module only consumes those resolved values so
//! it can be tested without a real keychain. Interactive unlock remains at
//! that boundary until the platform keyring and secure input are wired into
//! the Rust CLI.

use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use symvault_core::{config::AuthMethod, session::SessionManager};
#[cfg(any(target_os = "macos", test))]
use symvault_core::{
    keychain_status::{BiometricItemStore, KeychainErrorKind, is_legacy_rust_wrapped_value},
    platform::TouchId,
};
#[cfg(any(target_os = "macos", test))]
use zeroize::Zeroizing;

/// Reported when the Touch ID item is a wrapper item an earlier Rust build wrote
/// (`go-keyring-base64:` / `go-keyring-encoded:`). Go never wrote these, so this
/// is Rust-only migration behavior: the value is neither decoded nor rewritten,
/// and the message names the way out without echoing any of it.
#[cfg(any(target_os = "macos", test))]
pub const LEGACY_TOUCH_ID_ITEM_ERROR: &str = "the stored Touch ID unlock item was written by an earlier Rust build in a wrapped format that this build (and Go) cannot use; unlock with your passphrase, then run `symvault auth set touchid` to replace it";

/// Issue #1647 / D8: the CLI stores the same session lifetime for every vault
/// kind — eight hours from the start, never extended by activity.
pub const SESSION_MAXIMUM: Duration = symvault_core::session::SESSION_MAXIMUM;
/// D8's answer to `idle_lock`, printed by `unlock` and `doctor` alike.
pub const IDLE_LOCK: &str = symvault_hk::IDLE_LOCK;

/// The `(idle window, absolute maximum)` pair the CLI stores (D8).
///
/// The idle window equals the maximum, so the manager's activity refresh can
/// never expire a session ahead of the eight-hour maximum: there is no idle
/// expiry and no idle extension.
#[must_use]
pub const fn session_lifetime() -> (Duration, Duration) {
    symvault_core::session::session_lifetime()
}

/// `8h0m0s`, the Go duration form `unlock` and `doctor` print.
#[must_use]
pub fn session_ttl_text() -> String {
    symvault_core::config::go_duration_string(
        i128::try_from(SESSION_MAXIMUM.as_nanos()).unwrap_or(i128::MAX),
    )
}

/// The one note a caller gets when it passed `--ttl` (issue #1647).
///
/// The maximum is fixed (8 h, no idle lock), so the flag cannot shorten the
/// session or install an idle lock; it is accepted for compatibility and
/// ignored, exactly as on a hardened vault.
pub fn note_fixed_session(ttl_override: Option<Duration>) {
    if ttl_override.is_none() {
        return;
    }
    eprintln!(
        "note: the session maximum is fixed at {} with no idle lock (D8); --ttl is ignored",
        session_ttl_text()
    );
}

/// `Vault unlocked (session TTL: 8h0m0s, idle lock: none)` — the one line every
/// `unlock` prints, so `unlock` and `doctor`'s `idle_lock` row state the same
/// policy (issue #1647).
#[must_use]
pub fn unlocked_session_line() -> String {
    format!(
        "Vault unlocked (session TTL: {}, idle lock: {IDLE_LOCK})",
        session_ttl_text()
    )
}
#[cfg(any(target_os = "macos", test))]
const BIOMETRIC_REASON: &str = "Unlock Symaira Vault vault";
#[cfg(any(target_os = "macos", test))]
const BIOMETRIC_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CacheStatus {
    pub backend: String,
    pub persistent: bool,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AuthStatus {
    pub cache: CacheStatus,
    #[serde(rename = "keyringHealth")]
    pub keyring_health: String,
    pub method: String,
    #[serde(rename = "touchIDAvailable")]
    pub touch_id_available: bool,
    pub vault: String,
}

/// Builds the status document used by `auth status`.
pub fn auth_status(
    vault: &Path,
    method: AuthMethod,
    cache: CacheStatus,
    touch_id_available: bool,
) -> Result<AuthStatus, String> {
    let vault = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    let keyring_health = if cache.persistent {
        "available"
    } else {
        "unavailable"
    };
    Ok(AuthStatus {
        cache,
        keyring_health: keyring_health.to_owned(),
        method: method.as_str().to_owned(),
        touch_id_available,
        vault: vault.to_owned(),
    })
}

/// Renders the Go auth-status contract. The Go command treats every format
/// other than JSON as its human-readable status view.
pub fn render_status(
    status: &AuthStatus,
    output_format: &str,
    json_flag: bool,
    quiet: bool,
) -> Result<String, String> {
    if quiet {
        return Ok(String::new());
    }
    if json_flag || output_format == "json" {
        // Go's auth-status printer deliberately calls SetEscapeHTML(false),
        // so this command must preserve literal <, >, and & bytes.
        let mut rendered = serde_json::to_string(status)
            .map_err(|e| e.to_string())?
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
        rendered.push('\n');
        return Ok(rendered);
    }
    Ok(format!(
        "Vault: {}\nAuth method: {}\nTouch ID available: {}\nSession cache: {} (persistent: {})\nKeyring health: {}\n",
        status.vault,
        status.method,
        status.touch_id_available,
        status.cache.backend,
        status.cache.persistent,
        status.keyring_health,
    ))
}

/// Clears passphrase, identity, and wrapping-key cache entries for a vault.
/// The caller is responsible for clearing any in-memory search index.
pub fn lock(manager: &SessionManager, vault: &Path, quiet: bool) -> Result<String, String> {
    let vault = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    manager
        .revoke(vault)
        .map_err(|error| format!("cannot clear session: {error}"))?;
    if quiet {
        Ok(String::new())
    } else {
        Ok("Vault locked\n".to_owned())
    }
}

/// Reports whether either cached credential accepted by the Go CLI is active.
#[must_use]
pub fn session_active(manager: &SessionManager, vault: &Path) -> bool {
    let Some(vault) = vault.to_str() else {
        return false;
    };
    !manager.is_session_expired(vault) || !manager.is_identity_expired(vault)
}

/// The vault kind that answered `unlock --check`, as the `session` field of the
/// machine-readable document spells it.
pub const SESSION_HELPER: &str = "helper";
/// See [`SESSION_HELPER`].
pub const SESSION_AGENT: &str = "agent";
/// See [`SESSION_HELPER`].
pub const SESSION_LEGACY: &str = "legacy";

/// The answer of `unlock --check`: the session window a caller may report
/// without a prompt and without changing state.
///
/// `expires_in_s` is the seconds left before the session auto-locks. It is
/// `None` when the answering source keeps presence rather than a remaining
/// lifetime: the legacy `symvault:<vault>` cache stores two independently
/// renewed windows (passphrase and identity) and refreshes `last_access` on
/// use, so it can answer *whether* a session is active but not *when* it ends.
/// Nothing is invented for that case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnlockCheck {
    /// A session is active for this vault right now.
    pub unlocked: bool,
    /// Seconds left of the fixed maximum, when the source knows it.
    pub expires_in_s: Option<u64>,
    /// The session kind's `idle_lock` policy (D8: `none` for every kind).
    pub idle_lock: &'static str,
    /// One of [`SESSION_HELPER`], [`SESSION_AGENT`], [`SESSION_LEGACY`].
    pub session: &'static str,
}

impl UnlockCheck {
    /// An active session of `session` with the seconds it has left.
    #[must_use]
    pub const fn active(
        session: &'static str,
        expires_in_s: Option<u64>,
        idle_lock: &'static str,
    ) -> Self {
        Self {
            unlocked: true,
            expires_in_s,
            idle_lock,
            session,
        }
    }

    /// A locked (or expired) session of `session`.
    #[must_use]
    pub const fn locked(session: &'static str, idle_lock: &'static str) -> Self {
        Self {
            unlocked: false,
            expires_in_s: None,
            idle_lock,
            session,
        }
    }
}

/// The one-line JSON document `unlock --check --json` prints.
///
/// Field order is the contract's (`unlocked`, `expires_in_s`, `idle_lock`,
/// `session`) and the line carries exactly one trailing newline. The document is
/// additive: text mode is unchanged and every command that refuses `--json`
/// still does (see `docs/scripting-contract.md`).
fn unlock_check_document(check: &UnlockCheck) -> Result<String, String> {
    #[derive(Serialize)]
    struct Document<'a> {
        unlocked: bool,
        expires_in_s: Option<u64>,
        idle_lock: &'a str,
        session: &'a str,
    }
    let mut rendered = serde_json::to_string(&Document {
        unlocked: check.unlocked,
        expires_in_s: check.expires_in_s,
        idle_lock: check.idle_lock,
        session: check.session,
    })
    .map_err(|error| error.to_string())?;
    rendered.push('\n');
    Ok(rendered)
}

/// Renders `unlock --check` in the requested mode: the one-line JSON document
/// for `--json` / `--output json`, nothing for text mode (which keeps the
/// frozen `Session active` stderr line and the shipped exit classes).
pub fn render_unlock_check(check: &UnlockCheck, json: bool) -> Result<String, String> {
    if json {
        return unlock_check_document(check);
    }
    Ok(String::new())
}

/// Loads the passphrase stored by Go's macOS Touch ID provider.
///
/// Go keeps this credential apart from the normal session entry, as a
/// generic-password item `symvault-biometric:<vault>` / `passphrase` holding the
/// raw passphrase bytes. The order is Go's: learn whether the item exists
/// without reading it (so an unconfigured vault never raises a prompt), then
/// authenticate, then read. The item store and the authenticator are injected so
/// the decision and error paths are testable without a developer keychain or
/// Touch ID.
#[cfg(any(target_os = "macos", test))]
pub fn load_touch_id_passphrase(
    vault: &Path,
    items: &dyn BiometricItemStore,
    touch_id: &dyn TouchId,
) -> Result<Zeroizing<Vec<u8>>, String> {
    const NOT_CONFIGURED: &str = "Touch ID unlock is not configured for this vault";
    let vault = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    if !touch_id.is_available() {
        return Err("Touch ID unlock is unavailable on this system".to_owned());
    }
    match items.exists(vault) {
        Ok(true) => {}
        Ok(false) => return Err(NOT_CONFIGURED.to_owned()),
        Err(error) => return Err(error.to_string()),
    }
    touch_id
        .authenticate(BIOMETRIC_REASON, BIOMETRIC_TIMEOUT)
        .map_err(|error| format!("Touch ID authentication failed: {error}"))?;
    let value = items.load(vault).map_err(|error| {
        if error.kind() == KeychainErrorKind::ItemNotFound {
            NOT_CONFIGURED.to_owned()
        } else {
            error.to_string()
        }
    })?;
    if value.is_empty() {
        return Err(NOT_CONFIGURED.to_owned());
    }
    // The wrapper cannot be recognised before the data is read, and the data is
    // only read after authentication (Go's order), so this is the earliest point.
    if is_legacy_rust_wrapped_value(&value) {
        return Err(LEGACY_TOUCH_ID_ITEM_ERROR.to_owned());
    }
    Ok(value)
}

/// Stores a passphrase as Go's Touch ID item so a later unlock or biometric
/// setup change can retrieve it. Mirrors Go's `session.SaveBiometricPassphrase`
/// (the store has no separate authentication step; only `Load` is
/// biometric-gated in both ports).
#[cfg(any(target_os = "macos", test))]
pub fn save_touch_id_passphrase(
    vault: &Path,
    items: &dyn BiometricItemStore,
    passphrase: &[u8],
) -> Result<(), String> {
    let vault = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    items
        .save(vault, passphrase)
        .map_err(|error| format!("save Touch ID unlock item: {error}"))
}

/// Removes the Touch ID unlock item for a vault, mirroring Go's
/// `session.ClearBiometricPassphrase`. An absent item is success in both ports;
/// callers still treat a failure as a warning, as the Go CLI's
/// `auth set passphrase` only logs it.
#[cfg(any(target_os = "macos", test))]
pub fn clear_touch_id_passphrase(
    vault: &Path,
    items: &dyn BiometricItemStore,
) -> Result<(), String> {
    let vault = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    items
        .delete(vault)
        .map_err(|error| format!("could not remove Touch ID unlock item: {error}"))
}

/// Returns whether a macOS process is attached to an Aqua GUI session.
/// Touch ID prompts cannot be shown from SSH, daemon, or CI contexts.
#[allow(dead_code)]
pub fn gui_session_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/bin/launchctl")
            .arg("managername")
            .output()
            .map(|output| {
                output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "Aqua"
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Parses the duration syntax accepted by Go's `time.ParseDuration` for CLI
/// session TTLs. Fractions are preserved without floating point rounding.
pub fn parse_ttl_override(value: &str) -> Result<Option<Duration>, String> {
    let nanos = symvault_core::config::parse_go_duration(value)
        .map_err(|_| format!("invalid ttl {value:?}"))?;
    if nanos <= 0 {
        return Ok(None);
    }
    Ok(Some(Duration::from_nanos(nanos as u64)))
}

/// Compatibility wrapper for the pre-dispatch CLI call site. New dispatchers
/// should use [`parse_ttl_override`] so Go's non-positive override semantics
/// remain visible as `None`.
#[allow(dead_code)]
pub fn parse_duration(value: &str) -> Result<Duration, String> {
    parse_ttl_override(value)?.ok_or_else(|| "ttl must be greater than zero".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeTouchId {
        available: bool,
        authenticated: Mutex<Vec<(String, Duration)>>,
        error: Option<String>,
    }

    impl TouchId for FakeTouchId {
        fn is_available(&self) -> bool {
            self.available
        }

        fn authenticate(
            &self,
            reason: &str,
            timeout: Duration,
        ) -> Result<(), symvault_core::platform::PlatformError> {
            self.authenticated
                .lock()
                .expect("fake lock")
                .push((reason.to_owned(), timeout));
            match &self.error {
                Some(message) => Err(symvault_core::platform::PlatformError {
                    kind: symvault_core::platform::PlatformErrorKind::Canceled,
                    message: message.clone(),
                }),
                None => Ok(()),
            }
        }
    }

    use symvault_core::keychain_status::KeyringBiometricItems;
    use symvault_core::session::{Keyring, MemoryKeyring};

    const ADDRESS: &str = "symvault-biometric:/fixture/vault|passphrase";

    #[test]
    fn touch_id_load_matches_go_service_and_account() {
        let keyring = MemoryKeyring::new();
        keyring.set(ADDRESS, b"secret").expect("store fixture");
        let touch = FakeTouchId {
            available: true,
            ..Default::default()
        };
        let got = load_touch_id_passphrase(
            Path::new("/fixture/vault"),
            &KeyringBiometricItems(&keyring),
            &touch,
        )
        .expect("load biometric passphrase");
        assert_eq!(&*got, b"secret");
        let calls = touch.authenticated.lock().expect("fake lock");
        assert_eq!(&*calls, &[(BIOMETRIC_REASON.to_owned(), BIOMETRIC_TIMEOUT)]);
    }

    #[test]
    fn touch_id_does_not_read_items_when_unavailable() {
        let touch = FakeTouchId::default();
        let keyring = MemoryKeyring::new();
        let error = load_touch_id_passphrase(
            Path::new("/fixture/vault"),
            &KeyringBiometricItems(&keyring),
            &touch,
        )
        .expect_err("unavailable touch id");
        assert_eq!(error, "Touch ID unlock is unavailable on this system");
    }

    /// Go learns the item is missing before it shows the prompt.
    #[test]
    fn touch_id_unconfigured_vault_never_prompts() {
        let keyring = MemoryKeyring::new();
        let touch = FakeTouchId {
            available: true,
            ..Default::default()
        };
        let error = load_touch_id_passphrase(
            Path::new("/fixture/vault"),
            &KeyringBiometricItems(&keyring),
            &touch,
        )
        .expect_err("nothing stored");
        assert_eq!(error, "Touch ID unlock is not configured for this vault");
        assert!(touch.authenticated.lock().expect("fake lock").is_empty());
    }

    /// The value is the raw passphrase: nothing a go-keyring wrapper would
    /// have trimmed or decoded may change on the way through.
    #[test]
    fn touch_id_passphrase_is_raw_bytes_both_ways() {
        let keyring = MemoryKeyring::new();
        let items = KeyringBiometricItems(&keyring);
        let touch = FakeTouchId {
            available: true,
            ..Default::default()
        };
        for secret in [
            b" padded \n".as_slice(),
            b"go-keyring-base64 without colon".as_slice(),
            b"\xff\xfe".as_slice(),
        ] {
            save_touch_id_passphrase(Path::new("/fixture/vault"), &items, secret)
                .expect("save biometric passphrase");
            assert_eq!(keyring.get(ADDRESS).expect("stored"), secret);
            let got = load_touch_id_passphrase(Path::new("/fixture/vault"), &items, &touch)
                .expect("load biometric passphrase");
            assert_eq!(&*got, secret);
        }
    }

    /// Items written by earlier Rust builds (go-keyring wrapper under the same
    /// service/account) must not be returned as the passphrase: that made the
    /// Touch ID prompt succeed and the vault then fail with a generic error.
    /// They are reported, left untouched, and a fresh save replaces them.
    #[test]
    fn touch_id_legacy_rust_wrapped_item_is_reported_not_returned_or_rewritten() {
        let touch = FakeTouchId {
            available: true,
            ..Default::default()
        };
        for legacy in [
            b"go-keyring-base64:c2VjcmV0".as_slice(),
            b"go-keyring-encoded:736563726574".as_slice(),
        ] {
            let keyring = MemoryKeyring::new();
            let items = KeyringBiometricItems(&keyring);
            keyring.set(ADDRESS, legacy).expect("store legacy item");
            let error = load_touch_id_passphrase(Path::new("/fixture/vault"), &items, &touch)
                .expect_err("legacy wrapper item");
            assert_eq!(error, LEGACY_TOUCH_ID_ITEM_ERROR);
            assert!(!error.contains("c2VjcmV0") && !error.contains("736563726574"));
            assert!(error.contains("symvault auth set touchid"));
            // No silent rewrite or decode.
            assert_eq!(keyring.get(ADDRESS).expect("still stored"), legacy);
            // The remedy works: saving the raw passphrase replaces the item.
            save_touch_id_passphrase(Path::new("/fixture/vault"), &items, b"secret")
                .expect("replace legacy item");
            let got = load_touch_id_passphrase(Path::new("/fixture/vault"), &items, &touch)
                .expect("load replaced item");
            assert_eq!(&*got, b"secret");
        }
    }

    #[test]
    fn clear_touch_id_passphrase_removes_saved_item_and_is_idempotent() {
        let keyring = MemoryKeyring::new();
        let items = KeyringBiometricItems(&keyring);
        save_touch_id_passphrase(Path::new("/fixture/vault"), &items, b"secret")
            .expect("save biometric passphrase");
        clear_touch_id_passphrase(Path::new("/fixture/vault"), &items)
            .expect("clear biometric passphrase");
        assert!(matches!(
            keyring.get(ADDRESS).expect_err("item removed"),
            symvault_core::session::SessionError::NotFound
        ));
        clear_touch_id_passphrase(Path::new("/fixture/vault"), &items)
            .expect("clearing an absent item succeeds, as in Go");
    }

    #[test]
    fn duration_parser_matches_go_common_forms() {
        assert_eq!(
            parse_ttl_override("30m").unwrap(),
            Some(Duration::from_secs(30 * 60))
        );
        assert_eq!(
            parse_ttl_override("1h30m").unwrap(),
            Some(Duration::from_secs(90 * 60))
        );
        assert_eq!(
            parse_ttl_override("1.5s").unwrap(),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            parse_ttl_override(".5s").unwrap(),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            parse_ttl_override("1.s").unwrap(),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            parse_ttl_override("1μs").unwrap(),
            Some(Duration::from_micros(1))
        );
        assert_eq!(parse_ttl_override("0s").unwrap(), None);
        assert_eq!(parse_ttl_override("-1m").unwrap(), None);
        assert!(parse_ttl_override("15").is_err());
        assert!(parse_ttl_override(" 30m").is_err());
    }
}
