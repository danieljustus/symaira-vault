//! Platform seam crate. Native implementations belong here, not in core.
#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

// Design §8.2 item 1: `cargo build --release -p symvault-cli --bin symvault
// --features approver-test-double` must fail. The feature compiles scripted
// approval doubles, which is exactly the property a release build must not
// have, so it is refused at compile time and not by a runtime switch. A debug
// build (`cargo test --features approver-test-double`) is unaffected.
#[cfg(all(feature = "approver-test-double", not(debug_assertions)))]
compile_error!(
    "feature `approver-test-double` is a test double and must never be enabled in a release build (design §8.2 item 1)"
);

pub mod approval;
pub mod bundle_path;
pub mod concealed_clipboard;
pub mod desktop_commands;
pub mod get_clipboard;
pub mod go_exec;
pub mod mobile;
pub mod presence;
pub mod requester;
#[cfg(feature = "approver-test-double")]
pub mod test_doubles;
mod text_clipboard;
pub use bundle_path::{
    BundlePathError, WRAPPER_BUNDLE_NAME, WRAPPER_IDENTIFIER, bundle_reexec_path,
    current_wrapper_bundle, executable_path, wrapper_bundle_for_executable,
};
pub use concealed_clipboard::{
    ConcealedPasteboard, PasteboardBackend, PasteboardClear, PasteboardWrite,
    native_concealed_pasteboard,
};
pub use presence::{
    ApprovalGrant, ApprovalPolicy, ApprovalRefusal, ApprovalRequest, PresenceApprover,
    native_gate_approver, native_presence_approver,
};
pub use requester::{RequesterIdentity, RequesterVerifier, parent_requester};
pub use text_clipboard::{
    OwnedClipboardHandle, OwnedTextClipboard, native_command_clipboard, native_text_clipboard,
};
mod focus;
/// The iOS presence backend and application-state seams (design §7.5.2a).
///
/// `ios-shim-check` compiles the same module on a macOS host so its Objective-C
/// message sends are type-checked without an iOS toolchain; the framework link
/// attributes stay iOS-only, so that build never links UIKit. The feature
/// changes nothing else and is refused in a release build below. Elsewhere
/// (Linux CI runs `--all-features`) the Objective-C crates are not dependencies,
/// so the feature compiles nothing there.
#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ios-shim-check")
))]
#[allow(unsafe_code)]
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
mod ios_shim;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod local_auth;
#[cfg(target_os = "macos")]
pub use local_auth::{PresenceDecision, evaluate_presence, evaluate_presence_retaining};
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_keychain;
#[cfg(target_os = "macos")]
pub use macos_keychain::SecurityBiometricItems;
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
mod os_keyring;
#[cfg(target_os = "macos")]
pub use macos::{MacOsDaemon, MacOsKeyring, MacOsPlatform, MacOsTouchId};
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub use os_keyring::OsKeyring;

pub use symvault_core::persistent_quota::{
    NativeQuotaPlatform, QUOTA_FILE_NAME, QuotaCounter, QuotaError, QuotaPlatform,
};
pub use symvault_core::platform::*;
pub use symvault_core::quota::AgentRateLimiter;
pub use symvault_core::session::{
    Clock, Keyring, MemoryKeyring, NativeKeyring, SessionError, SessionManager, SystemClock,
};

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Native automated typing for this OS. Linux uses the command adapters in
/// [`desktop_commands`]; their tool routing is proven with injected and
/// fake-tool hosts only, not against a live desktop session. Other systems
/// fail closed.
#[must_use]
pub fn native_autotype() -> Arc<dyn Autotype> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsPlatform)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(desktop_commands::LinuxAutotype::new(Arc::new(
            desktop_commands::SystemHost::new(),
        )))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Arc::new(UnavailablePlatform)
    }
}

/// OS-keyring wrapper with the same process-lifetime memory fallback as Go.
/// A missing credential is an ordinary cache miss; provider failures activate
/// the fallback and all later operations stay in memory.
pub struct FallbackKeyring {
    primary: Arc<dyn Keyring>,
    fallback: Arc<MemoryKeyring>,
    active: AtomicBool,
}

impl FallbackKeyring {
    #[must_use]
    pub fn new(primary: Arc<dyn Keyring>, start_in_fallback: bool) -> Arc<Self> {
        Arc::new(Self {
            primary,
            fallback: Arc::new(MemoryKeyring::new()),
            active: AtomicBool::new(start_in_fallback),
        })
    }

    #[must_use]
    pub fn is_fallback_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    fn activate(&self) {
        self.active.store(true, Ordering::Release);
    }
}

impl Keyring for FallbackKeyring {
    fn get(&self, key: &str) -> Result<Vec<u8>, SessionError> {
        if self.is_fallback_active() {
            return self.fallback.get(key);
        }
        match self.primary.get(key) {
            Ok(value) => Ok(value),
            Err(SessionError::NotFound) => Err(SessionError::NotFound),
            Err(_) => {
                self.activate();
                self.fallback.get(key)
            }
        }
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<(), SessionError> {
        if self.is_fallback_active() {
            return self.fallback.set(key, value);
        }
        match self.primary.set(key, value) {
            Ok(()) => Ok(()),
            Err(_) => {
                self.activate();
                self.fallback.set(key, value)
            }
        }
    }

    fn delete(&self, key: &str) -> Result<(), SessionError> {
        if self.is_fallback_active() {
            return self.fallback.delete(key);
        }
        match self.primary.delete(key) {
            Ok(()) | Err(SessionError::NotFound) => Ok(()),
            Err(_) => {
                self.activate();
                self.fallback.delete(key)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct Fake {
        typed: Mutex<Vec<String>>,
        notices: Mutex<Vec<(String, String)>>,
    }
    impl Autotype for Fake {
        fn type_text(&self, text: &str) -> Result<(), PlatformError> {
            self.typed.lock().unwrap().push(text.to_owned());
            Ok(())
        }
    }
    impl Notifier for Fake {
        fn notify(&self, title: &str, message: &str) -> Result<(), PlatformError> {
            self.notices
                .lock()
                .unwrap()
                .push((title.into(), message.into()));
            Ok(())
        }
    }

    struct FailingKeyring;
    impl Keyring for FailingKeyring {
        fn get(&self, _: &str) -> Result<Vec<u8>, SessionError> {
            Err(SessionError::NotFound)
        }
        fn set(&self, _: &str, _: &[u8]) -> Result<(), SessionError> {
            Err(SessionError::Keyring("unavailable".into()))
        }
        fn delete(&self, _: &str) -> Result<(), SessionError> {
            Err(SessionError::Keyring("unavailable".into()))
        }
    }

    #[test]
    fn injected_adapters_receive_exact_bytes_and_arguments() {
        let fake = Fake::default();
        fake.type_text("a\0b").unwrap();
        fake.notify("title", "message").unwrap();
        assert_eq!(fake.typed.lock().unwrap().as_slice(), ["a\0b"]);
        assert_eq!(
            fake.notices.lock().unwrap().as_slice(),
            [("title".into(), "message".into())]
        );
    }

    #[test]
    fn unavailable_native_is_not_reported_as_success() {
        let native = UnavailablePlatform;
        let error = native.type_text("secret").unwrap_err();
        assert_eq!(error.kind, PlatformErrorKind::Unavailable);
        assert!(
            native
                .prompt("unlock", true, Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn quota_wrapper_uses_platform_lock_and_persists() {
        let dir =
            std::env::temp_dir().join(format!("symvault-platform-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let q = QuotaCounter::new(&dir).unwrap();
        assert_eq!(q.increment("read_entry").unwrap(), 1);
        assert_eq!(q.check("read_entry", 2).unwrap(), (true, 1));
        drop(q);
        let q = QuotaCounter::new(&dir).unwrap();
        assert_eq!(q.check("read_entry", 2).unwrap(), (true, 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn session_keyring_is_injected_and_native_is_explicit() {
        let keyring: Arc<MemoryKeyring> = Arc::new(MemoryKeyring::new());
        let session = SessionManager::with_system_clock(keyring);
        session
            .save_passphrase(
                "/isolated/vault",
                b"bytes",
                Duration::from_secs(60),
                Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(
            session.load_passphrase("/isolated/vault").unwrap(),
            b"bytes"
        );
        assert!(NativeKeyring.get("anything").is_err());
    }

    #[test]
    fn fallback_keyring_switches_on_provider_failure_but_not_cache_miss() {
        let fallback = FallbackKeyring::new(Arc::new(FailingKeyring), false);
        assert!(!fallback.is_fallback_active());
        assert!(matches!(
            fallback.get("svc|missing"),
            Err(SessionError::NotFound)
        ));
        assert!(!fallback.is_fallback_active());

        fallback.set("svc|value", b"cached").unwrap();
        assert!(fallback.is_fallback_active());
        assert_eq!(fallback.get("svc|value").unwrap(), b"cached");
        fallback.delete("svc|value").unwrap();
        assert!(matches!(
            fallback.get("svc|value"),
            Err(SessionError::NotFound)
        ));
    }
}
