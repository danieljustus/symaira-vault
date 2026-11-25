//! Host-state seams an embedded library needs on iOS (design §7.5.2, §7.5.2a).
//!
//! The FFI ABI is a blocking C call, so the thread and the application state it
//! runs in decide whether a value may be released at all:
//!
//! * **Thread.** F23 must run off the main thread; the core checks it first and
//!   refuses with `invalid_thread` before a prompt or a read. On iOS the check is
//!   `pthread_main_np()`; every other platform answers `false`, because a
//!   desktop host that calls the library from its main thread is not a UI freeze
//!   and the desktop surfaces carry their own gate rules.
//! * **Application state.** F23 requires an active application at entry and
//!   again after the approval, so a value is never returned into a background
//!   snapshot (design §7.5.2a). Only iOS has that state; elsewhere it is `true`.
//! * **Background invalidation.** The iOS backend observes
//!   `UIApplicationDidEnterBackgroundNotification` — a system notification, not
//!   a host callback — and invalidates the in-flight `LAContext`, which makes the
//!   pending `evaluatePolicy:` reply `LAError.appCancel`. The generation counter
//!   below is what lets the FFI discard a grant that raced the transition.
//!
//! Nothing here is a gate: the presence evaluation itself lives in
//! [`crate::presence`], and the refusal mapping is the one every surface uses.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use symvault_core::gate::GateApprover;

/// How often the production entry point below was called. Counting is
/// platform-independent so a host without iOS can still prove that the FFI
/// reaches it before it reads any application state (see
/// [`install_background_observer`]).
static INSTALL_CALLS: AtomicU64 = AtomicU64::new(0);

/// Returns whether the calling thread is the process's main thread.
///
/// `false` on every platform without an iOS-style UI thread rule; the iOS answer
/// comes from `pthread_main_np()` in the shim.
#[must_use]
pub fn on_main_thread() -> bool {
    #[cfg(target_os = "ios")]
    {
        crate::ios_shim::on_main_thread()
    }
    #[cfg(not(target_os = "ios"))]
    {
        false
    }
}

/// Returns whether the host application is in the foreground right now.
///
/// `true` where the platform has no application lifecycle (macOS, Linux): the
/// predicate exists for the iOS snapshot rule, not to gate a desktop call.
#[must_use]
pub fn application_active() -> bool {
    #[cfg(target_os = "ios")]
    {
        crate::ios_shim::application_active()
    }
    #[cfg(not(target_os = "ios"))]
    {
        true
    }
}

/// Monotonic counter bumped every time the application leaves the foreground.
///
/// A caller reads it before the approval and compares afterwards; a change means
/// the answer arrived across a background transition and must be discarded
/// (design §7.5.2a). It stays `0` on platforms without the notification.
#[must_use]
pub fn background_generation() -> u64 {
    #[cfg(target_os = "ios")]
    {
        crate::ios_shim::background_generation()
    }
    #[cfg(not(target_os = "ios"))]
    {
        0
    }
}

/// Registers the background observer once per process. Idempotent; a no-op off
/// iOS, where there is no notification to observe.
///
/// The FFI calls this through its host seam **before** its first
/// application-state or generation read (design §7.5.2a). It is safe to call
/// from a worker thread: the notification centre is thread-safe, and the shim
/// registers the block on the main queue so a `didEnterBackground` transition
/// is handled on the thread that posted it.
pub fn install_background_observer() {
    INSTALL_CALLS.fetch_add(1, Ordering::SeqCst);
    #[cfg(target_os = "ios")]
    crate::ios_shim::install_background_observer();
}

/// How often [`install_background_observer`] was called in this process.
///
/// Deliberately available on every platform: a host without iOS can prove that
/// the production FFI host reaches this entry point (and that it does so before
/// reading any state), while the number of *registrations* below is the iOS
/// fact that only a device or simulator can assert.
#[must_use]
pub fn background_observer_installations() -> u64 {
    INSTALL_CALLS.load(Ordering::SeqCst)
}

/// How many notification registrations the iOS shim actually performed.
///
/// `0` off iOS, where the shim is not compiled. On iOS it stays `1` however
/// often [`install_background_observer`] is called, because the process
/// registers exactly one observer for its lifetime.
#[must_use]
pub fn background_observer_registrations() -> u32 {
    #[cfg(target_os = "ios")]
    {
        crate::ios_shim::background_observer_registrations()
    }
    #[cfg(not(target_os = "ios"))]
    {
        0
    }
}

/// The presence approver the embedded library presents its sheets with.
///
/// iOS gets LocalAuthentication through the shim; every other platform has no
/// primitive here and answers `approval_unavailable`, so a host that links this
/// library on a desktop cannot accidentally get an approval it did not ask for.
#[must_use]
pub fn gate_approver() -> Arc<dyn GateApprover> {
    #[cfg(target_os = "ios")]
    {
        Arc::new(crate::presence::SystemPresenceApprover::new(
            crate::ios_shim::IosLocalAuthentication,
        ))
    }
    #[cfg(not(target_os = "ios"))]
    {
        Arc::new(crate::presence::SystemPresenceApprover::new(
            crate::presence::UnavailablePresence,
        ))
    }
}
