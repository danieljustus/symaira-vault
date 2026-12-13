//! The iOS LocalAuthentication backend and the application-state seams
//! (design §7.5.2, §7.5.2a).
//!
//! Compiled for `target_os = "ios"` and, for type-checking only, with the
//! internal `ios-shim-check` feature on a macOS host (`cargo check -p
//! symvault-platform --features ios-shim-check`). The framework link attributes
//! are iOS-only, so the feature build never tries to link UIKit.
//!
//! Contract, mirroring the macOS module in [`crate::local_auth`]:
//!
//! * `canEvaluatePolicy:` never prompts.
//! * `evaluatePolicy:` shows the system sheet attributed to this signed process.
//!   The reply block runs on a private queue, records only a code, and never
//!   calls back into Rust state.
//! * The deadline is the caller's (60 s compiled constant in the gate). On
//!   expiry this module calls `invalidate()` on the context it owns, which
//!   dismisses the sheet; `evaluatePolicy:` then replies `LAError.appCancel`
//!   (design §7.5.2a: `invalidate()` is the only cancellation mechanism).
//! * Leaving the foreground invalidates the same context. The observer is
//!   registered on the system notification centre — not a host callback — so a
//!   host cannot suppress the sheet by claiming the app is still active, and it
//!   bumps [`background_generation`] so a grant that raced the transition can be
//!   discarded instead of rendered into an app-switcher snapshot.
//!
//! The in-flight context is held in one process-wide slot with a manual retain:
//! `LAContext` is a thread-safe Objective-C object, but `Retained<AnyObject>` is
//! deliberately neither `Send` nor `Sync`, so the slot stores the raw pointer
//! and owns one reference to it. Every access is under the slot's mutex, the
//! pointer is only dereferenced while the slot holds the retain, and the retain
//! is balanced before the pointer is cleared.

use std::ffi::{CString, c_int};
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyObject, Bool};
use objc2::{class, msg_send};

use crate::presence::{ApprovalFailure, ApprovalPolicy, BackendFailure, PresenceBackend, la_error};

#[cfg(target_os = "ios")]
#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}
#[cfg(target_os = "ios")]
#[link(name = "UIKit", kind = "framework")]
unsafe extern "C" {}
#[cfg(target_os = "ios")]
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

unsafe extern "C" {
    /// Non-zero on the process's main thread. Available in libSystem on both
    /// iOS and macOS, so the type-check build links the same symbol.
    fn pthread_main_np() -> c_int;
}

/// Why a pending context was invalidated, so the caller can tell a deadline
/// from a background transition.
const CAUSE_NONE: u8 = 0;
const CAUSE_DEADLINE: u8 = 1;
const CAUSE_BACKGROUND: u8 = 2;

static INVALIDATION_CAUSE: AtomicU8 = AtomicU8::new(CAUSE_NONE);
static BACKGROUND_GENERATION: AtomicU64 = AtomicU64::new(0);
/// How many `addObserverForName:…` calls this process performed. Stays `1`: the
/// observer lives for the process lifetime, and a second call is a no-op.
static BACKGROUND_OBSERVER_REGISTRATIONS: AtomicU32 = AtomicU32::new(0);

/// The one context an approval is currently evaluating, with the +1 retain the
/// slot owns (`None`: no evaluation is in flight).
static IN_FLIGHT: Mutex<Option<InFlight>> = Mutex::new(None);

struct InFlight(*const AnyObject);

// SAFETY: the slot owns one retain on the object while the pointer is present.
// `LAContext.invalidate()` is documented as thread-safe, the pointer is only
// dereferenced while the slot holds the retain, and both the store and the
// clear run under this mutex.
unsafe impl Send for InFlight {}

/// The result of one `evaluatePolicy:` call.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ShimOutcome {
    Authenticated,
    /// LocalAuthentication replied with an `LAError` code.
    Rejected {
        code: i64,
    },
    /// Our deadline expired; `invalidate()` dismissed the sheet.
    TimedOut,
    /// The application left the foreground while the sheet was open.
    Backgrounded,
    /// No context could be created or the policy cannot be evaluated here.
    NotEvaluable,
}

fn context() -> Retained<AnyObject> {
    // SAFETY: `+[LAContext new]` returns a retained, initialised object.
    unsafe { msg_send![class!(LAContext), new] }
}

fn ns_string(value: &str) -> Retained<AnyObject> {
    let value = CString::new(value.replace('\0', "")).expect("NUL removed");
    // SAFETY: `stringWithUTF8String:` copies the NUL-terminated UTF-8 bytes; the
    // returned autoreleased string is retained by objc2.
    unsafe { msg_send![class!(NSString), stringWithUTF8String: value.as_ptr()] }
}

/// `canEvaluatePolicy:error:` (biometrics policy 1, device owner policy 2).
fn can_evaluate_raw(policy: isize) -> bool {
    autoreleasepool(|_| {
        let context = context();
        let mut error: *mut AnyObject = std::ptr::null_mut();
        let error: *mut *mut AnyObject = &mut error;
        // SAFETY: the error out-parameter may be NULL and is written by the
        // framework; `canEvaluatePolicy:` never shows UI.
        let ok: Bool = unsafe { msg_send![&*context, canEvaluatePolicy: policy, error: error] };
        ok.as_bool()
    })
}

fn clear_in_flight() {
    let mut slot = IN_FLIGHT.lock().unwrap_or_else(|poisoned| {
        // A panic while the lock was held cannot leave a half-written pointer:
        // the slot is only ever moved in or taken out.
        poisoned.into_inner()
    });
    if let Some(InFlight(pointer)) = slot.take() {
        // SAFETY: the slot owned exactly one retain of this pointer; rebuilding
        // the `Retained` balances it.
        drop(unsafe { Retained::from_raw(pointer.cast_mut()) });
    }
}

fn store_in_flight(context: &Retained<AnyObject>) {
    let raw = Retained::as_ptr(context);
    // SAFETY: `context` is a live retained object; the extra retain becomes the
    // slot's own reference and is released by `clear_in_flight`.
    let owned = unsafe { Retained::retain(raw.cast_mut()) }.expect("live context");
    let mut slot = IN_FLIGHT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // A previous evaluation that never cleared (a contained panic) is balanced
    // here: two sheets cannot overlap, because the gate's single flight forbids
    // a second call.
    if let Some(InFlight(previous)) = slot.take() {
        // SAFETY: as in `clear_in_flight`.
        drop(unsafe { Retained::from_raw(previous.cast_mut()) });
    }
    *slot = Some(InFlight(Retained::as_ptr(&owned)));
    // The slot owns the +1 now.
    std::mem::forget(owned);
}

/// Invalidates the context an approval is evaluating, recording why.
fn invalidate(cause: u8) {
    INVALIDATION_CAUSE.store(cause, Ordering::SeqCst);
    let slot = IN_FLIGHT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(InFlight(pointer)) = slot.as_ref() {
        // SAFETY: the slot holds a retain for as long as the pointer is present,
        // so the object is alive here; `invalidate()` takes no arguments and is
        // thread-safe. It neither frees the context nor touches Rust state.
        let () = unsafe { msg_send![*pointer, invalidate] };
    }
}

/// `evaluatePolicy:localizedReason:reply:` bounded by `timeout`.
pub(crate) fn evaluate(policy: isize, reason: &str, timeout: Duration) -> ShimOutcome {
    autoreleasepool(|_| {
        if !can_evaluate_raw(policy) {
            return ShimOutcome::NotEvaluable;
        }
        INVALIDATION_CAUSE.store(CAUSE_NONE, Ordering::SeqCst);
        let context = context();
        // Publish the retained context *before* the sheet is presented, and
        // re-check the transition afterwards: a `didEnterBackground` that lands
        // between the two would otherwise bump the generation while the slot was
        // still empty, leaving a sheet nobody can invalidate (review A1).
        let generation = BACKGROUND_GENERATION.load(Ordering::SeqCst);
        store_in_flight(&context);
        if BACKGROUND_GENERATION.load(Ordering::SeqCst) != generation || !application_active() {
            invalidate(CAUSE_BACKGROUND);
            clear_in_flight();
            return ShimOutcome::Backgrounded;
        }
        let reason_text = ns_string(reason);
        let (sender, receiver) = mpsc::sync_channel::<i64>(1);
        let reply = RcBlock::new(move |success: Bool, error: *mut AnyObject| {
            let code = if success.as_bool() {
                0
            } else if error.is_null() {
                i64::MIN
            } else {
                // SAFETY: the NSError is valid for the duration of the block.
                let code: isize = unsafe { msg_send![&*error, code] };
                i64::try_from(code).unwrap_or(i64::MIN)
            };
            let _ = sender.try_send(code);
        });
        // SAFETY: the reply block is copied by LocalAuthentication and called
        // once on a private queue; this thread only waits for the code.
        let () = unsafe {
            msg_send![&*context, evaluatePolicy: policy, localizedReason: &*reason_text, reply: &*reply]
        };
        let outcome = match receiver.recv_timeout(timeout) {
            Ok(0) => ShimOutcome::Authenticated,
            Ok(code) => {
                if code == la_error::APP_CANCEL
                    && INVALIDATION_CAUSE.load(Ordering::SeqCst) == CAUSE_BACKGROUND
                {
                    ShimOutcome::Backgrounded
                } else {
                    ShimOutcome::Rejected { code }
                }
            }
            Err(_) => match INVALIDATION_CAUSE.load(Ordering::SeqCst) {
                // A background transition can win the race with our own wait;
                // report the transition, not a timeout the person never caused.
                CAUSE_BACKGROUND => ShimOutcome::Backgrounded,
                _ => {
                    // Dismisses the sheet; the pending reply then reports into
                    // the dropped channel. `invalidate()` is the one
                    // cancellation mechanism (design §7.5.2a).
                    invalidate(CAUSE_DEADLINE);
                    ShimOutcome::TimedOut
                }
            },
        };
        clear_in_flight();
        outcome
    })
}

/// The real LocalAuthentication backend for iOS.
#[derive(Debug, Default)]
pub(crate) struct IosLocalAuthentication;

impl PresenceBackend for IosLocalAuthentication {
    fn can_evaluate(&self, policy: ApprovalPolicy) -> bool {
        can_evaluate_raw(policy.raw_policy())
    }

    fn evaluate(
        &self,
        policy: ApprovalPolicy,
        reason: &str,
        timeout: Duration,
    ) -> Result<(), BackendFailure> {
        match evaluate(policy.raw_policy(), reason, timeout) {
            ShimOutcome::Authenticated => Ok(()),
            ShimOutcome::TimedOut => Err(BackendFailure::TimedOut),
            ShimOutcome::NotEvaluable => {
                Err(BackendFailure::Refused(ApprovalFailure::NOT_EVALUABLE))
            }
            ShimOutcome::Backgrounded => Err(BackendFailure::Refused(ApprovalFailure {
                code: la_error::SYSTEM_CANCEL,
                // The one synthetic name: the sheet was cancelled by the system
                // because the app went to the background, not by the person.
                name: "backgrounded",
            })),
            ShimOutcome::Rejected { code } => {
                Err(BackendFailure::Refused(ApprovalFailure::new(code)))
            }
        }
    }
}

/// Whether the caller runs on the UI thread.
pub(crate) fn on_main_thread() -> bool {
    // SAFETY: `pthread_main_np` takes no arguments and cannot fail.
    unsafe { pthread_main_np() != 0 }
}

/// Whether the host application is currently in the foreground.
pub(crate) fn application_active() -> bool {
    autoreleasepool(|_| {
        // SAFETY: `+[UIApplication sharedApplication]` is a class-method lookup
        // and `applicationState` a readonly integer property; neither allocates
        // Rust-owned memory or calls back into Rust.
        let application: *mut AnyObject =
            unsafe { msg_send![class!(UIApplication), sharedApplication] };
        if application.is_null() {
            return false;
        }
        // SAFETY: the pointer is the shared application object. UIApplication's
        // readonly state property is what design §7.5.2a requires at entry; the
        // read is an integer load and does not show UI.
        let state: isize = unsafe { msg_send![application, applicationState] };
        // UIApplicationStateActive == 0, Inactive == 1, Background == 2.
        state == 0
    })
}

/// The number of background transitions observed by this process.
pub(crate) fn background_generation() -> u64 {
    BACKGROUND_GENERATION.load(Ordering::SeqCst)
}

/// The number of notification observers this process registered.
///
/// Exactly `0` before [`install_background_observer`] runs and `1` afterwards:
/// the registration is process-wide, so a second call must not add a second
/// observer. A device or simulator test asserts this value; a desktop host can
/// only assert that the entry point was reached
/// (`symvault_platform::mobile::background_observer_installations`).
pub(crate) fn background_observer_registrations() -> u32 {
    BACKGROUND_OBSERVER_REGISTRATIONS.load(Ordering::SeqCst)
}

/// Registers the `didEnterBackground` observer once per process.
///
/// The observer is retained by the notification centre for the process
/// lifetime; the block only bumps the generation and invalidates the in-flight
/// context, so there is nothing to unregister (an embedded app has one
/// lifetime).
///
/// Delivery is pinned to the main queue: `UIApplicationDidEnterBackgroundNotification`
/// is posted on the main thread, and a UIKit-adjacent transition must be
/// handled there rather than on whichever thread happened to register. Adding
/// an observer is itself thread-safe, so F23 may call this from its worker
/// thread and still get main-thread delivery.
pub(crate) fn install_background_observer() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let block = RcBlock::new(move |_notification: *mut AnyObject| {
            BACKGROUND_GENERATION.fetch_add(1, Ordering::SeqCst);
            invalidate(CAUSE_BACKGROUND);
        });
        autoreleasepool(|_| {
            let name = ns_string("UIApplicationDidEnterBackgroundNotification");
            // SAFETY: `+[NSNotificationCenter defaultCenter]` and
            // `+[NSOperationQueue mainQueue]` return shared singletons;
            // `addObserverForName:object:queue:usingBlock:` copies the block,
            // delivers it on the main queue and returns an opaque token we
            // intentionally do not use (the registration lives for the process).
            let centre: *mut AnyObject =
                unsafe { msg_send![class!(NSNotificationCenter), defaultCenter] };
            // SAFETY: as above; `mainQueue` returns the shared singleton.
            let main_queue: *mut AnyObject =
                unsafe { msg_send![class!(NSOperationQueue), mainQueue] };
            let queue = if main_queue.is_null() {
                None
            } else {
                // SAFETY: the shared main queue outlives the process.
                Some(unsafe { &*main_queue })
            };
            // SAFETY: see the registration contract above; `name` and `block` are
            // alive for the call and the centre copies the block.
            let token: *mut AnyObject = unsafe {
                msg_send![
                    centre,
                    addObserverForName: &*name,
                    object: None::<&AnyObject>,
                    queue: queue,
                    usingBlock: &*block
                ]
            };
            if !token.is_null() {
                BACKGROUND_OBSERVER_REGISTRATIONS.fetch_add(1, Ordering::SeqCst);
            }
        });
        // The centre owns its copy; this +1 lives for the process lifetime.
        std::mem::forget(block);
    });
}
