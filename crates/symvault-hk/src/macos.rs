//! macOS data-protection Keychain adapter (design §4.1, §4.2.6).
//!
//! This is the only place in the Rust core that talks to Security framework.
//! It adds `kSecUseDataProtectionKeychain`, the concrete access group and a
//! `userPresence` `SecAccessControl` for `wrap-key` and the passphrase slots.
//! No test in this crate calls it: tests use `FakeKeychain` exclusively.

use core_foundation_sys::{
    base::{CFGetTypeID, CFRelease, CFTypeRef},
    data::{CFDataGetBytePtr, CFDataGetLength, CFDataGetTypeID, CFDataRef},
    dictionary::{
        CFDictionaryCreate, CFDictionaryRef, kCFTypeDictionaryKeyCallBacks,
        kCFTypeDictionaryValueCallBacks,
    },
    string::{CFStringCreateWithBytes, CFStringRef, kCFStringEncodingUTF8},
};
use objc2::{class, msg_send, rc::Retained, runtime::AnyObject};
use std::{
    ffi::{CString, c_void},
    ptr,
};
use zeroize::Zeroizing;

use crate::{
    error::{Code, HkError, HkResult},
    protocol::{PROMPT_REASON, PresenceGrant, PresencePrompt},
    store::{Accessibility, ItemRef, KeychainBackend, KeychainContext},
};

const ERR_ITEM_NOT_FOUND: i32 = -25300;
const ERR_DUPLICATE_ITEM: i32 = -25299;
const ERR_MISSING_ENTITLEMENT: i32 = -34018;
const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_USER_CANCELLED: i32 = -128;
const ERR_AUTH_CANCELLED: i32 = -25293;
const K_SEC_ACCESS_CONTROL_USER_PRESENCE: usize = 1 << 0;

// The `k*` keys are immutable CFString constants that Security framework
// initialises before the process runs, so reading them is declared `safe`;
// only the calls below keep a per-call contract.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    safe static kSecClass: CFStringRef;
    safe static kSecClassGenericPassword: CFStringRef;
    safe static kSecAttrService: CFStringRef;
    safe static kSecAttrAccount: CFStringRef;
    safe static kSecAttrAccessGroup: CFStringRef;
    safe static kSecAttrAccessible: CFStringRef;
    safe static kSecAttrAccessControl: CFStringRef;
    safe static kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly: CFStringRef;
    safe static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
    safe static kSecValueData: CFStringRef;
    safe static kSecReturnData: CFStringRef;
    safe static kSecReturnAttributes: CFStringRef;
    safe static kSecMatchLimit: CFStringRef;
    safe static kSecMatchLimitOne: CFStringRef;
    safe static kSecUseDataProtectionKeychain: CFStringRef;
    safe static kSecUseAuthenticationContext: CFStringRef;

    fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
    fn SecItemDelete(query: CFDictionaryRef) -> i32;
    fn SecAccessControlCreateWithFlags(
        allocator: *const c_void,
        protection: CFTypeRef,
        flags: usize,
        error: *mut c_void,
    ) -> *const c_void;
}

/// RAII wrapper for the CoreFoundation objects built for one Security call.
struct Query {
    keys: Vec<CFStringRef>,
    values: Vec<CFTypeRef>,
    /// Static Security/CoreFoundation objects must not be released.
    borrowed: Vec<CFTypeRef>,
    dictionary: CFDictionaryRef,
}

impl Query {
    fn new() -> Self {
        Self {
            keys: Vec::new(),
            values: Vec::new(),
            borrowed: Vec::new(),
            dictionary: ptr::null(),
        }
    }

    /// Adds a CFString value owned by this query.
    fn string(&mut self, key: CFStringRef, text: &str) -> HkResult<()> {
        // SAFETY: `text` is valid for `text.len()` bytes during the call; CF copies
        // them into a new string that this query owns and releases in `Drop`.
        let value = unsafe {
            CFStringCreateWithBytes(
                ptr::null(),
                text.as_ptr(),
                text.len() as isize,
                kCFStringEncodingUTF8,
                0,
            )
        };
        if value.is_null() {
            return Err(HkError::new(Code::Io));
        }
        self.push(key, value as CFTypeRef);
        Ok(())
    }

    /// Adds a retained static value (no ownership taken).
    fn constant(&mut self, key: CFStringRef, value: CFTypeRef) {
        self.push(key, value);
        self.borrowed.push(value);
    }

    /// Adds an owned CFType value released with the query.
    fn owned(&mut self, key: CFStringRef, value: CFTypeRef) {
        self.push(key, value);
    }

    /// Adds a CFData value owned by this query.
    fn data(&mut self, key: CFStringRef, bytes: &[u8]) -> HkResult<()> {
        // SAFETY: `bytes` is valid for `bytes.len()` bytes during the call; CF copies
        // them into a new CFData that this query owns and releases in `Drop`.
        let value = unsafe {
            core_foundation_sys::data::CFDataCreate(
                ptr::null(),
                bytes.as_ptr(),
                bytes.len() as isize,
            )
        };
        if value.is_null() {
            return Err(HkError::new(Code::Io));
        }
        self.push(key, value as CFTypeRef);
        Ok(())
    }

    fn push(&mut self, key: CFStringRef, value: CFTypeRef) {
        self.keys.push(key);
        self.values.push(value);
    }

    /// Builds the dictionary after all keys/values are present.
    fn finish(mut self) -> HkResult<Self> {
        // SAFETY: `keys` and `values` have the same length and outlive the call; the
        // CFType callbacks retain every key and value for the dictionary's lifetime.
        let dictionary = unsafe {
            CFDictionaryCreate(
                ptr::null(),
                self.keys.as_ptr().cast(),
                self.values.as_ptr(),
                self.keys.len() as isize,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
        };
        if dictionary.is_null() {
            return Err(HkError::new(Code::Io));
        }
        self.dictionary = dictionary;
        Ok(self)
    }

    /// True values are `kCFBooleanTrue`, retained for the query lifetime.
    fn boolean(&mut self, key: CFStringRef, value: bool) {
        let boolean = if value {
            // SAFETY: reads an immutable CoreFoundation constant.
            unsafe { core_foundation_sys::number::kCFBooleanTrue }
        } else {
            // SAFETY: reads an immutable CoreFoundation constant.
            unsafe { core_foundation_sys::number::kCFBooleanFalse }
        };
        self.constant(key, boolean as CFTypeRef);
    }

    fn as_ptr(&self) -> CFDictionaryRef {
        self.dictionary
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        if !self.dictionary.is_null() {
            // SAFETY: non-null (checked) and owned by this query since `finish`.
            unsafe { CFRelease(self.dictionary as CFTypeRef) };
        }
        for value in &self.values {
            if !self.borrowed.contains(value) {
                // SAFETY: every value not marked borrowed was created by this query
                // (`string`, `data`, `owned`) and is released exactly once, here.
                unsafe { CFRelease(*value) };
            }
        }
    }
}

fn status_error(status: i32) -> HkError {
    match status {
        ERR_ITEM_NOT_FOUND => HkError::new(Code::Locked),
        ERR_INTERACTION_NOT_ALLOWED | ERR_USER_CANCELLED | ERR_AUTH_CANCELLED => {
            HkError::new(Code::InteractionNotAllowed)
        }
        ERR_MISSING_ENTITLEMENT => HkError::new(Code::KeychainHardeningUnavailable),
        _ => HkError::new(Code::Io),
    }
}

fn accessibility(item: &ItemRef) -> CFStringRef {
    match item.accessibility {
        Accessibility::WhenPasscodeSetThisDeviceOnly => {
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        }
        Accessibility::AfterFirstUnlockThisDeviceOnly => {
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
    }
}

/// An `LAContext` carrying symvault's composed reason text. Passing it via
/// `kSecUseAuthenticationContext` makes the ACL prompt name "Symaira Vault"
/// (§4.2.8); the ACL, not a caller boolean, grants presence.
fn presence_context(reason: &str) -> Retained<AnyObject> {
    let reason = CString::new(reason.replace('\0', "")).expect("NUL removed");
    // SAFETY: `+[LAContext new]` returns a +1 object; `Retained` takes that ownership.
    let context: Retained<AnyObject> = unsafe { msg_send![class!(LAContext), new] };
    let ns_reason: Retained<AnyObject> =
        // SAFETY: `reason` is NUL-terminated and alive for the call; NSString copies it.
        unsafe { msg_send![class!(NSString), stringWithUTF8String: reason.as_ptr()] };
    // SAFETY: both objects are retained for the lifetime of this function;
    // `setLocalizedReason:` copies the string into the context.
    unsafe {
        let _: () = msg_send![&*context, setLocalizedReason: &*ns_reason];
    }
    context
}

/// The shipped prompt: one real `LAContext.evaluatePolicy` with symvault's
/// composed reason (§4.2.8). Cancel, denial and unavailable policy all map to
/// `false`, which the engine records once as `approval_denied` and never
/// retries in a loop (N-15). The evaluator is a function pointer so the
/// mapping can be unit-tested without a Touch ID sheet.
pub struct MacOsPresencePrompt {
    evaluate: fn(&str) -> bool,
    /// Production only: evaluates and keeps the approved `LAContext` for the
    /// next presence read (`grant_for_read`). `None` falls back to `grant`.
    evaluate_retaining: Option<RetainingEvaluator>,
}

/// Evaluates presence and returns the decision and the approved `LAContext`.
type RetainingEvaluator = fn(
    &str,
) -> (
    symvault_platform::PresenceDecision,
    Option<Retained<AnyObject>>,
);

impl Default for MacOsPresencePrompt {
    fn default() -> Self {
        Self {
            evaluate: evaluate_policy,
            evaluate_retaining: Some(evaluate_policy_retaining),
        }
    }
}

impl MacOsPresencePrompt {
    /// Test seam: inject an evaluator that returns `false` for cancel/deny.
    #[must_use]
    pub const fn with_evaluator(evaluate: fn(&str) -> bool) -> Self {
        Self {
            evaluate,
            evaluate_retaining: None,
        }
    }
}

impl PresencePrompt for MacOsPresencePrompt {
    fn grant(&self, reason: &str) -> bool {
        let composed = format!("{PROMPT_REASON}: {reason}");
        (self.evaluate)(&composed)
    }

    fn grant_for_read(&self, reason: &str) -> bool {
        self.grant_for_read_decision(reason).approved()
    }

    /// The `LAError` mapping decides whether the person said no (a
    /// `userCancel`/`systemCancel`/app cancel is `Denied`) or no sheet could be
    /// shown at all (`Unavailable`) — issue #1655. The approved `LAContext` is
    /// parked for the one presence-protected read of the same `begin_unlock`.
    fn grant_for_read_decision(&self, reason: &str) -> PresenceGrant {
        let Some(evaluate) = self.evaluate_retaining else {
            return PresenceGrant::from_granted(self.grant(reason));
        };
        clear_unlock_grant();
        let composed = format!("{PROMPT_REASON}: {reason}");
        match evaluate(&composed) {
            (symvault_platform::PresenceDecision::Approved, Some(context)) => {
                UNLOCK_GRANT.with(|slot| *slot.borrow_mut() = Some(context));
                PresenceGrant::Approved
            }
            // An approval always carries the context it authenticated with; a
            // missing one is a failed setup, never a licence for the read.
            (symvault_platform::PresenceDecision::Approved, None) => PresenceGrant::Unavailable,
            (symvault_platform::PresenceDecision::Denied, _) => PresenceGrant::Denied,
            (symvault_platform::PresenceDecision::Unavailable, _) => PresenceGrant::Unavailable,
        }
    }

    fn end_read_grant(&self) {
        clear_unlock_grant();
    }
}

thread_local! {
    /// The `LAContext` approved by `grant_for_read`, waiting for the one
    /// presence-protected read of the same `begin_unlock` on this thread.
    /// Without it that read builds a fresh context and the ACL shows a second
    /// sheet (HK5 run 5, #1652). `begin_unlock` clears it on every exit.
    static UNLOCK_GRANT: std::cell::RefCell<Option<Retained<AnyObject>>> =
        const { std::cell::RefCell::new(None) };
}

fn clear_unlock_grant() {
    UNLOCK_GRANT.with(|slot| slot.borrow_mut().take());
}

/// Hands the approved context to a read that comes from a prompt
/// (`KeychainContext::granted`), at most once. Any other read never uses it.
fn take_unlock_grant(prompted: bool) -> Option<Retained<AnyObject>> {
    if !prompted {
        return None;
    }
    UNLOCK_GRANT.with(|slot| slot.borrow_mut().take())
}

fn evaluate_policy_retaining(
    reason: &str,
) -> (
    symvault_platform::PresenceDecision,
    Option<Retained<AnyObject>>,
) {
    symvault_platform::evaluate_presence_retaining(
        reason,
        std::time::Duration::from_secs(DEFAULT_PRESENCE_TIMEOUT_SECS),
    )
}

fn evaluate_policy(reason: &str) -> bool {
    // The synchronous `evaluatePolicy:localizedReason:error:` selector does
    // not exist on the installed SDK (probe output in hk2b-r3/apple-probes).
    // Reuse the platform's reply-block call with a bounded wait and the SDK's
    // LAError code mapping; no sheet is left pending after a timeout.
    symvault_platform::evaluate_presence(
        reason,
        std::time::Duration::from_secs(DEFAULT_PRESENCE_TIMEOUT_SECS),
    ) == symvault_platform::PresenceDecision::Approved
}

/// One prompt may wait for a human answer (§6.1's default prompt timeout).
const DEFAULT_PRESENCE_TIMEOUT_SECS: u64 = 60;

fn base_query(item: &ItemRef) -> HkResult<Query> {
    let mut query = Query::new();
    query.constant(kSecClass, kSecClassGenericPassword as CFTypeRef);
    query.string(kSecAttrService, &item.service)?;
    query.string(kSecAttrAccount, &item.account)?;
    query.string(kSecAttrAccessGroup, crate::store::ACCESS_GROUP)?;
    query.boolean(kSecUseDataProtectionKeychain, true);
    Ok(query)
}

/// Production backend. The signed helper and CLI carry the group entitlement;
/// an unentitled process receives `-34018` and fails closed.
#[derive(Clone, Copy, Default)]
pub struct SecurityKeychain;

impl KeychainBackend for SecurityKeychain {
    fn read(&self, item: &ItemRef, context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>> {
        // The ACL's userPresence decides; the caller flag is not trusted. A
        // context already approved by this unlock's prompt satisfies the ACL
        // without a second sheet; otherwise the ACL prompts on a fresh one.
        let context = if item.presence {
            Some(
                take_unlock_grant(context.prompted())
                    .unwrap_or_else(|| presence_context(PROMPT_REASON)),
            )
        } else {
            None
        };
        let mut query = base_query(item)?;
        if let Some(context) = &context {
            query.constant(
                kSecUseAuthenticationContext,
                (&**context as *const AnyObject).cast::<c_void>(),
            );
        }
        query.boolean(kSecReturnData, true);
        query.constant(kSecMatchLimit, kSecMatchLimitOne as CFTypeRef);
        let query = query.finish()?;
        let mut result: CFTypeRef = ptr::null();
        // SAFETY: `query` holds a finished dictionary; `result` is a valid out-pointer.
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut result) };
        if status != 0 {
            return Err(status_error(status));
        }
        // SAFETY: `result` is non-null (checked first) and a CFType from SecItemCopyMatching.
        if result.is_null() || unsafe { CFGetTypeID(result) } != unsafe { CFDataGetTypeID() } {
            return Err(HkError::new(Code::Io));
        }
        let data = result as CFDataRef;
        // SAFETY: `data` is a CFData (type checked above); pointer and length describe
        // its buffer, which is copied before the single `CFRelease` of the +1 result.
        let mut bytes = Zeroizing::new(unsafe {
            let pointer = CFDataGetBytePtr(data);
            let length = CFDataGetLength(data) as usize;
            let copy = std::slice::from_raw_parts(pointer, length).to_vec();
            CFRelease(result);
            copy
        });
        crate::store::lock_memory(&mut bytes);
        Ok(bytes)
    }

    fn write(&self, item: &ItemRef, value: &[u8]) -> HkResult<()> {
        let mut add = base_query(item)?;
        add.data(kSecValueData, value)?;
        if item.presence {
            // kSecAttrAccessible and kSecAttrAccessControl are mutually
            // exclusive; the ACL supplies the protection class (I-6).
            // SAFETY: valid protection constant and flag; null allocator and error
            // pointer are allowed. The +1 result is handed to the query via `owned`.
            let access = unsafe {
                SecAccessControlCreateWithFlags(
                    ptr::null(),
                    accessibility(item) as CFTypeRef,
                    K_SEC_ACCESS_CONTROL_USER_PRESENCE,
                    ptr::null_mut(),
                )
            };
            if access.is_null() {
                return Err(HkError::new(Code::Io));
            }
            add.owned(kSecAttrAccessControl, access);
        } else {
            add.constant(kSecAttrAccessible, accessibility(item) as CFTypeRef);
        }
        let add = add.finish()?;
        // SAFETY: `add` holds a finished dictionary; a null result pointer is allowed.
        let status = unsafe { SecItemAdd(add.as_ptr(), ptr::null_mut()) };
        if status == ERR_DUPLICATE_ITEM {
            // Delete-then-add matches HK0 and the HK1 probe; an update keeps
            // the same ACL for an item written by a previous build.
            self.delete(item)?;
            // SAFETY: as above; `add` is still alive.
            let status = unsafe { SecItemAdd(add.as_ptr(), ptr::null_mut()) };
            if status != 0 {
                return Err(status_error(status));
            }
            return Ok(());
        }
        if status != 0 {
            return Err(status_error(status));
        }
        Ok(())
    }

    fn delete(&self, item: &ItemRef) -> HkResult<()> {
        let query = base_query(item)?.finish()?;
        // SAFETY: `query` holds a finished dictionary.
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        if status == 0 || status == ERR_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(status_error(status))
        }
    }

    fn exists(&self, item: &ItemRef) -> HkResult<bool> {
        let mut query = base_query(item)?;
        query.boolean(kSecReturnAttributes, true);
        query.constant(kSecMatchLimit, kSecMatchLimitOne as CFTypeRef);
        let query = query.finish()?;
        let mut result: CFTypeRef = ptr::null();
        // SAFETY: `query` holds a finished dictionary; `result` is a valid out-pointer.
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut result) };
        if !result.is_null() {
            // SAFETY: non-null +1 result of SecItemCopyMatching, released once.
            unsafe { CFRelease(result) };
        }
        match status {
            0 => Ok(true),
            ERR_ITEM_NOT_FOUND => Ok(false),
            _ => Err(status_error(status)),
        }
    }
}
/// Best-effort `mlock` of a secret buffer (§4.2.5). Swap remains a
/// documented residual; a failure never becomes a functional error.
pub fn mlock_buffer(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    // SAFETY: the range is exactly the live, non-empty `bytes` slice; mlock only
    // pins pages and never reads or writes them.
    unsafe {
        let _ = mlock(bytes.as_ptr().cast::<c_void>(), bytes.len());
    }
}

/// Release-build hardening for helper and CLI: no core dumps, no attach.
/// Must be called before any secret is decrypted.
pub fn harden_process() {
    let core = Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `core` is a valid `struct rlimit` for the call; PT_DENY_ATTACH takes
    // no pointers (both null). Neither call touches Rust-managed memory.
    unsafe {
        let _ = setrlimit(RLIMIT_CORE, &core);
        let _ = ptrace(
            PT_DENY_ATTACH,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

const PT_DENY_ATTACH: i32 = 31;
const RLIMIT_CORE: i32 = 4;

#[repr(C)]
struct Rlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

unsafe extern "C" {
    fn mlock(addr: *const c_void, len: usize) -> i32;
    fn setrlimit(resource: i32, limit: *const Rlimit) -> i32;
    fn ptrace(request: i32, pid: i32, address: *mut c_void, data: *mut c_void) -> i32;
}

#[cfg(test)]
mod status_tests {
    use super::{
        ERR_AUTH_CANCELLED, ERR_INTERACTION_NOT_ALLOWED, ERR_ITEM_NOT_FOUND,
        ERR_MISSING_ENTITLEMENT, ERR_USER_CANCELLED, status_error,
    };
    use crate::Code;

    #[test]
    fn security_status_maps_to_distinct_stable_codes() {
        assert_eq!(status_error(ERR_ITEM_NOT_FOUND).code(), Code::Locked);
        assert_eq!(
            status_error(ERR_INTERACTION_NOT_ALLOWED).code(),
            Code::InteractionNotAllowed
        );
        assert_eq!(
            status_error(ERR_USER_CANCELLED).code(),
            Code::InteractionNotAllowed
        );
        assert_eq!(
            status_error(ERR_AUTH_CANCELLED).code(),
            Code::InteractionNotAllowed
        );
        assert_eq!(
            status_error(ERR_MISSING_ENTITLEMENT).code(),
            Code::KeychainHardeningUnavailable
        );
        assert_eq!(status_error(-50).code(), Code::Io);
    }
}

#[cfg(test)]
mod prompt_tests {
    use super::{AnyObject, MacOsPresencePrompt, PROMPT_REASON, Retained, take_unlock_grant};
    use crate::protocol::PresencePrompt;
    use objc2::{class, msg_send};
    use std::cell::Cell;

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    fn deny(reason: &str) -> bool {
        CALLS.with(|calls| calls.set(calls.get() + 1));
        assert!(
            reason.starts_with(PROMPT_REASON),
            "composed reason: {reason}"
        );
        false
    }

    fn allow(reason: &str) -> bool {
        CALLS.with(|calls| calls.set(calls.get() + 1));
        assert!(
            reason.starts_with(PROMPT_REASON),
            "composed reason: {reason}"
        );
        true
    }

    #[test]
    fn cancel_and_deny_map_to_one_refusal_not_a_retry() {
        CALLS.with(|calls| calls.set(0));
        let prompt = MacOsPresencePrompt::with_evaluator(deny);
        // The engine records one denial and stops; it never calls grant again
        // in this flow (N-15).
        assert!(!prompt.grant("P3.5"));
        assert_eq!(CALLS.with(Cell::get), 1);
    }

    #[test]
    fn an_approval_uses_the_symvault_composed_reason() {
        CALLS.with(|calls| calls.set(0));
        let prompt = MacOsPresencePrompt::with_evaluator(allow);
        assert!(prompt.grant("P5"));
        assert_eq!(CALLS.with(Cell::get), 1);
    }

    fn approve_retaining(
        reason: &str,
    ) -> (
        symvault_platform::PresenceDecision,
        Option<Retained<AnyObject>>,
    ) {
        assert!(
            reason.starts_with(PROMPT_REASON),
            "composed reason: {reason}"
        );
        // SAFETY: `+[NSObject new]` returns a retained, initialised object; it
        // stands in for the evaluated LAContext.
        (
            symvault_platform::PresenceDecision::Approved,
            Some(unsafe { msg_send![class!(NSObject), new] }),
        )
    }

    fn refuse_retaining(
        _: &str,
    ) -> (
        symvault_platform::PresenceDecision,
        Option<Retained<AnyObject>>,
    ) {
        (symvault_platform::PresenceDecision::Denied, None)
    }

    fn unavailable_retaining(
        _: &str,
    ) -> (
        symvault_platform::PresenceDecision,
        Option<Retained<AnyObject>>,
    ) {
        (symvault_platform::PresenceDecision::Unavailable, None)
    }

    fn retaining(evaluate: super::RetainingEvaluator) -> MacOsPresencePrompt {
        MacOsPresencePrompt {
            evaluate: deny,
            evaluate_retaining: Some(evaluate),
        }
    }

    #[test]
    fn an_unlock_grant_serves_one_prompted_read_only() {
        let prompt = retaining(approve_retaining);
        assert!(prompt.grant_for_read(PROMPT_REASON));
        // A read that did not come from the prompt never uses the grant.
        assert!(take_unlock_grant(false).is_none());
        assert!(take_unlock_grant(true).is_some());
        // Consumed: a second presence read prompts on a fresh context.
        assert!(take_unlock_grant(true).is_none());
    }

    #[test]
    fn an_unlock_grant_does_not_outlive_its_begin_unlock() {
        let prompt = retaining(approve_retaining);
        assert!(prompt.grant_for_read(PROMPT_REASON));
        prompt.end_read_grant();
        assert!(take_unlock_grant(true).is_none());
        // A refused prompt drops a grant left on the thread before it.
        assert!(prompt.grant_for_read(PROMPT_REASON));
        assert!(!retaining(refuse_retaining).grant_for_read(PROMPT_REASON));
        assert!(take_unlock_grant(true).is_none());
    }

    #[test]
    fn a_cancel_and_an_unusable_policy_are_different_decisions() {
        use super::PresenceGrant;
        assert_eq!(
            retaining(approve_retaining).grant_for_read_decision(PROMPT_REASON),
            PresenceGrant::Approved
        );
        assert_eq!(
            retaining(refuse_retaining).grant_for_read_decision(PROMPT_REASON),
            PresenceGrant::Denied
        );
        assert_eq!(
            retaining(unavailable_retaining).grant_for_read_decision(PROMPT_REASON),
            PresenceGrant::Unavailable
        );
        // The bool-only seam cannot tell a cancel from an unusable policy; it
        // stays fail-closed as `interaction_not_allowed` (#1655).
        assert_eq!(
            MacOsPresencePrompt::with_evaluator(deny).grant_for_read_decision(PROMPT_REASON),
            PresenceGrant::Unavailable
        );
    }

    #[test]
    fn the_test_seam_keeps_the_plain_grant() {
        CALLS.with(|calls| calls.set(0));
        let prompt = MacOsPresencePrompt::with_evaluator(allow);
        assert!(prompt.grant_for_read(PROMPT_REASON));
        assert_eq!(CALLS.with(Cell::get), 1);
        assert!(take_unlock_grant(true).is_none());
    }
}
