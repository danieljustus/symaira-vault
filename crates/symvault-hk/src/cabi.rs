//! C ABI seam used by the Objective-C/XPC helper adapter.
//!
//! Only opaque service handles and JSON strings cross this boundary. There is
//! no export that returns a passphrase, wrap key, gate key or presence-slot
//! content (design §4.2.3, D14).
//!
//! The C ABI functions must stay `safe extern`: C callers cannot honour a
//! Rust `unsafe fn` contract. Null checks and `catch_unwind` bound every
//! pointer dereference below.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use zeroize::Zeroizing;

use crate::{
    error::{Code, HkError},
    gate_mac::HkGateMac,
    protocol::{HelperService, decode_request, encode_response},
    session::{SessionEndEvent, SystemClock},
};

#[cfg(target_os = "macos")]
type ProductionBackend = crate::macos::SecurityKeychain;
#[cfg(not(target_os = "macos"))]
type ProductionBackend = UnavailableBackend;

/// The helper is a macOS product. On other hosts the C ABI must fail closed
/// instead of silently using a test double (M-4).
#[cfg(not(target_os = "macos"))]
#[derive(Default)]
struct UnavailableBackend;

#[cfg(not(target_os = "macos"))]
impl crate::store::KeychainBackend for UnavailableBackend {
    fn read(
        &self,
        _item: &crate::store::ItemRef,
        _context: crate::store::KeychainContext,
    ) -> crate::HkResult<zeroize::Zeroizing<Vec<u8>>> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
    fn write(&self, _item: &crate::store::ItemRef, _value: &[u8]) -> crate::HkResult<()> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
    fn delete(&self, _item: &crate::store::ItemRef) -> crate::HkResult<()> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
    fn exists(&self, _item: &crate::store::ItemRef) -> crate::HkResult<bool> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
    fn probe(&self) -> crate::HkResult<()> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
}

type ProductionService = HelperService<ProductionBackend, HkGateMac<ProductionBackend>>;

/// One request at a time in the helper, including during recovery (I-5).
static REQUEST_LOCK: Mutex<()> = Mutex::new(());

/// ABI version; the helper refuses a mismatched staticlib.
#[unsafe(no_mangle)]
pub extern "C" fn svk_abi_version() -> u32 {
    1
}

/// Creates one helper service for the process lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn svk_service_new(vault_root: *const c_char) -> *mut c_void {
    let _ = vault_root; // root is resolved per request; kept for the launchd seam
    // §4.2.5: release builds harden the process. HK2b owns the matching CLI
    // call at process entry; the helper's staticlib is built --release (M-1).
    #[cfg(target_os = "macos")]
    if !cfg!(debug_assertions) {
        crate::macos::harden_process();
    }
    #[cfg(target_os = "macos")]
    let prompt: Arc<dyn crate::protocol::PresencePrompt> =
        Arc::new(crate::macos::MacOsPresencePrompt::default());
    #[cfg(not(target_os = "macos"))]
    let prompt: Arc<dyn crate::protocol::PresencePrompt> = Arc::new(crate::protocol::NoPrompt);
    let service = ProductionService::new(
        ProductionBackend::default(),
        HkGateMac::new(ProductionBackend::default()),
        prompt,
        Arc::new(crate::rotation::AgeCrypto::shipping()),
        Arc::new(SystemClock),
    )
    // The helper must re-run recovery and re-read the record on every request;
    // no cached policy from process start (design §4.2.10b, N-3).
    .with_state_policy(Arc::new(crate::wiring::RecoveringStatePolicy::new(
        ProductionBackend::default(),
    )));
    Box::into_raw(Box::new(service)).cast::<c_void>()
}

/// OS lifecycle event from the XPC adapter (I-7). Codes: 1 sleep, 2 screen
/// lock, 3 session resign, 4 helper restart, 5 rotation.
#[unsafe(no_mangle)]
pub extern "C" fn svk_session_event(code: u32) {
    let event = match code {
        1 => SessionEndEvent::Sleep,
        2 => SessionEndEvent::ScreenLock,
        3 => SessionEndEvent::SessionResign,
        4 => SessionEndEvent::HelperRestart,
        5 => SessionEndEvent::Rotation,
        _ => return,
    };
    crate::session::SessionTable::end_all_tables(event);
}

/// Handles one protocol request. Returns 0 on success, non-zero on refusal;
/// `reply_json` is set to a NUL-terminated response on success.
#[unsafe(no_mangle)]
pub extern "C" fn svk_service_handle(
    service: *mut c_void,
    request_json: *const c_char,
    reply_json: *mut *mut c_char,
) -> c_int {
    if service.is_null() || request_json.is_null() || reply_json.is_null() {
        return 2;
    }
    // SAFETY: `reply_json` is non-null (checked); by the C contract it points to
    // a writable `char *` slot.
    unsafe {
        *reply_json = std::ptr::null_mut();
    }
    let _request_guard = REQUEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: non-null (checked); by the C contract `service` comes from
        // `svk_service_new` and is not yet freed. Requests are serialized above.
        let service = unsafe { &*service.cast::<ProductionService>() };
        // SAFETY: non-null (checked); by the C contract a NUL-terminated string.
        let text = unsafe { CStr::from_ptr(request_json) }
            .to_str()
            .map_err(|_| HkError::new(Code::UnknownOperation))?;
        let request = decode_request(text)?;
        let mut reply = service.dispatch(request);
        let json = encode_response(&reply)?;
        reply.response.zeroize_secrets();
        Ok::<_, HkError>(Zeroizing::new(json))
    }));
    match outcome {
        Ok(Ok(json)) => match CString::new(json.as_str()) {
            Ok(value) => {
                // SAFETY: same writable slot as above; the caller frees it with `svk_free`.
                unsafe {
                    *reply_json = value.into_raw();
                }
                0
            }
            Err(_) => 3,
        },
        Ok(Err(_)) | Err(_) => 3,
    }
}

/// Releases a string returned by [`svk_service_handle`].
#[unsafe(no_mangle)]
pub extern "C" fn svk_free(value: *mut c_char) {
    if !value.is_null() {
        // SAFETY: by the C contract `value` came from `svk_service_handle` (`into_raw`)
        // and is freed once.
        drop(unsafe { CString::from_raw(value) });
    }
}

/// Releases a service created by [`svk_service_new`].
#[unsafe(no_mangle)]
pub extern "C" fn svk_service_free(service: *mut c_void) {
    if !service.is_null() {
        // SAFETY: by the C contract `service` came from `svk_service_new`
        // (`Box::into_raw`) and is freed once.
        drop(unsafe { Box::from_raw(service.cast::<ProductionService>()) });
    }
}

/// Unused path helper retained for the launchd registration seam.
#[must_use]
pub fn vault_root_from_env() -> Option<PathBuf> {
    std::env::var_os("SYMVAULT_VAULT").map(PathBuf::from)
}
