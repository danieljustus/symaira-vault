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
    sync::Arc,
};

use crate::{
    error::{Code, HkError},
    gate_mac::HkGateMac,
    protocol::{HelperService, decode_request, encode_response},
    session::SystemClock,
};

#[cfg(target_os = "macos")]
type ProductionBackend = crate::macos::SecurityKeychain;
#[cfg(not(target_os = "macos"))]
type ProductionBackend = crate::store::FakeKeychain;

type ProductionService = HelperService<ProductionBackend, HkGateMac<ProductionBackend>>;

/// ABI version; the helper refuses a mismatched staticlib.
#[unsafe(no_mangle)]
pub extern "C" fn svk_abi_version() -> u32 {
    1
}

/// Creates one helper service for the process lifetime.
#[unsafe(no_mangle)]
pub extern "C" fn svk_service_new(vault_root: *const c_char) -> *mut c_void {
    let _ = vault_root; // root is resolved per request; kept for the launchd seam
    #[cfg(target_os = "macos")]
    crate::macos::harden_process();
    let service = ProductionService::new(
        ProductionBackend::default(),
        HkGateMac::new(ProductionBackend::default()),
        Arc::new(crate::protocol::NoPrompt),
        Arc::new(crate::rotation::AgeCrypto::shipping()),
        Arc::new(SystemClock),
    );
    Box::into_raw(Box::new(service)).cast::<c_void>()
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
    unsafe {
        *reply_json = std::ptr::null_mut();
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let service = unsafe { &*service.cast::<ProductionService>() };
        let text = unsafe { CStr::from_ptr(request_json) }
            .to_str()
            .map_err(|_| HkError::new(Code::UnknownOperation))?;
        let request = decode_request(text)?;
        let response = service.dispatch(request);
        encode_response(&response)
    }));
    match outcome {
        Ok(Ok(json)) => match CString::new(json) {
            Ok(value) => {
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
        drop(unsafe { CString::from_raw(value) });
    }
}

/// Releases a service created by [`svk_service_new`].
#[unsafe(no_mangle)]
pub extern "C" fn svk_service_free(service: *mut c_void) {
    if !service.is_null() {
        drop(unsafe { Box::from_raw(service.cast::<ProductionService>()) });
    }
}

/// Unused path helper retained for the launchd registration seam.
#[must_use]
pub fn vault_root_from_env() -> Option<PathBuf> {
    std::env::var_os("SYMVAULT_VAULT").map(PathBuf::from)
}
