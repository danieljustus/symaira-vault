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
use std::{ffi::c_void, ptr};
use zeroize::Zeroizing;

use crate::{
    error::{Code, HkError, HkResult},
    store::{Accessibility, ItemRef, KeychainBackend, KeychainContext},
};

const ERR_ITEM_NOT_FOUND: i32 = -25300;
const ERR_DUPLICATE_ITEM: i32 = -25299;
const ERR_MISSING_ENTITLEMENT: i32 = -34018;
const K_SEC_ACCESS_CONTROL_USER_PRESENCE: usize = 1 << 0;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassGenericPassword: CFStringRef;
    static kSecAttrService: CFStringRef;
    static kSecAttrAccount: CFStringRef;
    static kSecAttrAccessGroup: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
    static kSecAttrAccessControl: CFStringRef;
    static kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly: CFStringRef;
    static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
    static kSecValueData: CFStringRef;
    static kSecReturnData: CFStringRef;
    static kSecReturnAttributes: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    static kSecUseDataProtectionKeychain: CFStringRef;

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
            unsafe { core_foundation_sys::number::kCFBooleanTrue }
        } else {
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
            unsafe { CFRelease(self.dictionary as CFTypeRef) };
        }
        for value in &self.values {
            if !self.borrowed.contains(value) {
                unsafe { CFRelease(*value) };
            }
        }
    }
}

fn status_error(status: i32) -> HkError {
    match status {
        ERR_MISSING_ENTITLEMENT | ERR_ITEM_NOT_FOUND | -25308 => {
            HkError::new(Code::KeychainHardeningUnavailable)
        }
        _ => HkError::new(Code::Io),
    }
}

fn accessibility(item: &ItemRef) -> CFStringRef {
    match item.accessibility {
        Accessibility::WhenPasscodeSetThisDeviceOnly => unsafe {
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        },
        Accessibility::AfterFirstUnlockThisDeviceOnly => unsafe {
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        },
    }
}

fn base_query(item: &ItemRef) -> HkResult<Query> {
    let mut query = Query::new();
    query.constant(unsafe { kSecClass }, unsafe {
        kSecClassGenericPassword as CFTypeRef
    });
    query.string(unsafe { kSecAttrService }, &item.service)?;
    query.string(unsafe { kSecAttrAccount }, &item.account)?;
    query.string(unsafe { kSecAttrAccessGroup }, crate::store::ACCESS_GROUP)?;
    query.boolean(unsafe { kSecUseDataProtectionKeychain }, true);
    Ok(query)
}

/// Production backend. The signed helper and CLI carry the group entitlement;
/// an unentitled process receives `-34018` and fails closed.
#[derive(Default)]
pub struct SecurityKeychain;

impl KeychainBackend for SecurityKeychain {
    fn read(&self, item: &ItemRef, context: KeychainContext) -> HkResult<Zeroizing<Vec<u8>>> {
        let _ = context; // the `userPresence` ACL, not a caller flag, decides
        let mut query = base_query(item)?;
        query.boolean(unsafe { kSecReturnData }, true);
        query.constant(unsafe { kSecMatchLimit }, unsafe {
            kSecMatchLimitOne as CFTypeRef
        });
        let query = query.finish()?;
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut result) };
        if status != 0 {
            return Err(status_error(status));
        }
        if result.is_null() || unsafe { CFGetTypeID(result) } != unsafe { CFDataGetTypeID() } {
            return Err(HkError::new(Code::Io));
        }
        let data = result as CFDataRef;
        let bytes = unsafe {
            let pointer = CFDataGetBytePtr(data);
            let length = CFDataGetLength(data) as usize;
            let copy = std::slice::from_raw_parts(pointer, length).to_vec();
            CFRelease(result);
            copy
        };
        Ok(Zeroizing::new(bytes))
    }

    fn write(&self, item: &ItemRef, value: &[u8]) -> HkResult<()> {
        let mut add = base_query(item)?;
        add.data(unsafe { kSecValueData }, value)?;
        add.constant(
            unsafe { kSecAttrAccessible },
            accessibility(item) as CFTypeRef,
        );
        if item.presence {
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
            add.owned(unsafe { kSecAttrAccessControl }, access);
        }
        let add = add.finish()?;
        let status = unsafe { SecItemAdd(add.as_ptr(), ptr::null_mut()) };
        if status == ERR_DUPLICATE_ITEM {
            // Delete-then-add matches HK0 and the HK1 probe; an update keeps
            // the same ACL for an item written by a previous build.
            self.delete(item)?;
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
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        if status == 0 || status == ERR_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(status_error(status))
        }
    }

    fn exists(&self, item: &ItemRef) -> HkResult<bool> {
        let mut query = base_query(item)?;
        query.boolean(unsafe { kSecReturnAttributes }, true);
        query.constant(unsafe { kSecMatchLimit }, unsafe {
            kSecMatchLimitOne as CFTypeRef
        });
        let query = query.finish()?;
        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut result) };
        if !result.is_null() {
            unsafe { CFRelease(result) };
        }
        match status {
            0 => Ok(true),
            ERR_ITEM_NOT_FOUND => Ok(false),
            _ => Err(status_error(status)),
        }
    }
}
/// Best-effort `mlock` of a secret buffer (design §4.2.5). Swap remains a
/// documented residual; a failure never becomes a functional error.
pub fn mlock_buffer(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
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
