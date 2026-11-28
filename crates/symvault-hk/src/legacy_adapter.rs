//! Decision E: production adapters for the HK3 migration group. The legacy
//! keychain adapter is generic over its backend: tests use an in-memory
//! backend, and a release macOS build uses the file-based login keychain
//! (Security framework). No test in this crate opens a real keychain.

#[cfg(debug_assertions)]
use std::collections::BTreeMap;
#[cfg(all(target_os = "macos", not(debug_assertions)))]
use std::ffi::CString;
use std::path::Path;
#[cfg(debug_assertions)]
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::HkResult;
use crate::migration::{DefaultInventory, LegacyInventory, LegacyItem, LegacyKeychain};
#[cfg(all(target_os = "macos", not(debug_assertions)))]
use crate::{Code, HkError};

/// The narrow OS seam behind enumeration, read and delete.
pub trait LegacyBackend: Send + Sync {
    /// Metadata-only existence probe with a real return key. An error other
    /// than `errSecItemNotFound` must be propagated so enumeration fails closed
    /// (I-9).
    fn contains(&self, service: &str, account: &str) -> HkResult<bool>;
    /// Reads one item's bytes. `None` means a refused sheet or failure.
    fn read(&self, service: &str, account: &str) -> Option<Vec<u8>>;
    /// Deletes one item. `false` means it is still present.
    fn delete(&self, service: &str, account: &str) -> bool;
}

/// Enumeration over the shipped service names in `DefaultInventory`; only
/// items the backend reports are surfaced, and no value is read during P0.
pub struct SecurityLegacyKeychain<B: LegacyBackend> {
    backend: B,
}

impl<B: LegacyBackend> SecurityLegacyKeychain<B> {
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }
}

impl<B: LegacyBackend> LegacyKeychain for SecurityLegacyKeychain<B> {
    fn enumerate(&self, vault: &Path) -> HkResult<Vec<LegacyItem>> {
        let candidates = DefaultInventory.candidates(vault);
        let mut present = Vec::new();
        for item in candidates {
            if self.backend.contains(&item.service, &item.account)? {
                present.push(item);
            }
        }
        Ok(present)
    }

    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        // L1–L3 were written through the keyring provider, which wraps values
        // in `go-keyring-base64:` / `go-keyring-encoded:`. L4/L5 (the Touch ID
        // passphrases) are raw bytes; the platform deliberately does not
        // decode a wrapper value there (N-M1). Decoding them would trim the
        // passphrase and fall back to the typed value silently.
        let bytes = self.backend.read(&item.service, &item.account)?;
        let value = match item.id {
            crate::migration::LegacyId::L4 | crate::migration::LegacyId::L5 => bytes,
            _ => decode_provider_value(&bytes)?,
        };
        Some(Zeroizing::new(value))
    }

    fn delete(&self, item: &LegacyItem) -> bool {
        self.backend.delete(&item.service, &item.account)
    }
}

/// Provider codec from `symvault-platform/src/os_keyring.rs`. Values written by
/// the legacy Rust provider carry a text wrapper; Go never wrote it. Trimming
/// and prefix stripping are part of the shipped format.
fn decode_provider_value(value: &[u8]) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    let text = std::str::from_utf8(value).ok()?.trim();
    if let Some(encoded) = text.strip_prefix("go-keyring-base64:") {
        return B64.decode(encoded).ok();
    }
    if let Some(encoded) = text.strip_prefix("go-keyring-encoded:") {
        let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        return pairs
            .iter()
            .map(|pair| {
                let digit = |byte: u8| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                Some((digit(pair[0])? << 4) | digit(pair[1])?)
            })
            .collect();
    }
    Some(text.as_bytes().to_vec())
}

/// Debug-only backend; no release binary contains it.
#[cfg(debug_assertions)]
#[derive(Default)]
pub struct MemoryLegacyBackend {
    items: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}

#[cfg(debug_assertions)]
impl MemoryLegacyBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, service: &str, account: &str, value: Vec<u8>) {
        self.items
            .lock()
            .expect("memory legacy backend")
            .insert((service.to_owned(), account.to_owned()), value);
    }
}

#[cfg(debug_assertions)]
impl LegacyBackend for MemoryLegacyBackend {
    fn contains(&self, service: &str, account: &str) -> HkResult<bool> {
        Ok(self
            .items
            .lock()
            .expect("memory legacy backend")
            .contains_key(&(service.to_owned(), account.to_owned())))
    }

    fn read(&self, service: &str, account: &str) -> Option<Vec<u8>> {
        self.items
            .lock()
            .expect("memory legacy backend")
            .get(&(service.to_owned(), account.to_owned()))
            .cloned()
    }

    fn delete(&self, service: &str, account: &str) -> bool {
        self.items
            .lock()
            .expect("memory legacy backend")
            .remove(&(service.to_owned(), account.to_owned()))
            .is_some()
    }
}

/// Release macOS backend over `SecItemCopyMatching` / `SecItemDelete` on the
/// **file-based login keychain** (not the Data Protection keychain used by the
/// hardened DP backend). The keychain path is explicit; no default keychain
/// search list is consulted.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub struct FileLoginKeychainBackend {
    /// Path of the file-based login keychain, e.g. `~/Library/Keychains/login.keychain-db`.
    keychain: std::path::PathBuf,
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl FileLoginKeychainBackend {
    #[must_use]
    pub fn new(keychain: std::path::PathBuf) -> Self {
        Self { keychain }
    }
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl LegacyBackend for FileLoginKeychainBackend {
    fn contains(&self, service: &str, account: &str) -> HkResult<bool> {
        match query(self, service, account, false)? {
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    fn read(&self, service: &str, account: &str) -> Option<Vec<u8>> {
        query(self, service, account, true).ok().flatten()
    }

    fn delete(&self, service: &str, account: &str) -> bool {
        use core_foundation_sys::base::CFRelease;
        let (query, _, keychain) = match build_query(self, service, account, false) {
            Ok(value) => value,
            Err(_) => return false,
        };
        // SAFETY: `query` is a valid CFDictionary created by `build_query`.
        let status = unsafe { SecItemDelete(query) };
        // SAFETY: owned references, released exactly once.
        unsafe {
            CFRelease(query.cast());
            CFRelease(keychain);
        }
        status == 0
    }
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn build_query(
    backend: &FileLoginKeychainBackend,
    service: &str,
    account: &str,
    return_data: bool,
) -> Result<
    (
        core_foundation_sys::dictionary::CFMutableDictionaryRef,
        Vec<CString>,
        *mut std::ffi::c_void,
    ),
    HkError,
> {
    use core_foundation_sys::{
        array::{CFArrayCreate, kCFTypeArrayCallBacks},
        base::{CFRelease, kCFAllocatorDefault},
        dictionary::{CFDictionaryAddValue, CFDictionaryCreateMutable},
        string::{CFStringCreateWithCString, kCFStringEncodingUTF8},
    };
    let mut owned = Vec::new();
    let mut text = |value: &str| -> Result<core_foundation_sys::string::CFStringRef, HkError> {
        let c = CString::new(value).map_err(|_| HkError::new(Code::Io))?;
        owned.push(c);
        let string = unsafe {
            CFStringCreateWithCString(
                kCFAllocatorDefault,
                owned.last().expect("pushed CString").as_ptr(),
                kCFStringEncodingUTF8,
            )
        };
        if string.is_null() {
            Err(HkError::new(Code::Io))
        } else {
            Ok(string)
        }
    };
    // SAFETY: the dictionary has no retained keys/values until we add them;
    // C strings and CFStrings stay owned by this function until SecItem returns.
    let query = unsafe {
        CFDictionaryCreateMutable(kCFAllocatorDefault, 0, std::ptr::null(), std::ptr::null())
    };
    if query.is_null() {
        return Err(HkError::new(Code::Io));
    }
    let (class_key, class_value) = unsafe { (kSecClass, kSecClassGenericPassword) };
    let (service_key, account_key) = unsafe { (kSecAttrService, kSecAttrAccount) };
    let (match_key, data_key, limit_key, search_list_key) = unsafe {
        (
            kSecMatchLimit,
            kSecReturnData,
            kSecMatchLimitOne,
            kSecMatchSearchList,
        )
    };
    let service_value = text(service)?;
    let account_value = text(account)?;
    // I-9: `kSecUseKeychain` expects a SecKeychainRef, not a path string.
    // Open the explicit file keychain and pass it through `kSecMatchSearchList`;
    // the deprecated attribute is not used.
    let keychain_path = CString::new(backend.keychain.to_string_lossy().as_bytes())
        .map_err(|_| HkError::new(Code::Io))?;
    let mut keychain: *mut std::ffi::c_void = std::ptr::null_mut();
    if unsafe { SecKeychainOpen(keychain_path.as_ptr(), &mut keychain) } != 0 || keychain.is_null()
    {
        unsafe { CFRelease(query.cast()) };
        return Err(HkError::new(Code::Io));
    }
    let values: [*const std::ffi::c_void; 1] = [keychain.cast_const()];
    let search_list = unsafe {
        CFArrayCreate(
            kCFAllocatorDefault,
            values.as_ptr(),
            1,
            &kCFTypeArrayCallBacks,
        )
    };
    if search_list.is_null() {
        unsafe {
            CFRelease(query.cast());
            CFRelease(keychain);
        }
        return Err(HkError::new(Code::Io));
    }
    let void = |pointer: core_foundation_sys::string::CFStringRef| pointer.cast();
    unsafe {
        CFDictionaryAddValue(query, void(class_key), void(class_value));
        CFDictionaryAddValue(query, void(service_key), void(service_value));
        CFDictionaryAddValue(query, void(account_key), void(account_value));
        CFDictionaryAddValue(
            query,
            void(search_list_key),
            search_list.cast::<std::ffi::c_void>(),
        );
        // N-M11: the dictionary retains its keys and values; our own
        // CFString wrappers must be released once the copy is made.
        CFRelease(service_value.cast());
        CFRelease(account_value.cast());
        CFRelease(search_list.cast());
        if return_data {
            CFDictionaryAddValue(query, void(match_key), void(limit_key));
            let true_value = core_foundation_sys::number::kCFBooleanTrue;
            CFDictionaryAddValue(query, void(data_key), true_value.cast());
        }
    }
    Ok((query, owned, keychain))
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn query(
    backend: &FileLoginKeychainBackend,
    service: &str,
    account: &str,
    return_data: bool,
) -> HkResult<Option<Vec<u8>>> {
    use core_foundation_sys::{
        base::CFRelease,
        data::{CFDataGetBytePtr, CFDataGetLength},
    };
    const ERR_ITEM_NOT_FOUND: i32 = -25300;
    let (dictionary, _owned, keychain) = build_query(backend, service, account, return_data)?;
    let mut result: core_foundation_sys::base::CFTypeRef = std::ptr::null();
    // SAFETY: `dictionary` is a valid query; `result` is owned on success.
    let status = unsafe { SecItemCopyMatching(dictionary, &mut result) };
    // SAFETY: owned query, released exactly once.
    unsafe {
        CFRelease(dictionary.cast());
        CFRelease(keychain);
    }
    if status == ERR_ITEM_NOT_FOUND {
        return Ok(None);
    }
    if status != 0 {
        // A single unreadable item must fail the whole enumeration closed.
        return Err(HkError::new(Code::Io));
    }
    if result.is_null() {
        return Err(HkError::new(Code::Io));
    }
    if !return_data {
        // SAFETY: a non-data result is still a CF object we own.
        unsafe { CFRelease(result) };
        return Ok(Some(Vec::new()));
    }
    // SAFETY: a successful kSecReturnData query produces a CFDataRef.
    let data = unsafe {
        let bytes = std::slice::from_raw_parts(
            CFDataGetBytePtr(result.cast()),
            CFDataGetLength(result.cast()) as usize,
        );
        bytes.to_vec()
    };
    // SAFETY: owned CFData, released exactly once after the copy.
    unsafe { CFRelease(result) };
    Ok(Some(data))
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: core_foundation_sys::string::CFStringRef;
    static kSecClassGenericPassword: core_foundation_sys::string::CFStringRef;
    static kSecAttrService: core_foundation_sys::string::CFStringRef;
    static kSecAttrAccount: core_foundation_sys::string::CFStringRef;
    static kSecMatchLimit: core_foundation_sys::string::CFStringRef;
    static kSecMatchLimitOne: core_foundation_sys::string::CFStringRef;
    static kSecReturnData: core_foundation_sys::string::CFStringRef;
    static kSecMatchSearchList: core_foundation_sys::string::CFStringRef;
    fn SecKeychainOpen(path: *const std::ffi::c_char, keychain: *mut *mut std::ffi::c_void) -> i32;
    fn SecItemCopyMatching(
        query: core_foundation_sys::dictionary::CFDictionaryRef,
        result: *mut core_foundation_sys::base::CFTypeRef,
    ) -> i32;
    fn SecItemDelete(query: core_foundation_sys::dictionary::CFDictionaryRef) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Code, HkError};

    #[test]
    fn enumerates_only_shipped_names_that_exist_in_the_legacy_backend() {
        let backend = MemoryLegacyBackend::new();
        backend.insert("symvault:/vault", "session", b"session".to_vec());
        backend.insert("openpass-biometric:/vault", "passphrase", b"old".to_vec());
        backend.insert("symvault:/tmp", "identity", b"stale".to_vec());
        backend.insert("unrelated", "item", b"no".to_vec());
        let keychain = SecurityLegacyKeychain::new(backend);
        let items = keychain.enumerate(Path::new("/vault")).expect("enumerate");
        let keys: Vec<(String, String)> = items
            .iter()
            .map(|item| (item.service.clone(), item.account.clone()))
            .collect();
        assert!(keys.contains(&("symvault:/vault".to_owned(), "session".to_owned())));
        assert!(keys.contains(&(
            "openpass-biometric:/vault".to_owned(),
            "passphrase".to_owned()
        )));
        assert!(keys.contains(&("symvault:/tmp".to_owned(), "identity".to_owned())));
        assert!(!keys.iter().any(|(service, _)| service == "unrelated"));
    }

    #[test]
    fn read_and_delete_go_to_the_distinct_backend() {
        let backend = MemoryLegacyBackend::new();
        backend.insert("symvault:/vault", "identity", b"identity".to_vec());
        let keychain = SecurityLegacyKeychain::new(backend);
        let item = LegacyItem {
            id: crate::migration::LegacyId::L2,
            service: "symvault:/vault".to_owned(),
            account: "identity".to_owned(),
        };
        assert_eq!(keychain.read(&item).unwrap().as_slice(), b"identity");
        assert!(keychain.delete(&item));
        assert!(keychain.read(&item).is_none());
        assert!(!keychain.delete(&item));
    }

    #[test]
    fn shipped_provider_value_wrappers_are_decoded_like_the_runtime_keyring() {
        let backend = MemoryLegacyBackend::new();
        backend.insert(
            "symvault:/vault",
            "identity",
            b" go-keyring-base64:c2VjcmV0 \n".to_vec(),
        );
        backend.insert(
            "symvault:/vault",
            "session",
            b"go-keyring-encoded:616263".to_vec(),
        );
        let keychain = SecurityLegacyKeychain::new(backend);
        let item = |account: &str| LegacyItem {
            id: crate::migration::LegacyId::L2,
            service: "symvault:/vault".to_owned(),
            account: account.to_owned(),
        };
        assert_eq!(
            keychain.read(&item("identity")).unwrap().as_slice(),
            b"secret"
        );
        assert_eq!(keychain.read(&item("session")).unwrap().as_slice(), b"abc");
    }

    struct FailingBackend;

    impl LegacyBackend for FailingBackend {
        fn contains(&self, _service: &str, _account: &str) -> HkResult<bool> {
            Err(HkError::new(Code::Io))
        }

        fn read(&self, _service: &str, _account: &str) -> Option<Vec<u8>> {
            None
        }

        fn delete(&self, _service: &str, _account: &str) -> bool {
            false
        }
    }

    #[test]
    fn biometric_passphrase_items_are_read_as_raw_bytes() {
        let backend = MemoryLegacyBackend::new();
        backend.insert(
            "openpass-biometric:/vault",
            "passphrase",
            b"  a passphrase with spaces  ".to_vec(),
        );
        backend.insert(
            "openpass-biometric:/vault",
            "other",
            b"go-keyring-base64:c2VjcmV0".to_vec(),
        );
        let keychain = SecurityLegacyKeychain::new(backend);
        let item = |id: crate::migration::LegacyId, account: &str| LegacyItem {
            id,
            service: "openpass-biometric:/vault".to_owned(),
            account: account.to_owned(),
        };
        assert_eq!(
            keychain
                .read(&item(crate::migration::LegacyId::L4, "passphrase"))
                .unwrap()
                .as_slice(),
            b"  a passphrase with spaces  "
        );
        assert_eq!(
            keychain
                .read(&item(crate::migration::LegacyId::L5, "other"))
                .unwrap()
                .as_slice(),
            b"go-keyring-base64:c2VjcmV0"
        );
        assert_eq!(
            keychain
                .read(&item(crate::migration::LegacyId::L2, "other"))
                .unwrap()
                .as_slice(),
            b"secret"
        );
    }

    #[test]
    fn one_failed_existence_probe_fails_enumeration_closed() {
        let keychain = SecurityLegacyKeychain::new(FailingBackend);
        assert!(keychain.enumerate(Path::new("/vault")).is_err());
    }
}
