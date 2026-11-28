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
    /// Metadata-only existence probe (no `-d`/`-w` SecItem flags).
    fn contains(&self, service: &str, account: &str) -> bool;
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
        Ok(candidates
            .into_iter()
            .filter(|item| self.backend.contains(&item.service, &item.account))
            .collect())
    }

    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        self.backend
            .read(&item.service, &item.account)
            .map(Zeroizing::new)
    }

    fn delete(&self, item: &LegacyItem) -> bool {
        self.backend.delete(&item.service, &item.account)
    }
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
    fn contains(&self, service: &str, account: &str) -> bool {
        self.items
            .lock()
            .expect("memory legacy backend")
            .contains_key(&(service.to_owned(), account.to_owned()))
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
    fn contains(&self, service: &str, account: &str) -> bool {
        query(self, service, account, false).is_some()
    }

    fn read(&self, service: &str, account: &str) -> Option<Vec<u8>> {
        query(self, service, account, true)
    }

    fn delete(&self, service: &str, account: &str) -> bool {
        use core_foundation_sys::base::CFRelease;
        let (query, _) = match build_query(self, service, account, false) {
            Ok(value) => value,
            Err(_) => return false,
        };
        // SAFETY: `query` is a valid CFDictionary created by `build_query`.
        let status = unsafe { SecItemDelete(query) };
        // SAFETY: owned reference, released exactly once.
        unsafe { CFRelease(query.cast()) };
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
    ),
    HkError,
> {
    use core_foundation_sys::{
        base::kCFAllocatorDefault,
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
    let (match_key, data_key, limit_key) =
        unsafe { (kSecMatchLimit, kSecReturnData, kSecMatchLimitOne) };
    let (keychain_key, path) =
        unsafe { (kSecUseKeychain, text(&backend.keychain.to_string_lossy())?) };
    let service_value = text(service)?;
    let account_value = text(account)?;
    let void = |pointer: core_foundation_sys::string::CFStringRef| pointer.cast();
    unsafe {
        CFDictionaryAddValue(query, void(class_key), void(class_value));
        CFDictionaryAddValue(query, void(service_key), void(service_value));
        CFDictionaryAddValue(query, void(account_key), void(account_value));
        CFDictionaryAddValue(query, void(keychain_key), void(path));
        if return_data {
            CFDictionaryAddValue(query, void(match_key), void(limit_key));
            let true_value = core_foundation_sys::number::kCFBooleanTrue;
            CFDictionaryAddValue(query, void(data_key), true_value.cast());
        }
    }
    Ok((query, owned))
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn query(
    backend: &FileLoginKeychainBackend,
    service: &str,
    account: &str,
    return_data: bool,
) -> Option<Vec<u8>> {
    use core_foundation_sys::{
        base::CFRelease,
        data::{CFDataGetBytePtr, CFDataGetLength},
    };
    let (dictionary, _owned) = build_query(backend, service, account, return_data).ok()?;
    let mut result: core_foundation_sys::base::CFTypeRef = std::ptr::null();
    // SAFETY: `dictionary` is a valid query; `result` is owned on success.
    let status = unsafe { SecItemCopyMatching(dictionary, &mut result) };
    // SAFETY: owned query, released exactly once.
    unsafe { CFRelease(dictionary.cast()) };
    if status != 0 || result.is_null() {
        return None;
    }
    if !return_data {
        // SAFETY: a non-data result is still a CF object we own.
        unsafe { CFRelease(result) };
        return Some(Vec::new());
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
    Some(data)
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
    static kSecUseKeychain: core_foundation_sys::string::CFStringRef;
    fn SecItemCopyMatching(
        query: core_foundation_sys::dictionary::CFDictionaryRef,
        result: *mut core_foundation_sys::base::CFTypeRef,
    ) -> i32;
    fn SecItemDelete(query: core_foundation_sys::dictionary::CFDictionaryRef) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
