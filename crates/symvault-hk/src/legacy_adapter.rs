//! Decision E: production adapters for the HK3 migration group. The legacy
//! keychain adapter is generic over its backend: tests use an in-memory
//! backend, and a release macOS build uses the file-based login keychain
//! (Security framework). No test in this crate opens a real keychain.

#[cfg(any(debug_assertions, test))]
use std::collections::BTreeMap;
#[cfg(all(target_os = "macos", not(debug_assertions)))]
use std::ffi::CString;
use std::path::Path;
#[cfg(any(debug_assertions, test))]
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
#[cfg(any(debug_assertions, test))]
#[derive(Default)]
pub struct MemoryLegacyBackend {
    items: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}

#[cfg(any(debug_assertions, test))]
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

#[cfg(any(debug_assertions, test))]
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

/// The file login keychain of the current account comes from the passwd
/// database, never from `$HOME` (R4-M7 shared with the CLI). Compiled on macOS
/// in debug too so the shared path helper can be exercised by tests.
#[cfg(target_os = "macos")]
#[allow(dead_code)] // the debug CLI calls the shared path helper via its own module
#[allow(unsafe_code)]
mod account_home {
    pub(super) fn current() -> Option<String> {
        // SAFETY: getuid/getpwuid are read-only and process-scoped; the
        // returned static record stays valid for the process lifetime.
        let record = unsafe { libc::getpwuid(libc::getuid()) };
        if record.is_null() {
            return None;
        }
        // SAFETY: `record` is non-null (checked) and `pw_dir` NUL-terminated; it is
        // copied before any other getpw* call can reuse the static record.
        unsafe { std::ffi::CStr::from_ptr((*record).pw_dir) }
            .to_str()
            .ok()
            .map(str::to_owned)
    }
}

/// Shared spelling of the file keychain path; the CLI and the FFI both build
/// it from the account database, never from `$HOME` or a caller override.
#[cfg(target_os = "macos")]
#[must_use]
pub fn login_keychain_path_from_home(home: &str) -> std::path::PathBuf {
    std::path::Path::new(home).join("Library/Keychains/login.keychain-db")
}

/// See `account_home`; no test calls this (tests inject a keychain path).
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub fn login_keychain_path() -> HkResult<std::path::PathBuf> {
    let home =
        account_home::current().ok_or_else(|| HkError::new(Code::KeychainHardeningUnavailable))?;
    Ok(login_keychain_path_from_home(&home))
}

/// Test-only, fail-closed path guard. Pure path logic: no Security framework
/// call, no `security` CLI call and no keychain content read.
///
/// Two preconditions, deliberately separate:
///
/// * [`assert_disposable_keychain_location`] holds for every path this suite
///   may name: not the login keychain, not any user search-list entry, absolute
///   and a real file strictly below the temp root. It applies to the creation
///   **and** to the later open of the same disposable keychain.
/// * [`assert_disposable_keychain_path`] adds the creator's precondition that
///   nothing exists at the path yet. Every path in the user's search list names
///   an already existing keychain, so requiring a fresh, not-yet-created file
///   below a freshly created temp root also rules out unlisted pre-existing
///   keychains and a planted symlink.
///
/// The open path cannot re-assert absence: `security create-keychain` has just
/// made the file, so an absence assertion there always fires (gate 13). It
/// relies on the creator having asserted it, and on the location guards, which
/// it still checks itself.
#[cfg(all(test, target_os = "macos"))]
fn assert_disposable_keychain_location(
    path: &Path,
    temp_root: &Path,
    login_path: &Path,
    search_list: &[std::path::PathBuf],
) {
    fn normalized(value: &Path) -> std::path::PathBuf {
        let mut out = std::path::PathBuf::new();
        for component in value.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    out.pop();
                }
                other => out.push(other.as_os_str()),
            }
        }
        out
    }

    fn same_path(left: &Path, right: &Path) -> bool {
        normalized(left) == normalized(right)
            || left
                .to_string_lossy()
                .as_ref()
                .eq_ignore_ascii_case(right.to_string_lossy().as_ref())
    }

    assert!(
        !same_path(path, login_path),
        "refusing to open the user's login keychain from a test: {}",
        path.display()
    );
    for entry in search_list {
        assert!(
            !same_path(path, entry),
            "refusing a user search-list keychain from a test: {}",
            path.display()
        );
    }
    assert!(
        temp_root.is_absolute() && path.is_absolute(),
        "test keychain root and path must be absolute: root={} path={}",
        temp_root.display(),
        path.display()
    );
    let relative = path.strip_prefix(temp_root).unwrap_or_else(|_| {
        panic!(
            "refusing keychain path outside temp root {}: {}",
            temp_root.display(),
            path.display()
        )
    });
    assert!(
        !relative.as_os_str().is_empty()
            && normalized(relative) == relative
            && normalized(relative)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
        "test keychain path must be a real file below the temp root: {}",
        path.display()
    );
}

/// Creator precondition (see [`assert_disposable_keychain_location`]): the
/// location is safe **and** nothing exists there yet, so `security
/// create-keychain` cannot reuse or follow a planted file or symlink.
#[cfg(all(test, target_os = "macos"))]
fn assert_disposable_keychain_path(
    path: &Path,
    temp_root: &Path,
    login_path: &Path,
    search_list: &[std::path::PathBuf],
) {
    assert_disposable_keychain_location(path, temp_root, login_path, search_list);
    assert!(
        path.symlink_metadata().is_err(),
        "test keychain path already exists and cannot be disposable: {}",
        path.display()
    );
}

/// Release macOS backend over `SecItemCopyMatching` / `SecItemDelete` on the
/// **file-based login keychain** (not the Data Protection keychain used by the
/// hardened DP backend). The keychain path is explicit; no default keychain
/// search list is consulted.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub struct FileLoginKeychainBackend {
    /// Path of the file-based login keychain, e.g. `~/Library/Keychains/login.keychain-db`.
    keychain: std::path::PathBuf,
    /// Test-only switch: opt every `SecItem*` query out of authentication UI.
    #[cfg(test)]
    no_ui: bool,
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl FileLoginKeychainBackend {
    /// Production constructor: shipped query behaviour is unchanged.
    #[cfg(not(test))]
    #[must_use]
    pub fn new(keychain: std::path::PathBuf) -> Self {
        Self { keychain }
    }

    #[cfg(test)]
    #[must_use]
    pub fn new(keychain: std::path::PathBuf) -> Self {
        Self {
            keychain,
            no_ui: false,
        }
    }

    /// Release-only disposable-keychain constructor: guard the path before
    /// any Security call, then make every query fail closed instead of
    /// raising an authentication sheet.
    ///
    /// The disposable keychain already exists here (the test created it), so
    /// only the location guards apply; the creator asserted that the path did
    /// not exist before `security create-keychain` (gate 13).
    #[cfg(test)]
    #[must_use]
    fn new_disposable_test(
        keychain: std::path::PathBuf,
        temp_root: &Path,
        login_path: &Path,
        search_list: &[std::path::PathBuf],
    ) -> Self {
        assert_disposable_keychain_location(&keychain, temp_root, login_path, search_list);
        Self {
            keychain,
            no_ui: true,
        }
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

/// One CF object we own until the query dictionary has retained its own copy.
/// Every error path drops this guard and balances its retain exactly once.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
struct CfOwned(*mut std::ffi::c_void);

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl CfOwned {
    fn new(value: *mut std::ffi::c_void) -> Self {
        Self(value)
    }

    fn as_ptr(&self) -> *mut std::ffi::c_void {
        self.0
    }

    /// Hand ownership to the caller (production: the `SecKeychainRef` the
    /// caller releases after `SecItemCopyMatching`/`SecItemDelete`).
    fn disarm(&mut self) -> *mut std::ffi::c_void {
        std::mem::replace(&mut self.0, std::ptr::null_mut())
    }
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: every guarded pointer is a CF object we own once.
            unsafe { core_foundation_sys::base::CFRelease(self.0) };
        }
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
    build_query_with_opener(backend, service, account, return_data, |path| {
        let mut keychain: *mut std::ffi::c_void = std::ptr::null_mut();
        if unsafe { SecKeychainOpen(path.as_ptr(), &mut keychain) } != 0 || keychain.is_null() {
            return Err(HkError::new(Code::Io));
        }
        Ok(keychain)
    })
}

/// The opener is a seam so a release-only test can verify that a failed
/// conversion releases the keychain reference before returning (R5-M1).
#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn build_query_with_opener(
    backend: &FileLoginKeychainBackend,
    service: &str,
    account: &str,
    return_data: bool,
    open: impl FnOnce(&std::ffi::CStr) -> Result<*mut std::ffi::c_void, HkError>,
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
        base::kCFAllocatorDefault,
        dictionary::{
            CFDictionaryAddValue, CFDictionaryCreateMutable, kCFTypeDictionaryKeyCallBacks,
            kCFTypeDictionaryValueCallBacks,
        },
        string::{CFStringCreateWithCString, kCFStringEncodingUTF8},
    };
    let path = CString::new(backend.keychain.to_string_lossy().as_bytes())
        .map_err(|_| HkError::new(Code::Io))?;
    // R5-M1: keychain and CF values are guarded from the moment they are
    // created; a failed conversion after the open can no longer leak them.
    let mut keychain = CfOwned::new(open(&path)?);
    let service_c = CString::new(service).map_err(|_| HkError::new(Code::Io))?;
    let account_c = CString::new(account).map_err(|_| HkError::new(Code::Io))?;
    let service_value = unsafe {
        CFStringCreateWithCString(
            kCFAllocatorDefault,
            service_c.as_ptr(),
            kCFStringEncodingUTF8,
        )
    };
    if service_value.is_null() {
        return Err(HkError::new(Code::Io));
    }
    let service_owned = CfOwned::new(service_value.cast_mut().cast());
    let account_value = unsafe {
        CFStringCreateWithCString(
            kCFAllocatorDefault,
            account_c.as_ptr(),
            kCFStringEncodingUTF8,
        )
    };
    if account_value.is_null() {
        return Err(HkError::new(Code::Io));
    }
    let account_owned = CfOwned::new(account_value.cast_mut().cast());
    // I-9: `kSecMatchSearchList` takes SecKeychainRef values, not path strings.
    let values: [*const std::ffi::c_void; 1] = [keychain.as_ptr().cast_const()];
    let search_list = unsafe {
        CFArrayCreate(
            kCFAllocatorDefault,
            values.as_ptr(),
            1,
            &kCFTypeArrayCallBacks,
        )
    };
    if search_list.is_null() {
        return Err(HkError::new(Code::Io));
    }
    let search_list_owned = CfOwned::new(search_list.cast_mut().cast());
    // SAFETY: the type callbacks make the dictionary retain every key and
    // value added below. Null callbacks left dangling pointers after our
    // releases, which crashed `SecItemCopyMatching` (R4-C1, SIGSEGV red log).
    let query = unsafe {
        CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        )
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
    let void = |pointer: core_foundation_sys::string::CFStringRef| pointer.cast();
    unsafe {
        CFDictionaryAddValue(query, void(class_key), void(class_value));
        CFDictionaryAddValue(
            query,
            void(service_key),
            service_owned.as_ptr().cast_const(),
        );
        CFDictionaryAddValue(
            query,
            void(account_key),
            account_owned.as_ptr().cast_const(),
        );
        CFDictionaryAddValue(
            query,
            void(search_list_key),
            search_list_owned.as_ptr().cast_const(),
        );
        #[cfg(test)]
        if backend.no_ui {
            // `kSecUseAuthenticationUIFail` returns errSecInteractionNotAllowed
            // instead of raising an authentication sheet (SecItem.h enum docs).
            // Both SecItemCopyMatching and SecItemDelete build their query
            // here, so the disposable test cannot prompt on either call.
            CFDictionaryAddValue(
                query,
                void(kSecUseAuthenticationUI),
                void(kSecUseAuthenticationUIFail),
            );
        }
        if return_data {
            CFDictionaryAddValue(query, void(match_key), void(limit_key));
            CFDictionaryAddValue(
                query,
                void(data_key),
                core_foundation_sys::number::kCFBooleanTrue.cast(),
            );
        }
    }
    Ok((query, vec![service_c, account_c], keychain.disarm()))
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

// Query-level no-UI switches, linked only into test binaries. The SDK header
// `SecItem.h:1061-1079` documents `kSecUseAuthenticationUIFail` as returning
// `errSecInteractionNotAllowed` if an item needs UI; unlike
// `SecUseNoAuthenticationUI` it is not limited to the Data Protection
// keychain. `SecKeychainSetUserInteractionAllowed` is deliberately absent:
// `SecKeychain.h:634-639` only says it "Turns on or off any optional user
// interaction" with no per-process scope, so using it could alter a session.
#[cfg(all(test, target_os = "macos", not(debug_assertions)))]
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecUseAuthenticationUI: core_foundation_sys::string::CFStringRef;
    static kSecUseAuthenticationUIFail: core_foundation_sys::string::CFStringRef;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Code, HkError};

    #[cfg(target_os = "macos")]
    #[test]
    fn login_keychain_path_helper_uses_the_supplied_home_only() {
        let home = account_home::current().expect("account home");
        let expected = std::path::Path::new(&home).join("Library/Keychains/login.keychain-db");
        assert_eq!(login_keychain_path_from_home(&home), expected);
        assert_ne!(
            login_keychain_path_from_home("/tmp/hk2b-r6-decoy-home"),
            expected
        );
    }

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

    /// Negative control for the gate-13 path guard: pure path logic only, no
    /// Security framework or `security` CLI call, no login-keychain access.
    #[cfg(target_os = "macos")]
    #[test]
    #[should_panic(expected = "refusing to open the user's login keychain")]
    fn disposable_path_guard_rejects_the_login_keychain() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let search_list = vec![login.clone()];
        assert_disposable_keychain_path(&login, &root, &login, &search_list);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[should_panic(expected = "refusing keychain path outside temp root")]
    fn disposable_path_guard_rejects_a_non_temp_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let other = std::path::PathBuf::from("/tmp/hk2b-f2-not-a-temp-root/keychain-db");
        assert_disposable_keychain_path(&other, &root, &login, std::slice::from_ref(&login));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn disposable_path_guard_accepts_a_fresh_file_below_the_temp_root() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let fresh = root.join("fresh.keychain-db");
        assert_disposable_keychain_path(&fresh, &root, &login, std::slice::from_ref(&login));
    }

    /// V-M2 negative control: lexical `..` must not be normalized away after
    /// `strip_prefix`; `root/../x` resolves outside the disposable root.
    #[cfg(target_os = "macos")]
    #[test]
    #[should_panic(expected = "test keychain path must be a real file below the temp root")]
    fn disposable_path_guard_rejects_a_dotdot_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let escaping = root.join("..").join("x.keychain-db");
        assert_disposable_keychain_path(&escaping, &root, &login, std::slice::from_ref(&login));
    }

    /// V-M3 negative control: a symlink inside the temp root that names the
    /// login keychain must be refused by the pre-existing-path check. Only a
    /// symlink is created; the login keychain itself is never opened or read.
    #[cfg(target_os = "macos")]
    #[test]
    #[should_panic(expected = "test keychain path already exists and cannot be disposable")]
    fn disposable_path_guard_rejects_a_symlink_to_the_login_keychain() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let link = root.join("login-link.keychain-db");
        std::os::unix::fs::symlink(&login, &link).expect("symlink");
        assert_disposable_keychain_path(&link, &root, &login, &[]);
    }

    /// V-M3 negative control: any entry in the user's search list is refused,
    /// whether or not it is also the login keychain.
    #[cfg(target_os = "macos")]
    #[test]
    #[should_panic(expected = "refusing a user search-list keychain from a test")]
    fn disposable_path_guard_rejects_a_search_list_entry() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let listed = std::path::PathBuf::from("/Library/Keychains/fake-search-list.keychain-db");
        assert_disposable_keychain_path(&listed, &root, &login, std::slice::from_ref(&listed));
    }

    /// Gate 13: opening the disposable keychain the test just created is not a
    /// creation, so the location guards must accept an existing file. Asserting
    /// absence here is what made gate 13 fail deterministically.
    #[cfg(target_os = "macos")]
    #[test]
    fn disposable_location_guard_accepts_an_already_created_keychain() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let created = root.join("created.keychain-db");
        std::fs::write(&created, b"synthetic, not a keychain").expect("created file");
        assert_disposable_keychain_location(&created, &root, &login, std::slice::from_ref(&login));
    }

    /// The creator keeps the absence precondition: a path that already exists
    /// (including a planted symlink, V-M3) can never be a fresh disposable.
    #[cfg(target_os = "macos")]
    #[test]
    #[should_panic(expected = "test keychain path already exists and cannot be disposable")]
    fn disposable_creator_guard_still_refuses_an_existing_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical temp root");
        let home = account_home::current().expect("account home");
        let login = login_keychain_path_from_home(&home);
        let created = root.join("created.keychain-db");
        std::fs::write(&created, b"synthetic, not a keychain").expect("created file");
        assert_disposable_keychain_path(&created, &root, &login, std::slice::from_ref(&login));
    }
}

/// R4-C1: the release backend is the only code that builds a Security query.
/// Debug tests replace it with `MemoryLegacyBackend`, so this test runs only
/// in a release test build (`cargo test --release -p symvault-hk`). It uses a
/// disposable file keychain created by `security create-keychain` with an
/// explicit `-k` for every item; it never reads the login keychain, the search
/// list, the real helper or `~/.symvault`.
#[cfg(all(test, target_os = "macos", not(debug_assertions)))]
mod release_keychain_tests {
    use std::path::PathBuf;
    use std::process::Command;

    use super::{
        FileLoginKeychainBackend, LegacyBackend, SecurityLegacyKeychain, account_home,
        assert_disposable_keychain_path, login_keychain_path_from_home,
    };
    use crate::migration::{
        DefaultInventory, LegacyId, LegacyInventory, LegacyItem, LegacyKeychain,
    };

    const ACCOUNT: &str = "identity";
    const PASSWORD: &[u8] = b"go-keyring-base64:a2cyYjVyNQ==";

    struct DisposableKeychain {
        root: tempfile::TempDir,
        /// Canonical spelling of `root`, used by the path guard.
        canonical_root: PathBuf,
        path: PathBuf,
        password: String,
        login_path: PathBuf,
        search_list: Vec<PathBuf>,
    }

    impl DisposableKeychain {
        fn new(service: &str) -> Self {
            let root = tempfile::tempdir().expect("tempdir");
            // Canonicalize the root, not just the file: macOS temp roots are
            // usually reached through /var -> /private/var.
            let canonical_root = std::fs::canonicalize(root.path()).expect("canonical temp root");
            let path = canonical_root.join("t.keychain-db");
            let home = account_home::current().expect("account home");
            let login_path = login_keychain_path_from_home(&home);
            // Gate 13 already reads the user search list before and after the
            // test; pass that read-only snapshot in instead of querying the
            // search list here. A missing snapshot fails closed.
            let search_list: Vec<PathBuf> = std::env::var("SYMVAULT_TEST_KEYCHAIN_SEARCH_LIST")
                .expect(
                    "gate 13 must pass SYMVAULT_TEST_KEYCHAIN_SEARCH_LIST from `security list-keychains -d user`",
                )
                .lines()
                .map(|line| PathBuf::from(line.trim().trim_matches('"')))
                .filter(|entry| !entry.as_os_str().is_empty())
                .collect();
            // Fail closed before the first Security/CLI call: this path must
            // be a fresh file in this test's temp root, never the login
            // keychain or any keychain in the user's search list.
            assert_disposable_keychain_path(&path, &canonical_root, &login_path, &search_list);
            let password = format!(
                "hk2b-r5-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            );
            let created = Command::new("security")
                .args(["create-keychain", "-p", &password])
                .arg(&path)
                .status()
                .expect("security create-keychain");
            assert!(created.success(), "create-keychain failed");
            // Explicitly unlock the disposable keychain with its known
            // throw-away password, before any SecItem query can touch it.
            let unlocked = Command::new("security")
                .args(["unlock-keychain", "-p", &password])
                .arg(&path)
                .status()
                .expect("security unlock-keychain");
            assert!(unlocked.success(), "unlock-keychain failed");
            let added = Command::new("security")
                .args([
                    "add-generic-password",
                    "-A",
                    "-s",
                    service,
                    "-a",
                    ACCOUNT,
                    "-w",
                ])
                .arg(std::str::from_utf8(PASSWORD).expect("password text"))
                // macOS `security add-generic-password` takes the keychain as
                // a positional argument (there is no -k option); this keeps
                // the item out of the default keychain and search list.
                .arg(&path)
                .status()
                .expect("security add-generic-password");
            assert!(added.success(), "add-generic-password failed");
            Self {
                root,
                canonical_root,
                path,
                password,
                login_path,
                search_list,
            }
        }
    }

    impl Drop for DisposableKeychain {
        fn drop(&mut self) {
            let _ = Command::new("security")
                .args(["delete-keychain"])
                .arg(&self.path)
                .status();
            let _ = &self.password;
            let _ = &self.root;
        }
    }

    /// 200 query iterations on the shipped CF construction: with NULL
    /// dictionary callbacks and released values this segfaults in
    /// `SecItemCopyMatching`; retaining callbacks make all 200 find the item.
    #[test]
    fn file_login_keychain_backend_executes_200_rounds_on_a_disposable_keychain() {
        let root = tempfile::tempdir().expect("tempdir");
        let vault = root.path().join("hk2b-r5-disposable-vault");
        std::fs::create_dir_all(&vault).expect("vault dir");
        let service = format!(
            "symvault:{}",
            std::fs::canonicalize(&vault)
                .expect("canonical vault")
                .display()
        );
        let keychain = DisposableKeychain::new(&service);
        let backend = FileLoginKeychainBackend::new_disposable_test(
            keychain.path.clone(),
            &keychain.canonical_root,
            &keychain.login_path,
            &keychain.search_list,
        );
        let item = LegacyItem {
            id: LegacyId::L2,
            service: service.clone(),
            account: ACCOUNT.to_owned(),
        };
        for round in 0..200 {
            assert!(
                backend.contains(&service, ACCOUNT).expect("contains"),
                "round {round}: shipped query did not find the disposable item"
            );
            let value = backend.read(&service, ACCOUNT).expect("read");
            assert_eq!(value, PASSWORD, "round {round}: wrong bytes");
        }
        let enumerator =
            SecurityLegacyKeychain::new(FileLoginKeychainBackend::new_disposable_test(
                keychain.path.clone(),
                &keychain.canonical_root,
                &keychain.login_path,
                &keychain.search_list,
            ));
        let inventory = DefaultInventory.candidates(&vault);
        assert!(
            inventory
                .iter()
                .any(|candidate| candidate.service == item.service
                    && candidate.account == item.account),
            "the item is outside the shipped inventory"
        );
        assert!(
            enumerator
                .enumerate(&vault)
                .expect("enumerate")
                .iter()
                .any(|found| found.service == item.service && found.account == item.account),
            "enumerate missed the item"
        );
        assert!(enumerator.read(&item).is_some(), "adapter read failed");
        assert!(enumerator.delete(&item), "adapter delete failed");
        assert!(
            !backend
                .contains(&service, ACCOUNT)
                .expect("post-delete contains"),
            "the deleted item is still present"
        );
    }

    /// R5-M1: the old construction created both CFStrings before
    /// `SecKeychainOpen` and released neither on `CString::new`/open failure.
    /// The injected opener returns a CF object with one extra retain; a failed
    /// conversion must hand that retain back before returning the error.
    #[test]
    fn a_failed_conversion_releases_the_opened_keychain_reference() {
        use std::ffi::CString;

        use core_foundation_sys::base::{
            CFGetRetainCount, CFRelease, CFRetain, kCFAllocatorDefault,
        };
        use core_foundation_sys::string::{CFStringCreateWithCString, kCFStringEncodingUTF8};

        use super::build_query_with_opener;

        let backend =
            FileLoginKeychainBackend::new(PathBuf::from("/nonexistent/hk2b-r6-probe.keychain-db"));
        let marker = CString::new("retain-probe").expect("canary");
        let object = unsafe {
            CFStringCreateWithCString(kCFAllocatorDefault, marker.as_ptr(), kCFStringEncodingUTF8)
        };
        assert!(!object.is_null(), "retain probe was not created");
        let object = object as core_foundation_sys::base::CFTypeRef;
        let base = unsafe { CFGetRetainCount(object) };
        for (service, account) in [("bad\0service", "account"), ("service", "bad\0account")] {
            let result = build_query_with_opener(&backend, service, account, false, |_| {
                // SAFETY: one extra retain, owned by the CfOwned guard until
                // the error path releases it.
                unsafe { CFRetain(object) };
                Ok(object as *const _ as *mut std::ffi::c_void)
            });
            assert!(result.is_err(), "a NUL name must fail closed");
            assert_eq!(
                unsafe { CFGetRetainCount(object) },
                base,
                "build_query leaked the opened keychain reference"
            );
        }
        // SAFETY: the one retain this test created.
        unsafe { CFRelease(object) };
    }
}
