//! HK1 bundle-path helper (design §4.2.6, addendum r9.1 B3/F3).
//!
//! The cask links `Contents/MacOS/symvault` into the Homebrew `bin` directory.
//! Over that symlink `Bundle.main` is `nil`, so the wrapper decision is made
//! from the process's own executable path, canonicalised with realpath(3),
//! never from `Bundle.main`. HK2/HK3 decide when a failure becomes fatal; this
//! slice only exposes the check.

use std::{
    fmt,
    path::{Path, PathBuf},
};

/// Bundle directory name defined by §4.2.1.
pub const WRAPPER_BUNDLE_NAME: &str = "Symaira Vault.app";
/// The one executable identifier decided by HK0 step 10 and recorded in ADR 0057.
pub const WRAPPER_IDENTIFIER: &str = "com.symaira.symvault";

/// A path could not be resolved to a real executable location.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundlePathError(String);

impl BundlePathError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for BundlePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BundlePathError {}

/// Resolve an executable path (which may be a cask symlink) through realpath
/// and return the containing `Symaira Vault.app`, if any.
///
/// `Bundle.main` is unusable here: HK0 F3 measured `bundle_id=nil` when the
/// binary was reached through a Homebrew binary link. The bundle layout check
/// also rejects a directory that merely has the right name.
pub fn wrapper_bundle_for_executable(
    executable: &Path,
) -> Result<Option<PathBuf>, BundlePathError> {
    let real = std::fs::canonicalize(executable).map_err(|error| {
        BundlePathError::new(format!(
            "cannot resolve executable path {}: {error}",
            executable.display()
        ))
    })?;
    Ok(real
        .ancestors()
        .find(|candidate| {
            candidate.file_name().and_then(|name| name.to_str()) == Some(WRAPPER_BUNDLE_NAME)
                && candidate.join("Contents/MacOS").is_dir()
        })
        .map(Path::to_path_buf))
}

/// A symlinked executable whose real path is inside the signed bundle.
///
/// `SMAppService.agent(plistName:)` resolves its plist through the *calling*
/// process's main bundle. Core Foundation derives that main bundle from the
/// raw process path and does not canonicalise it, so a Homebrew-style link
/// can resolve to no bundle (or the wrong one). Callers can re-exec through
/// the returned path before asking for helper status or registration. A real
/// path already inside the bundle returns `None`: no re-exec is needed.
pub fn bundle_reexec_path(executable: &Path) -> Result<Option<PathBuf>, BundlePathError> {
    let is_link = std::fs::symlink_metadata(executable)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false);
    if !is_link {
        return Ok(None);
    }
    let real = std::fs::canonicalize(executable).map_err(|error| {
        BundlePathError::new(format!(
            "cannot resolve executable path {}: {error}",
            executable.display()
        ))
    })?;
    if wrapper_bundle_for_executable(&real)?.is_some() {
        Ok(Some(real))
    } else {
        Ok(None)
    }
}

/// This process's executable path from `_NSGetExecutablePath` on macOS
/// (`std::env::current_exe()` elsewhere). The result is not yet canonicalised.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn executable_path() -> Result<PathBuf, BundlePathError> {
    use std::{
        ffi::OsString,
        os::{
            raw::{c_char, c_int, c_uint},
            unix::ffi::OsStringExt,
        },
    };

    unsafe extern "C" {
        fn _NSGetExecutablePath(buffer: *mut c_char, size: *mut c_uint) -> c_int;
    }

    let mut size: c_uint = 256;
    loop {
        let mut buffer = vec![0_u8; size as usize];
        let mut reported = size;
        // `_NSGetExecutablePath` returns -1 and writes the needed size when the
        // buffer is too small, otherwise 0 with a NUL-terminated path.
        // SAFETY: `buffer` is writable for `reported` bytes, which equals its length.
        if unsafe { _NSGetExecutablePath(buffer.as_mut_ptr().cast::<c_char>(), &mut reported) } == 0
        {
            let end = buffer
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(buffer.len());
            return Ok(PathBuf::from(OsString::from_vec(buffer[..end].to_vec())));
        }
        if reported <= size || reported > 1024 * 1024 {
            return Err(BundlePathError::new("_NSGetExecutablePath failed"));
        }
        size = reported;
    }
}

/// Non-macOS hosts use the standard library equivalent; the wrapper check is
/// only meaningful on macOS but stays unit-testable everywhere.
#[cfg(not(target_os = "macos"))]
pub fn executable_path() -> Result<PathBuf, BundlePathError> {
    std::env::current_exe()
        .map_err(|error| BundlePathError::new(format!("cannot read current executable: {error}")))
}

/// `_NSGetExecutablePath` + realpath + bundle-layout check for the running
/// process. Exposed for HK2/HK3; HK1 deliberately does not enforce it at
/// startup.
pub fn current_wrapper_bundle() -> Result<Option<PathBuf>, BundlePathError> {
    wrapper_bundle_for_executable(&executable_path()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::{Path, PathBuf},
        process,
        sync::atomic::{AtomicU32, Ordering},
    };

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let root = std::env::temp_dir().join(format!(
                "symvault-bundle-path-{name}-{}-{}",
                process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).expect("fixture root");
            // The resolver returns canonical paths; under a symlinked temp dir
            // (macOS /var -> /private/var) the raw spelling would never match.
            let root = fs::canonicalize(&root).expect("canonical fixture root");
            Self { root }
        }

        fn bundle_cli(&self) -> PathBuf {
            let cli = self
                .root
                .join(WRAPPER_BUNDLE_NAME)
                .join("Contents/MacOS/symvault");
            fs::create_dir_all(cli.parent().unwrap()).expect("bundle MacOS dir");
            fs::write(&cli, b"synthetic cli\n").expect("bundle cli");
            cli
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn real_path_inside_bundle_resolves_to_bundle() {
        let fixture = Fixture::new("real");
        let cli = fixture.bundle_cli();
        let bundle = wrapper_bundle_for_executable(&cli).unwrap().unwrap();
        assert_eq!(bundle, fixture.root.join(WRAPPER_BUNDLE_NAME));
    }

    #[test]
    fn symlinked_cask_path_resolves_to_the_same_bundle() {
        let fixture = Fixture::new("symlink");
        let cli = fixture.bundle_cli();
        let link_dir = fixture.root.join("bin");
        fs::create_dir(&link_dir).unwrap();
        let link = link_dir.join("symvault");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&cli, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&cli, &link).unwrap();
        assert_eq!(
            wrapper_bundle_for_executable(&link).unwrap().unwrap(),
            fixture.root.join(WRAPPER_BUNDLE_NAME)
        );
    }

    #[test]
    fn helper_reexec_path_is_the_canonical_bundle_executable_for_a_link() {
        let fixture = Fixture::new("reexec-link");
        let cli = fixture.bundle_cli();
        let link_dir = fixture.root.join("bin");
        fs::create_dir(&link_dir).unwrap();
        let link = link_dir.join("symvault");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&cli, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&cli, &link).unwrap();
        assert_eq!(
            bundle_reexec_path(&link).unwrap(),
            Some(fs::canonicalize(&cli).unwrap())
        );
    }

    #[test]
    fn helper_reexec_path_is_none_for_a_real_bundle_executable() {
        let fixture = Fixture::new("reexec-real");
        let cli = fixture.bundle_cli();
        assert_eq!(bundle_reexec_path(&cli).unwrap(), None);
    }

    #[test]
    fn helper_reexec_path_is_none_for_a_link_outside_a_bundle() {
        let fixture = Fixture::new("reexec-outside");
        let cli = fixture.bundle_cli();
        let copy = fixture.root.join("copied-symvault");
        fs::copy(&cli, &copy).unwrap();
        let link = fixture.root.join("linked-symvault");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&copy, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&copy, &link).unwrap();
        assert_eq!(bundle_reexec_path(&link).unwrap(), None);
    }

    #[test]
    fn copied_binary_outside_bundle_is_not_a_wrapper() {
        let fixture = Fixture::new("copy");
        let cli = fixture.bundle_cli();
        let copy = fixture.root.join("copied-symvault");
        fs::copy(&cli, &copy).unwrap();
        assert_eq!(wrapper_bundle_for_executable(&copy).unwrap(), None);
    }

    #[test]
    fn lookalike_name_without_bundle_layout_is_not_a_wrapper() {
        let fixture = Fixture::new("lookalike");
        let fake = fixture
            .root
            .join(WRAPPER_BUNDLE_NAME)
            .join("Contents/symvault");
        fs::create_dir_all(fake.parent().unwrap()).unwrap();
        fs::write(&fake, b"synthetic\n").unwrap();
        assert_eq!(wrapper_bundle_for_executable(&fake).unwrap(), None);
    }

    #[test]
    fn missing_path_is_an_error_not_a_silent_outside_result() {
        let fixture = Fixture::new("missing");
        let missing: &Path = &fixture.root.join("does-not-exist");
        assert!(wrapper_bundle_for_executable(missing).is_err());
    }

    #[test]
    fn executable_path_matches_current_exe() {
        let raw = executable_path().unwrap();
        assert!(raw.is_file(), "{raw:?}");
        let canonical = fs::canonicalize(&raw).unwrap();
        let current = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(canonical, current);
    }

    #[test]
    fn identifier_constant_is_the_recorded_decision() {
        assert_eq!(WRAPPER_IDENTIFIER, "com.symaira.symvault");
        assert_eq!(WRAPPER_BUNDLE_NAME, "Symaira Vault.app");
    }
}
