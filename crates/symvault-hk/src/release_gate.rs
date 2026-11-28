//! §4.2.6 release gate: real bundle path and secret-free DP probe before any
//! legacy read or main/agent vault access, plus the doctor's P-B findings.
//!
//! Both inputs are injected: a release CLI supplies the process executable and
//! a DP backend, while tests supply fixed answers and a fake backend. Nothing
//! here opens a user vault.

use std::path::{Component, Path, PathBuf};

use symvault_platform::bundle_path::{
    WRAPPER_BUNDLE_NAME, current_wrapper_bundle, wrapper_bundle_for_executable,
};

use crate::{
    error::{Code, HkError, HkResult},
    store::KeychainBackend,
};

/// Fixed answer for the bundle-path seam.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixedBundleCheck(pub bool);

impl FixedBundleCheck {
    pub const INSIDE: Self = Self(true);
    pub const OUTSIDE: Self = Self(false);
}

impl BundlePathCheck for FixedBundleCheck {
    fn in_wrapper(&self) -> bool {
        self.0
    }
}

/// Whether this process's real path is inside the signed wrapper.
pub trait BundlePathCheck: Send + Sync {
    fn in_wrapper(&self) -> bool;
}

/// Production check: realpath of the running executable, not `Bundle.main`.
pub struct SystemBundlePath;

impl BundlePathCheck for SystemBundlePath {
    fn in_wrapper(&self) -> bool {
        matches!(current_wrapper_bundle(), Ok(Some(_)))
    }
}

/// Bundle check first, DP probe second. A failure is the stable §4.2.6 code;
/// no legacy read, session or value is reachable after it.
pub fn assert_ready_with<B: KeychainBackend>(
    bundle: &dyn BundlePathCheck,
    backend: &B,
) -> HkResult<()> {
    if !bundle.in_wrapper() {
        return Err(HkError::new(Code::KeychainHardeningUnavailable));
    }
    match backend.probe() {
        Ok(()) => Ok(()),
        Err(_) => Err(HkError::new(Code::KeychainHardeningUnavailable)),
    }
}

/// The release CLI's gate. Non-macOS targets have no wrapper by definition and
/// never call this function.
#[cfg(target_os = "macos")]
pub fn assert_production_ready<B: KeychainBackend>(backend: &B) -> HkResult<()> {
    assert_ready_with(&SystemBundlePath, backend)
}

fn is_formula_location(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let components: Vec<String> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    components
        .iter()
        .any(|part| part == "Cellar" || part == "Formula")
        || text.contains("/opt/homebrew/opt/symvault")
        || text.contains("/usr/local/opt/symvault")
}

/// P-B doctor findings with both inputs injected. `in_wrapper` is the same
/// real-path answer the release gate uses; `candidates` are the discovered
/// `symvault` executables (PATH plus Homebrew locations).
#[must_use]
pub fn doctor_findings_with(in_wrapper: bool, candidates: &[PathBuf]) -> Vec<(String, String)> {
    let mut findings = Vec::new();
    if !in_wrapper {
        findings.push((
            "keychain_hardening_bundle".to_owned(),
            format!(
                "symvault resolves outside the wrapper ({WRAPPER_BUNDLE_NAME}); the protected store is unavailable"
            ),
        ));
    }
    for candidate in candidates {
        if candidate.file_name().and_then(|name| name.to_str()) == Some("symvault")
            && is_formula_location(candidate)
        {
            findings.push((
                "keychain_hardening_second_binary".to_owned(),
                format!(
                    "second symvault found in a Cellar or formula directory: {}",
                    candidate.display()
                ),
            ));
        }
    }
    findings
}

/// Production P-B discovery: PATH entries plus the standard Homebrew links.
#[must_use]
pub fn doctor_findings() -> Vec<(String, String)> {
    let in_wrapper = matches!(current_wrapper_bundle(), Ok(Some(_)));
    let mut candidates: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .map(|directory| directory.join("symvault"))
                .filter(|path| path.is_file())
                .collect()
        })
        .unwrap_or_default();
    for prefix in ["/opt/homebrew", "/usr/local"] {
        let path = PathBuf::from(prefix).join("bin/symvault");
        if path.is_file() {
            candidates.push(path);
        }
    }
    doctor_findings_with(in_wrapper, &candidates)
}

/// Exposes the wrapper decision for diagnostics without duplicating the path
/// helper's spelling.
pub fn real_bundle_for(
    executable: &Path,
) -> Result<Option<PathBuf>, symvault_platform::bundle_path::BundlePathError> {
    wrapper_bundle_for_executable(executable)
}
