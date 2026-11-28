//! Decision C: §4.2.6 release gate. The bundle-path and DP probe are injected
//! so the refusal and the doctor findings can be proven without a signed app,
//! a real login keychain or a Homebrew install.

use std::path::PathBuf;

use symvault_hk::{
    Code, FakeKeychain, Fault, FixedBundleCheck, KEYCHAIN_HARDENING_MESSAGE, assert_ready_with,
    doctor_findings_with,
};

#[test]
fn a_bare_binary_refuses_before_the_dp_probe() {
    let backend = FakeKeychain::new();
    let error = assert_ready_with(&FixedBundleCheck::OUTSIDE, &backend).unwrap_err();
    assert_eq!(error.code(), Code::KeychainHardeningUnavailable);
    assert!(backend.writes().is_empty(), "no item was written");
    assert_eq!(
        KEYCHAIN_HARDENING_MESSAGE,
        "Symaira Vault needs the Symaira Vault cask; this command cannot use the protected store. No legacy session is used."
    );
}

#[test]
fn a_wrapper_inside_the_bundle_still_needs_a_working_dp_probe() {
    let ok = FakeKeychain::new();
    assert!(assert_ready_with(&FixedBundleCheck::INSIDE, &ok).is_ok());
    assert_eq!(ok.writes().len(), 1, "the secret-free probe was written");

    let broken = FakeKeychain::new();
    broken.inject(Fault::Probe);
    let error = assert_ready_with(&FixedBundleCheck::INSIDE, &broken).unwrap_err();
    assert_eq!(error.code(), Code::KeychainHardeningUnavailable);
}

#[test]
fn doctor_names_the_bare_binary_and_extra_cellar_copies() {
    let findings = doctor_findings_with(
        false,
        &[
            PathBuf::from("/usr/local/bin/symvault"),
            PathBuf::from("/opt/homebrew/Cellar/symvault/0.26.0/bin/symvault"),
            PathBuf::from("/usr/local/opt/symvault/bin/symvault"),
            PathBuf::from("/Applications/Symaira Vault.app/Contents/MacOS/symvault"),
        ],
    );
    assert_eq!(findings.len(), 3, "{findings:?}");
    assert!(findings[0].1.contains("outside the wrapper"));
    assert!(findings[1].1.contains("Cellar"));
    assert!(findings[2].1.contains("formula"));
}
