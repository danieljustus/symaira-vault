//! Decision F: an actual second process holds the vault `.lock` while the
//! parent attempts a non-blocking state read. No real keychain, launchd or
//! `~/.symvault` is touched.

#![cfg(debug_assertions)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use symvault_hk::{Code, debug_hold_vault_lock, try_state_under_lock};

const CHILD_ENV: &str = "SYMVAULT_HK2B_R3_LOCK_CHILD";
const VAULT_ENV: &str = "SYMVAULT_HK2B_R3_LOCK_VAULT";
const MARKER_ENV: &str = "SYMVAULT_HK2B_R3_LOCK_MARKER";

/// Child entry point. It is a no-op in the ordinary test run and only acts
/// when the parent sets the environment variables.
#[test]
fn second_process_holds_the_vault_lock() {
    let Ok(vault) = std::env::var(VAULT_ENV) else {
        return;
    };
    let marker = std::env::var(MARKER_ENV).expect("marker");
    debug_hold_vault_lock(
        Path::new(&vault),
        Path::new(&marker),
        Duration::from_millis(1500),
    )
    .expect("child lock");
}

#[test]
fn state_read_refuses_while_another_process_holds_dot_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path().to_path_buf();
    let marker: PathBuf = dir.path().join("child.holds-lock");

    let child = Command::new(std::env::current_exe().expect("test binary"))
        .arg("--exact")
        .arg("second_process_holds_the_vault_lock")
        .env(CHILD_ENV, "1")
        .env(VAULT_ENV, &vault)
        .env(MARKER_ENV, &marker)
        .spawn()
        .expect("spawn child");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "child never acquired the lock");

    let error = try_state_under_lock(&vault).expect_err("lock must be exclusive across processes");
    assert_eq!(error.code(), Code::RotationInProgress);

    let status = child.wait_with_output().expect("child result");
    assert!(status.status.success(), "{:?}", status.stderr);
    assert!(try_state_under_lock(&vault).is_ok());
}
