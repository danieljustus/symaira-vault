//! Decision B: the shipped `auth rotate-passphrase` branches on the HK
//! hardening state. Frozen binary fixtures keep the legacy path; a partially
//! migrated vault refuses without reading a legacy item.

#![cfg(target_os = "macos")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_symvault"))
}

fn rotate(vault: &Path, state: Option<&str>) -> Output {
    let root = tempfile::tempdir().expect("temp root");
    let home = root.path().join("home");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(vault.join("entries")).expect("vault");
    fs::write(
        vault.join("config.yaml"),
        "security:\n  value_approval: required\n",
    )
    .expect("config");
    if let Some(state) = state {
        fs::write(
            vault.join(".hk-migration.json"),
            format!("{{\"schema_version\":3,\"vault_kind\":\"main\",\"state\":\"{state}\"}}"),
        )
        .expect("state");
    }
    let mut command = Command::new(binary());
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("TMPDIR", home.join("tmp"))
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C")
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("--vault")
        .arg(vault)
        .args(["auth", "rotate-passphrase", "--yes"])
        .current_dir(&home)
        .stdin(std::process::Stdio::null());
    command.output().expect("run symvault")
}

#[test]
fn a_partial_migration_refuses_before_the_legacy_path() {
    let vault = tempfile::tempdir().expect("vault");
    let out = rotate(vault.path(), Some("prepared"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "stderr: {stderr}");
    assert!(stderr.contains("hardening_migration_required"), "{stderr}");
    // Issue #1675: the stable code alone is not actionable. The first line is
    // unchanged and the next step follows it.
    assert!(
        stderr.contains("Error: hardening_migration_required\n"),
        "{stderr}"
    );
    assert!(stderr.contains("symvault hardening status"), "{stderr}");
    assert!(stderr.contains("symvault hardening migrate"), "{stderr}");
    assert!(stderr.contains("docs/migration-0.26.md"), "{stderr}");
}

#[test]
fn a_plain_vault_keeps_the_shipping_go_compatible_path() {
    let vault = tempfile::tempdir().expect("vault");
    let out = rotate(vault.path(), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("hardening_migration_required"), "{stderr}");
    assert_ne!(out.status.code(), Some(5), "stderr: {stderr}");
}

#[test]
fn a_debug_complete_vault_without_the_override_keeps_the_legacy_path() {
    // Release macOS builds take the engine; debug fixtures stay identical.
    let vault = tempfile::tempdir().expect("vault");
    let out = rotate(vault.path(), Some("complete"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("hardening_migration_required"), "{stderr}");
}
