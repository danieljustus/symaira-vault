#![deny(unsafe_code)]

#[path = "../src/session_commands.rs"]
#[allow(dead_code)]
mod session_commands;

use std::{sync::Arc, time::Duration};

use symvault_core::{
    config::AuthMethod,
    session::{MemoryKeyring, SessionManager},
};

fn manager() -> SessionManager {
    SessionManager::with_system_clock(Arc::new(MemoryKeyring::new()))
}

#[test]
fn status_matches_go_text_and_json_shapes() {
    let status = session_commands::auth_status(
        std::path::Path::new("/fixture/vault"),
        AuthMethod::Passphrase,
        session_commands::CacheStatus {
            backend: "os-keyring".into(),
            persistent: true,
            message: "fixture cache".into(),
        },
        false,
    )
    .unwrap();
    assert_eq!(
        session_commands::render_status(&status, "text", false, false).unwrap(),
        "Vault: /fixture/vault\nAuth method: passphrase\nTouch ID available: false\nSession cache: os-keyring (persistent: true)\nKeyring health: available\n"
    );
    let json = session_commands::render_status(&status, "text", true, false).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["touchIDAvailable"], false);
    assert_eq!(value["cache"]["message"], "fixture cache");
}

#[test]
fn status_quiet_suppresses_both_formats() {
    let status = session_commands::auth_status(
        std::path::Path::new("/fixture/vault"),
        AuthMethod::Touchid,
        session_commands::CacheStatus {
            backend: "memory".into(),
            persistent: false,
            message: "memory-only".into(),
        },
        true,
    )
    .unwrap();
    assert_eq!(
        session_commands::render_status(&status, "json", false, true).unwrap(),
        ""
    );
}

#[test]
fn lock_revokes_all_entries_and_check_tracks_identity() {
    let manager = manager();
    let vault = std::path::Path::new("/fixture/vault");
    manager
        .save_passphrase(
            vault.to_str().unwrap(),
            b"fixture",
            Duration::from_secs(60),
            Duration::from_secs(600),
        )
        .unwrap();
    assert!(session_commands::session_active(&manager, vault));

    assert_eq!(
        session_commands::lock(&manager, vault, false).unwrap(),
        "Vault locked\n"
    );
    assert!(!session_commands::session_active(&manager, vault));

    manager
        .save_identity(
            vault.to_str().unwrap(),
            b"identity",
            Duration::from_secs(60),
            Duration::from_secs(600),
        )
        .unwrap();
    assert!(session_commands::session_active(&manager, vault));
    session_commands::lock(&manager, vault, true).unwrap();
    assert!(!session_commands::session_active(&manager, vault));
}

#[test]
fn malformed_vault_path_is_rejected_before_keyring_access() {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(vec![0xff]));
        let manager = manager();
        let error = session_commands::lock(&manager, &path, false).unwrap_err();
        assert_eq!(error, "vault path is not valid UTF-8");
    }
}

/// `unlock --check --json` is one document per session kind, and text mode
/// prints none: the shipped `Session active` stderr line stays the only text
/// output.
#[test]
fn unlock_check_renders_one_document_per_session_kind() {
    use session_commands::{IDLE_LOCK, SESSION_AGENT, SESSION_HELPER, SESSION_LEGACY, UnlockCheck};

    let active_helper = UnlockCheck::active(SESSION_HELPER, Some(28_800), IDLE_LOCK);
    assert_eq!(
        session_commands::render_unlock_check(&active_helper, true).unwrap(),
        "{\"unlocked\":true,\"expires_in_s\":28800,\"idle_lock\":\"none\",\"session\":\"helper\"}\n"
    );
    // The legacy cache has no single remaining lifetime: `null`, not a guess.
    let active_legacy = UnlockCheck::active(SESSION_LEGACY, None, IDLE_LOCK);
    assert_eq!(
        session_commands::render_unlock_check(&active_legacy, true).unwrap(),
        "{\"unlocked\":true,\"expires_in_s\":null,\"idle_lock\":\"none\",\"session\":\"legacy\"}\n"
    );
    let locked_agent = UnlockCheck::locked(SESSION_AGENT, IDLE_LOCK);
    assert_eq!(
        session_commands::render_unlock_check(&locked_agent, true).unwrap(),
        "{\"unlocked\":false,\"expires_in_s\":null,\"idle_lock\":\"none\",\"session\":\"agent\"}\n"
    );
    // Text mode renders nothing: its lines are the frozen stderr ones.
    assert_eq!(
        session_commands::render_unlock_check(&active_helper, false).unwrap(),
        ""
    );
    assert_eq!(
        session_commands::render_unlock_check(&locked_agent, false).unwrap(),
        ""
    );
}
