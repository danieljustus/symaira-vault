//! Decision B: branch `auth rotate-passphrase` by the HK hardening state.
//!
//! A completed macOS vault runs the HK2 `RotationEngine` R0–R9. Every other
//! vault keeps the shipping Go-compatible path byte-for-byte, except a vault
//! whose migration started but did not finish: that refuses with
//! `hardening_migration_required` and never touches a legacy item.

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use symvault_core::config::Config;
#[cfg(any(test, debug_assertions))]
use symvault_hk::FakeKeychain;
use symvault_hk::{
    AgeCrypto, Code, HkError, HkResult, IdentityCrypto, KeychainBackend, MigrationState,
    RotationEngine, RotationInput, RotationReport, RotationState, StateRecord, SystemClock,
    mark_postcheck_failed,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RotationBranch {
    /// The HK2 engine owns this vault.
    Hardened,
    /// The shipping Go-compatible command owns this vault.
    Legacy,
    /// A partial migration must never be rotated by the legacy path.
    Refuse,
}

/// Pure branch selection. `hardening_platform` is true only for a macOS build
/// that has a DP backend; the debug-only in-memory override is compiled out of
/// release builds.
#[must_use]
pub(crate) fn rotation_branch(
    state: Option<&StateRecord>,
    macos_build: bool,
    hardening_platform: bool,
) -> RotationBranch {
    if !macos_build {
        return RotationBranch::Legacy;
    }
    match state {
        None => RotationBranch::Legacy,
        Some(state) if state.state == MigrationState::None => RotationBranch::Legacy,
        Some(state)
            if hardening_platform
                && state.state == MigrationState::Complete
                && state.rotation.state == RotationState::None =>
        {
            RotationBranch::Hardened
        }
        // A debug macOS build without a DP backend cannot run the engine;
        // a completed vault is not partially migrated, so keep the shipped path.
        Some(state)
            if state.state == MigrationState::Complete
                && state.rotation.state == RotationState::None =>
        {
            RotationBranch::Legacy
        }
        Some(_) => RotationBranch::Refuse,
    }
}

/// True when the calling process may type a passphrase. Absent and declined
/// presence slots have no cached passphrase: the TTY is the only source (P-A).
#[must_use]
pub(crate) fn tty_available() -> bool {
    std::io::stdin().is_terminal()
}

/// Builds the R0 input from the state record. Only the journal-named spare is
/// offered; the engine revalidates all of it under both locks.
pub(crate) fn rotation_input(
    vault: &Path,
    state: &StateRecord,
    identity: Zeroizing<Vec<u8>>,
    new_passphrase: Zeroizing<Vec<u8>>,
) -> HkResult<RotationInput> {
    use symvault_hk::{PassphrasePresence, SlotMode};
    let (slot_mode, old_slot, spare_slot) = match state.passphrase_presence {
        PassphrasePresence::Migrated => {
            let active = state
                .active_slot
                .filter(|slot| (1..=2).contains(slot))
                .ok_or_else(|| HkError::new(Code::RotationFailed))?;
            let spare = if active == 1 { 2 } else { 1 };
            (SlotMode::Migrated, Some(active), Some(spare))
        }
        PassphrasePresence::Absent => (SlotMode::Absent, None, None),
        PassphrasePresence::Declined => (SlotMode::Declined, None, None),
    };
    Ok(RotationInput {
        vault: vault.to_path_buf(),
        identity,
        new_passphrase,
        slot_mode,
        old_slot,
        spare_slot,
    })
}

/// R1–R9 with injectable backend and callbacks. The R1 session-end hook is the
/// XPC `lock` seam (decision D); R8's postcheck is supplied by the caller so a
/// test can prove it runs exactly once after a completed rotation.
pub(crate) fn run_hardened<B: KeychainBackend>(
    input: RotationInput,
    backend: &B,
    end_sessions: Arc<dyn Fn() + Send + Sync>,
    postcheck: Arc<dyn Fn() -> HkResult<()> + Send + Sync>,
) -> HkResult<RotationReport> {
    let vault = input.vault.clone();
    let engine = RotationEngine::new(backend, AgeCrypto::shipping(), Arc::new(SystemClock))
        .with_session_end_hook(end_sessions);
    let report = engine.rotate(input)?;
    if let RotationReport::Complete {
        postcheck_required, ..
    } = report
        && postcheck_required
        && let Err(error) = postcheck()
    {
        mark_postcheck_failed(&vault, error.reason())?;
    }
    stamp_last_rotated(&vault);
    Ok(report)
}

/// R9's best-effort config stamp. Go treats a config write failure as a
/// warning after the identity is already rotated; this keeps that contract.
fn stamp_last_rotated(vault: &Path) {
    let path = vault.join("config.yaml");
    let Ok(mut config) = Config::load(&path) else {
        return;
    };
    let stamp = crate::GoTime::now().to_rfc3339_nano();
    let vault_config = config.vault.get_or_insert_with(Default::default);
    vault_config.last_rotated = Some(stamp);
    let _ = config.save_to(&path);
}

/// The shipped CLI path: prompts, engine, R8/R9. Never reaches the real
/// keychain in a debug build unless the in-memory override was requested.
#[cfg(target_os = "macos")]
pub(crate) fn run_cli(vault: &Path, state: StateRecord, yes: bool, quiet: bool) -> ExitCode {
    use std::io::Write;
    use symvault_hk::HkError;

    use crate::{GoTime, identity_error, session_input};

    let attempt = (|| -> Result<(), String> {
        crate::require_initialized(vault)?;
        // P-A/M-1: check for a terminal before reading any passphrase; absent
        // and declined slots have no cached passphrase to fall back on.
        if state.passphrase_presence != symvault_hk::PassphrasePresence::Migrated
            && !tty_available()
        {
            return Err("passphrase rotation needs a terminal".to_owned());
        }
        let original = std::fs::read(vault.join("identity.age"))
            .map_err(|error| format!("cannot read current passphrase: {error}"))?;
        let current = session_input::read_passphrase("Current passphrase: ")
            .map_err(|error| format!("cannot read current passphrase: {error}"))?;
        let identity = identity_error::open_identity(vault, &original, current.as_bytes())
            .map_err(|error| format!("current passphrase is incorrect: {error}"))?;
        let identity_text = symvault_crypto::identity_string(&identity);
        let new_passphrase =
            session_input::read_passphrase("New passphrase (minimum 12 characters): ")
                .map_err(|error| format!("cannot read new passphrase: {error}"))?;
        if new_passphrase.len() < 12 {
            return Err("passphrase must be at least 12 characters".to_owned());
        }
        let confirmation = session_input::read_passphrase("Confirm new passphrase: ")
            .map_err(|error| format!("cannot read confirmation: {error}"))?;
        if *new_passphrase != *confirmation {
            return Err("passphrases do not match".to_owned());
        }
        if *current == *new_passphrase {
            return Err("new passphrase must be different from the current passphrase".to_owned());
        }
        if !yes {
            eprint!("Change vault passphrase? (y/N): ");
            std::io::stderr()
                .flush()
                .map_err(|error| error.to_string())?;
            let mut answer = String::new();
            if std::io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("read confirmation: {error}"))?
                == 0
                && answer.is_empty()
            {
                return Err("read confirmation: EOF".to_owned());
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Canceled");
                return Ok(());
            }
        }
        let input = rotation_input(
            vault,
            &state,
            Zeroizing::new(identity_text.as_bytes().to_vec()),
            Zeroizing::new(new_passphrase.as_bytes().to_vec()),
        )
        .map_err(|error| error.reason().to_owned())?;
        if input.slot_mode != symvault_hk::SlotMode::Migrated && !tty_available() {
            // P-A: absent/declined slots have no cached passphrase; the only
            // acceptable source is a human at a terminal, never the environment.
            return Err("passphrase rotation needs a terminal".to_owned());
        }
        let vault_string = vault
            .to_str()
            .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?
            .to_owned();
        let end_vault = vault.to_path_buf();
        let end_sessions: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            // R1 ends every CLI and helper session for this vault (§4.2.10b).
            // In a release build this is the typed XPC `lock` request; debug
            // fixtures use the inert seam and never contact launchd.
            crate::hk_xpc::lock_sessions(&end_vault);
            let runtime = crate::runtime_session_manager();
            let _ = runtime.manager.revoke(&vault_string);
        });
        let expected = input.identity.clone();
        let postcheck_passphrase = input.new_passphrase.clone();
        let postcheck_vault = vault.to_path_buf();
        let postcheck: Arc<dyn Fn() -> HkResult<()> + Send + Sync> = Arc::new(move || {
            let bytes = std::fs::read(postcheck_vault.join("identity.age"))
                .map_err(|_| HkError::new(Code::Io))?;
            let crypto = AgeCrypto::shipping();
            // The rotation published the new envelope; the postcheck proves the
            // new passphrase yields the byte-identical identity. The real
            // helper prompt count stays an HK5 signed-build gate.
            let decrypted = crypto.decrypt(&bytes, &postcheck_passphrase)?;
            if decrypted.as_slice() != expected.as_slice() {
                return Err(HkError::new(Code::RotationFailed));
            }
            Ok(())
        });
        #[cfg(debug_assertions)]
        let report = if debug_backend_override() {
            let backend = FakeKeychain::new();
            run_hardened(input, &backend, end_sessions, postcheck)
        } else {
            let backend = symvault_hk::macos::SecurityKeychain;
            run_hardened(input, &backend, end_sessions, postcheck)
        }
        .map_err(|error| error.reason().to_owned())?;
        #[cfg(not(debug_assertions))]
        let report = run_hardened(
            input,
            &symvault_hk::macos::SecurityKeychain,
            end_sessions,
            postcheck,
        )
        .map_err(|error| error.reason().to_owned())?;
        if !quiet {
            match report {
                RotationReport::Complete { generation, .. } => {
                    println!(
                        "Passphrase rotated successfully. generation={generation} last_rotated={} backend={}",
                        GoTime::now().to_rfc3339_nano(),
                        backend_kind()
                    );
                }
                RotationReport::RolledBack => println!("Passphrase rotation rolled back."),
            }
        }
        Ok(())
    })();
    if let Err(error) = &attempt {
        let _ = writeln!(std::io::stderr(), "Error: {error}");
    }
    crate::finish_vault_result_exit_1(attempt)
}

/// The backend a CLI process uses for a hardened rotation. The in-memory
/// override is a debug-only test seam, never present in a release binary.
#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn debug_backend_override() -> bool {
    std::env::var("SYMVAULT_HK2B_ROTATION").as_deref() == Ok("memory")
}

#[cfg(not(all(target_os = "macos", debug_assertions)))]
pub(crate) fn debug_backend_override() -> bool {
    false
}

/// Platform eligibility: release macOS, or the explicit debug fixture.
pub(crate) fn hardening_platform() -> bool {
    cfg!(target_os = "macos") && (cfg!(not(debug_assertions)) || debug_backend_override())
}

/// The backend used by the hardened path. Only compiled on macOS; the fake
/// exists for the debug override and is not linked into a release binary.
#[cfg(target_os = "macos")]
pub(crate) fn backend_kind() -> &'static str {
    if debug_backend_override() {
        "memory"
    } else {
        "dp"
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn backend_kind() -> &'static str {
    "memory"
}

#[cfg(test)]
mod tests {
    use super::*;
    use symvault_hk::{MigrationState, PassphrasePresence, RotationState, StateRecord};

    fn state(migration: MigrationState, rotation: RotationState) -> StateRecord {
        let mut record = StateRecord {
            state: migration,
            ..Default::default()
        };
        record.rotation.state = rotation;
        record
    }

    #[test]
    fn only_a_completed_mac_vault_takes_the_engine() {
        assert_eq!(
            rotation_branch(
                Some(&state(MigrationState::Complete, RotationState::None)),
                true,
                true,
            ),
            RotationBranch::Hardened
        );
        // A debug macOS fixture without the DP override stays on the legacy
        // path; a completed migration is not a partial one.
        assert_eq!(
            rotation_branch(
                Some(&state(MigrationState::Complete, RotationState::None)),
                true,
                false,
            ),
            RotationBranch::Legacy
        );
        assert_eq!(
            rotation_branch(
                Some(&state(MigrationState::Complete, RotationState::None)),
                false,
                false
            ),
            RotationBranch::Legacy
        );
        assert_eq!(rotation_branch(None, true, true), RotationBranch::Legacy);
        assert_eq!(
            rotation_branch(
                Some(&state(MigrationState::None, RotationState::None)),
                true,
                true
            ),
            RotationBranch::Legacy
        );
    }

    #[test]
    fn a_partially_migrated_vault_refuses_instead_of_using_the_legacy_path() {
        for migration in [
            MigrationState::Prepared,
            MigrationState::Written,
            MigrationState::Verified,
            MigrationState::Cutover,
            MigrationState::NeedsAttention,
        ] {
            assert_eq!(
                rotation_branch(Some(&state(migration, RotationState::None)), true, true),
                RotationBranch::Refuse,
                "{migration:?} must not use the legacy rotation"
            );
        }
        assert_eq!(
            rotation_branch(
                Some(&state(MigrationState::Complete, RotationState::InProgress)),
                true,
                true
            ),
            RotationBranch::Refuse
        );
    }

    #[test]
    fn the_engine_path_runs_r8_and_stamps_r9() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.yaml"),
            "vault:\n  last_rotated: null\n",
        )
        .unwrap();
        let mut record = state(MigrationState::Complete, RotationState::None);
        record.passphrase_presence = symvault_hk::PassphrasePresence::Migrated;
        record.active_slot = Some(1);
        record.presence_slots = 1;
        symvault_hk::write_state(dir.path(), &record).unwrap();
        let crypto = AgeCrypto::shipping();
        let identity = Zeroizing::new(
            symvault_crypto::identity_string(&symvault_crypto::generate_identity())
                .as_bytes()
                .to_vec(),
        );
        let old_envelope = crypto
            .encrypt(&identity, &Zeroizing::new(b"old-passphrase-12".to_vec()))
            .unwrap();
        std::fs::write(dir.path().join("identity.age"), old_envelope).unwrap();

        let ends = Arc::new(AtomicUsize::new(0));
        let posts = Arc::new(AtomicUsize::new(0));
        let end_counter = ends.clone();
        let end_hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            end_counter.fetch_add(1, Ordering::SeqCst);
        });
        let post_counter = posts.clone();
        let post_hook: Arc<dyn Fn() -> HkResult<()> + Send + Sync> = Arc::new(move || {
            post_counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let input = rotation_input(
            dir.path(),
            &record,
            identity,
            Zeroizing::new(b"new-passphrase-12".to_vec()),
        )
        .unwrap();
        let backend = FakeKeychain::new();
        let report = run_hardened(input, &backend, end_hook, post_hook).unwrap();
        assert!(matches!(report, RotationReport::Complete { .. }));
        assert_eq!(ends.load(Ordering::SeqCst), 1, "R1 ends the sessions");
        assert_eq!(posts.load(Ordering::SeqCst), 1, "R8 postcheck runs once");
        let config = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();
        assert!(config.contains("last_rotated"), "{config}");
        let after = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        assert_eq!(after.generation, 1);
    }

    #[test]
    fn a_migrated_slot_names_the_journal_spare_and_absent_names_none() {
        let mut record = state(MigrationState::Complete, RotationState::None);
        record.passphrase_presence = PassphrasePresence::Migrated;
        record.active_slot = Some(2);
        let input = rotation_input(
            Path::new("/vault"),
            &record,
            Zeroizing::new(b"identity".to_vec()),
            Zeroizing::new(b"new-passphrase-1234".to_vec()),
        )
        .unwrap();
        assert_eq!(input.old_slot, Some(2));
        assert_eq!(input.spare_slot, Some(1));

        record.passphrase_presence = PassphrasePresence::Absent;
        record.active_slot = None;
        let input = rotation_input(
            Path::new("/vault"),
            &record,
            Zeroizing::new(b"identity".to_vec()),
            Zeroizing::new(b"new-passphrase-1234".to_vec()),
        )
        .unwrap();
        assert_eq!(input.old_slot, None);
        assert_eq!(input.spare_slot, None);
    }
}
