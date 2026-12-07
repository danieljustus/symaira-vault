//! Decision B: branch `auth rotate-passphrase` by the HK hardening state.
//!
//! A completed macOS vault runs the HK2 `RotationEngine` R0–R9. Every other
//! vault keeps the shipping Go-compatible path byte-for-byte, except a vault
//! whose migration started but did not finish: that refuses with
//! `hardening_migration_required` and never touches a legacy item.

// The hardened path this module drives is macOS-only; off macOS only its
// platform-independent decisions are compiled and unit-tested, so the rest is
// unused there. macOS keeps the full dead-code lint.
#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use symvault_core::config::Config;
#[cfg(any(test, debug_assertions))]
use symvault_hk::FakeKeychain;
use symvault_hk::{
    AgeCrypto, Code, HkError, HkResult, KeychainBackend, MigrationState, RotationEngine,
    RotationInput, RotationReport, RotationState, StateRecord, SystemClock, mark_postcheck_failed,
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

/// R1's "end every session" step (§4.2.10b) with both ends injected.
///
/// Issue #1690: the helper `lock` and the cached-session revoke used to discard
/// their results, so a cached identity could outlive a rotation with no signal.
/// Every failure comes back as one ready-to-print warning; the caller prints
/// them after the run, which keeps a successful rotation's output unchanged.
fn end_sessions_with(
    vault: &Path,
    vault_string: &str,
    lock_helper: impl Fn(&Path) -> HkResult<()>,
    revoke: impl Fn(&str) -> Result<(), String>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Err(error) = lock_helper(vault) {
        warnings.push(crate::hk_xpc::session_end_warning(
            "the helper session",
            error.reason(),
        ));
    }
    if let Err(error) = revoke(vault_string) {
        warnings.push(crate::hk_xpc::session_end_warning(
            "the cached CLI session",
            &error,
        ));
    }
    warnings
}

/// Prints one warning per session that could not be ended. An empty slice
/// prints nothing, so a clean rotation keeps its current output.
fn report_session_end_failures(warnings: &[String]) {
    use std::io::Write;
    for warning in warnings {
        let _ = writeln!(std::io::stderr(), "{warning}");
    }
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

/// R0's identity source (design §4.2.10c, T-HK16a). The identity is always
/// fresh: an existing session is locked first and never reused. `migrated`
/// obtains it from the helper — one `begin_unlock`, exactly one presence
/// prompt, no typed current passphrase. `absent`/`declined` have no slot to
/// read, so the passphrase is typed (P-A: the terminal, never the environment).
pub(crate) fn rotation_r0_identity(
    vault: &Path,
    state: &StateRecord,
    session: Option<&dyn crate::hardened_session::HelperSession>,
    typed_passphrase: &mut dyn FnMut() -> Result<Zeroizing<String>, String>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    use symvault_hk::PassphrasePresence;
    match state.passphrase_presence {
        PassphrasePresence::Migrated => {
            let session = session.ok_or_else(|| {
                crate::hardened_session::refusal(
                    5,
                    "the signed helper is required to rotate a hardened vault's presence slot (design §4.2.10c R0)",
                )
            })?;
            session
                .lock(vault)
                .map_err(crate::hardened_session::refusal_for)?;
            crate::hardened_session::unlock_with(session, vault, typed_passphrase)?;
            let identity = crate::hardened_session::identity_with(session, vault)?;
            Ok(Zeroizing::new(
                symvault_crypto::identity_string(&identity)
                    .as_bytes()
                    .to_vec(),
            ))
        }
        PassphrasePresence::Absent | PassphrasePresence::Declined => {
            let ciphertext = std::fs::read(vault.join("identity.age"))
                .map_err(|error| format!("cannot read current passphrase: {error}"))?;
            let current = typed_passphrase()?;
            let identity =
                crate::identity_error::open_identity(vault, &ciphertext, current.as_bytes())
                    .map_err(|error| format!("current passphrase is incorrect: {error}"))?;
            Ok(Zeroizing::new(
                symvault_crypto::identity_string(&identity)
                    .as_bytes()
                    .to_vec(),
            ))
        }
    }
}

/// R8's postcheck (design §4.2.10c): the production path as the final canary.
/// The helper re-proves the rotation end-to-end — `begin_unlock` (one presence
/// prompt on the new active slot), one entry or manifest decrypt with the
/// identity it returns, then `lock`. The vault stays `complete` on failure.
pub(crate) fn rotation_postcheck(
    vault: &Path,
    session: Option<&dyn crate::hardened_session::HelperSession>,
) -> HkResult<()> {
    let session = session.ok_or_else(|| HkError::new(Code::KeychainHardeningUnavailable))?;
    session.begin_unlock(vault)?;
    let result = (|| {
        let bytes = session.identity(vault)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| HkError::new(Code::InvalidIdentity))?;
        let identity = symvault_crypto::parse_identity(text)
            .map_err(|_| HkError::new(Code::InvalidIdentity))?;
        let store = symvault_store::Store::open(vault, &identity)
            .map_err(|_| HkError::new(Code::RotationFailed))?;
        let read = store.read_session(&identity);
        let paths = read
            .list()
            .map_err(|_| HkError::new(Code::RotationFailed))?;
        // One entry decrypt; an empty vault proves the manifest instead. Only
        // metadata is decrypted: a value read needs its own approval (§5.1) and
        // the postcheck must never raise a second sheet.
        if let Some(path) = paths.first() {
            read.metadata(path)
                .map_err(|_| HkError::new(Code::RotationFailed))?;
        }
        Ok(())
    })();
    // §4.2.10c R8 ends with `lock` even when the decrypt failed.
    let _ = session.lock(vault);
    result
}

/// The shipped CLI path: prompts, engine, R8/R9. Never reaches the real
/// keychain in a debug build unless the in-memory override was requested.
#[cfg(target_os = "macos")]
pub(crate) fn run_cli(vault: &Path, state: StateRecord, yes: bool, quiet: bool) -> ExitCode {
    use std::io::Write;

    use crate::{GoTime, session_input};
    use symvault_hk::IdentityCrypto;

    let attempt = (|| -> Result<(), String> {
        crate::require_initialized(vault)?;
        // P-A/M-1: check for a terminal before reading any passphrase; absent
        // and declined slots have no cached passphrase to fall back on.
        if state.passphrase_presence != symvault_hk::PassphrasePresence::Migrated
            && !tty_available()
        {
            return Err("passphrase rotation needs a terminal".to_owned());
        }
        // T-HK16a: `migrated` proves the current identity through the helper
        // (one presence prompt) instead of a typed current passphrase.
        let hardened_state = state.passphrase_presence == symvault_hk::PassphrasePresence::Migrated;
        let typed_seen: std::cell::RefCell<Option<Zeroizing<String>>> =
            std::cell::RefCell::new(None);
        let mut typed_current = || {
            let value = session_input::read_passphrase("Current passphrase: ")
                .map_err(|error| format!("cannot read current passphrase: {error}"))?;
            *typed_seen.borrow_mut() = Some(Zeroizing::new(value.as_str().to_owned()));
            Ok(value)
        };
        let session = if state.passphrase_presence == symvault_hk::PassphrasePresence::Migrated {
            Some(crate::hardened_session::require_session()?)
        } else {
            None
        };
        let identity_text =
            rotation_r0_identity(vault, &state, session.as_deref(), &mut typed_current)?;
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
        // The shipping check needs the current passphrase. A `migrated` vault no
        // longer types it (R0 reads the presence slot) and the helper never
        // returns a slot secret (§4.2.3), so the check runs where it can.
        if let Some(current) = typed_seen.borrow().as_ref()
            && **current == *new_passphrase
        {
            return Err("new passphrase must be different from the current passphrase".to_owned());
        }
        // T-HK16a without slot secrets: for `migrated`, equality is proved by
        // decrypting the current envelope with the new passphrase. This runs
        // before the confirmation prompt, before any file is written and before
        // the postcheck's presence prompt, so a repeat costs no second sheet.
        if hardened_state
            && crate::identity_error::open_identity(
                vault,
                &std::fs::read(vault.join("identity.age"))
                    .map_err(|error| format!("cannot read current identity: {error}"))?,
                new_passphrase.as_bytes(),
            )
            .is_ok()
        {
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
            identity_text,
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
        // Issue #1690: R1's failures are collected here and printed after the
        // run instead of being discarded with `let _ =`.
        let session_failures: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let collect_failures = Arc::clone(&session_failures);
        let end_sessions: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            // R1 ends every CLI and helper session for this vault (§4.2.10b).
            // In a release build this is the typed XPC `lock` request; debug
            // fixtures use the inert seam and never contact launchd.
            let runtime = crate::runtime_session_manager();
            let warnings = end_sessions_with(
                &end_vault,
                &vault_string,
                crate::hk_xpc::lock_sessions,
                |vault| {
                    runtime
                        .manager
                        .revoke(vault)
                        .map_err(|error| error.to_string())
                },
            );
            *collect_failures.lock().expect("session failures") = warnings;
        });
        let postcheck_vault = vault.to_path_buf();
        // T-HK16a R8 asks for presence only on the hardened branch. Every other
        // hardening state keeps the shipping postcheck byte-for-byte (decrypt
        // `identity.age` with the new passphrase, compare the identity), and
        // must never contact the helper.
        let expected = input.identity.clone();
        let postcheck_passphrase = input.new_passphrase.clone();
        let postcheck: Arc<dyn Fn() -> HkResult<()> + Send + Sync> = Arc::new(move || {
            if hardened_state {
                return rotation_postcheck(
                    &postcheck_vault,
                    crate::hardened_session::session().as_deref(),
                );
            }
            let bytes = std::fs::read(postcheck_vault.join("identity.age"))
                .map_err(|_| HkError::new(Code::Io))?;
            let crypto = symvault_hk::AgeCrypto::shipping();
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
        // Issue #1690: R1's failures reach stderr even when the rotation
        // itself succeeded, and silence keeps the success output unchanged.
        report_session_end_failures(&session_failures.lock().expect("session failures"));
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
    use symvault_hk::IdentityCrypto;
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

    fn reply(response: symvault_hk::Response) -> String {
        serde_json::to_string(&symvault_hk::ResponseEnvelope {
            version: symvault_hk::PROTOCOL_VERSION,
            response,
        })
        .expect("encode reply")
    }

    fn ops_of(requests: &[String]) -> Vec<String> {
        requests
            .iter()
            .map(|json| {
                symvault_hk::protocol::decode_request(json)
                    .expect("valid request")
                    .request
                    .op()
                    .to_owned()
            })
            .collect()
    }

    /// T-HK16a: a `migrated` rotation proves the identity through the helper at
    /// R0 (fresh `lock` first, one `begin_unlock`) and re-proves it at R8 (one
    /// `begin_unlock` plus `lock`) — exactly two presence prompts and no typed
    /// current passphrase.
    #[test]
    fn a_migrated_rotation_asks_for_presence_exactly_twice() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("entries")).unwrap();
        std::fs::write(root.join("config.yaml"), "vault: {}\n").unwrap();
        let identity = symvault_crypto::generate_identity();
        let identity_text = symvault_crypto::identity_string(&identity);
        let crypto = AgeCrypto::shipping();
        let envelope = crypto
            .encrypt(
                identity_text.as_bytes(),
                &Zeroizing::new(b"old-passphrase-12".to_vec()),
            )
            .unwrap();
        std::fs::write(root.join("identity.age"), envelope).unwrap();
        // One entry, so R8 decrypts a real entry and not only the manifest.
        let store = symvault_store::Store::open(
            symvault_store::data_safety::test_support_pre_marked(root),
            &identity,
        )
        .unwrap();
        store
            .write_new_entry("probe", &symvault_store::Entry::default(), &identity)
            .unwrap();

        let mut record = state(MigrationState::Complete, RotationState::None);
        record.passphrase_presence = PassphrasePresence::Migrated;
        record.active_slot = Some(1);

        let hex: String = identity_text
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let transport = symvault_hk::RecordingTransport::new(vec![
            reply(symvault_hk::Response::Lock {
                unlocked_before: false,
            }),
            reply(symvault_hk::Response::BeginUnlock {
                already_unlocked: false,
                expires_in_s: 8 * 60 * 60,
                idle_lock: "none".to_owned(),
            }),
            reply(symvault_hk::Response::Identity {
                identity: hex.clone(),
            }),
            reply(symvault_hk::Response::BeginUnlock {
                already_unlocked: false,
                expires_in_s: 8 * 60 * 60,
                idle_lock: "none".to_owned(),
            }),
            reply(symvault_hk::Response::Identity { identity: hex }),
            reply(symvault_hk::Response::Lock {
                unlocked_before: true,
            }),
        ]);
        let client = symvault_hk::XpcClient::new(transport.clone());

        let r0 = rotation_r0_identity(root, &record, Some(&client), &mut || {
            panic!("a migrated rotation must not ask for the current passphrase")
        })
        .expect("R0 identity");
        assert_eq!(r0.as_slice(), identity_text.as_bytes());
        rotation_postcheck(root, Some(&client)).expect("R8 postcheck");

        let ops = ops_of(&transport.requests());
        assert_eq!(
            ops,
            vec![
                "lock",
                "begin_unlock",
                "identity",
                "begin_unlock",
                "identity",
                "lock"
            ],
            "R0 locks first, both stages unlock with presence, R8 ends with lock"
        );
        assert_eq!(
            ops.iter()
                .filter(|op| op.as_str() == "begin_unlock")
                .count(),
            2,
            "T-HK16a: exactly two presence prompts"
        );
    }

    /// Issue #1690: R1 must report a session that could not be ended instead of
    /// continuing as if every session were gone. Both ends are injected, so a
    /// failing helper and a failing session cache are covered in one case.
    #[test]
    fn a_failed_session_end_becomes_a_warning() {
        let warnings = end_sessions_with(
            Path::new("/vault"),
            "/vault",
            |_| Err(HkError::new(Code::Io)),
            |_| Err("cannot clear session: keychain busy".to_owned()),
        );
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].starts_with("Warning: could not end the helper session: "),
            "{}",
            warnings[0]
        );
        assert!(
            warnings[1].contains("the cached CLI session: cannot clear session: keychain busy"),
            "{}",
            warnings[1]
        );
    }

    /// A rotation whose sessions end cleanly prints nothing, so its output
    /// stays byte for byte what it was before #1690.
    #[test]
    fn ended_sessions_produce_no_warning() {
        let warnings = end_sessions_with(Path::new("/vault"), "/vault", |_| Ok(()), |_| Ok(()));
        assert!(warnings.is_empty(), "{warnings:?}");
        report_session_end_failures(&warnings);
    }
}
