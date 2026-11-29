//! Round-4: one bootstrap function for every caller (CLI `init`, FFI
//! `init_vault` and `hardening migrate`). Release and debug run this exact
//! code; only the injected backend, prompt, approval, session terminator and
//! helper-seam answers differ. A `cfg(not(debug_assertions))` twin is never
//! part of the flow again (N-C1, N-I4).

use std::path::Path;

use zeroize::Zeroizing;

use crate::{
    Code, HkError, HkResult, MigrationEngine, MigrationInput, MigrationState, VaultKind,
    store::KeychainBackend,
};

/// The only profile-dependent selection: frozen debug process fixtures use the
/// legacy no-op; tests that cover the release path pass `Engine` with injected
/// fakes. A release binary cannot construct `Fixture`.
pub enum BootstrapBackend<B: KeychainBackend + 'static> {
    #[cfg(debug_assertions)]
    Fixture,
    Engine(MigrationEngine<B>),
}

/// Runs B0–B8 on a freshly created vault. The engine is supplied by the caller
/// so tests use fakes and production uses the DP/Security/launchd adapters.
/// `helper_registered` is the typed result of the helper probe; callers must
/// fail before creating a vault if that probe is unavailable.
pub fn bootstrap_after_init_with<B: KeychainBackend + 'static>(
    vault: &Path,
    passphrase: &Zeroizing<Vec<u8>>,
    backend: BootstrapBackend<B>,
    helper_registered: bool,
) -> HkResult<()> {
    bootstrap_after_init_kind_with(
        vault,
        passphrase,
        backend,
        helper_registered,
        VaultKind::Main,
    )
}

/// §4.4.5a: the same B0–B8 flow with a vault kind. An agent vault needs no
/// helper and never writes a presence item; the engine selects its target set
/// from `kind` and seals `off` with the agent item names.
pub fn bootstrap_after_init_kind_with<B: KeychainBackend + 'static>(
    vault: &Path,
    passphrase: &Zeroizing<Vec<u8>>,
    backend: BootstrapBackend<B>,
    helper_registered: bool,
    kind: VaultKind,
) -> HkResult<()> {
    #[cfg(debug_assertions)]
    let BootstrapBackend::Engine(engine) = backend else {
        return Ok(());
    };
    #[cfg(not(debug_assertions))]
    let BootstrapBackend::Engine(engine) = backend;
    let report = engine.run(MigrationInput {
        vault: vault.to_path_buf(),
        kind,
        helper_registered,
        user_passphrase: Some(passphrase.clone()),
    })?;
    if report.state != MigrationState::Complete {
        // §4.4.5: a partial bootstrap is not a usable vault. The engine's
        // journal/state record stays resumable by `hardening migrate`; the
        // caller refuses instead of reporting success.
        return Err(HkError::new(Code::KeychainHardeningUnavailable));
    }
    Ok(())
}
