//! Hidden `hardening` command group (design §4.4, §4.4.5a, §4.4.6, §6.1).
//!
//! `symvault hardening status|migrate|verify-presence|forget-passphrase|
//! purge-legacy` is intercepted before clap, like the `access` group, so the
//! frozen help, completion and Go differential surfaces stay byte-identical.
//! Every answer is a value-free JSON document; no item value, passphrase or
//! identity is printed. The shipped seams for HK4's gate MAC and ValueGate
//! approvals, HK5's OS presence prompt and HK4's signed CLI are fail-closed:
//! this slice provides the engine and the command surface, not the secrets.

// The hardened path this module drives is macOS-only; off macOS only its
// platform-independent decisions are compiled and unit-tested, so the rest is
// unused there. macOS keeps the full dead-code lint.
#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::json;
use symvault_hk::{
    AgeCrypto, HkError, HkResult, MigrationEngine, MigrationInput, PassphraseSource, VaultKind,
};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use symvault_hk::macos::SecurityKeychain;

const FLAG_GLOBALS: [&str; 5] = ["json", "quiet", "passphrase-presence", "recover", "confirm"];

/// Fixed, value-free text for the canonical-path refusal. The stable code is
/// the typed `vault_kind_mismatch`; no path is echoed.
const CANONICAL_KIND_MESSAGE: &str = "hardening migrate refuses to relabel a canonical vault path; \
                                      use a separate vault for --vault-kind agent";

/// Issue #1675: the one next step for a vault that has not finished the
/// keychain hardening cutover. `hardening_migration_required` alone tells an
/// operator nothing to do, so the refusal line in `main` and the `doctor` row
/// both name these commands, and both keep the machine-readable code stable.
pub(crate) const MIGRATION_NEXT_STEP: &str =
    "run 'symvault hardening status' and 'symvault hardening migrate' (see docs/migration-0.26.md)";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verb {
    Status,
    Migrate,
    VerifyPresence,
    ForgetPassphrase,
    PurgeLegacy,
    Help,
}

impl Verb {
    fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Migrate => "migrate",
            Self::VerifyPresence => "verify-presence",
            Self::ForgetPassphrase => "forget-passphrase",
            Self::PurgeLegacy => "purge-legacy",
            Self::Help => "--help",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        match word {
            "status" => Some(Self::Status),
            "migrate" => Some(Self::Migrate),
            "verify-presence" => Some(Self::VerifyPresence),
            "forget-passphrase" => Some(Self::ForgetPassphrase),
            "purge-legacy" => Some(Self::PurgeLegacy),
            "--help" | "-h" | "help" => Some(Self::Help),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Invocation {
    verb: Verb,
    vault: Option<PathBuf>,
    profile: Option<String>,
    kind: VaultKind,
    recover: bool,
    passphrase_presence: bool,
    item: Option<String>,
    confirm: bool,
    json: bool,
}

struct TtyPassphrase {
    used: std::sync::atomic::AtomicBool,
}

impl TtyPassphrase {
    fn new() -> Self {
        Self {
            used: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl PassphraseSource for TtyPassphrase {
    fn next(&self) -> Option<Zeroizing<Vec<u8>>> {
        if self.used.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let typed = rpassword::prompt_password("Symaira Vault passphrase: ").ok()?;
        Some(Zeroizing::new(typed.into_bytes()))
    }
}

#[derive(Debug)]
struct ClapError(String);

impl ClapError {
    /// Maps an internal parser detail to one fixed, value-free public message.
    /// The original token is never echoed (review I-8).
    fn public_message(&self) -> &'static str {
        match self.0.as_str() {
            "unknown hardening command" => "unknown hardening command",
            "unexpected argument" => "unexpected argument",
            "flag needs a value" => "flag needs a value",
            "unknown flag" => "unknown flag",
            _ => "invalid hardening arguments",
        }
    }
}

fn emit(value: serde_json::Value) {
    let _ = writeln!(io::stdout().lock(), "{value}");
}

fn failure(code: &str, message: &str, json: bool, exit: Option<u8>) -> ExitCode {
    if json {
        emit(json!({"schema_version": 1, "ok": false, "code": code, "message": message}));
    } else {
        let _ = writeln!(io::stderr().lock(), "Error: {code}: {message}");
    }
    ExitCode::from(exit.unwrap_or(9))
}

/// The index of the command word after root flags. Mirrors
/// `access_commands::command_index`: a token named `hardening` in a value or
/// a flag position is never a command (review I-8).
fn command_index(tail: &[&str]) -> Option<usize> {
    let mut index = 0;
    while let Some(token) = tail.get(index) {
        if *token == "--" {
            return None;
        }
        if let Some(body) = token.strip_prefix("--") {
            let (name, inline) = body.split_once('=').unwrap_or((body, ""));
            if ["vault", "profile", "vault-kind", "item"].contains(&name) {
                index += if inline.is_empty() { 2 } else { 1 };
                continue;
            }
            if FLAG_GLOBALS.contains(&name) {
                index += 1;
                continue;
            }
            return None;
        }
        if token.starts_with('-') && *token != "-" {
            return None;
        }
        return Some(index);
    }
    None
}

/// Returns `None` for every argv that is not a `hardening` invocation.
pub(crate) fn intercept(args: &[OsString]) -> Option<ExitCode> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    intercept_with_home(args, &home)
}

/// V-m2: the first state record may not label a canonical vault path as the
/// other kind. This reuses `init`'s single canonical-path decision (including
/// symlinks and `..`) and returns the typed mismatch code; it never opens a
/// keychain, prompts or writes state.
fn migrate_kind_with(home: &Path, vault: &Path, kind: VaultKind) -> HkResult<()> {
    let explicit = match kind {
        VaultKind::Agent => Some("agent"),
        VaultKind::Main => Some("main"),
    };
    crate::init_vault_kind_with(home, vault, explicit)
        .map(|_| ())
        .map_err(|_| HkError::new(symvault_hk::Code::VaultKindMismatch))
}

fn intercept_with_home(args: &[OsString], home: &Path) -> Option<ExitCode> {
    let tail = args.get(1..)?;
    let words: Vec<&str> = tail.iter().map_while(|word| word.to_str()).collect();
    // Only the command word counts. A value or flag token equal to
    // "hardening" must stay with its own command (review I-8).
    let index = command_index(&words)?;
    if words.get(index) != Some(&"hardening") {
        return None;
    }
    // Root flags may precede the command word; move them behind it so the
    // same parser handles both `symvault --vault /v hardening status` and
    // `symvault hardening status --vault /v`.
    let mut reordered: Vec<&str> = words[index + 1..].to_vec();
    reordered.extend_from_slice(&words[..index]);
    let invocation = match parse(&reordered) {
        Ok(invocation) => invocation,
        Err(error) => {
            return Some(failure(
                "invalid_value",
                error.public_message(),
                false,
                None,
            ));
        }
    };
    if invocation.verb == Verb::Help {
        print_usage();
        return Some(ExitCode::SUCCESS);
    }
    let vault =
        match crate::resolve_vault(invocation.vault.as_deref(), invocation.profile.as_deref()) {
            Ok(vault) => vault,
            Err(message) => {
                return Some(failure(
                    "config_invalid",
                    &message,
                    invocation.json,
                    Some(9),
                ));
            }
        };
    // V-m2: refuse a canonical relabel before the HK2B preflight opens the
    // keychain and before the engine can write the first state record. The
    // recorded-immutability check in the engine only covers later records.
    if invocation.verb == Verb::Migrate
        && let Err(error) = migrate_kind_with(home, &vault, invocation.kind)
    {
        return Some(failure(
            error.reason(),
            CANONICAL_KIND_MESSAGE,
            invocation.json,
            Some(error.exit_code()),
        ));
    }
    let result = dispatch(&invocation, &vault);
    Some(match result {
        Ok(code) => code,
        Err(error) => failure(
            error.reason(),
            error.reason(),
            invocation.json,
            Some(error.exit_code()),
        ),
    })
}

fn parse(words: &[&str]) -> Result<Invocation, ClapError> {
    let verb = words
        .first()
        .and_then(|word| Verb::parse(word))
        .ok_or_else(|| ClapError("unknown hardening command".to_owned()))?;
    let mut invocation = Invocation {
        verb,
        vault: None,
        profile: None,
        kind: VaultKind::Main,
        recover: false,
        passphrase_presence: false,
        item: None,
        confirm: false,
        json: false,
    };
    let mut index = 1;
    while let Some(word) = words.get(index) {
        let (name, inline) = match word.strip_prefix("--") {
            Some(body) => match body.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (body, None),
            },
            None => return Err(ClapError("unexpected argument".to_owned())),
        };
        if FLAG_GLOBALS.contains(&name) {
            match name {
                "json" => invocation.json = true,
                "recover" => invocation.recover = true,
                "passphrase-presence" => invocation.passphrase_presence = true,
                "confirm" => invocation.confirm = true,
                _ => {
                    // `quiet` is accepted for root-flag compatibility.
                }
            }
            index += 1;
            continue;
        }
        let value = if let Some(value) = inline {
            value
        } else {
            let next = words
                .get(index + 1)
                .ok_or_else(|| ClapError("flag needs a value".to_owned()))?;
            index += 1;
            (*next).to_owned()
        };
        match name {
            "vault" => invocation.vault = Some(PathBuf::from(value)),
            "profile" => invocation.profile = Some(value),
            "item" => invocation.item = Some(value),
            "vault-kind" => {
                invocation.kind = match value.as_str() {
                    "agent" => VaultKind::Agent,
                    "main" => VaultKind::Main,
                    _ => return Err(ClapError("--vault-kind must be main or agent".to_owned())),
                };
            }
            _ => return Err(ClapError("unknown flag".to_owned())),
        }
        index += 1;
    }
    Ok(invocation)
}

/// N-C1/N-I4: one builder for `init` bootstrap and `hardening migrate`. Both
/// run the same engine with the real presence prompt and XPC session end;
/// tests exercise the shared engine with injected fakes instead.
#[cfg(target_os = "macos")]
fn wired_engine<B: symvault_hk::KeychainBackend + Clone + 'static>(
    base: MigrationEngine<B>,
    backend: B,
    vault: &Path,
    canary: Arc<dyn symvault_hk::IdentityCanary>,
) -> MigrationEngine<B> {
    use std::sync::Arc;

    #[cfg(not(debug_assertions))]
    use symvault_hk::MacOsPresencePrompt;
    #[cfg(debug_assertions)]
    use symvault_hk::NoPrompt;
    use symvault_hk::{Hk2GateSeal, PresencePrompt, SessionTerminator};

    struct XpcSessions;
    impl SessionTerminator for XpcSessions {
        fn end_open_sessions(&self, vault: &Path) {
            // Issue #1690: a failed helper `lock` is reported, never swallowed.
            // The trait reports no status, so the warning is the signal that a
            // pre-migration identity may still be live in the helper.
            if let Err(error) = crate::hk_xpc::lock_sessions(vault) {
                crate::hk_xpc::warn_session_end_failure("the helper session", error.reason());
            }
        }
    }

    // R4-M5: a debug `hardening migrate` must never construct an LAContext:
    // frozen process tests and developer runs must not raise a Touch ID sheet.
    // The release profile uses the real prompt; the shared engine and all its
    // other seams stay identical.
    #[cfg(debug_assertions)]
    let prompt: Arc<dyn PresencePrompt> = Arc::new(NoPrompt);
    #[cfg(not(debug_assertions))]
    let prompt: Arc<dyn PresencePrompt> = Arc::new(MacOsPresencePrompt::default());

    base.with_crypto(Arc::new(AgeCrypto::shipping()))
        .with_prompt(prompt)
        .with_gate(Arc::new(Hk2GateSeal::new(backend)))
        .with_approval(Arc::new(crate::hk_value_gate::approval(vault)))
        .with_sessions(Arc::new(XpcSessions))
        .with_canary(canary)
}

/// §4.4.5: a fresh release macOS install bootstraps the main vault from
/// `init`. The same shared HK function runs in tests with injected fakes;
/// frozen debug process fixtures use the explicit no-op backend selection.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub(crate) fn bootstrap_after_init_kind(
    vault: &Path,
    passphrase: &Zeroizing<Vec<u8>>,
    kind: VaultKind,
) -> HkResult<()> {
    // §4.4.5a B0: an agent vault neither needs nor contacts the helper.
    let helper = if kind == VaultKind::Agent {
        false
    } else {
        crate::hk_xpc::require_helper_registered()?
    };
    let engine = wired_engine(
        engine()?,
        SecurityKeychain,
        vault,
        Arc::new(symvault_hk::NewVaultCanary),
    );
    symvault_hk::bootstrap_after_init_kind_with(
        vault,
        passphrase,
        symvault_hk::BootstrapBackend::Engine(engine),
        helper,
        kind,
    )
}

#[cfg(all(target_os = "macos", debug_assertions))]
pub(crate) fn bootstrap_after_init_kind(
    _vault: &Path,
    _passphrase: &Zeroizing<Vec<u8>>,
    _kind: VaultKind,
) -> HkResult<()> {
    // Frozen Go-oracle fixtures run in debug with a memory keyring. They must
    // stay byte-identical; the release path itself is covered by the shared
    // `bootstrap_after_init_kind_with` tests with injected fakes.
    symvault_hk::bootstrap_after_init_kind_with::<symvault_hk::store::FakeKeychain>(
        _vault,
        _passphrase,
        symvault_hk::BootstrapBackend::Fixture,
        false,
        _kind,
    )
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn bootstrap_after_init_kind(
    _vault: &Path,
    _passphrase: &Zeroizing<Vec<u8>>,
    _kind: VaultKind,
) -> HkResult<()> {
    Ok(())
}

/// The one unsafe primitive in this group: a read-only passwd lookup. The
/// CLI crate denies `unsafe`; the wrapper keeps the rest of the module safe.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod account_home {
    pub(super) fn current() -> Option<String> {
        // SAFETY: getuid/getpwuid are process-scoped, read-only calls; the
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

/// N-M7: the file keychain path comes from the account database, not `$HOME`.
/// A different `HOME` in a test process must not redirect reads or deletes.
#[cfg(target_os = "macos")]
#[cfg_attr(any(test, debug_assertions), allow(dead_code))]
fn login_keychain_path() -> HkResult<PathBuf> {
    login_keychain_path_for(None)
}

/// `home_override` exists only for the regression test: it stands in for a
/// mutated `HOME` and must be ignored. Production always passes `None`.
#[cfg(target_os = "macos")]
#[cfg_attr(any(test, debug_assertions), allow(dead_code))]
fn login_keychain_path_for(_home_override: Option<&str>) -> HkResult<PathBuf> {
    let home = account_home::current()
        .ok_or_else(|| HkError::new(symvault_hk::Code::KeychainHardeningUnavailable))?;
    // R5-M4: one path spelling for the CLI and the FFI; neither may follow
    // `$HOME` or a caller override.
    Ok(symvault_hk::login_keychain_path_from_home(&home))
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn engine() -> HkResult<MigrationEngine<SecurityKeychain>> {
    use symvault_hk::{FileLoginKeychainBackend, SecurityLegacyKeychain};
    let keychain = login_keychain_path()?;
    // Issue #1689: the release builder takes only the concrete shipped adapter.
    Ok(
        MigrationEngine::new(SecurityKeychain).with_login_keychain(Arc::new(
            SecurityLegacyKeychain::new(FileLoginKeychainBackend::new(keychain)),
        )),
    )
}

#[cfg(all(target_os = "macos", debug_assertions))]
fn engine() -> HkResult<MigrationEngine<SecurityKeychain>> {
    Ok(MigrationEngine::new(SecurityKeychain))
}

#[cfg(not(target_os = "macos"))]
fn engine() -> HkResult<MigrationEngine<symvault_hk::store::FakeKeychain>> {
    Err(HkError::new(
        symvault_hk::Code::KeychainHardeningUnavailable,
    ))
}

/// HK2b startup order for this hidden command group: recovery, locked state
/// read, then the command decision. The debug-only backend override keeps
/// process tests away from the login keychain; release builds never read it.
#[cfg(target_os = "macos")]
fn recover_and_decide(invocation: &Invocation, vault: &std::path::Path) -> HkResult<()> {
    let operation = format!("hardening {}", invocation.verb.as_str());
    let policy = symvault_hk::PreflightPolicy::Tolerant;
    #[cfg(debug_assertions)]
    if std::env::var("SYMVAULT_HK2B_TEST_BACKEND").as_deref() == Ok("memory") {
        let backend = symvault_hk::FakeKeychain::new();
        return symvault_hk::preflight(vault, &operation, &backend, policy).map(|_| ());
    }
    symvault_hk::preflight(
        vault,
        &operation,
        &symvault_hk::macos::SecurityKeychain,
        policy,
    )
    .map(|_| ())
}

fn dispatch(invocation: &Invocation, vault: &std::path::Path) -> HkResult<ExitCode> {
    #[cfg(target_os = "macos")]
    recover_and_decide(invocation, vault)?;
    // The state record is pure metadata; `status` works before cutover and
    // never touches the keychain.
    if invocation.verb == Verb::Status {
        let state = symvault_hk::read_state(vault)?;
        let (state_name, presence, slots, generation, pending, rotation, origin) =
            if let Some(record) = state {
                (
                    record.state.as_str().to_owned(),
                    record.passphrase_presence.as_str().to_owned(),
                    record.presence_slots,
                    record.generation,
                    record.legacy_pending.clone(),
                    record.rotation.state.as_str().to_owned(),
                    record.origin,
                )
            } else {
                (
                    "none".to_owned(),
                    "absent".to_owned(),
                    0,
                    0,
                    Vec::new(),
                    "none".to_owned(),
                    "unknown".to_owned(),
                )
            };
        if invocation.json {
            emit(json!({
                "schema_version": 1,
                "hardening_state": state_name,
                "origin": origin,
                "passphrase_presence": presence,
                "presence_slots": slots,
                "generation": generation,
                "rotation": rotation,
                "legacy_pending": pending,
            }));
        } else {
            emit(json!({
                "hardening_state": state_name,
                "passphrase_presence": presence,
                "presence_slots": slots,
                "generation": generation,
                "rotation": rotation,
                "legacy_pending_n": pending.len(),
            }));
        }
        return Ok(ExitCode::SUCCESS);
    }

    #[cfg(target_os = "macos")]
    // N-I4: the same wired engine as `init` — real presence prompt, XPC
    // session terminator, DP gate and ValueGate approval. NoPrompt is gone.
    let built = wired_engine(
        engine()?,
        SecurityKeychain,
        vault,
        Arc::new(symvault_hk::StoreCanary),
    );

    #[cfg(target_os = "macos")]
    {
        dispatch_on(built, invocation, vault)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (invocation, vault);
        engine()?;
        unreachable!()
    }
}

#[cfg(target_os = "macos")]
fn dispatch_on(
    built: MigrationEngine<SecurityKeychain>,
    invocation: &Invocation,
    vault: &std::path::Path,
) -> HkResult<ExitCode> {
    let state = symvault_hk::read_state(vault)?;
    let operation = format!("hardening {}", invocation.verb.as_str());
    let decision = symvault_hk::command_decision(state.as_ref(), &operation);
    if decision != symvault_hk::CommandDecision::Allow {
        return Err(HkError::new(match decision {
            symvault_hk::CommandDecision::RotationInProgress => {
                symvault_hk::Code::RotationInProgress
            }
            symvault_hk::CommandDecision::RotationIncomplete => {
                symvault_hk::Code::RotationIncomplete
            }
            symvault_hk::CommandDecision::LegacyItemsPending => {
                symvault_hk::Code::LegacyItemsPending
            }
            symvault_hk::CommandDecision::MigrationRequired => {
                symvault_hk::Code::HardeningMigrationRequired
            }
            symvault_hk::CommandDecision::Allow => unreachable!(),
        }));
    }
    // HK2b owns general CLI startup recovery (rotation::startup) and the
    // doctor output route; this group consumes the exported decision API.
    let input = MigrationInput {
        vault: vault.to_path_buf(),
        kind: invocation.kind,
        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        helper_registered: crate::hk_xpc::require_helper_registered()?,
        #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
        helper_registered: crate::hk_xpc::helper_registered(),
        user_passphrase: None,
    };
    // Hidden prompt for `migrate`/repair. The engine calls the source only
    // when a legacy item fails to yield a usable identity (M-2), so no
    // unnecessary terminal prompt happens.
    let built = built.with_passphrase(Arc::new(TtyPassphrase::new()));
    dispatch_on_with_input(built, invocation, vault, input)
}

#[cfg(target_os = "macos")]
fn dispatch_on_with_input(
    built: MigrationEngine<SecurityKeychain>,
    invocation: &Invocation,
    vault: &std::path::Path,
    input: MigrationInput,
) -> HkResult<ExitCode> {
    let result = match invocation.verb {
        Verb::Migrate if invocation.passphrase_presence => {
            built.repair_presence(&input).map(|report| {
                json!({
                    "schema_version": 1,
                    "state": report.state.as_str(),
                    "passphrase_presence": report.passphrase_presence.as_str(),
                    "generation": report.generation,
                    "legacy_pending": report.legacy_pending,
                })
            })
        }
        Verb::Migrate => built
            .with_passphrase(Arc::new(TtyPassphrase::new()))
            .run(input)
            .map(|report| {
                json!({
                    "schema_version": 1,
                    "state": report.state.as_str(),
                    "origin": report.origin,
                    "identity_source": report.identity_source,
                    "passphrase_source": report.passphrase_source,
                    "passphrase_presence": report.passphrase_presence.as_str(),
                    "migration_prompts": report.migration_prompts,
                    "legacy_pending": report.legacy_pending,
                })
            }),
        Verb::VerifyPresence => built
            .verify_presence(vault, invocation.kind, invocation.recover)
            .map(|summary| json!({"schema_version": 1, "ok": true, "summary": summary})),
        Verb::ForgetPassphrase => {
            // Round 3: carry the live config bytes and old/new values through
            // the HK3 seam so ValueGate can approve a real `auth_change`.
            let config = std::fs::read(vault.join("config.yaml")).unwrap_or_default();
            let old = symvault_hk::read_state(vault)
                .ok()
                .flatten()
                .map(|state| state.passphrase_presence.as_str().to_owned());
            symvault_hk::set_auth_change_values(symvault_hk::ApprovalValues {
                config,
                key: "security.passphrase_presence".to_owned(),
                old,
                new: Some("absent".to_owned()),
            });
            built
                .forget_passphrase(vault)
                .map(|()| json!({"schema_version": 1, "ok": true, "passphrase_presence": "absent"}))
        }
        Verb::PurgeLegacy => {
            let name = invocation.item.as_deref().unwrap_or_default();
            if !invocation.confirm {
                return Err(HkError::new(symvault_hk::Code::ApprovalDenied));
            }
            built
                .purge_legacy(vault, name)
                .map(|()| json!({"schema_version": 1, "ok": true, "item": name}))
        }
        Verb::Status | Verb::Help => unreachable!("handled before the keychain is opened"),
    };
    let document = result?;
    emit(document);
    Ok(ExitCode::SUCCESS)
}

fn print_usage() {
    let _ = io::stdout().write_all(
        b"Symaira Vault hardening (hidden; see docs/access-approval.md)\n\n\
Usage:\n\
  symvault hardening status [--json]\n\
  symvault hardening migrate [--passphrase-presence] [--json]\n\
  symvault hardening verify-presence [--recover] [--json]\n\
  symvault hardening forget-passphrase [--json]\n\
  symvault hardening purge-legacy --item <name> --confirm [--json]\n\n\
--vault-kind main|agent selects the vault kind (default main).\n\
All answers are value-free. The gate MAC (HK4), the approvals and the OS\n\
presence prompt (HK5) are fail-closed in this slice.\n",
    );
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<OsString> {
        std::iter::once(OsString::from("symvault"))
            .chain(words.iter().map(OsString::from))
            .collect()
    }

    #[test]
    fn parsing_keeps_the_root_vault_flag_and_all_repair_flags() {
        let args = argv(&[
            "--vault",
            "/fixture/vault",
            "hardening",
            "migrate",
            "--passphrase-presence",
            "--json",
        ]);
        let words: Vec<&str> = args[1..].iter().map_while(|w| w.to_str()).collect();
        let index = words.iter().position(|w| *w == "hardening").unwrap();
        let mut reordered = words[index + 1..].to_vec();
        reordered.extend_from_slice(&words[..index]);
        let parsed = parse(&reordered).unwrap();
        assert_eq!(parsed.verb, Verb::Migrate);
        assert_eq!(parsed.vault, Some(PathBuf::from("/fixture/vault")));
        assert!(parsed.passphrase_presence);
        assert!(parsed.json);
    }

    #[test]
    fn unrelated_argv_is_not_intercepted() {
        assert!(intercept(&argv(&["list"])).is_none());
        assert!(intercept(&argv(&["access", "status"])).is_none());
        assert!(intercept(&argv(&["get", "hardening"])).is_none());
        assert!(intercept(&argv(&["search", "hardening"])).is_none());
        assert!(intercept(&argv(&["--vault", "hardening", "status"])).is_none());
        assert!(intercept(&argv(&["__complete", "get", "hardening"])).is_none());
        assert!(intercept(&argv(&["--", "hardening", "status"])).is_none());
    }

    #[test]
    fn parse_errors_never_echo_the_offending_token() {
        let canary = "TOP-SECRET-CANARY-4b53f2";
        let error = parse(&["migrate", &format!("--{canary}")]).unwrap_err();
        assert!(!error.0.contains(canary));
        assert_eq!(error.0, "flag needs a value");
    }

    #[test]
    fn root_json_flag_before_the_command_still_intercepts() {
        let words = ["--json", "hardening", "status"];
        assert_eq!(command_index(&words), Some(1));
        assert!(intercept(&argv(&words)).is_some());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod hk2b_r4_keychain_path_tests {
    use super::{login_keychain_path, login_keychain_path_for};

    const DECOY: &str = "/tmp/hk2b-r6-decoy-home";
    const CHILD: &str = "HK2B_HOME_DECOY_CHILD";
    const TEST_NAME: &str = "hardening_commands::hk2b_r4_keychain_path_tests::legacy_keychain_uses_the_account_database_not_home";

    #[test]
    fn legacy_keychain_uses_the_account_database_not_home() {
        // R4-M2/R5-M5: the child process gets a real, mutated `HOME` from the
        // OS (no in-process env writes, which this crate forbids). A
        // `$HOME`-following implementation picks the decoy and fails there.
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(std::env::var("HOME").as_deref(), Ok(DECOY));
            let overridden = login_keychain_path_for(Some(DECOY)).expect("passwd home");
            let production = login_keychain_path().expect("production home");
            let expected = super::account_home::current().expect("account home");
            let expected_path =
                std::path::Path::new(&expected).join("Library/Keychains/login.keychain-db");
            assert_eq!(overridden, production);
            assert_eq!(overridden, expected_path);
            assert!(!overridden.starts_with(DECOY));
            assert_eq!(
                overridden,
                symvault_hk::login_keychain_path_from_home(&expected),
                "the CLI and FFI path spellings diverged"
            );
            return;
        }
        let executable = std::env::current_exe().expect("test binary");
        let output = std::process::Command::new(executable)
            .env(CHILD, "1")
            .env("HOME", DECOY)
            .args(["--exact", TEST_NAME, "--nocapture"])
            .output()
            .expect("spawn HOME decoy child");
        let transcript = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "the HOME-decoy child test failed: {transcript}"
        );
        // R6-M2: exit 0 alone would also be produced by a child that matched
        // zero tests after a rename. Require the child to report the exact
        // test and one passing test before trusting its decoy assertions.
        assert!(
            transcript.contains(TEST_NAME),
            "the HOME-decoy child did not run {TEST_NAME}: {transcript}"
        );
        assert!(
            transcript.contains("1 passed"),
            "the HOME-decoy child did not run exactly one test: {transcript}"
        );
    }
}

/// V-m2: the record-less first write must apply the same canonical kind rule
/// as `init`. All homes and keychains here are throw-away fakes; no process
/// HOME is redirected and no real keychain is opened.
#[cfg(all(test, target_os = "macos"))]
mod hk_vault_kind_tests {
    use std::ffi::OsString;
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use symvault_hk::{
        Code, DestructiveApproval, FakeKeychain, FakeLegacyKeychain, Hk2GateSeal, IdentityCrypto,
        MigrationEngine, MigrationInput, NoSessions, PassphraseSource, PresencePrompt,
        RecipientsCanary, TestCrypto, VaultKind, read_state,
    };
    use zeroize::Zeroizing;

    use super::{CANONICAL_KIND_MESSAGE, intercept_with_home, migrate_kind_with};

    const PASSPHRASE: &[u8] = b"throwaway-agent-passphrase";
    const IDENTITY: &[u8] = b"AGE-SECRET-identity-for-hk-cli-fake";

    struct Prompt(AtomicUsize);

    impl PresencePrompt for Prompt {
        fn grant(&self, _reason: &str) -> bool {
            self.0.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    struct Approve;

    impl DestructiveApproval for Approve {
        fn approve(&self, _reason: &str, _statement: &str) -> bool {
            true
        }
    }

    struct Fixed;

    impl PassphraseSource for Fixed {
        fn next(&self) -> Option<Zeroizing<Vec<u8>>> {
            Some(Zeroizing::new(PASSPHRASE.to_vec()))
        }
    }

    fn fake_engine(prompt: Arc<dyn PresencePrompt>) -> MigrationEngine<FakeKeychain> {
        let backend = FakeKeychain::new();
        MigrationEngine::new(backend.clone())
            .with_crypto(Arc::new(TestCrypto))
            .with_canary(Arc::new(RecipientsCanary))
            .with_legacy_keychain(Arc::new(FakeLegacyKeychain::mirroring(backend.clone())))
            .with_prompt(prompt)
            .with_gate(Arc::new(Hk2GateSeal::new(backend)))
            .with_approval(Arc::new(Approve))
            .with_sessions(Arc::new(NoSessions))
            .with_passphrase(Arc::new(Fixed))
    }

    fn seed_identity(vault: &Path) {
        let crypto = TestCrypto;
        let encrypted = crypto.encrypt(IDENTITY, PASSPHRASE).unwrap();
        std::fs::write(vault.join("identity.age"), encrypted).unwrap();
        std::fs::write(
            vault.join("recipients.txt"),
            crypto.recipient(IDENTITY).unwrap(),
        )
        .unwrap();
    }

    /// Plain, symlink and `..` spellings of the fake canonical main vault all
    /// refuse `agent` before dispatch, for plain migrate and for the repair
    /// flag that writes a first presence record.
    #[test]
    fn agent_kind_is_refused_on_every_canonical_main_spelling() {
        let home = tempfile::tempdir().unwrap();
        let main = home.path().join(".symvault");
        let agent = home.path().join(".symvault-agent");
        std::fs::create_dir(&main).unwrap();
        std::fs::create_dir(&agent).unwrap();
        let link = home.path().join("link-to-main");
        std::os::unix::fs::symlink(&main, &link).unwrap();
        let through_dotdot = agent.join("..").join(".symvault");

        for vault in [&main, &link, &through_dotdot] {
            for repair in [false, true] {
                let mut args = vec![
                    OsString::from("symvault"),
                    OsString::from("--vault"),
                    vault.as_os_str().to_owned(),
                    OsString::from("hardening"),
                    OsString::from("migrate"),
                ];
                if repair {
                    args.push(OsString::from("--passphrase-presence"));
                }
                args.extend([
                    OsString::from("--vault-kind"),
                    OsString::from("agent"),
                    OsString::from("--json"),
                ]);
                let code = intercept_with_home(&args, home.path()).expect("hardening intercepted");
                assert_eq!(
                    format!("{code:?}"),
                    format!("{:?}", ExitCode::from(9)),
                    "vault {vault:?}, repair={repair}"
                );
                let error = migrate_kind_with(home.path(), vault, VaultKind::Agent).unwrap_err();
                assert_eq!(error.code(), Code::VaultKindMismatch);
                assert_eq!(error.reason(), "vault_kind_mismatch");
                assert_eq!(error.exit_code(), 9);
                assert!(CANONICAL_KIND_MESSAGE.contains("canonical vault path"));
                assert!(
                    !vault.join(".hk-migration.json").exists(),
                    "the refusal wrote a first state record at {vault:?}"
                );
            }
        }
        // The same helper still refuses the reverse relabel on the canonical
        // agent path, exactly as `init` does.
        let error = migrate_kind_with(home.path(), &agent, VaultKind::Main).unwrap_err();
        assert_eq!(error.code(), Code::VaultKindMismatch);
    }

    /// A non-canonical throwaway path keeps the documented agent behaviour:
    /// the kind check passes and a fake engine writes an agent state record.
    #[test]
    fn throwaway_path_still_migrates_as_agent_with_fakes() {
        let home = tempfile::tempdir().unwrap();
        let vault = home.path().join("throwaway-agent");
        std::fs::create_dir(&vault).unwrap();
        seed_identity(&vault);

        let checked = migrate_kind_with(home.path(), &vault, VaultKind::Agent);
        assert!(checked.is_ok(), "{}", checked.unwrap_err());

        let prompt = Arc::new(Prompt(AtomicUsize::new(0)));
        let built = fake_engine(prompt.clone());
        let report = built
            .run(MigrationInput {
                vault: vault.clone(),
                kind: VaultKind::Agent,
                helper_registered: false,
                user_passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
            })
            .expect("agent migration on a throwaway path");
        assert_eq!(report.origin, "fresh");
        let record = read_state(&vault).unwrap().unwrap();
        assert_eq!(record.vault_kind, VaultKind::Agent);
        assert_eq!(
            prompt.0.load(Ordering::Relaxed),
            0,
            "an agent migration must stay unattended"
        );
    }
}
