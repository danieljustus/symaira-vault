//! The vault-level bridge functions, orchestrated over `symvault-store` and
//! `symvault-crypto`, with Go's checks performed in Go's order so the first
//! failure (and its text) is the same.
//!
//! Slice S6 removed the two functions that returned decrypted data —
//! `OpenVaultWithPassphrase` (the vault identity) and `ReadEntryJSON` (a whole
//! entry) — from the ABI (design §7.5.1, §7.5.3); S6b replaces the entry read
//! with a metadata projection and a single approved value.

use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use symvault_core::config::Config;
use symvault_crypto::{
    Argon2idParams, Identity, SecretBytes, decrypt, encrypt_identity_argon2id,
    generate_hybrid_identity, identity_string,
};
use symvault_store::{Store, StoreError};
use zeroize::Zeroizing;

use crate::gotext::agehdr::{self, Identity as AgeIdentity};
use crate::gotext::bech32::validate_identity;
use crate::gotext::entryjson::{ScrubbedEntry, decode_entry};
use crate::gotext::timefmt::now_rfc3339_nano;
use crate::gotext::{errno_text, path_error, trim_space};

pub(crate) type R<T> = Result<T, String>;

const RESOURCE_LIMIT: &str = "vault resource limit exceeded";
const BOUNDED_PAYLOAD: &str = "read decrypted entry";
const MAX_ENTRY_PATH_DEPTH: usize = 64;

// ---------------------------------------------------------------------------
// Filesystem helpers with Go's error spelling.
// ---------------------------------------------------------------------------

/// `os.MkdirAll`, including which path its error names.
fn go_mkdir_all(path: &Path, mode: u32) -> Result<(), String> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(format!("mkdir {}: not a directory", path.display()));
        }
        Err(_) => {}
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && parent != path
    {
        go_mkdir_all(parent, mode)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) => match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => Ok(()),
            _ => Err(path_error("mkdir", &path.display().to_string(), &error)),
        },
    }
}

/// A temporary file name no other call can pick: process id, a per-process
/// counter and a random component, so concurrent calls on one vault (in this
/// process or another) never share a temporary file.
fn unique_suffix() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!(
        "{}-{}-{random:016x}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// `fsutil.AtomicWriteFile`: temporary file next to the target, fsync, rename.
fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let mut options = fs::OpenOptions::new();
    // `create_new` makes a (practically impossible) name collision an error
    // instead of two writers sharing one file.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let temporary = parent.join(format!(".{name}.tmp-{}", unique_suffix()));
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn config_path(dir: &str) -> PathBuf {
    Path::new(dir).join("config.yaml")
}

/// `loadVaultConfig`: a config file that does not exist means default settings
/// (`None`); any other failure is returned with Go's text. Used by the
/// package-level functions Go runs without `vault.Open`.
fn load_vault_config(dir: &str) -> R<Option<Config>> {
    let path = config_path(dir);
    match fs::read(&path) {
        Ok(bytes) => Config::load_from_bytes(&bytes)
            .map(Some)
            .map_err(|error| error.to_string()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(go_read_error(&path, &error)),
    }
}

/// `os.ReadFile`'s error: `open` when the path cannot be opened, `read` when it
/// opens (a directory) but cannot be read.
fn go_read_error(path: &Path, error: &io::Error) -> String {
    let shown = path.display().to_string();
    let stage = if fs::File::open(path).is_ok() {
        "read"
    } else {
        "open"
    };
    path_error(stage, &shown, error)
}

// ---------------------------------------------------------------------------
// InitVault
// ---------------------------------------------------------------------------

/// The one directory an init touches. `requested` is kept only for the frozen
/// Go `vaultDir` config text; every filesystem operation uses `root` (R6-I1).
#[derive(Debug)]
struct InitTarget {
    requested: String,
    root: PathBuf,
}

/// Resolve the target before taking the lock: canonicalise each component that
/// already exists and append the rest, so different spellings of one directory
/// share a lock. Refuse a symlink followed by `..`: POSIX follows the link
/// while `filepath.Clean` collapses the pair, so those spellings name
/// different directories (R6-I1). The result has no `..` and no user-owned
/// symlink components, which is what `VaultWriteLock::acquire` requires.
fn resolve_init_target(dir: &str) -> R<InitTarget> {
    let requested = Path::new(dir);
    let absolute = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("getwd: {}", errno_text(&error)))?
            .join(requested)
    };
    let mut root = PathBuf::new();
    let mut last_was_symlink = false;
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                root.push(component.as_os_str());
                last_was_symlink = false;
            }
            Component::CurDir => {}
            Component::Normal(part) => {
                let candidate = root.join(part);
                last_was_symlink = candidate
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.file_type().is_symlink());
                root = if candidate.symlink_metadata().is_ok() {
                    candidate
                        .canonicalize()
                        .map_err(|error| format!("resolve: {}", errno_text(&error)))?
                } else {
                    candidate
                };
            }
            Component::ParentDir => {
                if last_was_symlink {
                    return Err(format!(
                        "init_vault refuses a symbolic link before `..` in {dir}"
                    ));
                }
                if !root.pop() {
                    return Err(format!(
                        "init_vault refuses to leave the filesystem root: {dir}"
                    ));
                }
                last_was_symlink = false;
            }
        }
    }
    Ok(InitTarget {
        requested: dir.to_owned(),
        root,
    })
}

pub(crate) fn init_vault(dir: &str, passphrase: &[u8]) -> R<()> {
    if dir.is_empty() {
        return Err("vaultDir is empty".to_owned());
    }
    if passphrase.is_empty() {
        return Err("passphrase is empty".to_owned());
    }
    crate::preflight::check(dir, "init_vault")?;
    symvault_sync::data_safety::install();
    let target = resolve_init_target(dir)?;

    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    return init_vault_with_seams(&target, passphrase);

    // Frozen Go process recordings run in debug: keep their exact file
    // manifest and their no-bootstrap behavior. The release flow below is
    // executed by `init_vault_with_seams` tests with injected backends.
    #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
    {
        locked_fresh_write(&target, passphrase, write_fresh_vault_files)?;
        finish_creation(&target)
    }
}

/// The Go-compatible fresh file manifest. Shared by the debug path and the
/// release orchestrator so the two cannot drift apart. Files go through the
/// resolved `root`; only the recorded `vaultDir` text keeps the caller's
/// spelling (Go's `filepath.Clean` does not rewrite that string).
fn write_fresh_vault_files(target: &InitTarget, passphrase: &[u8]) -> R<()> {
    // ADR 0005 (#1661): a vault this ABI creates is hybrid, like `init`.
    let identity = generate_hybrid_identity();
    let entries = target.root.join("entries");
    go_mkdir_all(&entries, 0o700).map_err(|reason| format!("create vault dir: {reason}"))?;
    let config = symvault_gojson::yaml::to_string(&symvault_gojson::yaml::Node::Map(vec![
        (
            "vault".to_owned(),
            symvault_gojson::yaml::Node::Map(vec![(
                "format_version".to_owned(),
                symvault_gojson::yaml::Node::Int(2),
            )]),
        ),
        (
            "vaultDir".to_owned(),
            symvault_gojson::yaml::Node::Str(target.requested.clone()),
        ),
    ]));
    atomic_write(&target.root.join("config.yaml"), config.as_bytes(), 0o600)
        .map_err(|error| format!("write config: {}", errno_text(&error)))?;
    let sealed = encrypt_identity_argon2id(
        &identity,
        &SecretBytes::new(passphrase),
        Argon2idParams::default(),
    )
    .map_err(|error| format!("save identity with argon2id: {error}"))?;
    atomic_write(&target.root.join("identity.age"), &sealed, 0o600)
        .map_err(|error| format!("save identity with argon2id: {}", errno_text(&error)))?;
    // No recipients.txt: the frozen C-ABI replay pins the Go file manifest.
    Ok(())
}

/// The freshness check, the write and the lock belong to one critical section.
/// The lock is dropped before bootstrap: `MigrationEngine::run` takes the same
/// `.lock` through a second open file description and would self-deadlock
/// (N-C1). Two concurrent callers cannot both pass the check and overwrite
/// `identity.age` (R5-M3). No keychain, helper, launchd or `~/.symvault` read
/// occurs here.
fn locked_fresh_write(
    target: &InitTarget,
    passphrase: &[u8],
    create_files: impl FnOnce(&InitTarget, &[u8]) -> R<()>,
) -> R<()> {
    // Materialise the caller's spelling too: Go's `MkdirAll` on the raw path
    // creates intermediate components (e.g. the `x` in `x/../vault`), which
    // makes that spelling resolve to the same directory as `root`. Files are
    // still written only through `root`; the symlink-before-`..` case was
    // already refused by `resolve_init_target`.
    go_mkdir_all(Path::new(&target.requested), 0o700)
        .map_err(|reason| format!("create vault dir: {reason}"))?;
    // The same Go-shaped directory creation as the frozen writer, so an
    // obstructed parent keeps Go's exact diagnostic instead of the os error
    // from `std::fs::create_dir_all`.
    go_mkdir_all(&target.root, 0o700).map_err(|reason| format!("create vault dir: {reason}"))?;
    let lock = symvault_store::VaultWriteLock::acquire(&target.root)
        .map_err(|error| format!("cannot lock the vault: {error}"))?;
    // Fail closed if the resolved directory changed under us: the lock must
    // guard exactly the path the writer uses, not a second spelling of it.
    if lock.root() != target.root {
        return Err("vault directory changed while locking it".to_owned());
    }
    if !symvault_hk::is_fresh_target(lock.root()) {
        return Err(
            "init_vault refuses to overwrite an existing vault; migrate it first".to_owned(),
        );
    }
    create_files(target, passphrase)?;
    drop(lock);
    Ok(())
}

/// A fully written vault is usable even when the marker write failed. On the
/// macOS release flow the `Complete` record proves it; debug and iOS never
/// write that record, so the complete Go file set is the proof there (R6-M3).
fn creation_is_complete(target: &InitTarget) -> bool {
    if !["identity.age", "config.yaml"]
        .iter()
        .all(|name| target.root.join(name).is_file())
    {
        return false;
    }
    match symvault_hk::read_state(&target.root) {
        Ok(Some(record)) => record.state == symvault_hk::MigrationState::Complete,
        Ok(None) => true,
        Err(_) => false,
    }
}

fn finish_creation_with(
    target: &InitTarget,
    mark: impl FnOnce(&Path) -> Result<(), String>,
) -> R<()> {
    match mark(&target.root) {
        Ok(()) => Ok(()),
        Err(_) if creation_is_complete(target) => {
            // R5-M3/R6-M3: the marker is bookkeeping, not the criterion for a
            // finished vault. A later `ensure_marker` takes a backup before
            // the next write and marks then; it is not a silent backfill.
            Ok(())
        }
        Err(error) => Err(format!("write rust marker: {error}")),
    }
}

fn finish_creation(target: &InitTarget) -> R<()> {
    finish_creation_with(target, |path| {
        symvault_store::data_safety::mark_created(path).map_err(|error| error.to_string())
    })
}

/// R4-I2: the release macOS flow, compiled in debug too so injected backends
/// execute it. Helper registration and leftover legacy items are checked
/// BEFORE any file is written; a failed bootstrap rolls back files and DP gate
/// material through the shared HK envelope.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn init_vault_with_seams(target: &InitTarget, passphrase: &[u8]) -> R<()> {
    use symvault_hk::{
        FileLoginKeychainBackend, MacOsPresencePrompt, MachTransport, SecurityLegacyKeychain,
        SessionTerminator, SystemHelperRegistration, XpcClient, login_keychain_path,
        macos::SecurityKeychain,
    };

    struct XpcSessions;
    impl SessionTerminator for XpcSessions {
        fn end_open_sessions(&self, vault: &Path) {
            let _ = XpcClient::new(MachTransport).lock(vault);
        }
    }

    // The single legacy enumeration happens in the orchestrator, before any
    // file is written; the builder only borrows the same backend (R5-M4).
    // Issue #1689: the concrete adapter type, so the release builder cannot be
    // handed an arbitrary legacy store.
    let legacy = Arc::new(SecurityLegacyKeychain::new(FileLoginKeychainBackend::new(
        login_keychain_path().map_err(|e| e.reason().to_owned())?,
    )));
    init_vault_orchestrate(
        target,
        passphrase,
        SecurityKeychain,
        |backend| {
            shipping_engine(
                backend,
                Arc::new(XpcSessions),
                Arc::new(MacOsPresencePrompt::default()),
            )
            // Issue #1689: the release builder installs only the shipped
            // adapter.
            .with_login_keychain(legacy.clone())
        },
        &SystemHelperRegistration,
        legacy.as_ref(),
        write_fresh_vault_files,
        finish_creation,
    )
}

#[cfg(target_os = "macos")]
use std::sync::Arc;

#[cfg(target_os = "macos")]
use symvault_hk::{
    AgeCrypto, DestructiveApproval, HelperRegistration, Hk2GateSeal, IdentityCanary,
    KeychainBackend, LegacyKeychain, MigrationEngine, NewVaultCanary, PresencePrompt,
    SessionTerminator, ValueGateApproval,
};

/// The shipped builder is shared by the release flow and the injected-backend
/// test, so a test cannot pass while the production builder has drifted (R5-M4).
///
/// Issue #1689: the legacy store is not part of this builder. A release build
/// installs only the concrete shipped adapter (`with_login_keychain`) at the
/// release call site, so no arbitrary `LegacyKeychain` can be wired into a
/// shipped engine; the debug test installs its in-memory double there instead.
#[cfg(target_os = "macos")]
#[allow(dead_code)] // debug lib does not call it; tests do
fn shipping_engine<B: KeychainBackend + Clone + 'static>(
    backend: B,
    sessions: Arc<dyn SessionTerminator>,
    prompt: Arc<dyn PresencePrompt>,
) -> MigrationEngine<B> {
    MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(AgeCrypto::shipping()))
        .with_prompt(prompt)
        .with_gate(Arc::new(Hk2GateSeal::new(backend)))
        .with_approval(shipping_approval())
        .with_sessions(sessions)
        .with_canary(shipping_canary())
}

/// FFI has no interactive approval surface: destructive repair stays CLI-only.
#[cfg(target_os = "macos")]
#[allow(dead_code)] // release-only caller; exercised by injected tests in debug
fn shipping_approval() -> Arc<dyn DestructiveApproval> {
    Arc::new(ValueGateApproval::new(Arc::new(|_, _| false)))
}

#[cfg(target_os = "macos")]
#[allow(dead_code)] // release-only caller; exercised by injected tests in debug
fn shipping_canary() -> Arc<dyn IdentityCanary> {
    Arc::new(NewVaultCanary)
}

/// One orchestrator for the shipped flow and the injected-backend tests.
#[cfg(target_os = "macos")]
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)] // seams are explicit: engine, helper, legacy, writer, finisher
fn init_vault_orchestrate<B: KeychainBackend + Clone + 'static>(
    target: &InitTarget,
    passphrase: &[u8],
    backend: B,
    engine: impl FnOnce(B) -> MigrationEngine<B>,
    helper: &dyn HelperRegistration,
    legacy: &dyn LegacyKeychain,
    create_files: impl FnOnce(&InitTarget, &[u8]) -> R<()>,
    finish: impl FnOnce(&InitTarget) -> R<()>,
) -> R<()> {
    use symvault_hk::{
        BootstrapBackend, bootstrap_after_init_with, create_and_bootstrap, delete_gate_material,
        require_registered,
    };
    // R6-M6: refuse an existing vault before any helper or keychain probe.
    // This unlocked check is cheap and value-free; the authoritative one is
    // repeated under the write lock in `locked_fresh_write`.
    if !symvault_hk::is_fresh_target(&target.root) {
        return Err(
            "init_vault refuses to overwrite an existing vault; migrate it first".to_owned(),
        );
    }
    // Helper first: an unapproved/missing helper must not leave files behind.
    let registered = require_registered(helper).map_err(|error| error.reason().to_owned())?;
    if !registered {
        return Err("init_vault requires an approved helper; no vault was created".to_owned());
    }
    if !legacy
        .enumerate(&target.root)
        .map_err(|error| error.reason().to_owned())?
        .is_empty()
    {
        return Err(
            "init_vault refuses to overwrite legacy keychain items; run hardening migrate first"
                .to_owned(),
        );
    }
    let passphrase = zeroize::Zeroizing::new(passphrase.to_vec());
    create_and_bootstrap(
        &target.root,
        || locked_fresh_write(target, &passphrase, create_files),
        |path| {
            bootstrap_after_init_with(
                path,
                &passphrase,
                BootstrapBackend::Engine(engine(backend.clone())),
                registered,
            )
            .map_err(|error| error.reason().to_owned())
        },
        |path| delete_gate_material(&backend, path).failed,
    )?;
    finish(target)
}

/// The identity string in a buffer that zeroizes on drop (only the
/// generated-identity path returns it to a host).
pub(crate) fn secret_text(identity: &Identity) -> Zeroizing<String> {
    let bytes = identity_string(identity);
    Zeroizing::new(String::from_utf8_lossy(bytes.as_bytes()).into_owned())
}

// ---------------------------------------------------------------------------
// vault.Open
// ---------------------------------------------------------------------------

fn map_store_error(error: &StoreError) -> String {
    match error {
        StoreError::MissingFile(path) => {
            format!("open {}: no such file or directory", path.display())
        }
        // Go reports every limit (entry nesting, string/array/field budgets,
        // enumeration caps) with one text that names neither path nor value.
        StoreError::ResourceLimit | StoreError::Limit { .. } | StoreError::ValueLimit(_) => {
            RESOURCE_LIMIT.to_owned()
        }
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Entry paths
// ---------------------------------------------------------------------------

/// `validateRawEntryPath` plus the depth limit of `validateEntryPath`.
fn validate_entry_path(path: &str) -> R<()> {
    let trimmed = trim_space(path);
    let invalid = |reason: &str| {
        format!(
            "entry path {}: invalid path: {reason}",
            crate::gotext::quote(trimmed)
        )
    };
    if trimmed.is_empty() {
        return Err(invalid("path is empty"));
    }
    if trimmed.contains('\0') {
        return Err(invalid("path contains null byte"));
    }
    if let Some(control) = trimmed.chars().find(|c| (*c as u32) < 0x20) {
        return Err(invalid(&format!(
            "path contains control character 0x{:02x}",
            control as u32
        )));
    }
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(invalid("path must be relative"));
    }
    let segments: Vec<&str> = normalized.split('/').collect();
    if segments.contains(&"..") {
        return Err(invalid("path contains '..' segment"));
    }
    if segments.len() > 1 && segments.contains(&"") {
        return Err(invalid("path contains empty segment (double slash)"));
    }
    if segments.contains(&".") {
        return Err(format!(
            "entry path {} contains invalid path segment \".\"",
            crate::gotext::quote(trimmed)
        ));
    }
    if path.replace('\\', "/").split('/').count() > MAX_ENTRY_PATH_DEPTH {
        return Err(RESOURCE_LIMIT.to_owned());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// WriteEntryJSON / ListEntriesJSON
// ---------------------------------------------------------------------------

pub(crate) fn write_entry_json(dir: &str, path: &str, json: &str, id_text: &str) -> R<()> {
    crate::preflight::check(dir, "write_entry_json")?;
    let identity =
        validate_identity(id_text).map_err(|reason| format!("validate identity: {reason}"))?;
    // Scrubbed on drop, so every early return below leaves no plaintext.
    let mut entry =
        ScrubbedEntry(decode_entry(json).map_err(|reason| format!("unmarshal entry: {reason}"))?);
    // Go's `cloneEntry` does not copy `Path`; only a pseudonymized vault sets
    // it again (the store does that in `prepare_entry`).
    entry.0.path.clear();
    validate_entry_path(path)?;
    if dir.is_empty() {
        return Err(
            "create vault directory for lock: mkdir : no such file or directory".to_owned(),
        );
    }
    load_vault_config(dir).map_err(|reason| format!("load vault config: {reason}"))?;
    // AcquireWriteLock creates the vault directory, so a write into a path that
    // does not exist yet succeeds in Go.
    let absolute = std::path::absolute(dir).unwrap_or_else(|_| PathBuf::from(dir));
    go_mkdir_all(&absolute, 0o700)
        .map_err(|reason| format!("create vault directory for lock: {reason}"))?;
    symvault_sync::data_safety::install();
    let store = Store::open_lenient(dir, &identity).map_err(|error| map_store_error(&error))?;
    store
        .write_entry_at(path, &entry.0, &identity, &now_rfc3339_nano(), false, None)
        .map_err(|error| map_store_error(&error))
}

pub(crate) fn list_entries_json(dir: &str, prefix: &str, id_text: &str) -> R<String> {
    crate::preflight::check(dir, "list_entries_json")?;
    let identity =
        validate_identity(id_text).map_err(|reason| format!("validate identity: {reason}"))?;
    let prefix_filter = |paths: Vec<String>| -> R<String> {
        let selected: Vec<String> = paths
            .into_iter()
            .filter(|path| path.starts_with(prefix))
            .collect();
        symvault_gojson::to_string(&selected).map_err(|error| format!("marshal list: {error}"))
    };
    let config = load_vault_config(dir)
        .map_err(|reason| format!("list entries: load vault config: {reason}"))?;
    let pseudonymized = config
        .as_ref()
        .and_then(|config| config.vault.as_ref())
        .is_some_and(|vault| vault.pseudonymize_paths);
    if config.is_none() {
        // Default settings: Go walks the directory, whose open fails first.
        if let Err(error) = fs::read_dir(dir) {
            return Err(format!("list entries: {}", path_error("open", dir, &error)));
        }
    }
    symvault_sync::data_safety::install();
    let store = Store::open_lenient(dir, &identity)
        .map_err(|error| format!("list entries: {}", map_store_error(&error)))?;
    if prefix.is_empty() && !pseudonymized {
        // Go's manifest fast path: a readable manifest with entries answers
        // the listing on its own, even if it disagrees with the directory.
        if let Ok(manifest) = store.load_manifest(&identity)
            && !manifest.entries.is_empty()
        {
            return prefix_filter(manifest.entries.into_keys().collect());
        }
    }
    let paths = store
        .list(&identity)
        .map_err(|error| format!("list entries: {}", map_store_error(&error)))?;
    prefix_filter(paths)
}

// ---------------------------------------------------------------------------
// VerifyManifestIntegrity
// ---------------------------------------------------------------------------

#[allow(
    clippy::disallowed_methods,
    reason = "authenticates manifest ciphertext and returns a boolean, never plaintext"
)]
pub(crate) fn verify_manifest(dir: &str, id_text: &str) -> R<bool> {
    crate::preflight::check(dir, "verify_manifest")?;
    let identity =
        validate_identity(id_text).map_err(|reason| format!("validate identity: {reason}"))?;
    let manifest = Path::new(dir).join("manifest.age");
    if let Err(error) = fs::metadata(&manifest) {
        return Err(format!(
            "manifest not found: {}",
            path_error("stat", &manifest.display().to_string(), &error)
        ));
    }
    let shown = manifest.display().to_string();
    let bytes = match fs::metadata(&manifest) {
        Ok(meta) if meta.is_dir() => {
            return Err(format!("verify manifest: open {shown}: not a directory"));
        }
        _ => fs::read(&manifest)
            .map_err(|error| format!("verify manifest: {}", path_error("open", &shown, &error)))?,
    };
    if bytes.is_empty() {
        return Err("verify manifest: decrypt manifest: ciphertext is empty".to_owned());
    }
    if decrypt(&bytes, &identity).is_err() {
        // ADR 0005 (#1661): the diagnostic walk needs the key family the vault
        // uses; a migrated vault's manifest is written to the hybrid family.
        let key = trim_space(id_text);
        let failure = "verify manifest: decrypt manifest: decryption failed".to_owned();
        let explanation = match symvault_crypto::KeyFamily::of_identity_string(key) {
            Some(symvault_crypto::KeyFamily::MlKem768X25519) => {
                let parsed = key
                    .parse::<age::pq::Identity>()
                    .map_err(|_| failure.clone())?;
                agehdr::explain(
                    &bytes,
                    &AgeIdentity::MlKem768X25519(&parsed),
                    BOUNDED_PAYLOAD,
                )
            }
            _ => {
                let parsed = key
                    .parse::<age::x25519::Identity>()
                    .map_err(|_| failure.clone())?;
                agehdr::explain(&bytes, &AgeIdentity::X25519(&parsed), BOUNDED_PAYLOAD)
            }
        };
        return Err(format!("verify manifest: decrypt manifest: {explanation}"));
    }
    load_vault_config(dir)
        .map_err(|reason| format!("verify manifest: load vault config: {reason}"))?;
    symvault_sync::data_safety::install();
    let store = Store::open_lenient(dir, &identity)
        .map_err(|error| format!("verify manifest: {}", map_store_error(&error)))?;
    let result = store
        .verify_manifest(&identity)
        .map_err(|error| format!("verify manifest: {}", map_store_error(&error)))?;
    Ok(result.tampered.is_empty() && result.missing.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Many threads replacing one file at once: every call succeeds, the file
    /// always holds exactly one writer's complete payload, and no temporary file
    /// is left behind. A temporary name keyed by process id alone makes the
    /// writers share one file, so renames fail and payloads interleave.
    #[test]
    fn concurrent_atomic_writes_to_one_target_do_not_collide() {
        const THREADS: u8 = 16;
        const ROUNDS: usize = 40;
        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("config.yaml");
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let target = &target;
                scope.spawn(move || {
                    let payload = vec![b'a' + thread; 64 * 1024];
                    for _ in 0..ROUNDS {
                        atomic_write(target, &payload, 0o600).expect("atomic write");
                        let seen = fs::read(target).expect("read back");
                        assert_eq!(seen.len(), payload.len(), "a torn write was observed");
                        assert!(
                            seen.iter().all(|byte| *byte == seen[0]),
                            "two writers' bytes were mixed in one file"
                        );
                    }
                });
            }
        });
        let leftovers: Vec<_> = fs::read_dir(directory.path())
            .expect("read_dir")
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("config.yaml")]);
    }

    #[test]
    fn temporary_names_are_unique() {
        let names: std::collections::HashSet<String> = (0..1000).map(|_| unique_suffix()).collect();
        assert_eq!(names.len(), 1000);
    }
}

#[cfg(all(test, target_os = "macos", debug_assertions))]
mod ffi_init_seams_tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    use symvault_hk::{
        AgeCrypto, DefaultInventory, DestructiveApproval, FakeKeychain, FakeLegacyKeychain,
        FixedHelperRegistration, HelperRegistration, HelperStatus, Hk2GateSeal, HkError, HkResult,
        IdentityCanary, KeychainBackend, LegacyId, LegacyInventory, LegacyItem, LegacyKeychain,
        MigrationEngine, MigrationState, NewVaultCanary, NoFault, NoSessions, PresencePrompt,
        StepFault, install_gate_material, read_state,
        store::{ItemClass, ItemRef, KeychainContext},
    };

    use super::{
        InitTarget, finish_creation, finish_creation_with, init_vault_orchestrate,
        resolve_init_target, shipping_approval, shipping_engine, write_fresh_vault_files,
    };

    fn init_target(dir: &Path) -> InitTarget {
        resolve_init_target(dir.to_str().expect("path")).expect("resolve test dir")
    }

    const PASSPHRASE: &[u8] = b"a-long-synthetic-ffi-passphrase";

    struct Grant;
    impl PresencePrompt for Grant {
        fn grant(&self, _: &str) -> bool {
            true
        }
    }
    struct Approve;
    impl DestructiveApproval for Approve {
        fn approve(&self, _: &str, _: &str) -> bool {
            true
        }
    }
    struct FailAfterP8;
    impl StepFault for FailAfterP8 {
        fn after(&self, step: &str) -> symvault_hk::HkResult<()> {
            if step == "P8" {
                Err(HkError::new(symvault_hk::Code::FaultInjected))
            } else {
                Ok(())
            }
        }
    }

    fn engine<B: symvault_hk::KeychainBackend + Clone + 'static>(
        backend: B,
        fault: Arc<dyn StepFault>,
    ) -> MigrationEngine<B> {
        let canary: Arc<dyn IdentityCanary> = Arc::new(NewVaultCanary);
        MigrationEngine::new(backend.clone())
            .with_crypto(Arc::new(AgeCrypto::shipping()))
            .with_prompt(Arc::new(Grant))
            .with_gate(Arc::new(Hk2GateSeal::new(backend)))
            .with_approval(Arc::new(Approve))
            .with_sessions(Arc::new(NoSessions))
            .with_canary(canary)
            .with_legacy_keychain(Arc::new(FakeLegacyKeychain::new()))
            .with_fault(fault)
    }

    /// R4-I2: the shipped flow's helper-first ordering, with injected seams.
    #[test]
    fn an_unapproved_helper_refuses_before_any_file_is_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let legacy = FakeLegacyKeychain::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_create = calls.clone();
        let result = init_vault_orchestrate(
            &init_target(dir.path()),
            PASSPHRASE,
            backend.clone(),
            |backend| engine(backend, Arc::new(NoFault)),
            &FixedHelperRegistration::NOT_REGISTERED,
            &legacy,
            |_, _| {
                calls_for_create.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            finish_creation,
        );
        assert_eq!(
            result,
            Err("init_vault requires an approved helper; no vault was created".to_owned())
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(!dir.path().join("config.yaml").exists());
    }

    /// R4-I2: leftover legacy secrets must be migrated by the CLI, not
    /// overwritten by a fresh FFI init.
    #[test]
    fn leftover_legacy_items_refuse_before_any_file_is_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let legacy = FakeLegacyKeychain::new();
        let candidate = DefaultInventory
            .candidates(dir.path())
            .into_iter()
            .next()
            .expect("inventory item");
        legacy.seed(
            &LegacyItem {
                id: LegacyId::L1,
                service: candidate.service,
                account: candidate.account,
            },
            b"legacy",
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_create = calls.clone();
        let result = init_vault_orchestrate(
            &init_target(dir.path()),
            PASSPHRASE,
            backend.clone(),
            |backend| engine(backend, Arc::new(NoFault)),
            &FixedHelperRegistration::ENABLED,
            &legacy,
            |_, _| {
                calls_for_create.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            finish_creation,
        );
        assert_eq!(
            result,
            Err(
                "init_vault refuses to overwrite legacy keychain items; run hardening migrate first"
                    .to_owned()
            )
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(!dir.path().join("identity.age").exists());
    }

    /// R4-I2/R4-M3: a failure after cutover removes both the fresh files and
    /// the DP gate material written by that run.
    #[test]
    fn a_cutover_failure_rolls_back_files_and_gate_items() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let legacy = FakeLegacyKeychain::new();
        install_gate_material(&backend, dir.path(), &[9u8; 32], 0).expect("gate material");
        let result = init_vault_orchestrate(
            &init_target(dir.path()),
            PASSPHRASE,
            backend.clone(),
            |backend| engine(backend, Arc::new(FailAfterP8)),
            &FixedHelperRegistration::ENABLED,
            &legacy,
            write_fresh_vault_files,
            finish_creation,
        );
        assert!(result.is_err(), "the injected P8 fault did not fail");
        assert!(!dir.path().join("config.yaml").exists());
        assert!(!dir.path().join("identity.age").exists());
        let none = KeychainContext::none();
        assert!(
            backend
                .read(&ItemRef::new(dir.path(), ItemClass::GateKey), none)
                .is_err()
        );
        assert!(
            backend
                .read(&ItemRef::new(dir.path(), ItemClass::GateCounter), none)
                .is_err()
        );
    }

    /// R4-I2: the complete release flow runs on injected backends and reaches
    /// the same `Complete`/`fresh` record as CLI `init`.
    #[test]
    fn the_release_flow_completes_with_injected_backends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let legacy = FakeLegacyKeychain::new();
        install_gate_material(&backend, dir.path(), &[9u8; 32], 0).expect("gate material");
        init_vault_orchestrate(
            &init_target(dir.path()),
            PASSPHRASE,
            backend.clone(),
            |backend| engine(backend, Arc::new(NoFault)),
            &FixedHelperRegistration::ENABLED,
            &legacy,
            write_fresh_vault_files,
            finish_creation,
        )
        .expect("injected release flow");
        let record = read_state(dir.path()).expect("state").expect("record");
        assert_eq!(record.state, MigrationState::Complete);
        assert_eq!(record.origin, "fresh");
        assert!(dir.path().join("identity.age").is_file());
    }

    /// R4-I2/R5-M4: the FFI seam is the same typed approval and canary the
    /// production builder installs, and the builder itself is exercised (not a
    /// hand-assembled lookalike).
    #[test]
    fn the_production_seams_use_the_typed_approval_and_canary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let legacy: Arc<dyn symvault_hk::LegacyKeychain> = Arc::new(FakeLegacyKeychain::new());
        install_gate_material(&backend, dir.path(), &[9u8; 32], 0).expect("gate material");
        let approval = shipping_approval();
        assert!(!approval.approve("hardening_purge", "any-item"));
        assert!(!approval.approve("auth_change", "config.yaml"));
        init_vault_orchestrate(
            &init_target(dir.path()),
            PASSPHRASE,
            backend,
            |backend| {
                shipping_engine(backend, Arc::new(NoSessions), Arc::new(Grant))
                    .with_legacy_keychain(legacy.clone())
            },
            &FixedHelperRegistration::ENABLED,
            legacy.as_ref(),
            write_fresh_vault_files,
            finish_creation,
        )
        .expect("the production builder must complete on injected backends");
        let record = read_state(dir.path()).expect("state").expect("record");
        assert_eq!(record.state, MigrationState::Complete);
    }

    /// R5-M3: a failed marker write after a complete bootstrap must not be
    /// reported as a failed init and must not require a second (refused) call.
    #[test]
    fn a_failed_marker_after_complete_bootstrap_is_reported_as_success() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let legacy = FakeLegacyKeychain::new();
        install_gate_material(&backend, dir.path(), &[9u8; 32], 0).expect("gate material");
        init_vault_orchestrate(
            &init_target(dir.path()),
            PASSPHRASE,
            backend,
            |backend| engine(backend, Arc::new(NoFault)),
            &FixedHelperRegistration::ENABLED,
            &legacy,
            write_fresh_vault_files,
            |target| finish_creation_with(target, |_| Err("disk full".to_owned())),
        )
        .expect("a complete vault is not an error");
        let record = read_state(dir.path()).expect("state").expect("record");
        assert_eq!(record.state, MigrationState::Complete);
        assert!(dir.path().join("identity.age").is_file());
    }

    struct CountingHelper {
        status: HelperStatus,
        calls: Arc<AtomicUsize>,
    }
    impl HelperRegistration for CountingHelper {
        fn status(&self) -> HelperStatus {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.status
        }
    }

    struct CountingLegacy {
        inner: FakeLegacyKeychain,
        calls: Arc<AtomicUsize>,
    }
    impl LegacyKeychain for CountingLegacy {
        fn enumerate(&self, vault: &Path) -> HkResult<Vec<LegacyItem>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.inner.enumerate(vault)
        }
        fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
            self.inner.read(item)
        }
        fn delete(&self, item: &LegacyItem) -> bool {
            self.inner.delete(item)
        }
    }

    /// R6-M6: an existing vault must be refused before the helper status or
    /// the legacy keychain is read, even on the release/injected flow.
    #[test]
    fn an_existing_vault_refuses_before_helper_or_legacy_probes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(&vault).expect("existing vault dir");
        std::fs::write(vault.join("identity.age"), b"sentinel").expect("sentinel");
        let helper_calls = Arc::new(AtomicUsize::new(0));
        let legacy_calls = Arc::new(AtomicUsize::new(0));
        let create_calls = Arc::new(AtomicUsize::new(0));
        let create_for_count = create_calls.clone();
        let helper = CountingHelper {
            status: HelperStatus::Enabled,
            calls: helper_calls.clone(),
        };
        let legacy = CountingLegacy {
            inner: FakeLegacyKeychain::new(),
            calls: legacy_calls.clone(),
        };
        let result = init_vault_orchestrate(
            &init_target(&vault),
            PASSPHRASE,
            FakeKeychain::new(),
            |backend| engine(backend, Arc::new(NoFault)),
            &helper,
            &legacy,
            |_, _| {
                create_for_count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            finish_creation,
        );
        assert_eq!(
            result,
            Err("init_vault refuses to overwrite an existing vault; migrate it first".to_owned())
        );
        assert_eq!(helper_calls.load(Ordering::Relaxed), 0, "helper was probed");
        assert_eq!(legacy_calls.load(Ordering::Relaxed), 0, "legacy was probed");
        assert_eq!(
            create_calls.load(Ordering::Relaxed),
            0,
            "files were written"
        );
        assert_eq!(
            std::fs::read(vault.join("identity.age")).expect("identity bytes"),
            b"sentinel"
        );
    }

    /// R6-M3: debug and iOS never write a migration state record. A failed
    /// marker after the Go files are complete must still report success.
    #[test]
    fn a_failed_marker_without_a_state_record_is_reported_as_success() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = init_target(dir.path());
        write_fresh_vault_files(&target, PASSPHRASE).expect("write fresh vault files");
        assert!(
            read_state(dir.path()).expect("state").is_none(),
            "this platform must not write a migration state record"
        );
        finish_creation_with(&target, |_| Err("disk full".to_owned()))
            .expect("a complete vault without a state record is success");
        assert!(dir.path().join("config.yaml").is_file());
        assert!(dir.path().join("identity.age").is_file());
    }

    /// R6-M3: an incomplete file set with a failed marker still fails; the
    /// idempotent success is not a blanket suppression of marker errors.
    #[test]
    fn a_failed_marker_on_an_incomplete_vault_is_still_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = init_target(dir.path());
        std::fs::write(dir.path().join("identity.age"), b"partial").expect("partial file");
        let error = finish_creation_with(&target, |_| Err("disk full".to_owned()))
            .expect_err("an incomplete vault must not be reported as complete");
        assert!(error.contains("write rust marker"), "{error}");
    }

    /// R5-M3: both calls start together on one fresh path. The lock spans the
    /// freshness check and the writes, so only one caller may create files.
    #[test]
    fn concurrent_init_calls_cannot_both_pass_the_freshness_check() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("vault");
        let target_text = target.to_str().expect("path").to_owned();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..2 {
                let barrier = barrier.clone();
                let target_text = target_text.clone();
                handles.push(scope.spawn(move || {
                    let backend = FakeKeychain::new();
                    let legacy = FakeLegacyKeychain::new();
                    barrier.wait();
                    init_vault_orchestrate(
                        &init_target(Path::new(&target_text)),
                        PASSPHRASE,
                        backend,
                        |backend| engine(backend, Arc::new(NoFault)),
                        &FixedHelperRegistration::ENABLED,
                        &legacy,
                        write_fresh_vault_files,
                        finish_creation,
                    )
                }));
            }
            let outcomes: Vec<_> = handles
                .into_iter()
                .map(|h| h.join().expect("join"))
                .collect();
            assert_eq!(
                outcomes.iter().filter(|result| result.is_ok()).count(),
                1,
                "two concurrent inits both created a vault: {outcomes:?}"
            );
            assert_eq!(
                outcomes.iter().filter(|result| result.is_err()).count(),
                1,
                "the losing caller was not refused: {outcomes:?}"
            );
        });
        assert!(target.join("identity.age").is_file());
        assert_eq!(
            read_state(&target).expect("state").expect("record").state,
            MigrationState::Complete
        );
    }
}
