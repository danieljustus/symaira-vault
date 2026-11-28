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
use std::path::{Path, PathBuf};

use symvault_core::config::Config;
use symvault_crypto::{
    Argon2idParams, Identity, SecretBytes, decrypt, encrypt_identity_argon2id, generate_identity,
    identity_string,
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

pub(crate) fn init_vault(dir: &str, passphrase: &[u8]) -> R<()> {
    if dir.is_empty() {
        return Err("vaultDir is empty".to_owned());
    }
    if passphrase.is_empty() {
        return Err("passphrase is empty".to_owned());
    }
    crate::preflight::check(dir, "init_vault")?;
    // N-I2: never overwrite the identity/config of an existing Go or Rust
    // vault. The old marker-and-overwrite path is gone; migration owns it.
    if !symvault_hk::is_fresh_target(Path::new(dir)) {
        return Err(
            "init_vault refuses to overwrite an existing vault; migrate it first".to_owned(),
        );
    }
    symvault_sync::data_safety::install();
    let identity = generate_identity();
    let entries = Path::new(dir).join("entries");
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
            symvault_gojson::yaml::Node::Str(dir.to_owned()),
        ),
    ]));
    atomic_write(&config_path(dir), config.as_bytes(), 0o600)
        .map_err(|error| format!("write config: {}", errno_text(&error)))?;
    let sealed = encrypt_identity_argon2id(
        &identity,
        &SecretBytes::new(passphrase),
        Argon2idParams::default(),
    )
    .map_err(|error| format!("save identity with argon2id: {error}"))?;
    atomic_write(&Path::new(dir).join("identity.age"), &sealed, 0o600)
        .map_err(|error| format!("save identity with argon2id: {}", errno_text(&error)))?;
    let recipient = symvault_crypto::recipient_string(&identity);
    atomic_write(
        &Path::new(dir).join("recipients.txt"),
        recipient.as_bytes(),
        0o600,
    )
    .map_err(|error| format!("save recipients: {}", errno_text(&error)))?;
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    bootstrap_fresh_release_vault(Path::new(dir), passphrase)?;
    symvault_store::data_safety::mark_created(Path::new(dir))
        .map_err(|error| format!("write rust marker: {error}"))?;
    Ok(())
}

/// N-I2: a fresh FFI-created macOS vault runs the same shared bootstrap as
/// CLI `init`; only the injected backends differ. A fresh vault has no legacy
/// items, so destructive repair stays fail-closed with `NoApproval`.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn bootstrap_fresh_release_vault(dir: &Path, passphrase: &[u8]) -> R<()> {
    use std::sync::Arc;

    use symvault_hk::{
        AgeCrypto, BootstrapBackend, Hk2GateSeal, MacOsPresencePrompt, MachTransport,
        MigrationEngine, NoApproval, SessionTerminator, SystemHelperRegistration, XpcClient,
        bootstrap_after_init_with, macos::SecurityKeychain, require_registered,
    };

    struct XpcSessions;
    impl SessionTerminator for XpcSessions {
        fn end_open_sessions(&self, vault: &Path) {
            let _ = XpcClient::new(MachTransport).lock(vault);
        }
    }

    let helper =
        require_registered(&SystemHelperRegistration).map_err(|error| error.reason().to_owned())?;
    let backend = SecurityKeychain;
    let engine = MigrationEngine::new(backend)
        .with_crypto(Arc::new(AgeCrypto::shipping()))
        .with_prompt(Arc::new(MacOsPresencePrompt::default()))
        .with_gate(Arc::new(Hk2GateSeal::new(backend)))
        .with_approval(Arc::new(NoApproval))
        .with_sessions(Arc::new(XpcSessions));
    bootstrap_after_init_with(
        dir,
        &zeroize::Zeroizing::new(passphrase.to_vec()),
        BootstrapBackend::Engine(engine),
        helper,
    )
    .map_err(|error| error.reason().to_owned())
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
        let key = trim_space(id_text)
            .parse::<age::x25519::Identity>()
            .map_err(|_| "verify manifest: decrypt manifest: decryption failed".to_owned())?;
        return Err(format!(
            "verify manifest: decrypt manifest: {}",
            agehdr::explain(&bytes, &AgeIdentity::X25519(&key), BOUNDED_PAYLOAD)
        ));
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
