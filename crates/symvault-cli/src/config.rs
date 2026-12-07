#[path = "config_fix.rs"]
pub(crate) mod fix;

use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

#[cfg(test)]
std::thread_local! {
    /// Test-only fault injection between the counter and config writes (M1).
    /// Thread-local so parallel unit tests cannot trip each other's fault.
    static GATE_FAULT_AFTER_COUNTER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

use symvault_core::{
    config::Config,
    gate::{ApprovedGateState, GateMacKey, GateOperation, GateState, SubjectKind, vault_id},
    session::{Keyring, gate_counter_item, gate_key_item, load_or_create_gate_key},
};

/// Why `config get` / `config set` failed.
#[derive(Debug)]
pub enum ConfigFailure {
    /// A message printed once, as before.
    Plain(String),
    /// A Go `ExitConfigError` that carries its cause in its text: the root
    /// handler prints `Error: …` twice and appends the doctor hint.
    GoConfigError(String),
    /// The same, for a cause that is not valid UTF-8 (yaml.v3 cuts a value at
    /// seven BYTES, which can split a character).
    GoConfigBytes(Vec<u8>),
    /// A value-gate refusal whose sentence and exit class were already emitted
    /// (slice S5: `config get` of a secret-bearing key needs `config_reveal`).
    Gate(String),
    /// A `symvault://` reference that does not resolve (design §5.9.2:
    /// `config_reference_unresolved`, exit 1 — never an empty value).
    Reference(String),
    /// A reference that needs the vault, in a process that cannot unlock it
    /// (exit 4, the locked class of §6.6).
    Locked(String),
    /// `value_approval: off` without a readable agent-kind HK state record
    /// (release macOS only). A typed refusal so no gate prompt can precede it.
    AgentVaultRequired(String),
}

impl From<String> for ConfigFailure {
    fn from(message: String) -> Self {
        Self::Plain(message)
    }
}

impl From<&str> for ConfigFailure {
    fn from(message: &str) -> Self {
        Self::Plain(message.to_owned())
    }
}

/// Go's `LoadConfigNode` parses the whole first document with yaml.v3 before
/// `config get` / `config set` look at a key. Its failure reaches the user as
/// `cannot load config: cannot parse config file: <yaml error>` plus the same
/// cause again (`CLIError.Error` appends it).
fn go_syntax_gate(bytes: &[u8]) -> Result<(), ConfigFailure> {
    match symvault_core::go_yaml::first_document_syntax_error(bytes) {
        Some(message) => Err(ConfigFailure::GoConfigError(format!(
            "cannot load config: cannot parse config file: {message}: cannot parse config file: {message}"
        ))),
        None => Ok(()),
    }
}

/// The `syscall.Errno` text Go prints for the failures of opening a file; other
/// causes keep Rust's generic wording until they are probed against the oracle.
pub(crate) fn go_errno_text(error: &io::Error) -> Option<&'static str> {
    match error.kind() {
        io::ErrorKind::NotFound => return Some("no such file or directory"),
        io::ErrorKind::PermissionDenied => return Some("permission denied"),
        io::ErrorKind::IsADirectory => return Some("is a directory"),
        _ => {}
    }
    #[cfg(unix)]
    match error.raw_os_error()? {
        libc::ENOTDIR => Some("not a directory"),
        libc::ELOOP => Some("too many levels of symbolic links"),
        libc::ENAMETOOLONG => Some("file name too long"),
        _ => None,
    }
    #[cfg(not(unix))]
    None
}

/// Go's `*fs.PathError` text, `open <path>: <cause>`. `os.ReadFile` of a
/// directory opens it fine and fails on the read, so `read` names that verb.
pub(crate) fn go_path_error(path: &Path, error: &io::Error, read: bool) -> Option<String> {
    let reason = go_errno_text(error)?;
    let verb = if read && error.kind() == io::ErrorKind::IsADirectory {
        "read"
    } else {
        "open"
    };
    Some(format!("{verb} {}: {reason}", path.display()))
}

/// `load config: <cause>` as Go's `config.Load` callers word it: a missing or
/// unreadable file is the `open <path>: <errno text>` error of `os.ReadFile`,
/// every other failure keeps the loader's own text.
pub(crate) fn go_load_config_error(
    path: &Path,
    error: &symvault_core::config::ConfigError,
) -> String {
    format!("load config: {}", go_config_cause(path, error))
}

/// The cause of a failed `config.Load` as Go words it, without the caller's prefix.
pub(crate) fn go_config_cause(path: &Path, error: &symvault_core::config::ConfigError) -> String {
    if let symvault_core::config::ConfigError::Read(io_error) = error
        && let Some(path_error) = go_path_error(
            &crate::agent_list_commands::clean_path(path),
            io_error,
            true,
        )
    {
        return path_error;
    }
    error.to_string()
}

/// Go's wording of a failed read of the config file: `os.ReadFile` fails with
/// `open <path>: <cause>` (or `read <path>: is a directory`). `config get|set`
/// wrap it in `cannot read config file: …`, `config list` does not; the root
/// handler repeats the cause and prints the doctor hint (exit 6).
fn read_config_file(path: &Path, wrapped: bool) -> Result<Vec<u8>, ConfigFailure> {
    let clean = crate::agent_list_commands::clean_path(path);
    fs::read(&clean).map_err(|error| {
        let Some(path_error) = go_path_error(&clean, &error, true) else {
            return ConfigFailure::Plain(format!("cannot load config: {error}"));
        };
        let prefix = if wrapped {
            "cannot read config file: "
        } else {
            ""
        };
        let cause = format!("{prefix}{path_error}");
        ConfigFailure::GoConfigError(format!("cannot load config: {cause}: {cause}"))
    })
}

pub fn list(path: &Path, quiet: bool) -> Result<(), ConfigFailure> {
    let bytes = read_config_file(path, false)?;
    if !quiet {
        // Design §5.9.2: `config list` prints a `symvault://` reference as-is
        // and `***` for any plaintext secret-bearing value; it never reveals.
        // A config without a secret-bearing leaf is written byte-for-byte.
        //
        // A document that cannot be analysed is refused instead of printed
        // (review S5-M3): the raw bytes may carry a plaintext secret the
        // classifier never got to see.
        match mask_secret_values(&bytes) {
            Ok(Some(masked)) => {
                let _ = io::stdout().write_all(&masked);
            }
            Ok(None) => {
                let _ = io::stdout().write_all(&bytes);
            }
            Err(cause) => {
                return Err(ConfigFailure::Plain(format!(
                    "cannot list config: {cause}; no value is printed when the document cannot be analysed for secret-bearing keys"
                )));
            }
        }
    }
    Ok(())
}

/// Rewrites a config document with every plaintext secret-bearing value masked.
///
/// One implementation for every masking consumer (review S18-C3/S18-F6/F7/F8):
/// `symvault_core::config_secrets::masked_document` names the leaves with the
/// same sequence-aware traversal the migration rewrites and the backup
/// classifier reads, and masks a YAML construct outside the classifier's
/// allow-list as a whole. `Ok(None)` means the document parses and holds neither
/// a plaintext secret-bearing leaf nor an unclassifiable node, so the caller
/// prints the original bytes unchanged. A `symvault://` reference is printed
/// as-is: it is not a value (design §5.9.2). `Err` means the document — or one
/// node of it — cannot be analysed, which is a refusal rather than a raw print:
/// `config list` never prints a value.
fn mask_secret_values(bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    symvault_core::config_secrets::masked_document(bytes)
}

/// `config get`: one scalar, or a refusal.
///
/// A `symvault://` reference is printed as-is and needs no approval: it is not a
/// value (design §5.9.2). Resolving one is a value read and needs one
/// `config_reveal` approval whose manifest binds the config file's bytes
/// (`reveal`, §5.6). A plaintext secret-bearing value is the same value read the
/// migration removes, and is printed only after that approval. Non-secret keys
/// and `--quiet` read nothing sensitive and ask nothing.
///
/// The sensitivity test is
/// `symvault_core::config_secrets::path_discloses_secret`, which answers from the
/// resolved leaf's position in the shared leaf set — not from the requested
/// string's final segment (review S18-F4). A sequence element
/// (`mcp.perplexity.api_keys.0`), a leaf inside a sequence of mappings
/// (`credentials.1.token`) and a path selecting a secret-bearing subtree
/// (`mcp.perplexity.api_keys`, `mcp`) are therefore gated like the singular
/// leaf, while `hosts.0` and a numeric mapping key stay ungated. A document the
/// classifier cannot analyse is a refusal, never an unclassified print.
pub fn get(
    path: &Path,
    key: &str,
    output: &str,
    quiet: bool,
    reveal: bool,
) -> Result<(), ConfigFailure> {
    use crate::config_secret_migration::{
        ResolveError, prepare_reference_session, resolve_reference, reveal_request,
    };
    use crate::value_gate::{FileSubjectApproval, ValueApproval, gate_failure, record_release};

    let bytes = read_config_file(path, true)?;
    go_syntax_gate(&bytes)?;
    let source = std::str::from_utf8(&bytes)
        .map_err(|error| format!("cannot load config: invalid UTF-8: {error}"))?;
    let value = lookup_scalar(source, key).map_err(|error| {
        if error.starts_with("key ") && error.ends_with(" not found") {
            // Go wraps the lookup failure in a config error that repeats it.
            ConfigFailure::GoConfigError(format!("key {key:?} not found: {error}"))
        } else {
            ConfigFailure::Plain(error)
        }
    })?;
    if quiet {
        return Ok(());
    }
    let reference = symvault_core::config_secrets::is_reference(&value);
    if reference && !reveal {
        // The reference itself is structural: printing it discloses no value.
        return write_scalar(&value, key, output);
    }
    // The disclosure answer comes from the shared leaf set, not from the last
    // dotted segment: `mcp.perplexity.api_keys.0` ends in a sequence index and
    // `mcp.perplexity.api_keys` selects a whole list, and both read a value the
    // one classifier marks secret (review S18-F4). An unreadable document is a
    // refusal: a value is never printed unclassified.
    let discloses =
        symvault_core::config_secrets::path_discloses_secret(&bytes, key).map_err(|cause| {
            ConfigFailure::Plain(format!(
                "cannot read config: {cause}; no value is printed when the document cannot be analysed for secret-bearing keys"
            ))
        })?;
    // A reveal is a value read whatever the key is called: the migration only
    // writes references under secret-bearing keys, but a hand-written
    // `symvault://` under any other key must not resolve without the same
    // approval (otherwise renaming the key would launder the gate).
    if reference || discloses {
        // The manifest binds the exact config bytes the value came from; the
        // gate re-reads them after the grant (`config_changed` on drift).
        let vault = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        // A reference resolves another object than the config file: bind the
        // referenced entry's ciphertext in the same manifest before asking, so
        // the later read is a `Store::release` and a swap is `entry_changed`
        // (int7 I-2). Non-reference reveals stay file-only.
        let prepared = reference.then(|| prepare_reference_session(vault));
        let reference_path = reference.then(|| {
            symvault_core::config_secrets::ConfigSecretRef::parse(&value).map(|parsed| parsed.path)
        });
        let bound = match (&prepared, &reference_path) {
            (Some(Ok(session)), Some(Ok(path)))
                if session
                    .store
                    .ciphertext(path, &session.identity)
                    .ok()
                    .flatten()
                    .is_some() =>
            {
                Some((session, path))
            }
            _ => None,
        };
        let approval = match bound {
            Some((session, _)) => {
                FileSubjectApproval::for_store(vault, &session.store, &session.identity)
            }
            None => FileSubjectApproval::new(vault),
        };
        let label = path.to_string_lossy();
        let request = reveal_request(&label, path, bytes);
        let call = match bound {
            Some((session, entry_path)) => approval.authorize_reference(
                &request,
                &session.store,
                &session.identity,
                entry_path,
            ),
            None => approval.authorize(&request),
        }
        .map_err(|error| ConfigFailure::Gate(gate_failure(vault, error)))?;
        // Fail closed before the scalar reaches stdout (design §6.5). For a
        // reference the row belongs after a successful resolve: a `Locked` or
        // `Unresolved` result grants but releases nothing (int8 re-review
        // I2-R), so it must not be audited as a release.
        if reference {
            let resolved = resolve_reference(vault, &value, prepared, Some(&call)).map_err(
                |error| match error {
                    ResolveError::Locked(message) => ConfigFailure::Locked(message),
                    ResolveError::Unresolved(message) => ConfigFailure::Reference(message),
                },
            )?;
            record_release(vault, &approval, &call).map_err(ConfigFailure::Gate)?;
            drop(approval);
            return write_scalar(&resolved, key, output);
        }
        record_release(vault, &approval, &call).map_err(ConfigFailure::Gate)?;
        drop(approval);
    }
    write_scalar(&value, key, output)
}

fn write_scalar(value: &str, key: &str, output: &str) -> Result<(), ConfigFailure> {
    if output == "json" {
        let key = json_string(key)?;
        let value = json_string(value)?;
        let encoded = format!("{{{key}:{value}}}\n");
        io::stdout()
            .write_all(encoded.as_bytes())
            .map_err(|error| format!("cannot write config: {error}"))?;
    } else {
        println!("{value}");
    }
    Ok(())
}

pub fn set(path: &Path, key: &str, value: &str, quiet: bool) -> Result<(), ConfigFailure> {
    let vault = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let approval = crate::value_gate::FileSubjectApproval::new(vault);
    let runtime = crate::runtime_session_manager();
    set_inner(
        path,
        key,
        value,
        quiet,
        &approval,
        runtime
            .keyring
            .as_deref()
            .map(|keyring| keyring as &dyn Keyring),
    )
}

/// Which of the two gate-policy keys this write changes. Every change —
/// including a tightening — advances the gate counter so an older MAC cannot
/// be replayed after a hand edit (C1, design §4.3).
fn gate_policy_change(config: &Config, key: &str, value: &str) -> Option<&'static str> {
    use symvault_core::config::{ApprovalFallback, ValueApproval};

    let security = config.security.as_ref();
    match key {
        "security.value_approval"
            if ValueApproval::parse(value) != security.and_then(|s| s.value_approval()) =>
        {
            Some("value_approval")
        }
        "security.approval_fallback"
            if ApprovalFallback::parse(value) != security.and_then(|s| s.approval_fallback()) =>
        {
            Some("approval_fallback")
        }
        _ => None,
    }
}

/// Which gated security keys change, with their old and new spellings.
fn gate_change(config: &Config, key: &str, value: &str) -> Option<(String, String)> {
    use symvault_core::config::{ApprovalFallback, ValueApproval};

    let security = config.security.as_ref();
    match key {
        "security.value_approval"
            if ValueApproval::parse(value) == Some(ValueApproval::Off)
                && security.and_then(|s| s.value_approval()) != Some(ValueApproval::Off) =>
        {
            let old = security
                .and_then(|s| s.value_approval())
                .map_or_else(|| "absent".to_owned(), |v| v.as_str().to_owned());
            Some((old, "off".to_owned()))
        }
        "security.approval_fallback"
            if ApprovalFallback::parse(value) == Some(ApprovalFallback::DevicePassword)
                && security
                    .and_then(|s| s.approval_fallback())
                    .is_some_and(|old| old != ApprovalFallback::DevicePassword) =>
        {
            let old = security
                .and_then(|s| s.approval_fallback())
                .map_or_else(|| "absent".to_owned(), |v| v.as_str().to_owned());
            Some((old, "device_password".to_owned()))
        }
        _ => None,
    }
}

/// §5.7 / S14: an `off` gate is intended for the separate agent vault.
///
/// The guard and the consumer must use the same parser: `ValueApproval::parse`
/// trims and lowercases, so checking the raw spelling would let `" off"` or
/// `"OFF"` through. On release macOS a readable, valid HK state record with
/// `vault_kind: agent` is mandatory; debug builds and other platforms keep the
/// historical behaviour so the frozen Go replays stay byte-identical. The
/// canonical-main path check is defence in depth in every build and compares
/// real paths, including symlinks.
const OFF_VAULT_MESSAGE: &str = "security.value_approval: off is allowed only on an agent vault; \
                 use a separate vault created with `symvault init ~/.symvault-agent`";

/// Realpath of `path`. A target that does not exist yet is resolved through
/// its deepest existing ancestor, so a fresh `~/.symvault` and a symlink to an
/// existing one compare equal to the canonical main path.
pub(crate) fn canonicalized_path(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cursor = path;
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return path.to_path_buf();
        };
        cursor = parent;
    }
    let mut resolved = cursor
        .canonicalize()
        .unwrap_or_else(|_| cursor.to_path_buf());
    for part in tail.iter().rev() {
        resolved.push(part);
    }
    resolved
}

fn canonical_main_vault_with(home: &Path, vault: &Path) -> bool {
    canonicalized_path(vault) == canonicalized_path(&home.join(".symvault"))
}

/// Reads the vault's `K_gate` for the HK state-record MAC (issue #1637).
///
/// Read-only: DP custody after cutover, the runtime keyring item before it. A
/// missing item is `None`, never a freshly created key, so a process that cannot
/// prove it holds `K_gate` cannot authenticate a state record either.
fn state_gate_key(vault: &Path, keyring: Option<&dyn Keyring>) -> Option<GateMacKey> {
    #[cfg(target_os = "macos")]
    if crate::value_gate::dp_custody_active(vault) {
        return symvault_hk::gate_material_from_dp(vault, &symvault_hk::macos::SecurityKeychain).0;
    }
    let keyring = keyring?;
    let item = gate_key_item(&crate::oauth_approval::canonical_vault_string(vault));
    GateMacKey::new(keyring.get(&item).ok()?)
}

fn off_gate_decision(
    vault: &Path,
    key: &str,
    value: &str,
    strict_agent_record: bool,
    keyring: Option<&dyn Keyring>,
) -> Result<(), ConfigFailure> {
    if key != "security.value_approval"
        || symvault_core::config::ValueApproval::parse(value)
            != Some(symvault_core::config::ValueApproval::Off)
    {
        return Ok(());
    }
    if strict_agent_record {
        // Issue #1637: the record must authenticate with `K_gate`. Missing,
        // unreadable, unsupported-schema, legacy (no MAC) and tampered records
        // are all "no valid record", so they cannot allow `off`. A process
        // without the key (no DP item, no keyring item) cannot verify either.
        let agent = state_gate_key(vault, keyring)
            .and_then(|key| symvault_hk::read_state_sealed(vault, &key).ok().flatten())
            .is_some_and(|record| record.vault_kind == symvault_hk::VaultKind::Agent);
        if !agent {
            return Err(ConfigFailure::AgentVaultRequired(format!(
                "{OFF_VAULT_MESSAGE} (no authenticated agent HK state record)"
            )));
        }
    } else {
        // Pre-release builds keep the shipping fail-closed main check. It reads
        // the unverified record on purpose: a hand-flipped `vault_kind: main`
        // must still refuse here, while the strict branch above is the one
        // that authenticates.
        let recorded_main = symvault_hk::read_state(vault)
            .ok()
            .flatten()
            .is_some_and(|record| record.vault_kind == symvault_hk::VaultKind::Main);
        if recorded_main {
            return Err(ConfigFailure::Plain(OFF_VAULT_MESSAGE.to_owned()));
        }
    }
    if env::var_os("HOME").is_some_and(|home| canonical_main_vault_with(Path::new(&home), vault)) {
        let message = OFF_VAULT_MESSAGE.to_owned();
        if strict_agent_record {
            return Err(ConfigFailure::AgentVaultRequired(message));
        }
        return Err(ConfigFailure::Plain(message));
    }
    Ok(())
}

fn set_inner(
    path: &Path,
    key: &str,
    value: &str,
    quiet: bool,
    approval: &dyn crate::value_gate::ValueApproval,
    keyring: Option<&dyn Keyring>,
) -> Result<(), ConfigFailure> {
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    let strict_agent_record = true;
    #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
    let strict_agent_record = false;
    set_inner_with_strict(
        path,
        key,
        value,
        quiet,
        approval,
        keyring,
        strict_agent_record,
    )
}

/// The same write path with an explicit off-gate mode so the release-only
/// refusal can be exercised in debug tests without redirecting HOME.
fn set_inner_with_strict(
    path: &Path,
    key: &str,
    value: &str,
    quiet: bool,
    approval: &dyn crate::value_gate::ValueApproval,
    keyring: Option<&dyn Keyring>,
    strict_agent_record: bool,
) -> Result<(), ConfigFailure> {
    use crate::value_gate::{ApprovalRequest, gate_failure};
    use yaml_edit::path::YamlPath;

    let vault = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    off_gate_decision(vault, key, value, strict_agent_record, keyring)?;
    // M2: the counter read-modify-write, the approval's re-read compare and
    // both persisted writes share the vault's cross-process write lock.
    let _gate_lock = if matches!(
        key,
        "security.value_approval" | "security.approval_fallback"
    ) {
        Some(
            symvault_store::VaultWriteLock::acquire(vault)
                .map_err(|error| format!("cannot acquire the vault write lock: {error}"))?,
        )
    } else {
        None
    };
    if key.starts_with("security.gate") {
        return Err(
            "security.gate is written only by a gated config set or the migration cutover".into(),
        );
    }
    let bytes = read_config_file(path, true)?;
    go_syntax_gate(&bytes)?;
    let source = std::str::from_utf8(&bytes)
        .map_err(|error| format!("cannot load config: invalid UTF-8: {error}"))?;

    // A hand-edited, unsealed `off` is never blessed: only a seal attempt can
    // fail on it (the prior-state check below). An unrelated set or a purely
    // tightening change must still work; both drop any stale MAC (N-7).
    let current = Config::load_from_bytes(&bytes).ok();
    // stale MAC, including a tightening (C1, design §4.3). Only a weakening
    // needs an OS approval; the counter bump itself never does.
    let policy_change = current
        .as_ref()
        .and_then(|config| gate_policy_change(config, key, value));
    let downgrade = current
        .as_ref()
        .and_then(|config| gate_change(config, key, value));
    let mut approved_call = None;
    let mut seal_material = None;
    let mut plain_counter = None;
    // I-4: after cutover the runtime keyring is legacy-only. Sealing and the
    // counter both move to the DP items; a missing DP key is a refusal, never
    // a fresh key in the file keychain.
    let dp_custody = crate::value_gate::dp_custody_active(vault);
    let canonical = crate::oauth_approval::canonical_vault_string(vault);
    let counter_item = gate_counter_item(&canonical);
    #[cfg(target_os = "macos")]
    let dp_keyring_counter = if dp_custody {
        symvault_hk::gate_material_from_dp(vault, &symvault_hk::macos::SecurityKeychain)
            .1
            .unwrap_or(0)
    } else {
        0
    };
    // DP custody is macOS-only: `dp_custody` is always false here.
    #[cfg(not(target_os = "macos"))]
    let dp_keyring_counter = 0;
    let keyring_counter = if dp_custody {
        dp_keyring_counter
    } else {
        keyring
            .and_then(|keyring| keyring.get(&counter_item).ok())
            .and_then(|bytes| {
                let bytes: [u8; 8] = bytes.try_into().ok()?;
                Some(u64::from_be_bytes(bytes))
            })
            .unwrap_or(0)
    };
    if let Some(field) = policy_change {
        let config_counter = current
            .as_ref()
            .and_then(|config| config.security.as_ref())
            .and_then(|security| security.gate())
            .map_or(0, |gate| gate.counter);
        // A lost or reset keyring item must never revalidate an older MAC.
        let next = keyring_counter
            .max(config_counter)
            .checked_add(1)
            .ok_or_else(|| "the gate counter is exhausted".to_owned())?;
        if let Some((old, new)) = downgrade {
            // Only a seal needs the gate key; a pure tightening does not (N-7).
            let request = ApprovalRequest::new(GateOperation::ConfigDowngrade)
                .subject("config.yaml", SubjectKind::Config, path, bytes.clone())
                .statement("key", key.as_bytes().to_vec())
                .statement("old", old.into_bytes())
                .statement("new", new.into_bytes());
            let call = approval
                .authorize(&request)
                .map_err(|error| ConfigFailure::Gate(gate_failure(vault, error)))?;
            // Compare-and-set: the manifest's config bytes must still be current.
            if read_config_file(path, true)? != bytes {
                return Err(
                    "config_changed: config.yaml changed during approval; no gate state was written"
                        .into(),
                );
            }
            let gate_key = if dp_custody {
                #[cfg(target_os = "macos")]
                {
                    symvault_hk::gate_material_from_dp(vault, &symvault_hk::macos::SecurityKeychain)
                        .0
                        .ok_or_else(|| {
                            "the protected gate key is unavailable; the change was refused"
                                .to_owned()
                        })?
                }
                #[cfg(not(target_os = "macos"))]
                {
                    unreachable!("DP custody is macOS-only")
                }
            } else {
                let keyring = keyring.ok_or_else(|| {
                    format!(
                        "the gate key is unavailable in this process; the {field} change was refused"
                    )
                })?;
                load_or_create_gate_key(keyring, &gate_key_item(&canonical))
                    .map_err(|_| "the vault's gate key could not be read or created".to_owned())?
            };
            // `after_approval` increments once: pass the old authoritative
            // counter so the sealed counter is exactly `next`.
            seal_material = Some((
                gate_key,
                next - 1,
                counter_item.clone(),
                if dp_custody { None } else { keyring },
                dp_custody,
            ));
            approved_call = Some(call);
        } else {
            plain_counter = Some((next, counter_item.clone(), keyring, dp_custody));
        }
    }

    let file = yaml_edit::YamlFile::from_str(source)
        .map_err(|error| format!("cannot load config: {error}"))?;
    let document = file
        .documents()
        .next()
        .ok_or_else(|| "cannot load config: missing YAML document".to_owned())?;
    // yaml.v3 reads a document that is only a start marker (`---`) as a null
    // scalar root and Go refuses to set a key under it; yaml-edit 0.3.4+ gives
    // such a document no root node and would write a new mapping (#1526).
    if document_start_without_root(&document, source) {
        let cause = "root node is a scalar, not a mapping";
        return Err(ConfigFailure::GoConfigError(format!(
            "cannot set {key:?}: {cause}: {cause}"
        )));
    }
    let target_line = document.try_get_path(key).ok().and_then(|node| {
        node.as_scalar()
            .map(|scalar| scalar.start_position(source).line)
    });
    ensure_mapping_parents(&document, key)?;
    match parse_set_value(value)? {
        SetValue::Scalar(scalar) => document
            .try_set_path(key, scalar)
            .map_err(|error| format!("cannot set {key:?}: {error}"))?,
        SetValue::Node(node) => document
            .try_set_path(key, node)
            .map_err(|error| format!("cannot set {key:?}: {error}"))?,
    }
    let mut sealed_counter = None;
    if let (Some(call), Some((gate_key, counter, _, _, _))) = (&approved_call, &seal_material) {
        let draft = document.to_string();
        let parsed = Config::load_from_bytes(draft.as_bytes())
            .map_err(|error| format!("cannot seal gate state: {error}"))?;
        let security = parsed.security.as_ref();
        let state = GateState {
            vault_id: vault_id(vault),
            value_approval: security.and_then(|s| s.value_approval()),
            approval_fallback: security.and_then(|s| s.approval_fallback()),
            counter: *counter,
        };
        // I4: seal only the approved transition. Every other gate field must
        // equal the previously verified state, and an existing `off` must have
        // a valid MAC. An effective-off gate still produces an `ApprovedCall`
        // without a sheet (§5.1), but it cannot bless a planted field.
        let prior = current.as_ref().and_then(|config| config.security.as_ref());
        let prior_value = prior.and_then(|security| security.value_approval());
        let prior_fallback = prior.and_then(|security| security.approval_fallback());
        if prior_value == Some(symvault_core::config::ValueApproval::Off) {
            let prior_counter = prior
                .and_then(|security| security.gate())
                .map_or(0, |gate| gate.counter);
            let prior_mac = prior
                .and_then(|security| security.gate())
                .and_then(|gate| gate.mac.as_deref());
            let prior_state = GateState {
                vault_id: vault_id(vault),
                value_approval: prior_value,
                approval_fallback: prior_fallback,
                counter: prior_counter,
            };
            if !prior_mac.is_some_and(|mac| prior_state.verify(gate_key, mac, prior_counter)) {
                return Err(
                    "cannot seal an unauthenticated state: the previous off was not verified"
                        .into(),
                );
            }
        }
        let other_field_changed = if key == "security.value_approval" {
            state.approval_fallback != prior_fallback
        } else {
            state.value_approval != prior_value
        };
        if other_field_changed {
            return Err(
                "cannot seal an unapproved gate field: only the approved key may change".into(),
            );
        }
        let sealed = ApprovedGateState::after_approval(call, state, gate_key)
            .ok_or_else(|| "the approval does not permit this gate state".to_owned())?;
        document
            .try_set_path(
                "security.gate.counter",
                yaml_edit::ScalarValue::parse(sealed.counter().to_string()),
            )
            .map_err(|error| format!("cannot set security.gate.counter: {error}"))?;
        document
            .try_set_path(
                "security.gate.mac",
                yaml_edit::ScalarValue::double_quoted(sealed.seal()),
            )
            .map_err(|error| format!("cannot set security.gate.mac: {error}"))?;
        sealed_counter = Some(sealed.counter());
    } else if let Some((next, _, _, _)) = &plain_counter {
        // A tightening still invalidates every older seal (C1): write the new
        // counter but drop the MAC, so the next `off` needs a new approval.
        document
            .try_set_path(
                "security.gate.counter",
                yaml_edit::ScalarValue::parse(next.to_string()),
            )
            .map_err(|error| format!("cannot set security.gate.counter: {error}"))?;
        if let Ok(yaml_edit::YamlNode::Mapping(gate)) = document.try_get_path("security.gate") {
            gate.remove("mac");
        }
        sealed_counter = Some(*next);
    }

    let mut rendered = document.to_string();
    if let Some(line) = target_line {
        rendered = strip_target_inline_comment(rendered, line);
    }
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    // Go re-encodes the whole document with a two-space indent.
    let rendered = symvault_core::config_typed::tag_merge_keys(&reindent_two_spaces(&rendered));
    // Write order (M1): the authoritative counter moves first. A crash before
    // the config write leaves the old MAC at a stale counter, so the next
    // command fails closed and a new gated downgrade re-seals at the next
    // counter. The reverse order would leave a current MAC with an old
    // authoritative counter and the command would look like a no-op.
    if let (Some(counter), Some((_, _, _, keyring, dp))) = (sealed_counter, &seal_material) {
        if *dp {
            #[cfg(target_os = "macos")]
            symvault_hk::write_dp_gate_counter(
                vault,
                &symvault_hk::macos::SecurityKeychain,
                counter,
            )
            .map_err(|_| {
                "the protected gate counter could not be persisted; the gate now fails closed"
                    .to_owned()
            })?;
        } else if let Some(keyring) = keyring {
            keyring
                .set(&counter_item, &counter.to_be_bytes())
                .map_err(|_| {
                    "the gate counter could not be persisted; the gate now fails closed".to_owned()
                })?;
        }
    }
    // A tightening never fails because a headless keyring is absent or its
    // best-effort mirror write fails: the file is the authority and its MAC is
    // dropped, so an older seal cannot be replayed (N-7).
    if let (Some(counter), Some((_, _, keyring, dp))) = (sealed_counter, &plain_counter) {
        if *dp {
            #[cfg(target_os = "macos")]
            let _ = symvault_hk::write_dp_gate_counter(
                vault,
                &symvault_hk::macos::SecurityKeychain,
                counter,
            );
        } else if let Some(keyring) = keyring {
            let _ = keyring.set(&counter_item, &counter.to_be_bytes());
        }
    }
    #[cfg(test)]
    if GATE_FAULT_AFTER_COUNTER.with(|flag| flag.replace(false)) {
        return Err("injected fault after the counter write, before config.yaml".into());
    }
    atomic_write(path, rendered.as_bytes())?;
    // Go rejects traversal on its post-write reload, even when Windows
    // resolves the raw rename destination through a parent component.
    if path
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(
            "config is invalid after update: config file path escapes expected directory".into(),
        );
    }
    // Go reloads the file into the typed config; yaml.v3's type errors come
    // before any validation of the decoded values.
    if let Some(cause) = symvault_core::config_typed::unmarshal_errors(&rendered) {
        let mut message = b"config is invalid after update: ".to_vec();
        message.extend_from_slice(&cause);
        message.extend_from_slice(b": ");
        message.extend_from_slice(&cause);
        return Err(ConfigFailure::GoConfigBytes(message));
    }
    if let Err(error) = symvault_core::config::Config::load(path) {
        return Err(format!("config is invalid after update: {error}").into());
    }
    if !quiet {
        println!("Set {key} = {value}");
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct IndentLevel {
    column: usize,
    depth: usize,
    /// A sequence written at its parent key's column (`key:\n- item`).
    compact_sequence: bool,
}

/// Re-indents block YAML to yaml.v3's two-space style: every mapping or
/// sequence level is two columns deeper than its parent, a sequence under a
/// mapping key is indented, and the content of `- key: v` lines lines up two
/// columns after the dash. A document already in this style is unchanged.
/// Block scalar content stays two columns inside its owner.
fn reindent_two_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut stack: Vec<IndentLevel> = Vec::new();
    let mut key_column: Option<usize> = None;
    let mut comments: Vec<(&str, &str)> = Vec::new();
    // (owner column in the input, owner column in the output, first content column)
    let mut block: Option<(usize, usize, Option<usize>)> = None;
    for line in text.split_inclusive('\n') {
        let newline = if line.ends_with('\n') { "\n" } else { "" };
        let body = line.trim_end_matches('\n');
        let column = body.len() - body.trim_start_matches(' ').len();
        let content = &body[column..];
        if let Some((owner_old, owner_new, first)) = &mut block {
            if content.is_empty() {
                out.push_str(line);
                continue;
            }
            if column > *owner_old {
                let first_column = *first.get_or_insert(column);
                out.push_str(&" ".repeat(*owner_new + 2 + column - first_column));
                out.push_str(content);
                out.push_str(newline);
                continue;
            }
            block = None;
        }
        if content.is_empty() {
            out.push_str(line);
            continue;
        }
        if content.starts_with('#') {
            // A head comment sits at the indent of the node that follows it.
            comments.push((content, newline));
            continue;
        }
        let dash = content == "-" || content.starts_with("- ");
        while let Some(top) = stack.last() {
            if top.column > column || (top.column == column && top.compact_sequence && !dash) {
                stack.pop();
            } else {
                break;
            }
        }
        let mut depth = match stack.last() {
            Some(top) if top.column == column => top.depth,
            Some(top) => {
                let depth = top.depth + 1;
                stack.push(IndentLevel {
                    column,
                    depth,
                    compact_sequence: false,
                });
                depth
            }
            None => {
                stack.push(IndentLevel {
                    column,
                    depth: 0,
                    compact_sequence: false,
                });
                0
            }
        };
        if dash && key_column == Some(column) {
            // `key:\n- item`: the compact sequence is one level inside its key.
            depth += 1;
            stack.push(IndentLevel {
                column,
                depth,
                compact_sequence: true,
            });
        }
        for (comment, comment_newline) in comments.drain(..) {
            out.push_str(&" ".repeat(depth * 2));
            out.push_str(comment);
            out.push_str(comment_newline);
        }
        out.push_str(&" ".repeat(depth * 2));
        out.push_str(content);
        out.push_str(newline);

        let mut owner_column = column;
        let mut tail = content;
        if dash {
            tail = content[1..].trim_start_matches(' ');
            if !tail.is_empty() {
                owner_column = column + (content.len() - tail.len());
                stack.push(IndentLevel {
                    column: owner_column,
                    depth: depth + 1,
                    compact_sequence: false,
                });
            }
        }
        key_column = tail.ends_with(':').then_some(owner_column);
        let header = tail.rsplit(' ').next().unwrap_or("");
        let is_block_header = matches!(header.as_bytes().first(), Some(b'|' | b'>'))
            && header[1..]
                .chars()
                .all(|c| matches!(c, '-' | '+' | '0'..='9'));
        if is_block_header {
            let new_owner = if dash && owner_column != column {
                depth * 2 + 2
            } else {
                depth * 2
            };
            block = Some((owner_column, new_owner, None));
        }
    }
    for (comment, comment_newline) in comments {
        out.push_str(comment);
        out.push_str(comment_newline);
    }
    out
}

/// A document with an explicit start marker and no root node at all (comments
/// and blank lines aside), which yaml.v3 reads as a null scalar root.
fn document_start_without_root(document: &yaml_edit::Document, source: &str) -> bool {
    document.as_mapping().is_none()
        && document.as_sequence().is_none()
        && document.as_scalar().is_none()
        && document.as_tagged().is_none()
        && source.lines().any(|line| {
            let line = line.trim_end();
            line == "---" || line.starts_with("--- ") || line.starts_with("---\t")
        })
}

fn ensure_mapping_parents(document: &yaml_edit::Document, key: &str) -> Result<(), String> {
    use yaml_edit::path::YamlPath;

    let parts = key.split('.').collect::<Vec<_>>();
    for index in 1..parts.len() {
        let prefix = parts[..index].join(".");
        if let Ok(node) = document.try_get_path(&prefix)
            && !node.is_mapping()
        {
            document
                .try_set_path(
                    &prefix,
                    yaml_edit::YamlNode::Mapping(yaml_edit::Mapping::new()),
                )
                .map_err(|error| format!("cannot set {key:?}: {error}"))?;
        }
    }
    Ok(())
}

enum SetValue {
    Scalar(yaml_edit::ScalarValue),
    Node(yaml_edit::YamlNode),
}

fn parse_set_value(value: &str) -> Result<SetValue, String> {
    if value.is_empty() {
        return Ok(SetValue::Scalar(yaml_edit::ScalarValue::double_quoted("")));
    }
    let file = yaml_edit::YamlFile::from_str(value)
        .map_err(|error| format!("cannot parse config value: {error}"))?;
    let document = file
        .documents()
        .next()
        .ok_or_else(|| "cannot parse config value: missing YAML value".to_owned())?;
    if let Some(mapping) = document.as_mapping() {
        return Ok(SetValue::Node(canonical_mapping(&mapping)?));
    }
    if let Some(sequence) = document.as_sequence() {
        return Ok(SetValue::Node(canonical_sequence(&sequence)?));
    }
    if let Some(scalar) = document.as_scalar() {
        return Ok(SetValue::Node(canonical_scalar_node(&scalar)?));
    }
    Err("cannot parse config value: unsupported YAML node".to_owned())
}

fn canonical_node(node: yaml_edit::YamlNode) -> Result<yaml_edit::YamlNode, String> {
    if let Some(scalar) = node.as_scalar() {
        return canonical_scalar_node(scalar);
    }
    if let Some(mapping) = node.as_mapping() {
        return canonical_mapping(mapping);
    }
    if let Some(sequence) = node.as_sequence() {
        return canonical_sequence(sequence);
    }
    if let Some(alias) = node.as_alias() {
        return Ok(yaml_edit::YamlNode::Alias(yaml_edit::Alias::new(
            alias.name(),
        )));
    }
    Err("cannot parse config value: unsupported YAML node".to_owned())
}

fn canonical_scalar_node(scalar: &yaml_edit::Scalar) -> Result<yaml_edit::YamlNode, String> {
    let parsed = yaml_edit::ScalarValue::from_scalar(scalar);
    let mut value = scalar.as_string();
    if matches!(
        parsed.style(),
        yaml_edit::ScalarStyle::Literal | yaml_edit::ScalarStyle::Folded
    ) && !scalar.value().ends_with('\n')
        && value.ends_with('\n')
    {
        value.pop();
    }
    // yaml.v3 resolves a plain scalar like `010`, `017`, `0b11` or `1_000` to
    // an int and writes its decimal value (8, 15, 3, 1000). `yaml_edit` reads
    // `010` as decimal 10 and `0b11` as a string, which it then quotes. Only
    // the int family follows the Go resolver (ADR 0034 item 4); `1e3`, `y`,
    // timestamps and `<<` stay as the maintainer's items 3 and 5 decide.
    if parsed.style() == yaml_edit::ScalarStyle::Plain
        && let symvault_gojson::resolve::Resolved::Int(number) =
            symvault_gojson::resolve::resolve(&value)
    {
        return scalar_node_from_value(yaml_edit::ScalarValue::from(number));
    }
    if parsed.scalar_type() == yaml_edit::ScalarType::String {
        if value.trim_matches('\n').is_empty() {
            return scalar_node_from_value(yaml_edit::ScalarValue::double_quoted(""));
        }
        if value.contains('\n') {
            let trailing_newlines = value.len() - value.trim_end_matches('\n').len();
            let header = match trailing_newlines {
                0 => "|-",
                1 => "|",
                _ => "|+",
            };
            let content = value.trim_end_matches('\n');
            let mut source = format!("{header}\n");
            if content.is_empty() {
                source.push_str("  \n");
            } else {
                for line in content.lines() {
                    source.push_str("  ");
                    source.push_str(line);
                    source.push('\n');
                }
            }
            for _ in 1..trailing_newlines {
                source.push('\n');
            }
            return scalar_node_from_source(&source);
        }
        let plain = yaml_edit::ScalarValue::string(&value);
        let value = if plain.to_yaml_string().starts_with('\'') {
            yaml_edit::ScalarValue::double_quoted(value)
        } else {
            plain
        };
        return scalar_node_from_value(value);
    }
    let scalar = match parsed.scalar_type() {
        yaml_edit::ScalarType::Integer => parsed
            .to_i64()
            .map(yaml_edit::ScalarValue::from)
            .unwrap_or_else(|| yaml_edit::ScalarValue::parse(value)),
        yaml_edit::ScalarType::Float => parsed
            .to_f64()
            .map(yaml_edit::ScalarValue::from)
            .unwrap_or_else(|| yaml_edit::ScalarValue::parse(value)),
        yaml_edit::ScalarType::Boolean => parsed
            .to_bool()
            .map(yaml_edit::ScalarValue::from)
            .unwrap_or_else(|| yaml_edit::ScalarValue::parse(value)),
        yaml_edit::ScalarType::Null => yaml_edit::ScalarValue::null(),
        _ => yaml_edit::ScalarValue::parse(value),
    };
    scalar_node_from_value(scalar)
}

fn scalar_node_from_source(source: &str) -> Result<yaml_edit::YamlNode, String> {
    let file = yaml_edit::YamlFile::from_str(source)
        .map_err(|error| format!("cannot parse config value: {error}"))?;
    file.documents()
        .next()
        .and_then(|document| document.as_scalar())
        .map(yaml_edit::YamlNode::Scalar)
        .ok_or_else(|| "cannot parse config value: unsupported YAML scalar".to_owned())
}

fn scalar_node_from_value(value: yaml_edit::ScalarValue) -> Result<yaml_edit::YamlNode, String> {
    yaml_edit::YamlBuilder::scalar(value)
        .build()
        .documents()
        .next()
        .and_then(|document| document.as_scalar())
        .map(yaml_edit::YamlNode::Scalar)
        .ok_or_else(|| "cannot parse config value: unsupported YAML scalar".to_owned())
}

fn canonical_mapping(mapping: &yaml_edit::Mapping) -> Result<yaml_edit::YamlNode, String> {
    let mut builder = yaml_edit::YamlBuilder::mapping();
    for (key, value) in mapping.iter() {
        let key = key
            .as_scalar()
            .map(|scalar| scalar.as_string())
            .ok_or_else(|| "cannot parse config value: mapping key is not scalar".to_owned())?;
        builder = builder.pair(key, canonical_node(value)?);
    }
    let file = builder.build().build();
    file.documents()
        .next()
        .and_then(|document| document.as_mapping())
        .map(yaml_edit::YamlNode::Mapping)
        .ok_or_else(|| "cannot parse config value: unsupported YAML mapping".to_owned())
}

fn canonical_sequence(sequence: &yaml_edit::Sequence) -> Result<yaml_edit::YamlNode, String> {
    let mut builder = yaml_edit::YamlBuilder::sequence();
    for value in sequence.values() {
        builder = builder.item(canonical_node(value)?);
    }
    let file = builder.build().build();
    file.documents()
        .next()
        .and_then(|document| document.as_sequence())
        .map(yaml_edit::YamlNode::Sequence)
        .ok_or_else(|| "cannot parse config value: unsupported YAML sequence".to_owned())
}

fn strip_target_inline_comment(rendered: String, line_number: usize) -> String {
    let mut lines = rendered
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let Some(line) = lines.get_mut(line_number.saturating_sub(1)) else {
        return lines.concat();
    };
    let newline = line.ends_with('\n');
    let content = line.strip_suffix('\n').unwrap_or(line).to_owned();
    let mut single_quoted = false;
    let mut double_quoted = false;
    let mut escaped = false;
    let mut comment = None;
    for (index, byte) in content.bytes().enumerate() {
        if double_quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                double_quoted = false;
            }
            continue;
        }
        if single_quoted {
            if byte == b'\'' {
                single_quoted = false;
            }
            continue;
        }
        match byte {
            b'"' => double_quoted = true,
            b'\'' => single_quoted = true,
            b'#' if index > 0 && content.as_bytes()[index - 1].is_ascii_whitespace() => {
                comment = Some(index);
                break;
            }
            _ => {}
        }
    }
    if let Some(index) = comment {
        let mut replacement = content[..index].trim_end().to_owned();
        if newline {
            replacement.push('\n');
        }
        *line = replacement;
    }
    lines.concat()
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "cannot write config: invalid path".to_owned())?;
    // Go stages beside filepath.Clean(path), then renames to the raw target.
    // Keep the target raw so an absent intermediate component cannot redirect
    // a config set into the existing cleaned file.
    let temporary = crate::agent_list_commands::clean_path(path)
        .with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    let mut created = false;
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|error| format!("cannot write config: {error}"))?;
        created = true;
        file.write_all(bytes)
            .map_err(|error| format!("cannot write config: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot write config: {error}"))?;
        fs::rename(&temporary, path).map_err(|error| format!("cannot write config: {error}"))?;
        Ok(())
    })();
    if created && result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn json_string(value: &str) -> Result<String, String> {
    let encoded = serde_json::to_string(value).map_err(|error| error.to_string())?;
    Ok(encoded
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

fn lookup_scalar(source: &str, path: &str) -> Result<String, String> {
    let parts = path.split('.').collect::<Vec<_>>();
    if parts.is_empty() || parts.iter().any(|part| part.is_empty()) {
        return Err(format!("key {path:?} not found"));
    }
    let file = yaml_edit::YamlFile::from_str(source)
        .map_err(|error| format!("cannot load config: {error}"))?;
    let document = file
        .documents()
        .next()
        .ok_or_else(|| "cannot load config: missing YAML document".to_owned())?;
    let Some(mut current) = document.get(parts[0]) else {
        return Err(format!("key {:?} not found", parts[0]));
    };
    for (index, part) in parts.iter().enumerate().skip(1) {
        let Some(value) = child_node(&current, part) else {
            if current.is_scalar() || current.is_alias() {
                return Err(format!(
                    "cannot access key {:?}: parent is a scalar node, not a mapping",
                    part
                ));
            }
            return Err(format!("key {:?} not found", parts[..=index].join(".")));
        };
        current = value;
    }
    let value = match &current {
        yaml_edit::YamlNode::Scalar(scalar) => scalar.as_string(),
        yaml_edit::YamlNode::Alias(alias) => alias.name(),
        // A tag on a scalar is not a value of its own (review S18-F5): the
        // scalar it wraps is printed exactly as the untagged scalar would be, so
        // `api_key: !!str k` reads as `k` and a tagged `symvault://` reference is
        // recognised — and therefore gated — as the reference it is.
        yaml_edit::YamlNode::TaggedNode(tagged) => match tagged.value() {
            Some(scalar) => scalar.as_string(),
            None => normalize_node_text_for_node(source, &current),
        },
        _ => normalize_node_text_for_node(source, &current),
    };
    Ok(value)
}

/// One dotted segment of a `config get` path.
///
/// A numeric segment selects a sequence element when the node it addresses is a
/// sequence, and is a mapping key otherwise — the same resolution
/// `symvault_core::config_secrets::lookup_dotted` uses to read a migrated value
/// back. Without it a sequence element stayed unreadable, so the classifier had
/// nothing to classify and `config get ...api_keys.0` answered `not found`
/// (review S18-F4). A tagged collection is addressed as the collection it wraps
/// and the tag stays on the parent, exactly as `yaml_edit`'s own path API
/// descends it (review S18-F5): `api_keys: !!seq [k]` is read like
/// `api_keys: [k]`, and the gate classifies the same leaves either way.
fn child_node(current: &yaml_edit::YamlNode, part: &str) -> Option<yaml_edit::YamlNode> {
    if let Some(tagged) = current.as_tagged() {
        if let Some(sequence) = tagged.as_sequence() {
            return sequence.get(part.parse::<usize>().ok()?);
        }
        if let Some(mapping) = tagged.as_mapping() {
            return mapping.get(part);
        }
        // A tagged scalar or an alias under a tag: a scalar has no children.
        return None;
    }
    if current.is_sequence() {
        return current.get_item(part.parse::<usize>().ok()?);
    }
    current.get(part)
}

fn normalize_node_text(text: &str) -> String {
    let lines = text.lines().collect::<Vec<_>>();
    let first_value = lines.iter().position(|line| !line.trim().is_empty());
    let Some(first_value) = first_value else {
        return String::new();
    };
    let base = lines
        .iter()
        .skip(first_value + 1)
        .filter_map(|line| {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                None
            } else {
                Some(line.len() - trimmed.len())
            }
        })
        .map(|indent| indent.saturating_sub(2))
        .min()
        .unwrap_or(0);

    normalize_node_lines(&lines, first_value, base)
}

fn normalize_node_lines(lines: &[&str], first_value: usize, base: usize) -> String {
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            if index <= first_value {
                (*line).to_owned()
            } else {
                line.get(base..).unwrap_or("").to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn normalize_node_text_for_node(source: &str, node: &yaml_edit::YamlNode) -> String {
    let Some(range) = node_range(node) else {
        return normalize_node_text(&node.to_string());
    };
    let Some(text) = source.get(range.start as usize..range.end as usize) else {
        return normalize_node_text(&node.to_string());
    };
    let line_start = source[..range.start as usize]
        .rfind('\n')
        .map_or(0, |index| index + 1);
    let source_indent = range.start as usize - line_start;
    let lines = text.lines().collect::<Vec<_>>();
    let mut rendered = lines
        .first()
        .map(|_| normalize_node_lines(&lines, 0, source_indent))
        .unwrap_or_default();
    let mut scalar_ranges = Vec::new();
    collect_block_scalar_ranges(node, &mut scalar_ranges);
    normalize_block_scalar_indentation(&mut rendered, source, range.start as usize, &scalar_ranges);
    let source_lines = source[..line_start].lines().collect::<Vec<_>>();
    let mut comments = Vec::new();
    for line in source_lines.iter().rev() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('#') {
            break;
        }
        let indent = line.len() - trimmed.len();
        if indent < source_indent {
            break;
        }
        comments.push(trimmed.to_owned());
    }
    if comments.is_empty() {
        return rendered;
    }
    comments.reverse();
    format!("{}\n{rendered}", comments.join("\n"))
}

fn normalize_block_scalar_indentation(
    rendered: &mut String,
    source: &str,
    node_start: usize,
    scalar_ranges: &[BlockScalarInfo],
) {
    if scalar_ranges.is_empty() {
        return;
    }
    let node_line = source[..node_start]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count();
    let mut lines = rendered.lines().map(str::to_owned).collect::<Vec<_>>();
    for scalar in scalar_ranges.iter().rev() {
        let header_line = source[..scalar.range.start as usize]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            .saturating_sub(node_line);
        let end = scalar.range.end as usize;
        let end_line = source[..end]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
            .saturating_sub(usize::from(end > 0 && source.as_bytes()[end - 1] == b'\n'))
            .saturating_sub(node_line);
        let body_start = header_line + 1;
        if body_start >= lines.len() || end_line < body_start {
            continue;
        }
        let body_end = end_line.min(lines.len().saturating_sub(1));
        let source_lines = source.lines().collect::<Vec<_>>();
        let Some(body_base) = (body_start..=body_end)
            .filter_map(|line| source_lines.get(node_line + line))
            .filter_map(|line| {
                let trimmed = line.trim_start();
                (!trimmed.is_empty()).then_some(line.len() - trimmed.len())
            })
            .min()
        else {
            continue;
        };
        let header_indent = lines[header_line].len() - lines[header_line].trim_start().len();
        let target_indent = header_indent + 2;
        let raw_header = source_lines
            .get(node_line + header_line)
            .copied()
            .unwrap_or_default();
        let raw_indent = raw_header.len() - raw_header.trim_start().len();
        let raw_marker = scalar.range.start as usize
            - source[..scalar.range.start as usize]
                .rfind('\n')
                .map_or(0, |offset| offset + 1);
        let rendered_indent = lines[header_line].len() - lines[header_line].trim_start().len();
        let marker = raw_marker
            .saturating_sub(raw_indent)
            .saturating_add(rendered_indent);
        if matches!(lines[header_line].as_bytes().get(marker), Some(b'|' | b'>')) {
            let token_end = lines[header_line][marker + 1..]
                .char_indices()
                .find(|(_, character)| !matches!(character, '+' | '-' | '0'..='9'))
                .map_or(lines[header_line].len(), |(offset, _)| marker + 1 + offset);
            let header = canonical_block_scalar_header(scalar.style, &scalar.value);
            lines[header_line].replace_range(marker..token_end, &header);
        }
        for (line, output_line) in lines
            .iter_mut()
            .enumerate()
            .take(body_end + 1)
            .skip(body_start)
        {
            let Some(source_line) = source_lines.get(node_line + line) else {
                continue;
            };
            let trimmed = source_line.trim_start();
            if trimmed.is_empty() {
                continue;
            }
            let indent = source_line.len() - trimmed.len();
            let relative = indent.saturating_sub(body_base);
            *output_line = format!("{}{}", " ".repeat(target_indent + relative), trimmed);
        }
        if scalar.style == yaml_edit::ScalarStyle::Folded {
            for line in (body_start..=body_end).rev() {
                let Some(source_line) = source_lines.get(node_line + line) else {
                    continue;
                };
                let trimmed = source_line.trim_start();
                let indent = source_line.len() - trimmed.len();
                if !trimmed.is_empty()
                    && indent > body_base
                    && lines
                        .get(line.saturating_sub(1))
                        .is_some_and(|previous| !previous.is_empty())
                {
                    lines.insert(line, String::new());
                }
            }
        }
    }
    *rendered = lines.join("\n");
}

struct BlockScalarInfo {
    range: yaml_edit::TextPosition,
    style: yaml_edit::ScalarStyle,
    value: String,
}

fn canonical_block_scalar_header(style: yaml_edit::ScalarStyle, value: &str) -> String {
    let marker = match style {
        yaml_edit::ScalarStyle::Literal => '|',
        yaml_edit::ScalarStyle::Folded => '>',
        _ => return String::new(),
    };
    let trailing_newlines = value.len() - value.trim_end_matches('\n').len();
    let chomping = match trailing_newlines {
        0 => "-",
        1 => "",
        _ => "+",
    };
    format!("{marker}{chomping}")
}

fn collect_block_scalar_ranges(node: &yaml_edit::YamlNode, ranges: &mut Vec<BlockScalarInfo>) {
    match node {
        yaml_edit::YamlNode::Scalar(scalar)
            if matches!(
                yaml_edit::ScalarValue::from_scalar(scalar).style(),
                yaml_edit::ScalarStyle::Literal | yaml_edit::ScalarStyle::Folded
            ) =>
        {
            let parsed = yaml_edit::ScalarValue::from_scalar(scalar);
            ranges.push(BlockScalarInfo {
                range: scalar.byte_range(),
                style: parsed.style(),
                value: scalar.as_string(),
            })
        }
        yaml_edit::YamlNode::Mapping(mapping) => {
            for (_, value) in mapping.iter() {
                collect_block_scalar_ranges(&value, ranges);
            }
        }
        yaml_edit::YamlNode::Sequence(sequence) => {
            for value in sequence.values() {
                collect_block_scalar_ranges(&value, ranges);
            }
        }
        _ => {}
    }
}

fn node_range(node: &yaml_edit::YamlNode) -> Option<yaml_edit::TextPosition> {
    match node {
        yaml_edit::YamlNode::Mapping(mapping) => Some(mapping.byte_range()),
        yaml_edit::YamlNode::Sequence(sequence) => Some(sequence.byte_range()),
        yaml_edit::YamlNode::Scalar(scalar) => Some(scalar.byte_range()),
        yaml_edit::YamlNode::Alias(_) | yaml_edit::YamlNode::TaggedNode(_) => None,
    }
}

/// The sink for the loader's deprecation warnings (Go's
/// `config.SetWarnFunc(cliout.Warnf)`).
pub(crate) fn warn_sink(message: &str) {
    self::fix::warnf(message);
}

/// Implements `symvault config validate [path]`.
///
/// Mirrors Go's `config validate`: load, then run
/// [`symvault_core::config::Config::validate`], reporting every violation at
/// once. With `--fix` and an interactive stdin the interactive repair flow
/// (see [`fix`]) runs instead of reporting the failure, exactly as Go's
/// `configValidateCmd` does; a non-terminal stdin validates as usual.
pub(crate) fn format_go_path_error(op: &str, path: &Path, err: &io::Error) -> String {
    let err_msg = match err.raw_os_error() {
        Some(2) => "no such file or directory",
        Some(13) => "permission denied",
        Some(21) => "is a directory",
        _ => {
            if err.kind() == io::ErrorKind::NotFound {
                "no such file or directory"
            } else if err.kind() == io::ErrorKind::PermissionDenied {
                "permission denied"
            } else {
                "input/output error"
            }
        }
    };
    let op = if err.kind() == io::ErrorKind::IsADirectory {
        "read"
    } else {
        op
    };
    format!("{op} {}: {err_msg}", path.display())
}

pub fn validate(path: &Path, fix: bool, output: &str, quiet: bool) -> Result<(), String> {
    let json = output == "json";
    // The header below prints the RAW argument, exactly like Go's
    // `cannot load config from %s` (cmd/admin/config.go), while config.Load
    // rejects traversal before os.ReadFile(filepath.Clean(path)).
    let path_display = path.display().to_string();

    let first = self::fix::load(path);
    let loaded = if fix && std::io::stdin().is_terminal() {
        self::fix::fix(path, first, quiet)?
    } else {
        match first {
            Ok(loaded) => loaded,
            Err(load_error) => {
                if json {
                    print_json(
                        &serde_json::json!({ "error": load_error, "valid": false }),
                        quiet,
                    )?;
                    return Err(format!("config load failed: {load_error}"));
                }
                return Err(format!(
                    "cannot load config from {path_display}: {load_error}: {load_error}"
                ));
            }
        }
    };

    let errors = self::fix::validate(&loaded);
    if !errors.is_empty() {
        // Go splits the joined error text on '\n', so one validation error
        // that itself spans lines (a policy name containing a newline) is
        // reported as several entries.
        let lines: Vec<&str> = errors.iter().flat_map(|error| error.split('\n')).collect();
        if json {
            print_json(
                &serde_json::json!({ "errors": lines, "valid": false }),
                quiet,
            )?;
        } else if !quiet {
            println!("Configuration is invalid ({path_display}):");
            for line in &lines {
                println!("  ✗ {line}");
            }
        }
        return Err(format!("config validation failed: {}", errors.join("\n")));
    }

    if json {
        print_json(
            &serde_json::json!({ "path": path_display, "valid": true }),
            quiet,
        )?;
    } else if !quiet {
        println!("Configuration is valid ({path_display})");
    }
    Ok(())
}

/// Encodes `value` as one line of JSON, matching Go's `SetEscapeHTML(false)`
/// printer. Suppressed under `--quiet`, matching Go's quiet-aware `PrintJSON`.
fn print_json(value: &serde_json::Value, quiet: bool) -> Result<(), String> {
    if quiet {
        return Ok(());
    }
    let mut rendered = serde_json::to_string(value)
        .map_err(|error| error.to_string())?
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    rendered.push('\n');
    io::stdout()
        .write_all(rendered.as_bytes())
        .map_err(|error| error.to_string())
}

pub fn resolve_path(file: Option<PathBuf>, vault_dir: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = file
        && !path.as_os_str().is_empty()
    {
        return Ok(path);
    }
    // Addendum r9.1 A10: `config get|set|list|validate` honour `--vault`
    // (and `SYMVAULT_VAULT`/`--profile`, resolved by the caller) instead of
    // always reading `$HOME/.symvault/config.yaml`. The selected vault's own
    // `config.yaml` is the file the per-vault secrets belong to.
    if let Some(vault) = vault_dir {
        return Ok(crate::agent_list_commands::clean_path(
            &vault.join("config.yaml"),
        ));
    }
    let home = env::var_os("HOME");
    let home = home
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "cannot determine config file path".to_owned())?;
    // Go builds this via filepath.Join(home, subdir, "config.yaml"), whose
    // Clean collapses structural quirks such as a doubled slash in $HOME;
    // a raw PathBuf join keeps them. Reuse the repo's filepath.Clean mirror
    // (agent_list_commands::clean_path) instead of a second implementation.
    Ok(crate::agent_list_commands::clean_path(
        &PathBuf::from(home).join(".symvault").join("config.yaml"),
    ))
}

/// The canonical Go-style form of a config document: yaml.v3's two-space
/// indentation with merged `<<` keys.
///
/// `config set` and the §5.9.2 G3 rewrite must produce the same bytes for the
/// same document, so both go through this one function.
pub(crate) fn canonical_config_text(source: &str) -> String {
    symvault_core::config_typed::tag_merge_keys(&reindent_two_spaces(source))
}

#[cfg(test)]
mod tests {
    use super::atomic_write;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn atomic_write_keeps_preexisting_tempfile_on_create_collision() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("symvault-config-atomic-{unique}"));
        fs::create_dir_all(&root).expect("create test directory");
        let target = root.join("config.yaml");
        let temporary = root.join(format!(".config.yaml.tmp-{}", std::process::id()));
        fs::write(&temporary, b"owned by another writer").expect("create collision tempfile");

        let result = atomic_write(&target, b"new content");

        assert!(result.is_err());
        assert!(!target.exists());
        assert_eq!(
            fs::read(&temporary).expect("read collision tempfile"),
            b"owned by another writer"
        );
        let _ = fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod int_scalar_tests {
    use super::set;
    use std::{fs, path::PathBuf};

    fn stored(tag: &str, value: &str) -> String {
        stored_at(tag, "mcp.port", "mcp:\n  port: 1\n", value)
    }

    fn stored_at(tag: &str, key: &str, initial: &str, value: &str) -> String {
        let root: PathBuf =
            std::env::temp_dir().join(format!("symvault-config-int-{}-{tag}", std::process::id()));
        fs::create_dir_all(&root).expect("create test directory");
        let path = root.join("config.yaml");
        fs::write(&path, initial).expect("write config");
        set(&path, key, value, true).unwrap_or_else(|_| panic!("set {value}"));
        let text = fs::read_to_string(&path).expect("read config");
        let _ = fs::remove_dir_all(root);
        text
    }

    /// ADR 0034 item 4: yaml.v3 resolves these plain scalars to ints and
    /// writes the decimal value; the Go-recorded `config-set-int-*` cases in
    /// `output-modes.json` pin the same bytes against the oracle.
    #[test]
    fn plain_octal_binary_and_underscore_ints_are_written_as_decimals() {
        for (tag, input, written) in [
            ("oct8", "010", "8"),
            ("oct15", "017", "15"),
            ("bin3", "0b11", "3"),
            ("bin5", "0b101", "5"),
            ("sep", "1_000", "1000"),
        ] {
            assert_eq!(
                stored(tag, input),
                format!("mcp:\n  port: {written}\n"),
                "{input}"
            );
        }
    }

    /// Negative control: a quoted form is a string for yaml.v3 and stays quoted.
    #[test]
    fn quoted_forms_stay_strings() {
        assert_eq!(
            stored_at("quoted", "vaultDir", "vaultDir: x\n", "\"010\""),
            "vaultDir: \"010\"\n"
        );
    }
}

#[cfg(test)]
mod hk4_tests {
    use super::{
        ConfigFailure, canonical_main_vault_with, canonicalized_path, off_gate_decision,
        reindent_two_spaces, set_inner, set_inner_with_strict,
    };
    use crate::value_gate::FileSubjectApproval;
    use std::{fs, sync::Arc, time::Duration};
    use symvault_core::{
        config::ValueApproval,
        gate::{
            ApprovalAvailability, ApprovalDecision, ApprovalMethod, ApprovedGateState,
            EffectiveGate, GateApprover, GateMacKey, GatePlatform, GateState, MemoryApprovalState,
            PromptText, SealCheck, ValueGate, ValueGateState, vault_id,
        },
        session::{Keyring, MemoryKeyring, gate_key_item, load_or_create_gate_key},
    };

    struct GrantApprover;
    impl GateApprover for GrantApprover {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }
        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            ApprovalDecision::Granted(ApprovalMethod::TouchId)
        }
    }

    fn approving(vault: &std::path::Path) -> FileSubjectApproval {
        FileSubjectApproval::with_gate(ValueGate::new(
            EffectiveGate::resolve(
                Some(ValueApproval::Required),
                None,
                GatePlatform::MacOs,
                SealCheck::Verified,
            ),
            Arc::new(GrantApprover),
            Arc::new(crate::value_gate::AuditSink::new(vault)),
            Arc::new(MemoryApprovalState::new()),
        ))
    }

    #[test]
    fn four_space_documents_become_two_space() {
        let input = "agents:\n    cli:\n        allowedPaths:\n            - '*'\n        canWrite: true\nvault:\n    authMethod: passphrase\n";
        assert_eq!(
            reindent_two_spaces(input),
            "agents:\n  cli:\n    allowedPaths:\n      - '*'\n    canWrite: true\nvault:\n  authMethod: passphrase\n"
        );
    }

    #[test]
    fn two_space_documents_are_unchanged() {
        let input = "a:\n  b:\n    - x\n    - y: 1\n      z: 2\n  c: |\n    text\n    more\nd: 1\n";
        assert_eq!(reindent_two_spaces(input), input);
    }

    #[test]
    fn compact_sequences_and_dash_maps_are_indented() {
        assert_eq!(
            reindent_two_spaces("a:\n- x\n- y\nb: 1\n"),
            "a:\n  - x\n  - y\nb: 1\n"
        );
        assert_eq!(
            reindent_two_spaces("a:\n        - k: 1\n          m: 2\nb: 1\n"),
            "a:\n  - k: 1\n    m: 2\nb: 1\n"
        );
        assert_eq!(
            reindent_two_spaces("a:\n    # note\n    b: 1\n"),
            "a:\n  # note\n  b: 1\n"
        );
    }

    fn approved_mac(state: &GateState, key: &GateMacKey) -> String {
        // A fixture needs a MAC without an OS sheet; the cutover constructor
        // is the trusted seam for exactly this purpose.
        ApprovedGateState::for_cutover(
            state.clone(),
            key,
            symvault_core::gate::issue_cutover_capability(),
        )
        .seal()
        .to_owned()
    }

    fn vault_with_config() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("temp vault");
        let config = dir.path().join("config.yaml");
        fs::write(&config, "security:\n  value_approval: required\n").expect("config");
        (dir, config)
    }

    #[test]
    fn a_gated_downgrade_writes_a_counter_and_a_verifiable_mac() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        set_inner(
            &config,
            "security.value_approval",
            "off",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .unwrap_or_else(|error| panic!("gated downgrade: {error:?}"));
        let text = fs::read_to_string(&config).expect("rewritten config");
        assert!(text.contains("counter: 1"), "{text}");
        assert!(text.contains("mac: \""), "{text}");

        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let security = loaded.security.as_ref().expect("security");
        let gate = security.gate.as_ref().expect("security.gate");
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        let state = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: None,
            counter: 1,
        };
        assert!(state.verify(&key, gate.mac.as_deref().expect("mac"), 1));
        assert_eq!(
            keyring
                .get(&symvault_core::session::gate_counter_item(&canonical))
                .expect("counter item"),
            1_u64.to_be_bytes()
        );
    }

    #[test]
    #[cfg_attr(
        not(target_os = "macos"),
        ignore = "macOS seal semantics: Linux honours an unsealed off (D7)"
    )]
    fn tightening_a_sealed_off_drops_the_stale_seal_and_advances_the_counter() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &3_u64.to_be_bytes(),
            )
            .expect("counter item");
        let sealed = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: None,
            counter: 3,
        };
        let original = format!(
            "security:\n  value_approval: off\n  gate:\n    counter: 3\n    mac: \"{}\"\n",
            approved_mac(&sealed, &key)
        );
        fs::write(&config, &original).expect("sealed off config");

        set_inner(
            &config,
            "security.value_approval",
            "required",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("tightening is an un-gated write");

        let tightened = fs::read_to_string(&config).expect("tightened config");
        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let gate = loaded
            .security
            .as_ref()
            .and_then(|security| security.gate.as_ref())
            .expect("the counter is still written");
        assert_eq!(gate.counter, 4, "{tightened}");
        assert!(
            gate.mac.is_none(),
            "the stale MAC must be dropped: {tightened}"
        );
        assert_eq!(
            keyring
                .get(&symvault_core::session::gate_counter_item(&canonical))
                .expect("counter item"),
            4_u64.to_be_bytes()
        );

        // The attacker restores the old bytes. The authoritative counter has
        // moved on, so the old `off` seal cannot verify any more (C1).
        fs::write(&config, &original).expect("hand edit");
        let restored = loaded_for_verdict(&config);
        let verdict = crate::value_gate::gate_seal_verdict_with(
            dir.path(),
            Some(&restored),
            Some(&keyring),
            false,
        );
        assert_eq!(verdict, symvault_core::gate::SealCheck::Failed);
        let effective = symvault_core::gate::EffectiveGate::resolve(
            restored
                .security
                .as_ref()
                .and_then(|security| security.value_approval()),
            None,
            symvault_core::gate::GatePlatform::MacOs,
            verdict,
        );
        assert_eq!(effective.state(), ValueGateState::Required);
    }

    fn loaded_for_verdict(config: &std::path::Path) -> symvault_core::config::Config {
        symvault_core::config::Config::load(config).expect("parse restored config")
    }

    #[test]
    fn any_fallback_change_also_advances_the_counter_and_drops_the_mac() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &3_u64.to_be_bytes(),
            )
            .expect("counter item");
        let sealed = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: Some(symvault_core::config::ApprovalFallback::DevicePassword),
            counter: 3,
        };
        fs::write(
            &config,
            format!(
                "security:\n  value_approval: off\n  approval_fallback: device_password\n  gate:\n    counter: 3\n    mac: \"{}\"\n",
                approved_mac(&sealed, &key)
            ),
        )
        .expect("sealed config");

        set_inner(
            &config,
            "security.approval_fallback",
            "none",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("fallback change");

        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let gate = loaded
            .security
            .as_ref()
            .and_then(|s| s.gate.as_ref())
            .expect("gate");
        assert_eq!(gate.counter, 4);
        assert!(gate.mac.is_none());
        assert_eq!(
            keyring
                .get(&symvault_core::session::gate_counter_item(&canonical))
                .expect("counter item"),
            4_u64.to_be_bytes()
        );
    }

    #[test]
    fn a_lost_keyring_counter_starts_after_the_config_counter() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        fs::write(
            &config,
            "security:\n  value_approval: required\n  gate:\n    counter: 7\n",
        )
        .expect("config with an advanced counter");
        // The keyring item was lost; its counter must not be treated as zero
        // and then reused for an older seal (C1).
        set_inner(
            &config,
            "security.value_approval",
            "off",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("gated downgrade");
        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let gate = loaded
            .security
            .as_ref()
            .and_then(|s| s.gate.as_ref())
            .expect("gate");
        assert_eq!(gate.counter, 8);
        assert_eq!(
            keyring
                .get(&symvault_core::session::gate_counter_item(
                    &crate::oauth_approval::canonical_vault_string(dir.path())
                ))
                .expect("counter item"),
            8_u64.to_be_bytes()
        );
    }

    #[test]
    fn a_crash_between_counter_and_config_writes_is_recoverable_and_fails_closed() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let original = fs::read_to_string(&config).expect("config");

        super::GATE_FAULT_AFTER_COUNTER.with(|flag| flag.set(true));
        let interrupted = set_inner(
            &config,
            "security.value_approval",
            "off",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect_err("injected crash");
        assert!(format!("{interrupted:?}").contains("injected fault"));
        assert_eq!(fs::read_to_string(&config).expect("config"), original);
        assert_eq!(
            keyring
                .get(&symvault_core::session::gate_counter_item(&canonical))
                .expect("counter was written first"),
            1_u64.to_be_bytes()
        );

        // The next command re-seals at the next counter instead of treating
        // the already-`required` file as a no-op.
        set_inner(
            &config,
            "security.value_approval",
            "off",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("retry after the crash");
        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let security = loaded.security.as_ref().expect("security");
        let gate = security.gate.as_ref().expect("gate");
        assert_eq!(gate.counter, 2);
        let key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        let state = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: security.approval_fallback(),
            counter: 2,
        };
        assert!(state.verify(&key, gate.mac.as_deref().expect("mac"), 2));
    }

    #[test]
    fn concurrent_gate_writes_serialize_under_the_vault_lock() {
        use std::sync::mpsc;

        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        // Hold the vault lock until both writers have entered `set_inner`.
        let holder = symvault_store::VaultWriteLock::acquire(dir.path()).expect("outer lock");
        let shared_dir = &dir;
        let shared_keyring = &keyring;
        std::thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();
            for (key, value) in [
                ("security.value_approval", "off"),
                ("security.approval_fallback", "device_password"),
            ] {
                let config = config.clone();
                let sender = sender.clone();
                scope.spawn(move || {
                    sender.send(()).expect("started");
                    set_inner(
                        &config,
                        key,
                        value,
                        true,
                        &approving(shared_dir.path()),
                        Some(shared_keyring as &dyn symvault_core::session::Keyring),
                    )
                });
            }
            drop(sender);
            receiver.recv().expect("first writer entered");
            receiver.recv().expect("second writer entered");
            std::thread::sleep(Duration::from_millis(150));
            drop(holder);
        });

        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let gate = loaded
            .security
            .as_ref()
            .and_then(|security| security.gate.as_ref())
            .expect("gate");
        assert_eq!(
            gate.counter, 2,
            "both writers must read different counters under the lock"
        );
        assert_eq!(
            keyring
                .get(&symvault_core::session::gate_counter_item(&canonical))
                .expect("counter item"),
            2_u64.to_be_bytes()
        );
    }

    #[test]
    fn an_unverified_planted_off_cannot_be_laundered_by_an_unrelated_approval() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let _key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &3_u64.to_be_bytes(),
            )
            .expect("counter item");
        // The file says `off`, but there is no seal. The CLI would show
        // `required`. Approving an unrelated fallback change must not bless
        // the planted `off` by sealing it (I4).
        let planted = "security:\n  value_approval: off\n  approval_fallback: none\n";
        fs::write(&config, planted).expect("planted config");
        let error = set_inner(
            &config,
            "security.approval_fallback",
            "device_password",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect_err("laundering must be refused");
        assert!(
            format!("{error:?}").contains("unauthenticated state"),
            "{error:?}"
        );
        assert_eq!(fs::read_to_string(&config).expect("config"), planted);
    }

    #[test]
    fn a_verified_off_can_be_changed_by_an_approved_fallback_transition() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &3_u64.to_be_bytes(),
            )
            .expect("counter item");
        let sealed = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: Some(symvault_core::config::ApprovalFallback::None),
            counter: 3,
        };
        fs::write(
            &config,
            format!(
                "security:\n  value_approval: off\n  approval_fallback: none\n  gate:\n    counter: 3\n    mac: \"{}\"\n",
                approved_mac(&sealed, &key)
            ),
        )
        .expect("verified off config");

        set_inner(
            &config,
            "security.approval_fallback",
            "device_password",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("approved fallback transition");

        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let security = loaded.security.as_ref().expect("security");
        let gate = security.gate.as_ref().expect("gate");
        assert_eq!(gate.counter, 4);
        let new_state = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: security.approval_fallback(),
            counter: 4,
        };
        assert!(new_state.verify(&key, gate.mac.as_deref().expect("mac"), 4));
    }

    #[test]
    fn a_plain_set_writes_no_gate_state_and_a_direct_gate_edit_is_refused() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        set_inner(
            &config,
            "vault.format_version",
            "2",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("ordinary set");
        let text = fs::read_to_string(&config).expect("config");
        assert!(!text.contains("gate:"), "{text}");

        let error = set_inner(
            &config,
            "security.gate.mac",
            "00",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect_err("direct gate edit");
        assert!(
            format!("{error:?}").contains("security.gate is written only by a gated config set"),
            "{error:?}"
        );
    }

    /// A keyring whose writes fail, to prove that a tightening persists the
    /// config even when the best-effort counter mirror cannot be written.
    struct WriteFailingKeyring(MemoryKeyring);
    impl Keyring for WriteFailingKeyring {
        fn get(&self, key: &str) -> Result<Vec<u8>, symvault_core::session::SessionError> {
            self.0.get(key)
        }
        fn set(&self, _: &str, _: &[u8]) -> Result<(), symvault_core::session::SessionError> {
            Err(symvault_core::session::SessionError::Keyring(
                "injected keyring write failure".to_owned(),
            ))
        }
        fn delete(&self, key: &str) -> Result<(), symvault_core::session::SessionError> {
            self.0.delete(key)
        }
    }

    #[test]
    fn an_unsealed_off_never_blocks_an_unrelated_or_tightening_set() {
        let (dir, config) = vault_with_config();
        fs::write(
            &config,
            "# a hand-edited unauthenticated off\ncustom:\n  hint: keep me\nsecurity:\n  value_approval: off\n",
        )
        .expect("unsealed config");

        set_inner(
            &config,
            "vault.format_version",
            "2",
            true,
            &approving(dir.path()),
            None,
        )
        .expect("an unrelated set must succeed on an unsealed off");
        set_inner(
            &config,
            "security.value_approval",
            "required",
            true,
            &approving(dir.path()),
            None,
        )
        .expect("tightening must succeed on an unsealed off without a keyring");

        let text = fs::read_to_string(&config).expect("config");
        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        assert_eq!(
            loaded.security.as_ref().and_then(|s| s.value_approval()),
            Some(ValueApproval::Required)
        );
        assert!(
            loaded
                .security
                .as_ref()
                .and_then(|s| s.gate())
                .is_some_and(|gate| gate.mac.is_none()),
            "the stale seal must stay absent: {text}"
        );
        assert_eq!(
            loaded
                .security
                .as_ref()
                .and_then(|s| s.gate())
                .expect("counter")
                .counter,
            1,
            "the tightening must still bump the counter: {text}"
        );
    }

    #[test]
    fn tightening_a_sealed_off_succeeds_without_a_keyring() {
        let (dir, config) = vault_with_config();
        let keyring = MemoryKeyring::new();
        let canonical = crate::oauth_approval::canonical_vault_string(dir.path());
        let key = load_or_create_gate_key(&keyring, &gate_key_item(&canonical)).expect("key");
        keyring
            .set(
                &symvault_core::session::gate_counter_item(&canonical),
                &5_u64.to_be_bytes(),
            )
            .expect("counter");
        let state = GateState {
            vault_id: vault_id(dir.path()),
            value_approval: Some(ValueApproval::Off),
            approval_fallback: None,
            counter: 5,
        };
        fs::write(
            &config,
            format!(
                "security:\n  value_approval: off\n  gate:\n    counter: 5\n    mac: \"{}\"\n",
                approved_mac(&state, &key)
            ),
        )
        .expect("sealed config");

        set_inner(
            &config,
            "security.value_approval",
            "required",
            true,
            &approving(dir.path()),
            None,
        )
        .expect("a pure tightening must not need the gate keyring");

        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let gate = loaded
            .security
            .and_then(|s| s.gate().cloned())
            .expect("counter is still written");
        assert_eq!(gate.counter, 6);
        assert!(gate.mac.is_none(), "a stale seal must be dropped");
    }

    #[test]
    fn a_failed_keyring_counter_write_does_not_lose_a_tightening() {
        let (dir, config) = vault_with_config();
        let keyring = WriteFailingKeyring(MemoryKeyring::new());
        fs::write(
            &config,
            "security:\n  value_approval: off\n  gate:\n    counter: 9\n",
        )
        .expect("unsealed config");

        set_inner(
            &config,
            "security.value_approval",
            "required",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("the config write must survive a best-effort keyring failure");

        let loaded = symvault_core::config::Config::load(&config).expect("parse");
        let gate = loaded
            .security
            .and_then(|s| s.gate().cloned())
            .expect("counter");
        assert_eq!(gate.counter, 10);
        assert!(gate.mac.is_none());
    }

    #[test]
    fn value_approval_off_is_refused_on_a_main_vault() {
        let (dir, config) = vault_with_config();
        symvault_hk::write_state(
            dir.path(),
            &symvault_hk::StateRecord {
                state: symvault_hk::MigrationState::Complete,
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("main state record");
        let before = fs::read(&config).expect("config before");
        let error = set_inner(
            &config,
            "security.value_approval",
            "off",
            true,
            &approving(dir.path()),
            None,
        )
        .expect_err("a main vault must not become unattended");
        assert!(matches!(error, ConfigFailure::Plain(_)));
        assert!(format!("{error:?}").contains("only on an agent vault"));
        assert_eq!(fs::read(&config).expect("config after"), before);
    }

    #[test]
    fn value_approval_off_is_allowed_on_an_agent_vault() {
        let (dir, config) = vault_with_config();
        symvault_hk::write_state(
            dir.path(),
            &symvault_hk::StateRecord {
                vault_kind: symvault_hk::VaultKind::Agent,
                state: symvault_hk::MigrationState::Complete,
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("agent state record");
        let keyring = MemoryKeyring::new();
        set_inner(
            &config,
            "security.value_approval",
            "off",
            true,
            &approving(dir.path()),
            Some(&keyring),
        )
        .expect("an agent vault may be unattended");
        let text = fs::read_to_string(&config).expect("rewritten config");
        assert!(
            text.contains("value_approval: \"off\"") || text.contains("value_approval: off"),
            "{text}"
        );
        assert!(text.contains("mac: \""), "{text}");
    }

    /// A prompt before the refusal would be a disclosure surface. This seam
    /// panics if `set_inner` reaches the gate after a strict-mode refusal.
    struct NoPromptApproval;

    impl crate::value_gate::ValueApproval for NoPromptApproval {
        fn authorize(
            &self,
            _: &crate::value_gate::ApprovalRequest,
        ) -> Result<symvault_core::gate::ApprovedCall, symvault_core::gate::GateError> {
            panic!("the off-gate refusal must precede any approval prompt");
        }

        fn released(
            &self,
            _: &symvault_core::gate::ApprovedCall,
        ) -> Result<(), symvault_core::gate::GateError> {
            panic!("the off-gate refusal must precede any audit release");
        }
    }

    #[test]
    fn off_spellings_are_parsed_like_the_consumer() {
        let (dir, config) = vault_with_config();
        symvault_hk::write_state(
            dir.path(),
            &symvault_hk::StateRecord {
                state: symvault_hk::MigrationState::Complete,
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("main state record");
        let before = fs::read(&config).expect("config before");
        for spelling in [" off", "off ", "OFF", "Off\t", "  OfF  "] {
            let error = set_inner(
                &config,
                "security.value_approval",
                spelling,
                true,
                &approving(dir.path()),
                None,
            )
            .expect_err("every spelling of off must be refused on a main vault");
            assert!(matches!(error, ConfigFailure::Plain(_)), "{spelling}");
            assert_eq!(fs::read(&config).expect("config after"), before);
        }
    }

    /// A sealed state record plus the keyring holding its `K_gate` (issue
    /// #1637): the strict `off` decision trusts only an authenticated record.
    fn sealed_state(dir: &std::path::Path, kind: symvault_hk::VaultKind) -> MemoryKeyring {
        let keyring = MemoryKeyring::new();
        let item = gate_key_item(&crate::oauth_approval::canonical_vault_string(dir));
        let key = load_or_create_gate_key(&keyring, &item).expect("K_gate");
        let mut record = symvault_hk::StateRecord {
            vault_kind: kind,
            state: symvault_hk::MigrationState::Complete,
            ..symvault_hk::StateRecord::default()
        };
        symvault_hk::write_state_sealed(dir, &mut record, &key).expect("sealed state record");
        keyring
    }

    #[test]
    fn strict_mode_requires_an_authenticated_agent_record_before_any_prompt() {
        let (dir, config) = vault_with_config();
        let before = fs::read(&config).expect("config before");
        // No record: fail closed even on a non-main path.
        let error = set_inner_with_strict(
            &config,
            "security.value_approval",
            "off",
            true,
            &NoPromptApproval,
            None,
            true,
        )
        .expect_err("a missing agent record must refuse");
        assert!(
            matches!(error, ConfigFailure::AgentVaultRequired(_)),
            "{error:?}"
        );
        assert_eq!(fs::read(&config).expect("config after"), before);

        // An unreadable (not valid UTF-8) record is also "not an agent".
        fs::write(dir.path().join(".hk-migration.json"), b"\xff\xfe").expect("corrupt record");
        let error = set_inner_with_strict(
            &config,
            "security.value_approval",
            " off ",
            true,
            &NoPromptApproval,
            None,
            true,
        )
        .expect_err("an unreadable agent record must refuse");
        assert!(matches!(error, ConfigFailure::AgentVaultRequired(_)));

        // A sealed main-kind record is not an agent record either.
        let main_keyring = sealed_state(dir.path(), symvault_hk::VaultKind::Main);
        let error = set_inner_with_strict(
            &config,
            "security.value_approval",
            "OFF",
            true,
            &NoPromptApproval,
            Some(&main_keyring),
            true,
        )
        .expect_err("a main record must refuse in strict mode");
        assert!(matches!(error, ConfigFailure::AgentVaultRequired(_)));
        assert_eq!(fs::read(&config).expect("config after"), before);

        // With a sealed agent record and its `K_gate`, strict mode allows the
        // downgrade.
        let agent_keyring = sealed_state(dir.path(), symvault_hk::VaultKind::Agent);
        assert!(
            off_gate_decision(
                dir.path(),
                "security.value_approval",
                " off ",
                true,
                Some(&agent_keyring)
            )
            .is_ok()
        );
        assert!(
            off_gate_decision(dir.path(), "other.key", "off", true, Some(&agent_keyring)).is_ok()
        );
        assert!(
            off_gate_decision(
                dir.path(),
                "security.value_approval",
                "required",
                true,
                Some(&agent_keyring)
            )
            .is_ok()
        );
    }

    /// Issue #1637: the MAC, not the file contents, decides. A record whose
    /// `vault_kind` was flipped by hand (tag unchanged) or that predates the MAC
    /// is "no valid record", so release macOS refuses `off` on it.
    #[test]
    fn a_flipped_or_unsealed_vault_kind_cannot_allow_the_off_gate() {
        let (dir, config) = vault_with_config();
        let before = fs::read(&config).expect("config before");
        let keyring = sealed_state(dir.path(), symvault_hk::VaultKind::Agent);
        assert!(
            off_gate_decision(
                dir.path(),
                "security.value_approval",
                "off",
                true,
                Some(&keyring)
            )
            .is_ok(),
            "the untouched sealed agent record allows off"
        );

        // Flip vault_kind to main, keeping the agent record's MAC.
        let path = dir.path().join(".hk-migration.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("record")).expect("json");
        assert_eq!(value["vault_kind"], "agent");
        value["vault_kind"] = serde_json::json!("main");
        fs::write(&path, serde_json::to_vec(&value).expect("json")).expect("tamper");

        let error = set_inner_with_strict(
            &config,
            "security.value_approval",
            "off",
            true,
            &NoPromptApproval,
            Some(&keyring),
            true,
        )
        .expect_err("a flipped vault_kind must not allow off");
        assert!(matches!(error, ConfigFailure::AgentVaultRequired(_)));
        assert!(
            format!("{error:?}").contains("no authenticated agent HK state record"),
            "{error:?}"
        );
        assert_eq!(fs::read(&config).expect("config after"), before);

        // A legacy agent record written without a MAC is equally no record.
        let mut legacy = symvault_hk::StateRecord {
            vault_kind: symvault_hk::VaultKind::Agent,
            state: symvault_hk::MigrationState::Complete,
            ..symvault_hk::StateRecord::default()
        };
        legacy.mac = None;
        symvault_hk::write_state(dir.path(), &legacy).expect("legacy record");
        let error = set_inner_with_strict(
            &config,
            "security.value_approval",
            "off",
            true,
            &NoPromptApproval,
            Some(&keyring),
            true,
        )
        .expect_err("an unsealed legacy record must refuse");
        assert!(matches!(error, ConfigFailure::AgentVaultRequired(_)));
        assert_eq!(fs::read(&config).expect("config after"), before);

        // A process without `K_gate` cannot authenticate the record either.
        let error = set_inner_with_strict(
            &config,
            "security.value_approval",
            "off",
            true,
            &NoPromptApproval,
            None,
            true,
        )
        .expect_err("a process without K_gate must refuse");
        assert!(matches!(error, ConfigFailure::AgentVaultRequired(_)));
    }

    #[test]
    fn canonical_main_detection_follows_symlinks_and_missing_targets() {
        let home = tempfile::tempdir().unwrap();
        let main = home.path().join(".symvault");
        fs::create_dir(&main).unwrap();
        let agent = home.path().join(".symvault-agent");
        fs::create_dir(&agent).unwrap();
        assert!(canonical_main_vault_with(home.path(), &main));
        assert!(!canonical_main_vault_with(home.path(), &agent));

        // A symlink to the main vault, and a relative path through `..`, are
        // the canonical path. The fresh target does not need to exist.
        let link = home.path().join("link-to-main");
        std::os::unix::fs::symlink(&main, &link).unwrap();
        assert!(canonical_main_vault_with(home.path(), &link));
        let fresh_link = home.path().join("fresh-link");
        std::os::unix::fs::symlink(&main, &fresh_link).unwrap();
        assert!(canonical_main_vault_with(home.path(), &fresh_link));
        assert!(canonical_main_vault_with(
            home.path(),
            &agent.join("..").join(".symvault")
        ));
        assert_eq!(canonicalized_path(&main), canonicalized_path(&main));

        // Strict mode refuses a symlinked main vault even when the caller
        // spells the path differently.
        let error = off_gate_decision(&link, "security.value_approval", "off", true, None)
            .expect_err("symlinked main must be refused");
        assert!(matches!(error, ConfigFailure::AgentVaultRequired(_)));
    }
}
