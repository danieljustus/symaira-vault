//! CLI backup/restore orchestration.
//!
//! `backup` is a port of Go's `admin.CreateBackup` (`cmd/admin/backup.go`),
//! including its observable side effects: the archive is created in place
//! (`O_CREATE|O_WRONLY|O_TRUNC`, 0600 only for a new file), missing parent
//! directories are made with mode 0700, and a walk or read failure leaves the
//! members written so far in the archive. `restore` goes through the shared
//! `symvault_sync::archive::restore`, which already follows `RestoreBackup`.
//!
//! Slice S17 adds the two opt-in member classes of design §5.9.1 and the rule
//! that a restore never writes them without being asked:
//!
//! * the default archive is the vault's own encrypted content; `config.yaml` is
//!   added only by `--include-config`, the agent token stores only by
//!   `--include-agent-tokens`, and `--include-secrets` adds both plus a
//!   `config.yaml` whose secret-bearing values are still plaintext (which
//!   `--include-config` alone refuses with `config_has_secrets`);
//! * every included class prints a warning on stderr that names keys and files,
//!   never a value;
//! * `restore` writes an archived `config.yaml` only with `--with-config` and an
//!   archived token store only with `--with-agent-tokens`, so a local document
//!   is never silently replaced.
use std::{fs, path::Path};

use symvault_sync::archive;
use symvault_sync::backup_writer::{
    self, CLASS_AGENT_TOKENS, CLASS_CONFIG, BackupArchive, BackupMembers,
};
use symvault_sync::gitpolicy;

/// The opt-in switches of `backup` (design §5.9.1; slice S17).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackupOptions {
    /// `--include-config`: add the vault's `config.yaml`.
    pub include_config: bool,
    /// `--include-agent-tokens`: add `mcp-token*`, `mcp-tokens.json`,
    /// `mcp-tokens/**`.
    pub include_agent_tokens: bool,
    /// `--include-secrets`: implies both and additionally admits a config whose
    /// secret-bearing values are plaintext (design §5.9.1).
    pub include_secrets: bool,
}

impl BackupOptions {
    /// The member rule these switches select.
    #[must_use]
    pub const fn members(self) -> BackupMembers {
        BackupMembers::default_allow_list()
            .with_config(self.include_config || self.include_secrets)
            .with_agent_tokens(self.include_agent_tokens || self.include_secrets)
    }

    /// Whether any switch beyond the default is set.
    #[must_use]
    pub const fn any(self) -> bool {
        self.include_config || self.include_agent_tokens || self.include_secrets
    }
}

/// One archive and the class facts the command reports.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BackupReport {
    /// The archive, its manifest and its members.
    pub archive: BackupArchive,
    /// The plaintext secret-bearing `config.yaml` keys the archive carries.
    /// Empty unless `--include-secrets` admitted them. Key paths only.
    pub config_secret_keys: Vec<String>,
}

impl BackupReport {
    /// The stderr lines for the classes this archive carries.
    ///
    /// Every line names keys or files, never a value, a length or a digest.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.archive.classes.contains(&CLASS_CONFIG) {
            lines.push(
                "Warning: Including config.yaml: it holds configuration that is not encrypted \
                 by the vault. Secret values must be symvault:// references."
                    .to_owned(),
            );
            if !self.config_secret_keys.is_empty() {
                lines.push(format!(
                    "Warning: config.yaml carries plaintext secret values: {}. They are not \
                     encrypted by the vault; store them as symvault:// references \
                     (`symvault config migrate-secrets`) or rotate them.",
                    self.config_secret_keys.join(", ")
                ));
            }
        }
        if self.archive.classes.contains(&CLASS_AGENT_TOKENS) {
            lines.push(format!(
                "Warning: Including agent tokens: {}. They are bearer credentials and are not \
                 encrypted by the vault.",
                self.archive
                    .members_of_class(CLASS_AGENT_TOKENS)
                    .join(", ")
            ));
        }
        lines
    }
}

/// `backup`: the Go-faithful writer shared with the pre-mutation data-safety gate.
pub fn backup(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
) -> Result<std::path::PathBuf, String> {
    symvault_sync::backup_writer::backup(root, destination, exclude_git)
}

/// `backup` with the design's opt-in member classes.
///
/// # Errors
/// `config_has_secrets` when `--include-config` was given for a config that
/// holds plaintext secret-bearing values (or one that cannot be analysed) and
/// `--include-secrets` was not; otherwise the writer's `backup failed: ...`.
pub fn backup_configured(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
    options: BackupOptions,
) -> Result<BackupReport, String> {
    if !options.any() {
        // No switch: the Go writer, byte for byte, and no manifest.
        return Ok(BackupReport {
            archive: BackupArchive {
                path: backup(root, destination, exclude_git)?,
                ..BackupArchive::default()
            },
            config_secret_keys: Vec::new(),
        });
    }
    let members = options.members();
    let config_secret_keys = if members.includes_config() {
        config_secret_keys(root, options)?
    } else {
        Vec::new()
    };
    let archive = backup_writer::backup_with(root, destination, exclude_git, members)
        .map_err(|error| format!("backup failed: {error}"))?;
    Ok(BackupReport {
        archive,
        config_secret_keys,
    })
}

/// The plaintext secret-bearing keys of the config this archive would carry.
///
/// `--include-config` refuses them and points at the migration; `--include-secrets`
/// accepts them and reports them so the warning can name the keys. A document
/// the classifier cannot parse is refused too: it cannot be proven clean.
fn config_secret_keys(root: &Path, options: BackupOptions) -> Result<Vec<String>, String> {
    let Ok(bytes) = fs::read(root.join("config.yaml")) else {
        return Ok(Vec::new());
    };
    let keys = gitpolicy::secret_bearing_config_keys(&bytes);
    if options.include_secrets {
        return Ok(keys.unwrap_or_default());
    }
    match keys {
        Some(keys) if keys.is_empty() => Ok(Vec::new()),
        Some(keys) => Err(format!(
            "config_has_secrets: config.yaml holds plaintext secret values that the vault does \
             not encrypt ({}). Store them as symvault:// references (`symvault config \
             migrate-secrets`), or include them deliberately with --include-secrets.",
            keys.join(", ")
        )),
        None => Err(
            "config_has_secrets: config.yaml cannot be analysed for secret-bearing keys, so it \
             cannot be proven free of plaintext secrets; resolve that first or include it \
             deliberately with --include-secrets."
                .to_owned(),
        ),
    }
}

/// The `restore` switches (design §5.9.1; slice S17).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestoreOptions {
    /// `--with-config`: write an archived `config.yaml` over the local one.
    pub with_config: bool,
    /// `--with-agent-tokens`: write archived `mcp-token*` members.
    pub with_agent_tokens: bool,
}

impl RestoreOptions {
    /// Whether any opt-in write is requested.
    #[must_use]
    pub const fn any(self) -> bool {
        self.with_config || self.with_agent_tokens
    }

    /// The members this restore may write over local state.
    #[must_use]
    pub fn allows(&self, relative: &str) -> bool {
        if gitpolicy::is_config_document(relative) {
            return self.with_config;
        }
        if gitpolicy::is_agent_token_store(relative) {
            return self.with_agent_tokens;
        }
        true
    }
}

/// The stderr lines for the members the restore left alone.
#[must_use]
pub fn restore_warnings(skipped: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    let configs: Vec<&str> = skipped
        .iter()
        .map(String::as_str)
        .filter(|path| gitpolicy::is_config_document(path))
        .collect();
    if !configs.is_empty() {
        lines.push(format!(
            "Warning: the archive carries {}; it was not written (restore it with \
             --with-config).",
            configs.join(", ")
        ));
    }
    let tokens: Vec<&str> = skipped
        .iter()
        .map(String::as_str)
        .filter(|path| gitpolicy::is_agent_token_store(path))
        .collect();
    if !tokens.is_empty() {
        lines.push(format!(
            "Warning: the archive carries agent tokens ({}); they were not written (restore \
             them with --with-agent-tokens).",
            tokens.join(", ")
        ));
    }
    lines
}

/// The Go default: nothing opt-in is written over local state.
///
/// # Errors
/// [`restore_with`]'s errors, unchanged.
pub fn restore(root: &Path, source: &Path) -> Result<(), String> {
    restore_members(root, source, RestoreOptions::default()).map(|_| ())
}

/// `restore` with the design's opt-in write policy.
///
/// Returns the members it left alone. The `config.yaml` rules of §5.9.1 are
/// unchanged: the archive may carry no config, and a target that has none gets
/// a minimal one with no `security` block; an existing target config is kept
/// unless `--with-config` asks for the archived one.
///
/// # Errors
/// The archive's error text, prefixed `restore failed: `.
pub fn restore_with(
    root: &Path,
    source: &Path,
    options: RestoreOptions,
) -> Result<Vec<String>, String> {
    if !options.any() {
        return restore(root, source).map(|()| Vec::new());
    }
    restore_members(root, source, options)
}

fn restore_members(
    root: &Path,
    source: &Path,
    options: RestoreOptions,
) -> Result<Vec<String>, String> {
    fs::metadata(source).map_err(|error| {
        format!(
            "archive not found: stat {}: {}",
            source.display(),
            archive::go_reason(&error)
        )
    })?;
    let outcome = archive::restore_skipping(source, root, true, |relative| !options.allows(relative))
        .map_err(|error| format!("restore failed: {error}"))?;
    // Design §5.9.1: the default archive carries no `config.yaml`, so restore
    // accepts its absence and writes a minimal config with no `security` block
    // — which resolves to `required` on macOS (D2). An existing target config
    // is never overwritten by the minimal one. The identity is checked first so
    // a restore that cannot succeed writes nothing.
    fs::metadata(root.join("identity.age"))
        .map_err(|_| "restore failed: missing required file: identity.age".to_owned())?;
    let config = root.join("config.yaml");
    if fs::metadata(&config).is_err() {
        let minimal = format!(
            "vault_dir: {}\n",
            yaml_single_quoted(&root.to_string_lossy())
        );
        write_private_file(&config, minimal.as_bytes())
            .map_err(|error| format!("restore failed: write config.yaml: {error}"))?;
    }
    fs::metadata(&config)
        .map_err(|_| "restore failed: missing required file: config.yaml".to_owned())?;
    fs::metadata(root.join("entries"))
        .map_err(|_| "restore failed: missing entries directory".to_owned())?;
    Ok(outcome.skipped)
}

/// A YAML single-quoted scalar, which needs no escaping beyond `'` doubling.
pub fn yaml_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Writes `bytes` to `path` with mode 0600 (restore writes a config the vault
/// did not have).
pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
