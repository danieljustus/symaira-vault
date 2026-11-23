//! CLI backup/restore orchestration.
//!
//! `backup` is a port of Go's `admin.CreateBackup` (`cmd/admin/backup.go`),
//! including its observable side effects: the archive is created in place
//! (`O_CREATE|O_WRONLY|O_TRUNC`, 0600 only for a new file), missing parent
//! directories are made with mode 0700, and a walk or read failure leaves the
//! members written so far in the archive. `restore` goes through the shared
//! `symvault_sync::archive::restore`, which already follows `RestoreBackup`.
use std::{fs, path::Path};
use symvault_sync::archive;

/// `backup`: the Go-faithful writer shared with the pre-mutation data-safety gate.
pub fn backup(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
) -> Result<std::path::PathBuf, String> {
    symvault_sync::backup_writer::backup(root, destination, exclude_git)
}

pub fn restore(root: &Path, source: &Path) -> Result<(), String> {
    fs::metadata(source).map_err(|error| {
        format!(
            "archive not found: stat {}: {}",
            source.display(),
            archive::go_reason(&error)
        )
    })?;
    archive::restore(source, root, true).map_err(|error| format!("restore failed: {error}"))?;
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
    Ok(())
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
