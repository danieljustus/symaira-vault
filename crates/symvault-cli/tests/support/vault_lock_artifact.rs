use std::{fs, path::Path};

/// The only lock node the legacy fixture projections may omit. Callers must
/// supply the exact vault-root `.lock` path, never a basename wildcard.
pub fn is_empty_private_lock(path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() != 0 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o7777 != 0o600 {
            return false;
        }
    }
    true
}
