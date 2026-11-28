//! Decision A: one recovery-first preflight in front of every vault-touching
//! FFI export. The backend selection lives in `symvault_hk::product_preflight`;
//! on Linux and in frozen debug fixtures it is a defined no-op, so the Go
//! differential fixtures stay byte-identical.

use std::path::Path;

pub(crate) fn check(vault_dir: &str, operation: &str) -> Result<(), String> {
    symvault_hk::product_preflight(Path::new(vault_dir), &format!("ffi:{operation}"))
        .map(|_| ())
        .map_err(|error| error.reason().to_owned())
}
