//! Decision A: one recovery-first preflight in front of every vault-touching
//! FFI export. The backend selection lives in `symvault_hk::product_preflight`;
//! on Linux and in frozen debug fixtures it is a defined no-op, so the Go
//! differential fixtures stay byte-identical.

use std::path::Path;

pub(crate) fn check(vault_dir: &str, operation: &str) -> Result<(), String> {
    // I-3: `init_vault` creates the vault, so there is no HK state to decide
    // against. The exemption is limited to a target with no state record; an
    // existing vault goes through the normal decision table.
    if operation == "init_vault" && !Path::new(vault_dir).join(symvault_hk::STATE_FILE).exists() {
        return Ok(());
    }
    symvault_hk::product_preflight(Path::new(vault_dir), &format!("ffi:{operation}"))
        .map(|_| ())
        .map_err(|error| error.reason().to_owned())
}
