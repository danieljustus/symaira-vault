//! HK2b round 5: one creation/bootstrap envelope for the CLI and the FFI.
//! Both callers write their own Go-compatible files, but the ordering,
//! rollback and keychain cleanup are defined here exactly once (R4-I2/R4-M3).

use std::path::Path;

use crate::{
    STATE_FILE,
    store::{ItemClass, ItemRef, KeychainBackend},
};

/// Files a fresh init may have written. Go's frozen manifest contains neither
/// `recipients.txt` nor a Rust marker, but a failed retry must not see leftovers.
const FRESH_FILES: &[&str] = &[
    "config.yaml",
    "identity.age",
    STATE_FILE,
    "recipients.txt",
    "manifest.age",
    symvault_store::data_safety::MARKER_FILE,
];

/// Deletes every DP gate item this vault can have written. The migration
/// engine rolls back only its journal-named presence slots; a failure after
/// cutover used to leave `gate-key`/`gate-counter` behind with no state record.
pub fn delete_gate_material<B: KeychainBackend>(backend: &B, vault: &Path) {
    for class in [
        ItemClass::GateKey,
        ItemClass::GateCounter,
        ItemClass::AgentGateKey,
        ItemClass::AgentGateCounter,
    ] {
        let _ = backend.delete(&ItemRef::new(vault, class));
    }
}

/// Removes the fresh vault's files after a failed bootstrap. A fresh target
/// has no legacy material (the caller refused leftover legacy items before
/// creating anything), so no resumable state is preserved here.
pub fn rollback_fresh_vault_files(vault: &Path) {
    for name in FRESH_FILES {
        let _ = std::fs::remove_file(vault.join(name));
    }
    let _ = std::fs::remove_dir(vault.join("entries"));
}

/// Runs `create`, then `bootstrap`; on any bootstrap failure it cleans the DP
/// gate material first and then the fresh files, so a retry sees a genuinely
/// fresh target. `create` failures do not trigger rollback (nothing was
/// written by the bootstrap).
pub fn create_and_bootstrap<T, E>(
    vault: &Path,
    create: impl FnOnce() -> Result<T, E>,
    bootstrap: impl FnOnce(&Path) -> Result<(), E>,
    rollback_keychain: impl FnOnce(&Path),
) -> Result<T, E> {
    let created = create()?;
    if let Err(error) = bootstrap(vault) {
        rollback_keychain(vault);
        rollback_fresh_vault_files(vault);
        return Err(error);
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeKeychain, install_gate_material};

    #[test]
    fn successful_creation_keeps_files_and_gate_material() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let result: Result<u8, String> = create_and_bootstrap(
            dir.path(),
            || {
                std::fs::write(dir.path().join("config.yaml"), b"vault: {}").expect("write");
                Ok(7)
            },
            |path| {
                install_gate_material(&backend, path, &[9; 32], 0).expect("gate material");
                Ok(())
            },
            |path| delete_gate_material(&backend, path),
        );
        assert_eq!(result, Ok(7));
        assert!(dir.path().join("config.yaml").is_file());
        assert!(
            backend
                .read(
                    &ItemRef::new(dir.path(), ItemClass::GateKey),
                    crate::store::KeychainContext::none()
                )
                .is_ok()
        );
    }

    #[test]
    fn failure_after_cutover_deletes_gate_items_and_fresh_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backend = FakeKeychain::new();
        let gate_item = ItemRef::new(dir.path(), ItemClass::GateKey);
        let counter_item = ItemRef::new(dir.path(), ItemClass::GateCounter);
        let result: Result<(), String> = create_and_bootstrap(
            dir.path(),
            || {
                std::fs::write(dir.path().join("config.yaml"), b"vault: {}").expect("write");
                std::fs::write(dir.path().join("identity.age"), b"identity").expect("write");
                Ok(())
            },
            |path| {
                install_gate_material(&backend, path, &[9; 32], 0).expect("gate material");
                Err("bootstrap failed after cutover".to_owned())
            },
            |path| delete_gate_material(&backend, path),
        );
        assert_eq!(result, Err("bootstrap failed after cutover".to_owned()));
        assert!(!dir.path().join("config.yaml").exists());
        assert!(!dir.path().join("identity.age").exists());
        let none = crate::store::KeychainContext::none();
        assert!(backend.read(&gate_item, none).is_err());
        assert!(backend.read(&counter_item, none).is_err());
    }
}
