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

/// Classes whose delete failed during a rollback. The files may already be
/// gone, so a leaked gate item must reach the caller instead of `let _`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GateCleanupReport {
    pub failed: Vec<String>,
}

impl GateCleanupReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Deletes every DP gate item this vault can have written. The migration
/// engine rolls back only its journal-named presence slots; a failure after
/// cutover used to leave `gate-key`/`gate-counter` behind with no state record.
#[must_use]
pub fn delete_gate_material<B: KeychainBackend>(backend: &B, vault: &Path) -> GateCleanupReport {
    let mut failed = Vec::new();
    for class in [
        ItemClass::GateKey,
        ItemClass::GateCounter,
        ItemClass::AgentGateKey,
        ItemClass::AgentGateCounter,
    ] {
        let item = ItemRef::new(vault, class);
        if let Err(error) = backend.delete(&item) {
            failed.push(format!("{}: {}", class.name(), error));
        }
    }
    GateCleanupReport { failed }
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
pub fn create_and_bootstrap<T, E: std::fmt::Display>(
    vault: &Path,
    create: impl FnOnce() -> Result<T, E>,
    bootstrap: impl FnOnce(&Path) -> Result<(), E>,
    rollback_keychain: impl FnOnce(&Path) -> Vec<String>,
) -> Result<T, String> {
    let created = create().map_err(|error| error.to_string())?;
    if let Err(error) = bootstrap(vault) {
        let failed = rollback_keychain(vault);
        rollback_fresh_vault_files(vault);
        // R5-M9: a failed DP delete cannot be swallowed. Return the same
        // error class with the failed item names appended.
        let suffix = if failed.is_empty() {
            String::new()
        } else {
            format!("; gate-item cleanup failed: {}", failed.join(", "))
        };
        return Err(format!("{error}{suffix}"));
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
                Ok::<u8, String>(7)
            },
            |path| {
                install_gate_material(&backend, path, &[9; 32], 0).expect("gate material");
                Ok(())
            },
            |path| delete_gate_material(&backend, path).failed,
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
    fn a_failed_gate_delete_is_reported_with_the_bootstrap_error() {
        #[derive(Clone)]
        struct DeleteFails {
            inner: FakeKeychain,
        }
        impl KeychainBackend for DeleteFails {
            fn read(
                &self,
                item: &ItemRef,
                context: crate::store::KeychainContext,
            ) -> crate::HkResult<zeroize::Zeroizing<Vec<u8>>> {
                self.inner.read(item, context)
            }
            fn write(&self, item: &ItemRef, value: &[u8]) -> crate::HkResult<()> {
                self.inner.write(item, value)
            }
            fn delete(&self, _item: &ItemRef) -> crate::HkResult<()> {
                Err(crate::HkError::new(crate::Code::Io))
            }
            fn exists(&self, item: &ItemRef) -> crate::HkResult<bool> {
                self.inner.exists(item)
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let backend = DeleteFails {
            inner: FakeKeychain::new(),
        };
        let result: Result<(), String> = create_and_bootstrap(
            dir.path(),
            || {
                std::fs::write(dir.path().join("config.yaml"), b"vault: {}").expect("write");
                Ok(())
            },
            |_| Err("bootstrap failed after cutover".to_owned()),
            |path| delete_gate_material(&backend, path).failed,
        );
        let message = result.expect_err("bootstrap must fail");
        assert!(
            message.contains("gate-item cleanup failed"),
            "the delete failures were swallowed: {message}"
        );
        assert!(message.contains("gate-key"), "no item was named: {message}");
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
            |path| delete_gate_material(&backend, path).failed,
        );
        assert_eq!(result, Err("bootstrap failed after cutover".to_owned()));
        assert!(!dir.path().join("config.yaml").exists());
        assert!(!dir.path().join("identity.age").exists());
        let none = crate::store::KeychainContext::none();
        assert!(backend.read(&gate_item, none).is_err());
        assert!(backend.read(&counter_item, none).is_err());
    }
}
