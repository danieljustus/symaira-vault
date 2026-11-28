//! Decision E: HK3's destructive-approval seam backed by the real HK4
//! ValueGate. A grant is per named Keychain item, audited and drift-checked;
//! without a gate the fail-closed default stays in place.

use std::path::Path;
use std::sync::Arc;

use symvault_core::gate::{
    CONFIG_SUBJECT, ConfigChange, GateOperation, GateRequest, ManifestSource, Requester,
    auth_change, hardening_purge,
};

use crate::value_gate::hardening_gate;

/// Manifest source for a statement-only `hardening_purge` approval. The same
/// item name is re-read after the prompt, so a changed name fails closed.
struct PurgeSource {
    item: Vec<u8>,
}

impl ManifestSource for PurgeSource {
    fn ciphertext(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
        Some(self.item.clone())
    }

    fn paths(&mut self) -> Vec<String> {
        Vec::new()
    }
}

fn authorize(
    operation: &str,
    item: &str,
    vault: &Path,
    values: &symvault_hk::ApprovalValues,
) -> bool {
    let (manifest, gate_operation, mut source) = match operation {
        "hardening_purge" => match hardening_purge(item) {
            Ok(manifest) => (
                manifest,
                GateOperation::HardeningPurge,
                Source::Purge(PurgeSource {
                    item: item.as_bytes().to_vec(),
                }),
            ),
            Err(_) => return false,
        },
        "auth_change" => {
            let change = ConfigChange {
                key: values.key.as_str(),
                old: values.old.as_deref(),
                new: values.new.as_deref(),
            };
            match auth_change(&values.config, &change) {
                Ok(manifest) => (
                    manifest,
                    GateOperation::AuthChange,
                    Source::Config(AuthChangeSource {
                        config: values.config.clone(),
                    }),
                ),
                Err(_) => return false,
            }
        }
        _ => return false,
    };
    let gate = hardening_gate(vault);
    if !gate.policy().requires_approval() {
        return false;
    }
    let requester = Requester::HostApplication {
        name: "symvault".to_owned(),
    };
    let request = GateRequest::new(gate_operation, &manifest, &requester, source.as_mut())
        .reason("hardening migration will change authentication material");
    gate.require(request).is_ok()
}

enum Source {
    Purge(PurgeSource),
    Config(AuthChangeSource),
}

impl Source {
    fn as_mut(&mut self) -> &mut dyn ManifestSource {
        match self {
            Self::Purge(source) => source,
            Self::Config(source) => source,
        }
    }
}

struct AuthChangeSource {
    config: Vec<u8>,
}

impl ManifestSource for AuthChangeSource {
    fn ciphertext(&mut self, _path: &str) -> Option<Vec<u8>> {
        None
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        (label == CONFIG_SUBJECT).then(|| self.config.clone())
    }

    fn paths(&mut self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn approval(vault: &Path) -> symvault_hk::ValueGateApproval {
    let vault = vault.to_path_buf();
    symvault_hk::ValueGateApproval::with_values(Arc::new(move |operation, item, values| {
        authorize(operation, item, &vault, values)
    }))
}
