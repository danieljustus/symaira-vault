//! Decision E: HK3's destructive-approval seam backed by the real HK4
//! ValueGate. A grant is per named Keychain item, audited and drift-checked;
//! without a gate the fail-closed default stays in place.

use std::path::Path;
use std::sync::Arc;

use symvault_core::gate::{
    GateOperation, GateRequest, Manifest, ManifestSource, Requester, hardening_purge,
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

fn authorize(operation: &str, item: &str, vault: &Path) -> bool {
    let manifest: Manifest = match operation {
        "hardening_purge" => match hardening_purge(item) {
            Ok(manifest) => manifest,
            Err(_) => return false,
        },
        // `auth_change` needs the live config bytes and old/new values at the
        // call site; this HK3 seam only receives an item name. Fail closed
        // rather than invent an approval target.
        _ => return false,
    };
    let gate = hardening_gate(vault);
    if !gate.policy().requires_approval() {
        return false;
    }
    let requester = Requester::HostApplication {
        name: "symvault".to_owned(),
    };
    let mut source = PurgeSource {
        item: item.as_bytes().to_vec(),
    };
    let request = GateRequest::new(
        GateOperation::HardeningPurge,
        &manifest,
        &requester,
        &mut source,
    )
    .reason("hardening migration will delete a legacy Keychain item");
    gate.require(request).is_ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn approval(vault: &Path) -> symvault_hk::ValueGateApproval {
    let vault = vault.to_path_buf();
    symvault_hk::ValueGateApproval::new(Arc::new(move |operation, item| {
        authorize(operation, item, &vault)
    }))
}
