//! Explicit maintenance: stage a bounded conversion before mutating the vault.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use symvault_core::config::Config;
use symvault_crypto::{Identity, parse_recipient, recipient_string};

use crate::{
    CONFIG_FILE, LAYOUT_METADATA_FILE, LAYOUT_PSEUDONYMIZED, MANIFEST_FILE, Manifest,
    ManifestEntry, PseudonymizeSummary, Store, StoreError, atomic_create, encode_prepared_entry,
    go_zero_time, infer_classification, metadata, publication, read_admission, reencrypt_journal,
    sha256_hex, system_time_string, utc_now_string,
};

struct Rewrite {
    source: PathBuf,
    target: PathBuf,
    ciphertext: Vec<u8>,
}

impl Store {
    /// Explicitly converts `entries/` to keyed names and enables the layout.
    /// Validation, encoding and collision checks precede all entry/config
    /// writes, including pending legacy relocation normally done at unlock.
    pub fn migrate_pseudonymize(
        root: impl AsRef<Path>,
        identity: &Identity,
    ) -> Result<PseudonymizeSummary, StoreError> {
        // Unlike ordinary open this must not replay a journal or do other
        // maintenance before the migration's preflight has run.
        let store = Self::open_with_root_acquisition(root, |_: &Path| {}, false)?;
        store.with_write_lock(|store| store.migrate_pseudonymize_locked(identity))
    }

    fn migrate_pseudonymize_locked(
        &self,
        identity: &Identity,
    ) -> Result<PseudonymizeSummary, StoreError> {
        if reencrypt_journal::is_pending(self)? {
            return Err(StoreError::Config(
                "pending re-encryption recovery; run symvault verify --rebuild locally first"
                    .into(),
            ));
        }
        let mut config = Config::load_from_bytes(&self.read_root_file(CONFIG_FILE)?)
            .map_err(|error| StoreError::Config(error.to_string()))?;
        let layout = config.vault.get_or_insert_with(Default::default);
        let was_opaque = layout.pseudonymize_paths;
        layout.pseudonymize_paths = true;
        let config_bytes = if was_opaque {
            None
        } else {
            Some(
                config
                    .to_yaml_bytes()
                    .map_err(|error| StoreError::Config(error.to_string()))?,
            )
        };
        // Route writes to HMAC paths *in memory*, without the previous
        // enable-before-validation bug or the Go rewrite-to-self bug (#1088).
        let mut destination = self.clone();
        destination.config.pseudonymize_paths = true;
        let manifest_path = self.root.join(MANIFEST_FILE);
        let prior = if self.regular_exists_path(&manifest_path)? {
            match self.load_manifest(identity) {
                Ok(manifest) => Some(manifest),
                Err(StoreError::Config(_) | StoreError::Decryption(_)) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let catalog_opaque_locations: BTreeSet<_> = prior
            .iter()
            .flat_map(|manifest| manifest.entries.keys())
            .filter_map(|name| destination.configured_entry_path(name, identity).ok())
            .collect();
        let now = utc_now_string(&self.root)?;
        let recipient = parse_recipient(&recipient_string(identity))
            .map_err(|error| StoreError::Decryption(error.to_string()))?;
        let mut manifest = Manifest {
            version: 1,
            generation: 1,
            created: now.clone(),
            updated: go_zero_time(),
            ..Manifest::default()
        };
        let mut destinations = BTreeSet::new();
        let mut rewrites = Vec::new();
        let read_budget = read_admission::Batch::default();
        let write_budget = read_admission::Batch::default();
        let candidates = self.entry_candidates()?;
        let legacy_marker = self.root.join(".symvault-migrated");
        let migrate_legacy = !self.regular_exists_path(&legacy_marker)?
            && candidates.iter().any(|candidate| !candidate.fresh);
        let fresh_names: BTreeSet<_> = candidates
            .iter()
            .filter(|candidate| candidate.fresh)
            .map(|candidate| candidate.logical.as_str())
            .collect();
        for candidate in &candidates {
            // Same precedence as the legacy relocation: a fresh plaintext
            // source shadows a legacy copy. Do not move the shadow at unlock.
            if !candidate.fresh
                && (!migrate_legacy || fresh_names.contains(candidate.logical.as_str()))
            {
                continue;
            }
            let _lease = read_admission::acquire()?;
            let (mut raw, file) = self.read_candidate_file(candidate, Some(&read_budget))?;
            let mut record = ManifestEntry {
                sha256: sha256_hex(&raw),
                size: raw.len() as i64,
                mtime: system_time_string(
                    &candidate.path,
                    file.modified().map_err(|source| StoreError::Read {
                        path: candidate.path.clone(),
                        source,
                    })?,
                )?,
            };
            let mut entry =
                Self::decode_candidate(candidate, identity, Some(&read_budget), &mut raw)?;
            let opaque = candidate.fresh
                && !entry.path.is_empty()
                && destination.configured_entry_path(&entry.path, identity)? == candidate.path;
            let name = if opaque {
                entry.path.clone()
            } else {
                let catalog_proves_plain = prior
                    .as_ref()
                    .and_then(|manifest| manifest.entries.get(&candidate.logical))
                    .is_some_and(|old| same_ciphertext(old, &record));
                let layout_proves_plain = !candidate.fresh
                    || (!was_opaque && !catalog_opaque_locations.contains(&candidate.path));
                if (!entry.path.is_empty() && entry.path != candidate.logical)
                    || !(catalog_proves_plain || layout_proves_plain)
                {
                    return Err(StoreError::Config(
                        "cannot recover a logical name for pseudonymized entry".into(),
                    ));
                }
                candidate.logical.clone()
            };
            let target = destination.configured_entry_path(&name, identity)?;
            if !destinations.insert(target.clone())
                || (!opaque && destination.entry_exists(&name, identity)?)
            {
                return Err(StoreError::Config(
                    "pseudonymize migration target already exists".into(),
                ));
            }
            if !opaque {
                entry =
                    metadata::prepare_entry(&entry, &now, &name, true, None).map_err(|detail| {
                        StoreError::Entry {
                            path: name.clone(),
                            detail,
                        }
                    })?;
                entry.classification = infer_classification(&entry);
                let ciphertext =
                    encode_prepared_entry(&name, &entry, std::slice::from_ref(&recipient))?;
                write_budget.consume(ciphertext.len())?;
                record = ManifestEntry {
                    sha256: sha256_hex(&ciphertext),
                    size: ciphertext.len() as i64,
                    mtime: now.clone(),
                };
                rewrites.push(Rewrite {
                    source: candidate.path.clone(),
                    target,
                    ciphertext,
                });
            }
            manifest.entries.insert(name, record);
        }
        let complete = prior.as_ref().is_some_and(|old| {
            old.entries.len() == manifest.entries.len()
                && manifest.entries.iter().all(|(name, record)| {
                    old.entries
                        .get(name)
                        .is_some_and(|prior| same_ciphertext(prior, record))
                })
        });
        let manifest_bytes = if rewrites.is_empty() && complete {
            None
        } else {
            Some(self.prepare_manifest(&manifest, identity)?.1)
        };

        if !rewrites.is_empty()
            || config_bytes.is_some()
            || manifest_bytes.is_some()
            || migrate_legacy
        {
            self.data_safety_gate()?;
        }
        // Never remove a source until every no-clobber target is published.
        for item in &rewrites {
            let parent = self.entry_parent_cap(&item.target)?;
            atomic_create(&item.target, &item.ciphertext, &parent)?;
        }
        if let Some(bytes) = manifest_bytes {
            publication::replace(&manifest_path, &bytes, &self.root_cap)?;
        }
        for item in &rewrites {
            self.remove_path(&item.source)?;
        }
        if migrate_legacy {
            publication::replace(&legacy_marker, &[], &self.root_cap)?;
        }
        // The layout flag is also non-secret metadata in the default archive,
        // so a restore can rebuild the config that names logical entries.
        publication::replace(
            &self.root.join(LAYOUT_METADATA_FILE),
            LAYOUT_PSEUDONYMIZED.as_bytes(),
            &self.root_cap,
        )?;
        if let Some(bytes) = config_bytes {
            publication::replace(&self.root.join(CONFIG_FILE), &bytes, &self.root_cap)?;
        }
        Ok(PseudonymizeSummary {
            scanned: manifest.entries.len(),
            migrated: rewrites.len(),
        })
    }
}

fn same_ciphertext(a: &ManifestEntry, b: &ManifestEntry) -> bool {
    a.sha256 == b.sha256 && a.size == b.size
}
