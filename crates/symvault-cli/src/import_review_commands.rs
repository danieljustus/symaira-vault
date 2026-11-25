//! `symvault import review list|promote` over quarantined import batches.
//!
//! Go reference: `cmd/admin/import.go` `newImportReviewListCmd` /
//! `newImportReviewPromoteCmd` (lines ~370-478). The byte contract lives in
//! `tests/fixtures/import-review/cases.json` (immutable oracle `55da4ca1`);
//! `tests/cli_import_review.rs` replays every case against this code.

use std::collections::BTreeMap;
use std::path::Path;

use symvault_crypto::Identity;
use symvault_store::StoreError;
use symvault_sync::GoTime;

use crate::write_commands::auto_commit;

/// `import review list` — group `quarantine/` entries by their first path
/// segment and print one line per batch, ascending (BTreeMap order equals
/// Go's sorted map keys).
pub(crate) fn list(root: &Path, identity: &Identity, quiet: bool) -> Result<(), String> {
    let store = symvault_store::Store::open_with_legacy_migration(root, identity)
        .map_err(|error| error.to_string())?;
    let entries = store
        .list(identity)
        .map_err(|error| format!("list quarantine: {error}"))?;

    let mut batches: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in &entries {
        let Some(rest) = entry.strip_prefix("quarantine/") else {
            continue;
        };
        // Go: strings.SplitN(..., "/", 2) — group over the first segment.
        let id = rest.split('/').next().unwrap_or("");
        if !id.is_empty() {
            *batches.entry(id).or_default() += 1;
        }
    }

    if batches.is_empty() {
        if !quiet {
            println!("No quarantined imports found.");
        }
        return Ok(());
    }
    for (id, count) in &batches {
        if !quiet {
            println!("{id}  ({count} entries)");
        }
    }
    Ok(())
}

/// `import review promote <import-id>` — move every entry under
/// `quarantine/<id>/` to its destination path (prefix stripped), reporting
/// skips on stdout like Go's `cli.PrintQuietAware`. A failed quarantine
/// delete does not fail the promote; any other per-entry problem does.
#[allow(
    clippy::disallowed_methods,
    reason = "internal write collision and idempotency check"
)]
pub(crate) fn promote(
    root: &Path,
    identity: &Identity,
    import_id: &str,
    overwrite: bool,
    quiet: bool,
) -> Result<(), String> {
    let store = symvault_store::Store::open_with_legacy_migration(root, identity)
        .map_err(|error| error.to_string())?;
    let prefix = format!("quarantine/{import_id}/");
    // The batch listing is a snapshot for iteration. Every individual promotion
    // re-reads both sides under the vault lock, so an entry that moved in the
    // meantime is decided by the state the promotion actually sees.
    let entries: Vec<String> = store
        .read_session(identity)
        .list()
        .map_err(|error| format!("list quarantine batch: {error}"))?
        .into_iter()
        .filter(|path| path.starts_with(&prefix))
        .collect();

    if entries.is_empty() {
        return Err(format!(
            "no quarantined entries found for import-id {import_id:?}"
        ));
    }

    let mut had_error = false;
    for entry_path in entries {
        // Go: destPath := strings.TrimPrefix(entryPath, quarantinePrefix).
        let Some(dest_path) = entry_path.strip_prefix(&prefix) else {
            continue;
        };
        if dest_path.is_empty() {
            continue;
        }

        // One locked transaction per entry for the destination check, the read
        // of the quarantine entry, the write and the quarantine delete
        // (review fix-2 N4): a concurrent writer between the check and the
        // write would either be overwritten or leave both copies behind.
        let step = store
            .with_write_lock(|store| {
                match store.get(dest_path, identity) {
                    Ok(_) if !overwrite => return Ok(PromoteStep::DestinationExists),
                    Ok(_) => {}
                    Err(StoreError::EntryNotFound(_)) => {}
                    Err(error) if error.is_resource_failure() => return Err(error),
                    Err(error) => return Ok(PromoteStep::CheckFailed(error.to_string())),
                }

                let entry = match store.get(&entry_path, identity) {
                    Ok(entry) => entry,
                    Err(error) if error.is_resource_failure() => return Err(error),
                    Err(error) => return Ok(PromoteStep::ReadFailed(error.to_string())),
                };

                if let Err(error) = store.write_entry_with_recipients_locked(
                    dest_path,
                    &entry,
                    identity,
                    &GoTime::now().to_rfc3339_nano(),
                    None,
                ) {
                    return Ok(PromoteStep::WriteFailed(error.to_string()));
                }

                // Go: a failed quarantine delete only warns — the promote itself
                // succeeded, so had_error stays untouched.
                Ok(PromoteStep::Promoted {
                    delete_failed: store
                        .delete_entry_with_identity_locked(&entry_path, identity)
                        .err()
                        .map(|error| error.to_string()),
                })
            })
            .map_err(|error| error.to_string())?;

        match step {
            PromoteStep::DestinationExists => {
                if !quiet {
                    println!(
                        "Warning: skipping {dest_path} \u{2014} destination already exists (use --overwrite)"
                    );
                }
                had_error = true;
                continue;
            }
            PromoteStep::CheckFailed(error) => {
                if !quiet {
                    println!("Warning: cannot check destination {dest_path}: {error}");
                }
                had_error = true;
                continue;
            }
            PromoteStep::ReadFailed(error) => {
                if !quiet {
                    println!("Warning: failed to read {entry_path}: {error}");
                }
                had_error = true;
                continue;
            }
            PromoteStep::WriteFailed(error) => {
                if !quiet {
                    println!("Warning: failed to write {dest_path}: {error}");
                }
                had_error = true;
                continue;
            }
            PromoteStep::Promoted { delete_failed } => {
                auto_commit(&store, identity, dest_path, "Update");
                match delete_failed {
                    Some(error) => {
                        if !quiet {
                            println!(
                                "Warning: failed to delete quarantine entry {entry_path}: {error}"
                            );
                        }
                    }
                    None => auto_commit(&store, identity, &entry_path, "Delete"),
                }
            }
        }

        if !quiet {
            println!("Promoted: {dest_path}");
        }
    }

    if had_error {
        return Err("some entries could not be promoted".to_owned());
    }
    Ok(())
}

/// What one locked promotion transaction decided, so the warnings and the
/// auto-commits stay outside the vault lock.
enum PromoteStep {
    DestinationExists,
    CheckFailed(String),
    ReadFailed(String),
    WriteFailed(String),
    Promoted { delete_failed: Option<String> },
}
