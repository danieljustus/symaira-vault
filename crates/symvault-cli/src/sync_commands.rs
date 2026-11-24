//! Non-interactive pull/push orchestration for the vault repository.
//!
//! The command does not unlock the vault: synchronization operates on the
//! encrypted files and git metadata only.  Git transport and process bounds
//! remain in `symvault-sync::GitRepository`.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use symvault_sync::{GitRepository, NETWORK_MESSAGE};

const REMOTE_NAME: &str = "origin";

/// `symvault sync migrate-config` (design §5.9.1; addendum r9.1 A1).
///
/// A legacy vault may track deny-list paths — most often `config.yaml`. The
/// migration removes them from the index in one commit and keeps the working
/// file byte-identical on disk. History is not rewritten: the paths the
/// repository already published stay in it, which is why the command ends with
/// the rotation advice and `doctor` lists the commits.
pub(crate) fn migrate_config(
    root: &Path,
    quiet: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), String> {
    let repo = GitRepository::open(root).map_err(|error| error.to_string())?;
    let report = repo
        .migrate_config()
        .map_err(|error| format!("migrate config: {error}"))?;
    if report.untracked.is_empty() {
        if !quiet {
            writeln!(stdout, "No tracked credential-path files.")
                .map_err(|error| error.to_string())?;
        }
        return Ok(());
    }
    if !quiet {
        for path in &report.untracked {
            writeln!(stdout, "Untracked: {path} (file kept)").map_err(|error| error.to_string())?;
        }
        if let Some(commit) = &report.commit {
            let short = &commit.hash[..commit.hash.len().min(9)];
            writeln!(stdout, "Commit: {short} {}", commit.message)
                .map_err(|error| error.to_string())?;
        }
    }
    // Legacy history remediation (design §5.9.1): untracking stops future
    // commits, it does not remove what the repository already published. Name
    // the exposure by count and point at the rotation, never at a value.
    match repo.history_denied_paths(500) {
        Ok(hits) if !hits.is_empty() => {
            if !quiet {
                writeln!(
                    stderr,
                    "Warning: {} commit(s) still carry credential-path files; rotate the exposed values and see 'symvault doctor'",
                    hits.len()
                )
                .map_err(|error| error.to_string())?;
            }
        }
        Err(error) if !quiet => {
            writeln!(stderr, "Warning: could not inspect history: {error}")
                .map_err(|error| error.to_string())?;
        }
        _ => {}
    }
    Ok(())
}

/// Runs `sync`, pulling first and optionally pushing after a successful pull.
///
/// Quiet mode suppresses both normal output and warnings, matching the Go CLI.
/// A transport failure classified as offline is a successful no-op with a
/// warning; other pull failures remain command errors.
pub(crate) fn sync(
    root: &Path,
    push_after: bool,
    force: bool,
    quiet: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), String> {
    let repo = GitRepository::open(root).map_err(|error| error.to_string())?;
    let pull = if force {
        repo.force_pull(REMOTE_NAME)
    } else {
        repo.pull(REMOTE_NAME)
    };

    if pull.skipped {
        if !quiet {
            writeln!(stdout, "No remote configured. Skipping sync.")
                .map_err(|error| error.to_string())?;
        }
        return Ok(());
    }
    if let Some(error) = pull.error {
        if is_classified_offline_error(&error) {
            if !quiet {
                writeln!(stdout, "Warning: could not reach remote — offline")
                    .map_err(|write_error| write_error.to_string())?;
            }
            return Ok(());
        }
        return Err(format!("sync failed: {error}"));
    }

    if let Err(error) = repo.record_last_sync()
        && !quiet
    {
        writeln!(stderr, "Warning: could not record sync time: {error}")
            .map_err(|write_error| write_error.to_string())?;
    }
    if !quiet {
        if pull.updated {
            writeln!(stdout, "Pulled from remote").map_err(|error| error.to_string())?;
        } else {
            writeln!(stdout, "Already up to date").map_err(|error| error.to_string())?;
        }
    }

    if push_after {
        let push = repo.push(REMOTE_NAME);
        if !quiet {
            if push.success {
                writeln!(stdout, "Pushed to remote").map_err(|error| error.to_string())?;
            } else {
                writeln!(stdout, "Push skipped or failed").map_err(|error| error.to_string())?;
                // The pre-push scan refuses with a value-free sentence (design
                // §5.9.1): print it, otherwise a blocked push looks like a
                // transient transport failure.
                if let Some(error) = push.error.as_deref() {
                    writeln!(stderr, "Warning: {error}")
                        .map_err(|write_error| write_error.to_string())?;
                }
            }
        }
    }

    if !quiet {
        // The Go command reports the complete count before listing paths.
        // Keep this scan after all transfer output for the same ordering.
        write_conflict_warnings(root, stderr)?;
    }
    Ok(())
}

fn is_classified_offline_error(error: &str) -> bool {
    error == NETWORK_MESSAGE || error.starts_with(&format!("push failed: {NETWORK_MESSAGE}"))
}

fn write_conflict_warnings(root: &Path, stderr: &mut impl Write) -> Result<(), String> {
    let files = conflict_files(root)?;
    if files.is_empty() {
        return Ok(());
    }
    writeln!(stderr, "Warning: {} conflict file(s) created:", files.len())
        .map_err(|error| error.to_string())?;
    for path in files {
        writeln!(stderr, "  {}", path.display()).map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn conflict_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    // Addendum r9.1 A4: conflict copies live below `.quarantine/`, never in the
    // tree root, so the sync report scans that directory (recursively — the
    // quarantine mirrors the vault layout).
    let mut files = Vec::new();
    let quarantine = root.join(symvault_sync::gitpolicy::QUARANTINE_DIR);
    scan_conflict_dir(
        &quarantine,
        Path::new(symvault_sync::gitpolicy::QUARANTINE_DIR),
        &mut files,
    )?;
    files.sort();
    Ok(files)
}

fn scan_conflict_dir(root: &Path, prefix: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(root) else {
        // Go's conflict scan is best effort: an unreadable directory simply
        // yields no warning and never changes sync's transfer result.
        return Ok(());
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let relative = prefix.join(name.as_ref());
        if file_type.is_dir() {
            scan_conflict_dir(&entry.path(), &relative, files)?;
            continue;
        }
        // Go's `containsConflict` slices 14 bytes but compares against the
        // 15-byte `config.conflict` literal, so it never reports a config
        // conflict copy although it preserves one. The recorded Go output has
        // no such line and S15 does not invent one: `doctor`'s
        // `conflict_copies` row reports every copy, config included.
        if symvault_sync::gitpolicy::is_conflict_copy_name(&name)
            && !name.starts_with("config.conflict")
        {
            files.push(relative);
        }
    }
    files.sort();
    Ok(())
}
