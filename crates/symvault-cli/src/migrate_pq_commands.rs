//! `symvault migrate pq` — the opt-in post-quantum transition of ADR 0005
//! (issue #1661).
//!
//! The command starts from a vault whose entries and manifest are encrypted to
//! X25519 recipients and ends with a vault whose primary identity is
//! `mlkem768x25519`. The old X25519 key is kept, wrapped with the same
//! passphrase, in `identity-legacy.age`; it is attached to the identity on
//! unlock so entries written before the migration — and every backup taken
//! before it — stay readable.
//!
//! Order matters for crash safety, and it follows `migrate kdf` and
//! `migrate pseudonymize`: nothing is written before a verified backup exists,
//! `identity-legacy.age` is written before `identity.age` (a crash between them
//! leaves the vault on its old primary key plus an unused legacy key, which
//! still opens), and entries are re-encrypted last through the store's journal,
//! so an interrupted run recovers on the next open.
//!
//! Re-encryption is not erasure: old ciphertexts stay in git history, the
//! backup this command takes, and any earlier backup. `docs/migration-pq.md`
//! states that and what to do when a practical X25519 break is published.

use std::path::{Path, PathBuf};

use symvault_core::config::Config;
use symvault_crypto::{
    Argon2idParams, Identity, KeyFamily, Recipient, SecretBytes, decrypt_identity,
    encrypt_identity_argon2id, generate_hybrid_identity, header_families, parse_recipient,
    recipient_string,
};
use symvault_store::{SearchIndex, Store};
use symvault_sync::backup_writer::{self, BackupMembers};
use symvault_sync::recipients::RecipientsFile;
use symvault_sync::{archive, safeio};

use crate::device;

/// The wrapped pre-migration identity. `device` attaches it on unlock; this
/// command writes it before `identity.age` so both are never missing at once.
pub(crate) const LEGACY_IDENTITY_FILE: &str = "identity-legacy.age";

/// What a migration would do, or did.
#[derive(Debug)]
pub struct PqPlan {
    /// Entries re-encrypted (files under `entries/`, not the manifest).
    pub entries: usize,
    /// The recipient set the vault is written to after the migration: the new
    /// hybrid recipient first, then every hybrid recipient from
    /// `recipients.txt` (device recipients keep working).
    pub recipients: Vec<String>,
    /// The verified data-safety archive.
    pub backup: PathBuf,
}

/// The outcome of `migrate pq`.
#[derive(Debug)]
pub enum PqOutcome {
    /// The vault's primary identity is already hybrid; nothing was written.
    AlreadyHybrid,
    /// `--dry-run`: the plan, with nothing written — not even a backup.
    DryRun(PqPlan),
    /// The migration ran; `members` is the verified backup member count.
    Migrated { plan: PqPlan, members: usize },
}

/// Runs (or plans) the migration. `passphrase` unlocks `identity.age` and wraps
/// both identity envelopes afterwards.
#[allow(
    clippy::disallowed_methods,
    reason = "the migration unwraps the active identity to re-wrap it under the hybrid key"
)]
pub fn migrate(vault: &Path, passphrase: &SecretBytes, dry_run: bool) -> Result<PqOutcome, String> {
    let identity_path = vault.join("identity.age");
    let raw = safeio::read(&identity_path)
        .map_err(|error| format!("read vault identity ({}): {error}", identity_path.display()))?
        .ok_or_else(|| "identity.age is missing — run `symvault init` first".to_owned())?;
    let current =
        decrypt_identity(&raw, passphrase).map_err(|error| format!("unlock vault: {error}"))?;

    // "Already migrated" is a property of the ciphertext, not of the identity:
    // a crash between the identity swap and the re-encryption leaves a hybrid
    // identity over classic entries, and that state must resume rather than
    // report success (ADR 0005).
    let families = scan_vault(vault)?;
    let resumed = current.family() == KeyFamily::MlKem768X25519;
    if resumed && !families.any_classic() {
        return Ok(PqOutcome::AlreadyHybrid);
    }
    if !resumed && families.any_hybrid() {
        return Err(
            "refusing to migrate: entries and identity.age disagree about the key family. \
             Restore the backup the migration took, then run `symvault migrate pq` again."
                .to_owned(),
        );
    }

    refuse_pseudonymized_layout(vault)?;
    let external = external_recipients(vault)?;

    // On a resume the hybrid identity already exists and the previous run's
    // key is in identity-legacy.age; reusing both is what makes the leftover
    // classic entries readable. A fresh run mints the hybrid identity and wraps
    // both keys.
    let (combined, legacy_envelope, hybrid_envelope) = if resumed {
        let combined = attach_legacy(vault, current, passphrase);
        if combined.legacy_families().is_empty() {
            return Err(
                "cannot resume: identity.age is hybrid but entries written before the \
                 migration remain and identity-legacy.age is missing or does not decrypt. \
                 Restore the backup the migration took, then run `symvault migrate pq` again."
                    .to_owned(),
            );
        }
        (combined, None, None)
    } else {
        let hybrid = generate_hybrid_identity();
        let legacy_envelope =
            encrypt_identity_argon2id(&current, passphrase, Argon2idParams::default())
                .map_err(|error| format!("wrap the legacy identity: {error}"))?;
        let hybrid_envelope =
            encrypt_identity_argon2id(&hybrid, passphrase, Argon2idParams::default())
                .map_err(|error| format!("wrap the hybrid identity: {error}"))?;
        verify_envelope(
            &legacy_envelope,
            passphrase,
            &current,
            "identity-legacy.age",
        )?;
        verify_envelope(&hybrid_envelope, passphrase, &hybrid, "identity.age")?;
        (
            hybrid.with_legacy(current),
            Some(legacy_envelope),
            Some(hybrid_envelope),
        )
    };
    // Counted through the combined identity: on a resume the manifest may still
    // be classic, and only the attached legacy key can open it.
    let entries = entry_count(vault, &combined)?;
    let own_recipient = recipient_string(&combined);
    let mut recipients = vec![own_recipient];
    recipients.extend(external);

    let plan = PqPlan {
        entries,
        recipients,
        backup: backup_path(vault)?,
    };

    if dry_run {
        return Ok(PqOutcome::DryRun(plan));
    }

    // (1) A verified backup before the first write. On a resume this also
    // captures the half-migrated tree before the remaining entries change.
    let taken = backup_writer::backup_with(vault, &plan.backup, true, BackupMembers::everything())
        .map_err(|error| format!("backup failed: {error}"))?;
    let members = verify_backup(&taken.path, vault, &taken.members)?;

    // (2) Identity files, only on a fresh run: legacy first, then the new
    // primary. A failed second write puts the previous envelope back and drops
    // the unused legacy file.
    if let (Some(legacy_envelope), Some(hybrid_envelope)) = (legacy_envelope, hybrid_envelope) {
        let legacy_path = vault.join(LEGACY_IDENTITY_FILE);
        safeio::write_atomic(&legacy_path, &legacy_envelope)
            .map_err(|error| format!("write {}: {error}", legacy_path.display()))?;
        if let Err(error) = safeio::write_atomic(&identity_path, &hybrid_envelope) {
            let _ = safeio::write_atomic(&identity_path, &raw);
            let _ = std::fs::remove_file(&legacy_path);
            return Err(format!(
                "write {}: {error} (identity.age restored; nothing was re-encrypted)",
                identity_path.display()
            ));
        }
    }

    // (3) Re-encrypt every entry to the hybrid recipient set. The combined
    // identity decrypts what is on disk now and writes the new primary, and the
    // store rebuilds `manifest.age` in the same pass. A crash inside this step
    // leaves a state the next run resumes.
    device::reencrypt_all_entries(vault, &combined, &parsed(&plan.recipients)?)
        .map_err(|error| format!("re-encrypt entries: {error}"))?;

    // (4) The search index is keyed from the primary identity, so the old one no
    // longer decrypts; rebuild it when the vault keeps one.
    rebuild_search_index(vault, &combined)?;

    Ok(PqOutcome::Migrated { plan, members })
}

/// The key families the vault's own ciphertext uses, read from every entry
/// header and the manifest's.
struct VaultFamilies {
    manifest: Vec<KeyFamily>,
    entries: Vec<Vec<KeyFamily>>,
}

impl VaultFamilies {
    fn any_classic(&self) -> bool {
        self.manifest.contains(&KeyFamily::X25519)
            || self
                .entries
                .iter()
                .any(|families| families.contains(&KeyFamily::X25519))
    }
    fn any_hybrid(&self) -> bool {
        self.manifest.contains(&KeyFamily::MlKem768X25519)
            || self
                .entries
                .iter()
                .any(|families| families.contains(&KeyFamily::MlKem768X25519))
    }
}

/// Reads the cleartext age header of every entry file and of the manifest.
///
/// A file that cannot be read as an age header is skipped: it cannot be
/// re-encrypted either, and `reencrypt_all_entries` reports it.
fn scan_vault(vault: &Path) -> Result<VaultFamilies, String> {
    let manifest = match read_header(&vault.join("manifest.age"))? {
        Some(header) => header_families(&header),
        None => Vec::new(),
    };
    let mut entries = Vec::new();
    for path in entry_files(&vault.join("entries"))? {
        if let Some(header) = read_header(&path)? {
            entries.push(header_families(&header));
        }
    }
    Ok(VaultFamilies { manifest, entries })
}

/// Every regular `*.age` file below `dir`, sorted, without following symlinks.
fn entry_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), String> {
        if depth > 8 {
            return Ok(());
        }
        let read = match std::fs::read_dir(dir) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("read {}: {error}", dir.display())),
        };
        for entry in read {
            let entry = entry.map_err(|error| format!("read {}: {error}", dir.display()))?;
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|error| format!("stat {}: {error}", path.display()))?;
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                walk(&path, depth + 1, out)?;
            } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "age") {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, 0, &mut files)?;
    files.sort();
    Ok(files)
}

/// The age header of `path` as bytes, bounded to its own extent.
fn read_header(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read as _;
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("open {}: {error}", path.display())),
    };
    let mut buffer = vec![0u8; 64 * 1024];
    let mut filled = 0;
    while filled < buffer.len() {
        let read = file
            .read(&mut buffer[filled..])
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        filled += read;
        if let Some(end) = age_header_end(&buffer[..filled]) {
            buffer.truncate(end);
            return Ok(Some(buffer));
        }
    }
    if filled == 0 {
        return Ok(None);
    }
    buffer.truncate(filled);
    Ok(Some(buffer))
}

/// The offset just past the `--- <mac>` footer line, if it was read.
fn age_header_end(bytes: &[u8]) -> Option<usize> {
    let mut offset = 0;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        offset += line.len();
        if line.starts_with(b"---") {
            return Some(offset);
        }
    }
    None
}

/// Attaches `identity-legacy.age` to an identity opened from `identity.age`.
///
/// A legacy file that does not decrypt under this passphrase is ignored: the
/// vault is still readable through its primary key, and a mismatched or
/// truncated legacy file must never lock a user out.
#[allow(
    clippy::disallowed_methods,
    reason = "a migration's decrypt-only key is unwrapped only to read older entries"
)]
pub(crate) fn attach_legacy(
    vault: &Path,
    identity: Identity,
    passphrase: &SecretBytes,
) -> Identity {
    let path = vault.join(LEGACY_IDENTITY_FILE);
    let Ok(Some(raw)) = safeio::read(&path) else {
        return identity;
    };
    match decrypt_identity(&raw, passphrase) {
        Ok(legacy) => identity.with_legacy(legacy),
        Err(_) => identity,
    }
}

/// The hybrid recipients of `recipients.txt`, in file order.
///
/// The ADR refuses a mixed family: a device recipient that is still X25519
/// would either be dropped by the re-encryption (silently locking that device
/// out) or force a mixed stanza set the crypto layer rejects. The operator
/// re-adds its device with a hybrid key first.
fn external_recipients(vault: &Path) -> Result<Vec<String>, String> {
    let file = RecipientsFile::new(vault);
    let Some(lines) = file
        .load_strings()
        .map_err(|error| format!("read recipients.txt: {error}"))?
    else {
        return Ok(Vec::new());
    };
    let mut hybrid = Vec::new();
    let mut x25519 = Vec::new();
    for line in lines {
        match parse_recipient(&line) {
            Ok(recipient) if recipient.family() == KeyFamily::MlKem768X25519 => {
                hybrid.push(line);
            }
            Ok(_) => x25519.push(line),
            Err(error) => return Err(format!("recipients.txt: invalid recipient: {error}")),
        }
    }
    if !x25519.is_empty() {
        let mut listed = x25519
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if x25519.len() > 3 {
            listed.push_str(&format!(", and {} more", x25519.len() - 3));
        }
        return Err(format!(
            "refusing to migrate: recipients.txt lists {n} X25519 recipient(s) ({listed}). \
             A mixed-family vault cannot be re-encrypted; remove them or re-pair each device \
             with a hybrid key, then rerun `symvault migrate pq`.",
            n = x25519.len()
        ));
    }
    Ok(hybrid)
}

/// `pseudonymize_paths` derives storage names from the identity string, so a new
/// primary key would rename every entry. The ADR leaves that combination to a
/// later migration path; this command refuses instead of half-doing it.
fn refuse_pseudonymized_layout(vault: &Path) -> Result<(), String> {
    let path = vault.join("config.yaml");
    let Some(raw) = safeio::read(&path).map_err(|error| format!("read config.yaml: {error}"))?
    else {
        return Ok(());
    };
    let config =
        Config::load_from_bytes(&raw).map_err(|error| format!("read config.yaml: {error}"))?;
    if config
        .vault
        .as_ref()
        .is_some_and(|vault| vault.pseudonymize_paths)
    {
        return Err(
            "refusing to migrate: this vault uses pseudonymized storage paths, which are derived \
             from the identity key. Move the vault to plain paths (`symvault config set \
             vault.pseudonymize_paths false` and a restore) before migrating."
                .to_owned(),
        );
    }
    Ok(())
}

fn entry_count(vault: &Path, identity: &Identity) -> Result<usize, String> {
    let store = Store::open(vault, identity).map_err(|error| format!("open store: {error}"))?;
    store
        .list(identity)
        .map(|entries| entries.len())
        .map_err(|error| format!("list entries: {error}"))
}

fn parsed(recipients: &[String]) -> Result<Vec<Recipient>, String> {
    recipients
        .iter()
        .map(|value| parse_recipient(value).map_err(|error| format!("recipient {value}: {error}")))
        .collect()
}

/// `<vault>-pq-migration-<unix seconds>.tar.gz` beside the vault, never inside
/// it: the archive carries `identity.age`, and a backup under `entries/` would
/// be re-encrypted as an entry on the next run.
fn backup_path(vault: &Path) -> Result<PathBuf, String> {
    let name = vault
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| format!("vault path {} has no final component", vault.display()))?;
    let parent = vault
        .parent()
        .ok_or_else(|| format!("vault path {} has no parent", vault.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("system clock: {error}"))?
        .as_secs();
    // A resume within the same second as the interrupted run must not collide
    // with the archive that run already wrote: keep both, numbered.
    let candidate = parent.join(format!("{name}-pq-migration-{stamp}.tar.gz"));
    if !candidate.exists() {
        return Ok(candidate);
    }
    for suffix in 2..1000 {
        let numbered = parent.join(format!("{name}-pq-migration-{stamp}-{suffix}.tar.gz"));
        if !numbered.exists() {
            return Ok(numbered);
        }
    }
    Err(format!(
        "backup target {} already exists; move it aside and retry",
        candidate.display()
    ))
}

/// Restores the archive into a scratch directory beside it and compares every
/// member with the vault byte for byte. A backup that does not restore stops
/// the migration before any write.
fn verify_backup(archive_path: &Path, root: &Path, members: &[String]) -> Result<usize, String> {
    let name = archive_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("backup.tar.gz"));
    let parent = archive_path.parent().unwrap_or_else(|| Path::new("."));
    let scratch = parent.join(format!(".{name}.verify"));
    if scratch.exists() {
        std::fs::remove_dir_all(&scratch)
            .map_err(|error| format!("verify backup: clear {}: {error}", scratch.display()))?;
    }
    std::fs::create_dir_all(&scratch)
        .map_err(|error| format!("verify backup: create {}: {error}", scratch.display()))?;
    let restored = match archive::restore(archive_path, &scratch, false) {
        Ok(restored) => restored,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&scratch);
            return Err(format!(
                "verify backup: {} does not restore: {error}",
                archive_path.display()
            ));
        }
    };
    let mut files = 0;
    for entry in restored.iter().filter(|entry| !entry.directory) {
        let original = std::fs::read(root.join(&entry.path))
            .map_err(|error| format!("verify backup: read {}: {error}", entry.path))?;
        let copy = std::fs::read(scratch.join(&entry.path))
            .map_err(|error| format!("verify backup: read restored {}: {error}", entry.path))?;
        if original != copy {
            let _ = std::fs::remove_dir_all(&scratch);
            return Err(format!(
                "verify backup: restored {} differs from the vault",
                entry.path
            ));
        }
        files += 1;
    }
    let restored_paths: std::collections::BTreeSet<&str> = restored
        .iter()
        .filter(|entry| !entry.directory)
        .map(|entry| entry.path.as_str())
        .collect();
    // `members` names directories without a trailing slash; a directory member
    // is satisfied by the restore itself, so only files are checked here.
    let missing: Vec<&str> = members
        .iter()
        .map(String::as_str)
        .filter(|member| !root.join(member).is_dir())
        .filter(|member| !restored_paths.contains(member))
        .collect();
    let _ = std::fs::remove_dir_all(&scratch);
    if !missing.is_empty() {
        let mut preview = missing
            .iter()
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        if missing.len() > 3 {
            preview.push_str(&format!(", and {} more", missing.len() - 3));
        }
        return Err(format!(
            "verify backup: {} member(s) did not restore ({preview})",
            missing.len()
        ));
    }
    Ok(files)
}

#[allow(
    clippy::disallowed_methods,
    reason = "verify each identity envelope round-trips before it replaces identity.age"
)]
fn verify_envelope(
    envelope: &[u8],
    passphrase: &SecretBytes,
    expected: &Identity,
    label: &str,
) -> Result<(), String> {
    let back = decrypt_identity(envelope, passphrase)
        .map_err(|error| format!("verify {label}: {error}"))?;
    // Compared in place: both sides stay in their zeroizing `SecretBytes`, so
    // the check never leaves a copy of key material on the heap.
    let actual = back.secret_strings();
    let wanted = expected.secret_strings();
    let round_trips = actual.len() == wanted.len()
        && actual
            .iter()
            .zip(&wanted)
            .all(|(got, want)| got.as_bytes() == want.as_bytes());
    if !round_trips {
        return Err(format!("verify {label}: the envelope does not round-trip"));
    }
    Ok(())
}

fn rebuild_search_index(vault: &Path, identity: &Identity) -> Result<(), String> {
    if !vault.join(".search-index").exists() {
        return Ok(());
    }
    let store =
        Store::open(vault, identity).map_err(|error| format!("open store for index: {error}"))?;
    SearchIndex::build(&store, identity)
        .map(drop)
        .map_err(|error| format!("rebuild the search index: {error}"))
}
