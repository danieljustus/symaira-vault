//! CLI backup/restore orchestration.
//!
//! `backup` is a port of Go's `admin.CreateBackup` (`cmd/admin/backup.go`),
//! including its observable side effects: the archive is created in place
//! (`O_CREATE|O_WRONLY|O_TRUNC`, 0600 only for a new file), missing parent
//! directories are made with mode 0700, and a walk or read failure leaves the
//! members written so far in the archive. `restore` goes through the shared
//! `symvault_sync::archive::restore`, which already follows `RestoreBackup`.
//!
//! Slice S17 adds the opt-in member classes of design §5.9.1 and the rule that a
//! restore writes nothing but legitimate vault content:
//!
//! * the default archive is the vault's own encrypted content; `config.yaml` is
//!   added only by `--include-config`, and `--include-secrets` adds it as well
//!   while additionally admitting plaintext secret-bearing values and the
//!   `mcp-token*` stores (which `--include-config` alone refuses with
//!   `config_has_secrets`);
//! * the approval binds the member **set** — names and stat identity, never
//!   content — and every member file is read exactly once, after the grant
//!   (review S17-I1). The archive is written from that one snapshot, and a
//!   member that changed after the capture aborts the backup (review S17-I2);
//! * every included class prints a warning on stderr that names keys and files,
//!   never a value;
//! * `restore` is an **allow-list**: only the default archive classes plus the
//!   explicitly switched root config/token classes are written. Everything else
//!   — migration journals, rollback copies, rotation/runtime/OAuth/quarantine/
//!   session state, unknown root files, duplicate members — refuses the whole
//!   archive before the first write and is reported by name (review S17-C1).
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use symvault_sync::archive;
use symvault_sync::backup_writer::{
    self, BackupArchive, BackupMembers, CLASS_AGENT_TOKENS, CLASS_CONFIG, MemberSnapshot,
    MemberStat,
};
use symvault_sync::gitpolicy;

/// The opt-in switches of `backup` (design §5.9.1; slice S17).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackupOptions {
    /// `--include-config`: add the vault's `config.yaml`.
    pub include_config: bool,
    /// `--include-secrets`: implies `--include-config`, and additionally admits
    /// a config whose secret-bearing values are plaintext and the `mcp-token*`
    /// stores (design §5.9.1).
    pub include_secrets: bool,
}

impl BackupOptions {
    /// The member rule these switches select.
    #[must_use]
    pub const fn members(self) -> BackupMembers {
        BackupMembers::default_allow_list()
            .with_config(self.include_config || self.include_secrets)
            .with_agent_tokens(self.include_secrets)
    }
}

/// One opt-in member as one `backup_secrets` approval binds it.
///
/// A label and a [`MemberStat`] — never bytes (review S17-I1): the approval is
/// asked before any secret-bearing file is read, so the manifest binds what can
/// be observed without reading it. [`snapshot`] then re-checks this record
/// around its one read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OptInMember {
    /// The vault-relative member path.
    pub label: String,
    /// The stat identity at approval time.
    pub stat: MemberStat,
}

impl OptInMember {
    fn of(label: &str, meta: &fs::Metadata) -> Self {
        Self {
            label: label.to_owned(),
            stat: MemberStat::of(meta),
        }
    }

    /// The member length at approval time.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.stat.len
    }

    /// The statement bytes the approval manifest binds for this member.
    ///
    /// A fixed, delimiter-safe encoding of the stat record: the manifest digest
    /// covers the exact member set, and no content enters it.
    #[must_use]
    pub fn binding(&self) -> Vec<u8> {
        let stat = &self.stat;
        format!(
            "backup-member-v1|{}|{}|{}|{}|{}|{}",
            self.label, stat.len, stat.mode, stat.modified_ns, stat.device, stat.inode
        )
        .into_bytes()
    }
}

/// What an opt-in `backup` would write, before anything is read or written.
///
/// The split exists for design §5.9.1: one `backup_secrets` approval covers the
/// extra members, so the command must know them — by name and stat identity, and
/// without reading one byte of their content — before it asks.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BackupPlan {
    /// The member rule.
    pub members: BackupMembers,
    /// The unencrypted local files the archive would add, in label order. Empty
    /// for a default backup.
    pub opt_in: Vec<OptInMember>,
}

impl BackupPlan {
    /// Whether the plan adds nothing beyond the default archive (no approval).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.opt_in.is_empty()
    }
}

/// One archive and the class facts the command reports.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BackupReport {
    /// The archive, its manifest and its members.
    pub archive: BackupArchive,
    /// The plaintext secret-bearing `config.yaml` keys the archive carries.
    /// Empty unless `--include-secrets` admitted them. Key paths only.
    pub config_secret_keys: Vec<String>,
}

impl BackupReport {
    /// The stderr lines for the classes this archive carries.
    ///
    /// Every line names keys or files, never a value, a length or a digest.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.archive.classes.contains(&CLASS_CONFIG) {
            lines.push(
                "Warning: Including config.yaml: it holds configuration that is not encrypted \
                 by the vault. Secret values must be symvault:// references."
                    .to_owned(),
            );
            if !self.config_secret_keys.is_empty() {
                lines.push(format!(
                    "Warning: config.yaml carries plaintext secret values: {}. They are not \
                     encrypted by the vault; store them as symvault:// references \
                     (`symvault config migrate-secrets`) or rotate them.",
                    self.config_secret_keys.join(", ")
                ));
            }
        }
        if self.archive.classes.contains(&CLASS_AGENT_TOKENS) {
            lines.push(format!(
                "Warning: Including agent tokens: {}. They are bearer credentials and are not \
                 encrypted by the vault.",
                self.archive.members_of_class(CLASS_AGENT_TOKENS).join(", ")
            ));
        }
        lines
    }
}

/// How many opt-in member files this process has read for a backup.
///
/// The single counter the read path increments. It exists for the S17-I1
/// regression, which proves a refused or failed approval reads no secret file at
/// all; nothing in the product reads it.
#[must_use]
#[allow(dead_code)] // read by the S17-I1 ordering regression (source-included test)
pub fn opt_in_content_reads() -> u64 {
    OPT_IN_CONTENT_READS.load(Ordering::Relaxed)
}

static OPT_IN_CONTENT_READS: AtomicU64 = AtomicU64::new(0);

/// `backup`: the Go-faithful default path, byte for byte.
///
/// The binary reaches the archive through [`run`] so an opt-in class is covered
/// by one approval; this entry point is the Go-shaped default that the module
/// test and `restore`'s contract tests drive.
#[allow(dead_code)] // used by the `backup_commands` test target
pub fn backup(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
) -> Result<std::path::PathBuf, String> {
    symvault_sync::backup_writer::backup(root, destination, exclude_git)
}

/// What this `backup` would carry, from names and stat identity only.
///
/// No file content is read here, so the approval is asked before any
/// secret-bearing byte is touched (review S17-I1). Whether a config carries
/// plaintext secrets is a content question and is answered after the grant by
/// [`config_secret_keys`].
///
/// # Errors
/// One metadata read failure of an opt-in member.
pub fn plan(root: &Path, options: BackupOptions) -> Result<BackupPlan, String> {
    let members = options.members();
    let mut opt_in = Vec::new();
    if members.includes_config() {
        let path = root.join("config.yaml");
        match fs::symlink_metadata(&path) {
            // The writer neither archives nor follows a symlink; neither does the
            // approval bind one.
            Ok(meta) if meta.file_type().is_symlink() => {}
            Ok(meta) if meta.is_file() => opt_in.push(OptInMember::of("config.yaml", &meta)),
            Ok(_) => {}
            // An absent config is a legitimate plan; any *other* metadata
            // failure is not "no member" (review S17-F1): swallowing it would
            // plan an archive without the class the caller asked for, and the
            // command would then report success for a backup it did not make.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("backup failed: lstat {}: {error}", path.display()));
            }
        }
    }
    if members.includes_agent_tokens() {
        token_members(root, &mut opt_in)?;
    }
    opt_in.sort_by(|left, right| left.label.cmp(&right.label));
    Ok(BackupPlan { members, opt_in })
}

/// The `mcp-token*` files of `root`, recursively for the `mcp-tokens/` subtree.
///
/// Sorted by member path so the approval digest and the manifest are stable.
/// Metadata only: this walk never opens a token file.
fn token_members(root: &Path, members: &mut Vec<OptInMember>) -> Result<(), String> {
    let open_error =
        |error: &std::io::Error| format!("backup failed: open {}: {error}", root.display());
    let mut names = fs::read_dir(root)
        .map_err(|error| open_error(&error))?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| open_error(&error))?;
    names.sort_by(|left, right| left.as_encoded_bytes().cmp(right.as_encoded_bytes()));
    for name in names {
        let name = name.to_string_lossy().into_owned();
        if gitpolicy::is_agent_token_store(&name) {
            collect_token_members(root, Path::new(&name), members)?;
        }
    }
    Ok(())
}

fn collect_token_members(
    root: &Path,
    relative: &Path,
    members: &mut Vec<OptInMember>,
) -> Result<(), String> {
    let path = root.join(relative);
    let meta = fs::symlink_metadata(&path)
        .map_err(|error| format!("backup failed: lstat {}: {error}", path.display()))?;
    if meta.file_type().is_symlink() {
        // The writer neither archives nor follows symlinks; neither does the
        // approval bind one.
        return Ok(());
    }
    if meta.is_dir() {
        let mut names = fs::read_dir(&path)
            .map_err(|error| format!("backup failed: open {}: {error}", path.display()))?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("backup failed: open {}: {error}", path.display()))?;
        names.sort_by(|left, right| left.as_encoded_bytes().cmp(right.as_encoded_bytes()));
        for name in names {
            collect_token_members(root, &relative.join(name), members)?;
        }
        return Ok(());
    }
    let label = relative.to_string_lossy().replace('\\', "/");
    members.push(OptInMember::of(&label, &meta));
    Ok(())
}

/// Reads every opt-in member **once**, after the grant, and verifies it against
/// the record the approval bound.
///
/// The stat record is checked before the read and again after it, so a file that
/// changed between the prompt and the read — or while it was read — fails closed
/// with `config_changed` and no archive. The returned bytes are the bytes the
/// archive is written from: the writer never re-reads these paths (review
/// S17-I2).
///
/// # Errors
/// `config_changed: member <label> changed after the approval`, or one read
/// failure.
pub fn snapshot(root: &Path, plan: &BackupPlan) -> Result<Vec<MemberSnapshot>, String> {
    let mut captured = Vec::with_capacity(plan.opt_in.len());
    for member in &plan.opt_in {
        let path = root.join(&member.label);
        let before = fs::symlink_metadata(&path)
            .map_err(|error| format!("backup failed: lstat {}: {error}", path.display()))?;
        if !before.is_file() || OptInMember::of(&member.label, &before) != *member {
            return Err(changed(&member.label));
        }
        test_mutation_hook(root, &member.label);
        let bytes = fs::read(&path)
            .map_err(|error| format!("backup failed: open {}: {error}", path.display()))?;
        OPT_IN_CONTENT_READS.fetch_add(1, Ordering::Relaxed);
        let after = fs::symlink_metadata(&path)
            .map_err(|error| format!("backup failed: lstat {}: {error}", path.display()))?;
        if OptInMember::of(&member.label, &after) != *member
            || u64::try_from(bytes.len()).ok() != Some(member.len())
        {
            return Err(changed(&member.label));
        }
        captured.push(MemberSnapshot {
            relative: member.label.clone(),
            bytes,
            stat: member.stat,
        });
    }
    Ok(captured)
}

fn changed(label: &str) -> String {
    format!("config_changed: member {label} changed after the approval; no archive was written")
}

/// Test-only drift hook (review S17-I2).
///
/// Only the memory-keyring guard enables it: the named member is rewritten
/// between its pre-read stat check and the read, which is exactly the window the
/// snapshot rule closes. It never runs without `SYMVAULT_TEST_KEYRING=memory`.
fn test_mutation_hook(root: &Path, label: &str) {
    if std::env::var("SYMVAULT_TEST_KEYRING").as_deref() != Ok("memory") {
        return;
    }
    let Ok(target) = std::env::var("SYMVAULT_TEST_MUTATE_BACKUP_MEMBER") else {
        return;
    };
    if target == label {
        let _ = fs::write(
            root.join(label),
            format!("test-hook: {label} rewritten after the approval\n"),
        );
    }
}

/// The plaintext secret-bearing keys of the config the snapshot carries.
///
/// This is a **content** decision, so it runs only after the grant and only on
/// the captured bytes. `--include-config` refuses plaintext secrets and points at
/// the migration; `--include-secrets` accepts them and reports them so the
/// warning can name the keys. A document the classifier cannot parse is refused
/// too: it cannot be proven clean.
///
/// # Errors
/// `config_has_secrets` (exit 1) naming the keys, or nothing.
pub fn config_secret_keys(
    options: BackupOptions,
    snapshot: &[MemberSnapshot],
) -> Result<Vec<String>, String> {
    if !options.members().includes_config() {
        return Ok(Vec::new());
    }
    let Some(config) = snapshot
        .iter()
        .find(|member| member.relative == "config.yaml")
    else {
        return Ok(Vec::new());
    };
    let keys = gitpolicy::secret_bearing_config_keys(&config.bytes);
    if options.include_secrets {
        return Ok(keys.unwrap_or_default());
    }
    match keys {
        Some(keys) if keys.is_empty() => Ok(Vec::new()),
        Some(keys) => Err(format!(
            "config_has_secrets: config.yaml holds plaintext secret values that the vault does \
             not encrypt ({}). Store them as symvault:// references (`symvault config \
             migrate-secrets`), or include them deliberately with --include-secrets.",
            keys.join(", ")
        )),
        None => Err(
            "config_has_secrets: config.yaml cannot be analysed for secret-bearing keys, so it \
             cannot be proven free of plaintext secrets; resolve that first or include it \
             deliberately with --include-secrets."
                .to_owned(),
        ),
    }
}

/// What the ordered backup needs from the value gate.
///
/// Kept as a seam so the ordering itself is testable: the regression for review
/// S17-I1 drives a refusing approval and proves no member content was read.
pub trait BackupApproval {
    /// One `backup_secrets` approval over the planned member set.
    ///
    /// # Errors
    /// The already-reported refusal string.
    fn approve(&self, plan: &BackupPlan) -> Result<(), String>;

    /// The fail-closed audit row, written once the bytes are fixed and before
    /// the first archive byte.
    ///
    /// # Errors
    /// The already-reported refusal string.
    fn release(&self, plan: &BackupPlan) -> Result<(), String>;
}

/// The ordered opt-in backup (design §5.9.1; reviews S17-I1/S17-I2).
///
/// 1. [`plan`]: names and stat identity only;
/// 2. one approval over that exact member set;
/// 3. [`snapshot`]: the single content read, verified against the approval;
/// 4. [`config_secret_keys`]: the content policy (`config_has_secrets`);
/// 5. the release row, which fails closed;
/// 6. [`execute`]: the archive, written from the snapshot.
///
/// A default backup skips 1–5's gate and behaves exactly as Go's.
///
/// # Errors
/// Any of the steps' errors, unchanged.
pub fn run<A: BackupApproval + ?Sized>(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
    options: BackupOptions,
    approval: &A,
) -> Result<BackupReport, String> {
    let plan = plan(root, options)?;
    if plan.is_empty() {
        return execute(root, destination, exclude_git, &plan, &[], Vec::new());
    }
    approval.approve(&plan)?;
    let snapshot = snapshot(root, &plan)?;
    let keys = config_secret_keys(options, &snapshot)?;
    approval.release(&plan)?;
    execute(root, destination, exclude_git, &plan, &snapshot, keys)
}

/// Writes the archive a plan describes, plus its manifest.
///
/// A failure of an **opt-in** archive removes the partial archive and manifest:
/// the approval did not cover what was written, so nothing may be left behind
/// for a later restore (reviews S17-I2 and S17-F1). That includes the empty-plan
/// race — a switch was given, nothing existed at plan time, and a member
/// appeared during the write — because `requests_opt_in` is about the switch,
/// not about the plan's size. A default backup keeps Go's observable behaviour —
/// a walk or read failure leaves the members written so far — because no
/// approval covers it and the recorded oracle pins that shape.
///
/// # Errors
/// The writer's `backup failed: ...`.
pub fn execute(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
    plan: &BackupPlan,
    snapshot: &[MemberSnapshot],
    config_secret_keys: Vec<String>,
) -> Result<BackupReport, String> {
    match backup_writer::backup_with_snapshot(
        root,
        destination,
        exclude_git,
        plan.members,
        snapshot,
    ) {
        Ok(archive) => Ok(BackupReport {
            archive,
            config_secret_keys,
        }),
        Err(error) => {
            if plan.members.requests_opt_in() {
                discard_partial(destination);
            }
            Err(format!("backup failed: {error}"))
        }
    }
}

/// Removes the archive and manifest a failed write left behind.
fn discard_partial(destination: &Path) {
    let mut name = destination.as_os_str().to_owned();
    if !name.as_encoded_bytes().ends_with(b".tar.gz") {
        name.push(".tar.gz");
    }
    let path = PathBuf::from(name);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(backup_writer::manifest_path(&path));
}

/// The `restore` switches (design §5.9.1; slice S17).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestoreOptions {
    /// `--with-config`: write an archived `config.yaml` over the local one.
    pub with_config: bool,
    /// `--with-secrets`: implies `--with-config`, and additionally writes the
    /// archived `mcp-token*` stores.
    pub with_secrets: bool,
}

/// What a restore does with one archived member (review S17-C1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemberDecision {
    /// Write it: legitimate vault content, or an opt-in class that was asked for.
    Write,
    /// Leave local state alone and report the member: an opt-in class whose
    /// switch is not set.
    Skip(&'static str),
    /// Refuse the whole archive: denied control state or something that is not
    /// vault content. The string is the reason shown in the report.
    Reject(String),
}

/// The reason a member is skipped, for [`restore_warnings`].
pub const SKIP_CONFIG: &str = "config";
/// The reason a member is skipped, for [`restore_warnings`].
pub const SKIP_TOKENS: &str = "agent-tokens";

impl RestoreOptions {
    /// Whether the Go-parity extraction pass writes `relative`.
    ///
    /// This is the *skip* predicate of `archive::restore_skipping`: only an
    /// opt-in class whose switch is off is left alone. The allow-list refusal is
    /// [`RestoreOptions::decision`] plus [`restore_backup`], which validates the
    /// whole archive before this predicate is ever consulted.
    #[must_use]
    pub fn allows(&self, relative: &str) -> bool {
        !matches!(self.decision(relative), MemberDecision::Skip(_))
    }

    /// The allow-list decision for one archived member.
    ///
    /// The list is the default archive's own rule — `identity.age`, `manifest.age`
    /// and the `entries`/`versions`/`templates` subtrees — plus exactly the root
    /// config document and root agent-token stores a switch asks for. The deny
    /// list is applied to every component first, so a nested `entries/config.yaml`
    /// or a restored `.config-secret-migration.json` is refused, not skipped.
    #[must_use]
    pub fn decision(&self, relative: &str) -> MemberDecision {
        if let Some(class) = gitpolicy::deny_class_any_component(relative) {
            if gitpolicy::is_config_document(relative) {
                return if self.with_config || self.with_secrets {
                    MemberDecision::Write
                } else {
                    MemberDecision::Skip(SKIP_CONFIG)
                };
            }
            if gitpolicy::is_agent_token_store(relative) {
                return if self.with_secrets {
                    MemberDecision::Write
                } else {
                    MemberDecision::Skip(SKIP_TOKENS)
                };
            }
            return MemberDecision::Reject(format!("denied state ({class})"));
        }
        if backup_writer::is_default_backup_member(Path::new(relative)) {
            return MemberDecision::Write;
        }
        MemberDecision::Reject("not vault content".to_owned())
    }
}

/// The stderr lines for the members the restore left alone.
#[must_use]
pub fn restore_warnings(skipped: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    let configs: Vec<&str> = skipped
        .iter()
        .map(String::as_str)
        .filter(|path| gitpolicy::is_config_document(path))
        .collect();
    if !configs.is_empty() {
        lines.push(format!(
            "Warning: the archive carries {}; it was not written (restore it with \
             --with-config).",
            configs.join(", ")
        ));
    }
    let tokens: Vec<&str> = skipped
        .iter()
        .map(String::as_str)
        .filter(|path| gitpolicy::is_agent_token_store(path))
        .collect();
    if !tokens.is_empty() {
        lines.push(format!(
            "Warning: the archive carries agent tokens ({}); they were not written (restore \
             them with --with-secrets).",
            tokens.join(", ")
        ));
    }
    lines
}

/// The report for an archive the allow-list refused.
///
/// One line per refused member with its reason, then the explicit statement that
/// nothing was written: a rejected archive is reported, never silently skipped
/// (review S17-C1). Paths and class names only — never a value.
#[must_use]
pub fn refusal_report(rejected: &[(String, String)]) -> String {
    let mut text = format!(
        "restore failed: refused archive: {} member(s) are not vault content or are denied \
         state\n",
        rejected.len()
    );
    for (path, reason) in rejected {
        text.push_str(&format!("  - {path}: {reason}\n"));
    }
    text.push_str("No file was written.");
    text
}

/// The Go default: nothing opt-in is written over local state.
///
/// # Errors
/// [`restore_with`]'s errors, unchanged.
#[allow(dead_code)] // used by the restore contract targets
pub fn restore(root: &Path, source: &Path) -> Result<(), String> {
    restore_members(root, source, RestoreOptions::default()).map(|_| ())
}

/// `restore` with the design's opt-in write policy, and no allow-list.
///
/// This is the Go-parity primitive: it writes every member the policy does not
/// skip, which is what the recorded Go corpus replays. The user-facing command
/// goes through [`restore_backup`], which validates the whole archive against the
/// allow-list first (review S17-C1).
///
/// Returns the members it left alone — never silently: the caller reports them.
///
/// # Errors
/// The archive's error text, prefixed `restore failed: `.
#[allow(dead_code)] // the Go-parity primitive the recorded corpus replays
pub fn restore_with(
    root: &Path,
    source: &Path,
    options: RestoreOptions,
) -> Result<Vec<String>, String> {
    restore_members(root, source, options)
}

/// The vault restore: validate the whole archive, then extract it.
///
/// Three things happen before the first byte is written (review S17-C1):
///
/// 1. the archive is captured **once** into a private, unlinked file whose
///    digest is verified (review S17-F4), so validation and extraction read the
///    same immutable bytes — a path replaced between the two passes cannot plant
///    content;
/// 2. [`archive::scan_file`] validates every header — traversal, absolute paths,
///    unsupported/symlink/hardlink/device entries, the size caps and duplicate
///    members — so a malformed archive cannot be half-applied;
/// 3. every member must be on the allow-list ([`RestoreOptions::decision`]); a
///    single denied or foreign member refuses the whole archive with
///    [`refusal_report`], and the archive must carry `identity.age`, the file
///    that makes it a vault.
///
/// An archive that fails any step leaves the target byte-identical.
///
/// # Errors
/// `restore failed: ...`; the refusal report names every rejected member.
pub fn restore_backup(
    root: &Path,
    source: &Path,
    options: RestoreOptions,
) -> Result<Vec<String>, String> {
    restore_backup_with_hook(root, source, options, &|_| {})
}

/// [`restore_backup`] with a seam that runs after the whole archive has been
/// validated and before the first target byte is written.
///
/// The seam exists for the S17-F4 regression: the test replaces the archive path
/// between the two passes and proves the extraction still reads the captured
/// bytes. Product code passes a no-op.
///
/// # Errors
/// [`restore_backup`]'s errors, unchanged.
pub fn restore_backup_with_hook(
    root: &Path,
    source: &Path,
    options: RestoreOptions,
    after_validation: &dyn Fn(&Path),
) -> Result<Vec<String>, String> {
    fs::metadata(source).map_err(|error| {
        format!(
            "archive not found: stat {}: {}",
            source.display(),
            archive::go_reason(&error)
        )
    })?;
    let initial_state = symvault_store::vault_bootstrap_state(root);
    let spool = archive::ArchiveSpool::capture(source)
        .map_err(|error| format!("restore failed: {error}"))?;
    let members = spool
        .scan(source)
        .map_err(|error| format!("restore failed: {error}"))?;
    let mut rejected = Vec::new();
    for member in &members {
        if let MemberDecision::Reject(reason) = options.decision(&member.path) {
            rejected.push((member.path.clone(), reason));
        }
    }
    if !rejected.is_empty() {
        return Err(refusal_report(&rejected));
    }
    refuse_unmarked_pseudonymized_archive(&members, &options)?;
    if !members
        .iter()
        .any(|member| member.path == "identity.age" && !member.directory)
    {
        return Err("restore failed: missing required file: identity.age".to_owned());
    }
    after_validation(source);
    // Validation stays outside the write transaction. Fresh targets and
    // replacements then share the same lock through reconciliation.
    let lock = restore_lock(root, initial_state)?;
    let outcome = spool
        .restore(source, lock.root(), true, |relative| {
            !options.allows(relative)
        })
        .map_err(|error| format!("restore failed: {error}"))?;
    finish_restore(lock.root(), root, outcome)
}

fn restore_lock(
    root: &Path,
    initial_state: symvault_store::VaultBootstrapState,
) -> Result<symvault_store::VaultWriteLock, String> {
    archive::prepare_restore_destination(root)
        .map_err(|error| format!("restore failed: {error}"))?;
    let lock = symvault_store::VaultWriteLock::acquire(root)
        .map_err(|error| format!("restore failed: cannot lock the vault: {error}"))?;
    if symvault_store::vault_bootstrap_state(lock.root()) != initial_state {
        return Err(
            "restore failed: destination was initialized while preparing the restore".to_owned(),
        );
    }
    Ok(lock)
}

fn restore_members(
    root: &Path,
    source: &Path,
    options: RestoreOptions,
) -> Result<Vec<String>, String> {
    fs::metadata(source).map_err(|error| {
        format!(
            "archive not found: stat {}: {}",
            source.display(),
            archive::go_reason(&error)
        )
    })?;
    let initial_state = symvault_store::vault_bootstrap_state(root);
    let lock = restore_lock(root, initial_state)?;
    let outcome = archive::restore_skipping(source, lock.root(), true, |relative| {
        // Even a legacy archive cannot replace the inode we are locking.
        relative.eq_ignore_ascii_case(".lock") || !options.allows(relative)
    })
    .map_err(|error| format!("restore failed: {error}"))?;
    finish_restore(lock.root(), root, outcome)
}

/// Refuses a legacy archive whose opaque entry names cannot be explained by
/// layout metadata. Structural detection is deliberately conservative: it is
/// only a refusal, never a layout rewrite. `--with-config` is the recovery path
/// because the archived config is authoritative when it is explicitly asked
/// for; `finish_restore` still validates that config against the files.
fn refuse_unmarked_pseudonymized_archive(
    members: &[symvault_sync::archive::ScannedMember],
    options: &RestoreOptions,
) -> Result<(), String> {
    if members
        .iter()
        .any(|member| member.path == symvault_store::LAYOUT_METADATA_FILE)
        || options.allows("config.yaml")
    {
        return Ok(());
    }
    if members
        .iter()
        .any(|member| symvault_store::pseudonymized_entry_shape(Path::new(&member.path)))
    {
        return Err(format!(
            "restore failed: archive has pseudonymized entry names but no {} marker; \
             open the original vault once with this version to publish the marker and back it up again, \
             or restore with --with-config to supply the authoritative config",
            symvault_store::LAYOUT_METADATA_FILE
        ));
    }
    Ok(())
}

/// The checks every restore makes once its members are written.
///
/// Design §5.9.1: the default archive carries no `config.yaml`, so restore
/// accepts its absence and writes a minimal config with no `security` block —
/// which resolves to `required` on macOS (D2). An existing target config is
/// never overwritten by the minimal one. The identity is checked first so a
/// restore that cannot succeed writes nothing.
fn finish_restore(
    root: &Path,
    requested_root: &Path,
    outcome: archive::RestoreOutcome,
) -> Result<Vec<String>, String> {
    fs::metadata(root.join("identity.age"))
        .map_err(|_| "restore failed: missing required file: identity.age".to_owned())?;
    let config = root.join("config.yaml");
    if fs::metadata(&config).is_err() {
        let minimal = format!(
            "vault_dir: {}\n",
            yaml_single_quoted(&requested_root.to_string_lossy())
        );
        write_private_file(&config, minimal.as_bytes())
            .map_err(|error| format!("restore failed: write config.yaml: {error}"))?;
    }
    fs::metadata(&config)
        .map_err(|_| "restore failed: missing required file: config.yaml".to_owned())?;
    let config_bytes =
        fs::read(&config).map_err(|error| format!("restore failed: read config.yaml: {error}"))?;
    let flagged = symvault_core::config::Config::load_from_bytes(&config_bytes)
        .is_ok_and(|parsed| parsed.vault.is_some_and(|vault| vault.pseudonymize_paths));
    let marked = symvault_store::layout_metadata_pseudonymizes(root) == Some(true);
    // A default archive excludes config.yaml. Its non-secret layout marker is
    // the only place that records a pseudonymized namespace; without the flag
    // the restored vault would list HMAC names as logical paths (int7 I-3).
    if marked && !flagged {
        let restored = with_pseudonymize_layout(&config_bytes);
        write_private_file(&config, &restored)
            .map_err(|error| format!("restore failed: write config.yaml: {error}"))?;
    }
    // The reverse repair is a write path too: an archived config that names
    // opaque paths gets a marker so later backups carry the layout.
    if flagged && !marked {
        symvault_store::publish_layout_metadata(root)
            .map_err(|error| format!("restore failed: publish layout metadata: {error}"))?;
    }
    if !flagged
        && !marked
        && symvault_store::store_looks_pseudonymized(root)
            .map_err(|error| format!("restore failed: inspect entry layout: {error}"))?
    {
        return Err(format!(
            "restore failed: pseudonymized entry names without layout metadata; \
             restore with --with-config or use a backup that carries {}",
            symvault_store::LAYOUT_METADATA_FILE
        ));
    }
    fs::metadata(root.join("entries"))
        .map_err(|_| "restore failed: missing entries directory".to_owned())?;
    Ok(outcome.skipped)
}

/// Adds `vault.pseudonymize_paths: true` to a restored config without dropping
/// the other sections. A minimal restore config gets a `vault:` mapping; an
/// archived one gets a line in its existing mapping.
pub fn with_pseudonymize_layout(bytes: &[u8]) -> Vec<u8> {
    const FLAG: &str = "  pseudonymize_paths: true\n";
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if let Some(index) = lines
        .iter()
        .position(|line| line.trim_start().starts_with("vault:"))
    {
        if lines[index].trim_end().ends_with("{}") {
            lines[index] = "vault:";
        }
        lines.insert(index + 1, FLAG.trim_end_matches('\n'));
    } else {
        lines.insert(0, "vault:");
        lines.insert(1, FLAG.trim_end_matches('\n'));
    }
    let mut output = lines.join("\n");
    output.push('\n');
    output.into_bytes()
}

/// A YAML single-quoted scalar, which needs no escaping beyond `'` doubling.
pub fn yaml_single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Writes `bytes` to `path` with mode 0600 (restore writes a config the vault
/// did not have).
pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
