//! Go-faithful `admin.CreateBackup` writer, shared by the `backup` command and
//! the pre-mutation data-safety gate.
//!
//! The archive is created in place (`O_CREATE|O_WRONLY|O_TRUNC`, 0600 only for
//! a new file), missing parent directories are made with mode 0700, and a walk
//! or read failure leaves the members written so far in the archive.
use crate::archive;
use flate2::{Compression, write::GzEncoder};
use std::{
    cell::{Cell, RefCell},
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    rc::Rc,
};
use tar::{Builder, EntryType, Header};

/// Which vault paths an archive may contain (design §5.9.1, D11; slice S17).
///
/// The default is the vault's own encrypted content only. Two classes of
/// unencrypted local state can be added deliberately: the vault's config
/// document and the agent token stores. Both are opt-in switches on `backup`
/// that print a warning, and both are also what `restore` refuses to write
/// without its matching `--with-*` flag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackupMembers {
    /// Every regular file under the vault root, as Go's `admin.CreateBackup`
    /// walks it. The pre-mutation data-safety copy uses this: a rollback must
    /// be able to restore `config.yaml` and everything else it replaced.
    everything: bool,
    /// `config.yaml` (opt-in `backup --include-config`).
    config: bool,
    /// The agent token stores `mcp-token*`, `mcp-tokens.json`, `mcp-tokens/**`
    /// (opt-in `backup --include-agent-tokens`).
    agent_tokens: bool,
}

/// The class names an archive manifest records (design §5.9.1). Stable strings:
/// tests, `doctor`-style reporting and the manifest file use them verbatim.
pub const CLASS_VAULT: &str = "vault";
pub const CLASS_CONFIG: &str = "config";
pub const CLASS_AGENT_TOKENS: &str = "agent-tokens";

impl BackupMembers {
    /// Every regular file under the vault root (the data-safety rollback copy).
    #[must_use]
    pub const fn everything() -> Self {
        Self {
            everything: true,
            config: false,
            agent_tokens: false,
        }
    }

    /// The documented default: the allow-list below, nothing else.
    #[must_use]
    pub const fn default_allow_list() -> Self {
        Self {
            everything: false,
            config: false,
            agent_tokens: false,
        }
    }

    /// Adds the vault's config document (`backup --include-config`).
    #[must_use]
    pub const fn with_config(mut self, include: bool) -> Self {
        self.config = include;
        self
    }

    /// Adds the agent token stores (`backup --include-agent-tokens`).
    #[must_use]
    pub const fn with_agent_tokens(mut self, include: bool) -> Self {
        self.agent_tokens = include;
        self
    }

    /// Whether the config document class was requested.
    #[must_use]
    pub const fn includes_config(self) -> bool {
        self.config
    }

    /// Whether the agent token class was requested.
    #[must_use]
    pub const fn includes_agent_tokens(self) -> bool {
        self.agent_tokens
    }

    /// Whether this rule writes an archive manifest: exactly when a class beyond
    /// the default was requested, so a default archive's observable side effects
    /// stay those Go produced.
    #[must_use]
    pub const fn wants_manifest(self) -> bool {
        !self.everything && (self.config || self.agent_tokens)
    }

    /// Whether a vault-relative path is a member of this archive.
    ///
    /// The order matters (review S17-C2): the explicit opt-in classes are
    /// exactly the **root** config document and the **root** agent-token stores,
    /// and they are checked first because they are deny-listed by design — that
    /// is what the switch overrides. Everything else is refused as soon as any
    /// component is on the deny-list, so a nested `entries/config.yaml` or
    /// `templates/api.token` can never ride along inside an allowed subtree.
    #[must_use]
    pub fn is_member(self, relative: &Path) -> bool {
        if self.everything {
            return true;
        }
        let text = relative_text(relative);
        if self.config && crate::gitpolicy::is_config_document(&text) {
            return true;
        }
        if self.agent_tokens && crate::gitpolicy::is_agent_token_store(&text) {
            return true;
        }
        if crate::gitpolicy::deny_class_any_component(&text).is_some() {
            return false;
        }
        is_default_backup_member(relative)
    }

    /// Whether a directory may contain members. The default rule cannot decide
    /// from a directory name alone whether it holds legacy entry files (a
    /// pre-v4 vault stores an entry at its ascii path plus `.age`, at any
    /// depth), so the walk descends into every directory the deny list allows
    /// and lets [`BackupMembers::is_member`] pick the members (review S17-F2).
    /// The token class is a subtree for the same reason. A denied directory is
    /// never entered, so its subtree is pruned rather than filtered file by
    /// file.
    #[must_use]
    pub fn descends(self, relative: &Path) -> bool {
        if self.everything {
            return true;
        }
        let text = relative_text(relative);
        if self.agent_tokens && crate::gitpolicy::is_agent_token_store(&text) {
            return true;
        }
        if self.config && crate::gitpolicy::is_config_document(&text) {
            return false;
        }
        if crate::gitpolicy::deny_class_any_component(&text).is_some() {
            return false;
        }
        true
    }

    /// Whether an opt-in class was requested, so the member set is **closed**
    /// (review S17-F1): the archive carries exactly the members the approval
    /// named, and any opt-in member found at write time without a captured
    /// snapshot aborts instead of being read.
    #[must_use]
    pub const fn requests_opt_in(self) -> bool {
        !self.everything && (self.config || self.agent_tokens)
    }

    /// The class of an opt-in member path, when a switch admits it.
    #[must_use]
    pub fn opt_in_class(self, relative: &Path) -> Option<&'static str> {
        if self.everything {
            return None;
        }
        let text = relative_text(relative);
        if self.config && crate::gitpolicy::is_config_document(&text) {
            return Some(CLASS_CONFIG);
        }
        if self.agent_tokens && crate::gitpolicy::is_agent_token_store(&text) {
            return Some(CLASS_AGENT_TOKENS);
        }
        None
    }
}

/// A vault-relative path as the policy spells it: forward slashes, no `./`.
fn relative_text(relative: &Path) -> String {
    relative
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_owned()
}

/// What one archive carries (design §5.9.1; slice S17).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BackupArchive {
    /// The archive path, after the `.tar.gz` suffix was added.
    pub path: PathBuf,
    /// The manifest of included classes, when an opt-in class was requested.
    pub manifest: Option<PathBuf>,
    /// The classes the archive actually carries, in the fixed order
    /// [`CLASS_VAULT`], [`CLASS_CONFIG`], [`CLASS_AGENT_TOKENS`].
    pub classes: Vec<&'static str>,
    /// The members written, in walk order (directories included).
    pub members: Vec<String>,
}

impl BackupArchive {
    /// The members of one class, in walk order.
    #[must_use]
    pub fn members_of_class(&self, class: &str) -> Vec<&str> {
        self.members
            .iter()
            .map(String::as_str)
            .filter(|member| member_class(member) == class)
            .collect()
    }
}

/// The class a member path belongs to.
#[must_use]
pub fn member_class(member: &str) -> &'static str {
    if crate::gitpolicy::is_config_document(member) {
        CLASS_CONFIG
    } else if crate::gitpolicy::is_agent_token_store(member) {
        CLASS_AGENT_TOKENS
    } else {
        CLASS_VAULT
    }
}

/// The class list of one archive, in the documented order. The vault class is
/// always named: the archive is a vault archive even when it holds no entry.
#[must_use]
pub fn classes_of(members: &[String]) -> Vec<&'static str> {
    let mut classes = vec![CLASS_VAULT];
    for class in [CLASS_CONFIG, CLASS_AGENT_TOKENS] {
        if members.iter().any(|member| member_class(member) == class) {
            classes.push(class);
        }
    }
    classes
}

/// The default backup member rule (design §5.9.1; review S17-F2).
///
/// The archive is allow-list based: a path is included only when it is vault
/// content. The content directories travel whole (`entries`, `versions`,
/// `templates`), and the rest is **derived from the store's own enumeration**
/// ([`symvault_store::is_enumerated_content`]) rather than spelt out again:
///
/// * `identity.age` and `manifest.age`, the two vault files every archive
///   needs;
/// * every entry in either layout — `entries/**` and the legacy `*.age` name at
///   any depth, which `Store::entry_candidates` reads;
/// * `recipients.txt`, the multi-recipient authority `device accept`/`revoke`
///   and zero-key recovery read.
///
/// The deny list is applied here as well, so a direct caller (the recorded
/// replay's projection, the restore policy) cannot admit `entries/config.yaml`
/// or a conflict copy by asking this function alone.
#[must_use]
pub fn is_default_backup_member(relative: &Path) -> bool {
    let text = relative.to_string_lossy().replace('\\', "/");
    let text = text.trim_start_matches("./").trim_matches('/');
    if text.is_empty() {
        return true;
    }
    if crate::gitpolicy::deny_class_any_component(text).is_some() {
        return false;
    }
    let first = text.split('/').next().unwrap_or(text);
    if matches!(first, "entries" | "versions" | "templates") {
        return true;
    }
    matches!(text, "identity.age" | "manifest.age")
        || text == symvault_store::LAYOUT_METADATA_FILE
        || symvault_store::is_enumerated_content(Path::new(text))
}

/// `backup` command semantics: a `.tar.gz` suffix is appended when missing and
/// failures read `backup failed: ...`.
///
/// # Errors
/// Go's error text.
pub fn backup(root: &Path, destination: &Path, exclude_git: bool) -> Result<PathBuf, String> {
    backup_with(
        root,
        destination,
        exclude_git,
        BackupMembers::default_allow_list(),
    )
    .map(|archive| archive.path)
    .map_err(|error| format!("backup failed: {error}"))
}

/// The stat identity of one member: what an approval binds without reading its
/// content (review S17-I1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberStat {
    /// File length.
    pub len: u64,
    /// Permission bits.
    pub mode: u32,
    /// Modification time in nanoseconds since the epoch.
    pub modified_ns: i128,
    /// Device of the file.
    pub device: u64,
    /// Inode of the file.
    pub inode: u64,
}

impl MemberStat {
    /// The identity of one file, from metadata only.
    #[must_use]
    pub fn of(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                len: meta.len(),
                mode: meta.mode(),
                modified_ns: i128::from(meta.mtime()) * 1_000_000_000
                    + i128::from(meta.mtime_nsec()),
                device: meta.dev(),
                inode: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                mode: 0,
                modified_ns: 0,
                device: 0,
                inode: 0,
            }
        }
    }
}

/// One opt-in member's exact bytes, captured **once** after the approval.
///
/// The writer archives these bytes instead of reading the path again (review
/// S17-I2): what was verified against the approval is what the archive carries.
/// `stat` is the identity the bytes were read under; the writer re-checks it, so
/// a member that changed or disappeared after the capture aborts the backup
/// instead of producing an archive nobody approved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberSnapshot {
    /// The vault-relative member path.
    pub relative: String,
    /// The exact bytes captured after the grant.
    pub bytes: Vec<u8>,
    /// The stat identity the bytes were read under.
    pub stat: MemberStat,
}

/// `backup` with an explicit member rule, and the manifest of the classes the
/// archive carries (design §5.9.1, slice S17).
///
/// The manifest beside the archive exists only when a class beyond the default
/// was requested ([`BackupMembers::wants_manifest`]); a default backup writes
/// the archive and nothing else, exactly as before.
///
/// # Errors
/// Go's error text, without the `backup failed: ` prefix.
pub fn backup_with(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
    members: BackupMembers,
) -> Result<BackupArchive, String> {
    backup_with_snapshot(root, destination, exclude_git, members, &[])
}

/// [`backup_with`] over the exact bytes an approval bound.
///
/// Every regular member named in `snapshot` is written from those bytes, never
/// from a fresh read of the path; a member that changed size or vanished after
/// the capture fails the walk, so no archive is produced from unapproved bytes.
///
/// # Errors
/// Go's error text, without the `backup failed: ` prefix.
pub fn backup_with_snapshot(
    root: &Path,
    destination: &Path,
    exclude_git: bool,
    members: BackupMembers,
    snapshot: &[MemberSnapshot],
) -> Result<BackupArchive, String> {
    let mut destination = destination.as_os_str().to_owned();
    if !destination.as_encoded_bytes().ends_with(b".tar.gz") {
        destination.push(".tar.gz");
    }
    let path = PathBuf::from(destination);
    let written = create_backup_collecting(root, &path, exclude_git, members, snapshot)?;
    let classes = classes_of(&written);
    let manifest = if members.wants_manifest() {
        Some(write_manifest(&path, &classes, &written)?)
    } else {
        None
    };
    Ok(BackupArchive {
        path,
        manifest,
        classes,
        members: written,
    })
}

/// The writer under the tar builder. After `closed` is set, writes are
/// swallowed: Go's deferred `tar.Writer.Close` refuses to write the footer when
/// an entry is unfinished, while the Rust builder would append it on drop.
struct Gate {
    gzip: Rc<RefCell<Option<GzEncoder<fs::File>>>>,
    closed: Rc<Cell<bool>>,
}

impl Write for Gate {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.closed.get() {
            return Ok(bytes.len());
        }
        match self.gzip.borrow_mut().as_mut() {
            Some(gzip) => gzip.write(bytes),
            None => Ok(bytes.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.gzip.borrow_mut().as_mut() {
            Some(gzip) if !self.closed.get() => gzip.flush(),
            _ => Ok(()),
        }
    }
}

/// `filepath.Dir` for a Unix path.
fn go_dir(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_encoded_bytes();
    let end = bytes
        .iter()
        .rposition(|byte| *byte == b'/')
        .map_or(0, |index| index + 1);
    PathBuf::from(unix_os_string(archive::go_path_clean(&bytes[..end])))
}

#[cfg(unix)]
fn unix_os_string(bytes: Vec<u8>) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(bytes)
}

#[cfg(not(unix))]
fn unix_os_string(bytes: Vec<u8>) -> std::ffi::OsString {
    String::from_utf8_lossy(&bytes).into_owned().into()
}

/// `os.MkdirAll(path, 0700)`; on failure the offending path and Go's reason.
fn go_mkdir_all(path: &Path) -> Result<(), (PathBuf, String)> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => return Err((path.to_path_buf(), "not a directory".to_owned())),
        Err(_) => {}
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    while end > 0 && bytes[end - 1] != b'/' {
        end -= 1;
    }
    let parent = end.saturating_sub(1);
    if parent > 0 {
        go_mkdir_all(Path::new(&unix_os_string(bytes[..parent].to_vec())))?;
    }
    match make_private_dir(path) {
        Ok(()) => Ok(()),
        Err(error) => match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => Ok(()),
            _ => Err((path.to_path_buf(), archive::go_reason(&error))),
        },
    }
}

/// `os.MkdirAll(path, 0700)` with the failing path in the message.
///
/// # Errors
/// `mkdir <path>: <reason>`.
pub fn go_mkdir_all_private(path: &Path) -> Result<(), String> {
    go_mkdir_all(path).map_err(|(path, reason)| format!("mkdir {}: {reason}", path.display()))
}

fn make_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

#[allow(dead_code)] // the Go-shaped default writer of the data-safety path
pub fn create_backup(vault: &Path, archive_path: &Path, exclude_git: bool) -> Result<(), String> {
    create_backup_with(
        vault,
        archive_path,
        exclude_git,
        BackupMembers::everything(),
    )
}

/// The writer with an explicit member rule.
pub fn create_backup_with(
    vault: &Path,
    archive_path: &Path,
    exclude_git: bool,
    members: BackupMembers,
) -> Result<(), String> {
    create_backup_collecting(vault, archive_path, exclude_git, members, &[]).map(|_| ())
}

/// The writer with an explicit member rule, returning the members it wrote in
/// walk order (the archive manifest of slice S17).
fn create_backup_collecting(
    vault: &Path,
    archive_path: &Path,
    exclude_git: bool,
    members: BackupMembers,
    snapshot: &[MemberSnapshot],
) -> Result<Vec<String>, String> {
    go_mkdir_all(&go_dir(archive_path)).map_err(|(path, reason)| {
        format!(
            "create backup directory: mkdir {}: {reason}",
            path.display()
        )
    })?;
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .create(true)
        .truncate(true)
        .write(true)
        .open(archive_path)
        .map_err(|error| {
            format!(
                "create archive: open {}: {}",
                archive_path.display(),
                archive::go_reason(&error)
            )
        })?;
    let gzip = Rc::new(RefCell::new(Some(GzEncoder::new(
        file,
        Compression::default(),
    ))));
    let closed = Rc::new(Cell::new(false));
    let mut builder = Builder::new(Gate {
        gzip: Rc::clone(&gzip),
        closed: Rc::clone(&closed),
    });
    // filepath.Walk reports a symlinked root as a symlink, which the callback
    // skips: the archive is then empty. A missing root fails the initial lstat.
    let walked = match fs::symlink_metadata(vault) {
        Err(error) => Err(format!(
            "lstat {}: {}",
            vault.display(),
            archive::go_reason(&error)
        )),
        Ok(meta) if meta.file_type().is_symlink() => match snapshot.first() {
            Some(member) => Err(format!(
                "member {} disappeared after the approval",
                member.relative
            )),
            None => Ok(Vec::new()),
        },
        Ok(_) => {
            let index: std::collections::BTreeMap<&str, &MemberSnapshot> = snapshot
                .iter()
                .map(|member| (member.relative.as_str(), member))
                .collect();
            let mut walk = Walk {
                root: vault,
                exclude_git,
                members,
                snapshot: &index,
                used: std::collections::BTreeSet::new(),
                builder: &mut builder,
                written: Vec::new(),
            };
            let outcome = walk.run(vault);
            // Every approved member must be in the archive: a member that
            // vanished between the approval and the write is a drift, not a
            // silently smaller archive (review S17-I2).
            let missing = index
                .keys()
                .find(|label| !walk.used.contains(**label))
                .map(|label| format!("member {label} disappeared after the approval"));
            outcome
                .and_then(|()| missing.map_or(Ok(()), Err))
                .map(|()| walk.written)
        }
    };
    // Go's deferred closers: the footer only when no entry is left unfinished,
    // then the gzip trailer; their errors are not reported.
    if walked.is_err() {
        closed.set(true);
    }
    let _ = builder.finish();
    drop(builder);
    if let Some(gzip) = gzip.borrow_mut().take() {
        let _ = gzip.finish();
    }
    walked
}

/// One walk of the vault: the sorted, pre-order `filepath.Walk` Go performed,
/// over the exact bytes an approval bound for the opt-in members.
struct Walk<'a> {
    root: &'a Path,
    exclude_git: bool,
    members: BackupMembers,
    snapshot: &'a std::collections::BTreeMap<&'a str, &'a MemberSnapshot>,
    used: std::collections::BTreeSet<String>,
    builder: &'a mut Builder<Gate>,
    written: Vec<String>,
}

impl Walk<'_> {
    /// Symlinks are neither archived nor followed. Excluded `.git*` entries are
    /// skipped but, as in Go (the callback returns nil, not `SkipDir`), their
    /// directories are still read.
    fn run(&mut self, dir: &Path) -> Result<(), String> {
        let open_error =
            |error: &io::Error| format!("open {}: {}", dir.display(), archive::go_reason(error));
        let mut names = fs::read_dir(dir)
            .map_err(|error| open_error(&error))?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| open_error(&error))?;
        names.sort_by(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));
        for name in names {
            let path = dir.join(&name);
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                format!("lstat {}: {}", path.display(), archive::go_reason(&error))
            })?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let relative = path.strip_prefix(self.root).unwrap_or(&path);
            let excluded =
                self.exclude_git && relative.as_os_str().as_encoded_bytes().starts_with(b".git");
            if !excluded && self.members.is_member(relative) {
                self.append(&path, relative, &meta)?;
                self.written.push(relative_text(relative));
            }
            if meta.is_dir() && self.members.descends(relative) {
                self.run(&path)?;
            }
        }
        Ok(())
    }

    fn append(&mut self, path: &Path, relative: &Path, meta: &fs::Metadata) -> Result<(), String> {
        let mut header = Header::new_gnu();
        header.set_metadata(meta);
        // Go's FileInfoHeader keeps the permission bits plus setuid/setgid/sticky;
        // the file-type bits live in the type flag only.
        header.set_mode(permission_bits(meta));
        if meta.is_dir() {
            header.set_entry_type(EntryType::Directory);
            header.set_size(0);
            return self
                .builder
                .append_data(&mut header, relative, io::empty())
                .map_err(|error| archive::go_reason(&error));
        }
        if !meta.is_file() {
            return Err(if is_socket(meta) {
                "archive/tar: sockets not supported".to_owned()
            } else {
                format!("archive/tar: unsupported file type for {}", path.display())
            });
        }
        header.set_entry_type(EntryType::Regular);
        let text = relative_text(relative);
        if let Some(class) = self.members.opt_in_class(relative) {
            // Review S17-F1: the approved member set is closed. An opt-in
            // member that exists at write time but was not in the plan (it
            // appeared, or was created after an empty plan, in the window
            // between the plan and the walk) was never approved and its content
            // was never read: abort instead of falling through to the plain
            // read below, which is how a config or token used to slip into an
            // archive without an approval or the plaintext policy.
            if !self.snapshot.contains_key(text.as_str()) {
                return Err(format!(
                    "member {text} ({class}) appeared after the approval"
                ));
            }
        }
        if let Some(snapshot) = self.snapshot.get(text.as_str()) {
            // The approved bytes, never a fresh read of the path. A stat change
            // since the capture means the file is not the one that was approved,
            // so the archive must not be produced at all.
            if MemberStat::of(meta) != snapshot.stat || meta.len() != snapshot.bytes.len() as u64 {
                return Err(format!("member {text} changed after the approval"));
            }
            header.set_size(snapshot.bytes.len() as u64);
            self.builder
                .append_data(&mut header, relative, snapshot.bytes.as_slice())
                .map_err(|error| archive::go_reason(&error))?;
            self.used.insert(text);
            return Ok(());
        }
        header.set_size(meta.len());
        match fs::File::open(path) {
            Ok(file) => self
                .builder
                .append_data(&mut header, relative, file)
                .map_err(|error| archive::go_reason(&error)),
            Err(error) => {
                // Go writes the header first and only then opens the file, so the
                // failed member's header stays in the archive.
                let _ = self.builder.append_data(&mut header, relative, io::empty());
                Err(format!(
                    "open {}: {}",
                    path.display(),
                    archive::go_reason(&error)
                ))
            }
        }
    }
}

/// The manifest path that belongs to an archive: `<archive>.manifest.json`
/// (design §5.9.1: the extra members are named in the manifest).
#[must_use]
pub fn manifest_path(archive: &Path) -> PathBuf {
    let mut name = archive.as_os_str().to_owned();
    name.push(".manifest.json");
    PathBuf::from(name)
}

/// Writes the archive manifest: the classes the archive carries and every member
/// path, 0600, beside the archive.
///
/// Paths and class names only — never a value, a length or a digest.
fn write_manifest(
    archive: &Path,
    classes: &[&'static str],
    members: &[String],
) -> Result<PathBuf, String> {
    let path = manifest_path(archive);
    let name = archive.file_name().map_or_else(
        || archive.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let document = serde_json::json!({
        "schema_version": 1,
        "archive": name,
        "classes": classes,
        "members": members,
    });
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&document)
            .map_err(|error| format!("write manifest: {error}"))?
    );
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|error| {
        format!(
            "write manifest: open {}: {}",
            path.display(),
            archive::go_reason(&error)
        )
    })?;
    file.write_all(bytes.as_bytes()).map_err(|error| {
        format!(
            "write manifest: write {}: {}",
            path.display(),
            archive::go_reason(&error)
        )
    })?;
    file.sync_all().map_err(|error| {
        format!(
            "write manifest: sync {}: {}",
            path.display(),
            archive::go_reason(&error)
        )
    })?;
    Ok(path)
}

#[cfg(unix)]
fn permission_bits(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn permission_bits(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}

#[cfg(unix)]
fn is_socket(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_socket()
}

#[cfg(not(unix))]
fn is_socket(_: &fs::Metadata) -> bool {
    false
}
