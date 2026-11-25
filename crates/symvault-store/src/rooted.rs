//! Unix root-relative traversal for mutation operations. Display paths are
//! diagnostic only; they are never used for Unix filesystem access here.

use std::{
    fs, io,
    path::{Component, Path},
};

use super::StoreError;

#[derive(Clone, Debug)]
pub(super) struct RootedEntry {
    pub relative: std::path::PathBuf,
    pub regular: bool,
}

fn validate_relative(path: &Path) -> Result<(), StoreError> {
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(StoreError::UnsafePath(path.display().to_string()));
    }
    Ok(())
}

pub(super) fn directory(
    root: &fs::File,
    relative: &Path,
    display: &Path,
    create: bool,
) -> Result<fs::File, StoreError> {
    use rustix::fs::{Mode, OFlags, fsync, mkdirat, openat};
    validate_relative(relative)?;
    let mut dir = root.try_clone().map_err(|source| StoreError::Read {
        path: display.to_path_buf(),
        source,
    })?;
    for part in relative.components() {
        let Component::Normal(name) = part else {
            continue;
        };
        let open = |parent: &fs::File| {
            openat(
                parent,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
        };
        let next = match open(&dir) {
            Ok(next) => next,
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                match mkdirat(&dir, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => fsync(&dir).map_err(|source| StoreError::Write {
                        path: display.to_path_buf(),
                        source: source.into(),
                    })?,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(source) => {
                        return Err(StoreError::Write {
                            path: display.to_path_buf(),
                            source: source.into(),
                        });
                    }
                }
                open(&dir).map_err(|source| StoreError::Read {
                    path: display.to_path_buf(),
                    source: source.into(),
                })?
            }
            Err(source) => {
                // `O_NOFOLLOW | O_DIRECTORY` on a symlink fails with ELOOP or
                // ENOTDIR depending on the platform; say what it is.
                if matches!(source, rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR)
                    && rustix::fs::statat(&dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|stat| {
                            rustix::fs::FileType::from_raw_mode(stat.st_mode)
                                == rustix::fs::FileType::Symlink
                        })
                {
                    return Err(StoreError::Symlink(display.to_path_buf()));
                }
                return Err(StoreError::Read {
                    path: display.to_path_buf(),
                    source: source.into(),
                });
            }
        };
        dir = fs::File::from(next);
    }
    Ok(dir)
}

/// Opens (creating if absent) the vault `.lock` file relative to the root handle.
///
/// This deliberately never issues a bare `openat(O_CREAT)` without `O_EXCL`.
/// On macOS (APFS, observed on Darwin 27.2) two concurrent `openat(dirfd, name,
/// O_CREAT)` calls on the same absent name make the losing call fail with
/// `ENOENT` instead of opening the file the winner just created (a probe with
/// two threads sharing one directory fd failed ~95 % of rounds; the path-based
/// `open` and `O_CREAT|O_EXCL` never did). The parent directory exists and
/// nothing in this crate unlinks the lock, so the `ENOENT` is an OS quirk, not a
/// product race. Creating with `O_EXCL` first (the loser gets a clean `EEXIST`)
/// and then opening the existing file without `O_CREAT` is race-free: it was
/// exercised with four concurrent openers for 3000 rounds without a failure.
/// The loop is bounded and only repeats if the lock vanishes between the two
/// steps.
pub(super) fn open_lock(root: &fs::File, display: &Path) -> Result<fs::File, StoreError> {
    use rustix::fs::{Mode, OFlags, openat};
    use rustix::io::Errno;
    let fail = |source: Errno| StoreError::Write {
        path: display.to_path_buf(),
        source: source.into(),
    };
    let mut last = Errno::NOENT;
    for _ in 0..8 {
        // `CLOEXEC` matters: a command that spawns a child while it holds the
        // lock (a git pull, an editor, an attachment's shred step) must not hand
        // the locked open file description to that child. Without it the child
        // keeps the lock alive past the parent's drop, and a child that works
        // on the vault itself waits on a lock it already owns (review fix-2 N4
        // found this with the write-transaction tests).
        match openat(
            root,
            ".lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(file) => return Ok(fs::File::from(file)),
            Err(Errno::EXIST) => {}
            Err(source) => return Err(fail(source)),
        }
        match openat(
            root,
            ".lock",
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(file) => return Ok(fs::File::from(file)),
            // Removed between the two calls: create it again.
            Err(Errno::NOENT) => last = Errno::NOENT,
            Err(source) => return Err(fail(source)),
        }
    }
    Err(fail(last))
}

pub(super) fn walk_from_with_limits(
    root: &fs::File,
    relative: &Path,
    display: &Path,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
) -> Result<Vec<RootedEntry>, StoreError> {
    let directory = directory(root, relative, display, false)?;
    let mut entries = Vec::new();
    let mut path_bytes = 0;
    // `display` names `relative` itself, while `walk_directory` joins entry
    // paths (which already start with `relative`) onto the vault root.
    let mut root_display = display.to_path_buf();
    for _ in relative.components() {
        root_display.pop();
    }
    walk_directory(
        &directory,
        relative,
        &root_display,
        &mut entries,
        &mut path_bytes,
        relative.components().count(),
        (max_depth, max_entries, false),
    )?;
    Ok(entries)
}

pub(super) fn walk_with_limits(
    root: &fs::File,
    display: &Path,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
) -> Result<Vec<RootedEntry>, StoreError> {
    walk_root(root, display, max_depth, max_entries, false)
}

/// Walks the vault root like Go's legacy entry scan (`listEntriesFast` with
/// `legacy`, `migrateLegacyEntries`): a directory named `.git` outside
/// `entries/` is reported but not descended into (`filepath.SkipDir`). Go
/// never enumerates the git object store, so its entry-count limit and its
/// view of a repository that `git` is rewriting concurrently (auto-gc removes
/// loose-object directories) must not depend on `.git` either.
pub(super) fn walk_vault_root_with_limits(
    root: &fs::File,
    display: &Path,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
) -> Result<Vec<RootedEntry>, StoreError> {
    walk_root(root, display, max_depth, max_entries, true)
}

fn walk_root(
    root: &fs::File,
    display: &Path,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
    prune_git: bool,
) -> Result<Vec<RootedEntry>, StoreError> {
    let mut entries = Vec::new();
    let mut path_bytes = 0;
    walk_directory(
        root,
        Path::new(""),
        display,
        &mut entries,
        &mut path_bytes,
        0,
        (max_depth, max_entries, prune_git),
    )?;
    Ok(entries)
}

fn walk_directory(
    directory: &fs::File,
    prefix: &Path,
    display: &Path,
    entries: &mut Vec<RootedEntry>,
    path_bytes: &mut usize,
    depth: usize,
    limits: (Option<usize>, Option<usize>, bool),
) -> Result<(), StoreError> {
    let (max_depth, max_entries, prune_git) = limits;
    use rustix::fs::Dir;
    use std::os::unix::ffi::OsStrExt;
    let mut stream = Dir::read_from(directory).map_err(|source| StoreError::Read {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    while let Some(entry) = stream.read() {
        let entry = entry.map_err(|source| StoreError::Read {
            path: display.to_path_buf(),
            source: source.into(),
        })?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        if max_depth.is_some_and(|limit| depth >= limit) {
            return Err(StoreError::ResourceLimit);
        }
        let name = std::ffi::OsStr::from_bytes(raw_name);
        if max_entries.is_some_and(|limit| entries.len() >= limit) {
            return Err(StoreError::ValueLimit(
                "vault entry enumeration limit exceeded".into(),
            ));
        }
        let relative = prefix.join(name);
        let bytes = relative.as_os_str().as_encoded_bytes().len();
        if bytes > super::read_admission::MAX_PATH_BYTES - *path_bytes {
            return Err(StoreError::ResourceLimit);
        }
        *path_bytes += bytes;
        let entry_display = display.join(&relative);
        use rustix::fs::{AtFlags, FileType, statat};
        let metadata = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|source| {
            StoreError::Read {
                path: entry_display.clone(),
                source: source.into(),
            }
        })?;
        match FileType::from_raw_mode(metadata.st_mode) {
            FileType::Directory => {
                entries.push(RootedEntry {
                    relative: relative.clone(),
                    regular: false,
                });
                if prune_git && raw_name == b".git" && !relative.starts_with("entries") {
                    continue;
                }
                let child = rustix::fs::openat(
                    directory,
                    name,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|source| StoreError::Read {
                    path: entry_display,
                    source: source.into(),
                })?;
                walk_directory(
                    &fs::File::from(child),
                    &relative,
                    display,
                    entries,
                    path_bytes,
                    depth + 1,
                    limits,
                )?;
            }
            FileType::RegularFile => entries.push(RootedEntry {
                relative,
                regular: true,
            }),
            FileType::Symlink => return Err(StoreError::Symlink(entry_display)),
            _ => entries.push(RootedEntry {
                relative,
                regular: false,
            }),
        }
    }
    Ok(())
}

pub(super) fn metadata(
    root: &fs::File,
    relative: &Path,
    display: &Path,
) -> Result<fs::Metadata, StoreError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, statat};
    validate_relative(relative)?;
    let parent = directory(
        root,
        relative.parent().unwrap_or(Path::new("")),
        display,
        false,
    )?;
    let name = relative
        .file_name()
        .ok_or_else(|| StoreError::UnsafePath(display.display().to_string()))?;
    let stat =
        statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|source| StoreError::Read {
            path: display.to_path_buf(),
            source: source.into(),
        })?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if file_type == FileType::Symlink {
        return Err(StoreError::Symlink(display.to_path_buf()));
    }
    if !matches!(file_type, FileType::RegularFile | FileType::Directory) {
        return Err(StoreError::NotRegularFile(display.to_path_buf()));
    }
    let flags = if file_type == FileType::Directory {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW
    } else {
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK
    };
    let file = rustix::fs::openat(&parent, name, flags, Mode::empty()).map_err(|source| {
        StoreError::Read {
            path: display.to_path_buf(),
            source: source.into(),
        }
    })?;
    fs::File::from(file)
        .metadata()
        .map_err(|source| StoreError::Read {
            path: display.to_path_buf(),
            source,
        })
}

pub(super) fn regular_exists(parent: &fs::File, target: &Path) -> Result<bool, StoreError> {
    use rustix::fs::{AtFlags, FileType, statat};
    let name = target
        .file_name()
        .ok_or_else(|| StoreError::UnsafePath(target.display().to_string()))?;
    match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(metadata) => match FileType::from_raw_mode(metadata.st_mode) {
            FileType::RegularFile => Ok(true),
            FileType::Symlink => Err(StoreError::Symlink(target.to_path_buf())),
            _ => Err(StoreError::NotRegularFile(target.to_path_buf())),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(StoreError::Read {
            path: target.to_path_buf(),
            source: source.into(),
        }),
    }
}

pub(super) fn regular_exists_at(
    root: &fs::File,
    relative: &Path,
    display: &Path,
) -> Result<bool, StoreError> {
    validate_relative(relative)?;
    let parent = match directory(
        root,
        relative.parent().unwrap_or(Path::new("")),
        display,
        false,
    ) {
        Ok(parent) => parent,
        Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    regular_exists(&parent, display)
}

/// Missing candidates are skipped; other failures must not enable fallback.
/// Unlink operates on the directory entry, never on a swapped symlink referent.
pub(super) fn remove(root: &fs::File, relative: &Path, display: &Path) -> Result<bool, StoreError> {
    use rustix::fs::{AtFlags, fsync, unlinkat};
    validate_relative(relative)?;
    let parent = match directory(
        root,
        relative.parent().unwrap_or(Path::new("")),
        display,
        false,
    ) {
        Ok(parent) => parent,
        Err(StoreError::Read { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    if !regular_exists(&parent, display)? {
        return Ok(false);
    }
    let name = relative
        .file_name()
        .ok_or_else(|| StoreError::UnsafePath(display.display().to_string()))?;
    unlinkat(&parent, name, AtFlags::empty()).map_err(|source| StoreError::Write {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    fsync(&parent).map_err(|source| StoreError::Write {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    Ok(true)
}

pub(super) fn rename(
    root: &fs::File,
    source: &Path,
    destination: &Path,
    display: &Path,
) -> Result<(), StoreError> {
    use rustix::fs::{fsync, renameat};
    validate_relative(source)?;
    validate_relative(destination)?;
    let source_parent = directory(
        root,
        source.parent().unwrap_or(Path::new("")),
        display,
        false,
    )?;
    let destination_parent = directory(
        root,
        destination.parent().unwrap_or(Path::new("")),
        display,
        true,
    )?;
    let source_name = source
        .file_name()
        .ok_or_else(|| StoreError::UnsafePath(display.display().to_string()))?;
    let destination_name = destination
        .file_name()
        .ok_or_else(|| StoreError::UnsafePath(display.display().to_string()))?;
    renameat(
        &source_parent,
        source_name,
        &destination_parent,
        destination_name,
    )
    .map_err(|source| StoreError::Write {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    fsync(&source_parent).map_err(|source| StoreError::Write {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    fsync(&destination_parent).map_err(|source| StoreError::Write {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    Ok(())
}

pub(super) fn read(
    root: &fs::File,
    relative: &Path,
    display: &Path,
) -> Result<Vec<u8>, StoreError> {
    read_with_metadata(root, relative, display).map(|(bytes, _)| bytes)
}

pub(super) fn read_limited(
    root: &fs::File,
    relative: &Path,
    display: &Path,
    limit: u64,
) -> Result<Vec<u8>, StoreError> {
    read_with_metadata_limited(root, relative, display, limit).map(|(bytes, _)| bytes)
}

pub(super) fn read_with_metadata(
    root: &fs::File,
    relative: &Path,
    display: &Path,
) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
    read_with_metadata_limited(root, relative, display, super::MAX_FILE_BYTES)
}

fn read_with_metadata_limited(
    root: &fs::File,
    relative: &Path,
    display: &Path,
    limit: u64,
) -> Result<(Vec<u8>, fs::Metadata), StoreError> {
    let file = open_regular(root, relative, display)?;
    super::read_open_regular_with_metadata_limit(file, display, limit)
}

pub(super) fn open_regular(
    root: &fs::File,
    relative: &Path,
    display: &Path,
) -> Result<fs::File, StoreError> {
    use rustix::fs::{Mode, OFlags, openat};
    validate_relative(relative)?;
    let name = relative
        .file_name()
        .ok_or_else(|| StoreError::UnsafePath(display.display().to_string()))?;
    let parent = directory(
        root,
        relative.parent().unwrap_or(Path::new("")),
        display,
        false,
    )?;
    let file = openat(
        &parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|source| StoreError::Read {
        path: display.to_path_buf(),
        source: source.into(),
    })?;
    Ok(fs::File::from(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First-time concurrent creation of `.lock` through one directory handle
    /// must never surface the macOS `ENOENT` of a bare `openat(O_CREAT)` race.
    #[test]
    fn concurrent_first_time_lock_creation_never_fails() {
        for _ in 0..300 {
            let dir = tempfile::tempdir().expect("temp dir");
            let root = fs::File::open(dir.path()).expect("root handle");
            let barrier = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        barrier.wait();
                        open_lock(&root, dir.path()).expect("concurrent open_lock");
                    });
                }
            });
            let lock = dir.path().join(".lock");
            assert!(lock.is_file());
            // The lock is never group/world accessible, whatever the umask.
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&lock)
                .expect("lock metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "lock mode {mode:o}");
        }
    }

    #[test]
    fn open_lock_refuses_a_symlinked_lock() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = fs::File::open(dir.path()).expect("root handle");
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join(".lock"))
            .expect("symlink");
        assert!(open_lock(&root, dir.path()).is_err());
        assert!(!dir.path().join("elsewhere").exists());
    }
}
