//! Exclusive advisory locks on the gate's runtime files (design §5.5).

use std::{
    fs::{File, TryLockError},
    thread,
    time::{Duration, Instant},
};

/// How long [`try_lock_with_grace`] retries a lock that reports busy.
///
/// Long enough to outlast a process spawn on another thread, short enough that
/// a real holder, which keeps the lock across a whole prompt, still reads as
/// `approval_busy` without a noticeable wait.
pub const LOCK_GRACE: Duration = Duration::from_millis(200);

const RETRY_INTERVAL: Duration = Duration::from_millis(2);

/// Takes an exclusive advisory lock on `file`, retrying briefly while it is
/// busy.
///
/// The gate never waits for a real holder (§5.5). A busy answer is not always a
/// holder, though: a process spawned on another thread shares every open
/// descriptor between `fork` and `exec` (close-on-exec only applies at `exec`),
/// and with it the lock of a file this thread has already closed (#1708).
/// Retrying for [`LOCK_GRACE`] outlasts that window.
///
/// # Errors
///
/// [`TryLockError::WouldBlock`] when the lock is still held after
/// [`LOCK_GRACE`]; any other failure is returned at once.
pub fn try_lock_with_grace(file: &File) -> Result<(), TryLockError> {
    let deadline = Instant::now() + LOCK_GRACE;
    loop {
        match file.try_lock() {
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(RETRY_INTERVAL);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions, TryLockError};
    use std::path::Path;
    use std::time::Instant;

    use super::{LOCK_GRACE, try_lock_with_grace};

    fn open(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .expect("open the lock file")
    }

    #[test]
    fn a_real_holder_is_busy_after_the_grace_period() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let held = open(&path);
        held.try_lock().expect("hold the lock");
        let started = Instant::now();
        let result = try_lock_with_grace(&open(&path));
        assert!(
            matches!(result, Err(TryLockError::WouldBlock)),
            "{result:?}"
        );
        assert!(started.elapsed() >= LOCK_GRACE);
        drop(held);
        try_lock_with_grace(&open(&path)).expect("free after the holder drops");
    }

    /// #1708: a process spawned on another thread holds a copy of a
    /// just-closed descriptor until its `exec`, and with it the lock.
    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore = "spawns processes, which Miri does not support")]
    fn a_spawn_on_another_thread_does_not_make_a_released_lock_busy() {
        use std::process::Command;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lock");
        let stop = Arc::new(AtomicBool::new(false));
        let spawners: Vec<_> = (0..2)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = Command::new("true").status();
                    }
                })
            })
            .collect();
        let mut busy = 0;
        for _ in 0..500 {
            let first = open(&path);
            if try_lock_with_grace(&first).is_err() {
                busy += 1;
                continue;
            }
            drop(first);
            if try_lock_with_grace(&open(&path)).is_err() {
                busy += 1;
            }
        }
        stop.store(true, Ordering::Relaxed);
        for spawner in spawners {
            spawner.join().expect("spawner thread");
        }
        assert_eq!(busy, 0, "a released lock read as busy {busy} times");
    }
}
