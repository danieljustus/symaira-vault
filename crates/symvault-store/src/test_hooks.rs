//! Fault-injection seam for the single-snapshot tests (design T-A20).
//!
//! `access fields`, the FFI metadata projection and F23 must take the version
//! token and the entry view from **one** ciphertext read. A test can only see
//! that from outside if it can act between two reads, so this module calls an
//! installed hook with the ordinal of every ciphertext read the store performs.
//! A one-read consumer never reaches ordinal 2; a two-read consumer does, and
//! the hook can rewrite the file in between.
//!
//! Only compiled with `test-support`, which workspace crates enable through
//! their `dev-dependencies` and never in a production build (see
//! `data_safety::test_support_pre_marked`).

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

thread_local! {
    static FULL_READS: Cell<usize> = const { Cell::new(0) };
    static DECRYPTS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn note_full_read() {
    FULL_READS.with(|count| count.set(count.get() + 1));
}

pub(crate) fn note_decrypt() {
    DECRYPTS.with(|count| count.set(count.get() + 1));
}

/// Returns and resets this thread's raw-read and entry-decrypt attempt counts.
#[doc(hidden)]
#[must_use]
pub fn take_entry_read_counts() -> (usize, usize) {
    (
        FULL_READS.with(|count| count.replace(0)),
        DECRYPTS.with(|count| count.replace(0)),
    )
}
use std::sync::{Arc, Mutex, MutexGuard};

type Hook = dyn Fn(usize, &str) + Send + Sync;

static HOOK: Mutex<Option<Arc<Hook>>> = Mutex::new(None);
static ORDINAL: AtomicUsize = AtomicUsize::new(0);

/// Installs `hook` for this process and resets the read ordinal.
///
/// The returned guard removes the hook and restores the ordinal when dropped.
/// The hook must not call back into the store: it runs inside the read path,
/// before the file is opened. Tests that use it must serialize themselves, as
/// the slot is process-wide.
#[doc(hidden)]
#[must_use]
pub fn install_ciphertext_read_hook(
    hook: impl Fn(usize, &str) + Send + Sync + 'static,
) -> HookGuard {
    let mut slot =
        HOOK.lock()
            .unwrap_or_else(|poisoned: std::sync::PoisonError<MutexGuard<'_, _>>| {
                poisoned.into_inner()
            });
    *slot = Some(Arc::new(hook));
    ORDINAL.store(0, Ordering::SeqCst);
    HookGuard
}

/// Removes any installed hook (the guard's `Drop` body).
#[doc(hidden)]
pub fn clear_ciphertext_read_hook() {
    let mut slot = HOOK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = None;
    ORDINAL.store(0, Ordering::SeqCst);
}

/// How many ciphertext reads happened since the hook was installed.
#[doc(hidden)]
#[must_use]
pub fn ciphertext_reads() -> usize {
    ORDINAL.load(Ordering::SeqCst)
}

/// One ciphertext read is about to happen; reports its 1-based ordinal.
pub(crate) fn note_ciphertext_read(path: &str) {
    let ordinal = ORDINAL.fetch_add(1, Ordering::SeqCst) + 1;
    let hook = {
        let slot = HOOK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        slot.as_ref().map(Arc::clone)
    };
    if let Some(hook) = hook {
        hook(ordinal, path);
    }
}

/// Removes the installed hook on drop.
#[doc(hidden)]
#[derive(Debug)]
pub struct HookGuard;

impl Drop for HookGuard {
    fn drop(&mut self) {
        clear_ciphertext_read_hook();
    }
}
