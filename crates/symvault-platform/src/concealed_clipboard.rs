//! Concealed pasteboard writes and the change-count-guarded clear
//! (design §3.4, §6.4, slice S3).
//!
//! A copied value is written to the general pasteboard together with
//! `org.nspasteboard.ConcealedType`, so clipboard managers and history tools that
//! honour the convention do not persist it. That marker is a convention, not a
//! guarantee: any process that can read the pasteboard can still read the value
//! (design §3.4).
//!
//! The clear is guarded by the pasteboard's change count: a clearer only clears
//! when nobody else has taken ownership since our write, and reports
//! `cleared: false` otherwise, so it cannot destroy what the user copied next.
//! The check and the clear are two separate calls and the platform offers no
//! atomic compare-and-clear, so a foreign write that lands **between** them is
//! still lost. That window is the documented limit of the change-count guard
//! (design §6.4, ADR 0048 decision 22); the guard is a best-effort protection,
//! not a guarantee, and the documentation says so.
//!
//! The concealed marker is written by [`ConcealedWrite`], which fails the whole
//! write and takes the value back when the marker cannot be stored — an
//! unconcealed copy would look like ordinary text to every clipboard-history
//! tool that honours the convention.

use symvault_core::platform::{PlatformError, PlatformErrorKind};

/// The result of one concealed write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasteboardWrite {
    /// The pasteboard's change count immediately after our write.
    pub change_count: i64,
}

/// The result of one guarded clear.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasteboardClear {
    /// `true` only when this call cleared its own write.
    pub cleared: bool,
    /// The change count the call observed (after clearing when `cleared`).
    pub change_count: i64,
}

/// Writes a value the clipboard should treat as concealed and clears only its
/// own write. The value never leaves `text`; nothing is returned to the caller
/// but counters.
pub trait ConcealedPasteboard: Send + Sync {
    /// Writes `text` with the concealed marker.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformErrorKind::Unavailable`] when the pasteboard cannot be
    /// reached; the caller must not report a successful copy.
    fn write(&self, text: &str) -> Result<PasteboardWrite, PlatformError>;
    /// Clears only when the change count still equals the one from `write`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformErrorKind::Unavailable`] when the pasteboard cannot be
    /// reached.
    fn clear_if_unchanged(&self, write: PasteboardWrite) -> Result<PasteboardClear, PlatformError>;
}

/// The lowest layer: the three pasteboard operations a fake can script.
pub trait PasteboardBackend: Send + Sync {
    /// Writes and returns the new change count.
    fn write_concealed(&self, text: &str) -> Result<i64, PlatformError>;
    /// Reads the current change count.
    fn change_count(&self) -> Result<i64, PlatformError>;
    /// Clears the pasteboard and returns the new change count.
    fn clear(&self) -> Result<i64, PlatformError>;
}

/// The guard rule of design §6.4 with the OS behind [`PasteboardBackend`].
pub struct SystemPasteboard<B: PasteboardBackend> {
    backend: B,
}

impl<B: PasteboardBackend> SystemPasteboard<B> {
    /// Wraps a backend.
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// The backend, for callers that need the raw change count.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: PasteboardBackend> ConcealedPasteboard for SystemPasteboard<B> {
    fn write(&self, text: &str) -> Result<PasteboardWrite, PlatformError> {
        Ok(PasteboardWrite {
            change_count: self.backend.write_concealed(text)?,
        })
    }

    fn clear_if_unchanged(&self, write: PasteboardWrite) -> Result<PasteboardClear, PlatformError> {
        let current = self.backend.change_count()?;
        if current != write.change_count {
            return Ok(PasteboardClear {
                cleared: false,
                change_count: current,
            });
        }
        let after = self.backend.clear()?;
        Ok(PasteboardClear {
            cleared: true,
            change_count: after,
        })
    }
}

/// A backend that fails closed, used off macOS and in tests that must not touch
/// a real pasteboard.
#[derive(Debug, Default)]
pub struct UnavailablePasteboard;

impl PasteboardBackend for UnavailablePasteboard {
    fn write_concealed(&self, _: &str) -> Result<i64, PlatformError> {
        Err(PlatformError {
            kind: PlatformErrorKind::Unavailable,
            message: "pasteboard backend unavailable".to_owned(),
        })
    }
    fn change_count(&self) -> Result<i64, PlatformError> {
        Err(PlatformError {
            kind: PlatformErrorKind::Unavailable,
            message: "pasteboard backend unavailable".to_owned(),
        })
    }
    fn clear(&self) -> Result<i64, PlatformError> {
        Err(PlatformError {
            kind: PlatformErrorKind::Unavailable,
            message: "pasteboard backend unavailable".to_owned(),
        })
    }
}

/// The `NSPasteboard` message sends one concealed write needs, one level below
/// [`PasteboardBackend`].
///
/// It exists so the **write sequence itself** — clear, store the value, mark it
/// concealed, fail closed when the marker cannot be stored — is testable with a
/// double. The alternative would be a unit test against the real pasteboard of
/// the machine running it, which no automated test may touch (design §6.4).
pub trait WriteOps: Send + Sync {
    /// Clears the pasteboard and returns the new change count.
    fn clear_contents(&self) -> Result<i64, PlatformError>;
    /// Stores `text` under the pasteboard type `kind`; `false` when the
    /// pasteboard refused it.
    fn set_string(&self, text: &str, kind: &str) -> Result<bool, PlatformError>;
    /// The pasteboard's current change count.
    fn change_count(&self) -> Result<i64, PlatformError>;
}

/// `NSPasteboardTypeString`.
#[doc(hidden)]
pub const PLAIN_TEXT_TYPE: &str = "public.utf8-plain-text";
/// The community convention that marks a clipboard entry as sensitive.
#[doc(hidden)]
pub const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

/// A concealed write over [`WriteOps`]: the two `setString:forType:` calls and
/// the fail-closed rollback.
///
/// The value is stored first and the concealed marker second. A refused marker
/// is **not** ignored (review S9/S10 I5): the value would sit on the pasteboard
/// looking like an ordinary text copy, so the pasteboard is cleared again and
/// the write fails. The caller then reports `pasteboard_unavailable` and writes
/// no ledger record, exactly as for a refused value.
pub struct ConcealedWrite<O: WriteOps> {
    ops: O,
}

impl<O: WriteOps> ConcealedWrite<O> {
    /// Wraps the message sends.
    pub const fn new(ops: O) -> Self {
        Self { ops }
    }
}

impl<O: WriteOps> PasteboardBackend for ConcealedWrite<O> {
    fn write_concealed(&self, text: &str) -> Result<i64, PlatformError> {
        self.ops.clear_contents()?;
        if !self.ops.set_string(text, PLAIN_TEXT_TYPE)? {
            return Err(PlatformError {
                kind: PlatformErrorKind::Unavailable,
                message: "the pasteboard refused the value".to_owned(),
            });
        }
        if !self.ops.set_string("", CONCEALED_TYPE)? {
            // Fail closed: never leave a secret that no clipboard-history tool
            // would treat as sensitive. The rollback is best effort; the write
            // fails either way, so the caller records nothing.
            let _ = self.ops.clear_contents();
            return Err(PlatformError {
                kind: PlatformErrorKind::Unavailable,
                message: "the pasteboard refused the concealed marker".to_owned(),
            });
        }
        self.ops.change_count()
    }

    fn change_count(&self) -> Result<i64, PlatformError> {
        self.ops.change_count()
    }

    fn clear(&self) -> Result<i64, PlatformError> {
        self.ops.clear_contents()
    }
}

/// The production pasteboard for this host.
#[must_use]
pub fn native_concealed_pasteboard() -> std::sync::Arc<dyn ConcealedPasteboard> {
    #[cfg(target_os = "macos")]
    {
        std::sync::Arc::new(SystemPasteboard::new(ConcealedWrite::new(MacOsWriteOps)))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::sync::Arc::new(SystemPasteboard::new(UnavailablePasteboard))
    }
}

/// The real `NSPasteboard` message sends.
///
/// It talks to AppKit in-process — the same mechanism `/usr/bin/pbcopy` uses —
/// from a process that has no run loop and no main-thread UI. If a future macOS
/// restricts general-pasteboard access to a GUI main thread, this moves into a
/// helper; the trait shape (change counts in, counters out) is already what such
/// a helper would return.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub struct MacOsWriteOps;

#[cfg(target_os = "macos")]
impl WriteOps for MacOsWriteOps {
    fn clear_contents(&self) -> Result<i64, PlatformError> {
        appkit::clear()
    }
    fn set_string(&self, text: &str, kind: &str) -> Result<bool, PlatformError> {
        appkit::set_string(text, kind)
    }
    fn change_count(&self) -> Result<i64, PlatformError> {
        appkit::change_count()
    }
}

/// The three documented `NSPasteboard` message sends.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod appkit {
    use std::ffi::CString;

    use objc2::ffi::NSInteger;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{AnyObject, Bool};
    use objc2::{class, msg_send};

    use symvault_core::platform::{PlatformError, PlatformErrorKind};

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

    fn failure(message: &'static str) -> PlatformError {
        PlatformError {
            kind: PlatformErrorKind::Unavailable,
            message: message.to_owned(),
        }
    }

    fn ns_string(value: &str) -> Option<Retained<AnyObject>> {
        let value = CString::new(value.replace('\0', "")).ok()?;
        // SAFETY: `stringWithUTF8String:` copies the NUL-terminated UTF-8 bytes;
        // the returned autoreleased string is retained by objc2.
        Some(unsafe { msg_send![class!(NSString), stringWithUTF8String: value.as_ptr()] })
    }

    fn general() -> Retained<AnyObject> {
        // SAFETY: `+[NSPasteboard generalPasteboard]` returns the shared
        // pasteboard object; objc2 retains the autorelased result.
        unsafe { msg_send![class!(NSPasteboard), generalPasteboard] }
    }

    fn count(pasteboard: &AnyObject) -> i64 {
        // SAFETY: `changeCount` returns NSInteger and has no arguments.
        let count: NSInteger = unsafe { msg_send![pasteboard, changeCount] };
        i64::try_from(count).unwrap_or(0)
    }

    /// One `setString:forType:`; `false` is the pasteboard's own refusal.
    pub(super) fn set_string(text: &str, kind: &str) -> Result<bool, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            let (Some(value), Some(kind)) = (ns_string(text), ns_string(kind)) else {
                return Err(failure("pasteboard type could not be created"));
            };
            // SAFETY: both arguments are NSString instances owned for the call.
            let stored: Bool =
                unsafe { msg_send![&*pasteboard, setString: &*value, forType: &*kind] };
            Ok(stored.as_bool())
        })
    }

    pub(super) fn change_count() -> Result<i64, PlatformError> {
        autoreleasepool(|_| Ok(count(&general())))
    }

    pub(super) fn clear() -> Result<i64, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            // SAFETY: `clearContents` returns the new change count.
            let _: NSInteger = unsafe { msg_send![&*pasteboard, clearContents] };
            Ok(count(&pasteboard))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

    use super::{
        CONCEALED_TYPE, ConcealedPasteboard, ConcealedWrite, PLAIN_TEXT_TYPE, PasteboardBackend,
        SystemPasteboard, WriteOps,
    };
    use symvault_core::platform::{PlatformError, PlatformErrorKind};

    /// The `NSPasteboard` message sends, scripted. Never a real pasteboard.
    #[derive(Debug, Default)]
    struct FakeOps {
        count: AtomicI64,
        /// `false` makes the concealed-marker `setString:forType:` refuse.
        marker_accepted: AtomicBool,
        value_accepted: AtomicBool,
        clears: AtomicUsize,
        stored: Mutex<Vec<(String, String)>>,
    }

    impl FakeOps {
        fn accepting() -> Self {
            let ops = Self::default();
            ops.marker_accepted.store(true, Ordering::SeqCst);
            ops.value_accepted.store(true, Ordering::SeqCst);
            ops
        }
    }

    impl WriteOps for FakeOps {
        fn clear_contents(&self) -> Result<i64, PlatformError> {
            self.clears.fetch_add(1, Ordering::SeqCst);
            self.stored.lock().expect("stored").clear();
            Ok(self.count.fetch_add(1, Ordering::SeqCst) + 1)
        }

        fn set_string(&self, text: &str, kind: &str) -> Result<bool, PlatformError> {
            let accepted = if kind == CONCEALED_TYPE {
                self.marker_accepted.load(Ordering::SeqCst)
            } else {
                self.value_accepted.load(Ordering::SeqCst)
            };
            if !accepted {
                return Ok(false);
            }
            self.stored
                .lock()
                .expect("stored")
                .push((kind.to_owned(), text.to_owned()));
            Ok(true)
        }

        fn change_count(&self) -> Result<i64, PlatformError> {
            Ok(self.count.load(Ordering::SeqCst))
        }
    }

    #[test]
    fn a_write_stores_the_value_and_the_concealed_marker() {
        let writer = ConcealedWrite::new(FakeOps::accepting());
        let count = writer.write_concealed("canary").expect("write");
        assert_eq!(count, 1);
        let stored = writer.ops.stored.lock().expect("stored").clone();
        assert_eq!(
            stored,
            [
                (PLAIN_TEXT_TYPE.to_owned(), "canary".to_owned()),
                (CONCEALED_TYPE.to_owned(), String::new()),
            ]
        );
    }

    /// Review S9/S10 I5: a marker the pasteboard refuses used to be ignored, so
    /// the copy succeeded while clipboard-history tools would have kept the
    /// value as ordinary text. The write must fail **and** take the value back.
    #[test]
    fn a_refused_concealed_marker_fails_the_write_and_clears_the_value() {
        let ops = FakeOps::accepting();
        ops.marker_accepted.store(false, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);

        let error = writer
            .write_concealed("canary")
            .expect_err("an unconcealed write is not a successful copy");
        assert!(
            error.message.contains("concealed marker"),
            "{}",
            error.message
        );
        assert_eq!(error.kind, PlatformErrorKind::Unavailable);
        assert_eq!(
            writer.ops.clears.load(Ordering::SeqCst),
            2,
            "the initial clear and the fail-closed rollback"
        );
        assert!(
            writer.ops.stored.lock().expect("stored").is_empty(),
            "the rollback took the value back"
        );
    }

    #[test]
    fn a_refused_value_fails_the_write_before_the_marker() {
        let ops = FakeOps::accepting();
        ops.value_accepted.store(false, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);
        let error = writer.write_concealed("canary").expect_err("refused");
        assert!(
            error.message.contains("refused the value"),
            "{}",
            error.message
        );
        assert_eq!(
            writer.ops.clears.load(Ordering::SeqCst),
            1,
            "nothing had been stored yet, so there is nothing to roll back"
        );
    }

    /// A backend that performs a foreign write exactly between the guard's
    /// `changeCount` read and its `clearContents` send.
    #[derive(Debug, Default)]
    struct RacingBackend {
        count: AtomicI64,
        clears: AtomicUsize,
    }

    impl PasteboardBackend for RacingBackend {
        fn write_concealed(&self, _: &str) -> Result<i64, PlatformError> {
            Ok(self.count.fetch_add(1, Ordering::SeqCst) + 1)
        }

        fn change_count(&self) -> Result<i64, PlatformError> {
            Ok(self.count.load(Ordering::SeqCst))
        }

        fn clear(&self) -> Result<i64, PlatformError> {
            // The foreign copy lands between the guard's two platform calls.
            self.count.fetch_add(1, Ordering::SeqCst);
            self.clears.fetch_add(1, Ordering::SeqCst);
            Ok(self.count.load(Ordering::SeqCst))
        }
    }

    #[test]
    fn a_foreign_write_between_the_count_check_and_the_clear_is_the_documented_race() {
        let backend = RacingBackend::default();
        let pasteboard = SystemPasteboard::new(backend);
        let write = pasteboard.write("ours").expect("write");
        let cleared = pasteboard.clear_if_unchanged(write).expect("guarded clear");
        // The check saw our count, so the clear ran — and took the write that
        // landed in the window with it. This is the limit ADR 0048 decision 22
        // documents; the guard is best effort, not a guarantee.
        assert!(cleared.cleared, "the guard ran before the foreign write");
        assert_eq!(
            pasteboard.backend().clears.load(Ordering::SeqCst),
            1,
            "the foreign write in the window is destroyed with ours"
        );
    }
}
