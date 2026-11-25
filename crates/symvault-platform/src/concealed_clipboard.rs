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
//!
//! Every write also stores an **ownership id** (the copy id) under
//! [`COPY_OWNER_TYPE`]. It is the recovery binding the two-phase ledger needs:
//! a crash between the pasteboard write and the ledger confirmation leaves a
//! record without a change count, and the clearer can only act on it safely if
//! the pasteboard itself says which copy it carries (review fix-2 N2). The id is
//! not secret; it is an address, like the change count.

use symvault_core::platform::{PlatformError, PlatformErrorKind};

/// The result of one concealed write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasteboardWrite {
    /// The pasteboard's change count immediately after our write.
    pub change_count: i64,
}

/// A concealed write that did not produce a change count.
///
/// `may_have_published` is the distinction a caller must act on: an error from
/// a pasteboard message send is **not** the same as "nothing reached the
/// pasteboard". A marker that was refused and a value the rollback could not
/// take back, an error from the value write itself, or a failing change-count
/// read after both writes all leave plaintext that a clipboard-history tool
/// would keep — so the caller keeps its ledger record instead of reporting a
/// copy that never happened (review fix-2 N1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasteboardWriteFailure {
    /// The platform error the caller reports.
    pub error: PlatformError,
    /// `true` when the value may be on the pasteboard and cannot be proven gone.
    pub may_have_published: bool,
}

impl PasteboardWriteFailure {
    /// A failure that published nothing: the caller may drop its record.
    #[must_use]
    pub fn not_published(error: PlatformError) -> Self {
        Self {
            error,
            may_have_published: false,
        }
    }

    /// A failure after which the value may still be on the pasteboard.
    #[must_use]
    pub fn published(error: PlatformError) -> Self {
        Self {
            error,
            may_have_published: true,
        }
    }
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
/// but counters and the id it already knows.
pub trait ConcealedPasteboard: Send + Sync {
    /// Writes `text` with the concealed marker and `copy_id` as the ownership
    /// binding.
    ///
    /// # Errors
    ///
    /// Returns a [`PasteboardWriteFailure`] whose `may_have_published` says
    /// whether the value may still be on the pasteboard; the caller must not
    /// report a successful copy either way.
    fn write(&self, text: &str, copy_id: &str) -> Result<PasteboardWrite, PasteboardWriteFailure>;
    /// Clears only when the change count still equals the one from `write`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformErrorKind::Unavailable`] when the pasteboard cannot be
    /// reached.
    fn clear_if_unchanged(&self, write: PasteboardWrite) -> Result<PasteboardClear, PlatformError>;
    /// The copy id this pasteboard carries, when it carries one this vault
    /// wrote.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformErrorKind::Unavailable`] when the pasteboard cannot be
    /// read; a caller must then not clear anything.
    fn copy_owner(&self) -> Result<Option<String>, PlatformError>;
    /// Clears the pasteboard without a change-count guard.
    ///
    /// Only for a caller that verified the pasteboard's ownership with
    /// [`Self::copy_owner`] — the record has no change count to compare, so the
    /// id is the only evidence that the value is ours.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformErrorKind::Unavailable`] when the pasteboard cannot be
    /// reached.
    fn clear_unconditional(&self) -> Result<i64, PlatformError>;
    /// The pasteboard's current change count.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformErrorKind::Unavailable`] when the pasteboard cannot be
    /// read.
    fn change_count(&self) -> Result<i64, PlatformError>;
}

/// The lowest layer: the three pasteboard operations a fake can script, plus
/// the ownership read.
pub trait PasteboardBackend: Send + Sync {
    /// Writes the value and its concealed marker and returns the new change
    /// count.
    ///
    /// `copy_id` is stored under [`COPY_OWNER_TYPE`] before the value, so a
    /// published value is always attributable to its copy.
    ///
    /// # Errors
    ///
    /// A [`PasteboardWriteFailure`] that says whether the value may have been
    /// published.
    fn write_concealed(&self, text: &str, copy_id: &str) -> Result<i64, PasteboardWriteFailure>;
    /// Reads the current change count.
    fn change_count(&self) -> Result<i64, PlatformError>;
    /// Clears the pasteboard and returns the new change count.
    fn clear(&self) -> Result<i64, PlatformError>;
    /// The copy id stored under [`COPY_OWNER_TYPE`], if any.
    fn copy_owner(&self) -> Result<Option<String>, PlatformError>;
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
    fn write(&self, text: &str, copy_id: &str) -> Result<PasteboardWrite, PasteboardWriteFailure> {
        self.backend
            .write_concealed(text, copy_id)
            .map(|change_count| PasteboardWrite { change_count })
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

    fn copy_owner(&self) -> Result<Option<String>, PlatformError> {
        self.backend.copy_owner()
    }

    fn clear_unconditional(&self) -> Result<i64, PlatformError> {
        self.backend.clear()
    }

    fn change_count(&self) -> Result<i64, PlatformError> {
        self.backend.change_count()
    }
}

/// A backend that fails closed, used off macOS and in tests that must not touch
/// a real pasteboard.
#[derive(Debug, Default)]
pub struct UnavailablePasteboard;

impl PasteboardBackend for UnavailablePasteboard {
    fn write_concealed(&self, _: &str, _: &str) -> Result<i64, PasteboardWriteFailure> {
        // An unavailable backend stored nothing, so the caller may drop its
        // record: this is the one failure that really means "no byte reached
        // the pasteboard".
        Err(PasteboardWriteFailure::not_published(unavailable_error()))
    }
    fn change_count(&self) -> Result<i64, PlatformError> {
        Err(unavailable_error())
    }
    fn clear(&self) -> Result<i64, PlatformError> {
        Err(unavailable_error())
    }
    fn copy_owner(&self) -> Result<Option<String>, PlatformError> {
        Err(unavailable_error())
    }
}

/// The error every unavailable backend operation reports.
fn unavailable_error() -> PlatformError {
    failure("pasteboard backend unavailable")
}

/// An `Unavailable` platform error with a fixed sentence.
fn failure(message: &'static str) -> PlatformError {
    PlatformError {
        kind: PlatformErrorKind::Unavailable,
        message: message.to_owned(),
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
    /// The string stored under the pasteboard type `kind`, if any.
    fn string_for_type(&self, kind: &str) -> Result<Option<String>, PlatformError>;
}

/// `NSPasteboardTypeString`.
#[doc(hidden)]
pub const PLAIN_TEXT_TYPE: &str = "public.utf8-plain-text";
/// The community convention that marks a clipboard entry as sensitive.
#[doc(hidden)]
pub const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";
/// The vault's own pasteboard type: the copy id that owns the current value.
///
/// It lets a clearer verify ownership when the ledger record has no change
/// count (a crash between the write and the confirming save, review fix-2 N2),
/// and it is the first thing a write stores, so a published value always
/// carries it.
#[doc(hidden)]
pub const COPY_OWNER_TYPE: &str = "com.symaira.symvault.copy-id";

/// A concealed write over [`WriteOps`]: the ownership id, the two
/// `setString:forType:` calls for the value and its marker, and the fail-closed
/// rollback.
///
/// The order matters and is the crash-safety contract of the two-phase ledger
/// (review fix-2 N2):
///
/// 1. clear the pasteboard;
/// 2. store the copy id under [`COPY_OWNER_TYPE`] — from here on, anything this
///    write publishes is attributable to its record;
/// 3. store the value;
/// 4. store the concealed marker;
/// 5. read the change count.
///
/// A refused marker is **not** ignored (review S9/S10 I5): the value would sit
/// on the pasteboard looking like an ordinary text copy, so the pasteboard is
/// cleared again and the write fails. Whether the value may still be there is
/// reported rather than assumed — the caller keeps its ledger record when it
/// cannot prove the pasteboard is clean (review fix-2 N1).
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
    fn write_concealed(&self, text: &str, copy_id: &str) -> Result<i64, PasteboardWriteFailure> {
        self.ops
            .clear_contents()
            .map_err(PasteboardWriteFailure::not_published)?;
        // The ownership id goes on before the value: a value that reaches the
        // pasteboard must always be attributable, even if this process dies
        // before the ledger records the change count.
        match self.ops.set_string(copy_id, COPY_OWNER_TYPE) {
            Ok(true) => {}
            Ok(false) => {
                let _ = self.ops.clear_contents();
                return Err(PasteboardWriteFailure::not_published(failure(
                    "the pasteboard refused the copy id",
                )));
            }
            Err(error) => {
                // No value was stored, so nothing of ours can be on the
                // pasteboard even if the cleanup fails.
                let _ = self.ops.clear_contents();
                return Err(PasteboardWriteFailure::not_published(error));
            }
        }
        match self.ops.set_string(text, PLAIN_TEXT_TYPE) {
            Ok(true) => {}
            Ok(false) => {
                // A refusal stores nothing; the id is all that is left behind.
                let _ = self.ops.clear_contents();
                return Err(PasteboardWriteFailure::not_published(failure(
                    "the pasteboard refused the value",
                )));
            }
            // An error is not a refusal: the value may have been stored, so the
            // caller must treat it as possibly published.
            Err(error) => {
                return Err(PasteboardWriteFailure::published(error));
            }
        }
        match self.ops.set_string("", CONCEALED_TYPE) {
            Ok(true) => {}
            Ok(false) => return Err(self.roll_back("the pasteboard refused the concealed marker")),
            Err(error) => return Err(self.roll_back_with(error)),
        }
        // Both writes succeeded; a failing count still leaves the value on the
        // pasteboard, so it is a published failure, never "no copy".
        self.ops
            .change_count()
            .map_err(PasteboardWriteFailure::published)
    }

    fn change_count(&self) -> Result<i64, PlatformError> {
        self.ops.change_count()
    }

    fn clear(&self) -> Result<i64, PlatformError> {
        self.ops.clear_contents()
    }

    fn copy_owner(&self) -> Result<Option<String>, PlatformError> {
        self.ops.string_for_type(COPY_OWNER_TYPE)
    }
}

impl<O: WriteOps> ConcealedWrite<O> {
    /// Takes the value back after a refused marker and reports whether the
    /// rollback proved the pasteboard clean.
    fn roll_back(&self, message: &'static str) -> PasteboardWriteFailure {
        self.roll_back_with(failure(message))
    }

    /// [`Self::roll_back`] for a platform error the marker write produced.
    fn roll_back_with(&self, error: PlatformError) -> PasteboardWriteFailure {
        match self.ops.clear_contents() {
            // The rollback ran: nothing of ours is left on the pasteboard.
            Ok(_) => PasteboardWriteFailure::not_published(error),
            // The value may still be there and nobody can prove otherwise.
            Err(_) => PasteboardWriteFailure::published(error),
        }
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
    fn string_for_type(&self, kind: &str) -> Result<Option<String>, PlatformError> {
        appkit::string_for_type(kind)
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

    /// `stringForType:` — `nil` when the pasteboard does not carry the type.
    pub(super) fn string_for_type(kind: &str) -> Result<Option<String>, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            let Some(kind) = ns_string(kind) else {
                return Err(failure("pasteboard type could not be created"));
            };
            // SAFETY: `stringForType:` takes one NSString and returns an
            // autoreleased NSString or nil; objc2 retains a non-nil result.
            let value: Option<Retained<AnyObject>> =
                unsafe { msg_send![&*pasteboard, stringForType: &*kind] };
            let Some(value) = value else {
                return Ok(None);
            };
            // SAFETY: `UTF8String` returns a NUL-terminated buffer valid for the
            // lifetime of the autoreleased string.
            let utf8: *const std::ffi::c_char = unsafe { msg_send![&*value, UTF8String] };
            if utf8.is_null() {
                return Ok(None);
            }
            // SAFETY: the pointer is non-null and NUL-terminated (checked
            // above and by the platform contract).
            let text = unsafe { std::ffi::CStr::from_ptr(utf8) };
            Ok(Some(text.to_string_lossy().into_owned()))
        })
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
        CONCEALED_TYPE, COPY_OWNER_TYPE, ConcealedPasteboard, ConcealedWrite, PLAIN_TEXT_TYPE,
        PasteboardBackend, SystemPasteboard, WriteOps,
    };
    use symvault_core::platform::{PlatformError, PlatformErrorKind};

    /// The `NSPasteboard` message sends, scripted. Never a real pasteboard.
    #[derive(Debug, Default)]
    struct FakeOps {
        count: AtomicI64,
        /// `false` makes the concealed-marker `setString:forType:` refuse.
        marker_accepted: AtomicBool,
        value_accepted: AtomicBool,
        /// `true` makes the value `setString:` report a platform error instead
        /// of a refusal (the value may then be stored).
        value_errors: AtomicBool,
        /// `true` makes the ownership-id `setString:` refuse.
        owner_accepted: AtomicBool,
        /// `true` makes the change-count read fail after both writes.
        count_errors: AtomicBool,
        /// Clears still allowed to succeed; `usize::MAX` is unlimited. Setting
        /// it to 1 lets the initial clear run and fails the rollback.
        clear_budget: AtomicUsize,
        clears: AtomicUsize,
        stored: Mutex<Vec<(String, String)>>,
    }

    impl FakeOps {
        fn accepting() -> Self {
            let ops = Self::default();
            ops.marker_accepted.store(true, Ordering::SeqCst);
            ops.value_accepted.store(true, Ordering::SeqCst);
            ops.owner_accepted.store(true, Ordering::SeqCst);
            ops.clear_budget.store(usize::MAX, Ordering::SeqCst);
            ops
        }
    }

    impl WriteOps for FakeOps {
        fn clear_contents(&self) -> Result<i64, PlatformError> {
            let remaining = self.clear_budget.load(Ordering::SeqCst);
            if remaining == 0 {
                return Err(PlatformError {
                    kind: PlatformErrorKind::Unavailable,
                    message: "the pasteboard could not be cleared".to_owned(),
                });
            }
            if remaining != usize::MAX {
                self.clear_budget.store(remaining - 1, Ordering::SeqCst);
            }
            self.clears.fetch_add(1, Ordering::SeqCst);
            self.stored.lock().expect("stored").clear();
            Ok(self.count.fetch_add(1, Ordering::SeqCst) + 1)
        }

        fn set_string(&self, text: &str, kind: &str) -> Result<bool, PlatformError> {
            let accepted = if kind == CONCEALED_TYPE {
                self.marker_accepted.load(Ordering::SeqCst)
            } else if kind == COPY_OWNER_TYPE {
                self.owner_accepted.load(Ordering::SeqCst)
            } else {
                self.value_accepted.load(Ordering::SeqCst)
            };
            if kind == PLAIN_TEXT_TYPE && self.value_errors.load(Ordering::SeqCst) {
                return Err(PlatformError {
                    kind: PlatformErrorKind::Unavailable,
                    message: "the pasteboard send failed".to_owned(),
                });
            }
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
            if self.count_errors.load(Ordering::SeqCst) {
                return Err(PlatformError {
                    kind: PlatformErrorKind::Unavailable,
                    message: "the change count could not be read".to_owned(),
                });
            }
            Ok(self.count.load(Ordering::SeqCst))
        }

        fn string_for_type(&self, kind: &str) -> Result<Option<String>, PlatformError> {
            Ok(self
                .stored
                .lock()
                .expect("stored")
                .iter()
                .find(|(stored_kind, _)| stored_kind == kind)
                .map(|(_, text)| text.clone()))
        }
    }

    const COPY_ID: &str = "0011223344556677";

    #[test]
    fn a_write_stores_the_ownership_id_before_the_value_and_the_concealed_marker() {
        let writer = ConcealedWrite::new(FakeOps::accepting());
        let count = writer.write_concealed("canary", COPY_ID).expect("write");
        assert_eq!(count, 1);
        let stored = writer.ops.stored.lock().expect("stored").clone();
        assert_eq!(
            stored,
            [
                (COPY_OWNER_TYPE.to_owned(), COPY_ID.to_owned()),
                (PLAIN_TEXT_TYPE.to_owned(), "canary".to_owned()),
                (CONCEALED_TYPE.to_owned(), String::new()),
            ],
            "the owner id precedes the value, so a crash still attributes it"
        );
        // The ownership read returns what the write stored.
        assert_eq!(
            writer.copy_owner().expect("owner"),
            Some(COPY_ID.to_owned())
        );
    }

    /// Review S9/S10 I5: a marker the pasteboard refuses used to be ignored, so
    /// the copy succeeded while clipboard-history tools would have kept the
    /// value as ordinary text. The write must fail **and** take the value back;
    /// a rollback that ran proves nothing was published.
    #[test]
    fn a_refused_concealed_marker_fails_the_write_and_clears_the_value() {
        let ops = FakeOps::accepting();
        ops.marker_accepted.store(false, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);

        let error = writer
            .write_concealed("canary", COPY_ID)
            .expect_err("an unconcealed write is not a successful copy");
        assert!(
            error.error.message.contains("concealed marker"),
            "{}",
            error.error.message
        );
        assert_eq!(error.error.kind, PlatformErrorKind::Unavailable);
        assert!(
            !error.may_have_published,
            "the rollback cleared the value again"
        );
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

    /// Review fix-2 N1: a marker failure whose rollback also fails leaves
    /// plaintext on the pasteboard. The failure must say so, so the copy tail
    /// keeps its record instead of reporting "nothing happened".
    #[test]
    fn a_refused_marker_whose_rollback_fails_reports_the_value_may_remain() {
        let ops = FakeOps::accepting();
        ops.marker_accepted.store(false, Ordering::SeqCst);
        // The initial clear succeeds; the rollback is the second one.
        ops.clear_budget.store(1, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);

        let error = writer
            .write_concealed("canary", COPY_ID)
            .expect_err("an unconcealed write is not a successful copy");
        assert!(
            error.may_have_published,
            "the value was stored and the rollback could not clear it"
        );
        let stored = writer.ops.stored.lock().expect("stored").clone();
        assert_eq!(
            stored,
            [
                (COPY_OWNER_TYPE.to_owned(), COPY_ID.to_owned()),
                (PLAIN_TEXT_TYPE.to_owned(), "canary".to_owned()),
            ],
            "the value is still on the pasteboard, with the id that owns it"
        );
    }

    /// Review fix-2 N1: a value send that reports an error is not a refusal —
    /// the pasteboard may have stored it.
    #[test]
    fn a_value_send_error_reports_the_value_may_remain() {
        let ops = FakeOps::accepting();
        ops.value_errors.store(true, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);

        let error = writer
            .write_concealed("canary", COPY_ID)
            .expect_err("a failed send is not a copy");
        assert!(error.may_have_published);
        assert!(
            error.error.message.contains("send failed"),
            "{}",
            error.error.message
        );
    }

    /// Review fix-2 N1/N2: both writes succeeded and only the change count
    /// failed. The value is on the pasteboard with its ownership id.
    #[test]
    fn a_failing_change_count_after_both_writes_reports_the_value_may_remain() {
        let ops = FakeOps::accepting();
        ops.count_errors.store(true, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);

        let error = writer
            .write_concealed("canary", COPY_ID)
            .expect_err("no count, no receipt");
        assert!(error.may_have_published);
        // The ownership id is readable, so a clearer can still act on it.
        assert_eq!(
            writer.copy_owner().expect("owner"),
            Some(COPY_ID.to_owned())
        );
    }

    #[test]
    fn a_refused_value_fails_the_write_before_the_marker() {
        let ops = FakeOps::accepting();
        ops.value_accepted.store(false, Ordering::SeqCst);
        let writer = ConcealedWrite::new(ops);
        let error = writer
            .write_concealed("canary", COPY_ID)
            .expect_err("refused");
        assert!(
            error.error.message.contains("refused the value"),
            "{}",
            error.error.message
        );
        assert!(!error.may_have_published);
        assert_eq!(
            writer.ops.clears.load(Ordering::SeqCst),
            2,
            "the initial clear and the cleanup that removes the ownership id"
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
        fn write_concealed(&self, _: &str, _: &str) -> Result<i64, super::PasteboardWriteFailure> {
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

        fn copy_owner(&self) -> Result<Option<String>, PlatformError> {
            Ok(None)
        }
    }

    #[test]
    fn a_foreign_write_between_the_count_check_and_the_clear_is_the_documented_race() {
        let backend = RacingBackend::default();
        let pasteboard = SystemPasteboard::new(backend);
        let write = pasteboard.write("ours", COPY_ID).expect("write");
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
