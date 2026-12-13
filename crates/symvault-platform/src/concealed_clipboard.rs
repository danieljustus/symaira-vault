//! Concealed pasteboard writes and the change-count-guarded clear
//! (design §3.4, §6.4, slice S3).
//!
//! A copied value is written to the general pasteboard together with
//! `org.nspasteboard.ConcealedType`, so clipboard managers and history tools that
//! honour the convention do not persist it. That marker is a convention, not a
//! guarantee: any process that can read the pasteboard can still read the value
//! (design §3.4).
//!
//! [`ConcealedWrite`] stores the concealed and proof markers before plaintext
//! and exposes the singleton item for verification. The caller authenticates
//! the text before requesting a count-guarded clear. AppKit has no atomic
//! compare-and-clear: another write between the last count read and
//! `clearContents` can still be lost (ADR 0048 decision 22).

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
/// pasteboard". An error sending the text or reading the final count can
/// leave plaintext on the pasteboard, so the caller keeps its recovery record
/// unless a guarded rollback succeeds.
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
    /// `true` if the guard matched and the clear ran.
    pub cleared: bool,
    /// The change count the call observed (after clearing when `cleared`).
    pub change_count: i64,
}

/// Data used only to verify a recorded copy, never for display or a receipt.
pub struct CopyPayload {
    pub marker: String,
    pub text: zeroize::Zeroizing<String>,
}

/// Writes concealed values and supports guarded ownership checks.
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
    /// Reads the proof marker and wiping text only for the exact concealed
    /// one-item type set. A shape mismatch is `None`, a read failure is `Err`.
    fn copy_payload(&self) -> Result<Option<CopyPayload>, PlatformError>;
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
    /// Check the count immediately before clearing.
    fn clear_at_count(&self, expected: i64) -> Result<PasteboardClear, PlatformError> {
        clear_at_count(expected, self.change_count()?, || self.clear())
    }
    /// Optional proof read; a count-only backend cannot attest ownership.
    fn copy_payload(&self) -> Result<Option<CopyPayload>, PlatformError> {
        Ok(None)
    }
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
        self.backend.clear_at_count(write.change_count)
    }

    fn copy_payload(&self) -> Result<Option<CopyPayload>, PlatformError> {
        self.backend.copy_payload()
    }

    fn change_count(&self) -> Result<i64, PlatformError> {
        self.backend.change_count()
    }
}

fn clear_at_count(
    expected: i64,
    current: i64,
    clear: impl FnOnce() -> Result<i64, PlatformError>,
) -> Result<PasteboardClear, PlatformError> {
    if current != expected {
        return Ok(PasteboardClear {
            cleared: false,
            change_count: current,
        });
    }
    Ok(PasteboardClear {
        cleared: true,
        change_count: clear()?,
    })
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
/// It exists so the **write sequence itself** — clear, store the markers, then
/// publish the text only if both were accepted — is testable with a
/// double. The alternative would be a unit test against the real pasteboard of
/// the machine running it, which no automated test may touch (design §6.4).
pub trait WriteOps: Send + Sync {
    /// Clears the pasteboard and returns the new change count.
    fn clear_contents(&self) -> Result<i64, PlatformError>;
    /// Check the count immediately before clearing.
    fn clear_at_count(&self, expected: i64) -> Result<PasteboardClear, PlatformError> {
        clear_at_count(expected, self.change_count()?, || self.clear_contents())
    }
    /// Stores `text` under the pasteboard type `kind`; `false` when the
    /// pasteboard refused it.
    fn set_string(&self, text: &str, kind: &str) -> Result<bool, PlatformError>;
    /// The pasteboard's current change count.
    fn change_count(&self) -> Result<i64, PlatformError>;
    /// The complete type list, only if there is exactly one pasteboard item.
    fn single_item_types(&self) -> Result<Option<Vec<String>>, PlatformError>;
    /// The exact UTF-8 string stored under `kind`, if any.
    fn string_for_type(
        &self,
        kind: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, PlatformError>;
}

/// `NSPasteboardTypeString`.
#[doc(hidden)]
pub const PLAIN_TEXT_TYPE: &str = "public.utf8-plain-text";
/// The community convention that marks a clipboard entry as sensitive.
#[doc(hidden)]
pub const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";
/// The vault's own pasteboard type: the proof marker of the copy.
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
/// 2. store the caller's copy marker under [`COPY_OWNER_TYPE`];
/// 3. store the concealed marker;
/// 4. store the value;
/// 5. read the change count.
///
/// A refused marker stops the write before plaintext is sent. If an error
/// leaves publication uncertain, the caller may clear only after verifying
/// the complete item, including the marker's text binding, and rechecking
/// the change count (review fix-3 N6).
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
        // Publish the plaintext last: a refused marker must never leave an
        // unconcealed value or require an unguarded rollback.
        for (value, kind, refused) in [
            (
                copy_id,
                COPY_OWNER_TYPE,
                "the pasteboard refused the copy marker",
            ),
            (
                "",
                CONCEALED_TYPE,
                "the pasteboard refused the concealed marker",
            ),
        ] {
            match self.ops.set_string(value, kind) {
                Ok(true) => {}
                Ok(false) => return Err(PasteboardWriteFailure::not_published(failure(refused))),
                Err(error) => return Err(PasteboardWriteFailure::not_published(error)),
            }
        }
        match self.ops.set_string(text, PLAIN_TEXT_TYPE) {
            Ok(true) => {}
            Ok(false) => {
                return Err(PasteboardWriteFailure::not_published(failure(
                    "the pasteboard refused the value",
                )));
            }
            // An error is not a refusal: the value may have been stored.
            Err(error) => return Err(PasteboardWriteFailure::published(error)),
        }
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

    fn clear_at_count(&self, expected: i64) -> Result<PasteboardClear, PlatformError> {
        self.ops.clear_at_count(expected)
    }

    fn copy_payload(&self) -> Result<Option<CopyPayload>, PlatformError> {
        let Some(types) = self.ops.single_item_types()? else {
            return Ok(None);
        };
        if types.len() != 3
            || ![COPY_OWNER_TYPE, CONCEALED_TYPE, PLAIN_TEXT_TYPE]
                .iter()
                .all(|kind| types.iter().any(|actual| actual == kind))
        {
            return Ok(None);
        }
        if !self
            .ops
            .string_for_type(CONCEALED_TYPE)?
            .is_some_and(|marker| marker.is_empty())
        {
            return Ok(None);
        }
        let Some(marker) = self.ops.string_for_type(COPY_OWNER_TYPE)? else {
            return Ok(None);
        };
        Ok(self
            .ops
            .string_for_type(PLAIN_TEXT_TYPE)?
            .map(|text| CopyPayload {
                marker: marker.to_string(),
                text,
            }))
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
    fn clear_at_count(&self, expected: i64) -> Result<PasteboardClear, PlatformError> {
        appkit::clear_at_count(expected)
    }
    fn set_string(&self, text: &str, kind: &str) -> Result<bool, PlatformError> {
        appkit::set_string(text, kind)
    }
    fn change_count(&self) -> Result<i64, PlatformError> {
        appkit::change_count()
    }
    fn single_item_types(&self) -> Result<Option<Vec<String>>, PlatformError> {
        appkit::single_item_types()
    }
    fn string_for_type(
        &self,
        kind: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, PlatformError> {
        appkit::string_for_type(kind)
    }
}

/// The documented `NSPasteboard` message sends.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod appkit {
    use super::PasteboardClear;
    use objc2::ffi::{NSInteger, NSUInteger};
    use objc2::rc::{Allocated, Retained, autoreleasepool};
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

    const UTF8_ENCODING: NSUInteger = 4; // NSUTF8StringEncoding

    fn ns_string(value: &str) -> Option<Retained<AnyObject>> {
        // SAFETY: alloc/initializer follow NSString's ownership rules. The
        // initializer copies precisely the UTF-8 buffer, including any NUL.
        let allocated: Allocated<AnyObject> = unsafe { msg_send![class!(NSString), alloc] };
        // SAFETY: see above; `value` is valid for `value.len()` bytes during the call.
        unsafe {
            msg_send![allocated, initWithBytes: value.as_ptr().cast::<std::ffi::c_void>(),
                length: value.len(), encoding: UTF8_ENCODING]
        }
    }

    fn utf8_string(value: &AnyObject) -> Option<zeroize::Zeroizing<String>> {
        // SAFETY: `dataUsingEncoding:` returns NSData or nil. Its bytes and
        // length describe the same retained buffer, including embedded NULs.
        let data: Option<Retained<AnyObject>> =
            unsafe { msg_send![value, dataUsingEncoding: UTF8_ENCODING] };
        let data = data?;
        // SAFETY: `data` is a retained NSData; `length` has no preconditions.
        let len: NSUInteger = unsafe { msg_send![&*data, length] };
        if len == 0 {
            return Some(zeroize::Zeroizing::new(String::new()));
        }
        // SAFETY: `bytes` of a non-empty NSData is a non-null pointer to `len` bytes.
        let utf8: *const u8 = unsafe { msg_send![&*data, bytes] };
        // SAFETY: valid for `len` bytes while `data` is retained (this scope).
        let bytes = unsafe { std::slice::from_raw_parts(utf8, len) };
        std::str::from_utf8(bytes)
            .ok()
            .map(|text| zeroize::Zeroizing::new(text.to_owned()))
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

    pub(super) fn single_item_types() -> Result<Option<Vec<String>>, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            // SAFETY: AppKit returns an NSArray of NSPasteboardItems or nil.
            let items: Option<Retained<AnyObject>> =
                unsafe { msg_send![&*pasteboard, pasteboardItems] };
            let Some(items) = items else { return Ok(None) };
            // SAFETY: `items` is a retained NSArray; `count` has no preconditions.
            let count: NSUInteger = unsafe { msg_send![&*items, count] };
            if count != 1 {
                return Ok(None);
            }
            // SAFETY: index 0 is in bounds because `count == 1`.
            let item: Retained<AnyObject> = unsafe { msg_send![&*items, objectAtIndex: 0_usize] };
            // SAFETY: `types` on NSPasteboardItem returns an array of NSStrings.
            let types: Retained<AnyObject> = unsafe { msg_send![&*item, types] };
            // SAFETY: `types` is a retained NSArray; `count` has no preconditions.
            let len: NSUInteger = unsafe { msg_send![&*types, count] };
            if len != 3 {
                return Ok(None);
            }
            let decoded = (0..len)
                .map(|i| {
                    // SAFETY: `i < len`, the array's count.
                    let kind: Retained<AnyObject> = unsafe { msg_send![&*types, objectAtIndex: i] };
                    utf8_string(&kind).map(|kind| kind.to_string())
                })
                .collect();
            Ok(decoded)
        })
    }

    /// `stringForType:` — `nil` when the pasteboard does not carry the type.
    pub(super) fn string_for_type(
        kind: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            let Some(kind) = ns_string(kind) else {
                return Err(failure("pasteboard type could not be created"));
            };
            // SAFETY: `stringForType:` takes one NSString and returns an
            // autoreleased NSString or nil; objc2 retains a non-nil result.
            let value: Option<Retained<AnyObject>> =
                unsafe { msg_send![&*pasteboard, stringForType: &*kind] };
            Ok(value.as_deref().and_then(utf8_string))
        })
    }

    pub(super) fn clear() -> Result<i64, PlatformError> {
        autoreleasepool(|_| Ok(clear_contents(&general())))
    }

    fn clear_contents(pasteboard: &AnyObject) -> i64 {
        // SAFETY: `clearContents` returns the new change count.
        let after: NSInteger = unsafe { msg_send![pasteboard, clearContents] };
        i64::try_from(after).unwrap_or(0)
    }

    pub(super) fn clear_at_count(expected: i64) -> Result<PasteboardClear, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            super::clear_at_count(expected, count(&pasteboard), || {
                Ok(clear_contents(&pasteboard))
            })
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

        fn single_item_types(&self) -> Result<Option<Vec<String>>, PlatformError> {
            Ok(Some(
                self.stored
                    .lock()
                    .expect("stored")
                    .iter()
                    .map(|(kind, _)| kind.clone())
                    .collect(),
            ))
        }

        fn string_for_type(
            &self,
            kind: &str,
        ) -> Result<Option<zeroize::Zeroizing<String>>, PlatformError> {
            Ok(self
                .stored
                .lock()
                .expect("stored")
                .iter()
                .find(|(stored_kind, _)| stored_kind == kind)
                .map(|(_, text)| zeroize::Zeroizing::new(text.clone())))
        }
    }

    const COPY_ID: &str = "0011223344556677";

    #[test]
    fn a_write_stores_both_markers_before_the_value() {
        let writer = ConcealedWrite::new(FakeOps::accepting());
        let count = writer.write_concealed("canary", COPY_ID).expect("write");
        assert_eq!(count, 1);
        let stored = writer.ops.stored.lock().expect("stored").clone();
        assert_eq!(
            stored,
            [
                (COPY_OWNER_TYPE.to_owned(), COPY_ID.to_owned()),
                (CONCEALED_TYPE.to_owned(), String::new()),
                (PLAIN_TEXT_TYPE.to_owned(), "canary".to_owned()),
            ],
            "the owner id precedes the value, so a crash still attributes it"
        );
        let proof = writer
            .copy_payload()
            .expect("read")
            .expect("complete payload");
        assert_eq!(proof.marker, COPY_ID);
        assert_eq!(proof.text.as_str(), "canary");
    }

    #[test]
    fn a_custom_type_makes_an_otherwise_identical_item_ineligible() {
        let writer = ConcealedWrite::new(FakeOps::accepting());
        writer.write_concealed("canary", COPY_ID).expect("write");
        let kind = "org.example.custom";
        assert!(writer.ops.set_string("extra", kind).expect("custom type"));
        assert!(writer.copy_payload().expect("read").is_none());
        assert_eq!(writer.ops.clears.load(Ordering::SeqCst), 1);
        assert_eq!(
            writer
                .ops
                .string_for_type(kind)
                .expect("read")
                .as_deref()
                .map(String::as_str),
            Some("extra")
        );
    }

    /// Review S9/S10 I5: a marker the pasteboard refuses used to be ignored, so
    /// the copy succeeded while clipboard-history tools would have kept the
    /// value as ordinary text. Never publish if a marker is refused.
    #[test]
    fn a_refused_concealed_marker_does_not_publish_the_value() {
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
        assert!(!error.may_have_published, "the value was never sent");
        assert_eq!(
            writer.ops.clears.load(Ordering::SeqCst),
            1,
            "only the initial clear is allowed"
        );
        assert!(
            writer.copy_payload().expect("read").is_none(),
            "the incomplete item cannot authorize a clear"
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
        let proof = writer
            .copy_payload()
            .expect("read")
            .expect("complete payload");
        assert_eq!(proof.marker, COPY_ID);
        assert_eq!(proof.text.as_str(), "canary");
    }

    #[test]
    fn a_refused_value_does_not_trigger_an_unguarded_clear() {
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
            1,
            "only the initial clear is allowed"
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
