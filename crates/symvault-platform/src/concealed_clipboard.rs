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
//! The check and the clear are two separate calls; a foreign write that lands
//! between them is still lost. That window is the documented limit of the
//! change-count guard (design §6.4) and is why a detached clearer re-checks
//! before reporting.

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

/// The production pasteboard for this host.
#[must_use]
pub fn native_concealed_pasteboard() -> std::sync::Arc<dyn ConcealedPasteboard> {
    #[cfg(target_os = "macos")]
    {
        std::sync::Arc::new(SystemPasteboard::new(MacOsPasteboard))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::sync::Arc::new(SystemPasteboard::new(UnavailablePasteboard))
    }
}

/// The real `NSPasteboard` backend.
///
/// It talks to AppKit in-process — the same mechanism `/usr/bin/pbcopy` uses —
/// from a process that has no run loop and no main-thread UI. If a future macOS
/// restricts general-pasteboard access to a GUI main thread, this moves into a
/// helper; the trait shape (change counts in, counters out) is already what such
/// a helper would return.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub struct MacOsPasteboard;

#[cfg(target_os = "macos")]
impl PasteboardBackend for MacOsPasteboard {
    fn write_concealed(&self, text: &str) -> Result<i64, PlatformError> {
        appkit::write_concealed(text)
    }
    fn change_count(&self) -> Result<i64, PlatformError> {
        appkit::change_count()
    }
    fn clear(&self) -> Result<i64, PlatformError> {
        appkit::clear()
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

    /// `NSPasteboardTypeString`.
    const PLAIN_TEXT: &str = "public.utf8-plain-text";
    /// The community convention that marks a clipboard entry as sensitive.
    pub(super) const CONCEALED: &str = "org.nspasteboard.ConcealedType";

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

    pub(super) fn write_concealed(text: &str) -> Result<i64, PlatformError> {
        autoreleasepool(|_| {
            let pasteboard = general();
            // SAFETY: `clearContents` returns the new change count and takes no
            // arguments.
            let _: NSInteger = unsafe { msg_send![&*pasteboard, clearContents] };
            let (Some(value), Some(kind), Some(marker), Some(concealed_kind)) = (
                ns_string(text),
                ns_string(PLAIN_TEXT),
                ns_string(""),
                ns_string(CONCEALED),
            ) else {
                return Err(failure("pasteboard type could not be created"));
            };
            // SAFETY: both arguments are NSString instances owned for the call.
            let stored: Bool =
                unsafe { msg_send![&*pasteboard, setString: &*value, forType: &*kind] };
            if !stored.as_bool() {
                return Err(failure("the pasteboard refused the value"));
            }
            // The concealed marker carries no data of its own; its presence on
            // the item is the whole signal.
            // SAFETY: as above.
            let _: Bool =
                unsafe { msg_send![&*pasteboard, setString: &*marker, forType: &*concealed_kind] };
            Ok(count(&pasteboard))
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
