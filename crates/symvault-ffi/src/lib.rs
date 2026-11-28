//! Rust replacement for the gomobile `pkg/mobilebind` bridge (FFI-001), now the
//! ABI v2 value-approval surface of design §7.5.
//!
//! * [`api`] holds the functions with Go-identical results and error texts,
//!   built on `symvault-crypto` and `symvault-store`.
//! * [`value`] holds the two ABI v2 exports the iOS host reads values through:
//!   F22 (`entry_metadata_json`, ungated) and F23 (`read_value_json`, one
//!   approved scalar), plus the host seam F23 runs on.
//! * [`abi`] exposes them as a narrow C ABI (`swift/Sources/CSymvaultFFI/include/symvault_ffi.h`) with
//!   caller-freed buffers, an explicit error out-parameter and no unwinding
//!   across the boundary.
//!
//! The behavior is pinned by `testdata/port/ffi/mobilebind.json`, recorded from
//! the real Go functions by `scripts/rust-port/cmd/mobilebindgen`. The release
//! symbol set is `testdata/ffi/release-symbols.txt`, checked by
//! `scripts/rust-port/ffi-symbols-check.py` (design §8.2 item 8).

#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

// Design §8.2 items 3–4: the scripted hosts and presence approvers of the
// regression tests are a test double. A release build that enables the feature
// must fail to compile, exactly like `symvault-platform`'s doubles, so a shipped
// staticlib can never be told what the thread or the application state "is" by
// anything but the OS.
#[cfg(all(feature = "approver-test-double", not(debug_assertions)))]
compile_error!(
    "feature `approver-test-double` is a test double and must never be enabled in a release build (design §8.2 items 3-4)"
);

pub mod api;
mod gotext;
mod marshal;
mod preflight;
pub mod value;
mod vault;

#[allow(unsafe_code)]
pub mod abi;
