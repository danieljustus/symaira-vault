//! [`ApprovedCall`] — the only capability that may release a value.
//!
//! The type has private fields and its constructor is visible only inside the
//! `gate` module tree (`pub(in crate::gate)`). No other crate — and no other
//! module of this crate, including the CLI, MCP, the FFI and the store — can
//! build one, so a value-releasing path that does not receive an `ApprovedCall`
//! cannot invent one. Slice S4 adds `ValueGate::require`, which is the single
//! producer inside this module.
//!
//! The call is a one-shot capability, not a cache: it is deliberately not
//! `Clone`, not `Default`, not deserialisable and not serialisable, so it cannot
//! be copied into a queue, a config value or a JSON payload.
//!
//! A struct literal and a direct constructor call both fail to compile from
//! outside `gate`:
//!
//! ```compile_fail
//! use symvault_core::gate::ApprovedCall;
//! // Every field is private to `gate`.
//! let _ = ApprovedCall {};
//! ```
//!
//! ```compile_fail
//! use symvault_core::gate::{ApprovedCall, GateOperation};
//! // The constructor is `pub(in crate::gate)`; it is not public API.
//! let _ = ApprovedCall::new(GateOperation::Reveal);
//! ```

use std::time::SystemTime;

use super::error::GateError;
use super::operation::{ApprovalMethod, AuditStage, RequestId};
use super::value::{GateAudit, GateAuditRow};
use super::{GateOperation, ManifestDigest, ManifestTarget, VersionToken};

/// Proof that one operation was approved for one manifest snapshot.
#[derive(Debug)]
pub struct ApprovedCall {
    operation: GateOperation,
    targets: Vec<ManifestTarget>,
    digest: ManifestDigest,
    method: ApprovalMethod,
    request: RequestId,
    granted_at: SystemTime,
}

impl ApprovedCall {
    /// Builds the capability.
    ///
    /// Visible only inside `gate`: the sole caller is `ValueGate::require`
    /// (slice S4), which runs the policy, availability, manifest, limiter,
    /// audit and prompt sequence first. The `dead_code` allowance disappears as
    /// soon as that caller exists.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::gate) fn new(
        operation: GateOperation,
        targets: Vec<ManifestTarget>,
        digest: ManifestDigest,
        method: ApprovalMethod,
        request: RequestId,
        granted_at: SystemTime,
    ) -> Self {
        Self {
            operation,
            targets,
            digest,
            method,
            request,
            granted_at,
        }
    }

    /// The operation the person approved.
    #[must_use]
    pub const fn operation(&self) -> GateOperation {
        self.operation
    }

    /// The digest of the manifest that was shown and approved.
    #[must_use]
    pub const fn manifest_digest(&self) -> ManifestDigest {
        self.digest
    }

    /// The approved targets, exactly as they were hashed before the prompt.
    #[must_use]
    pub fn targets(&self) -> &[ManifestTarget] {
        &self.targets
    }

    /// The approved version token of one path, if that path was in the manifest.
    #[must_use]
    pub fn version_of(&self, path: &str) -> Option<VersionToken> {
        self.targets
            .iter()
            .find(|target| target.path() == path)
            .and_then(|target| target.expectation().token())
    }

    /// How the approval was obtained.
    #[must_use]
    pub const fn method(&self) -> ApprovalMethod {
        self.method
    }

    /// The request id every audit row of this operation shares.
    #[must_use]
    pub const fn request(&self) -> &RequestId {
        &self.request
    }

    /// When the approval was granted.
    #[must_use]
    pub const fn granted_at(&self) -> SystemTime {
        self.granted_at
    }

    /// The age of the approval. `None` if the clock went backwards.
    #[must_use]
    pub fn age(&self, now: SystemTime) -> Option<std::time::Duration> {
        now.duration_since(self.granted_at).ok()
    }

    /// Appends the one `released` row of this call (design §6.5).
    ///
    /// This is the single place the release row is built, so every release site
    /// — CLI, MCP, TUI — writes the same operation, request id, manifest digest
    /// and target list that were shown and re-hashed. It is fail-closed: the
    /// caller must not produce the plaintext when this returns an error.
    ///
    /// # Errors
    ///
    /// [`GateError::AuditUnavailable`] when the sink cannot append the row.
    pub fn record_release(&self, audit: &dyn GateAudit) -> Result<(), GateError> {
        audit.append(GateAuditRow {
            operation: self.operation,
            stage: AuditStage::Released,
            request: &self.request,
            manifest: self.digest,
            method: Some(self.method),
            refusal: None,
            targets: &self.targets,
            oauth: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::ApprovedCall;
    use crate::gate::{
        ApprovalMethod, GateOperation, Manifest, ManifestDigest, RequestId, SubjectKind,
    };

    fn call() -> ApprovedCall {
        let mut manifest = Manifest::new(GateOperation::Reveal);
        manifest.expect_bytes("entries/github.token", b"ciphertext");
        manifest.bind_subject("request", SubjectKind::Entry, b"subject");
        ApprovedCall::new(
            manifest.operation(),
            manifest.targets().to_vec(),
            manifest.digest(),
            ApprovalMethod::TouchId,
            RequestId::parse("0123456789abcdef0123456789abcdef").expect("request id"),
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        )
    }

    #[test]
    fn the_call_carries_the_approved_snapshot_and_no_secret() {
        let call = call();
        assert_eq!(call.operation(), GateOperation::Reveal);
        assert_eq!(call.targets().len(), 1);
        assert_eq!(call.targets()[0].path(), "entries/github.token");
        assert_eq!(
            call.version_of("entries/github.token"),
            Some(call.targets()[0].expectation().token().expect("token"))
        );
        assert_eq!(call.version_of("entries/other"), None);
        assert_eq!(call.method(), ApprovalMethod::TouchId);
        assert_eq!(call.request().as_str(), "0123456789abcdef0123456789abcdef");
        assert_eq!(
            call.granted_at(),
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );
        assert_eq!(
            call.age(UNIX_EPOCH + Duration::from_secs(1_700_000_005)),
            Some(Duration::from_secs(5))
        );
        assert_eq!(call.age(UNIX_EPOCH), None);
        let debug = format!("{call:?}");
        assert!(!debug.contains("password"));
        assert!(!debug.contains("ciphertext"));
    }

    #[test]
    fn the_digest_is_the_manifest_digest_not_a_recomputed_one() {
        let mut manifest = Manifest::new(GateOperation::Copy);
        manifest.expect_bytes("entries/a", b"a");
        let digest: ManifestDigest = manifest.digest();
        let call = ApprovedCall::new(
            GateOperation::Copy,
            manifest.targets().to_vec(),
            digest,
            ApprovalMethod::DevicePassword,
            RequestId::parse("ffffffffffffffffffffffffffffffff").expect("request id"),
            UNIX_EPOCH,
        );
        assert_eq!(call.manifest_digest(), digest);
        assert!(call.method().is_weaker());
    }
}
