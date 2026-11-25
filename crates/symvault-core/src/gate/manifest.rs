//! Approval manifests: what was approved, bound to ciphertext, re-checked
//! after the grant.
//!
//! A manifest never decrypts and never parses an entry. It records, for each
//! target, the compare-and-set expectation of the entry's ciphertext file
//! bytes (design §5.6); for subjects outside the entry tree (`config.yaml`, the
//! persisted OAuth request) it records a digest of the exact bytes shown to the
//! person approving; and for content that only needs binding (a config key and
//! its new value) it records a *statement* digest that the manifest digest
//! covers but that is not re-read.
//!
//! The protocol is: hash, prompt, re-hash every target and live subject, and
//! refuse with `entry_changed` / `config_changed` / `oauth_flow_changed` on any
//! difference — including a missing file — before anything is decrypted.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::error::GateError;
use super::operation::GateOperation;
use super::version::VersionToken;

/// The side of the vault that supplies bytes to re-hash.
///
/// Implementations read ciphertext (a store read, never a decrypt) and are
/// allowed to fail closed by returning `None`.
pub trait ManifestSource {
    /// The current ciphertext bytes of one entry path.
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>>;
    /// The current bytes of one live subject (a file outside the entry tree).
    fn subject(&mut self, label: &str) -> Option<Vec<u8>>;
    /// Every entry path currently in scope, for the bulk drift check.
    fn paths(&mut self) -> Vec<String>;
}

/// What the manifest expects to find at one path when it is re-checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetExpectation {
    /// The bytes must still hash to this token.
    Ciphertext(VersionToken),
    /// The path must still be absent (compare-and-set create).
    Absent,
}

impl TargetExpectation {
    /// Stable name for the audit trail and the receipt.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ciphertext(_) => "present",
            Self::Absent => "absent",
        }
    }

    /// The token, if the target is expected to exist.
    #[must_use]
    pub const fn token(self) -> Option<VersionToken> {
        match self {
            Self::Ciphertext(token) => Some(token),
            Self::Absent => None,
        }
    }
}

/// One entry path and its expectation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestTarget {
    path: String,
    expectation: TargetExpectation,
}

impl ManifestTarget {
    /// The entry path, exactly as the caller named it.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The expectation for this path.
    #[must_use]
    pub const fn expectation(&self) -> TargetExpectation {
        self.expectation
    }
}

/// Which class a re-read subject belongs to; it decides the refusal code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectKind {
    /// An entry-side subject: a mismatch is `entry_changed`.
    Entry,
    /// `config.yaml`: a mismatch is `config_changed`.
    Config,
    /// The persisted OAuth request: a mismatch is `oauth_flow_changed`.
    OAuth,
}

impl SubjectKind {
    /// Stable name used in the canonical digest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Config => "config",
            Self::OAuth => "oauth",
        }
    }

    /// The refusal raised when this subject changed after the grant.
    #[must_use]
    pub const fn refusal(self) -> GateError {
        match self {
            Self::Entry => GateError::EntryChanged,
            Self::Config => GateError::ConfigChanged,
            Self::OAuth => GateError::OAuthFlowChanged,
        }
    }
}

/// A subject that is re-read and compared after the grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestSubject {
    label: String,
    kind: SubjectKind,
    digest: ManifestDigest,
}

impl ManifestSubject {
    /// The label the source is asked to resolve.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The subject class.
    #[must_use]
    pub const fn kind(&self) -> SubjectKind {
        self.kind
    }

    /// The digest of the bytes shown to the approver.
    #[must_use]
    pub const fn digest(&self) -> ManifestDigest {
        self.digest
    }
}

/// A full SHA-256 digest, rendered as 64 lowercase hex characters.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ManifestDigest([u8; 32]);

impl ManifestDigest {
    /// Digests the exact bytes.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut value = [0_u8; 32];
        value.copy_from_slice(&digest);
        Self(value)
    }

    /// The digest as 64 lowercase hex characters.
    #[must_use]
    pub fn as_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }
}

impl fmt::Display for ManifestDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.as_hex())
    }
}

impl Serialize for ManifestDigest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_hex())
    }
}

impl<'de> Deserialize<'de> for ManifestDigest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let bytes = value.as_bytes();
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom(
                "manifest digest must be 64 hex characters",
            ));
        }
        let mut digest = [0_u8; 32];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (index, pair) in pairs.iter().enumerate() {
            let high = hex_nibble(pair[0])
                .ok_or_else(|| serde::de::Error::custom("manifest digest is not hex"))?;
            let low = hex_nibble(pair[1])
                .ok_or_else(|| serde::de::Error::custom("manifest digest is not hex"))?;
            digest[index] = (high << 4) | low;
        }
        Ok(Self(digest))
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The approved set of targets, live subjects and statements for one operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    operation: GateOperation,
    targets: Vec<ManifestTarget>,
    subjects: Vec<ManifestSubject>,
    statements: Vec<(String, ManifestDigest)>,
}

impl Manifest {
    /// Starts an empty manifest for one operation.
    #[must_use]
    pub fn new(operation: GateOperation) -> Self {
        Self {
            operation,
            targets: Vec::new(),
            subjects: Vec::new(),
            statements: Vec::new(),
        }
    }

    /// Binds a target to the ciphertext bytes the caller just read.
    pub fn expect_bytes(&mut self, path: impl Into<String>, ciphertext: &[u8]) -> &mut Self {
        let token = VersionToken::from_ciphertext(ciphertext);
        self.targets.push(ManifestTarget {
            path: path.into(),
            expectation: TargetExpectation::Ciphertext(token),
        });
        self
    }

    /// Binds a target to an already-known token (`--expect-version`).
    pub fn expect_version(&mut self, path: impl Into<String>, token: VersionToken) -> &mut Self {
        self.targets.push(ManifestTarget {
            path: path.into(),
            expectation: TargetExpectation::Ciphertext(token),
        });
        self
    }

    /// Requires the path to be absent at re-check time.
    pub fn expect_absent(&mut self, path: impl Into<String>) -> &mut Self {
        self.targets.push(ManifestTarget {
            path: path.into(),
            expectation: TargetExpectation::Absent,
        });
        self
    }

    /// Binds a live subject that is re-read after the grant.
    pub fn bind_subject(
        &mut self,
        label: impl Into<String>,
        kind: SubjectKind,
        bytes: &[u8],
    ) -> &mut Self {
        self.subjects.push(ManifestSubject {
            label: label.into(),
            kind,
            digest: ManifestDigest::of(bytes),
        });
        self
    }

    /// Binds content that only enters the manifest digest (a config key and its
    /// new value, an argv list, a template variable).
    pub fn bind_statement(&mut self, label: impl Into<String>, bytes: &[u8]) -> &mut Self {
        self.statements
            .push((label.into(), ManifestDigest::of(bytes)));
        self
    }

    /// The operation this manifest approves.
    #[must_use]
    pub const fn operation(&self) -> GateOperation {
        self.operation
    }

    /// The entry targets, in insertion order.
    #[must_use]
    pub fn targets(&self) -> &[ManifestTarget] {
        &self.targets
    }

    /// The live subjects, in insertion order.
    #[must_use]
    pub fn subjects(&self) -> &[ManifestSubject] {
        &self.subjects
    }

    /// Returns whether the manifest binds nothing, which is never approvable.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty() && self.subjects.is_empty() && self.statements.is_empty()
    }

    /// The canonical manifest digest.
    ///
    /// The encoding is length-prefixed so no path, label or digest can collide
    /// with a delimiter, and the order is by (kind, name) so two equal manifests
    /// always produce the same digest.
    #[must_use]
    pub fn digest(&self) -> ManifestDigest {
        let mut hasher = Sha256::new();
        absorb(&mut hasher, b"symvault-gate-manifest-v1");
        absorb(&mut hasher, self.operation.as_str().as_bytes());

        let mut targets: Vec<&ManifestTarget> = self.targets.iter().collect();
        targets.sort_by(|left, right| left.path.cmp(&right.path));
        for target in targets {
            absorb(&mut hasher, b"target");
            absorb(&mut hasher, target.path.as_bytes());
            match target.expectation {
                TargetExpectation::Ciphertext(token) => {
                    absorb(&mut hasher, b"present");
                    absorb(&mut hasher, token.as_hex().as_bytes());
                }
                TargetExpectation::Absent => absorb(&mut hasher, b"absent"),
            }
        }

        let mut subjects: Vec<&ManifestSubject> = self.subjects.iter().collect();
        subjects.sort_by(|left, right| left.label.cmp(&right.label));
        for subject in subjects {
            absorb(&mut hasher, b"subject");
            absorb(&mut hasher, subject.kind.as_str().as_bytes());
            absorb(&mut hasher, subject.label.as_bytes());
            absorb(&mut hasher, subject.digest.as_hex().as_bytes());
        }

        let mut statements: Vec<&(String, ManifestDigest)> = self.statements.iter().collect();
        statements.sort_by(|left, right| left.0.cmp(&right.0));
        for (label, digest) in statements {
            absorb(&mut hasher, b"statement");
            absorb(&mut hasher, label.as_bytes());
            absorb(&mut hasher, digest.as_hex().as_bytes());
        }

        let digest = hasher.finalize();
        let mut value = [0_u8; 32];
        value.copy_from_slice(&digest);
        ManifestDigest(value)
    }

    /// Re-hashes every target and live subject and refuses on any difference.
    ///
    /// # Errors
    ///
    /// - [`GateError::InvalidManifest`] when the manifest binds nothing.
    /// - [`GateError::EntryChanged`] for a changed, missing or unexpectedly
    ///   present entry target.
    /// - The subject's refusal ([`GateError::ConfigChanged`],
    ///   [`GateError::OAuthFlowChanged`] or [`GateError::EntryChanged`]) for a
    ///   changed or missing live subject.
    pub fn verify(&self, source: &mut dyn ManifestSource) -> Result<(), GateError> {
        if self.is_empty() {
            return Err(GateError::InvalidManifest);
        }
        for target in &self.targets {
            let current = source.ciphertext(&target.path);
            match (target.expectation, current) {
                (TargetExpectation::Ciphertext(token), Some(bytes)) => {
                    if !token.matches_ciphertext(&bytes) {
                        return Err(GateError::EntryChanged);
                    }
                }
                (TargetExpectation::Ciphertext(_), None) => return Err(GateError::EntryChanged),
                (TargetExpectation::Absent, Some(_)) => return Err(GateError::EntryChanged),
                (TargetExpectation::Absent, None) => {}
            }
        }
        self.verify_subjects(source)
    }

    /// Re-hashes only the live subjects: the files a call takes a value from at
    /// use time (design §5.6).
    ///
    /// A caller that is about to read a credential or a host out of a subject
    /// re-reads it once and compares it with the approved digest, so a file
    /// edited after the gate's own verification is refused rather than used
    /// (review S7-fix High). The bytes read here are the caller's only source
    /// of those values; the entry targets are the release path's business.
    ///
    /// # Errors
    ///
    /// The subject's refusal ([`GateError::ConfigChanged`],
    /// [`GateError::OAuthFlowChanged`] or [`GateError::EntryChanged`]) for a
    /// changed or missing live subject.
    pub fn verify_subjects(&self, source: &mut dyn ManifestSource) -> Result<(), GateError> {
        for subject in &self.subjects {
            let Some(bytes) = source.subject(&subject.label) else {
                return Err(subject.kind.refusal());
            };
            if ManifestDigest::of(&bytes) != subject.digest {
                return Err(subject.kind.refusal());
            }
        }
        Ok(())
    }

    /// Verifies every target and additionally requires the enumerated set to be
    /// exactly the manifest's set (bulk drift, design §5.6).
    ///
    /// # Errors
    ///
    /// As [`Self::verify`], plus [`GateError::EntryChanged`] when the second
    /// enumeration differs from the approved set.
    pub fn verify_scope(
        &self,
        source: &mut dyn ManifestSource,
        enumerate: impl FnOnce(&mut dyn ManifestSource) -> Vec<String>,
    ) -> Result<(), GateError> {
        self.verify(source)?;
        let mut approved: Vec<&str> = self
            .targets
            .iter()
            .filter(|target| target.expectation.token().is_some())
            .map(|target| target.path.as_str())
            .collect();
        approved.sort_unstable();

        let mut current: Vec<String> = enumerate(source);
        current.sort_unstable();
        let current: Vec<&str> = current.iter().map(String::as_str).collect();
        if approved != current {
            return Err(GateError::EntryChanged);
        }
        Ok(())
    }
}

fn absorb(hasher: &mut Sha256, part: &[u8]) {
    let length = u64::try_from(part.len()).unwrap_or(u64::MAX);
    hasher.update(length.to_be_bytes());
    hasher.update(part);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Manifest, ManifestDigest, ManifestSource, SubjectKind};
    use crate::gate::{GateError, GateOperation, VersionToken};

    /// A store-shaped fake: path → ciphertext, label → subject bytes.
    #[derive(Default)]
    struct Snapshot {
        entries: BTreeMap<String, Vec<u8>>,
        subjects: BTreeMap<String, Vec<u8>>,
    }

    impl Snapshot {
        fn with_entry(mut self, path: &str, bytes: &[u8]) -> Self {
            self.entries.insert(path.to_owned(), bytes.to_vec());
            self
        }

        fn with_subject(mut self, label: &str, bytes: &[u8]) -> Self {
            self.subjects.insert(label.to_owned(), bytes.to_vec());
            self
        }
    }

    impl ManifestSource for Snapshot {
        fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
            self.entries.get(path).cloned()
        }

        fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
            self.subjects.get(label).cloned()
        }

        fn paths(&mut self) -> Vec<String> {
            self.entries.keys().cloned().collect()
        }
    }

    fn single_entry_manifest(path: &str, bytes: &[u8]) -> Manifest {
        let mut manifest = Manifest::new(GateOperation::Reveal);
        manifest.expect_bytes(path, bytes);
        manifest
    }

    #[test]
    fn an_unchanged_target_verifies() {
        let mut manifest = single_entry_manifest("entries/github", b"ciphertext-v1");
        manifest.bind_statement("field", b"password");
        let mut source = Snapshot::default().with_entry("entries/github", b"ciphertext-v1");
        assert_eq!(manifest.verify(&mut source), Ok(()));
    }

    #[test]
    fn any_byte_change_between_hash_and_release_is_entry_changed() {
        let manifest = single_entry_manifest("entries/github", b"ciphertext-v1");
        let mut source = Snapshot::default().with_entry("entries/github", b"ciphertext-v2");
        assert_eq!(manifest.verify(&mut source), Err(GateError::EntryChanged));
    }

    #[test]
    fn a_deleted_entry_is_entry_changed_not_not_found() {
        let manifest = single_entry_manifest("entries/github", b"ciphertext-v1");
        let mut source = Snapshot::default();
        assert_eq!(manifest.verify(&mut source), Err(GateError::EntryChanged));
        assert_eq!(GateError::EntryChanged.exit_status(), 1);
    }

    #[test]
    fn compare_and_set_create_requires_absence() {
        let mut manifest = Manifest::new(GateOperation::Edit);
        manifest.expect_absent("entries/new");
        let mut empty = Snapshot::default();
        assert_eq!(manifest.verify(&mut empty), Ok(()));

        let mut raced = Snapshot::default().with_entry("entries/new", b"someone else");
        assert_eq!(manifest.verify(&mut raced), Err(GateError::EntryChanged));
    }

    #[test]
    fn a_manifest_that_binds_nothing_is_refused() {
        let manifest = Manifest::new(GateOperation::Reveal);
        assert!(manifest.is_empty());
        let mut source = Snapshot::default();
        assert_eq!(
            manifest.verify(&mut source),
            Err(GateError::InvalidManifest)
        );
    }

    #[test]
    fn subject_refusals_follow_the_subject_class() {
        for (kind, expected) in [
            (SubjectKind::Entry, GateError::EntryChanged),
            (SubjectKind::Config, GateError::ConfigChanged),
            (SubjectKind::OAuth, GateError::OAuthFlowChanged),
        ] {
            let mut manifest = Manifest::new(GateOperation::OAuthGrant);
            manifest.bind_subject("request", kind, b"approved bytes");
            let mut changed = Snapshot::default().with_subject("request", b"edited bytes");
            assert_eq!(manifest.verify(&mut changed), Err(expected));

            let mut missing = Snapshot::default();
            assert_eq!(manifest.verify(&mut missing), Err(expected));
        }
    }

    #[test]
    fn a_live_subject_that_still_matches_verifies() {
        let mut manifest = Manifest::new(GateOperation::ConfigDowngrade);
        manifest.bind_subject("config.yaml", SubjectKind::Config, b"security: {}\n");
        let mut source = Snapshot::default().with_subject("config.yaml", b"security: {}\n");
        assert_eq!(manifest.verify(&mut source), Ok(()));
    }

    #[test]
    fn the_digest_is_stable_order_independent_and_covers_every_part() {
        let mut left = Manifest::new(GateOperation::Run);
        left.expect_bytes("entries/a", b"a");
        left.expect_bytes("entries/b", b"b");
        left.bind_statement("argv", b"printf hi");
        left.bind_subject("template", SubjectKind::Entry, b"tpl");

        let mut right = Manifest::new(GateOperation::Run);
        right.bind_subject("template", SubjectKind::Entry, b"tpl");
        right.bind_statement("argv", b"printf hi");
        right.expect_bytes("entries/b", b"b");
        right.expect_bytes("entries/a", b"a");

        assert_eq!(left.digest(), right.digest());
        assert_eq!(left.digest().as_hex().len(), 64);

        let mut different_argv = left.clone();
        different_argv.bind_statement("argv", b"printf bye");
        assert_ne!(left.digest(), different_argv.digest());

        let mut different_operation = left.clone();
        different_operation.operation = GateOperation::Export;
        assert_ne!(left.digest(), different_operation.digest());
    }

    #[test]
    fn digest_encoding_cannot_be_confused_by_delimiter_style_content() {
        // "a\0b" as one path must not equal "a" + "b" as two paths.
        let mut one = Manifest::new(GateOperation::Export);
        one.expect_version("a\0b", VersionToken::from_ciphertext(b"x"));
        let mut two = Manifest::new(GateOperation::Export);
        two.expect_version("a", VersionToken::from_ciphertext(b"x"));
        two.expect_version("b", VersionToken::from_ciphertext(b"x"));
        assert_ne!(one.digest(), two.digest());
    }

    #[test]
    fn bulk_scope_drift_is_entry_changed() {
        let mut manifest = Manifest::new(GateOperation::Export);
        manifest.expect_bytes("entries/a", b"a");
        manifest.expect_bytes("entries/b", b"b");
        let mut source = Snapshot::default()
            .with_entry("entries/a", b"a")
            .with_entry("entries/b", b"b");

        assert_eq!(manifest.verify_scope(&mut source, |s| s.paths()), Ok(()));
        assert_eq!(
            manifest.verify_scope(&mut source, |_| vec![
                "entries/a".into(),
                "entries/b".into(),
                "entries/c".into()
            ]),
            Err(GateError::EntryChanged),
            "a new entry in scope is drift"
        );
        assert_eq!(
            manifest.verify_scope(&mut source, |_| vec!["entries/a".into()]),
            Err(GateError::EntryChanged),
            "a removed entry is drift"
        );
    }

    #[test]
    fn digest_serialises_as_hex_and_rejects_bad_input() {
        let digest = ManifestDigest::of(b"manifest");
        let json = serde_json::to_string(&digest).expect("serialize");
        assert_eq!(json, format!("\"{}\"", digest.as_hex()));
        let decoded: ManifestDigest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, digest);
        assert!(serde_json::from_str::<ManifestDigest>("\"abcd\"").is_err());
        assert!(
            serde_json::from_str::<ManifestDigest>(&format!("\"{}zz\"", "0".repeat(62))).is_err()
        );
    }

    #[test]
    fn expectations_render_their_shape() {
        let token = VersionToken::from_ciphertext(b"bytes");
        let mut manifest = Manifest::new(GateOperation::Edit);
        manifest.expect_version("entries/a", token);
        manifest.expect_absent("entries/b");
        let targets = manifest.targets();
        assert_eq!(targets[0].path(), "entries/a");
        assert_eq!(targets[0].expectation().as_str(), "present");
        assert_eq!(targets[0].expectation().token(), Some(token));
        assert_eq!(targets[1].expectation().as_str(), "absent");
        assert_eq!(targets[1].expectation().token(), None);
    }
}
