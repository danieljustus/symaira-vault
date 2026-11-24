//! The per-class manifest builders of design §5.6 (slice S16).
//!
//! [`crate::gate::Manifest`] can express anything; a call site could therefore
//! approve a weaker shape than the design names — a `config_downgrade` that
//! forgets the old value, an `access_grant` that forgets an entry it is about
//! to re-encrypt, an `oauth_grant` that binds the request but not the flow.
//! This module fixes *what each class must bind* in one place, so every call
//! site of that class builds the same manifest:
//!
//! | Operation | Live subjects (re-read after the grant) | Statements (digest only) |
//! |---|---|---|
//! | `access_grant` | target identity, an optional registry label + bytes, every entry the grant re-encrypts | the token id, tool list, TTL or pairing token of the grant |
//! | `config_downgrade`, `auth_change` | `config.yaml` | the changed key, its old and its new value |
//! | `hardening_purge` | — | the Keychain item name |
//! | `template_render` | the template file (a compiled-in template is a statement) | every referenced `(path, ciphertext)` |
//! | `oauth_grant` | the persisted flow record (canonical envelope) | the client, agent, redirect and scope text as one request digest |
//!
//! The protocol is unchanged from S2 — hash, prompt, re-hash — with one
//! addition: [`commit_check`] is the *second* re-check, run immediately before
//! the write. `ValueGate::require` already re-hashes after the prompt, but the
//! post-grant work of these classes (minting a token, re-encrypting entries,
//! rewriting `config.yaml`) takes time, and the write must land only on the
//! bytes the person approved.
//!
//! Nothing here decrypts, reads a file or prompts: the builders take the bytes
//! the caller has already read and return a [`Manifest`] or
//! [`GateError::InvalidManifest`].

use super::error::GateError;
use super::manifest::{Manifest, ManifestSource, SubjectKind};
use super::oauth_flow::{FlowId, OAuthRequest};

/// Label under which a `config.yaml` subject is re-read.
pub const CONFIG_SUBJECT: &str = "config.yaml";
/// Label under which the persisted OAuth flow record is re-read.
pub const OAUTH_SUBJECT: &str = "oauth-pending";
/// Statement label for a config change (key, old value, new value).
pub const CHANGE_STATEMENT: &str = "change";
/// Statement label for a purged Keychain item.
pub const PURGE_ITEM_STATEMENT: &str = "item";
/// Statement label for the OAuth request shown on the sheet.
pub const OAUTH_REQUEST_STATEMENT: &str = "request";
/// Prefix of the statement that binds one end of an OAuth flow.
pub const OAUTH_FLOW_STATEMENT_PREFIX: &str = "flow.";

/// The identity a grant is issued to (design §5.6: "target identity").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantSubject<'a> {
    /// A new or removed recipient public key.
    RecipientKey(&'a str),
    /// A paired device id.
    DeviceId(&'a str),
    /// An MCP token id.
    TokenId(&'a str),
    /// An agent profile name.
    AgentName(&'a str),
    /// An OAuth client id.
    OAuthClient(&'a str),
}

impl<'a> GrantSubject<'a> {
    /// Stable class name used in the manifest statement.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::RecipientKey(_) => "recipient_key",
            Self::DeviceId(_) => "device_id",
            Self::TokenId(_) => "token_id",
            Self::AgentName(_) => "agent_name",
            Self::OAuthClient(_) => "oauth_client",
        }
    }

    /// The identity itself.
    #[must_use]
    pub const fn value(self) -> &'a str {
        match self {
            Self::RecipientKey(value)
            | Self::DeviceId(value)
            | Self::TokenId(value)
            | Self::AgentName(value)
            | Self::OAuthClient(value) => value,
        }
    }

    /// `class:identity`, the label the plan (§5.6) calls "target identity".
    #[must_use]
    pub fn label(self) -> String {
        format!("{}:{}", self.kind(), self.value())
    }
}

/// One `access_grant` request (design §5.6).
#[derive(Clone, Copy, Debug)]
pub struct AccessGrant<'a> {
    /// Who receives (or loses) access.
    pub subject: GrantSubject<'a>,
    /// The registry the decision was taken against (recipient set, device
    /// list, token store): its label and current bytes. Re-read after the
    /// grant, so a concurrent add is `entry_changed` rather than a grant to a
    /// set nobody approved.
    pub registry: Option<(&'a str, &'a [u8])>,
    /// Every entry the grant re-encrypts, with the ciphertext seen at hash
    /// time. Empty is allowed when the grant binds a registry or a statement
    /// (a recipient or token that is registered but re-encrypts nothing yet,
    /// §5.6 "registry or recipient digest"); a grant that binds neither has no
    /// approved data and is refused.
    pub reencrypted: &'a [(&'a str, &'a [u8])],
    /// Further facts the grant binds by digest only: the token id, the tool
    /// list and TTL of a minted token, the pairing token of a device.
    pub statements: &'a [(&'a str, &'a [u8])],
}

/// One configuration change: the compare-and-set triple of design §5.6.
///
/// `old` is what the file is expected to hold (so a hand edit between reading
/// and writing is a mismatch), `new` is what the person approves. Both are
/// values the caller already parsed; neither is a secret, and the builder only
/// records their digests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigChange<'a> {
    /// The configuration key being changed (`security.value_approval`, …).
    pub key: &'a str,
    /// The value the file holds now, if it holds one.
    pub old: Option<&'a str>,
    /// The value the change writes, if it writes one.
    pub new: Option<&'a str>,
}

/// The manifest/data of one OAuth grant (design §5.12.3).
#[derive(Clone, Copy, Debug)]
pub struct OAuthGrant<'a> {
    /// The flow the persisted record belongs to.
    pub flow_id: &'a FlowId,
    /// The record's creation and expiry, in Unix seconds. They are part of the
    /// MAC envelope, so binding them here keeps the sheet honest about *this*
    /// record and not about any other (review r9 M2).
    pub created_at: u64,
    /// See [`Self::created_at`].
    pub expires_at: u64,
    /// The canonical request (client, agent, redirect, scopes, state, S256
    /// challenge) the person is approving.
    pub request: &'a OAuthRequest,
}

fn require_text(value: &str) -> Result<(), GateError> {
    // A manifest digest is content, not display, so nothing is stripped here;
    // a NUL would still be a caller bug that makes the label ambiguous.
    if value.is_empty() || value.contains('\0') {
        return Err(GateError::InvalidManifest);
    }
    Ok(())
}

/// Length-prefixed, presence-tagged encoding for a manifest statement.
///
/// `None` and `Some("")` must not collide, and neither must `["ab", "c"]` and
/// `["a", "bc"]`: every part carries a tag and a length, so two different
/// triples can never produce the same statement digest.
#[must_use]
fn canonical_parts(parts: &[Option<&str>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        match part {
            Some(value) => {
                out.push(1);
                let length = u64::try_from(value.len()).unwrap_or(u64::MAX);
                out.extend_from_slice(&length.to_be_bytes());
                out.extend_from_slice(value.as_bytes());
            }
            None => out.push(0),
        }
    }
    out
}

/// Builds the `access_grant` manifest (design §5.6).
///
/// `access_grant` is a bulk operation ([`super::GateOperation::is_bulk`]), so the
/// gate's post-grant check also re-enumerates the scope: the
/// [`ManifestSource`] a call site passes must answer
/// [`ManifestSource::paths`] with exactly the entries this grant re-encrypts,
/// not with the whole vault. A source that enumerates more (or fewer) paths
/// fails closed with `entry_changed`.
///
/// # Errors
///
/// [`GateError::InvalidManifest`] for an empty target identity, an empty
/// registry label, an empty path, or a grant that binds neither a registry, a
/// statement nor a re-encrypted entry.
pub fn access_grant(grant: &AccessGrant<'_>) -> Result<Manifest, GateError> {
    require_text(grant.subject.value())?;
    if grant.reencrypted.is_empty() && grant.registry.is_none() && grant.statements.is_empty() {
        return Err(GateError::InvalidManifest);
    }
    let mut manifest = Manifest::new(super::operation::GateOperation::AccessGrant);
    manifest.bind_statement("target", grant.subject.label().as_bytes());
    if let Some((label, bytes)) = grant.registry {
        require_text(label)?;
        manifest.bind_subject(label, SubjectKind::Entry, bytes);
    }
    for (label, bytes) in grant.statements {
        require_text(label)?;
        manifest.bind_statement((*label).to_owned(), bytes);
    }
    for (path, ciphertext) in grant.reencrypted {
        require_text(path)?;
        manifest.expect_bytes(*path, ciphertext);
    }
    Ok(manifest)
}

/// Builds the `config_downgrade` manifest (design §5.2, §5.6).
///
/// # Errors
///
/// [`GateError::InvalidManifest`] for an empty key, an empty config file, or a
/// change that names neither an old nor a new value.
pub fn config_downgrade(config: &[u8], change: &ConfigChange<'_>) -> Result<Manifest, GateError> {
    let manifest = Manifest::new(super::operation::GateOperation::ConfigDowngrade);
    config_change_manifest(manifest, config, change)
}

/// Builds the `auth_change` manifest (design §5.4, §5.6).
///
/// # Errors
///
/// As [`config_downgrade`].
pub fn auth_change(config: &[u8], change: &ConfigChange<'_>) -> Result<Manifest, GateError> {
    let manifest = Manifest::new(super::operation::GateOperation::AuthChange);
    config_change_manifest(manifest, config, change)
}

fn config_change_manifest(
    mut manifest: Manifest,
    config: &[u8],
    change: &ConfigChange<'_>,
) -> Result<Manifest, GateError> {
    require_text(change.key)?;
    if change.old.is_none() && change.new.is_none() {
        return Err(GateError::InvalidManifest);
    }
    if config.is_empty() {
        // An absent `config.yaml` is read as "no bytes" by some callers; that
        // is a state a config write must not be approved against, because the
        // compare-and-set would accept any file that appeared since.
        return Err(GateError::InvalidManifest);
    }
    manifest.bind_subject(CONFIG_SUBJECT, SubjectKind::Config, config);
    manifest.bind_statement(
        CHANGE_STATEMENT,
        &canonical_parts(&[Some(change.key), change.old, change.new]),
    );
    Ok(manifest)
}

/// Builds the `hardening_purge` manifest: one named Keychain item (design
/// §5.6). The item is deleted by HK3's engine, not here; this type is the
/// approval it will consume.
///
/// # Errors
///
/// [`GateError::InvalidManifest`] for an empty item name.
pub fn hardening_purge(item: &str) -> Result<Manifest, GateError> {
    require_text(item)?;
    let mut manifest = Manifest::new(super::operation::GateOperation::HardeningPurge);
    manifest.bind_statement(PURGE_ITEM_STATEMENT, item.as_bytes());
    Ok(manifest)
}

/// Where a template came from, which decides how `template_render` binds it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemplateSource<'a> {
    /// A template file on disk: bound as a live subject and re-read after the
    /// grant, so an edit during the prompt is `entry_changed`.
    File(&'a str),
    /// A compiled-in template: bound by digest only (there is no file to
    /// re-read), which is still part of the manifest the person approves.
    Builtin(&'a str),
}

/// Builds the `template_render` manifest: the template and every entry it
/// references, each bound to the ciphertext seen before the prompt
/// (design §5.6).
///
/// # Errors
///
/// [`GateError::InvalidManifest`] for an empty template label or content, or an
/// empty referenced path.
pub fn template_render(
    source: TemplateSource<'_>,
    template: &[u8],
    referenced: &[(&str, &[u8])],
) -> Result<Manifest, GateError> {
    let label = match source {
        TemplateSource::File(path) | TemplateSource::Builtin(path) => path,
    };
    require_text(label)?;
    if template.is_empty() {
        return Err(GateError::InvalidManifest);
    }
    let mut manifest = Manifest::new(super::operation::GateOperation::TemplateRender);
    match source {
        // `SubjectKind::Entry` keeps the refusal an entry-side one, so a
        // template edited during the prompt is `entry_changed` like every
        // other re-hash.
        TemplateSource::File(path) => {
            manifest.bind_subject(path, SubjectKind::Entry, template);
        }
        TemplateSource::Builtin(name) => {
            manifest.bind_statement(format!("template:{name}"), template);
        }
    }
    for (path, ciphertext) in referenced {
        require_text(path)?;
        manifest.expect_bytes(*path, ciphertext);
    }
    Ok(manifest)
}

/// Builds the `oauth_grant` manifest: the persisted flow record as the live
/// subject plus the request the sheet describes (design §5.6, §5.12.3).
///
/// The subject is the record's *canonical envelope* — schema, `flow_id`,
/// creation time, expiry and the canonical request — which is exactly the byte
/// range the record MAC covers. The approval CLI re-reads the pending file after
/// the prompt, re-parses it and recomputes this envelope, so a same-user edit of
/// any of those fields is `oauth_flow_changed` at [`commit_check`], breaks the
/// MAC, or (for an unknown key, another schema or a malformed id) fails to parse
/// at all: every route out of a tampered record ends the flow.
///
/// # Errors
///
/// [`GateError::InvalidManifest`] for an expiry that is not after the
/// creation time.
pub fn oauth_grant(grant: &OAuthGrant<'_>) -> Result<Manifest, GateError> {
    if grant.expires_at <= grant.created_at {
        return Err(GateError::InvalidManifest);
    }
    let envelope = grant
        .request
        .envelope_bytes(grant.flow_id, grant.created_at, grant.expires_at);
    let mut manifest = Manifest::new(super::operation::GateOperation::OAuthGrant);
    manifest.bind_subject(OAUTH_SUBJECT, SubjectKind::OAuth, &envelope);
    manifest.bind_statement(OAUTH_REQUEST_STATEMENT, &grant.request.canonical_bytes());
    manifest.bind_statement(
        format!("{OAUTH_FLOW_STATEMENT_PREFIX}id"),
        grant.flow_id.as_str().as_bytes(),
    );
    manifest.bind_statement(
        format!("{OAUTH_FLOW_STATEMENT_PREFIX}expiry"),
        grant.expires_at.to_string().as_bytes(),
    );
    Ok(manifest)
}

/// The second, commit-time re-check of design §5.6.
///
/// `ValueGate::require` re-hashes after the prompt; this call is for the step
/// immediately before the write, so that a change made while the caller was
/// minting a token, re-encrypting entries or composing new config bytes stops
/// the write instead of being overwritten by it. A bulk operation also
/// re-enumerates its scope.
///
/// # Errors
///
/// Whatever the re-hash refuses: `entry_changed`, `config_changed`,
/// `oauth_flow_changed` or the subject's own code.
pub fn commit_check(manifest: &Manifest, source: &mut dyn ManifestSource) -> Result<(), GateError> {
    if manifest.operation().is_bulk() {
        manifest.verify_scope(source, |source| source.paths())
    } else {
        manifest.verify(source)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        AccessGrant, ConfigChange, GrantSubject, OAuthGrant, TemplateSource, access_grant,
        auth_change, commit_check, config_downgrade, hardening_purge, oauth_grant, template_render,
    };
    use crate::gate::{
        FlowId, GateError, GateOperation, Manifest, ManifestDigest, ManifestSource, OAuthRequest,
    };

    #[derive(Default)]
    struct Source {
        entries: BTreeMap<String, Vec<u8>>,
        subjects: BTreeMap<String, Vec<u8>>,
    }

    impl Source {
        fn entry(mut self, path: &str, bytes: &[u8]) -> Self {
            self.entries.insert(path.to_owned(), bytes.to_vec());
            self
        }

        fn subject(mut self, label: &str, bytes: &[u8]) -> Self {
            self.subjects.insert(label.to_owned(), bytes.to_vec());
            self
        }
    }

    impl ManifestSource for Source {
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

    fn request() -> OAuthRequest {
        OAuthRequest::new(
            "cli",
            "http://127.0.0.1:8765/callback",
            vec!["vault:read".into(), "vault:write".into()],
            "hermes",
            "state-1",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )
        .expect("request")
    }

    fn flow() -> FlowId {
        FlowId::parse(&"ab".repeat(32)).expect("flow id")
    }

    #[test]
    fn access_grant_binds_the_identity_the_registry_and_every_entry() {
        let manifest = access_grant(&AccessGrant {
            subject: GrantSubject::DeviceId("device-7"),
            registry: Some(("devices.json", b"{}")),
            reencrypted: &[
                ("entries/github", b"cipher-a"),
                ("entries/aws", b"cipher-b"),
            ],
            statements: &[],
        })
        .expect("manifest");
        assert_eq!(manifest.operation(), GateOperation::AccessGrant);
        assert!(manifest.operation().is_bulk());
        assert_eq!(manifest.targets().len(), 2);

        let mut source = Source::default()
            .entry("entries/github", b"cipher-a")
            .entry("entries/aws", b"cipher-b")
            .subject("devices.json", b"{}");
        assert_eq!(commit_check(&manifest, &mut source), Ok(()));

        // One re-encrypted entry changed: no grant.
        let mut changed = Source::default()
            .entry("entries/github", b"cipher-a")
            .entry("entries/aws", b"cipher-c")
            .subject("devices.json", b"{}");
        assert_eq!(
            commit_check(&manifest, &mut changed),
            Err(GateError::EntryChanged)
        );

        // The registry gained a device after the prompt: the subject digest
        // no longer matches, so the grant is not committed.
        let mut drifted = Source::default()
            .entry("entries/github", b"cipher-a")
            .entry("entries/aws", b"cipher-b")
            .subject("devices.json", b"{ \"device-8\": true }");
        assert_eq!(
            commit_check(&manifest, &mut drifted),
            Err(GateError::EntryChanged)
        );

        // A new entry in the re-encryption set is set drift, not a skip.
        let mut enumerated = Source::default()
            .entry("entries/github", b"cipher-a")
            .entry("entries/aws", b"cipher-b")
            .subject("devices.json", b"{}");
        assert_eq!(
            manifest.verify_scope(&mut enumerated, |s| s.paths()),
            Ok(())
        );
        assert_eq!(
            manifest.verify_scope(&mut enumerated, |_| vec![
                "entries/github".into(),
                "entries/aws".into(),
                "entries/new".into()
            ]),
            Err(GateError::EntryChanged)
        );
    }

    #[test]
    fn access_grant_refuses_an_empty_identity_or_an_empty_entry_set() {
        assert_eq!(
            access_grant(&AccessGrant {
                subject: GrantSubject::AgentName(""),
                registry: None,
                reencrypted: &[("entries/a", b"a")],
                statements: &[],
            }),
            Err(GateError::InvalidManifest)
        );
        assert_eq!(
            access_grant(&AccessGrant {
                subject: GrantSubject::TokenId("tok-1"),
                registry: None,
                reencrypted: &[],
                statements: &[],
            }),
            Err(GateError::InvalidManifest)
        );
        assert_eq!(
            access_grant(&AccessGrant {
                subject: GrantSubject::RecipientKey("age1xyz"),
                registry: None,
                reencrypted: &[("", b"a")],
                statements: &[],
            }),
            Err(GateError::InvalidManifest)
        );
    }

    #[test]
    fn grant_subject_labels_name_class_and_identity() {
        assert_eq!(GrantSubject::DeviceId("d1").label(), "device_id:d1");
        assert_eq!(GrantSubject::OAuthClient("cli").kind(), "oauth_client");
        assert_eq!(GrantSubject::RecipientKey("age1x").value(), "age1x");
    }

    #[test]
    fn a_registry_only_grant_binds_the_registry_and_its_statements() {
        // A recipient or token registration re-encrypts nothing yet; the
        // registry bytes and the statements are the approved data (§5.6).
        let manifest = access_grant(&AccessGrant {
            subject: GrantSubject::TokenId("tok-7"),
            registry: Some(("mcp-tokens.json", b"[]")),
            reencrypted: &[],
            statements: &[("agent", b"hermes"), ("tools", b"*"), ("ttl", b"24h")],
        })
        .expect("registry-only manifest");
        assert!(manifest.targets().is_empty());
        assert_eq!(manifest.subjects().len(), 1);
        assert_eq!(
            manifest.verify(&mut Source::default().subject("mcp-tokens.json", b"[]")),
            Ok(())
        );
        // Each statement is part of the digest: a different TTL is a
        // different approval.
        let other = access_grant(&AccessGrant {
            subject: GrantSubject::TokenId("tok-7"),
            registry: Some(("mcp-tokens.json", b"[]")),
            reencrypted: &[],
            statements: &[("agent", b"hermes"), ("tools", b"*"), ("ttl", b"720h")],
        })
        .expect("other manifest");
        assert_ne!(manifest.digest(), other.digest());
        // A statement-only grant is possible (a device pairing token with no
        // registry file yet) and still binds something.
        assert!(
            access_grant(&AccessGrant {
                subject: GrantSubject::DeviceId("pair-1"),
                registry: None,
                reencrypted: &[],
                statements: &[("pairing_token", b"pair-1")],
            })
            .is_ok()
        );
    }

    #[test]
    fn a_builtin_template_is_bound_by_digest_not_re_read() {
        let manifest = template_render(
            TemplateSource::Builtin("env"),
            b"{{ .password }}",
            &[("entries/github", b"cipher-a")],
        )
        .expect("builtin manifest");
        // No subject, so nothing to re-read for the template; the entry is
        // still a live target.
        assert_eq!(manifest.subjects().len(), 0);
        assert_eq!(
            manifest.verify(&mut Source::default().entry("entries/github", b"cipher-a")),
            Ok(())
        );
        assert_ne!(
            manifest.digest(),
            template_render(
                TemplateSource::Builtin("env"),
                b"{{ .username }}",
                &[("entries/github", b"cipher-a")],
            )
            .expect("other template")
            .digest(),
            "the template bytes are part of the approval"
        );
    }

    #[test]
    fn config_downgrade_is_a_compare_and_set_on_the_config_bytes() {
        let change = ConfigChange {
            key: "security.value_approval",
            old: Some("required"),
            new: Some("off"),
        };
        let manifest = config_downgrade(b"security:\n  value_approval: required\n", &change)
            .expect("manifest");
        assert_eq!(manifest.operation(), GateOperation::ConfigDowngrade);

        let mut same =
            Source::default().subject("config.yaml", b"security:\n  value_approval: required\n");
        assert_eq!(manifest.verify(&mut same), Ok(()));

        let mut edited =
            Source::default().subject("config.yaml", b"security:\n  value_approval: off\n");
        assert_eq!(
            manifest.verify(&mut edited),
            Err(GateError::ConfigChanged),
            "a hand edit between hash and write is config_changed"
        );

        let mut missing = Source::default();
        assert_eq!(manifest.verify(&mut missing), Err(GateError::ConfigChanged));
    }

    #[test]
    fn a_config_change_digest_separates_key_old_and_new() {
        let base = ConfigChange {
            key: "k",
            old: Some("a"),
            new: Some("b"),
        };
        let first = config_downgrade(b"cfg", &base).expect("manifest").digest();
        for other in [
            ConfigChange {
                key: "k",
                old: Some("ab"),
                new: None,
            },
            ConfigChange {
                key: "k",
                old: None,
                new: Some("a"),
            },
            ConfigChange {
                key: "k",
                old: Some("a"),
                new: Some(""),
            },
            ConfigChange {
                key: "k2",
                old: Some("a"),
                new: Some("b"),
            },
        ] {
            assert_ne!(
                first,
                config_downgrade(b"cfg", &other).expect("manifest").digest(),
                "{other:?} must not share a digest"
            );
        }
    }

    #[test]
    fn config_changes_refuse_an_empty_key_an_empty_change_or_an_absent_config() {
        for change in [
            ConfigChange {
                key: "",
                old: Some("a"),
                new: Some("b"),
            },
            ConfigChange {
                key: "k",
                old: None,
                new: None,
            },
        ] {
            assert_eq!(
                config_downgrade(b"cfg", &change),
                Err(GateError::InvalidManifest),
                "{change:?}"
            );
            assert_eq!(
                auth_change(b"cfg", &change),
                Err(GateError::InvalidManifest)
            );
        }
        let valid = ConfigChange {
            key: "security.auth_method",
            old: Some("passphrase"),
            new: Some("touchid"),
        };
        assert_eq!(
            auth_change(b"", &valid),
            Err(GateError::InvalidManifest),
            "an absent config is not a comparable state"
        );
        let manifest = auth_change(b"authMethod: passphrase\n", &valid).expect("manifest");
        assert_eq!(manifest.operation(), GateOperation::AuthChange);
    }

    #[test]
    fn hardening_purge_binds_one_named_item() {
        let manifest = hardening_purge("symvault:/Users/x/.symvault|session").expect("manifest");
        assert_eq!(manifest.operation(), GateOperation::HardeningPurge);
        assert!(manifest.targets().is_empty());
        assert_eq!(manifest.subjects().len(), 0);
        assert_eq!(manifest.verify(&mut Source::default()), Ok(()));

        assert_eq!(hardening_purge(""), Err(GateError::InvalidManifest));
        assert_eq!(hardening_purge("a\0b"), Err(GateError::InvalidManifest));
        assert_ne!(
            manifest.digest(),
            hardening_purge("symvault:/Users/x/.symvault|identity")
                .expect("manifest")
                .digest()
        );
    }

    #[test]
    fn template_render_rehashes_the_template_and_every_reference() {
        let manifest = template_render(
            TemplateSource::File("templates/hello.md"),
            b"# {{ .password }}",
            &[("entries/github", b"cipher-a")],
        )
        .expect("manifest");
        assert_eq!(manifest.operation(), GateOperation::TemplateRender);

        let mut source = Source::default()
            .subject("templates/hello.md", b"# {{ .password }}")
            .entry("entries/github", b"cipher-a");
        assert_eq!(commit_check(&manifest, &mut source), Ok(()));

        let mut template_edited = Source::default()
            .subject("templates/hello.md", b"# {{ .password }} {{ .username }}")
            .entry("entries/github", b"cipher-a");
        assert_eq!(
            commit_check(&manifest, &mut template_edited),
            Err(GateError::EntryChanged),
            "a template edited during the prompt is entry_changed"
        );

        let mut entry_edited = Source::default()
            .subject("templates/hello.md", b"# {{ .password }}")
            .entry("entries/github", b"cipher-b");
        assert_eq!(
            commit_check(&manifest, &mut entry_edited),
            Err(GateError::EntryChanged)
        );

        assert_eq!(
            template_render(TemplateSource::File(""), b"x", &[]),
            Err(GateError::InvalidManifest)
        );
        assert_eq!(
            template_render(TemplateSource::File("templates/x"), b"", &[]),
            Err(GateError::InvalidManifest)
        );
        assert!(
            template_render(TemplateSource::File("templates/x"), b"const", &[]).is_ok(),
            "a template without references still binds its own digest"
        );
    }

    #[test]
    fn oauth_grant_binds_the_record_envelope_and_the_request() {
        let request = request();
        let flow = flow();
        let manifest = oauth_grant(&OAuthGrant {
            flow_id: &flow,
            created_at: 1_700_000_000,
            expires_at: 1_700_000_600,
            request: &request,
        })
        .expect("manifest");
        assert_eq!(manifest.operation(), GateOperation::OAuthGrant);
        assert_eq!(manifest.subjects().len(), 1);
        assert_eq!(manifest.subjects()[0].label(), "oauth-pending");

        let envelope = request.envelope_bytes(&flow, 1_700_000_000, 1_700_000_600);
        let mut source = Source::default().subject("oauth-pending", &envelope);
        assert_eq!(commit_check(&manifest, &mut source), Ok(()));

        // A flow id or an expiry that is not the one in the envelope is drift.
        let other_flow = FlowId::parse(&"cd".repeat(32)).expect("flow id");
        let mut retargeted = Source::default().subject(
            "oauth-pending",
            &request.envelope_bytes(&other_flow, 1_700_000_000, 1_700_000_600),
        );
        assert_eq!(
            commit_check(&manifest, &mut retargeted),
            Err(GateError::OAuthFlowChanged)
        );
        let mut extended = Source::default().subject(
            "oauth-pending",
            &request.envelope_bytes(&flow, 1_700_000_000, 1_800_000_600),
        );
        assert_eq!(
            commit_check(&manifest, &mut extended),
            Err(GateError::OAuthFlowChanged)
        );
    }

    #[test]
    fn oauth_grant_refuses_an_expiry_that_is_not_after_creation() {
        let request = request();
        let flow = flow();
        for (created_at, expires_at) in [
            (1_700_000_600_u64, 1_700_000_000_u64),
            (1_700_000_000, 1_700_000_000),
            (1_700_000_000, 0),
        ] {
            assert_eq!(
                oauth_grant(&OAuthGrant {
                    flow_id: &flow,
                    created_at,
                    expires_at,
                    request: &request,
                }),
                Err(GateError::InvalidManifest)
            );
        }
    }

    #[test]
    fn every_class_manifest_is_non_empty_so_the_gate_accepts_it() {
        let request = request();
        let flow = flow();
        let manifests: Vec<Manifest> = vec![
            access_grant(&AccessGrant {
                subject: GrantSubject::OAuthClient("cli"),
                registry: None,
                reencrypted: &[("entries/a", b"a")],
                statements: &[],
            })
            .expect("access grant"),
            config_downgrade(
                b"cfg",
                &ConfigChange {
                    key: "k",
                    old: None,
                    new: Some("v"),
                },
            )
            .expect("downgrade"),
            hardening_purge("item").expect("purge"),
            template_render(TemplateSource::File("t"), b"tpl", &[]).expect("template"),
            oauth_grant(&OAuthGrant {
                flow_id: &flow,
                created_at: 1,
                expires_at: 2,
                request: &request,
            })
            .expect("oauth"),
        ];
        let mut digests: Vec<ManifestDigest> = Vec::new();
        for manifest in manifests {
            assert!(!manifest.is_empty(), "{}", manifest.operation());
            assert_ne!(manifest.digest(), ManifestDigest::of(b""));
            assert!(!digests.contains(&manifest.digest()));
            digests.push(manifest.digest());
        }
    }
}
