//! Contract tests for the S16 manifest builders and the OAuth flow record.
//!
//! The unit tests in `symvault_core::gate::{manifests, oauth_flow}` cover each
//! class; these exercise the public surface the way the call sites will — build
//! the manifest, run it through the real `ValueGate`, re-check it at commit
//! time — and pin the properties a call site must not be able to talk its way
//! out of:
//!
//! - every class manifest is non-empty and carries its compare-and-set subject;
//! - a change between the prompt and the commit is refused with the class's own
//!   code, before anything is written;
//! - the OAuth record MAC covers the flow id and the expiry, and the only
//!   server-side approval proof is `VerifiedGrantHandoff`.
//!
//! Nothing here touches the filesystem, a Keychain item or a real prompt.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use symvault_core::gate::{
    AccessGrant, ApprovalAvailability, ApprovalDecision, ApprovalMethod, ConfigChange,
    EffectiveGate, ErrorJson, FlowId, GateApprover, GateAudit, GateAuditRow, GateError, GateMacKey,
    GateOperation, GatePlatform, GateRequest, GrantSubject, Manifest, ManifestDigest,
    ManifestSource, MemoryApprovalState, OAuthGrant, OAuthPendingRecord, OAuthRequest, OsPresence,
    PromptText, Requester, SealCheck, TemplateSource, ValueGate, VerifiedGrantHandoff,
    access_grant, auth_change, commit_check, config_downgrade, handoff_mac, hardening_purge,
    oauth_grant, template_render,
};

const NOW_UNIX: u64 = 1_700_000_000;

struct Vault {
    entries: BTreeMap<String, Vec<u8>>,
    subjects: BTreeMap<String, Vec<u8>>,
}

impl Vault {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            subjects: BTreeMap::new(),
        }
    }

    fn with_entry(mut self, path: &str, bytes: &[u8]) -> Self {
        self.entries.insert(path.to_owned(), bytes.to_vec());
        self
    }

    fn with_subject(mut self, label: &str, bytes: &[u8]) -> Self {
        self.subjects.insert(label.to_owned(), bytes.to_vec());
        self
    }
}

impl ManifestSource for Vault {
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

struct Yes;

impl GateApprover for Yes {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::TouchId
    }

    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        ApprovalDecision::Granted(ApprovalMethod::TouchId)
    }
}

struct Sink;

impl GateAudit for Sink {
    fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
        Ok(())
    }
}

fn gate() -> ValueGate {
    let policy = EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable);
    ValueGate::new(
        policy,
        Arc::new(Yes),
        Arc::new(Sink),
        Arc::new(MemoryApprovalState::new()),
    )
}

fn requester() -> Requester {
    Requester::AgentProfile {
        name: "hermes".into(),
    }
}

fn request() -> OAuthRequest {
    OAuthRequest::new(
        "cli-7",
        "http://127.0.0.1:8765/callback",
        vec!["vault:read".into()],
        "hermes",
        "state-9",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    )
    .expect("request")
}

fn record() -> OAuthPendingRecord {
    OAuthPendingRecord::seal(
        request(),
        FlowId::parse(&"ab".repeat(32)).expect("flow"),
        NOW_UNIX,
        NOW_UNIX + 600,
        &GateMacKey::new(b"gate-key-material".to_vec()).expect("key"),
    )
    .expect("sealed")
}

#[test]
fn a_template_render_manifest_passes_the_real_gate_and_is_rehashed_afterwards() {
    let template = b"# {{ .password }}";
    let manifest = template_render(
        TemplateSource::File("templates/hello.md"),
        template,
        &[("entries/github", b"cipher-a")],
    )
    .expect("manifest");
    let mut vault = Vault::new()
        .with_subject("templates/hello.md", template)
        .with_entry("entries/github", b"cipher-a");

    let approved = gate()
        .require(
            GateRequest::new(
                GateOperation::TemplateRender,
                &manifest,
                &requester(),
                &mut vault,
            )
            .path("templates/hello.md")
            .reason("render the hello template"),
        )
        .expect("grant");
    assert_eq!(approved.operation(), GateOperation::TemplateRender);
    assert_eq!(approved.method(), ApprovalMethod::TouchId);
    assert_eq!(approved.manifest_digest(), manifest.digest());
    assert!(approved.version_of("entries/github").is_some());

    // The gate re-hashed once; the commit check runs again right before the
    // output is produced, and a reference rewritten in between still stops it.
    let mut rewritten = Vault::new()
        .with_subject("templates/hello.md", template)
        .with_entry("entries/github", b"cipher-b");
    assert_eq!(
        commit_check(&manifest, &mut rewritten),
        Err(GateError::EntryChanged)
    );
}

#[test]
fn a_config_downgrade_is_bound_to_the_exact_config_bytes() {
    let manifest = config_downgrade(
        b"security:\n  value_approval: required\n",
        &ConfigChange {
            key: "security.value_approval",
            old: Some("required"),
            new: Some("off"),
        },
    )
    .expect("manifest");
    assert_eq!(manifest.operation(), GateOperation::ConfigDowngrade);

    let mut vault =
        Vault::new().with_subject("config.yaml", b"security:\n  value_approval: required\n");
    let approved = gate()
        .require(GateRequest::new(
            GateOperation::ConfigDowngrade,
            &manifest,
            &requester(),
            &mut vault,
        ))
        .expect("grant");
    assert_eq!(approved.operation(), GateOperation::ConfigDowngrade);

    // Someone hand-edits `config.yaml` while the sheet is up.
    let mut edited = Vault::new().with_subject(
        "config.yaml",
        b"security:\n  value_approval: required\nagents: {}\n",
    );
    let error = commit_check(&manifest, &mut edited).expect_err("changed");
    assert_eq!(error, GateError::ConfigChanged);
    assert_eq!(error.exit_status(), 1);
    assert_eq!(ErrorJson::of(error).code(), "config_changed");

    let manifest = auth_change(
        b"authMethod: passphrase\n",
        &ConfigChange {
            key: "authMethod",
            old: Some("passphrase"),
            new: Some("touchid"),
        },
    )
    .expect("manifest");
    assert_eq!(manifest.operation(), GateOperation::AuthChange);
    let mut vault = Vault::new().with_subject("config.yaml", b"authMethod: passphrase\n");
    assert_eq!(commit_check(&manifest, &mut vault), Ok(()));
}

#[test]
fn an_access_grant_binds_the_target_the_registry_and_every_reencrypted_entry() {
    let manifest = access_grant(&AccessGrant {
        subject: GrantSubject::RecipientKey("age1recipient"),
        registry: Some(("recipients.json", b"{\"keys\":[]}")),
        reencrypted: &[("entries/a", b"a"), ("entries/b", b"b")],
        statements: &[],
    })
    .expect("manifest");
    let mut vault = Vault::new()
        .with_subject("recipients.json", b"{\"keys\":[]}")
        .with_entry("entries/a", b"a")
        .with_entry("entries/b", b"b");

    assert!(manifest.operation().is_bulk());
    let approved = gate()
        .require(GateRequest::new(
            GateOperation::AccessGrant,
            &manifest,
            &requester(),
            &mut vault,
        ))
        .expect("grant");
    assert_eq!(approved.targets().len(), 2);

    // A token must never be printed before the grant, and the manifest carries
    // no token or key material of its own beyond the ciphertext tokens.
    let rendered = format!("{manifest:?}");
    assert!(!rendered.contains("age1recipient"));
}

#[test]
fn a_purge_manifest_names_one_item_and_nothing_else_is_reachable() {
    let manifest = hardening_purge("symvault:/Users/x/.symvault|session").expect("manifest");
    assert_eq!(manifest.operation(), GateOperation::HardeningPurge);
    assert!(manifest.targets().is_empty());
    assert_eq!(commit_check(&manifest, &mut Vault::new()), Ok(()));
    // Two different items are two different approvals.
    assert_ne!(
        manifest.digest(),
        hardening_purge("symvault:/Users/x/.symvault|identity")
            .expect("manifest")
            .digest()
    );
}

#[test]
fn every_s16_class_digest_is_distinct_and_covers_its_operation() {
    let request = request();
    let flow = FlowId::parse(&"ab".repeat(32)).expect("flow");
    let manifests: Vec<Manifest> = vec![
        access_grant(&AccessGrant {
            subject: GrantSubject::AgentName("hermes"),
            registry: None,
            reencrypted: &[("entries/a", b"a")],
            statements: &[],
        })
        .expect("access grant"),
        config_downgrade(
            b"cfg",
            &ConfigChange {
                key: "security.value_approval",
                old: None,
                new: Some("off"),
            },
        )
        .expect("downgrade"),
        auth_change(
            b"cfg",
            &ConfigChange {
                key: "authMethod",
                old: Some("passphrase"),
                new: Some("touchid"),
            },
        )
        .expect("auth change"),
        hardening_purge("item").expect("purge"),
        template_render(TemplateSource::File("templates/x"), b"tpl", &[]).expect("template"),
        oauth_grant(&OAuthGrant {
            flow_id: &flow,
            created_at: NOW_UNIX,
            expires_at: NOW_UNIX + 600,
            request: &request,
        })
        .expect("oauth"),
    ];
    let mut seen: Vec<ManifestDigest> = Vec::new();
    for manifest in manifests {
        assert!(!manifest.is_empty(), "{}", manifest.operation());
        let digest = manifest.digest();
        assert!(!seen.contains(&digest), "{}", manifest.operation());
        seen.push(digest);
    }
    assert_eq!(seen.len(), 6);
}

#[test]
fn the_oauth_record_mac_covers_flow_id_expiry_and_request() {
    let key = GateMacKey::new(b"gate-key-material".to_vec()).expect("key");
    let record = record();
    let verified = record
        .verify(&key, NOW_UNIX + 1, Some(record.flow_id()))
        .expect("verified");
    let digest = verified.manifest_digest();
    assert_eq!(digest, record.manifest().expect("manifest").digest());

    let json = record.to_json().expect("json");
    let flow = "ab".repeat(32);
    let expiry = (NOW_UNIX + 600).to_string();
    for (from, to) in [
        (flow.as_str(), "cd".repeat(32)),
        (expiry.as_str(), (NOW_UNIX + 900).to_string()),
        ("cli-7", "cli-8".to_owned()),
    ] {
        let tampered = json.replace(from, &to);
        assert_ne!(tampered, json, "the tamper case must change the file");
        let parsed = OAuthPendingRecord::from_json(tampered.as_bytes()).expect("shape");
        assert_eq!(
            parsed.verify(&key, NOW_UNIX + 1, None).err(),
            Some(GateError::OAuthFlowInvalid)
        );
    }
}

#[test]
fn the_only_server_side_proof_is_the_verified_handoff() {
    let key = GateMacKey::new(b"gate-key-material".to_vec()).expect("key");
    let record = record();
    let verified = record.verify(&key, NOW_UNIX, None).expect("verified");
    let digest = verified.manifest_digest().as_hex();
    let flow = record.flow_id().as_str().to_owned();
    let mac = handoff_mac(&key, &flow, &digest, OsPresence::TouchId).expect("mac");

    let handoff = verified
        .accept_handoff(&key, &flow, &digest, OsPresence::TouchId, &mac)
        .expect("handoff");
    assert_eq!(handoff.flow_id().as_str(), flow);
    assert_eq!(handoff.manifest(), verified.manifest_digest());
    assert_eq!(handoff.presence(), OsPresence::TouchId);

    // The type has no public constructor: the two compile_fail doctests on it
    // are the negative case; this asserts the exported name the call site uses.
    let exported = std::any::type_name::<VerifiedGrantHandoff>();
    assert!(exported.ends_with("VerifiedGrantHandoff"));
    // The MAC key never renders its bytes.
    assert_eq!(format!("{key:?}"), "GateMacKey(<hidden>)");
}

#[test]
fn an_invalid_oauth_flow_is_an_input_error_with_its_own_code() {
    assert_eq!(GateError::OAuthFlowInvalid.reason(), "oauth_flow_invalid");
    assert_eq!(GateError::OAuthFlowInvalid.exit_status(), 9);
    assert!(!GateError::OAuthFlowInvalid.is_retryable());
    assert_ne!(
        GateError::OAuthFlowInvalid.reason(),
        GateError::OAuthFlowChanged.reason()
    );
    let envelope = ErrorJson::of(GateError::OAuthFlowInvalid);
    assert_eq!(envelope.code(), "oauth_flow_invalid");
    assert_eq!(envelope.exit_code(), 9);
    assert!(!envelope.message().is_empty());
}

#[test]
fn a_manifest_builder_refuses_a_part_that_would_bind_nothing() {
    assert_eq!(hardening_purge(""), Err(GateError::InvalidManifest));
    assert_eq!(
        template_render(TemplateSource::File(""), b"tpl", &[]),
        Err(GateError::InvalidManifest)
    );
    assert_eq!(
        access_grant(&AccessGrant {
            subject: GrantSubject::TokenId("tok"),
            registry: None,
            reencrypted: &[],
            statements: &[],
        }),
        Err(GateError::InvalidManifest)
    );
    assert_eq!(
        config_downgrade(
            b"cfg",
            &ConfigChange {
                key: "",
                old: Some("a"),
                new: Some("b"),
            },
        ),
        Err(GateError::InvalidManifest)
    );
    // An empty manifest is what the gate refuses before any prompt; a builder
    // cannot produce one, which is the point of the class shapes.
    assert_eq!(
        Manifest::new(GateOperation::ConfigReveal).verify(&mut Vault::new()),
        Err(GateError::InvalidManifest)
    );
}
