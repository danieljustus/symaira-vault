//! Pure decision core of the value-approval gate (`security.value_approval`).
//!
//! This is slice S2 of the V1 hardening plan: field policy, prompt composition,
//! version tokens, manifest binding, the approval limiter, the exit/reason
//! mapping and the JSON shapes of the `access` surface. Nothing here prompts,
//! reads a Keychain item, decrypts a value or touches the filesystem — slices
//! S3 and S4 supply the platform prompt, the audit sink and the ciphertext
//! bytes, and call these functions in the order fixed by design §5.1:
//!
//! 1. policy resolution (a deny short-circuits),
//! 2. approval availability (no entry read),
//! 3. [`Manifest`] construction and hashing over ciphertext bytes,
//! 4. [`LimiterState::admit`] plus the exclusive state-file lock,
//! 5. audit `requested` (fail closed),
//! 6. the platform prompt composed by [`PromptRequest`],
//! 7. [`Manifest::verify`] (or `verify_scope`) after the grant,
//! 8. audit `granted` and [`ApprovedCall`],
//! 9. release from the hashed bytes and the field checks of [`field::check`].
//!
//! The capability type has no public constructor (see [`ApprovedCall`]), so a
//! value-releasing path that did not receive one cannot fabricate it.

mod approved;
mod error;
pub mod field;
pub mod fixture;
mod json;
mod limiter;
mod lock;
mod manifest;
pub mod manifests;
mod oauth_flow;
mod operation;
mod policy;
mod prompt;
pub mod state_mac;
pub mod status;
mod value;
mod version;

pub use approved::ApprovedCall;
pub use error::GateError;
pub use field::{FieldAccess, FieldKind, FieldRefusal, Releasable};
pub use fixture::fixture_backed_gate;
pub use json::{
    AccessStatusJson, ApprovalAvailability, CapabilitiesJson, Capability, ErrorJson,
    FieldProjectionJson, FieldsJson, HardeningStatus, IDLE_LOCK_NONE, KeychainStatusJson,
    PassphrasePresence, RotationState, SCHEMA_VERSION, ValueGateState, WriteReceiptJson,
};
pub use limiter::{
    Admission, COOLDOWN, LIMITER_LOCK_FILE, LimiterState, MAX_TRACKED_PROMPTS, NON_APPROVAL_STREAK,
    PROMPTS_PER_WINDOW, StateHealth, WINDOW,
};
pub use lock::{LOCK_GRACE, try_lock_with_grace};
pub use manifest::{
    Manifest, ManifestDigest, ManifestSource, ManifestSubject, ManifestTarget, SubjectKind,
    TargetExpectation,
};
pub use manifests::{
    AccessGrant, CHANGE_STATEMENT, CONFIG_SUBJECT, ConfigChange, GrantSubject,
    OAUTH_REQUEST_STATEMENT, OAUTH_SUBJECT, OAuthGrant, PURGE_ITEM_STATEMENT, TemplateSource,
    access_grant, auth_change, commit_check, config_downgrade, hardening_purge, oauth_grant,
    template_render,
};
pub use oauth_flow::{
    CODE_CHALLENGE_METHOD, CodeChallengeMethod, FLOW_ID_HEX_LEN, FlowId, GateMacKey,
    OAUTH_APPROVAL_DOMAIN, OAUTH_PENDING_DOMAIN, OAUTH_PENDING_SCHEMA, OAuthPendingRecord,
    OAuthRequest, OsPresence, VerifiedFlow, VerifiedGrantHandoff, handoff_mac,
};
pub use operation::{
    ApprovalMethod, ApprovalOutcome, AuditStage, GateOperation, REQUEST_ID_HEX_LEN, RequestId,
};
pub use policy::{
    APPROVAL_UNAVAILABLE_MARKER, EffectiveGate, GateOrigin, GatePlatform, SealCheck,
    approval_unavailable_message,
};
pub use prompt::{
    APP_NAME, MAX_CONTEXT_CHARS, MAX_FIELD_CHARS, MAX_HOST_SUFFIX_CHARS, MAX_NAME_CHARS,
    MAX_PATH_CHARS, PromptRequest, PromptText, Requester, VERIFIED_TEAM_ID, sanitize_display,
};
#[cfg(any(feature = "cutover", test))]
pub use state_mac::issue_cutover_capability;
pub use state_mac::{
    ApprovedGateState, CanonicalGateState, CutoverCapability, GATE_MAC_HEX_LEN, GATE_STATE_DOMAIN,
    GateState, HK_MIGRATION_STATE_FILE, dp_authoritative_state, production_seal_verdict,
    seal_verdict, vault_id,
};
pub use status::{
    APPROVAL_ID, GateRow, PASSPHRASE_ENV_ID, RowStatus, VALUE_APPROVAL_ID, VALUE_GATE_ID,
};
pub use value::{
    ApprovalDecision, ApprovalStateStore, DEFAULT_GATE_TIMEOUT, GateApprover, GateAudit,
    GateAuditRow, GateClock, GateRequest, MemoryApprovalState, NoAudit, RefusalClass,
    SystemGateClock, ValueGate,
};
pub use version::{VERSION_TOKEN_HEX_LEN, VersionToken, sha256_hex, sha256_short};
