use crate::anomaly::{
    AnomalyAlert, AnomalyClock, AnomalyMonitor, DetectorConfig, ToolCallEvent, WarnSink,
};
use crate::approval::ApprovalQueue;
use crate::authguard::{
    AuthMethodBackend, Challenger, OperationType, UnavailableAuthMethodBackend,
};
use crate::broker::{self, ApiSubstitution, ApiTemplate, ApiTemplateDefinition};
use crate::call::{
    CommandExecutor, ReadOnlyEntry, ReadOnlyRuntime, ReadOnlyRuntimeConfig, ReadOnlyStore,
    ReadOnlyUnavailableTool, SecureInputPreflightError, ToolCallResult, ToolCallRuntime,
    WriteApprovalDecision, normalize_scope_path, write_approval_decision,
};
use crate::call::{PlanStop, ValueRelease};
use crate::identity::{IdentitySlot, VaultIdentity};
use crate::policy_context::build_context;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use symvault_core::gate::{
    ApprovedCall, GateOperation, GateRequest, Manifest, ManifestSource, Requester, ValueGate,
};
use symvault_core::policy::{Action, Engine};
use symvault_core::secret_ref::SecretHandle;
use symvault_crypto::{Identity, SecretBytes};
use symvault_platform::approval::{
    self as approval_prompt, ApprovalRequest, ApprovalResult, RiskLevel, SecureInputError,
    SecureInputRequest, format_go_duration,
};
use symvault_store::{
    Entry, MetadataView, Store, StoreError, WriteRecord,
    sharing::{SHARE_STORE_FILE, ShareFilter, ShareStore},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
#[path = "go_unicode_15.rs"]
mod go_unicode_15;

pub type SharedAuditLogger = Arc<Mutex<symvault_store::audit::Logger>>;

/// The audit sink of one synthetic vault (test harnesses only).
///
/// A gate-off release still records its fail-closed `released` row (design
/// §6.5, ADR 0042 row 19), so a harness that expects a value out of a gate-off
/// vault owns a real log — and a release with no appendable log fails closed
/// instead of producing the value.
#[cfg(test)]
pub(crate) fn test_audit(root: &Path) -> SharedAuditLogger {
    Arc::new(Mutex::new(
        symvault_store::audit::open_with_keyring(
            "store-adapter-test",
            root,
            &symvault_core::session::MemoryKeyring::new(),
            symvault_store::audit::RotationConfig::default(),
        )
        .expect("synthetic audit logger"),
    ))
}

fn runtime_vault_dir(root: &Path) -> String {
    let directory = root.to_string_lossy();
    directory.into_owned()
}

const MAX_API_TEMPLATE_BYTES: u64 = 64 * 1024;

/// Load one API template at request time so on-disk endpoint, method,
/// or credential-reference revocations take effect without restarting MCP.
pub fn load_api_template_definition(
    vault_root: &Path,
    name: &str,
) -> Result<ApiTemplateDefinition, String> {
    load_api_template_definition_with(vault_root, name, || {}).map(|(definition, _)| definition)
}

/// [`load_api_template_definition`] plus the exact file bytes it parsed, when
/// the template came from disk. The value gate binds those bytes as a live
/// manifest subject (design §5.6), so the template the handler re-loads after
/// the grant is the one the person approved. A builtin template returns
/// `None`: it is compiled in and cannot drift.
pub fn load_api_template_definition_and_bytes(
    vault_root: &Path,
    name: &str,
) -> Result<(ApiTemplateDefinition, Option<Vec<u8>>), String> {
    load_api_template_definition_with(vault_root, name, || {})
}

/// The manifest-subject label of one API template file, resolved by
/// [`AdapterGateSource::subject`] when the gate re-reads it after the grant.
fn api_template_subject(name: &str) -> String {
    format!("template:{name}")
}

/// `after_check` runs between the path checks and the open; production passes a
/// no-op, the race regression swaps the file there (ADR 0037 R19).
fn load_api_template_definition_with(
    vault_root: &Path,
    name: &str,
    after_check: impl FnOnce(),
) -> Result<(ApiTemplateDefinition, Option<Vec<u8>>), String> {
    if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(format!("invalid template name: {name:?}"));
    }
    let root = fs::canonicalize(vault_root).map_err(|error| format!("read vault root: {error}"))?;
    let directory = match fs::canonicalize(root.join("templates")) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return match fs::symlink_metadata(root.join("templates")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    load_builtin_api_template(name).map(|definition| (definition, None))
                }
                _ => Err("template directory is unavailable".into()),
            };
        }
        Err(error) => return Err(format!("read template directory: {error}")),
    };
    if !directory.starts_with(&root) {
        return Err("template directory escapes the vault root".into());
    }
    let path = directory.join(format!("{name}.yaml"));
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return load_builtin_api_template(name).map(|definition| (definition, None));
        }
        Err(error) => return Err(format!("read template: {error}")),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("template must be a regular file".into());
    }
    let canonical = fs::canonicalize(&path).map_err(|error| format!("read template: {error}"))?;
    if !canonical.starts_with(&directory) {
        return Err("template path escapes the template directory".into());
    }
    after_check();
    let file = fs::File::open(&canonical).map_err(|error| format!("read template: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("stat template: {error}"))?;
    // Go checks with os.Stat and then reads by path (two lookups, symlinks
    // followed), so a swap in between is not detected. Pin the handle to the
    // inode that passed the checks: a file renamed or relinked over the path
    // after the lstat is refused instead of read.
    if !opened.is_file() || !same_file(&metadata, &opened) {
        return Err("template changed while loading".into());
    }
    if opened.len() > MAX_API_TEMPLATE_BYTES {
        return Err("template exceeds the 65536-byte limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_API_TEMPLATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read template: {error}"))?;
    if bytes.len() as u64 > MAX_API_TEMPLATE_BYTES {
        return Err("template exceeds the 65536-byte limit".into());
    }
    let definition =
        serde_yaml_ng::from_slice(&bytes).map_err(|error| format!("parse template: {error}"))?;
    Ok((definition, Some(bytes)))
}

#[cfg(unix)]
fn same_file(checked: &fs::Metadata, opened: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(_checked: &fs::Metadata, _opened: &fs::Metadata) -> bool {
    true
}

fn load_builtin_api_template(name: &str) -> Result<ApiTemplateDefinition, String> {
    // Crate-local copies of the built-in templates; custom files always take precedence.
    let yaml = match name {
        "anthropic" => include_str!("../assets/apitemplates/anthropic.yaml"),
        "cloudflare" => include_str!("../assets/apitemplates/cloudflare.yaml"),
        "gemini" => include_str!("../assets/apitemplates/gemini.yaml"),
        "github" => include_str!("../assets/apitemplates/github.yaml"),
        "gitlab" => include_str!("../assets/apitemplates/gitlab.yaml"),
        "linear" => include_str!("../assets/apitemplates/linear.yaml"),
        "notion" => include_str!("../assets/apitemplates/notion.yaml"),
        "npm" => include_str!("../assets/apitemplates/npm.yaml"),
        "openai" => include_str!("../assets/apitemplates/openai.yaml"),
        "openrouter" => include_str!("../assets/apitemplates/openrouter.yaml"),
        "perplexity" => include_str!("../assets/apitemplates/perplexity.yaml"),
        "resend" => include_str!("../assets/apitemplates/resend.yaml"),
        "sentry" => include_str!("../assets/apitemplates/sentry.yaml"),
        "slack" => include_str!("../assets/apitemplates/slack.yaml"),
        "stripe" => include_str!("../assets/apitemplates/stripe.yaml"),
        "telegram" => include_str!("../assets/apitemplates/telegram.yaml"),
        "vercel" => include_str!("../assets/apitemplates/vercel.yaml"),
        _ => return Err(format!("template {name:?} not found")),
    };
    serde_yaml_ng::from_str(yaml).map_err(|error| format!("parse template: {error}"))
}

#[derive(Default)]
struct ResolvedRunFiles {
    content: BTreeMap<String, Vec<u8>>,
    redactions: Vec<Vec<u8>>,
    audit: Vec<String>,
}

enum RunFilesError {
    Tool(String),
    Denied(String),
}

/// Human-approval seam for the MCP share lifecycle.
///
/// Go calls the package-level `IsTTYPresent`/`RequestApproval`, which open the
/// controlling terminal directly. Keeping the same behaviour behind a seam lets
/// the protocol tests drive approve/deny/error without a real TTY, and makes the
/// "never read approval from MCP stdin" rule structurally true: there is no
/// stdin path in this interface at all.
pub trait ApprovalSeam: Send + Sync {
    fn is_tty_present(&self) -> bool;
    fn request(&self, request: &ApprovalRequest) -> ApprovalResult;
}

/// Production seam: the real controlling-terminal prompt.
pub struct PlatformApproval;

impl ApprovalSeam for PlatformApproval {
    fn is_tty_present(&self) -> bool {
        approval_prompt::is_tty_present()
    }

    fn request(&self, request: &ApprovalRequest) -> ApprovalResult {
        approval_prompt::request_approval(request)
    }
}

/// Boundary for collecting a user-supplied secret. The production platform
/// implementation reads only the controlling terminal; tests inject a fake.
pub trait SecureInputSeam: Send + Sync {
    fn is_tty_present(&self) -> bool;
    fn prompt(&self, request: &SecureInputRequest) -> Result<String, SecureInputError>;
}

pub struct PlatformSecureInput;

impl SecureInputSeam for PlatformSecureInput {
    fn is_tty_present(&self) -> bool {
        approval_prompt::is_tty_present()
    }

    fn prompt(&self, request: &SecureInputRequest) -> Result<String, SecureInputError> {
        approval_prompt::request_secure_input(request)
    }
}

/// Go's `handleApproveShare` prompt timeout (design §5.4: the pre-gate
/// confirmation that stays in force when the capability carries no human
/// approval).
const SHARE_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

const MCP_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Go's MCP `rate_limit` pre-call hook is a fixed one-minute window. Keep this
/// state at the concrete runtime boundary so it is shared by every protocol
/// call in one session without introducing another quota file or counter
/// format. `limit == 0` intentionally denies every call when explicitly
/// configured; `None` means the profile did not enable the hook.
#[derive(Debug)]
struct MinuteRateLimiter {
    limit: i64,
    window_started: Instant,
    count: i64,
}

impl MinuteRateLimiter {
    fn new(limit: i64) -> Self {
        Self {
            limit,
            window_started: Instant::now(),
            count: 0,
        }
    }

    fn allow_at(&mut self, now: Instant) -> bool {
        if self.count == 0 || now.duration_since(self.window_started) > MCP_RATE_LIMIT_WINDOW {
            self.window_started = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        self.count <= self.limit
    }

    fn allow(&mut self) -> bool {
        self.allow_at(Instant::now())
    }
}

/// A store-backed projection for the portable read-only MCP tools.
///
/// The adapter owns the decrypted identity handle and delegates all filesystem
/// traversal and decryption to `symvault-store`. It never discovers a vault or
/// platform provider implicitly.
pub struct StoreReadOnlyAdapter {
    store: Store,
    /// Issue #1649: one held identity for plain and agent vaults, or none at
    /// all between calls for a hardened main vault.
    identity: IdentitySlot,
    /// A per-call adapter opened without an identity (hardened main vault) runs
    /// the open-time journal recovery and legacy migration once, on the first
    /// call that supplies one. A held adapter opened through [`Store::open`]
    /// has already done it and leaves this false.
    deferred_open: Mutex<bool>,
    /// The gate whose fail-closed `released` rows this adapter's value reads
    /// record (design §6.5). The owning runtime installs it once it has built
    /// the gate. Every value release needs the row, whether the capability came
    /// from a sheet or from `ApprovalMethod::None` (ADR 0042 row 19): an
    /// unattended vault still has to show which values left it.
    release_gate: Mutex<Option<Arc<ValueGate>>>,
}

impl StoreReadOnlyAdapter {
    pub fn open(root: impl AsRef<Path>, identity: Identity) -> Result<Self, String> {
        symvault_sync::data_safety::install();
        let store = Store::open(root, &identity).map_err(store_error)?;
        Ok(Self {
            store,
            identity: IdentitySlot::held(identity),
            deferred_open: Mutex::new(false),
            release_gate: Mutex::new(None),
        })
    }

    /// Opens the store without an identity (issue #1649): a hardened main vault
    /// keeps none between tool calls, so the open-time recovery and migration
    /// run on the first call that supplies one.
    pub fn open_per_call(
        root: impl AsRef<Path>,
        source: Arc<dyn crate::identity::IdentitySource>,
    ) -> Result<Self, String> {
        symvault_sync::data_safety::install();
        let store = Store::open_for_inspection(root).map_err(store_error)?;
        Ok(Self {
            store,
            identity: IdentitySlot::per_call(source),
            deferred_open: Mutex::new(true),
            release_gate: Mutex::new(None),
        })
    }

    pub fn root(&self) -> &Path {
        self.store.root()
    }

    /// Marks one tool call; the Drop guard drops the identity it used (#1649).
    pub(crate) fn identity_scope(&self) -> crate::identity::IdentityScope<'_> {
        self.identity.scope()
    }

    /// Whether this adapter keeps no identity between calls (a hardened main
    /// vault, #1649). Only such a runtime turns an identity failure into a
    /// `locked` tool result; every held runtime keeps its existing errors.
    pub(crate) fn keeps_no_identity(&self) -> bool {
        matches!(self.identity, IdentitySlot::PerCall(_))
    }

    /// The identity of the store operation in flight.
    ///
    /// A per-call adapter completes its deferred open on the first answer, with
    /// the identity every other CLI invocation also opens with.
    pub(crate) fn current_identity(&self) -> Result<Arc<Identity>, String> {
        let identity = self.identity.current()?;
        let mut deferred = self
            .deferred_open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *deferred {
            self.store
                .recover_and_migrate_legacy(&identity)
                .map_err(store_error)?;
            *deferred = false;
        }
        Ok(identity)
    }

    /// The failure this call's one identity ask recorded, if it failed
    /// (issue #1649). A held identity never records one.
    pub(crate) fn identity_failure(&self) -> Option<crate::identity::IdentityFailure> {
        self.identity.recorded_failure()
    }

    /// Installs the gate that owns the `released` rows of this adapter's
    /// value reads (design §6.5). The runtime calls this once per gate, so
    /// [`StoreReadOnlyRuntime::with_value_gate`] keeps the release rows on
    /// the gate the caller installed.
    pub fn set_release_gate(&self, gate: Arc<ValueGate>) {
        if let Ok(mut slot) = self.release_gate.lock() {
            *slot = Some(gate);
        }
    }

    /// The fail-closed `released` row of one value read (design §6.5): no row,
    /// no plaintext — with the gate `required` and with it `off` (ADR 0042 row
    /// 19). An adapter without a gate has no sink to fail against and therefore
    /// releases nothing (review S7-int4 I1).
    pub(crate) fn record_release(&self, call: &ApprovedCall) -> Result<(), String> {
        let slot = self
            .release_gate
            .lock()
            .map_err(|_| "audit unavailable: release gate lock poisoned".to_owned())?;
        let Some(gate) = slot.as_ref() else {
            return Err(
                "audit unavailable: no release sink is installed for this runtime".to_owned(),
            );
        };
        gate.release(call)
            .map_err(|error| format!("audit unavailable: {}", error.reason()))
    }

    /// One bounded read session for a handler call (design §5.5): every
    /// released reference of one tool call shares the same read allowance,
    /// as the pre-gate `ReadSession` thread did.
    fn read_session<'a>(&'a self, identity: &'a Identity) -> symvault_store::ReadSession<'a> {
        self.store.read_session(identity)
    }

    /// The entry one approved call bound, released through one bounded read
    /// session (design §5.6, §5.10): the fail-closed `released` row is
    /// recorded before anything is decrypted (§6.5), and the read charges the
    /// session's shared allowance so one call that resolves many references
    /// cannot split its budget.
    fn released_entry(
        &self,
        reader: &symvault_store::ReadSession<'_>,
        call: &ApprovedCall,
        path: &str,
    ) -> Result<Option<Entry>, String> {
        // A path the approval never bound is "no such entry", not a TOCTOU
        // failure: a reference that vanished before the prompt resolves to the
        // handler's not-found answer. A bound path whose bytes moved is the
        // failure (`ApprovedEntryChanged`).
        if call.version_of(path).is_none() {
            return Ok(None);
        }
        self.record_release(call)?;
        match reader.release(call, path) {
            Ok(entry) => Ok(Some(entry)),
            Err(StoreError::EntryNotFound(_)) => Ok(None),
            Err(error) => Err(store_error(error)),
        }
    }

    /// [`Self::ref_at_path`] over the approved snapshot.
    #[allow(
        clippy::disallowed_methods,
        reason = "materialize a field from the manifest-bound runtime release only"
    )]
    fn ref_at_path_released(
        &self,
        reader: &symvault_store::ReadSession<'_>,
        call: &ApprovedCall,
        reference: &str,
        expected_path: &str,
    ) -> Result<String, String> {
        if let Some(index) = reference.rfind('.').filter(|index| *index > 0) {
            let candidate_path = &reference[..index];
            let candidate_field = &reference[index + 1..];
            if let Some(entry) = self.released_entry(reader, call, candidate_path)?
                && let Some(value) = entry.data.get(candidate_field)
            {
                if candidate_path != expected_path {
                    return Err("secret ref target changed during resolution".into());
                }
                if candidate_field.is_empty() {
                    return sole_field_value(reference, expected_path, &entry.data);
                }
                return Ok(format_go_secret_value(value.expose_secret()));
            }
        }
        if reference != expected_path {
            return Err("secret ref target changed during resolution".into());
        }
        let entry = self
            .released_entry(reader, call, reference)?
            .ok_or_else(|| format!("entry not found: {reference}"))?;
        sole_field_value(reference, expected_path, &entry.data)
    }

    /// [`Self::ref_path`] over the approved snapshot.
    fn ref_path_released(
        &self,
        reader: &symvault_store::ReadSession<'_>,
        call: &ApprovedCall,
        reference: &str,
    ) -> Result<String, String> {
        if let Some(index) = reference.rfind('.').filter(|index| *index > 0) {
            let candidate_path = &reference[..index];
            let candidate_field = &reference[index + 1..];
            if let Some(entry) = self.released_entry(reader, call, candidate_path)?
                && entry.data.contains_key(candidate_field)
            {
                return Ok(candidate_path.to_owned());
            }
        }
        Ok(reference.to_owned())
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "project already-released entry into the tool response"
    )]
    fn project(path: &str, entry: Entry) -> ReadOnlyEntry {
        let fields: BTreeMap<String, Value> = entry
            .data
            .into_iter()
            .map(|(name, value)| (name, value.expose_secret().clone()))
            .collect();
        ReadOnlyEntry {
            path: if entry.path.is_empty() {
                path.to_owned()
            } else {
                entry.path
            },
            fields,
            secret_type: entry.secret_metadata.secret_type,
            usage_hint: entry.secret_metadata.usage_hint,
            auto_rotate: entry.secret_metadata.auto_rotate,
            expires_at: entry.secret_metadata.expires_at,
            created: entry.metadata.created,
            updated: entry.metadata.updated,
            version: entry.metadata.version,
            tags: entry.metadata.tags,
            attachments: entry.secret_metadata.attachments.keys().cloned().collect(),
            classification: entry.classification,
        }
    }
}

impl ReadOnlyStore for StoreReadOnlyAdapter {
    fn bulk_entry_paths(&self) -> Result<Vec<String>, String> {
        let identity = self.current_identity()?;
        self.store
            .scoped_search_paths(&identity)
            .map_err(store_error)
    }

    fn bulk_entry_versions(
        &self,
        allowed_paths: &[String],
    ) -> Result<Vec<(String, symvault_core::gate::VersionToken)>, String> {
        let identity = self.current_identity()?;
        self.store
            .scoped_search_versions(&identity, |path| {
                crate::call::scope_allows(allowed_paths, path)
            })
            .map_err(store_error)
    }

    /// The ungated metadata surfaces never build a plaintext projection: the
    /// store classifies and drops the values and returns the value-free view
    /// (§5.10).
    fn metadata(&self, path: &str) -> Result<Option<MetadataView>, String> {
        let identity = self.current_identity()?;
        match self.store.metadata(path, &identity) {
            Ok(view) => Ok(Some(view)),
            Err(StoreError::EntryNotFound(_)) => Ok(None),
            Err(error) => Err(store_error(error)),
        }
    }

    fn list_metadata(&self) -> Result<Vec<MetadataView>, String> {
        let identity = self.current_identity()?;
        let reader = self.read_session(&identity);
        let paths = reader.list().map_err(store_error)?;
        paths
            .into_iter()
            .map(|path| reader.metadata(&path).map_err(store_error))
            .collect()
    }

    /// Raw full-entry reads are not part of the shipped adapter (int7 M-2).
    /// The trait keeps them for fixture stores; the production implementation
    /// refuses and uses the value-free metadata/released paths instead.
    #[cfg(not(test))]
    fn list(&self) -> Result<Vec<ReadOnlyEntry>, String> {
        Err("raw value listing is disabled; use metadata or an approved release".to_owned())
    }

    #[cfg(test)]
    #[allow(
        clippy::disallowed_methods,
        reason = "legacy read port used only in fixture tests; gated runtime requires release"
    )]
    fn list(&self) -> Result<Vec<ReadOnlyEntry>, String> {
        let identity = self.current_identity()?;
        let reader = self.read_session(&identity);
        let paths = reader.list().map_err(store_error)?;
        paths
            .into_iter()
            .map(|path| {
                reader
                    .get(&path)
                    .map(|entry| Self::project(&path, entry))
                    .map_err(store_error)
            })
            .collect()
    }

    #[cfg(not(test))]
    fn get(&self, _path: &str) -> Result<Option<ReadOnlyEntry>, String> {
        Err("raw value read is disabled; use metadata or an approved release".to_owned())
    }

    #[cfg(test)]
    #[allow(
        clippy::disallowed_methods,
        reason = "legacy read port used only in fixture tests; gated runtime requires release"
    )]
    fn get(&self, path: &str) -> Result<Option<ReadOnlyEntry>, String> {
        #[cfg(test)]
        tests::API_REVIEW_READS.with(|count| count.set(count.get() + 1));
        let identity = self.current_identity()?;
        match self.store.get(path, &identity) {
            Ok(entry) => Ok(Some(Self::project(path, entry))),
            Err(StoreError::EntryNotFound(_)) => Ok(None),
            Err(error) => Err(store_error(error)),
        }
    }

    /// Canary classification in the shipped runtime uses the released entry
    /// (§5.4). The raw lookup below exists only for fixture tests.
    #[cfg(test)]
    #[allow(
        clippy::disallowed_methods,
        reason = "classify canaries only in fixture tests; runtime uses the released entry"
    )]
    fn is_canary(&self, path: &str) -> bool {
        // Not `get`: this lookup is not a tool read and must not be counted as one.
        self.current_identity().is_ok_and(|identity| {
            self.store
                .get(path, &identity)
                .is_ok_and(|entry| entry.canary)
        })
    }

    /// The ciphertext of one entry for a gate manifest (design §5.6): no
    /// decryption, so a manifest can be built before any prompt.
    fn ciphertext(&self, path: &str) -> Result<Option<Vec<u8>>, String> {
        let identity = self.current_identity()?;
        match self.store.ciphertext(path, &identity) {
            Ok(bytes) => Ok(bytes),
            Err(error) => Err(store_error(error)),
        }
    }

    /// A value read released by an approved call (design §5.10): the store
    /// compares the approved version token before it decrypts, so an entry that
    /// changed after the prompt is never released. The fail-closed `released`
    /// row is recorded first (§6.5).
    fn release(&self, call: &ApprovedCall, path: &str) -> Result<Option<ReadOnlyEntry>, String> {
        if call.version_of(path).is_none() {
            return Ok(None);
        }
        // The released read replaced the pre-gate `get` this counter measured:
        // one increment is one decrypt of the target entry.
        #[cfg(test)]
        tests::API_REVIEW_READS.with(|count| count.set(count.get() + 1));
        self.record_release(call)?;
        let identity = self.current_identity()?;
        match self.store.release(call, path, &identity) {
            Ok(entry) => Ok(Some(Self::project(path, entry))),
            Err(StoreError::EntryNotFound(_)) => Ok(None),
            Err(error) => Err(store_error(error)),
        }
    }

    /// Every entry the approved call bound, released (bulk `search_values`):
    /// one shared read allowance for the whole scan (design §5.6), with the
    /// fail-closed `released` row recorded per entry (§6.5).
    fn release_list(&self, call: &ApprovedCall) -> Result<Vec<ReadOnlyEntry>, String> {
        let identity = self.current_identity()?;
        let reader = self.read_session(&identity);
        let mut entries = Vec::new();
        for target in call.targets() {
            if let Some(entry) = self.released_entry(&reader, call, target.path())? {
                entries.push(Self::project(target.path(), entry));
            }
        }
        Ok(entries)
    }

    fn delete_entry(&self, path: &str) -> Result<(), String> {
        let identity = self.current_identity()?;
        self.store
            .delete_entry_with_identity(path, &identity)
            .map_err(store_error)?;
        if let Err(error) = symvault_sync::auto_commit_entry(&self.store, &identity, path, "Delete")
        {
            eprintln!("Warning: auto-commit failed: {error}");
        }
        Ok(())
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "merge the caller write and never return existing values"
    )]
    fn set_field(&self, path: &str, field: &str, value: Value, now: &str) -> Result<(), String> {
        validate_field_lengths(field, &value)?;
        let identity = self.current_identity()?;
        // Read, edit and publish are one transaction on the vault write lock
        // (review S9/S10 I3): an MCP write and an `access set` of the same entry
        // must not lose one another's update.
        let outcome = self
            .store
            .with_write_lock(|store| {
                let inner: Result<(), String> = (|| {
                    let (mut entry, existing) = match store.get(path, &identity) {
                        Ok(entry) => (entry, true),
                        Err(StoreError::EntryNotFound(_)) => (Entry::default(), false),
                        Err(error) => return Err(store_error(error)),
                    };
                    match (
                        entry
                            .data
                            .get_mut(field)
                            .map(|item| item.expose_secret_mut()),
                        &value,
                    ) {
                        (Some(Value::Object(existing)), Value::Object(incoming)) => {
                            merge_json_objects(existing, incoming);
                        }
                        _ => {
                            entry.data.insert(field.to_owned(), value.clone());
                        }
                    }
                    if field == "password" {
                        const WEAK_PASSWORD_TAG: &str = "weak-password";
                        let weak = entry
                            .data
                            .get(field)
                            .and_then(|item| item.expose_secret().as_str())
                            .map(symvault_core::password::assess_password_strength)
                            .is_some_and(|assessment| assessment.weak);
                        entry.metadata.tags.retain(|tag| tag != WEAK_PASSWORD_TAG);
                        if weak {
                            entry.metadata.tags.push(WEAK_PASSWORD_TAG.into());
                        }
                    }
                    store
                        .write_entry_with_recipients_locked(
                            path,
                            &entry,
                            &identity,
                            now,
                            (!existing)
                                .then(|| WriteRecord {
                                    field: field.to_owned(),
                                    action: "set".into(),
                                    ..WriteRecord::default()
                                })
                                .as_ref(),
                        )
                        .map_err(store_error)?;
                    Ok(())
                })();
                Ok(inner)
            })
            .map_err(store_error)?;
        outcome?;
        if let Err(error) = symvault_sync::auto_commit_entry(&self.store, &identity, path, "Update")
        {
            eprintln!("Warning: auto-commit failed: {error}");
        }
        Ok(())
    }
}

const MAX_FIELD_LENGTH: usize = 4096;

/// Match Go's ValidateFieldLengths: string values are bounded by UTF-8 byte
/// length and nested objects are checked recursively. Arrays intentionally
/// retain the Go behavior, which only descends through map[string]any values.
fn validate_field_lengths(field: &str, value: &Value) -> Result<(), String> {
    match value {
        Value::String(value) if value.len() > MAX_FIELD_LENGTH => Err(format!(
            "field {field:?} exceeds maximum length of {MAX_FIELD_LENGTH} characters"
        )),
        Value::Object(values) => values
            .iter()
            .find_map(|(name, value)| validate_field_lengths(name, value).err())
            .map_or(Ok(()), Err),
        _ => Ok(()),
    }
}

fn merge_json_objects(
    destination: &mut serde_json::Map<String, Value>,
    source: &serde_json::Map<String, Value>,
) {
    for (name, value) in source {
        match (destination.get_mut(name), value) {
            (Some(Value::Object(existing)), Value::Object(incoming)) => {
                merge_json_objects(existing, incoming);
            }
            _ => {
                destination.insert(name.clone(), value.clone());
            }
        }
    }
}

impl AuthStatusSnapshot {
    fn of(config: &ReadOnlyRuntimeConfig) -> Self {
        Self {
            cache_backend: config.cache_backend.clone(),
            cache_persistent: config.cache_persistent,
            cache_message: config.cache_message.clone(),
            touch_id_available: config.touch_id_available,
        }
    }
}

/// A concrete `tools/call` runtime over the encrypted Rust store.
pub struct StoreReadOnlyRuntime {
    inner: ReadOnlyRuntime<StoreReadOnlyAdapter>,
    share_store: Mutex<ShareStore>,
    share_root: PathBuf,
    grant_signing_key: Option<SecretBytes>,
    policy: Option<Engine>,
    audit: Option<SharedAuditLogger>,
    rate_limiter: Mutex<Option<MinuteRateLimiter>>,
    /// Go `Server.sessionID`: minted once per runtime and stamped on every row.
    session_id: String,
    agent_name: String,
    transport: String,
    unavailable_tools: Vec<String>,
    now_unix: Option<i64>,
    approval: Arc<dyn ApprovalSeam>,
    secure_input: Arc<dyn SecureInputSeam>,
    approval_cache: Mutex<HashSet<String>>,
    /// PLATFORM-002: Go's `anomalyDetector` (rate, off-hours, canary, sweep,
    /// tool chain), run after each dispatched tool call.
    anomaly: AnomalyMonitor,
    approval_key_counter: std::sync::atomic::AtomicI64,
    approval_timeout: Duration,
    approval_queue_attached: bool,
    command_executor: Option<Arc<dyn CommandExecutor>>,
    allowed_executables: Vec<String>,
    clipboard: Arc<dyn symvault_core::platform::Clipboard>,
    clipboard_clear_cancel: Mutex<Option<mpsc::Sender<()>>>,
    /// Go reads `clipboard.auto_clear_duration` verbatim: a value <= 0 starts no
    /// timer and `generate_totp` reports it unchanged, negative included.
    clipboard_auto_clear_seconds: i64,
    api_transport_options: broker::ApiTransportOptions,
    payment: Option<crate::payment::Enforcer>,
    autotype: Option<Arc<dyn symvault_core::platform::Autotype>>,
    perplexity: Option<crate::perplexity::PerplexityRuntimeConfig>,
    /// Go `Server.biometricChallenger`; unavailable until the application
    /// injects a platform authenticator (`with_touch_id`).
    challenger: Challenger,
    auth_backend: Arc<dyn AuthMethodBackend>,
    /// The profile's approval mode, kept for the pre-gate refusals that stay in
    /// force when no person approved the call (design §5.4).
    approval_mode: String,
    require_approval: bool,
    /// Go `Server.canManageConfig()` for this agent's profile.
    can_manage_config: bool,
    /// The value gate for operations this server performs itself (design
    /// §5.4). Built once per runtime from the vault config, with this
    /// process's approver, audit sink and limiter; the same instance is
    /// installed in the inner runtime for the tools it dispatches (S7).
    value_gate: Arc<ValueGate>,
    /// The vault directory spelling Go keys sessions and the Touch ID item by.
    vault_dir: String,
    /// Go mutates the in-memory config on `set_auth_method`, so
    /// `get_auth_status` reflects the new method for the rest of the session.
    auth_method_override: Mutex<Option<String>>,
    auth_status_snapshot: AuthStatusSnapshot,
    /// An observation point between the gate's grant and the value read the
    /// plan performs after it (review S7-fix High: a config edit that lands in
    /// exactly that window). Production installs none; a test uses it to make
    /// the window deterministic instead of racing the filesystem.
    post_grant_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Go `config.NormalizeAuthMethod` with Go's error text (the quoted argument
/// is the caller's original spelling, not the lower-cased one).
fn normalize_auth_method(method: &str) -> Result<&'static str, String> {
    match symvault_core::go_to_lower(method.trim()).as_str() {
        "" | "passphrase" => Ok("passphrase"),
        "touchid" | "touch-id" | "touch_id" | "biometric" | "biometrics" => Ok("touchid"),
        _ => Err(format!(
            "invalid authMethod {} (valid: passphrase, touchid)",
            symvault_core::go_quote(method)
        )),
    }
}

/// The manifest source for a file outside the entry tree (`config.yaml`).
///
/// Only the labelled subject is readable; the entry side is empty because an
/// `auth_change` manifest binds no entry.
struct ConfigFileSource {
    path: PathBuf,
}

impl ManifestSource for ConfigFileSource {
    fn ciphertext(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        if label == "config.yaml" {
            fs::read(&self.path).ok()
        } else {
            None
        }
    }

    fn paths(&mut self) -> Vec<String> {
        Vec::new()
    }
}

/// The `get_auth_status` inputs captured at construction so the status can be
/// re-rendered after `set_auth_method` without reaching into the inner runtime.
#[derive(Clone)]
struct AuthStatusSnapshot {
    cache_backend: String,
    cache_persistent: bool,
    cache_message: String,
    touch_id_available: bool,
}

impl StoreReadOnlyRuntime {
    pub fn open(
        root: impl AsRef<Path>,
        identity: Identity,
        config: ReadOnlyRuntimeConfig,
        policy: Option<Engine>,
        _quota: Option<Arc<symvault_core::persistent_quota::QuotaCounter>>,
    ) -> Result<Self, String> {
        Self::open_with_audit(root, identity, config, policy, None)
    }

    pub fn open_with_audit(
        root: impl AsRef<Path>,
        identity: Identity,
        config: ReadOnlyRuntimeConfig,
        policy: Option<Engine>,
        audit: Option<SharedAuditLogger>,
    ) -> Result<Self, String> {
        Self::open_with_identity(root, VaultIdentity::Held(identity), config, policy, audit)
    }

    /// Opens a runtime whose identity is either held for the lifetime of the
    /// process or fetched per tool call.
    ///
    /// Issue #1649: a hardened main vault keeps no identity in memory, so its
    /// adapter is opened without one and every call asks the helper through the
    /// supplied [`crate::identity::IdentitySource`].
    pub fn open_with_identity(
        root: impl AsRef<Path>,
        identity: VaultIdentity,
        mut config: ReadOnlyRuntimeConfig,
        policy: Option<Engine>,
        audit: Option<SharedAuditLogger>,
    ) -> Result<Self, String> {
        if config.available_tools.is_empty() {
            return Err("MCP runtime tool registry is empty".into());
        }
        let reported_root = runtime_vault_dir(root.as_ref());
        let adapter = match identity {
            VaultIdentity::Held(identity) => StoreReadOnlyAdapter::open(root, identity)?,
            VaultIdentity::PerCall(source) => StoreReadOnlyAdapter::open_per_call(root, source)?,
        };
        let root = adapter.root().to_path_buf();
        let share_store = ShareStore::read(root.join(SHARE_STORE_FILE))
            .map_err(|error| format!("load share store: {error}"))?;
        // Go reports the configured path spelling. Canonical roots remain
        // authoritative for all I/O, including Windows short-name expansion.
        config.vault_dir = reported_root;
        config.vault_unlocked = true;
        let agent_name = config.agent_name.clone();
        let transport = config.transport.clone();
        let approval_timeout = config.approval_timeout;
        let approval_mode = config.approval_mode.clone();
        let require_approval = config.require_approval;
        let allowed_executables = config.allowed_executables.clone();
        let now_unix = config.now_unix;
        let unavailable_tools = config
            .unavailable_tools
            .iter()
            .map(|tool| tool.name.clone())
            .collect::<Vec<_>>();
        config
            .available_tools
            .retain(|name| !unavailable_tools.iter().any(|blocked| blocked == name));
        let vault_dir = config.vault_dir.clone();
        let auth_status_snapshot = AuthStatusSnapshot::of(&config);
        // One gate per runtime: the adapter and the inner runtime share it, so
        // the prompt budget, the single-flight lock and the audit rows are the
        // same whichever layer dispatches a gated tool (design §5.4). The
        // adapter records its fail-closed `released` rows through it (§6.5).
        let session_id = crate::audit_identity::generate_session_id();
        let value_gate = Arc::new(crate::value_gate::build_gate(
            &root,
            audit.clone(),
            &agent_name,
            &transport,
            &session_id,
        ));
        adapter.set_release_gate(Arc::clone(&value_gate));
        Ok(Self {
            inner: ReadOnlyRuntime::new(adapter, config).with_value_gate(Arc::clone(&value_gate)),
            share_store: Mutex::new(share_store),
            grant_signing_key: None,
            share_root: root,
            policy,
            audit,
            rate_limiter: Mutex::new(None),
            session_id,
            agent_name,
            transport,
            unavailable_tools,
            now_unix,
            approval: Arc::new(PlatformApproval),
            secure_input: Arc::new(PlatformSecureInput),
            approval_cache: Mutex::new(HashSet::new()),
            anomaly: AnomalyMonitor::new(),
            approval_key_counter: std::sync::atomic::AtomicI64::new(0),
            approval_timeout,
            approval_mode,
            require_approval,
            approval_queue_attached: false,
            command_executor: None,
            allowed_executables,
            clipboard: Arc::new(symvault_core::platform::UnavailablePlatform),
            clipboard_clear_cancel: Mutex::new(None),
            clipboard_auto_clear_seconds: 30,
            api_transport_options: broker::ApiTransportOptions::default(),
            payment: None,
            autotype: None,
            perplexity: None,
            challenger: Challenger::unavailable(),
            auth_backend: Arc::new(UnavailableAuthMethodBackend),
            can_manage_config: false,
            value_gate,
            vault_dir,
            auth_method_override: Mutex::new(None),
            auth_status_snapshot,
            post_grant_hook: None,
        })
    }

    pub fn from_store(
        store: Store,
        identity: Identity,
        config: ReadOnlyRuntimeConfig,
        policy: Option<Engine>,
        _quota: Option<Arc<symvault_core::persistent_quota::QuotaCounter>>,
    ) -> Result<Self, String> {
        Self::from_store_with_audit(store, identity, config, policy, None)
    }

    pub fn from_store_with_audit(
        store: Store,
        identity: Identity,
        mut config: ReadOnlyRuntimeConfig,
        policy: Option<Engine>,
        audit: Option<SharedAuditLogger>,
    ) -> Result<Self, String> {
        if config.available_tools.is_empty() {
            return Err("MCP runtime tool registry is empty".into());
        }
        let adapter = StoreReadOnlyAdapter {
            store,
            identity: IdentitySlot::held(identity),
            deferred_open: Mutex::new(false),
            release_gate: Mutex::new(None),
        };
        let share_store = ShareStore::read(adapter.root().join(SHARE_STORE_FILE))
            .map_err(|error| format!("load share store: {error}"))?;
        config.vault_dir = runtime_vault_dir(adapter.root());
        config.vault_unlocked = true;
        let agent_name = config.agent_name.clone();
        let transport = config.transport.clone();
        let approval_timeout = config.approval_timeout;
        let approval_mode = config.approval_mode.clone();
        let require_approval = config.require_approval;
        let allowed_executables = config.allowed_executables.clone();
        let share_root = adapter.root().to_path_buf();
        let now_unix = config.now_unix;
        let unavailable_tools = config
            .unavailable_tools
            .iter()
            .map(|tool| tool.name.clone())
            .collect::<Vec<_>>();
        config
            .available_tools
            .retain(|name| !unavailable_tools.iter().any(|blocked| blocked == name));
        let vault_dir = config.vault_dir.clone();
        let auth_status_snapshot = AuthStatusSnapshot::of(&config);
        let session_id = crate::audit_identity::generate_session_id();
        let value_gate = Arc::new(crate::value_gate::build_gate(
            &share_root,
            audit.clone(),
            &agent_name,
            &transport,
            &session_id,
        ));
        adapter.set_release_gate(Arc::clone(&value_gate));
        Ok(Self {
            inner: ReadOnlyRuntime::new(adapter, config).with_value_gate(Arc::clone(&value_gate)),
            share_store: Mutex::new(share_store),
            grant_signing_key: None,
            share_root,
            policy,
            audit,
            rate_limiter: Mutex::new(None),
            session_id,
            agent_name,
            transport,
            unavailable_tools,
            now_unix,
            approval: Arc::new(PlatformApproval),
            secure_input: Arc::new(PlatformSecureInput),
            approval_cache: Mutex::new(HashSet::new()),
            anomaly: AnomalyMonitor::new(),
            approval_key_counter: std::sync::atomic::AtomicI64::new(0),
            approval_timeout,
            approval_mode,
            require_approval,
            approval_queue_attached: false,
            command_executor: None,
            allowed_executables,
            clipboard: Arc::new(symvault_core::platform::UnavailablePlatform),
            clipboard_clear_cancel: Mutex::new(None),
            clipboard_auto_clear_seconds: 30,
            api_transport_options: broker::ApiTransportOptions::default(),
            payment: None,
            autotype: None,
            perplexity: None,
            challenger: Challenger::unavailable(),
            auth_backend: Arc::new(UnavailableAuthMethodBackend),
            can_manage_config: false,
            value_gate,
            vault_dir,
            auth_method_override: Mutex::new(None),
            auth_status_snapshot,
            post_grant_hook: None,
        })
    }

    /// Installs the biometric authenticator behind Go's `authguard.Challenger`
    /// (`require_biometry` policies and `set_auth_method`). The default is
    /// unavailable, so constructing a runtime never raises a Touch ID prompt.
    #[must_use]
    pub fn with_touch_id(mut self, touch_id: Arc<dyn symvault_core::platform::TouchId>) -> Self {
        self.challenger = Challenger::new(touch_id);
        self
    }

    /// Installs the session/keychain seam used by `set_auth_method`.
    #[must_use]
    pub fn with_auth_method_backend(mut self, backend: Arc<dyn AuthMethodBackend>) -> Self {
        self.auth_backend = backend;
        self
    }

    /// Installs the value gate that approves an `auth_change` (design §5.4).
    ///
    /// Without one every `set_auth_method` call fails closed: slice S4 has no
    /// approval route inside the MCP process, and slice S7 replaces this with the
    /// single owner that prompts once per gated operation.
    #[must_use]
    pub fn with_value_gate(mut self, gate: Arc<ValueGate>) -> Self {
        self.value_gate = Arc::clone(&gate);
        self.inner.set_value_gate(Arc::clone(&gate));
        // The fail-closed `released` rows of the adapter's value reads stay on
        // the gate the caller installed (design §6.5).
        self.inner.store().set_release_gate(gate);
        self
    }

    /// Go `Server.canManageConfig()`: whether this agent's profile may call
    /// `set_auth_method`.
    #[must_use]
    pub fn with_can_manage_config(mut self, allowed: bool) -> Self {
        self.can_manage_config = allowed;
        self
    }

    /// Replaces the anomaly detector's clock (default: the local wall clock).
    /// Tests inject a fixed clock so off-hours and window rules are exact.
    #[must_use]
    pub fn with_anomaly_clock(mut self, clock: Arc<dyn AnomalyClock>) -> Self {
        self.anomaly = self.anomaly.with_clock(clock);
        self
    }

    /// Replaces where anomaly warning lines go (default: stderr, like Go's
    /// default `slog` logger).
    #[must_use]
    pub fn with_anomaly_log(mut self, sink: WarnSink) -> Self {
        self.anomaly = self.anomaly.with_sink(sink);
        self
    }

    /// Replaces the detector thresholds (default: Go's defaults).
    #[must_use]
    pub fn with_anomaly_config(mut self, config: DetectorConfig) -> Self {
        self.anomaly = self.anomaly.with_config(config);
        self
    }

    /// Number of tool-call events in the detector's sliding window.
    #[must_use]
    pub fn anomaly_window_len(&self) -> usize {
        self.anomaly.window_len()
    }

    /// Replaces the controlling-terminal approval seam. Production callers keep
    /// the default; tests inject a synthetic human without touching a TTY.
    #[must_use]
    pub fn with_approval_seam(mut self, seam: Arc<dyn ApprovalSeam>) -> Self {
        self.approval = seam;
        self
    }

    /// Explicit scoped fixture/application transport inputs. Installed CLI
    /// construction retains OS DNS and normal verified roots.
    #[must_use]
    pub fn with_api_transport_options(mut self, options: broker::ApiTransportOptions) -> Self {
        self.api_transport_options = options;
        self
    }

    /// Attaches the `prepare_payment` policy enforcer (`server.New` attaches
    /// one when the agent references a known `paymentPolicy`).
    #[must_use]
    pub fn with_payment_enforcer(mut self, enforcer: Option<crate::payment::Enforcer>) -> Self {
        self.payment = enforcer;
        self
    }

    /// Installs the application-owned autotype backend used by
    /// `prepare_payment`. Without one the tool reports Go's
    /// "autotype not available on this platform" and types nothing.
    #[must_use]
    pub fn with_autotype(mut self, autotype: Arc<dyn symvault_core::platform::Autotype>) -> Self {
        self.autotype = Some(autotype);
        self
    }

    /// Supplies the Perplexity **transport** configuration (base URL, rate
    /// limit). Tests may also set `allow_private`, which Go's config loader
    /// never does. The API key is not accepted here: it is parsed from the
    /// approved `config.yaml` bytes on every call (review S7-int4 I2).
    #[must_use]
    pub fn with_perplexity_config(
        mut self,
        config: Option<crate::perplexity::PerplexityRuntimeConfig>,
    ) -> Self {
        self.perplexity = config;
        self
    }

    /// Installs the observation point a test uses to act between the gate's
    /// grant and the value read that follows it (review S7-fix High).
    ///
    /// Production never installs one: it exists so the post-grant window can be
    /// driven deterministically instead of raced, and so a test can prove the
    /// read is verified rather than trusted.
    #[must_use]
    #[doc(hidden)]
    pub fn with_post_grant_hook(self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            post_grant_hook: Some(hook),
            ..self
        }
    }

    #[must_use]
    pub fn with_secure_input_seam(mut self, seam: Arc<dyn SecureInputSeam>) -> Self {
        self.secure_input = seam;
        self
    }

    /// Installs the application-owned clipboard backend. The default remains
    /// unavailable so constructing a runtime never touches the host clipboard.
    #[must_use]
    pub fn with_clipboard(
        mut self,
        clipboard: Arc<dyn symvault_core::platform::Clipboard>,
    ) -> Self {
        self.clipboard = clipboard;
        self
    }

    #[must_use]
    pub fn with_clipboard_auto_clear_duration(self, duration: Duration) -> Self {
        self.with_clipboard_auto_clear_seconds(
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        )
    }

    /// The configured `clipboard.auto_clear_duration` in seconds, unclamped
    /// (see the field).
    #[must_use]
    pub fn with_clipboard_auto_clear_seconds(mut self, seconds: i64) -> Self {
        self.clipboard_auto_clear_seconds = seconds;
        self
    }

    /// Connects prompt-mode write authorization to the live local approval
    /// queue exposed by the HTTP server. Callers without that API stay closed.
    #[must_use]
    pub fn with_approval_queue(mut self, queue: Arc<ApprovalQueue>) -> Self {
        self.inner = self.inner.with_approval_queue(queue);
        self.approval_queue_attached = true;
        self
    }

    /// Enables the Go-compatible fixed one-minute MCP pre-call limiter for
    /// this session. The CLI supplies `Some(limit)` only when the profile
    /// lists `rate_limit` in `PreCallHooks`; `None` preserves the disabled
    /// hook behavior. This setter is intentionally separate from profile
    /// hourly/day fields, which Go exposes in `whoami` without enforcing.
    pub fn set_rate_limit_per_minute(&self, limit: Option<i64>) {
        if let Ok(mut limiter) = self.rate_limiter.lock() {
            *limiter = limit.map(MinuteRateLimiter::new);
        }
    }

    fn rate_limit_denied(&self) -> Option<i64> {
        let Ok(mut limiter) = self.rate_limiter.lock() else {
            return Some(0);
        };
        let limiter = limiter.as_mut()?;
        if limiter.allow() {
            None
        } else {
            Some(limiter.limit)
        }
    }

    /// Go's approval-mode read: an empty mode with `requireApproval` is
    /// `prompt`, an empty mode without it is `none`.
    fn effective_mode(&self) -> &str {
        if self.approval_mode.is_empty() {
            if self.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.approval_mode.as_str()
        }
    }

    fn append_audit(&self, action: &str, path: &str, ok: bool) {
        let Some(audit) = &self.audit else {
            return;
        };
        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
        let call = crate::audit_identity::current();
        let entry = symvault_store::audit::LogEntry {
            timestamp,
            agent: self.agent_name.clone(),
            action: action.into(),
            path: path.into(),
            transport: self.transport.clone(),
            reason: if !ok { action.into() } else { String::new() },
            ok,
            session_id: self.session_id.clone(),
            request_id: call.request_id,
            token_id: call.token_id,
            ..symvault_store::audit::LogEntry::default()
        };
        if let Ok(mut logger) = audit.lock() {
            let _ = logger.append(entry);
        }
    }

    /// Answers a `run`-family preflight refusal exactly as the handler that
    /// used to own these checks did (design §5.4, review S7-fix M1): Go's audit
    /// row when it writes one and Go's tool-result text, or the allowlist
    /// protocol error for the one refusal Go reports that way.
    fn run_refusal(&self, tool: &str, refusal: RunRefusal) -> Result<ToolCallResult, String> {
        match refusal {
            RunRefusal::Tool { audit, text } => {
                if let Some(audit) = audit {
                    self.append_audit(tool, &audit, false);
                }
                Ok(ToolCallResult::error(text))
            }
            RunRefusal::Executable { executable, audit } => {
                if let Some(audit) = audit {
                    self.append_audit(tool, &audit, false);
                }
                Err(format!(
                    "command execution denied: executable {executable:?} not in agent allowlist"
                ))
            }
        }
    }

    fn approve_write(
        &self,
        tool: &str,
        path: &str,
        field: Option<&str>,
        mode: &str,
    ) -> Result<(), String> {
        match write_approval_decision(mode) {
            WriteApprovalDecision::Allow => return Ok(()),
            WriteApprovalDecision::Deny => {
                self.append_audit(&format!("approval.{tool}.denied"), path, false);
                return Err(if mode == "deny" {
                    format!("{tool} denied: approval mode is 'deny'")
                } else {
                    // Go's profile loader validates configured modes before
                    // runtime construction. Public Rust runtime configs can
                    // bypass the loader, so fail closed here.
                    format!("{tool} denied: unknown approval mode {mode:?}")
                });
            }
            WriteApprovalDecision::Prompt => {}
        }

        if !self.approval.is_tty_present() {
            self.append_audit(&format!("approval.{tool}.denied"), path, false);
            return Err(format!(
                "{tool} requires approval but no TTY or GUI dialog available"
            ));
        }

        let clipboard_cache_key = if tool == "copy_to_clipboard" {
            Some(format!(
                "{}:{tool}:{}",
                self.agent_name,
                normalize_scope_path(path)
            ))
        } else {
            None
        };
        if let Some(cache_key) = clipboard_cache_key.as_ref()
            && self
                .approval_cache
                .lock()
                .is_ok_and(|cache| cache.contains(cache_key))
        {
            self.append_audit(&format!("approval.{tool}.remembered"), path, true);
            return Ok(());
        }

        self.append_audit(&format!("approval.{tool}.requested"), path, true);
        // Go sanitizes the path and field independently in RenderSummary.
        // Keep those boundaries: an unterminated escape in the path must not
        // consume the following literal field label or field name.
        let safe_path = sanitize_approval_summary(path);
        let description = match tool {
            "set_entry_field" => {
                let safe_field = sanitize_approval_summary(field.unwrap_or(""));
                if safe_field.is_empty() {
                    format!("set field on {safe_path}")
                } else {
                    format!("set field on {safe_path} field {safe_field}")
                }
            }
            "secure_input" | "request_credential" => format!("{tool} for {safe_path}"),
            "copy_to_clipboard" => {
                format!("copy password from {safe_path} to clipboard")
            }
            _ => format!("delete entry on {safe_path}"),
        };
        let request = ApprovalRequest {
            operation: tool.to_owned(),
            details: description,
            timeout: if self.approval_timeout.is_zero() {
                Duration::from_secs(30)
            } else {
                self.approval_timeout
            },
            agent_name: self.agent_name.clone(),
            working_dir: std::env::current_dir()
                .map(|directory| directory.to_string_lossy().into_owned())
                .unwrap_or_default(),
            risk_level: if tool == "copy_to_clipboard" {
                RiskLevel::High
            } else {
                RiskLevel::Critical
            },
            secrets_accessed: self
                .approval_key_counter
                .load(std::sync::atomic::Ordering::Acquire),
            can_remember: tool == "copy_to_clipboard",
            ..ApprovalRequest::default()
        };
        let result = self.approval.request(&request);
        if let Some(error) = result.error {
            // The Go helper leaves the requested audit event in place but does
            // not write a denied event for prompt I/O failures.
            return Err(format!("{tool} approval failed: {error}"));
        }
        if !result.approved {
            self.append_audit(&format!("approval.{tool}.denied"), path, false);
            return Err(format!("{tool} denied: user did not approve"));
        }
        if result.remembered
            && let Some(cache_key) = clipboard_cache_key
        {
            if let Ok(mut cache) = self.approval_cache.lock() {
                cache.insert(cache_key);
            }
            self.append_audit(&format!("approval.{tool}.remembered"), path, true);
        }
        self.approval_key_counter
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.append_audit(&format!("approval.{tool}.granted"), path, true);
        Ok(())
    }

    fn run_command(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let Some(executor) = &self.command_executor else {
            return Err("run_command has no configured command executor".into());
        };
        // Design §5.4 / review S7-int4 M1, review S7-fix M1: the shared
        // argument preflight runs here exactly as the planner ran it, so a
        // malformed call answers with Go's text and audit row and never reaches
        // a prompt.
        let parsed =
            match preflight_run_arguments("run_command", arguments, &self.allowed_executables) {
                Ok(parsed) => parsed,
                Err(refusal) => return self.run_refusal("run_command", refusal),
            };
        let RunArguments {
            command,
            timeout_seconds,
            env_refs,
            files: file_specs,
            ..
        } = parsed;
        // Every argument the handler refuses for its shape is answered above,
        // before the capability (design §5.4, review S7-int4 M1).
        let call = match release.require("run_command") {
            Ok(call) => call,
            Err(result) => return Ok(result),
        };
        let adapter = self.inner.store();
        // One bounded read session for the whole call: every reference this
        // command resolves shares one read allowance, as the pre-gate
        // `ReadSession` thread did (design §5.5).
        let identity = adapter.current_identity()?;
        let reader = adapter.read_session(&identity);
        let mut resolved_paths = BTreeMap::new();
        for (name, reference) in &env_refs {
            let candidate_path = extract_path_from_secret_ref(reference);
            if !self.inner.scope_allows(&candidate_path) {
                self.append_audit("scope_denied", &candidate_path, false);
                return Err(format!(
                    "access denied: secret ref path {candidate_path:?} outside allowed scope"
                ));
            }
            if let Some(policy) = &self.policy {
                let result =
                    policy.evaluate(build_context(&self.agent_name, &candidate_path, "run"));
                if !result.matched || result.action != Action::Allow {
                    self.append_audit("policy_denied", &candidate_path, false);
                    return Err(if !result.matched {
                        "policy: no matching rule (default deny)".into()
                    } else {
                        format!("policy denied by rule {:?}", result.rule_name)
                    });
                }
            }
            let path = adapter
                .ref_path_released(&reader, call, reference)
                .map_err(|error| {
                    format!("cannot resolve secret ref path {reference:?}: {error}")
                })?;
            if !self.inner.scope_allows(&path) {
                self.append_audit("scope_denied", &path, false);
                return Err(format!(
                    "access denied: secret ref path {path:?} outside allowed scope"
                ));
            }
            if let Some(policy) = &self.policy {
                let result = policy.evaluate(build_context(&self.agent_name, &path, "run"));
                if !result.matched || result.action != Action::Allow {
                    self.append_audit("policy_denied", &path, false);
                    return Err(if !result.matched {
                        "policy: no matching rule (default deny)".into()
                    } else {
                        format!("policy denied by rule {:?}", result.rule_name)
                    });
                }
            }
            resolved_paths.insert(name.clone(), path);
        }
        let mut environment = BTreeMap::new();
        for (name, reference) in &env_refs {
            let expected_path = resolved_paths
                .get(name)
                .expect("every validated command secret has a resolved path");
            let value = match adapter.ref_at_path_released(&reader, call, reference, expected_path)
            {
                Ok(value) => value,
                Err(error) => {
                    return Ok(ToolCallResult::error(format!(
                        "cannot resolve secret ref {reference:?}: {}",
                        go_secret_ref_detail(&error)
                    )));
                }
            };
            environment.insert(name.clone(), value);
        }
        let files = match self.resolve_run_command_files(&reader, call, &file_specs) {
            Ok(files) => files,
            Err(RunFilesError::Tool(message)) => return Ok(ToolCallResult::error(message)),
            Err(RunFilesError::Denied(message)) => return Err(message),
        };
        // run_command's environment contains only resolved vault references,
        // matching Go KnownSecrets. Literal execute_with_secret env_vars are
        // not included here and remain visible unless generic scanning flags them.
        let mut redactions = files.redactions.clone();
        redactions.extend(
            environment
                .values()
                .filter(|value| !value.is_empty())
                .map(|value| value.as_bytes().to_vec()),
        );
        // With a human approval the gate is the whole decision; without one the
        // pre-gate refusal stays (design §5.4).
        if !release.is_human_approved() && matches!(self.effective_mode(), "deny" | "prompt") {
            self.append_audit("approval_denied", "run_command", false);
            return Err("run_command denied: approval required but cannot be granted".into());
        }
        let working_directory = arguments
            .get("working_dir")
            .and_then(Value::as_str)
            .filter(|directory| !directory.is_empty())
            .map(Path::new);
        // Never place argument strings or secret refs in audit logs.
        let execution = match executor.run(
            &command,
            &environment,
            &files.content,
            &redactions,
            working_directory,
            Duration::from_secs(timeout_seconds),
        ) {
            Ok(execution) => execution,
            Err(error) => {
                self.append_audit("run_command", "<execution-failed>", false);
                return Ok(ToolCallResult::error(error));
            }
        };
        let audit_path = if files.audit.is_empty() {
            "<command>".to_owned()
        } else {
            format!("<command>, files=[{}]", files.audit.join(", "))
        };
        self.append_audit("run_command", &audit_path, !execution.timed_out);
        let stdout = crate::render::embed_as_data("command_output", &execution.stdout)
            .map_err(|error| format!("embed command output: {error}"))?;
        let stderr = crate::render::embed_as_data("command_output", &execution.stderr)
            .map_err(|error| format!("embed command output: {error}"))?;
        if execution.timed_out {
            return Ok(ToolCallResult::error(format!(
                "command timed out after {}\nExit code: {}\nStdout: {stdout}\nStderr: {stderr}",
                go_timeout(timeout_seconds),
                execution.exit_code
            )));
        }
        Ok(ToolCallResult::text(
            symvault_gojson::to_string(&json!({
                "exit_code": execution.exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "duration_ms": execution.duration.as_millis().min(i64::MAX as u128) as i64,
            }))
            .map_err(|error| error.to_string())?,
        ))
    }

    fn check_execute_with_secret_approval(
        &self,
        command: &[String],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let mode = if self.approval_mode.is_empty() {
            if self.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.approval_mode.as_str()
        };
        match mode {
            "none" | "auto" => return Ok(()),
            "deny" => {
                self.append_audit("approval.execute_with_secret.denied", "", false);
                return Err("execute_with_secret denied: approval mode is 'deny'".into());
            }
            "prompt" => {}
            // RuntimeConfig is public and may be constructed without the
            // profile validator, so unknown modes must never bypass approval.
            _ => {
                self.append_audit("approval.execute_with_secret.denied", "", false);
                return Err(format!(
                    "execute_with_secret denied: unknown approval mode {mode:?}"
                ));
            }
        }

        // This Rust platform seam currently supports controlling-TTY approval
        // only. Fail closed before consulting remembered approvals, matching
        // Go's no-TTY/no-GUI guard ordering.
        if !self.approval.is_tty_present() {
            self.append_audit("approval.execute_with_secret.denied", "", false);
            return Err(
                "execute_with_secret requires approval but no TTY or GUI dialog available".into(),
            );
        }

        let cache_key = format!("{}:execute_with_secret:", self.agent_name);
        if self
            .approval_cache
            .lock()
            .is_ok_and(|cache| cache.contains(&cache_key))
        {
            self.append_audit("approval.execute_with_secret.remembered", "", true);
            return Ok(());
        }

        self.append_audit("approval.execute_with_secret.requested", "", true);

        // Go currently puts raw command arguments in the approval prompt.
        // This port intentionally redacts every resolved environment value so
        // a command that repeats an injected value cannot expose it to the UI.
        // Environment names remain visible, sorted by BTreeMap iteration.
        let known_values = environment.values().cloned().collect::<Vec<_>>();
        let safe_command = command
            .iter()
            .map(|argument| {
                symvault_core::redact::redact_known_values(argument, &known_values, "[REDACTED]").0
            })
            .collect::<Vec<_>>();
        let summary = format!(
            "agent {:?} requests to execute command [{}] with secret injection (env vars: [{}])",
            self.agent_name,
            safe_command.join(" "),
            environment.keys().cloned().collect::<Vec<_>>().join(" ")
        );
        let working_dir = std::env::current_dir()
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let approval = self.approval.request(&ApprovalRequest {
            operation: "execute_with_secret".into(),
            details: summary,
            // Go treats an explicitly configured zero timeout like an absent
            // value and falls back to 30 seconds.
            timeout: if self.approval_timeout.is_zero() {
                Duration::from_secs(30)
            } else {
                self.approval_timeout
            },
            agent_name: self.agent_name.clone(),
            working_dir,
            risk_level: RiskLevel::High,
            secrets_accessed: self
                .approval_key_counter
                .load(std::sync::atomic::Ordering::Acquire),
            can_remember: true,
            ..ApprovalRequest::default()
        });
        if let Some(error) = &approval.error {
            // Go records the operation-level denial in the handler, but does
            // not emit approval.execute_with_secret.denied for prompt errors.
            return Err(format!("execute_with_secret approval failed: {error}"));
        }
        if !approval.approved {
            self.append_audit("approval.execute_with_secret.denied", "", false);
            return Err("execute_with_secret denied: user did not approve".into());
        }
        if approval.remembered {
            if let Ok(mut cache) = self.approval_cache.lock() {
                cache.insert(cache_key);
            }
            self.append_audit("approval.execute_with_secret.remembered", "", true);
        }
        self.approval_key_counter
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.append_audit("approval.execute_with_secret.granted", "", true);
        Ok(())
    }

    fn execute_with_secret(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let Some(executor) = &self.command_executor else {
            return Err("execute_with_secret has no configured command executor".into());
        };
        // Design §5.4 / review S7-int4 M1, review S7-fix M1: the shared
        // argument preflight runs here exactly as the planner ran it, so a
        // malformed call answers with Go's text and audit row and never reaches
        // a prompt.
        let parsed = match preflight_run_arguments(
            "execute_with_secret",
            arguments,
            &self.allowed_executables,
        ) {
            Ok(parsed) => parsed,
            Err(refusal) => return self.run_refusal("execute_with_secret", refusal),
        };
        let RunArguments {
            command,
            timeout_seconds,
            env_vars,
            secret_refs: references,
            ..
        } = parsed;
        let call = match release.require("execute_with_secret") {
            Ok(call) => call,
            Err(result) => return Ok(result),
        };
        let adapter = self.inner.store();
        // One bounded read session for the whole call (design §5.5): every
        // `secret_refs` entry resolves under one shared read allowance.
        let identity = adapter.current_identity()?;
        let reader = adapter.read_session(&identity);
        let mut environment = BTreeMap::new();
        let mut secret_values = BTreeMap::new();
        let mut secret_refs = Vec::new();
        for (reference, entry_path, field) in &references {
            let generated_name = generate_env_var_name(entry_path, field);
            self.authorize_run_secret_path(entry_path)
                .map_err(run_files_error)?;
            let resolver_ref = if field.is_empty() {
                entry_path.clone()
            } else {
                format!("{entry_path}.{field}")
            };
            let resolved_path = adapter
                .ref_path_released(&reader, call, &resolver_ref)
                .map_err(|error| format!("cannot resolve secret ref {reference:?}: {error}"))?;
            self.authorize_run_secret_path(&resolved_path)
                .map_err(run_files_error)?;
            let value = adapter
                .ref_at_path_released(&reader, call, &resolver_ref, &resolved_path)
                .map_err(|error| {
                    self.append_audit("execute_with_secret", reference, false);
                    format!("cannot resolve secret ref {reference:?}: {error}")
                });
            let value = match value {
                Ok(value) => value,
                Err(error) => {
                    let detail = error
                        .strip_prefix("cannot resolve secret ref ")
                        .and_then(|rest| rest.split_once(": ").map(|(_, detail)| detail))
                        .unwrap_or(&error);
                    let detail = detail.strip_prefix("entry not found: ").map_or_else(
                        || detail.to_owned(),
                        |path| format!("secret ref not found: {path}"),
                    );
                    return Ok(ToolCallResult::error(format!(
                        "cannot resolve secret ref {reference:?}: {detail}"
                    )));
                }
            };
            environment.insert(generated_name.clone(), value.clone());
            secret_values.insert(generated_name, value);
            secret_refs.push(reference.clone());
        }
        secret_refs.sort();
        // The literal overlay is applied after the vault references, exactly as
        // the `env_vars` block did before the preflight took it over.
        for (name, value) in env_vars {
            environment.insert(name, value);
        }
        // The `run` approval is the gate's when a person approved the call. A
        // gate-off vault issues a capability with `ApprovalMethod::None`, which
        // is not an approval: the pre-gate refusal stays in force (design §5.4
        // removes it only for an approval a method granted).
        if !release.is_human_approved()
            && let Err(error) = self.check_execute_with_secret_approval(&command, &environment)
        {
            self.append_audit("execute_with_secret", "<approval-denied>", false);
            return Err(error);
        }
        let working_directory = arguments
            .get("working_dir")
            .and_then(Value::as_str)
            .filter(|directory| !directory.is_empty())
            .map(Path::new);
        let files = BTreeMap::new();
        let redactions = secret_values
            .values()
            .filter(|value| !value.is_empty())
            .map(|value| value.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let known_values = secret_values.values().cloned().collect::<Vec<_>>();
        let execution = match executor.run(
            &command,
            &environment,
            &files,
            &redactions,
            working_directory,
            Duration::from_secs(timeout_seconds),
        ) {
            Ok(execution) => execution,
            Err(error) => {
                self.append_audit("execute_with_secret", "<execution-failed>", false);
                let (error, _) =
                    symvault_core::redact::redact_known_values(&error, &known_values, "***");
                return Ok(ToolCallResult::error(error));
            }
        };
        let audit_path = execute_with_secret_audit_path(
            &command,
            &secret_refs,
            &known_values,
            execution.exit_code,
        );
        self.append_audit(
            "execute_with_secret",
            &audit_path,
            execution.exit_code == 0 && !execution.timed_out,
        );
        let (stdout, _) =
            symvault_core::redact::redact_known_values(&execution.stdout, &known_values, "***");
        let (stderr, _) =
            symvault_core::redact::redact_known_values(&execution.stderr, &known_values, "***");
        let stdout = crate::render::sanitize_for_mcp(&stdout);
        let stderr = crate::render::sanitize_for_mcp(&stderr);
        let stdout = crate::render::embed_as_data("command_output", &stdout)
            .map_err(|error| format!("embed command output: {error}"))?;
        let stderr = crate::render::embed_as_data("command_output", &stderr)
            .map_err(|error| format!("embed command output: {error}"))?;
        if execution.timed_out {
            return Ok(ToolCallResult::error(format!(
                "command timed out after {}\nExit code: {}\nStdout: {stdout}\nStderr: {stderr}",
                go_timeout(timeout_seconds),
                execution.exit_code
            )));
        }
        Ok(ToolCallResult::text(
            symvault_gojson::to_string(&json!({
                "exit_code": execution.exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "duration_ms": execution.duration.as_millis().min(i64::MAX as u128) as i64,
            }))
            .map_err(|error| error.to_string())?,
        ))
    }

    fn check_execute_api_request_approval(&self) -> Result<(), String> {
        let mode = if self.approval_mode.is_empty() {
            if self.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.approval_mode.as_str()
        };
        match mode {
            "none" | "auto" => Ok(()),
            "deny" => {
                self.append_audit("approval.execute_api_request.denied", "", false);
                Err("execute_api_request denied: approval mode is 'deny'".into())
            }
            "prompt" => {
                if !self.approval_queue_attached && !self.approval.is_tty_present() {
                    self.append_audit("approval.execute_api_request.denied", "", false);
                    return Err(
                        "execute_api_request requires approval but no TTY or GUI dialog available"
                            .into(),
                    );
                }
                self.append_audit("approval.execute_api_request.requested", "", true);
                let request = ApprovalRequest {
                    operation: "execute_api_request".into(),
                    details: format!(
                        "agent {:?} requests to execute an API request",
                        self.agent_name
                    ),
                    timeout: if self.approval_timeout.is_zero() {
                        Duration::from_secs(30)
                    } else {
                        self.approval_timeout
                    },
                    agent_name: self.agent_name.clone(),
                    working_dir: std::env::current_dir()
                        .map(|directory| directory.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    risk_level: RiskLevel::Critical,
                    secrets_accessed: self
                        .approval_key_counter
                        .load(std::sync::atomic::Ordering::Acquire),
                    can_remember: false,
                    ..ApprovalRequest::default()
                };
                if self.approval_queue_attached {
                    if let Err(error) = self.inner.request_approval_queue(
                        "execute_api_request",
                        "",
                        true,
                        "agent API request requires approval",
                    ) {
                        if error.contains("denied") || error.contains("expired") {
                            self.append_audit("approval.execute_api_request.denied", "", false);
                        }
                        return Err(error);
                    }
                } else {
                    let outcome = self.approval.request(&request);
                    if let Some(error) = outcome.error {
                        return Err(format!("execute_api_request approval failed: {error}"));
                    }
                    if !outcome.approved {
                        self.append_audit("approval.execute_api_request.denied", "", false);
                        return Err("execute_api_request denied: user did not approve".into());
                    }
                }
                self.approval_key_counter
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                self.append_audit("approval.execute_api_request.granted", "", true);
                Ok(())
            }
            _ => {
                self.append_audit("approval.execute_api_request.denied", "", false);
                Err(format!(
                    "execute_api_request denied: unknown approval mode {mode:?}"
                ))
            }
        }
    }

    fn execute_api_request(
        &self,
        arguments: &Value,
        context: &crate::RequestContext,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        context.check()?;
        let Some(name) = arguments.get("template").and_then(Value::as_str) else {
            self.append_audit("execute_api_request", "<invalid:missing-template>", false);
            return Ok(ToolCallResult::error(
                "missing required argument \"template\"",
            ));
        };
        let Some(endpoint) = arguments.get("endpoint").and_then(Value::as_str) else {
            self.append_audit("execute_api_request", "<invalid:missing-endpoint>", false);
            return Ok(ToolCallResult::error(
                "missing required argument \"endpoint\"",
            ));
        };
        let timeout = match api_timeout(arguments.get("timeout")) {
            Ok(timeout) => timeout,
            Err(error) => {
                self.append_audit("execute_api_request", "<invalid:timeout>", false);
                return Ok(ToolCallResult::error(error));
            }
        };
        let context = context.with_timeout(timeout);
        let definition = match load_api_template_definition(&self.share_root, name) {
            Ok(definition) => definition,
            Err(error) => {
                self.append_audit(
                    "execute_api_request",
                    &format!("<template-error:{name}>"),
                    false,
                );
                return Ok(ToolCallResult::error(format!(
                    "cannot load template {name:?}: {error}"
                )));
            }
        };

        if let Err(error) = validate_api_template_definition(&definition) {
            self.append_audit(
                "execute_api_request",
                &format!("<template-error:{name}>"),
                false,
            );
            return Ok(ToolCallResult::error(format!(
                "cannot load template {name:?}: {error}"
            )));
        }
        let method = arguments
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let body = arguments
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let endpoint = match normalize_api_endpoint(endpoint) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                self.append_audit("execute_api_request", "<invalid:endpoint>", false);
                return Ok(ToolCallResult::error(format!(
                    "invalid endpoint {endpoint:?}: {error}"
                )));
            }
        };
        let runtime_template = ApiTemplate {
            base_url: definition.base_url,
            allowed_endpoints: definition.allowed_endpoints,
            allowed_methods: definition.allowed_methods,
            default_headers: definition.default_headers,
            allow_private: definition.allow_private,
        };
        if let Err(error) = broker::validate_api_request_with_context(
            &runtime_template,
            &method,
            &endpoint,
            &context,
            &self.api_transport_options,
        ) {
            let audit_target = if error == "method not allowed by template" {
                format!("<method-denied:{name}>")
            } else if error == "endpoint not allowed by template" {
                format!("<endpoint-denied:{name}>")
            } else {
                format!("<blocked-target:{name}>")
            };
            self.append_audit("execute_api_request", &audit_target, false);
            return Ok(ToolCallResult::error(match error.as_str() {
                "method not allowed by template" => format!("method not allowed: {method}"),
                "endpoint not allowed by template" => {
                    format!("endpoint not allowed: {endpoint}")
                }
                _ => error,
            }));
        }

        // The gate asked once before dispatch; when it issued the capability
        // without a human method, the pre-gate refusal of this tool stays.
        if !release.is_human_approved()
            && let Err(error) = self.check_execute_api_request_approval()
        {
            self.append_audit("execute_api_request", "<approval-denied>", false);
            return Err(error);
        }
        let call = match release.require("execute_api_request") {
            Ok(call) => call,
            Err(result) => {
                self.append_audit("execute_api_request", "<approval-denied>", false);
                return Ok(result);
            }
        };

        context.check()?;

        let entry_path = match api_entry_path(&definition.entry_ref) {
            Ok(path) => path,
            Err(error) => {
                self.append_audit(
                    "execute_api_request",
                    &format!("<template-error:{name}>"),
                    false,
                );
                return Ok(ToolCallResult::error(format!(
                    "invalid entry_ref for {name:?}: {error}"
                )));
            }
        };
        if !self.inner.scope_allows(&entry_path) {
            self.append_audit(
                "execute_api_request",
                &format!("<scope-denied:{name}>"),
                false,
            );
            return Err(format!(
                "access denied: template entry path {entry_path:?} outside allowed scope"
            ));
        }

        // Authorize the template's credential entry for the run action before
        // reading it, matching the retained Go handler's policy boundary.
        self.check_api_entry_policy(&entry_path)?;

        // Resolve only after scope, policy and approval. The accessor returns
        // the authorized entry projection and response-redaction strings.
        let (entry_fields, mut known_values) = self
            .inner
            .resolve_api_entry_at_path_released(call, &entry_path)
            .map_err(|error| {
                self.append_audit(
                    "execute_api_request",
                    &format!("<vault-error:{name}>"),
                    false,
                );
                format!("cannot load credentials for {name:?}: {error}")
            })?;

        let substitutions =
            match resolve_api_substitutions(&definition.substitutions, &entry_fields) {
                Ok(values) => values,
                Err(error) => {
                    self.append_audit(
                        "execute_api_request",
                        &format!("<substitution-error:{name}>"),
                        false,
                    );
                    return Ok(ToolCallResult::error(format!(
                        "cannot resolve substitutions for {name:?}: {error}"
                    )));
                }
            };
        let mut request_url = api_request_url(
            &runtime_template.base_url,
            &endpoint,
            &definition.substitutions,
            &substitutions,
        )?;
        known_values.extend(api_path_substitution_redaction_values(
            &runtime_template.base_url,
            &endpoint,
            &definition.substitutions,
            &substitutions,
            &request_url,
        )?);
        let request_body =
            apply_api_body_substitutions(&body, &definition.substitutions, &substitutions);
        let mut request_headers = runtime_template.default_headers.clone();
        let caller_headers = match arguments.get("headers") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(Value::Object(headers)) => {
                let mut parsed = BTreeMap::new();
                for (key, value) in headers {
                    let Some(value) = value.as_str() else {
                        self.append_audit(
                            "execute_api_request",
                            "<invalid:header-value-not-string>",
                            false,
                        );
                        return Ok(ToolCallResult::error(format!(
                            "headers[{key:?}] must be a string"
                        )));
                    };
                    parsed.insert(key.clone(), value.to_owned());
                }
                parsed
            }
            Some(_) => {
                self.append_audit("execute_api_request", "<invalid:headers-not-object>", false);
                return Ok(ToolCallResult::error(
                    "argument \"headers\" must be an object",
                ));
            }
        };
        overlay_api_headers(&mut request_headers, caller_headers);
        apply_api_header_substitutions(
            &mut request_headers,
            &definition.substitutions,
            &substitutions,
        );
        let (auth_header, auth_query) = match api_auth(&definition.auth_type, &entry_fields) {
            Ok(auth) => auth,
            Err(error) => {
                self.append_audit(
                    "execute_api_request",
                    &format!("<auth-error:{name}>"),
                    false,
                );
                return Ok(ToolCallResult::error(format!(
                    "cannot resolve auth for {name:?}: {error}"
                )));
            }
        };
        if let Some((header, value)) = auth_header {
            set_api_header(&mut request_headers, &header, value);
        }
        if let Some((key, value)) = auth_query {
            request_url = set_api_query_parameter(&request_url, &key, &value)?;
            known_values.push(api_query_escape(&value));
        }
        known_values.extend(api_query_substitution_redaction_values(
            &runtime_template.base_url,
            &endpoint,
            &definition.substitutions,
            &substitutions,
        )?);
        for value in substitutions.values() {
            known_values.extend(api_substitution_redaction_values(value));
        }
        if definition.auth_type == "basic"
            && let (Some(user), Some(password)) = (
                entry_fields.get("username").and_then(Value::as_str),
                api_field(&entry_fields, &["credential", "password"]),
            )
        {
            known_values.push(BASE64_STANDARD.encode(format!("{user}:{password}")));
        }
        if !request_body.is_empty()
            && !request_headers
                .keys()
                .any(|key| key.eq_ignore_ascii_case("content-type"))
        {
            request_headers.insert("Content-Type".into(), "application/json".into());
        }
        // The broker's generic transport merges defaults after supplied values.
        // API requests already applied Go's defaults -> caller -> substitutions
        // -> auth order, so pass the merged headers once and no remaining defaults.
        let transport_template = ApiTemplate {
            default_headers: BTreeMap::new(),
            ..runtime_template.clone()
        };

        #[cfg(test)]
        tests::API_REVIEW_REQUESTS.with(|count| count.set(count.get() + 1));
        let response = match broker::execute_http_for_api(
            &transport_template,
            &method,
            &endpoint,
            &request_url,
            &request_headers,
            request_body.as_bytes(),
            broker::ApiResponseBounds {
                timeout,
                response_limit: broker::API_RESPONSE_LIMIT,
                context,
                options: &self.api_transport_options,
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                self.append_audit(
                    "execute_api_request",
                    &format!("template={name}, endpoint={endpoint}, method={method}, status=error"),
                    false,
                );
                return Ok(ToolCallResult::error(format!("request failed: {error}")));
            }
        };
        let raw_body = go_json_text(&response.body);
        let (body, body_sanitized) = sanitize_api_value(&raw_body, &known_values);
        let mut headers = response.headers;
        let mut header_sanitized = false;
        for value in headers.values_mut() {
            let (sanitized, changed) = sanitize_api_value(value, &known_values);
            *value = sanitized;
            header_sanitized |= changed;
        }
        let content_type = headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let response_sanitized = response.sanitized || body_sanitized || header_sanitized;
        if response_sanitized {
            self.append_audit(
                "execute_api_request",
                &format!(
                    "template={name}, endpoint={endpoint}, method={method}, status={}, sanitized=true",
                    response.status
                ),
                true,
            );
        }
        let ok = response.status < 400;
        self.append_audit(
            "execute_api_request",
            &format!(
                "template={name}, endpoint={endpoint}, method={method}, status={}",
                response.status
            ),
            ok,
        );
        let text = symvault_gojson::to_string(&json!({
            "status_code": response.status,
            "headers": headers,
            "body": body,
            "body_truncated": response.body_truncated,
            "content_type": content_type,
        }))
        .map_err(|error| format!("marshal API response: {error}"))?;
        Ok(ToolCallResult::text(text))
    }

    fn resolve_run_command_files(
        &self,
        reader: &symvault_store::ReadSession<'_>,
        call: &ApprovedCall,
        specs: &[(String, String, String)],
    ) -> Result<ResolvedRunFiles, RunFilesError> {
        let mut files = ResolvedRunFiles::default();

        let mut audit = Vec::with_capacity(specs.len());
        for (name, reference, encoding) in specs {
            let candidate_path = extract_path_from_secret_ref(reference);
            self.authorize_run_secret_path(&candidate_path)?;
            let adapter = self.inner.store();
            let path = adapter
                .ref_path_released(reader, call, reference)
                .map_err(|error| {
                    RunFilesError::Tool(format!("cannot resolve secret ref {reference:?}: {error}"))
                })?;
            self.authorize_run_secret_path(&path)?;
            let source = adapter
                .ref_at_path_released(reader, call, reference, &path)
                .map_err(|error| {
                    RunFilesError::Tool(format!(
                        "cannot resolve secret ref {reference:?}: {}",
                        go_secret_ref_detail(&error)
                    ))
                })?;
            let content = if encoding == "base64" {
                BASE64_STANDARD.decode(source.as_bytes()).map_err(|_| {
                    RunFilesError::Tool(format!(
                        "files.{name}: cannot base64-decode resolved value"
                    ))
                })?
            } else {
                source.as_bytes().to_vec()
            };
            if !source.is_empty() {
                files.redactions.push(source.as_bytes().to_vec());
            }
            if !content.is_empty() && content != source.as_bytes() {
                files.redactions.push(content.clone());
            }
            files.content.insert(name.clone(), content);
            audit.push(format!("{name}:{reference}"));
        }
        audit.sort();
        files.audit = audit;
        Ok(files)
    }

    fn authorize_run_secret_path(&self, path: &str) -> Result<(), RunFilesError> {
        if !self.inner.scope_allows(path) {
            self.append_audit("scope_denied", path, false);
            return Err(RunFilesError::Denied(format!(
                "access denied: secret ref path {path:?} outside allowed scope"
            )));
        }
        if let Some(policy) = &self.policy {
            let result = policy.evaluate(build_context(&self.agent_name, path, "run"));
            if !result.matched || result.action != Action::Allow {
                self.append_audit("policy_denied", path, false);
                return Err(RunFilesError::Denied(if !result.matched {
                    "policy: no matching rule (default deny)".into()
                } else {
                    format!("policy denied by rule {:?}", result.rule_name)
                }));
            }
        }
        Ok(())
    }

    /// Go `checkPolicy(ctx, entryPath, "run")` as `execute_api_request` calls
    /// it for the template's credential entry: scope was checked by the caller;
    /// the four outcomes carry Go's audit action and error text
    /// (`policy_denied`, `policy_prompt`, `policy_biometry`). Unlike the tool
    /// middleware, this helper only reports the biometry requirement, it never
    /// challenges. The tool name is not part of the evaluation context: Go's
    /// `BuildContext` leaves it empty, so `allowed_tools` conditions match every
    /// tool there, and so they do here (see `policy_context`).
    /// An unrecognised action is denied (Go returns nil and proceeds).
    fn check_api_entry_policy(&self, path: &str) -> Result<(), String> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let result = policy.evaluate(build_context(&self.agent_name, path, "run"));
        let rule = symvault_core::go_quote(&result.rule_name);
        if !result.matched {
            self.append_audit("policy_denied", path, false);
            return Err("policy: no matching rule (default deny)".into());
        }
        match result.action {
            Action::Allow => Ok(()),
            Action::Prompt => {
                self.append_audit("policy_prompt", path, false);
                Err(format!("policy requires approval by rule {rule}"))
            }
            Action::RequireBiometry => {
                self.append_audit("policy_biometry", path, false);
                Err(format!(
                    "biometric verification required by policy by rule {rule}"
                ))
            }
            _ => {
                self.append_audit("policy_denied", path, false);
                Err(format!("policy denied by rule {rule}"))
            }
        }
    }

    /// Supplies the caller-owned key without copying it into public runtime config.
    pub fn with_grant_signing_key(mut self, key: SecretBytes) -> Self {
        self.grant_signing_key = Some(key);
        self
    }

    /// Injects the CLI-owned secret resolver and child-process runner.
    #[must_use]
    pub fn with_command_executor(mut self, executor: Arc<dyn CommandExecutor>) -> Self {
        self.command_executor = Some(executor);
        self
    }

    fn request_share(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let required = |name| {
            crate::call::required_string(arguments, name).inspect_err(|_| {
                self.append_audit("share_request", "<invalid>", false);
            })
        };
        let to_agent = match required("to_agent") {
            Ok(value) => value,
            Err(error) => return Ok(error),
        };
        let path = match required("secret_path") {
            Ok(value) => value,
            Err(error) => return Ok(error),
        };
        // Go's unseal handler misses path scope because it receives a handle;
        // derive the path here so a handle cannot bypass the agent boundary.
        if !self.inner.scope_allows(path) {
            self.append_audit("share_request", path, false);
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        let field = arguments
            .get("secret_field")
            .and_then(Value::as_str)
            .unwrap_or("");
        let ttl_text = arguments.get("ttl").and_then(Value::as_str).unwrap_or("");
        let ttl = if ttl_text.is_empty() {
            0
        } else {
            match symvault_core::config::parse_go_duration(ttl_text) {
                Ok(value) => value,
                Err(error) => {
                    return Ok(ToolCallResult::error(format!(
                        "invalid ttl {ttl_text:?}: {error}"
                    )));
                }
            }
        };
        if ttl < 0 {
            return Ok(ToolCallResult::error("ttl must be a positive duration"));
        }
        let now = self
            .now_unix
            .and_then(|unix| OffsetDateTime::from_unix_timestamp(unix).ok())
            .unwrap_or_else(OffsetDateTime::now_utc)
            .format(&Rfc3339)
            .map_err(|error| format!("format share clock: {error}"))?;
        let grant = self
            .share_store
            .lock()
            .map_err(|_| "share store lock poisoned".to_owned())?
            .create_at(
                &self.share_root,
                &self.agent_name,
                to_agent,
                path,
                field,
                ttl,
                &now,
                self.grant_signing_key.as_ref().map(SecretBytes::as_bytes),
            )
            .map_err(|error| format!("failed to create share grant: {error}"))?;
        self.append_audit("share_request", path, true);
        symvault_gojson::to_string(&serde_json::json!({
            "grant_id": grant.id,
            "status": grant.status,
            "from_agent": grant.from_agent,
            "to_agent": grant.to_agent,
            "secret_path": grant.secret_path,
        }))
        .map(ToolCallResult::text)
        .map_err(|error| error.to_string())
    }

    /// Go's `handleApproveShare`: a pending grant is only ever approved after a
    /// human answers the controlling-terminal prompt, and the agent that
    /// requested the share can never approve it. A non-approval answer rejects
    /// the grant instead of leaving it pending.
    fn approve_share(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        // Go's handler order: argument decoding, the grant lookup and the
        // self-approval check all answer before any approval could be
        // consulted, so the plan defers every one of these refusals here
        // with its own audit rows and texts (design §5.4: no prompt for a
        // call that cannot be approved).
        let grant_id = match crate::call::required_string(arguments, "grant_id") {
            Ok(value) => value,
            Err(error) => {
                self.append_audit("share_approve", "<invalid>", false);
                return Ok(error);
            }
        };

        let quoted =
            || serde_json::to_string(grant_id).unwrap_or_else(|_| format!("\"{grant_id}\""));
        let grant = {
            let share_store = self
                .share_store
                .lock()
                .map_err(|_| "share store lock poisoned".to_owned())?;
            share_store
                .grants()
                .iter()
                .find(|grant| grant.id == grant_id)
                .cloned()
        };
        let Some(grant) = grant else {
            self.append_audit("share_approve", grant_id, false);
            return Ok(ToolCallResult::error(format!(
                "share grant {} not found",
                quoted()
            )));
        };
        if grant.status != "pending" {
            return Ok(ToolCallResult::error(format!(
                "share grant {} is not pending (status: {})",
                quoted(),
                grant.status
            )));
        }
        // Reject self-approval before any prompt is rendered: the agent that
        // requested the share cannot also answer for the human.
        if self.agent_name == grant.from_agent {
            self.append_audit("share_approve_denied", &grant.secret_path, false);
            return Ok(ToolCallResult::error(
                "the requesting agent cannot approve its own share request",
            ));
        }
        // The approval action itself: the gate asked once for an actionable
        // grant, so the capability is present; a call the plan deferred never
        // reaches this point.
        if let Err(result) = release.require("approve_share") {
            return Ok(result);
        }
        // Without a human approval the pre-gate TTY confirmation stays in force
        // (design §5.4: only an approval a method granted replaces it).
        if !release.is_human_approved() {
            if !self.approval.is_tty_present() {
                self.append_audit("share_approve", &grant.secret_path, false);
                return Ok(ToolCallResult::error(
                    "cannot approve share: no TTY available for human confirmation",
                ));
            }
            let short_id =
                String::from_utf8_lossy(&grant.id.as_bytes()[..grant.id.len().min(8)]).into_owned();
            let mut details = format!(
                "Share {short_id}: {} → {}, path: {}\nAgent requesting approval: {}",
                grant.from_agent, grant.to_agent, grant.secret_path, self.agent_name
            );
            if !grant.secret_field.is_empty() {
                details.push_str(&format!(", field: {}", grant.secret_field));
            }
            if grant.ttl > 0 {
                details.push_str(&format!(
                    ", ttl: {}",
                    format_go_duration(Duration::from_nanos(u64::try_from(grant.ttl).unwrap_or(0)))
                ));
            }
            let approval = self.approval.request(&ApprovalRequest {
                operation: "approve_share".into(),
                details,
                timeout: SHARE_APPROVAL_TIMEOUT,
                ..ApprovalRequest::default()
            });
            if let Some(error) = &approval.error {
                self.append_audit("share_approve", &grant.secret_path, false);
                return Ok(ToolCallResult::error(format!("approval failed: {error}")));
            }
            if !approval.approved {
                let mut share_store = self
                    .share_store
                    .lock()
                    .map_err(|_| "share store lock poisoned".to_owned())?;
                share_store
                    .reject_at(&self.share_root, grant_id)
                    .map_err(|error| format!("failed to reject share grant: {error}"))?;
                self.append_audit("share_reject", &grant.secret_path, true);
                return Ok(ToolCallResult::text(format!(
                    "Share grant {grant_id} rejected"
                )));
            }
        }

        let now = self
            .now_unix
            .and_then(|unix| OffsetDateTime::from_unix_timestamp(unix).ok())
            .unwrap_or_else(OffsetDateTime::now_utc)
            .format(&Rfc3339)
            .map_err(|error| format!("format approval clock: {error}"))?;
        let mut share_store = self
            .share_store
            .lock()
            .map_err(|_| "share store lock poisoned".to_owned())?;
        {
            // Go records the deciding agent when one exists, otherwise "human".
            let approved_by = if self.agent_name.is_empty() {
                "human"
            } else {
                self.agent_name.as_str()
            };
            share_store
                .approve_at_for_agent(
                    &self.share_root,
                    grant_id,
                    &self.agent_name,
                    approved_by,
                    &now,
                )
                .map_err(|error| format!("failed to approve share grant: {error}"))?;
            self.append_audit("share_approve", &grant.secret_path, true);
        }
        Ok(ToolCallResult::text(format!(
            "Share grant {grant_id} approved"
        )))
    }

    fn list_shares(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let share_store = self
            .share_store
            .lock()
            .map_err(|_| "share store lock poisoned".to_owned())?;
        render_list_shares(&share_store, &self.agent_name, arguments)
    }

    fn revoke_share(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let grant_id = match crate::call::required_string(arguments, "grant_id") {
            Ok(value) => value,
            Err(error) => {
                self.append_audit("share_revoke", "<invalid>", false);
                return Ok(error);
            }
        };
        let now = self
            .now_unix
            .and_then(|unix| OffsetDateTime::from_unix_timestamp(unix).ok())
            .unwrap_or_else(OffsetDateTime::now_utc)
            .format(&Rfc3339)
            .map_err(|error| format!("format revoke clock: {error}"))?;
        let mut share_store = self
            .share_store
            .lock()
            .map_err(|_| "share store lock poisoned".to_owned())?;
        match share_store.revoke_at_for_agent(&self.share_root, grant_id, &self.agent_name, &now) {
            Ok(grant) => {
                self.append_audit("share_revoke", &grant.secret_path, true);
                Ok(ToolCallResult::text(format!(
                    "Share grant {grant_id} revoked"
                )))
            }
            Err(StoreError::Config(message)) if message.starts_with("only the source agent ") => {
                Ok(ToolCallResult::error(message))
            }
            Err(StoreError::Config(message))
                if message == format!("share grant {grant_id} not found") =>
            {
                self.append_audit("share_revoke", grant_id, false);
                let quoted =
                    serde_json::to_string(grant_id).unwrap_or_else(|_| format!("\"{grant_id}\""));
                Ok(ToolCallResult::error(format!(
                    "share grant {quoted} not found"
                )))
            }
            Err(StoreError::Config(message)) => Ok(ToolCallResult::error(format!(
                "failed to revoke share grant: {message}"
            ))),
            Err(error) => Ok(ToolCallResult::error(format!(
                "failed to revoke share grant: {error}"
            ))),
        }
    }

    fn request_secret_unseal_approval(&self, path: &str) -> Result<bool, String> {
        let path_key = format!(
            "{}:secret_unseal:{}",
            self.agent_name,
            normalize_scope_path(path)
        );
        let path_remembered = self
            .approval_cache
            .lock()
            .is_ok_and(|cache| cache.contains(&path_key));
        if path_remembered {
            self.append_audit("approval.secret_unseal.remembered", path, true);
            return Ok(true);
        }
        if !self.approval.is_tty_present() {
            self.append_audit("approval.secret_unseal.denied", path, false);
            return Err(
                "secret_unseal requires approval but no TTY or GUI dialog available".into(),
            );
        }
        self.append_audit("approval.secret_unseal.requested", path, true);
        let details = path
            .chars()
            .filter(|character| !character.is_control())
            .collect::<String>();
        let approval = self.approval.request(&ApprovalRequest {
            operation: "secret_unseal".into(),
            details: format!("unseal secret on {details}"),
            agent_name: self.agent_name.clone(),
            risk_level: RiskLevel::High,
            secrets_accessed: self
                .approval_key_counter
                .load(std::sync::atomic::Ordering::Acquire),
            can_remember: true,
            ..ApprovalRequest::default()
        });
        if let Some(error) = &approval.error {
            return Err(format!("secret_unseal approval failed: {error}"));
        }
        if !approval.approved {
            self.append_audit("approval.secret_unseal.denied", path, false);
            return Err("secret_unseal denied: user did not approve".into());
        }
        if approval.remembered {
            if let Ok(mut cache) = self.approval_cache.lock() {
                cache.insert(path_key);
            }
            self.append_audit("approval.secret_unseal.remembered", path, true);
        }
        self.approval_key_counter
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.append_audit("approval.secret_unseal.granted", path, true);
        Ok(approval.remembered)
    }

    fn secret_unseal(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let handle_text = match crate::call::required_string(arguments, "handle") {
            Ok(handle) => handle,
            Err(result) => {
                self.append_audit("secret_unseal", "<invalid>", false);
                return Ok(result);
            }
        };
        let Some(handle) = SecretHandle::parse(handle_text) else {
            self.append_audit("secret_unseal", handle_text, false);
            return Ok(ToolCallResult::error(format!(
                "invalid handle format: {handle_text}"
            )));
        };
        if handle.field.is_none() {
            self.append_audit("secret_unseal", &handle.path, false);
            return Ok(ToolCallResult::error(
                "secret_unseal requires a field handle",
            ));
        }
        let path = handle.path.as_str();
        let entry_path = handle
            .field
            .as_deref()
            .map_or_else(|| path.to_owned(), |field| format!("{path}/{field}"));
        if !self.inner.scope_allows(path) {
            self.append_audit("secret_unseal", &entry_path, false);
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }

        // With a human approval the gate is the whole decision. Without one
        // (gate off), Go's mode check, TTY prompt and remember cache stay in
        // force: nothing was approved, so the pre-gate refusal applies.
        if !release.is_human_approved() {
            let handle_key = format!("{}:secret_unseal:{handle_text}", self.agent_name);
            let is_remembered = self
                .approval_cache
                .lock()
                .is_ok_and(|cache| cache.contains(&handle_key));
            if !is_remembered {
                let remember_handle = match self.effective_mode() {
                    "none" | "auto" => false,
                    "deny" => {
                        self.append_audit("approval.secret_unseal.denied", &entry_path, false);
                        self.append_audit("secret_unseal", &entry_path, false);
                        return Ok(ToolCallResult::error(
                            "secret_unseal denied: approval mode is 'deny'",
                        ));
                    }
                    "prompt" => match self.request_secret_unseal_approval(&entry_path) {
                        Ok(remembered) => remembered,
                        Err(error) => {
                            self.append_audit("secret_unseal", &entry_path, false);
                            return Ok(ToolCallResult::error(error));
                        }
                    },
                    _ => {
                        self.append_audit("secret_unseal", &entry_path, false);
                        return Ok(ToolCallResult::error(
                            "secret_unseal denied: invalid approval mode",
                        ));
                    }
                };
                if remember_handle && let Ok(mut cache) = self.approval_cache.lock() {
                    cache.insert(handle_key);
                    self.append_audit("secret_unseal_remembered", &entry_path, true);
                }
            }
        }
        let result = self.inner.secret_unseal(&handle, release)?;
        if !result.is_error {
            self.append_audit("secret_unseal", &entry_path, true);
        } else if !result.text.starts_with("max secrets per session exceeded") {
            self.append_audit("secret_unseal", &entry_path, false);
        }
        Ok(result)
    }

    fn audit_target(name: &str, arguments: &Value) -> String {
        match name {
            "fetch" => arguments
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("<invalid>")
                .to_owned(),
            "search" => arguments
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("<invalid>")
                .to_owned(),
            "secret_unseal" => arguments
                .get("handle")
                .and_then(Value::as_str)
                .and_then(SecretHandle::parse)
                .map(|handle| match handle.field {
                    Some(field) => format!("{}/{field}", handle.path),
                    None => handle.path,
                })
                .unwrap_or_else(|| "<invalid>".into()),
            _ => arguments
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(name)
                .to_owned(),
        }
    }

    fn authorize_policy(&self, name: &str, arguments: &Value) -> Result<(), ToolCallResult> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let handle_path = (name == "secret_unseal")
            .then(|| arguments.get("handle").and_then(Value::as_str))
            .flatten()
            .and_then(SecretHandle::parse)
            .map(|handle| handle.path);
        let path = match name {
            "fetch" => arguments.get("id").and_then(Value::as_str),
            "secret_unseal" => handle_path.as_deref(),
            _ => arguments.get("path").and_then(Value::as_str),
        }
        .unwrap_or_default();
        // Go's executeTool evaluates policy only after extracting a non-empty
        // entry path. `health`, `symaira_whoami`, and query-only `search`/find
        // therefore bypass the path policy. Fetch uses `id`; applying the
        // configured get policy there is intentionally stricter than the Go
        // middleware's path-only extraction and prevents an ID-based bypass.
        if path.is_empty() {
            return Ok(());
        }
        let action_type = match name {
            "list_entries" => "list",
            "find_entries" => "find",
            "get_entry" | "get_entry_value" | "get_entry_metadata" | "secret_unseal" | "fetch" => {
                "get"
            }
            "set_entry_field" | "secure_input" | "request_credential" => "set",
            "delete_entry" | "symaira_delete" => "delete",
            "run_command" | "execute_with_secret" | "execute_api_request" => "run",
            "generate_password" | "generate_totp" | "generate_template" => "generate",
            _ => "read",
        };
        let result = policy.evaluate(build_context(&self.agent_name, path, action_type));
        if result.matched && result.action == Action::Allow {
            return Ok(());
        }
        if result.matched && result.action == Action::RequireBiometry {
            // A gated operation's approval is the value gate's, asked after
            // this step (design §5.4 step 4): the policy's `require_biometry`
            // challenge is suppressed there instead of opening a second sheet,
            // and a policy deny above is kept.
            if crate::value_gate::is_gated_call(name, arguments) {
                return Ok(());
            }
            return self.policy_biometry_challenge(name, path);
        }
        self.append_audit("policy_denied", path, false);
        Err(ToolCallResult::error(format!(
            "policy denied tool {name:?}{}",
            if result.rule_name.is_empty() {
                String::new()
            } else {
                format!(" by rule {:?}", result.rule_name)
            }
        )))
    }

    /// Go `validateToolAccess` + `challengeBiometric` for a `require_biometry`
    /// policy rule: audit `policy_biometry`, then challenge. Audit actions and
    /// error texts are Go's (`policy_biometry_unavailable` /
    /// `policy_biometry_failed` / `policy_biometry_passed`; the first two are
    /// recorded against the tool name, the last against the entry path).
    ///
    /// Deliberate stricter divergence: Go's `validateToolAccess` returns `nil`
    /// (the tool proceeds!) when `challengeBiometric` fails or when
    /// `checkPolicy` returns any non-biometry error; the Rust runtime has
    /// always denied instead (see `authorize_policy`). A failed or unavailable
    /// challenge therefore denies the call with Go's challenge error text as
    /// the tool error, and only a successful challenge allows it.
    fn policy_biometry_challenge(&self, name: &str, path: &str) -> Result<(), ToolCallResult> {
        let agent = symvault_core::go_quote(&self.agent_name);
        let tool = symvault_core::go_quote(name);
        self.append_audit("policy_biometry", path, false);
        if !self.challenger.available() {
            self.append_audit("policy_biometry_unavailable", name, false);
            return Err(ToolCallResult::error(format!(
                "policy requires biometric verification for tool {tool}, but biometric authentication is not available on this platform. Agent {agent} cannot execute this tool"
            )));
        }
        let reason = format!("Symaira Vault agent {agent} is requesting tool {tool}");
        if let Err(error) = self
            .challenger
            .challenge(&OperationType::tool(name), &reason)
        {
            self.append_audit("policy_biometry_failed", name, false);
            return Err(ToolCallResult::error(format!(
                "biometric verification failed for tool {tool}: {error}"
            )));
        }
        self.append_audit("policy_biometry_passed", path, true);
        Ok(())
    }

    /// Go `handleSetAuthMethod` (`internal/mcp/server/tools_auth.go`).
    ///
    /// Parity notes: the in-memory Go config is replaced by a fresh load of
    /// `config.yaml` (Go would write back its startup snapshot); when no
    /// biometric challenger is available the change proceeds unchallenged, as
    /// in Go (the touchid branch already requires an available store). The
    /// Touch ID item is written only after the challenge (Go writes it first).
    fn set_auth_method(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        if !self.can_manage_config {
            self.append_audit("auth_config_denied", "<config>", false);
            return Err(format!(
                "agent {} cannot manage Symaira Vault configuration",
                symvault_core::go_quote(&self.agent_name)
            ));
        }
        let method_arg = match crate::call::required_string(arguments, "method") {
            Ok(value) => value,
            Err(result) => return Ok(result),
        };
        let method = match normalize_auth_method(method_arg) {
            Ok(method) => method,
            Err(message) => return Ok(ToolCallResult::error(message)),
        };

        // (C-1) Touch ID is not reachable over MCP: an agent must not be able to
        // point the vault's unlock authentication at a presence item it cannot
        // see, and the human route is a local terminal. Refused before any
        // session, Keychain or config access.
        if method == "touchid" {
            self.append_audit("auth_config_denied", "<config>", false);
            return Ok(ToolCallResult::error(
                "Touch ID cannot be enabled over MCP; run 'symvault auth set touchid' in a local terminal",
            ));
        }

        // `set_auth_method` is the operation `auth_change`, fail closed
        // (design §5.4, C-1/C-2): without an approval — and this process has no
        // approval route until S7 installs the single owner — there is no
        // Keychain write and no config write. The manifest binds the config
        // bytes shown and the new method, and the gate re-hashes the file after
        // the grant, so a concurrent edit is `config_changed`.
        let config_path = self.share_root.join("config.yaml");
        let config_before = fs::read(&config_path).unwrap_or_default();
        // The S16 builder fixes the shape: the `config.yaml` bytes are the
        // compare-and-set subject and the change records key, old value and new
        // value, so a hand edit between the prompt and the write is
        // `config_changed` (design §5.6).
        let previous_method = symvault_core::config::Config::load(&config_path)
            .ok()
            .map(|config| config.effective_auth_method().as_str());
        let Ok(manifest) = symvault_core::gate::auth_change(
            &config_before,
            &symvault_core::gate::ConfigChange {
                key: "authMethod",
                old: previous_method,
                new: Some(method),
            },
        ) else {
            self.append_audit("auth_config_denied", "<config>", false);
            return Ok(ToolCallResult::error(
                "the config file cannot be bound for this auth change; run 'symvault auth set' in a local terminal",
            ));
        };
        let requester = Requester::AgentProfile {
            name: self.agent_name.clone(),
        };
        let reason = format!("set the authentication method to {method}");
        let mut source = ConfigFileSource {
            path: config_path.clone(),
        };
        let approved = self.value_gate.require(
            GateRequest::new(
                GateOperation::AuthChange,
                &manifest,
                &requester,
                &mut source,
            )
            .reason(&reason),
        );
        if let Err(error) = approved {
            self.append_audit("auth_config_denied", "<config>", false);
            return Ok(ToolCallResult::error(format!(
                "auth change requires approval for this vault ({}); run 'symvault auth set' in a local terminal",
                error.reason()
            )));
        }

        // Go checks availability and the session, saves the Touch ID item and
        // only then challenges, so a rejected challenge leaves an unverified
        // item behind. The Rust port keeps Go's error order but saves after
        // a successful challenge (deliberately stricter: no keychain write
        // without user verification).
        let mut touch_id_passphrase = None;
        if method == "touchid" {
            if !self.auth_backend.biometric_available() {
                return Ok(ToolCallResult::error(
                    "Touch ID is not available in this Symaira Vault build or on this Mac",
                ));
            }
            let Some(passphrase) = self
                .auth_backend
                .load_session_passphrase(&self.vault_dir)
                .filter(|passphrase| !passphrase.is_empty())
            else {
                return Ok(ToolCallResult::error(
                    "Touch ID setup requires an active Symaira Vault session; run symvault unlock first",
                ));
            };
            touch_id_passphrase = Some(passphrase);
        }

        if self.challenger.available() {
            let reason = format!("Change Symaira Vault auth method to {method}");
            if let Err(error) = self
                .challenger
                .challenge(&OperationType::AUTH_METHOD_SET, &reason)
            {
                self.append_audit("auth_method_biometric_failed", "<config>", false);
                return Ok(ToolCallResult::error(format!(
                    "biometric verification required: {error}"
                )));
            }
        }

        // The documented compare-and-set (design §5.6, `auth_change` row): the
        // approval re-hashed the config after the prompt, but the availability
        // lookup and the biometric challenge above widened the window. Re-hash
        // here — before the Keychain write and before the config write — so a
        // concurrent `config.yaml` edit is `config_changed` instead of being
        // silently overwritten, and nothing is mutated on a stale approval
        // (review S16-I1, review-s4-int M5).
        let mut commit_source = ConfigFileSource {
            path: config_path.clone(),
        };
        if let Err(error) = symvault_core::gate::commit_check(&manifest, &mut commit_source) {
            self.append_audit("auth_config_changed", "<config>", false);
            return Ok(ToolCallResult::error(format!(
                "config.yaml changed while the auth change was pending ({}); nothing was written",
                error.reason()
            )));
        }

        if let Some(passphrase) = touch_id_passphrase {
            self.auth_backend
                .save_biometric_passphrase(Path::new(&self.vault_dir), &passphrase)
                .map_err(|error| format!("save Touch ID unlock item: {error}"))?;
        }

        if method != "touchid" {
            self.auth_backend
                .clear_biometric_passphrase(Path::new(&self.vault_dir))
                .map_err(|error| format!("clear Touch ID unlock item: {error}"))?;
        }

        let mut config = symvault_core::config::Config::load(&config_path)
            .map_err(|error| format!("load config: {error}"))?;
        if let Err(error) = config.set_auth_method(method) {
            return Ok(ToolCallResult::error(error.to_string()));
        }
        config
            .save_to(&config_path)
            .map_err(|error| format!("save config: {error}"))?;
        if let Ok(mut current) = self.auth_method_override.lock() {
            *current = Some(method.to_owned());
        }
        self.append_audit("auth_config", "<config>", true);
        Ok(ToolCallResult::text(format!("Auth method set to {method}")))
    }

    /// `get_auth_status` after an in-session `set_auth_method`: Go reads the
    /// (mutated) in-memory config, so the new method shows immediately.
    fn auth_status_after_change(&self) -> Option<Result<ToolCallResult, String>> {
        let method = self.auth_method_override.lock().ok()?.clone()?;
        #[derive(serde::Serialize)]
        struct Cache<'a> {
            backend: &'a str,
            persistent: bool,
            message: &'a str,
        }
        #[derive(serde::Serialize)]
        struct Status<'a> {
            cache: Cache<'a>,
            method: &'a str,
            #[serde(rename = "touchIDAvailable")]
            touch_id_available: bool,
        }
        let snapshot = &self.auth_status_snapshot;
        Some(
            serde_json::to_string(&Status {
                cache: Cache {
                    backend: &snapshot.cache_backend,
                    persistent: snapshot.cache_persistent,
                    message: &snapshot.cache_message,
                },
                method: &method,
                touch_id_available: snapshot.touch_id_available,
            })
            .map(ToolCallResult::text)
            .map_err(|error| error.to_string()),
        )
    }

    fn audit_self(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        // Go accepts a positive numeric limit, truncates fractions, caps at
        // 100, and falls back to 50 for missing/invalid/non-positive values.
        let limit = arguments
            .get("limit")
            .and_then(|value| match value {
                Value::Number(number) => number.as_f64(),
                Value::String(value) => value.parse::<f64>().ok(),
                _ => None,
            })
            .filter(|value| *value > 0.0)
            .map(|value| (value as usize).min(100))
            .unwrap_or(50);

        let Some(audit) = &self.audit else {
            return Ok(ToolCallResult::text("[]"));
        };
        let path = audit
            .lock()
            .map_err(|_| "audit logger lock poisoned".to_owned())?
            .path()
            .to_owned();
        let file = match symvault_sync::safeio::open_read(&path) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(ToolCallResult::text("[]")),
            Err(error) => {
                return Ok(ToolCallResult::error(format!(
                    "cannot read audit log: {error}"
                )));
            }
        };

        #[derive(serde::Serialize)]
        struct AuditEvent {
            #[serde(rename = "ts")]
            timestamp: String,
            tool: String,
            #[serde(skip_serializing_if = "String::is_empty")]
            path: String,
            status: String,
            #[serde(skip_serializing_if = "String::is_empty")]
            code: String,
        }

        let mut events = VecDeque::with_capacity(limit);
        let mut saw_event = false;
        let mut reader = BufReader::new(file);
        let mut raw_line = Vec::with_capacity(GO_SCANNER_MAX_TOKEN_SIZE);
        loop {
            raw_line.clear();
            let has_line = match read_scan_line(&mut reader, &mut raw_line) {
                Ok(bytes_read) => bytes_read,
                Err(error) => {
                    return Ok(ToolCallResult::error(format!(
                        "error reading audit log: {error}"
                    )));
                }
            };
            if !has_line {
                break;
            }
            if raw_line.last() == Some(&b'\n') {
                raw_line.pop();
            }
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            let line = go_json_text(&raw_line);
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<GoAuditEntry>(line) else {
                continue;
            };
            saw_event = true;
            let entry = entry.0;
            let event = AuditEvent {
                timestamp: entry.timestamp,
                tool: entry.action,
                path: entry.path,
                status: if entry.ok { "ok" } else { "error" }.into(),
                code: entry.reason,
            };
            if limit > 0 {
                if events.len() == limit {
                    events.pop_front();
                }
                events.push_back(event);
            }
        }
        if !saw_event {
            return Ok(ToolCallResult::text("null"));
        }
        symvault_gojson::to_string(&events)
            .map(ToolCallResult::text)
            .map_err(|error| error.to_string())
    }
}

// Reuse the complete audit schema: even fields omitted from the response must
// reject invalid types as Go does. Visit in wire order so duplicate/case-folded
// fields and null (which leaves the earlier value unchanged) match Go.
struct GoAuditEntry(symvault_store::audit::LogEntry);

impl<'de> serde::Deserialize<'de> for GoAuditEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = GoAuditEntry;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an audit entry object or null")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(GoAuditEntry(Default::default()))
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut entry = symvault_store::audit::LogEntry::default();
                while let Some(key) = map.next_key::<String>()? {
                    macro_rules! field {
                        ($name:ident) => {
                            if let Some(value) = map.next_value()? {
                                entry.$name = value;
                            }
                        };
                    }
                    let key: String = key
                        .chars()
                        .map(|ch| match ch {
                            'ſ' => 's',
                            'K' => 'k',
                            _ => ch.to_ascii_lowercase(),
                        })
                        .collect();
                    match key.as_str() {
                        "ts" => field!(timestamp),
                        "agent" => field!(agent),
                        "action" => field!(action),
                        "path" => field!(path),
                        "field" => field!(field),
                        "transport" => field!(transport),
                        "reason" => field!(reason),
                        "share_id" => field!(share_id),
                        "from_agent" => field!(from_agent),
                        "to_agent" => field!(to_agent),
                        "share_action" => field!(share_action),
                        "dur_ms" => field!(dur_ms),
                        "token_id" => field!(token_id),
                        "req_id" => field!(request_id),
                        "sess_id" => field!(session_id),
                        "kid" => field!(kid),
                        "hmac" => field!(hmac),
                        "argv_hash" => field!(argv_hash),
                        "ok" => field!(ok),
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(GoAuditEntry(entry))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Match encoding/json's replacement policy: each invalid UTF-8 byte becomes
/// U+FFFD, including each byte in a truncated multi-byte sequence.
fn go_json_text(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len());
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(text) => {
                output.push_str(text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                // Utf8Error guarantees the prefix before valid_up_to is UTF-8.
                output.push_str(
                    std::str::from_utf8(&remaining[..valid])
                        .expect("valid UTF-8 prefix before decoding error"),
                );
                output.push('\u{FFFD}');
                remaining = &remaining[valid + 1..];
            }
        }
    }
    output
}

const GO_SCANNER_MAX_TOKEN_SIZE: usize = 64 * 1024;

/// Read one ScanLines token without allowing a hostile audit file to grow the
/// buffer beyond Go's default Scanner limit. The returned bytes retain the
/// delimiter so the caller can apply ScanLines' CRLF trimming.
fn read_scan_line<R: BufRead>(reader: &mut R, line: &mut Vec<u8>) -> std::io::Result<bool> {
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if line.is_empty() {
                return Ok(false);
            }
            if line.len() >= GO_SCANNER_MAX_TOKEN_SIZE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bufio.Scanner: token too long",
                ));
            }
            return Ok(true);
        }
        let take = chunk
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(chunk.len(), |index| index + 1);
        if line.len() + take > GO_SCANNER_MAX_TOKEN_SIZE
            || (line.len() + take == GO_SCANNER_MAX_TOKEN_SIZE && chunk[take - 1] != b'\n')
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bufio.Scanner: token too long",
            ));
        }
        let has_newline = chunk[take - 1] == b'\n';
        line.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if has_newline {
            return Ok(true);
        }
    }
}

impl ToolCallRuntime for StoreReadOnlyRuntime {
    fn authorize(&self, name: &str, arguments: &Value) -> Result<(), ToolCallResult> {
        self.authorize_with_registry_drift(name, arguments, false)
    }

    fn registry_drift_agent(&self) -> String {
        self.agent_name.clone()
    }

    fn authorize_with_registry_drift(
        &self,
        name: &str,
        arguments: &Value,
        drift: bool,
    ) -> Result<(), ToolCallResult> {
        self.authorize_with_token_scope(name, arguments, false, drift)
    }

    /// Go `validateToolAccess` order: availability and tier, scoped-token tool
    /// scope, registry drift, entry policy; the handler's capability checks
    /// (command execution) follow, as they do inside Go's handlers.
    fn authorize_with_token_scope(
        &self,
        name: &str,
        arguments: &Value,
        token_denied: bool,
        drift: bool,
    ) -> Result<(), ToolCallResult> {
        let deny = |error: ToolCallResult| {
            let path = Self::audit_target(name, arguments);
            if !self.unavailable_tools.iter().any(|tool| tool == name) {
                self.append_audit("tool_denied", &path, false);
            }
            error
        };
        self.inner.authorize_access(name).map_err(deny)?;
        if token_denied {
            // Go: `s.logAudit(ctx, "tool_denied", name, false)`.
            return Err(deny(crate::call::token_scope_refusal(name)));
        }
        if drift {
            // Go: `s.logAudit(ctx, "tool_registry_drift", name, false)`, the
            // tool name (not the entry path) is the audit target.
            self.append_audit("tool_registry_drift", name, false);
            return Err(crate::call::registry_drift_refusal(&self.agent_name));
        }
        self.authorize_policy(name, arguments)?;
        self.inner.authorize_dispatch(name).map_err(deny)?;
        Ok(())
    }

    fn call(&self, name: &str, arguments: &Value) -> Result<ToolCallResult, String> {
        self.call_with_context(name, arguments, &crate::RequestContext::default())
    }

    /// Issue #1649: the identity a tool call uses lives for that call only. The
    /// scope guard drops it when the call returns, so a hardened main vault
    /// keeps none in memory between calls, and a session that ended answers
    /// `locked` as a tool result without a prompt.
    fn call_with_context(
        &self,
        name: &str,
        arguments: &Value,
        context: &crate::RequestContext,
    ) -> Result<ToolCallResult, String> {
        let store = self.inner.store();
        let _scope = store.identity_scope();
        match self.call_scoped(name, arguments, context) {
            Err(error) => {
                // Only a runtime that keeps no identity (hardened main vault)
                // turns an inactive session into a `locked` tool result. Every
                // other runtime keeps its errors and its exit classes. The
                // decision reads the failure this call recorded, never the
                // error text: a path or a stored message can spell anything.
                if store.keeps_no_identity()
                    && store
                        .identity_failure()
                        .is_some_and(|failure| failure.is_locked())
                {
                    return Ok(crate::identity::locked_tool_result());
                }
                Err(error)
            }
            other => other,
        }
    }
}

impl StoreReadOnlyRuntime {
    /// The MCP outer sequence (design §5.4): context and rate limit, then the
    /// approval of the gated tool, then the dispatch with the capability, then
    /// the canary observation from the approved snapshot only.
    fn call_scoped(
        &self,
        name: &str,
        arguments: &Value,
        context: &crate::RequestContext,
    ) -> Result<ToolCallResult, String> {
        let started = Instant::now();
        if let Err(error) = context.check() {
            // Go's handlers observe the cancelled context: a failed call.
            self.observe_anomaly(
                name,
                arguments,
                CanaryObservation::Unknown,
                started,
                &Err(error.clone()),
            );
            return Err(error);
        }
        // Go registers rate limiting as a pre-call hook. It runs only after
        // tool availability, argument decoding, and authorization have
        // succeeded, and hook failures are returned as handler errors so the
        // protocol emits JSON-RPC -32603. Keep the check here rather than in
        // authorize: callers may inspect authorization without dispatching a
        // call, and denied/unknown tools must not consume the window.
        if let Some(limit) = self.rate_limit_denied() {
            return Err(format!(
                "rate limit exceeded: max {limit} requests per minute"
            ));
        }
        // (3)–(5) of the outer sequence. A refusal is a tool result and stops
        // here: no handler ran, so no value was read and no canary could be
        // observed (`canary: unknown`).
        let approval = match self.plan_adapter_call(name, arguments) {
            Err(PlanStop::Tool(result) | PlanStop::SearchDiscovery(result)) => {
                self.observe_anomaly(
                    name,
                    arguments,
                    CanaryObservation::Unknown,
                    started,
                    &Ok(result.clone()),
                );
                return Ok(result);
            }
            Err(PlanStop::Internal(message)) => {
                self.observe_anomaly(
                    name,
                    arguments,
                    CanaryObservation::Unknown,
                    started,
                    &Err(message.clone()),
                );
                return Err(message);
            }
            Ok(planned) => planned,
        };
        let (approval, send) = match approval {
            Some(planned) => (Some(planned.approval), planned.send),
            None => (None, None),
        };
        let release = approval
            .as_ref()
            .map_or(ValueRelease::Missing, ValueRelease::Approved);
        let result = self.dispatch_tool(name, arguments, context, release, send.as_ref());
        // (7) The canary is classified after the approval, from the entry the
        // approved call bound, and never by an early decrypt (design §5.4).
        let canary = self.canary_after_approval(arguments, approval.as_ref(), &result);
        self.observe_anomaly(name, arguments, canary, started, &result);
        result
    }
}

impl StoreReadOnlyRuntime {
    /// The handler dispatch and the per-tool audit rows of `call_with_context`,
    /// i.e. everything Go's `executeTool` runs between the pre-call hooks and
    /// `detectAnomalyAsync`.
    fn dispatch_tool(
        &self,
        name: &str,
        arguments: &Value,
        context: &crate::RequestContext,
        release: ValueRelease<'_>,
        send: Option<&PerplexitySend>,
    ) -> Result<ToolCallResult, String> {
        let mut approval_failed = false;
        let result = if matches!(name, "set_entry_field" | "delete_entry" | "symaira_delete")
            && !self.approval_queue_attached
        {
            let mut approve = |tool: &str, path: &str, field: Option<&str>, mode: &str| {
                let result = self.approve_write(tool, path, field, mode);
                approval_failed = result.is_err();
                result
            };
            self.inner
                .call_with_write_approval(name, arguments, &mut approve)
        } else if matches!(name, "secure_input" | "request_credential") {
            self.secure_input_tool(name, arguments)
        } else if name == "symaira_audit_self" {
            self.audit_self(arguments)
        } else if name == "set_auth_method" {
            self.set_auth_method(arguments)
        } else if name == "get_auth_status"
            && let Some(status) = self.auth_status_after_change()
        {
            status
        } else if name == "list_shares" {
            self.list_shares(arguments)
        } else if name == "request_share" {
            self.request_share(arguments)
        } else if name == "approve_share" {
            self.approve_share(arguments, release)
        } else if name == "revoke_share" {
            self.revoke_share(arguments)
        } else if name == "secret_unseal" {
            self.secret_unseal(arguments, release)
        } else if name == "execute_with_secret" {
            self.execute_with_secret(arguments, release)
        } else if name == "execute_api_request" {
            self.execute_api_request(arguments, context, release)
        } else if name == "prepare_payment" {
            self.prepare_payment(arguments, context, release)
        } else if name == "perplexity_search" {
            self.perplexity_search(arguments, context, release, send)
        } else if name == "perplexity_ask" {
            self.perplexity_ask(arguments, context, release, send)
        } else if name == "copy_to_clipboard" {
            self.copy_to_clipboard(arguments, release)
        } else if name == "autotype" {
            self.autotype(arguments, release)
        } else if name == "generate_totp" {
            self.generate_totp(arguments, release)
        } else if name == "run_command" {
            self.run_command(arguments, release)
        } else if name == "get_entry_value" {
            self.inner.get_entry_value(arguments, release)
        } else if name == "fetch" {
            self.inner.fetch_openai(arguments, release)
        } else if name == "find_entries" {
            self.inner.find_entries(arguments, release)
        } else if name == "search" {
            self.inner.search_openai(arguments, release)
        } else {
            // The ungated tools the inner runtime dispatches on its own.
            self.inner.call_with_context(name, arguments, context)
        };
        match name {
            "symaira_audit_self" => {}
            "generate_template" => {
                if let Some(kind) = arguments
                    .get("template_type")
                    .and_then(Value::as_str)
                    .filter(|kind| !kind.is_empty())
                {
                    let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                    self.append_audit(
                        if ok {
                            "template_generated"
                        } else {
                            "template_failed"
                        },
                        kind,
                        ok,
                    );
                }
            }
            "sanitize_output" => {
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit(
                    "sanitize_output",
                    if ok { "<scan>" } else { "<invalid>" },
                    ok,
                );
            }
            "generate_password" => {
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("generate", "password", ok);
            }
            "generate_totp" => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                if let Some((action, ok)) = generate_totp_audit(result.as_ref()) {
                    self.append_audit(&action, path, ok);
                }
            }
            "set_entry_field" if !approval_failed => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("set", path, ok);
            }
            "delete_entry" if !approval_failed => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("delete", path, ok);
            }
            "list_entries" => {
                let prefix = arguments
                    .get("prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("list", prefix, ok);
            }
            "find_entries" => {
                let path = arguments
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("find", path, ok);
            }
            "get_entry" => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("get", path, ok);
            }
            "get_entry_value" => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("get_value", path, ok);
            }
            "get_entry_metadata" => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("get_metadata", path, ok);
            }
            "search" => {
                let query = arguments
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("search_openai", query, ok);
            }
            "fetch" => {
                let id = arguments
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("<invalid>");
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("fetch_openai", id, ok);
            }
            "list_shares" => {
                let ok = result.as_ref().is_ok_and(|value| !value.is_error);
                self.append_audit("share_list", "", ok);
            }
            "run_command" => {}
            _ => {}
        }
        result
    }

    /// Go `req.RequireString("path")`: the entry path of the call, or empty.
    fn call_path(arguments: &Value) -> &str {
        arguments
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// Go `detectAnomalyAsync` (`server_dispatch.go`), run synchronously after
    /// the handler so the audit rows and the cache invalidation are ordered
    /// before the response. Only the first alert of a call is audited and
    /// invalidates the cache; every alert is logged by the monitor.
    /// Desktop notifications are not ported (ADR 0034 item 28).
    fn observe_anomaly(
        &self,
        name: &str,
        arguments: &Value,
        canary: CanaryObservation,
        started: Instant,
        result: &Result<ToolCallResult, String>,
    ) {
        if self.agent_name.is_empty() {
            return;
        }
        let (ok, field_length) = match result {
            Err(_) => (false, 0),
            Ok(value) => (
                true,
                if !value.is_error && matches!(name, "get_entry" | "get_entry_value") {
                    value.text.len()
                } else {
                    0
                },
            ),
        };
        let path = Self::call_path(arguments);
        let event = ToolCallEvent {
            timestamp: self.anomaly.now(),
            agent: self.agent_name.clone(),
            tool: name.to_owned(),
            path: path.to_owned(),
            duration: started.elapsed(),
            ok,
            is_canary: canary.is_canary() && !path.is_empty(),
            request_id: crate::audit_identity::current().request_id,
            field_length,
        };
        let alerts = self.anomaly.check(event);
        if let Some(alert) = alerts.first() {
            // Durable effects first: the log sink may block or fail, and it
            // must not be able to delay or suppress the audit row or the
            // approval-cache invalidation.
            self.record_anomaly(alert);
        }
        // Go order: every detector-hook line, then the dispatch line.
        self.anomaly.log_alerts(&alerts);
        if let Some(alert) = alerts.first() {
            self.anomaly.warn_dispatched(alert);
        }
    }

    fn record_anomaly(&self, alert: &AnomalyAlert) {
        {
            // Go logs with `context.Background()`: the row carries the session
            // id only, never the request or token id of the triggering call.
            let _scope = crate::audit_identity::CallAuditScope::enter(
                crate::audit_identity::CallAuditIdentity::default(),
            );
            self.append_audit(
                &format!("anomaly_{}", alert.alert_type.as_str()),
                &alert.path,
                false,
            );
        }
        self.invalidate_approval_cache();
    }

    /// Go `invalidateApprovalCache`: forget every remembered approval so the
    /// next call is approved again. A poisoned lock is cleared too (fail
    /// closed).
    fn invalidate_approval_cache(&self) {
        match self.approval_cache.lock() {
            Ok(mut cache) => cache.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }
}

/// `prepare_payment` and the Perplexity tools, ported from
/// `tools_prepare_payment.go` and `tools_perplexity.go`.
impl StoreReadOnlyRuntime {
    /// `requireApproval` for `Intent{Action: "prepare_payment"}`. Critical
    /// risk is never remembered, so no approval cache is consulted or filled.
    /// The error text is what Go wraps as `payment denied: <err>`.
    fn require_payment_approval(
        &self,
        path: &str,
        summary: &str,
        context: &crate::RequestContext,
    ) -> Result<(), String> {
        // `requireApproval` returns `ctx.Err()` first: a cancelled or expired
        // call never reaches the prompt or the autotype.
        if let Some(error) = context.go_err() {
            return Err(error.into());
        }
        let mode = if self.approval_mode.is_empty() {
            if self.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.approval_mode.as_str()
        };
        match mode {
            "none" | "auto" => return Ok(()),
            "deny" => {
                self.append_audit("approval.prepare_payment.denied", path, false);
                return Err("prepare_payment denied: approval mode is 'deny'".into());
            }
            "prompt" => {}
            // Go lets an unknown mode through; RuntimeConfig is public and
            // unvalidated here, and this tool moves money, so fail closed.
            _ => {
                self.append_audit("approval.prepare_payment.denied", path, false);
                return Err(format!(
                    "prepare_payment denied: unknown approval mode {mode:?}"
                ));
            }
        }
        if !self.approval.is_tty_present() {
            self.append_audit("approval.prepare_payment.denied", path, false);
            return Err(
                "prepare_payment requires approval but no TTY or GUI dialog available".into(),
            );
        }
        self.append_audit("approval.prepare_payment.requested", path, true);
        let working_dir = std::env::current_dir()
            .ok()
            .map(|dir| dir.to_string_lossy().into_owned())
            .unwrap_or_default();
        let approval = self.approval.request(&ApprovalRequest {
            operation: "prepare_payment".into(),
            // Agent-supplied merchant/description text is terminal text,
            // never escape sequences.
            details: sanitize_approval_summary(summary),
            timeout: if self.approval_timeout.is_zero() {
                Duration::from_secs(30)
            } else {
                self.approval_timeout
            },
            agent_name: self.agent_name.clone(),
            working_dir,
            risk_level: RiskLevel::Critical,
            secrets_accessed: self
                .approval_key_counter
                .load(std::sync::atomic::Ordering::Acquire),
            can_remember: false,
            ..ApprovalRequest::default()
        });
        if let Some(error) = &approval.error {
            return Err(format!("prepare_payment approval failed: {error}"));
        }
        if !approval.approved {
            self.append_audit("approval.prepare_payment.denied", path, false);
            return Err("prepare_payment denied: user did not approve".into());
        }
        self.approval_key_counter
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.append_audit("approval.prepare_payment.granted", path, true);
        Ok(())
    }

    fn prepare_payment(
        &self,
        arguments: &Value,
        _context: &crate::RequestContext,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        use crate::call::required_string;
        let path = match required_string(arguments, "entry_path") {
            Ok(path) => path,
            Err(result) => {
                self.append_audit("payment.requested", "<invalid>", false);
                return Ok(result);
            }
        };
        let required = |name: &str| match required_string(arguments, name) {
            Ok(value) => Ok(value),
            Err(result) => {
                self.append_audit("payment.requested", path, false);
                Err(result)
            }
        };
        let merchant = match required("merchant") {
            Ok(value) => value,
            Err(result) => return Ok(result),
        };
        let amount = match required("amount") {
            Ok(value) => value,
            Err(result) => return Ok(result),
        };
        let currency = match required("currency") {
            Ok(value) => value,
            Err(result) => return Ok(result),
        };
        let description = arguments
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");

        if !self.inner.scope_allows(path) {
            self.append_audit("payment.denied", path, false);
            return Err(format!(
                "access denied: path {} outside allowed scope",
                symvault_core::go_quote(path)
            ));
        }

        if let Err(error) = crate::payment::validate_entry_path(path) {
            self.append_audit("payment.requested", path, false);
            return Err(error);
        }
        // Existence is a metadata read (§5.10: value-free), so the Go-recorded
        // `Entry "" not found` answer needs no approval; the plan defers a
        // missing entry here instead of prompting for one.
        if !matches!(self.inner.store().metadata(path), Ok(Some(_))) {
            self.append_audit("payment.requested", path, false);
            return Ok(ToolCallResult::error("Entry \"\" not found"));
        }
        // The payment policy precedes any approval — the fixture's own
        // `policy_denial_precedes_approval` row — and it is pure, so it runs
        // before the capability too.
        let request = crate::payment::PaymentRequest {
            entry_path: path,
            merchant,
            amount,
            currency,
        };
        if let Some(enforcer) = &self.payment
            && let Err(error) = enforcer.check(&request)
        {
            self.append_audit("payment.policy_denied", path, false);
            return Ok(ToolCallResult::error(error));
        }
        let call = match release.require("prepare_payment") {
            Ok(call) => call,
            Err(result) => return Ok(result),
        };
        let entry = match self.inner.store().release(call, path) {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                self.append_audit("payment.requested", path, false);
                return Ok(ToolCallResult::error("Entry \"\" not found"));
            }
            Err(error) => {
                self.append_audit("payment.requested", path, false);
                return Err(error);
            }
        };
        if entry.secret_type != "payment" {
            self.append_audit("payment.denied", path, false);
            return Ok(ToolCallResult::error(format!(
                "entry {path} is not a payment entry (type: {})",
                entry.secret_type
            )));
        }

        let mut summary = format!("Allow payment of {currency} {amount} to {merchant}?");
        if !description.is_empty() {
            summary.push_str(&format!("\nDescription: {description}"));
        }

        // The gate asked once before dispatch; without a human method the
        // pre-gate refusal of this tool stays in force (design §5.4).
        if !release.is_human_approved()
            && let Err(error) = self.require_payment_approval(path, &summary, _context)
        {
            self.append_audit("payment.denied", path, false);
            return Err(format!("payment denied: {error}"));
        }
        self.append_audit("payment.approved", path, true);

        if let Some(enforcer) = &self.payment
            && let Err(error) = enforcer.record_approved(&request)
        {
            eprintln!("WARN failed to record payment total err={error:?}");
        }

        let bank_account = entry
            .fields
            .get("subtype")
            .is_some_and(|subtype| subtype.as_str() == Some("bank_account"));
        let fields: &[&str] = if bank_account {
            &["iban"]
        } else {
            &["card_number", "expiry_month", "expiry_year", "cvc"]
        };
        for field in fields {
            let Some(value) = entry.fields.get(*field) else {
                self.append_audit("payment.denied", path, false);
                return Ok(ToolCallResult::error(format!(
                    "payment field {} not found in entry {path}",
                    symvault_core::go_quote(field)
                )));
            };
            let Some(text) = value.as_str() else {
                self.append_audit("payment.denied", path, false);
                return Ok(ToolCallResult::error(format!(
                    "payment field {} is not a string",
                    symvault_core::go_quote(field)
                )));
            };
            let typed = match &self.autotype {
                Some(autotype) => autotype.type_text(text).map_err(|error| error.to_string()),
                None => Err("autotype not available on this platform".to_owned()),
            };
            if let Err(error) = typed {
                self.append_audit("payment.denied", path, false);
                return Ok(ToolCallResult::error(format!(
                    "autotype failed on field {}: {error}",
                    symvault_core::go_quote(field)
                )));
            }
        }

        self.append_audit("payment.typed", path, true);
        Ok(ToolCallResult::text("{\"success\": true}"))
    }

    /// The Perplexity transport for these exact config bytes: the file's values
    /// win, and the injected seam fills only what the file leaves empty — a
    /// test's loopback target and its private-target allowance, never a
    /// credential.
    fn perplexity_config_from(&self, bytes: &[u8]) -> crate::perplexity::PerplexityRuntimeConfig {
        let mut effective =
            crate::perplexity::load_perplexity_config_bytes(bytes).unwrap_or_default();
        if let Some(seam) = self.perplexity.as_ref() {
            if effective.base_url.is_empty() {
                effective.base_url.clone_from(&seam.base_url);
            }
            if effective.rate_limit_per_min <= 0 {
                effective.rate_limit_per_min = seam.rate_limit_per_min;
            }
            effective.allow_private = seam.allow_private;
        }
        effective
    }

    /// The one `config.yaml` snapshot one send is built from (review S7-fix
    /// High): the credential and the transport come from a single byte vector,
    /// so a request can never take its key from one version of the file and its
    /// host from another.
    fn perplexity_send_from(&self, bytes: &[u8]) -> PerplexitySend {
        PerplexitySend {
            api_key: crate::perplexity::api_key_from_config_bytes(bytes),
            transport: self.perplexity_config_from(bytes),
            refusal: crate::perplexity::config_classification(bytes).err(),
        }
    }

    /// The snapshot one planned call may send with (review S7-fix High).
    ///
    /// The gate re-hashes the config subject before it returns the capability;
    /// this re-reads the file once *after* that authorization and refuses it
    /// unless it still hashes to the approved subject, so an edit that lands in
    /// the window between the gate's check and the send is `config_changed`
    /// instead of a silently redirected credential. The bytes read here are
    /// then the only source of the credential and the host — including a
    /// `symvault://` reference, which is resolved from these same bytes.
    ///
    /// When the manifest bound no config subject (the file was empty when the
    /// manifest was built) there is no approved digest to compare against and
    /// none may be consulted: the send uses the plan's own — empty — bytes, so
    /// a config written after the grant cannot choose the host either.
    fn verified_perplexity_send(
        &self,
        manifest: &Manifest,
        plan_bytes: &[u8],
    ) -> Result<PerplexitySend, symvault_core::gate::GateError> {
        if !manifest
            .subjects()
            .iter()
            .any(|subject| subject.label() == symvault_core::gate::CONFIG_SUBJECT)
        {
            return Ok(self.perplexity_send_from(plan_bytes));
        }
        let mut source = AdapterGateSource {
            inner: &self.inner,
            config: &self.share_root,
            paths: Vec::new(),
            config_bytes: None,
        };
        manifest.verify_subjects(&mut source)?;
        // A verified manifest has read the subject; a missing capture would mean
        // the source ignored it, which must never reach a send.
        let bytes = source
            .config_bytes
            .ok_or(symvault_core::gate::GateError::ConfigChanged)?;
        Ok(self.perplexity_send_from(&bytes))
    }

    /// `resolvePerplexityAPIKey`: the credential of the verified snapshot — the
    /// `mcp.perplexity.api_key` of the approved `config.yaml` bytes first, then
    /// the `perplexity` entry released from the approved version (design §5.6,
    /// review S7-int4 I2, review S7-fix High).
    ///
    /// A config value that is a `symvault://` reference (S18, design §5.9.2)
    /// names an entry the plan bound as a subject, so the value is released
    /// under the same approval. The reference itself is taken from the verified
    /// bytes this send was built from, never from a startup snapshot (review
    /// S7-fix High × S18): the approved config digest covers the reference, so
    /// a swap that lands after the grant is `config_changed` before this
    /// resolver runs, and a reference the plan could not bind stays
    /// `config_reference_unresolved` instead of falling back to another key.
    fn resolve_perplexity_api_key(
        &self,
        call: &ApprovedCall,
        send: &PerplexitySend,
    ) -> Result<PerplexityCredential, String> {
        if let Some(key) = send.api_key.clone() {
            if !symvault_core::config_secrets::is_reference(&key) {
                return Ok(PerplexityCredential::Config(key));
            }
            let reference =
                symvault_core::config_secrets::ConfigSecretRef::parse(&key).map_err(|error| {
                    format!(
                        "{}: mcp.perplexity.api_key: {error}",
                        symvault_core::config_secrets::REFERENCE_UNRESOLVED
                    )
                })?;
            let entry = self
                .inner
                .store()
                .release(call, &reference.path)
                .map_err(|error| {
                    format!(
                        "{}: {}: {error}",
                        symvault_core::config_secrets::REFERENCE_UNRESOLVED,
                        reference.path
                    )
                })?
                .ok_or_else(|| {
                    format!(
                        "{}: {}",
                        symvault_core::config_secrets::REFERENCE_UNRESOLVED,
                        reference.path
                    )
                })?;
            return match entry.fields.get(&reference.field) {
                Some(Value::String(value)) if !value.is_empty() => {
                    Ok(PerplexityCredential::Reference(value.clone()))
                }
                _ => Err(format!(
                    "{}: {} has no field {}",
                    symvault_core::config_secrets::REFERENCE_UNRESOLVED,
                    reference.path,
                    reference.field
                )),
            };
        }
        let missing = || {
            format!(
                "perplexity API key not found: try adding a vault entry {} with a credential field, or set mcp.perplexity.api_key in config",
                symvault_core::go_quote(crate::perplexity::API_KEY_ENTRY)
            )
        };
        let Ok(Some(entry)) = self
            .inner
            .store()
            .release(call, crate::perplexity::API_KEY_ENTRY)
        else {
            return Err(missing());
        };
        for key in ["credential", "token", "password", "api_key"] {
            if let Some(Value::String(value)) = entry.fields.get(key)
                && !value.is_empty()
            {
                return Ok(PerplexityCredential::Entry(value.clone()));
            }
        }
        Err(format!(
            "perplexity vault entry {} exists but no credential field found (expected: credential, token, password, or api_key)",
            symvault_core::go_quote(crate::perplexity::API_KEY_ENTRY)
        ))
    }

    fn perplexity_chat(
        &self,
        api_key: &str,
        messages: &[(&str, &str)],
        context: &crate::RequestContext,
        transport: &crate::perplexity::PerplexityRuntimeConfig,
    ) -> Result<crate::perplexity::ChatResponse, String> {
        let base_url = if transport.base_url.is_empty() {
            crate::perplexity::DEFAULT_BASE_URL
        } else {
            transport.base_url.as_str()
        };
        let rate_limit = if transport.rate_limit_per_min > 0 {
            transport.rate_limit_per_min
        } else {
            crate::perplexity::DEFAULT_RATE_LIMIT
        };
        crate::perplexity::call_chat(
            api_key,
            base_url,
            messages,
            transport.allow_private,
            rate_limit,
            &self.api_transport_options,
            context,
        )
    }

    fn perplexity_search(
        &self,
        arguments: &Value,
        context: &crate::RequestContext,
        release: ValueRelease<'_>,
        send: Option<&PerplexitySend>,
    ) -> Result<ToolCallResult, String> {
        // Design §5.4 / review S7-int4 M1: a malformed call answers with Go's
        // text and audit row before the capability, so it never prompts.
        let query = match crate::call::required_string(arguments, "query") {
            Ok(query) => query,
            Err(result) => {
                self.append_audit("perplexity_search", "<invalid>", false);
                return Ok(result);
            }
        };
        let call = match release.require("perplexity_search") {
            Ok(call) => call,
            Err(result) => return Ok(result),
        };
        context.check()?;
        // The verified snapshot the plan carried. A planned call always has
        // one; without a plan there is no capability either, so this cannot be
        // reached — and it must never fall back to an unverified live read
        // (review S7-fix High).
        let Some(send) = send else {
            return Ok(ToolCallResult::error(
                "perplexity_search has no verified config snapshot: value access on this vault \
                 needs an approval (design §5.4)",
            ));
        };
        // The snapshot must be one the shared allow-list understands (review
        // S18-F12): a key or host read from a document no classifier agrees on
        // is refused before any credential is resolved and before any request.
        if let Some(refusal) = &send.refusal {
            self.append_audit("perplexity_search", "<config-unclassifiable>", false);
            return Ok(ToolCallResult::error(refusal.clone()));
        }
        let api_key = match self.resolve_perplexity_api_key(call, send) {
            Ok(credential) => {
                if matches!(&credential, PerplexityCredential::Config(_)) {
                    // A config-backed key is released by this send, not by an
                    // entry read: record the fail-closed `released` row before
                    // the credential leaves (design §6.5, review S7-int4 I2).
                    if let Err(error) = self.inner.store().record_release(call) {
                        self.append_audit("perplexity_search", "<audit-unavailable>", false);
                        return Ok(ToolCallResult::error(error));
                    }
                }
                credential
            }
            Err(error) => {
                self.append_audit("perplexity_search", "<api-key-error>", false);
                return Ok(ToolCallResult::error(error));
            }
        };
        let messages = [
            ("system", crate::perplexity::SEARCH_SYSTEM_PROMPT),
            ("user", query),
        ];
        let response =
            match self.perplexity_chat(api_key.key(), &messages, context, &send.transport) {
                Ok(response) => response,
                Err(error) => {
                    self.append_audit(
                        "perplexity_search",
                        &format!("query={}, error={error}", symvault_core::go_quote(query)),
                        false,
                    );
                    return Ok(ToolCallResult::error(format!(
                        "Perplexity search failed: {error}"
                    )));
                }
            };
        let Some(answer) = response.first_answer.as_deref() else {
            self.append_audit(
                "perplexity_search",
                &format!(
                    "query={}, error=empty-response",
                    symvault_core::go_quote(query)
                ),
                false,
            );
            return Ok(ToolCallResult::error(
                "Perplexity returned an empty response",
            ));
        };
        self.append_audit(
            "perplexity_search",
            &format!(
                "query={}, model={}, citations={}",
                symvault_core::go_quote(query),
                response.model,
                response.citations.len()
            ),
            true,
        );
        symvault_gojson::to_string(&crate::perplexity::SearchResult {
            query,
            answer,
            model: &response.model,
            citations: &response.citations,
        })
        .map(ToolCallResult::text)
        .map_err(|error| error.to_string())
    }

    fn perplexity_ask(
        &self,
        arguments: &Value,
        context: &crate::RequestContext,
        release: ValueRelease<'_>,
        send: Option<&PerplexitySend>,
    ) -> Result<ToolCallResult, String> {
        // Design §5.4 / review S7-int4 M1: a malformed call answers with Go's
        // text and audit row before the capability, so it never prompts.
        let question = match crate::call::required_string(arguments, "question") {
            Ok(question) => question,
            Err(result) => {
                self.append_audit("perplexity_ask", "<invalid>", false);
                return Ok(result);
            }
        };
        let call = match release.require("perplexity_ask") {
            Ok(call) => call,
            Err(result) => return Ok(result),
        };
        context.check()?;
        // The verified snapshot the plan carried. A planned call always has
        // one; without a plan there is no capability either, so this cannot be
        // reached — and it must never fall back to an unverified live read
        // (review S7-fix High).
        let Some(send) = send else {
            return Ok(ToolCallResult::error(
                "perplexity_ask has no verified config snapshot: value access on this vault needs \
                 an approval (design §5.4)",
            ));
        };
        // The snapshot must be one the shared allow-list understands (review
        // S18-F12): a key or host read from a document no classifier agrees on
        // is refused before any credential is resolved and before any request.
        if let Some(refusal) = &send.refusal {
            self.append_audit("perplexity_ask", "<config-unclassifiable>", false);
            return Ok(ToolCallResult::error(refusal.clone()));
        }
        let api_key = match self.resolve_perplexity_api_key(call, send) {
            Ok(credential) => {
                if matches!(&credential, PerplexityCredential::Config(_)) {
                    // A config-backed key is released by this send, not by an
                    // entry read: record the fail-closed `released` row before
                    // the credential leaves (design §6.5, review S7-int4 I2).
                    if let Err(error) = self.inner.store().record_release(call) {
                        self.append_audit("perplexity_ask", "<audit-unavailable>", false);
                        return Ok(ToolCallResult::error(error));
                    }
                }
                credential
            }
            Err(error) => {
                self.append_audit("perplexity_ask", "<api-key-error>", false);
                return Ok(ToolCallResult::error(error));
            }
        };
        let context_entries = arguments
            .get("context")
            .and_then(Value::as_str)
            .unwrap_or("");
        let (system_prompt, context_parts, user_message) = if context_entries.is_empty() {
            (
                crate::perplexity::ASK_SYSTEM_PROMPT,
                Vec::new(),
                question.to_owned(),
            )
        } else {
            (
                crate::perplexity::ASK_CONTEXT_SYSTEM_PROMPT,
                context_entries
                    .split('\n')
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
                format!("Context from vault entries:\n{context_entries}\n\nQuestion: {question}"),
            )
        };
        let messages = [("system", system_prompt), ("user", user_message.as_str())];
        let response =
            match self.perplexity_chat(api_key.key(), &messages, context, &send.transport) {
                Ok(response) => response,
                Err(error) => {
                    self.append_audit(
                        "perplexity_ask",
                        &format!(
                            "question={}, error={error}",
                            symvault_core::go_quote(question)
                        ),
                        false,
                    );
                    return Ok(ToolCallResult::error(format!(
                        "Perplexity ask failed: {error}"
                    )));
                }
            };
        let Some(answer) = response.first_answer.as_deref() else {
            self.append_audit(
                "perplexity_ask",
                &format!(
                    "question={}, error=empty-response",
                    symvault_core::go_quote(question)
                ),
                false,
            );
            return Ok(ToolCallResult::error(
                "Perplexity returned an empty response",
            ));
        };
        self.append_audit(
            "perplexity_ask",
            &format!(
                "question={}, model={}, citations={}, context={}",
                symvault_core::go_quote(question),
                response.model,
                response.citations.len(),
                !context_entries.is_empty()
            ),
            true,
        );
        symvault_gojson::to_string(&crate::perplexity::AskResult {
            question,
            answer,
            model: &response.model,
            citations: &response.citations,
            context: &context_parts,
        })
        .map(ToolCallResult::text)
        .map_err(|error| error.to_string())
    }
}

impl StoreReadOnlyRuntime {
    fn copy_to_clipboard(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let preflight = match self.inner.clipboard_preflight(arguments) {
            Ok(preflight) => preflight,
            Err(SecureInputPreflightError::Tool(result)) => {
                self.append_audit("copy_to_clipboard", "<invalid>", false);
                return Ok(result);
            }
            Err(SecureInputPreflightError::Handler(error)) => {
                let path = arguments
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("<clipboard-denied>");
                self.append_audit("copy_to_clipboard", path, false);
                return Err(error);
            }
        };

        // With a human approval the gate is the whole decision; without one the
        // preflight approval/queue path of this tool stays in force (design
        // §5.4).
        if !release.is_human_approved() {
            if self.approval_queue_attached
                && write_approval_decision(self.effective_mode()) == WriteApprovalDecision::Prompt
            {
                self.append_audit(
                    "approval.copy_to_clipboard.requested",
                    &preflight.path,
                    true,
                );
                if let Err(error) = self.inner.request_approval_queue(
                    "copy_to_clipboard",
                    &preflight.path,
                    true,
                    "copy password to clipboard",
                ) {
                    if error.contains("denied") || error.contains("expired") {
                        self.append_audit(
                            "approval.copy_to_clipboard.denied",
                            &preflight.path,
                            false,
                        );
                    }
                    return Err(error);
                }
                self.approval_key_counter
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                self.append_audit("approval.copy_to_clipboard.granted", &preflight.path, true);
            } else {
                self.approve_write(
                    "copy_to_clipboard",
                    &preflight.path,
                    None,
                    self.effective_mode(),
                )?;
            }
        }

        let password = match self.inner.clipboard_password(&preflight.path, release) {
            Ok(password) => password,
            Err(error) => {
                self.append_audit("copy_to_clipboard", &preflight.path, false);
                return Err(error);
            }
        };
        if password.is_error {
            self.append_audit("copy_to_clipboard", &preflight.path, false);
            return Ok(password);
        }
        if let Err(error) = self.clipboard.set(password.text.as_bytes()) {
            self.append_audit("copy_to_clipboard", &preflight.path, false);
            return Ok(ToolCallResult::error(format!(
                "clipboard copy failed: {error}"
            )));
        }
        self.start_clipboard_auto_clear();
        self.append_audit("copy_to_clipboard", &preflight.path, true);
        Ok(ToolCallResult::text(r#"{"success": true}"#))
    }

    /// Go `handleAutotype`: type one string field through the application-owned
    /// backend. Every failure writes Go's `autotype` audit row; the typed text
    /// never becomes a protocol result.
    fn autotype(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let preflight = match self.inner.autotype_preflight(arguments) {
            Ok(preflight) => preflight,
            Err(SecureInputPreflightError::Tool(result)) => {
                self.append_audit("autotype", "<invalid>", false);
                return Ok(result);
            }
            Err(SecureInputPreflightError::Handler(error)) => {
                let path = if error == "autotype operations not permitted for this agent" {
                    "<autotype-denied>"
                } else {
                    arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("<invalid>")
                };
                self.append_audit("autotype", path, false);
                return Err(error);
            }
        };
        let value = match self
            .inner
            .autotype_value(&preflight.path, &preflight.field, release)
        {
            Ok(value) => value,
            Err(error) => {
                self.append_audit("autotype", &preflight.path, false);
                return Err(error);
            }
        };
        if value.is_error {
            self.append_audit("autotype", &preflight.path, false);
            return Ok(value);
        }
        let Some(autotype) = &self.autotype else {
            return Ok(ToolCallResult::error(
                "autotype not available on this platform",
            ));
        };
        if let Err(error) = autotype.type_text(&value.text) {
            self.append_audit("autotype", &preflight.path, false);
            return Ok(ToolCallResult::error(format!("autotype failed: {error}")));
        }
        self.append_audit("autotype", &preflight.path, true);
        Ok(ToolCallResult::text(r#"{"success": true}"#))
    }

    /// `generate_totp` with the same clipboard backend and auto-clear as
    /// `copy_to_clipboard` (Go `totpClipboard` uses `clipboard.DefaultClipboard()`
    /// and `startClipboardAutoClear`); approval is not prompted for here, Go
    /// refuses it, which `generate_totp_with` reproduces.
    fn generate_totp(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let copy = |code: &str| -> Result<i64, String> {
            self.clipboard
                .set(code.as_bytes())
                .map_err(|error| format!("clipboard copy failed: {error}"))?;
            self.start_clipboard_auto_clear();
            Ok(self.clipboard_auto_clear_seconds)
        };
        self.inner
            .generate_totp_with(arguments, Some(&copy), release)
    }

    fn start_clipboard_auto_clear(&self) {
        if self.clipboard_auto_clear_seconds <= 0 {
            return;
        }
        let (cancel, receiver) = mpsc::channel();
        if let Ok(mut active) = self.clipboard_clear_cancel.lock() {
            if let Some(previous) = active.replace(cancel.clone()) {
                let _ = previous.send(());
            }
        } else {
            return;
        }
        let clipboard = Arc::clone(&self.clipboard);
        let delay = Duration::from_secs(self.clipboard_auto_clear_seconds.unsigned_abs());
        let clear_claimed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // stdio `mcp` owns the router slot; every other embedding (HTTP `mcp`)
        // registers with the process list the HTTP shutdown clears.
        #[cfg(unix)]
        let signal_registration = approval_prompt::register_stdio_clipboard_auto_clear(
            cancel.clone(),
            Arc::clone(&clear_claimed),
        );
        #[cfg(unix)]
        let process_registration = signal_registration.is_none().then(|| {
            approval_prompt::register_process_clipboard_auto_clear(
                cancel.clone(),
                Arc::clone(&clear_claimed),
                Arc::clone(&clipboard),
            )
        });
        thread::spawn(move || {
            #[cfg(unix)]
            let _signal_registration = (signal_registration, process_registration);
            if matches!(
                receiver.recv_timeout(delay),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) && !clear_claimed.swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let _ = clipboard.clear();
            }
        });
    }

    fn secure_input_tool(&self, name: &str, arguments: &Value) -> Result<ToolCallResult, String> {
        let audit_path = arguments
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("<invalid>");
        let preflight = match self.inner.secure_input_preflight(arguments) {
            Ok(preflight) => preflight,
            Err(SecureInputPreflightError::Tool(result)) => {
                self.append_audit(name, audit_path, false);
                return Ok(result);
            }
            Err(SecureInputPreflightError::Handler(error)) => {
                self.append_audit(name, audit_path, false);
                return Err(error);
            }
        };

        if let Err(error) = self.approve_write(
            name,
            &preflight.path,
            Some(&preflight.field),
            &preflight.approval_mode,
        ) {
            return Ok(ToolCallResult::error(error));
        }
        if !self.secure_input.is_tty_present() {
            self.append_audit(name, &preflight.path, false);
            return Err("secure input unavailable on this host (no controlling TTY)".into());
        }

        let title = if name == "request_credential" {
            "Symaira Vault: Agent requesting credential"
        } else {
            "Symaira Vault: Secure Input"
        };
        let request = SecureInputRequest {
            title: title.into(),
            path: preflight.path.clone(),
            field: preflight.field.clone(),
            description: preflight.description,
            timeout: Duration::from_secs(60),
        };
        let value = match self.secure_input.prompt(&request) {
            Ok(value) => value.trim().to_owned(),
            Err(SecureInputError::Canceled) => {
                self.append_audit(name, &preflight.path, false);
                return Ok(ToolCallResult::error("secure input canceled by user"));
            }
            Err(SecureInputError::Timeout) => {
                self.append_audit(name, &preflight.path, false);
                return Ok(ToolCallResult::error("secure input timed out"));
            }
            Err(SecureInputError::Empty) => {
                self.append_audit(name, &preflight.path, false);
                return Ok(ToolCallResult::error(
                    "secure input canceled: empty value provided",
                ));
            }
            Err(SecureInputError::NoTty) => {
                self.append_audit(name, &preflight.path, false);
                return Err("secure input unavailable on this host (no controlling TTY)".into());
            }
            Err(error) => {
                self.append_audit(name, &preflight.path, false);
                return Err(format!("secure input failed: {error}"));
            }
        };
        if value.is_empty() {
            self.append_audit(name, &preflight.path, false);
            return Ok(ToolCallResult::error(
                "secure input canceled: empty value provided",
            ));
        }
        let result = self
            .inner
            .store_secure_input(&preflight.path, &preflight.field, &value);
        self.append_audit(name, &preflight.path, result.is_ok());
        result
    }
}

fn render_list_shares(
    share_store: &ShareStore,
    agent_name: &str,
    arguments: &Value,
) -> Result<ToolCallResult, String> {
    let filter = ShareFilter {
        status: arguments
            .get("status")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        from_agent: arguments
            .get("from_agent")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        to_agent: arguments
            .get("to_agent")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        secret_path: arguments
            .get("secret_path")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    };
    let grants = share_store.list_for_agent_filtered(agent_name, Some(&filter));
    symvault_gojson::to_string(&grants)
        .map(ToolCallResult::text)
        .map_err(|error| error.to_string())
}

fn store_error(error: StoreError) -> String {
    error.to_string()
}

/// Strip the ANSI/OSC and control bytes Go removes before rendering an
/// approval summary. User-controlled paths and field names are terminal text,
/// never escape sequences.
fn sanitize_approval_summary(input: &str) -> String {
    // Port Go's byte-oriented stripTerminalControl state machine. Iterating
    // UTF-8 bytes preserves its C1 behavior and its treatment of simple ESC,
    // OSC backslashes, and the TAB/LF/CR exceptions.
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut state = 0_u8;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match state {
            0 => match byte {
                0x1b if bytes.get(index + 1) == Some(&b'[') => {
                    state = 2;
                    index += 1;
                }
                0x1b if bytes.get(index + 1) == Some(&b']') => {
                    state = 3;
                    index += 1;
                }
                0x1b => {}
                byte if byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r') => {}
                0x7f => {}
                byte => output.push(byte),
            },
            2 => {
                if !(byte == b'[' || byte == b';' || byte.is_ascii_digit()) {
                    state = 0;
                }
            }
            3 => {
                if byte == 0x07 || byte == b'\\' {
                    state = 0;
                }
            }
            _ => unreachable!("approval-summary sanitizer state"),
        }
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

/// The value of the single field a bare entry reference names (#1619).
///
/// A reference without `.field` must never render the whole entry: the Go
/// `map[...]` text is not a usable variable value and mixes every field into
/// one. The shared [`crate::sole_entry_field`] rule picks the field, and a
/// multi-field entry is refused with its field names only.
#[allow(
    clippy::disallowed_methods,
    reason = "materialize the one field of an already-released entry"
)]
fn sole_field_value(
    reference: &str,
    path: &str,
    values: &symvault_store::EntryData,
) -> Result<String, String> {
    match crate::sole_entry_field(values.keys().cloned()) {
        Ok(field) => {
            let value = values
                .get(&field)
                .ok_or_else(|| format!("field not found in secret ref {path}.{field}"))?;
            Ok(format_go_secret_value(value.expose_secret()))
        }
        Err(fields) => Err(crate::sole_entry_field_error(reference, &fields)),
    }
}

fn format_go_secret_value(value: &Value) -> String {
    match value {
        Value::Null => "<nil>".into(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => value.clone(),
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(format_go_secret_value)
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Value::Object(values) => format!(
            "map[{}]",
            values
                .iter()
                .map(|(key, value)| format!("{key}:{}", format_go_secret_value(value)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    }
}

/// The connected handlers in this bounded runtime. The catalog remains owned by
/// the protocol layer; this list is the injected availability registry used
/// by authorization and whoami.
/// What the anomaly detector may claim about a call's canary classification
/// (design §5.4 step 7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CanaryObservation {
    /// Classified from the entry the approved call bound.
    Known(bool),
    /// No approval exists (refused or ungated): nothing was decrypted, so the
    /// answer is `unknown` rather than a claim of `false`.
    Unknown,
}

impl CanaryObservation {
    fn is_canary(self) -> bool {
        matches!(self, Self::Known(true))
    }
}

/// Where one Perplexity send's API key came from (design §6.5, review S7-int4
/// I2).
///
/// An entry-backed key is released through `Store::release`, which already
/// appends the fail-closed `released` row before it decrypts. A config-backed
/// key has no entry release to audit, so the send must record its own row
/// before the credential leaves the process.
enum PerplexityCredential {
    /// `mcp.perplexity.api_key` from the approved `config.yaml` bytes.
    Config(String),
    /// The `credential`/`token`/`password`/`api_key` field of the `perplexity`
    /// entry, released from the approved version.
    Entry(String),
    /// The field of the entry a `symvault://` reference in the approved
    /// `config.yaml` bytes names (S18, design §5.9.2), released from the
    /// approved version. Like [`Self::Entry`] the store already recorded its
    /// fail-closed `released` row for that path, so the send adds none.
    Reference(String),
}

impl PerplexityCredential {
    fn key(&self) -> &str {
        match self {
            Self::Config(key) | Self::Entry(key) | Self::Reference(key) => key,
        }
    }
}

/// The one `config.yaml` snapshot a Perplexity send is built from (review
/// S7-fix High).
///
/// The credential and the transport (host, rate limit, private-target
/// allowance) are derived from the same byte vector. That vector is the one the
/// gate's config subject was verified against after the grant, and the one the
/// plan re-reads and re-verifies before it hands the snapshot over — so a
/// config edit can be refused (`config_changed`) or be invisible to the request,
/// but it can never move an approved credential to an unapproved host or mix
/// two versions of the file into one request.
struct PerplexitySend {
    api_key: std::option::Option<String>,
    transport: crate::perplexity::PerplexityRuntimeConfig,
    /// Why this snapshot may not be used at all: its `config.yaml` bytes are
    /// outside the shared allow-list (review S18-F12). A send whose key or host
    /// came from a document no classifier agrees on is refused before any
    /// request, with a value-free reason.
    refusal: std::option::Option<String>,
}

/// One planned gated call: the capability plus the value snapshot the handler
/// must use instead of reading the live file again (review S7-fix High).
struct PlannedCall {
    approval: ApprovedCall,
    /// `Some` only for a Perplexity send, whose credential and host come from
    /// one verified `config.yaml` snapshot.
    send: Option<PerplexitySend>,
}

impl PlannedCall {
    fn plain(approval: ApprovedCall) -> Self {
        Self {
            approval,
            send: None,
        }
    }
}

impl StoreReadOnlyRuntime {
    /// The adapter's side of the single owner (design §5.4).
    ///
    /// The four value tools whose handlers live in the inner runtime reuse its
    /// plan, so preflight, manifest and prompt are the same code the inner
    /// owner runs. The tools only this adapter can dispatch — a child process,
    /// an HTTP request, a share store, a payment — get their manifest here.
    fn plan_adapter_call(
        &self,
        name: &str,
        arguments: &Value,
    ) -> Result<Option<PlannedCall>, crate::call::PlanStop> {
        if matches!(
            name,
            "get_entry_value" | "fetch" | "find_entries" | "search"
        ) {
            // The adapter owns the approval of the value reads (design §5.4,
            // T-M6): the inner runtime plans and prompts once, and the adapter
            // holds the capability — so the canary classification of step (7)
            // sees the call the person approved, and the value read is never
            // planned twice. A plan-phase refusal (arguments, scope,
            // quarantine, the profile's mode veto) defers to the dispatch,
            // where the handler repeats it with Go's text, response shape and
            // audit row; a gate refusal keeps `gate_refusal`'s protocol text
            // and is answered by the gate's own §6.5 rows.
            return match self.inner.plan_gated_call(name, arguments) {
                Ok(Some(approval)) => Ok(Some(PlannedCall::plain(approval))),
                Ok(None) => Ok(None),
                Err(PlanStop::Internal(_)) => Ok(None),
                Err(PlanStop::Tool(result))
                    if !result.text.contains(" refused: ")
                        && !result
                            .text
                            .contains(symvault_core::gate::APPROVAL_UNAVAILABLE_MARKER)
                        && !result.text.ends_with("denied: approval mode is 'deny'")
                        && !result
                            .text
                            .contains("requires approval but no TTY or GUI dialog available") =>
                {
                    Ok(None)
                }
                Err(stop) => Err(stop),
            };
        }
        if matches!(
            name,
            "copy_to_clipboard" | "autotype" | "generate_totp" | "secret_unseal"
        ) {
            return match self.inner.plan_gated_call(name, arguments) {
                Ok(Some(approval)) => Ok(Some(PlannedCall::plain(approval))),
                Ok(None) => Ok(None),
                Err(stop) => Err(stop),
            };
        }
        let Some(operation) = crate::value_gate::value_operation_for_call(name, arguments) else {
            return Ok(None);
        };
        // A `deny` profile is a zero-prompt veto (design §5.4 step 3): when
        // this gate would otherwise ask, defer to the handler, whose own mode
        // refusal answers with no prompt and no value. With the gate off the
        // handler reaches its refusal with the capability anyway, so the
        // Go-recorded texts and audit rows are unchanged.
        if self.value_gate.requires_approval() && self.effective_mode() == "deny" {
            return Ok(None);
        }
        let mut manifest = Manifest::new(operation);
        let mut path: Option<String> = None;
        // The scope a bulk operation enumerates (design §5.6): `approve_share`
        // grants one entry, so its post-grant check re-enumerates exactly that
        // entry.
        let mut scope_paths: Vec<String> = Vec::new();
        // The prompt's further caller lines: the sanitised argv and the resolved
        // references of a `run` (design §5.6, review S7-int4 I3).
        let mut notes: Vec<String> = Vec::new();
        // The `config.yaml` bytes the manifest bound for a Perplexity send: the
        // snapshot the send falls back to when no subject was bound, and the
        // version the post-grant re-read is compared against (review S7-fix
        // High).
        let mut plan_config: Vec<u8> = Vec::new();
        let reason;
        match name {
            "run_command" | "execute_with_secret" => {
                // Design §5.4: the same pure preflight the handler runs before
                // it asks for a capability, so a call the handler would refuse
                // for its shape never reaches a prompt (review S7-int4 M1,
                // review S7-fix M1). It covers the whole argument surface —
                // argv, working_dir, timeout, env/env_vars, files, references
                // and the denied environment names — and the handler repeats the
                // refusals from the same function with Go's text and audit row.
                let Ok(parsed) =
                    preflight_run_arguments(name, arguments, &self.allowed_executables)
                else {
                    return Ok(None);
                };
                let command = parsed.command;
                // Every reference binds in the handler's own resolver form
                // (design §5.6): a dotted `env`/`files` reference hashes both
                // `PATH.FIELD` and `PATH` candidates, and an `op://` reference
                // hashes the `entry.field` form the handler resolves. The argv
                // enters the digest.
                let refs = parsed.resolver_refs;
                let mut bound: Vec<String> = Vec::new();
                for reference in &refs {
                    for candidate in secret_ref_candidates(reference) {
                        if let Ok(Some(bytes)) = self.inner.store().ciphertext(&candidate) {
                            let key = candidate.clone();
                            // The prompt's path is the first resolved vault
                            // entry (the run phrase requires one); the manifest
                            // still binds every reference, so the approval
                            // covers all of them.
                            if path.is_none() {
                                path = Some(candidate.clone());
                            }
                            manifest.expect_bytes(key.as_str(), &bytes);
                            if !bound.contains(&candidate) {
                                bound.push(candidate);
                            }
                        }
                    }
                }
                // The argv binds losslessly: a length-prefixed encoding, so
                // `["a b"]` and `["a", "b"]` never share a digest (review
                // S7-int4 I3).
                manifest.bind_statement("argv", &encode_argv(&command));
                if path.is_none() {
                    // A run whose references resolve to no entry (missing
                    // entries, literal-only secrets) still approves the argv:
                    // the phrase displays the command name, and the manifest
                    // binds no entry target, so no entry can drift under the
                    // grant. The handler's own policy and validation refusals
                    // answer a run nothing binds for.
                    path = Some(
                        command
                            .first()
                            .filter(|part| !part.is_empty())
                            .cloned()
                            .unwrap_or_else(|| "command".to_owned()),
                    );
                }
                // Design §5.6, `run` row: the argv is shown sanitised and every
                // resolved reference is named, so the person approves the
                // command they can see over the entries it will read (review
                // S7-int4 I3). Each line is clamped on its own by the prompt, so
                // a long command cannot push the entries away.
                notes.push(format!(
                    "Command: {}",
                    command
                        .iter()
                        .map(|part| symvault_core::gate::sanitize_display(
                            part,
                            symvault_core::gate::MAX_PATH_CHARS
                        ))
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
                notes.push(format!(
                    "Reads: {}",
                    bound
                        .iter()
                        .map(|target| symvault_core::gate::sanitize_display(
                            target,
                            symvault_core::gate::MAX_PATH_CHARS
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                reason = format!(
                    "run {} with {} vault reference(s)",
                    if name == "run_command" {
                        "a command"
                    } else {
                        "a command with literal secrets"
                    },
                    refs.len()
                );
            }
            "execute_api_request" => {
                let template = arguments
                    .get("template")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let endpoint = arguments
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let method = arguments
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_ascii_uppercase();
                // A template that cannot load approves nothing, but the
                // refusal is the handler's own (Go's `cannot load template`
                // text and audit row): defer instead of inventing one here.
                let Ok((definition, template_bytes)) =
                    load_api_template_definition_and_bytes(&self.share_root, template)
                else {
                    return Ok(None);
                };
                // Design §5.4: the handler's template and endpoint validation
                // precedes the gate (review S7-int4 M1). A call the handler
                // would refuse for a malformed template, endpoint, method or
                // route never reaches a prompt; the handler repeats the refusal
                // with Go's text and audit row. Only the pure checks run here —
                // target resolution needs DNS and stays in the handler.
                if validate_api_template_definition(&definition).is_err() {
                    return Ok(None);
                }
                let Ok(endpoint) = normalize_api_endpoint(endpoint) else {
                    return Ok(None);
                };
                let runtime_template = ApiTemplate {
                    base_url: definition.base_url.clone(),
                    allowed_endpoints: definition.allowed_endpoints.clone(),
                    allowed_methods: definition.allowed_methods.clone(),
                    default_headers: definition.default_headers.clone(),
                    allow_private: definition.allow_private,
                };
                if broker::precheck_api_route(&runtime_template, &method, &endpoint).is_err() {
                    return Ok(None);
                }
                // The template file is a live subject (§5.6): it is re-read
                // and compared after the grant, so the request the handler
                // sends is the one the person saw — a template that changed
                // in between is refused, not sent. A builtin template has no
                // file and cannot drift.
                if let Some(bytes) = template_bytes {
                    manifest.bind_subject(
                        api_template_subject(template),
                        symvault_core::gate::SubjectKind::Config,
                        &bytes,
                    );
                }
                if let Ok(entry_path) = api_entry_path(&definition.entry_ref)
                    && let Ok(Some(bytes)) = self.inner.store().ciphertext(&entry_path)
                {
                    manifest.expect_bytes(entry_path.as_str(), &bytes);
                    path = Some(entry_path);
                }
                // The fully resolved request (§5.6): the method and the host
                // this call sends to, bound from the definition and the
                // arguments. Secret-derived URL segments cannot be bound here
                // without a decrypt; they are pinned by the credential entry
                // target instead.
                manifest.bind_statement(
                    "request",
                    format!("{} {}{}", method, definition.base_url, endpoint).as_bytes(),
                );
                reason = format!(
                    "send a {method} request to {} with a vault credential",
                    definition.base_url
                );
            }
            "prepare_payment" => {
                // Go's handler order, mirrored without a prompt: arguments,
                // scope, path validation, then existence and the payment
                // policy. Every refusal below is the handler's own, with
                // Go's text and audit row; only a real, policy-allowed
                // payment entry binds.
                let strings = ["entry_path", "merchant", "amount", "currency"]
                    .map(|key| arguments.get(key).and_then(Value::as_str));
                let [
                    Some(entry_path),
                    Some(merchant),
                    Some(amount),
                    Some(currency),
                ] = strings
                else {
                    return Ok(None);
                };
                if !self.inner.scope_allows(entry_path) {
                    return Ok(None);
                }
                if crate::payment::validate_entry_path(entry_path).is_err() {
                    return Ok(None);
                }
                let Ok(Some(bytes)) = self.inner.store().ciphertext(entry_path) else {
                    // The handler answers `Entry "" not found` with its own
                    // audit row; there is nothing to approve.
                    return Ok(None);
                };
                // "Policy denial precedes approval" is the recorded Go order:
                // the enforcer check is pure, so a policy-denied payment
                // never reaches a prompt.
                if let Some(enforcer) = &self.payment
                    && enforcer
                        .check(&crate::payment::PaymentRequest {
                            entry_path,
                            merchant,
                            amount,
                            currency,
                        })
                        .is_err()
                {
                    return Ok(None);
                }
                manifest.expect_bytes(entry_path, &bytes);
                path = Some(entry_path.to_owned());
                manifest.bind_statement(
                    "payment",
                    format!("{currency} {amount} to {merchant}").as_bytes(),
                );
                reason = format!("prepare a payment of {currency} {amount} to {merchant}");
            }
            "perplexity_search" | "perplexity_ask" => {
                // Design §5.4: a malformed call is the handler's refusal, not a
                // prompt (review S7-int4 M1). The handler answers Go's
                // `missing string argument` text and `<invalid>` audit row.
                let required = if name == "perplexity_search" {
                    "query"
                } else {
                    "question"
                };
                if !arguments.get(required).is_some_and(Value::is_string) {
                    return Ok(None);
                }
                // The credential is `mcp.perplexity.api_key` in config.yaml or
                // a vault entry; the config bytes are the subject that is
                // shown and re-read after the grant. The host comes from those
                // same bytes (review S7-int4 I2), so a config edit after server
                // startup cannot bind one host and send to another. Since S18
                // the config may also hold a `symvault://` reference instead of
                // the value: the reference is parsed from these very bytes
                // (never from the startup seam), and the entry it names is bound
                // here so the resolver can release it under this approval.
                let config_path = self.share_root.join("config.yaml");
                let bytes = fs::read(&config_path).unwrap_or_default();
                // The snapshot is classified before it can name a credential or
                // a host (review S18-F12): a document outside the shared
                // allow-list refuses the call here, so no approval is asked for
                // a send that could not run and no config-derived value is used.
                if let Err(refusal) = crate::perplexity::config_classification(&bytes) {
                    self.append_audit(name, "<config-unclassifiable>", false);
                    return Err(crate::call::PlanStop::Tool(ToolCallResult::error(refusal)));
                }
                if !bytes.is_empty() {
                    manifest.bind_subject(
                        symvault_core::gate::CONFIG_SUBJECT,
                        symvault_core::gate::SubjectKind::Config,
                        &bytes,
                    );
                }
                let mut config_reference: Option<String> = None;
                if let Some(configured) = crate::perplexity::api_key_from_config_bytes(&bytes)
                    .filter(|api_key| symvault_core::config_secrets::is_reference(api_key))
                    && let Ok(reference) =
                        symvault_core::config_secrets::ConfigSecretRef::parse(&configured)
                    && let Ok(Some(key_bytes)) = self.inner.store().ciphertext(&reference.path)
                {
                    manifest.expect_bytes(reference.path.as_str(), &key_bytes);
                    path = Some(reference.path.clone());
                    config_reference = Some(reference.path);
                }
                // The credential may live in the `perplexity` entry instead of
                // the config; bind it too so the release can read it.
                if config_reference.is_none()
                    && let Ok(Some(key_bytes)) = self
                        .inner
                        .store()
                        .ciphertext(crate::perplexity::API_KEY_ENTRY)
                {
                    manifest.expect_bytes(crate::perplexity::API_KEY_ENTRY, &key_bytes);
                    // The send phrase's path: the credential entry when one
                    // exists, otherwise the config subject the key was read
                    // from.
                    path = Some(crate::perplexity::API_KEY_ENTRY.to_owned());
                }
                if path.is_none() && !manifest.is_empty() {
                    path = Some(symvault_core::gate::CONFIG_SUBJECT.to_owned());
                }
                if manifest.is_empty() {
                    // No configured credential: the handler answers the
                    // missing-key error without a prompt.
                    return Ok(None);
                }
                // The fully resolved send (§5.6): the host and the method
                // exactly as the handler sends them, resolved from the same
                // config bytes the manifest bound — the runtime seam only
                // fills a transport value the file leaves empty (a test's
                // loopback target), never a credential.
                let effective = self.perplexity_config_from(&bytes);
                let base_url = if effective.base_url.is_empty() {
                    crate::perplexity::DEFAULT_BASE_URL
                } else {
                    effective.base_url.as_str()
                };
                manifest.bind_statement(
                    "request",
                    format!("POST {base_url}/chat/completions").as_bytes(),
                );
                reason = format!("send {name} to Perplexity with the configured API key");
                plan_config = bytes;
            }
            "approve_share" => {
                // Only an actionable approval reaches a prompt (design
                // §5.4): a malformed `grant_id`, an unknown or non-pending
                // grant and a self-approval are all the handler's own
                // refusals, with Go's audit rows and texts.
                let Some(grant_id) = arguments.get("grant_id").and_then(Value::as_str) else {
                    return Ok(None);
                };
                let grant =
                    self.share_store.lock().ok().and_then(|store| {
                        store.grants().iter().find(|g| g.id == grant_id).cloned()
                    });
                let Some(grant) = grant else {
                    return Ok(None);
                };
                if grant.status != "pending" {
                    return Ok(None);
                }
                if self.agent_name == grant.from_agent {
                    return Ok(None);
                }
                manifest.bind_statement("target", grant.to_agent.as_bytes());
                manifest.bind_statement("grant", grant.id.as_bytes());
                if let Ok(Some(bytes)) = self.inner.store().ciphertext(&grant.secret_path) {
                    manifest.expect_bytes(grant.secret_path.as_str(), &bytes);
                    scope_paths.push(grant.secret_path.clone());
                }
                path = Some(grant.secret_path.clone());
                reason = format!(
                    "approve share of {} to {}",
                    grant.secret_path, grant.to_agent
                );
            }
            _ => return Ok(None),
        }
        // Issue #1649 review M1: the manifest arms above read entry ciphertext
        // through `if let Ok(Some(..))`, so a call whose one identity ask failed
        // leaves them with a partial manifest — and `value_gate.require` below
        // would then ask for an approval under a locked session. Stop at the
        // common point instead: nothing prompts, and the boundary answers the
        // canonical `locked` result for this call's recorded failure.
        //
        // An arm that bound no ciphertext (a `run_command` without vault
        // references) has not asked yet, but its handler needs the identity
        // after the approval. Ask now on a per-call runtime: the answer is kept
        // for the rest of this call, so it adds no second ask, and a locked
        // session stops here instead of prompting first.
        let store = self.inner.store();
        if store.keeps_no_identity() && store.identity_failure().is_none() {
            let _ = store.current_identity();
        }
        if let Some(failure) = store.identity_failure() {
            return Err(match failure {
                crate::identity::IdentityFailure::Locked => {
                    crate::call::PlanStop::Tool(crate::identity::locked_tool_result())
                }
                crate::identity::IdentityFailure::Unavailable(message) => {
                    crate::call::PlanStop::Internal(message)
                }
            });
        }
        if manifest.is_empty() {
            return Ok(None);
        }
        let requester = Requester::AgentProfile {
            name: self.agent_name.clone(),
        };
        let mut source = AdapterGateSource {
            inner: &self.inner,
            config: &self.share_root,
            paths: scope_paths,
            config_bytes: None,
        };
        let mut request =
            GateRequest::new(operation, &manifest, &requester, &mut source).reason(&reason);
        if let Some(path) = path.as_deref() {
            request = request.path(path);
        }
        for note in &notes {
            request = request.note(note);
        }
        let approval = self
            .value_gate
            .require(request)
            .map_err(|error| PlanStop::Tool(adapter_gate_refusal(name, error, &self.vault_dir)))?;
        // The observation point between the gate's own post-grant re-hash and
        // the value read: a test rewrites a subject exactly here to prove the
        // read that follows is verified, not trusted (review S7-fix High).
        if let Some(hook) = &self.post_grant_hook {
            hook();
        }
        // A Perplexity send takes its credential and its host from one
        // `config.yaml` snapshot, re-read and re-verified after the grant
        // (review S7-fix High). Every other tool's handler reads its values
        // through the entry targets the gate just verified.
        let send = match name {
            "perplexity_search" | "perplexity_ask" => Some(
                self.verified_perplexity_send(&manifest, &plan_config)
                    .map_err(|error| {
                        PlanStop::Tool(adapter_gate_refusal(name, error, &self.vault_dir))
                    })?,
            ),
            _ => None,
        };
        Ok(Some(PlannedCall { approval, send }))
    }

    /// The canary classification of one call, computed only from the approved
    /// snapshot (design §5.4 step 7).
    fn canary_after_approval(
        &self,
        arguments: &Value,
        approval: Option<&ApprovedCall>,
        _result: &Result<ToolCallResult, String>,
    ) -> CanaryObservation {
        if self.agent_name.is_empty() {
            return CanaryObservation::Unknown;
        }
        let path = Self::call_path(arguments);
        if path.is_empty() {
            return CanaryObservation::Unknown;
        }
        let Some(call) = approval else {
            return CanaryObservation::Unknown;
        };
        if call.version_of(path).is_none() {
            return CanaryObservation::Unknown;
        }
        // The release path re-checks the version token, so reading the flag
        // here cannot observe anything the person did not approve. The read
        // shares the handler's approved snapshot but not its audit row: the
        // fail-closed `released` row is the handler's to record, exactly once.
        let adapter = self.inner.store();
        let Ok(identity) = adapter.current_identity() else {
            return CanaryObservation::Unknown;
        };
        let reader = adapter.read_session(&identity);
        match reader.release(call, path) {
            Ok(entry) => CanaryObservation::Known(entry.canary),
            Err(_) => CanaryObservation::Unknown,
        }
    }
}

/// A [`ManifestSource`] over the adapter: entry ciphertext and the vault's
/// `config.yaml`, never a decrypted value.
struct AdapterGateSource<'a> {
    inner: &'a ReadOnlyRuntime<StoreReadOnlyAdapter>,
    config: &'a Path,
    /// The in-scope path set a bulk manifest enumerated (design §5.6): the
    /// gate re-checks it after the grant.
    paths: Vec<String>,
    /// The exact `config.yaml` bytes this source last returned for the config
    /// subject. The caller that re-verifies the subject before a send takes its
    /// credential and host from these bytes, not from another read (review
    /// S7-fix High).
    config_bytes: Option<Vec<u8>>,
}

impl ManifestSource for AdapterGateSource<'_> {
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
        self.inner.store().ciphertext(path).ok().flatten()
    }

    fn paths(&mut self) -> Vec<String> {
        std::mem::take(&mut self.paths)
    }

    fn subject(&mut self, label: &str) -> Option<Vec<u8>> {
        if label == symvault_core::gate::CONFIG_SUBJECT {
            let bytes = fs::read(self.config.join("config.yaml")).ok()?;
            self.config_bytes = Some(bytes.clone());
            return Some(bytes);
        }
        // A template subject is only bound after the loader accepted the
        // name (no separators, no traversal), so the prefix cannot name a
        // path outside `templates/`.
        if let Some(name) = label.strip_prefix("template:") {
            return fs::read(self.config.join("templates").join(format!("{name}.yaml"))).ok();
        }
        None
    }
}

/// The two candidate paths of a dotted reference (design §5.6: `PATH.FIELD`
/// and the bare `PATH`).
fn secret_ref_candidates(reference: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(index) = reference.rfind('.').filter(|index| *index > 0) {
        candidates.push(reference[..index].to_owned());
    }
    candidates.push(reference.to_owned());
    candidates.sort();
    candidates.dedup();
    candidates
}

/// The lossless argv encoding of a `run` approval (design §5.6, review S7-int4
/// I3): every argument is written as its byte length, a `:`, and its bytes.
///
/// Joining the arguments with a separator is not injective — `["a b"]` and
/// `["a", "b"]` produce the same statement — so two different commands could
/// share a manifest digest. With the length prefix the boundaries are part of
/// the hashed bytes and the encoding can be decoded unambiguously.
fn encode_argv(command: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in command {
        bytes.extend_from_slice(format!("{}:", part.len()).as_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    bytes
}

/// Go's audit rows and refusal texts for one `run`-family tool's argument
/// preflight.
///
/// The rows differ per tool (Go records `<invalid>` for `run_command` and a
/// specific `<invalid:…>` for `execute_with_secret`), so the table is what keeps
/// the shared preflight byte-compatible with each handler's recorded corpus.
struct RunAuditSpec {
    working_dir: &'static str,
    missing_command: &'static str,
    command_not_array: &'static str,
    empty_command: &'static str,
    command_element: &'static str,
    timeout: &'static str,
    env_not_object: &'static str,
    env_value: Option<&'static str>,
    env_vars_not_object: &'static str,
    env_vars_value: &'static str,
    files_invalid: &'static str,
    secret_refs_missing: &'static str,
    secret_refs_not_array: &'static str,
    secret_ref_type: &'static str,
    denied_env: &'static str,
    denied_label: &'static str,
}

const RUN_COMMAND_AUDIT: RunAuditSpec = RunAuditSpec {
    working_dir: "<invalid:working_dir>",
    missing_command: "<invalid>",
    command_not_array: "<invalid>",
    empty_command: "<invalid>",
    command_element: "<invalid>",
    timeout: "<invalid:timeout>",
    env_not_object: "<invalid>",
    env_value: None,
    env_vars_not_object: "<invalid>",
    env_vars_value: "<invalid>",
    files_invalid: "<invalid>",
    secret_refs_missing: "<invalid>",
    secret_refs_not_array: "<invalid>",
    secret_ref_type: "<invalid>",
    denied_env: "<validation-denied-env>",
    denied_label: "env",
};

const EXECUTE_WITH_SECRET_AUDIT: RunAuditSpec = RunAuditSpec {
    working_dir: "<invalid:working_dir>",
    missing_command: "<invalid:missing-command>",
    command_not_array: "<invalid:command-not-array>",
    empty_command: "<invalid:empty-command>",
    command_element: "<invalid:command-type>",
    timeout: "<invalid:timeout>",
    env_not_object: "<invalid>",
    env_value: None,
    env_vars_not_object: "<invalid:env_vars-not-object>",
    env_vars_value: "<invalid:env_vars-value-type>",
    files_invalid: "<invalid>",
    secret_refs_missing: "<invalid:missing-secret_refs>",
    secret_refs_not_array: "<invalid:secret_refs-not-array>",
    secret_ref_type: "<invalid:secret_ref-type>",
    denied_env: "<validation-denied-env>",
    denied_label: "env_vars",
};

/// One `run`-family argument-shape refusal the handler answers before it asks
/// for a capability (design §5.4, review S7-fix M1).
enum RunRefusal {
    /// Go's answer: an optional audit row (`None` = the handler writes none)
    /// and the tool-result text.
    Tool { audit: Option<String>, text: String },
    /// The executable allowlist veto, which the handler reports as a protocol
    /// error after writing `audit` (only `execute_with_secret` writes one).
    Executable {
        executable: String,
        audit: Option<String>,
    },
}

impl RunRefusal {
    fn tool(audit: impl Into<String>, text: impl Into<String>) -> Self {
        Self::Tool {
            audit: Some(audit.into()),
            text: text.into(),
        }
    }
}

/// The arguments a `run` handler may use once the preflight accepted them,
/// parsed without a decrypt or a network call (design §5.4, review S7-fix M1).
struct RunArguments {
    command: Vec<String>,
    timeout_seconds: u64,
    /// `run_command`: environment name → secret reference.
    env_refs: BTreeMap<String, String>,
    /// `execute_with_secret`: literal environment overlay.
    env_vars: BTreeMap<String, String>,
    /// `execute_with_secret`: reference, entry path and field, in call order.
    secret_refs: Vec<(String, String, String)>,
    /// `run_command`: file name, reference and encoding, in object order.
    files: Vec<(String, String, String)>,
    /// Every vault reference the manifest binds (design §5.6), in the handler's
    /// resolver form and sorted, so the planner and the handler name the same
    /// entries.
    resolver_refs: Vec<String>,
}

/// The one pure argument preflight of `run_command` and `execute_with_secret`,
/// shared by the planner and the handler (design §5.4, review S7-fix M1).
///
/// The checks, their order and their audit rows are Go's handler order: every
/// refusal here needs neither a decrypt nor a network call, so the planner can
/// run it before it builds a manifest — a call the handler would refuse for the
/// shape of its arguments never reaches a prompt — and the handler runs the same
/// function instead of a private copy, so the two layers cannot drift.
///
/// The reference, scope and policy refusals stay in the handler: they need the
/// store (`ref_path_released`) or the engine, and they run before any value is
/// read.
fn preflight_run_arguments(
    name: &str,
    arguments: &Value,
    allowed_executables: &[String],
) -> Result<RunArguments, RunRefusal> {
    let run_command = name == "run_command";
    let audit = if run_command {
        &RUN_COMMAND_AUDIT
    } else {
        &EXECUTE_WITH_SECRET_AUDIT
    };

    // `run_command` checks `working_dir` first; `execute_with_secret` never
    // reads a non-string one (its own `.and_then(Value::as_str)` ignores it), so
    // tightening it there would refuse a call Go executes.
    if run_command
        && arguments
            .get("working_dir")
            .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return Err(RunRefusal::tool(
            audit.working_dir,
            "argument \"working_dir\" must be a string",
        ));
    }
    let Some(command_value) = arguments.get("command") else {
        return Err(RunRefusal::tool(
            audit.missing_command,
            "missing required argument \"command\"",
        ));
    };
    let Some(command_values) = command_value.as_array() else {
        return Err(RunRefusal::tool(
            audit.command_not_array,
            "argument \"command\" must be an array",
        ));
    };
    if command_values.is_empty() {
        return Err(RunRefusal::tool(
            audit.empty_command,
            "command array must not be empty",
        ));
    }
    let mut command = Vec::with_capacity(command_values.len());
    for (index, value) in command_values.iter().enumerate() {
        let Some(value) = value.as_str() else {
            return Err(RunRefusal::tool(
                audit.command_element,
                format!("command[{index}] must be a string"),
            ));
        };
        command.push(value.to_owned());
    }
    if !allowed_executables.is_empty() {
        let executable = Path::new(&command[0])
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !allowed_executables
            .iter()
            .any(|allowed| allowed == &executable)
        {
            return Err(RunRefusal::Executable {
                executable,
                // Go records the raw first argument, and only on this tool.
                audit: (!run_command).then(|| command[0].clone()),
            });
        }
    }
    let timeout_seconds = parse_command_timeout(arguments.get("timeout"))
        .map_err(|error| RunRefusal::tool(audit.timeout, error))?;

    let mut env_refs = BTreeMap::new();
    let mut env_vars = BTreeMap::new();
    let mut secret_refs = Vec::new();
    let mut files = Vec::new();
    let mut resolver_refs = Vec::new();
    // Every environment name the child would receive; both handlers refuse a
    // denied one.
    let mut environment: Vec<String> = Vec::new();

    if run_command {
        // `env` maps a name to a string secret reference.
        if let Some(value) = arguments.get("env").filter(|value| !value.is_null()) {
            let Some(env) = value.as_object() else {
                return Err(RunRefusal::tool(
                    audit.env_not_object,
                    "argument \"env\" must be an object",
                ));
            };
            for (name, reference) in env {
                let Some(reference) = reference.as_str() else {
                    // Go answers this one without an audit row.
                    return Err(RunRefusal::Tool {
                        audit: audit.env_value.map(str::to_owned),
                        text: format!("env.{name} value must be a string secret reference"),
                    });
                };
                env_refs.insert(name.clone(), reference.to_owned());
                resolver_refs.push(reference.to_owned());
                environment.push(name.clone());
            }
        }
        // `files` maps a name to a reference or a `{ref, encoding}` object.
        if let Some(value) = arguments.get("files").filter(|value| !value.is_null()) {
            let Some(file_map) = value.as_object() else {
                return Err(RunRefusal::tool(
                    audit.files_invalid,
                    "argument \"files\" must be an object",
                ));
            };
            for (name, spec) in file_map {
                let (reference, encoding) = parse_run_file_spec(spec).map_err(|message| {
                    RunRefusal::tool(audit.files_invalid, format!("files.{name}: {message}"))
                })?;
                resolver_refs.push(reference.clone());
                files.push((name.clone(), reference, encoding.to_owned()));
            }
        }
    } else {
        let Some(refs_value) = arguments.get("secret_refs") else {
            return Err(RunRefusal::tool(
                audit.secret_refs_missing,
                "missing required argument \"secret_refs\"",
            ));
        };
        if !refs_value.is_null() {
            let Some(items) = refs_value.as_array() else {
                return Err(RunRefusal::tool(
                    audit.secret_refs_not_array,
                    "argument \"secret_refs\" must be an array",
                ));
            };
            let mut generated_names: HashSet<String> = HashSet::new();
            for (index, item) in items.iter().enumerate() {
                let Some(reference) = item.as_str() else {
                    return Err(RunRefusal::tool(
                        audit.secret_ref_type,
                        format!("secret_refs[{index}] must be a string"),
                    ));
                };
                let (entry_path, field) = match parse_op_ref(reference) {
                    Ok(parsed) => parsed,
                    // Go names the offending reference as the audit target.
                    Err(error) => {
                        return Err(RunRefusal::Tool {
                            audit: Some(reference.to_owned()),
                            text: format!("invalid secret ref {reference:?}: {error}"),
                        });
                    }
                };
                let generated = generate_env_var_name(&entry_path, &field);
                if !generated_names.insert(generated.clone()) {
                    return Err(RunRefusal::Tool {
                        audit: Some(reference.to_owned()),
                        text: format!(
                            "duplicate environment variable name {generated:?} from secret ref \
                             {reference:?}"
                        ),
                    });
                }
                environment.push(generated);
                resolver_refs.push(if field.is_empty() {
                    entry_path.clone()
                } else {
                    format!("{entry_path}.{field}")
                });
                secret_refs.push((reference.to_owned(), entry_path, field));
            }
        }
        // `env_vars` maps a name to a literal string.
        if let Some(value) = arguments.get("env_vars").filter(|value| !value.is_null()) {
            let Some(literals) = value.as_object() else {
                return Err(RunRefusal::tool(
                    audit.env_vars_not_object,
                    "argument \"env_vars\" must be an object",
                ));
            };
            for (name, value) in literals {
                let Some(value) = value.as_str() else {
                    return Err(RunRefusal::tool(
                        audit.env_vars_value,
                        format!("env_vars.{name} value must be a string"),
                    ));
                };
                env_vars.insert(name.clone(), value.to_owned());
                environment.push(name.clone());
            }
        }
    }
    let denied = denied_env_names(environment.iter());
    if !denied.is_empty() {
        return Err(RunRefusal::tool(
            audit.denied_env,
            format!(
                "{} contains denied keys: {}",
                audit.denied_label,
                denied.join(", ")
            ),
        ));
    }
    resolver_refs.sort();
    resolver_refs.dedup();
    Ok(RunArguments {
        command,
        timeout_seconds,
        env_refs,
        env_vars,
        secret_refs,
        files,
        resolver_refs,
    })
}

fn adapter_gate_refusal(
    name: &str,
    error: symvault_core::gate::GateError,
    vault: &str,
) -> ToolCallResult {
    if matches!(error, symvault_core::gate::GateError::ApprovalUnavailable) {
        return ToolCallResult::error(symvault_core::gate::approval_unavailable_message(vault));
    }
    ToolCallResult::error(format!("{name} refused: {error} ({})", error.reason()))
}

/// The read-only tool names a locked `--allow-locked` server lists (design
/// §5.4, addendum r9.1 row f).
pub fn read_only_tool_names() -> Vec<String> {
    [
        "generate_template",
        "symaira_search",
        "search",
        "fetch",
        "sanitize_output",
        "get_auth_status",
        "set_auth_method",
        "symaira_audit_self",
        "health",
        "symaira_whoami",
        "list_entries",
        "generate_password",
        "generate_totp",
        "copy_to_clipboard",
        "autotype",
        "set_entry_field",
        "delete_entry",
        "find_entries",
        "get_entry",
        "get_entry_value",
        "get_entry_metadata",
        "secret_unseal",
        "run_command",
        "symaira_delete",
        "list_shares",
        "approve_share",
        "revoke_share",
        "request_share",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Go `resolveMCPSecretRefAtPath` reports a missing entry as
/// `secret ref not found: <path>`; the store layer says `entry not found: `.
fn go_secret_ref_detail(error: &str) -> String {
    error.strip_prefix("entry not found: ").map_or_else(
        || error.to_owned(),
        |path| format!("secret ref not found: {path}"),
    )
}

/// Go renders the timeout as a `time.Duration` (`secrets.RunCommand`:
/// `command timed out after %s`), so 60 seconds read `1m0s`.
fn go_timeout(seconds: u64) -> String {
    symvault_core::config::go_duration_string(i128::from(seconds) * 1_000_000_000)
}

fn parse_command_timeout(value: Option<&Value>) -> Result<u64, String> {
    let Some(value) = value else {
        return Ok(30);
    };
    let number = match value {
        Value::Number(number) => number
            .as_f64()
            .ok_or_else(|| "argument \"timeout\" must be numeric".to_owned())?,
        Value::String(string) => string
            .parse::<f64>()
            .map_err(|_| "argument \"timeout\" must be numeric".to_owned())?,
        _ => return Err("argument \"timeout\" must be numeric".into()),
    };
    if !number.is_finite() {
        return Err("argument \"timeout\" must be a finite number".into());
    }
    if number.fract() != 0.0 {
        return Err("argument \"timeout\" must be a whole number of seconds".into());
    }
    if !(1.0..=300.0).contains(&number) {
        return Err("argument \"timeout\" must be between 1 and 300 seconds".into());
    }
    Ok(number as u64)
}

fn api_timeout(value: Option<&Value>) -> Result<Duration, String> {
    let Some(value) = value else {
        return Ok(Duration::from_secs(30));
    };
    let number = match value {
        Value::Number(number) => number
            .as_f64()
            .ok_or_else(|| "argument \"timeout\" must be numeric".to_owned())?,
        Value::String(string) => string
            .parse::<f64>()
            .map_err(|_| "argument \"timeout\" must be numeric".to_owned())?,
        _ => return Err("argument \"timeout\" must be numeric".into()),
    };
    if !number.is_finite() {
        return Err("argument \"timeout\" must be a finite number".into());
    }
    if number.fract() != 0.0 {
        return Err("argument \"timeout\" must be a whole number of seconds".into());
    }
    Ok(Duration::from_secs((number as u64).clamp(1, 300)))
}

fn api_path_unescape(value: &str) -> Result<String, String> {
    let decoded = api_percent_decoded_bytes(value, false)?;
    Ok(String::from_utf8_lossy(&decoded).into_owned())
}

pub(crate) fn api_percent_decoded_bytes(
    value: &str,
    tolerate_malformed: bool,
) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes
                .get(index + 1)
                .and_then(|byte| (*byte as char).to_digit(16));
            let low = bytes
                .get(index + 2)
                .and_then(|byte| (*byte as char).to_digit(16));
            if let Some((high, low)) = high.zip(low) {
                decoded.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
            if !tolerate_malformed {
                return Err("invalid URL encoding".into());
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    Ok(decoded)
}

fn normalize_api_endpoint(endpoint: &str) -> Result<String, String> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err("endpoint is required".into());
    }
    if !endpoint.starts_with('/') {
        return Err("endpoint must start with '/'".into());
    }
    let decoded = api_path_unescape(endpoint)?;
    if [endpoint, decoded.as_str()]
        .iter()
        .any(|path| path.split('/').any(|part| part == "." || part == ".."))
    {
        return Err("dot-segments are not allowed".into());
    }
    let trailing_slash = endpoint.ends_with('/');
    let mut components = Vec::new();
    for component in endpoint.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            value => components.push(value),
        }
    }
    let mut normalized = format!("/{}", components.join("/"));
    if trailing_slash && normalized != "/" {
        normalized.push('/');
    }
    Ok(normalized)
}

pub(crate) fn validate_api_template_definition(
    definition: &ApiTemplateDefinition,
) -> Result<(), String> {
    if definition.base_url.is_empty() {
        return Err("base_url is required".into());
    }
    if definition.auth_type.is_empty() {
        return Err("auth_type is required".into());
    }
    if definition.entry_ref.trim().is_empty() {
        return Err("entry_ref is required".into());
    }
    // Unknown auth names are parsed by Go too; api_auth reports them only after
    // approval and the scoped entry read. The template's remaining structure
    // is still validated here.
    if definition.auth_type == "none" && definition.substitutions.is_empty() {
        return Err("auth_type \"none\" requires at least one substitution".into());
    }
    let mut seen = HashSet::new();
    for (index, substitution) in definition.substitutions.iter().enumerate() {
        let label = format!("substitutions[{index}]");
        let placeholder = substitution.placeholder.as_str();
        let has_alnum = placeholder.bytes().any(|byte| byte.is_ascii_alphanumeric());
        let has_delimiter = placeholder.contains("__")
            || placeholder
                .bytes()
                .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'_');
        if placeholder.len() < 4
            || !placeholder
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
            || !has_alnum
            || !has_delimiter
        {
            return Err(format!("{label}: invalid placeholder {placeholder:?}"));
        }
        if !seen.insert(placeholder) {
            return Err(format!("{label}: duplicate placeholder {placeholder:?}"));
        }
        if substitution.field.is_empty() {
            return Err(format!(
                "{label}: field is required for placeholder {placeholder:?}"
            ));
        }
        if substitution
            .surfaces
            .iter()
            .any(|surface| !matches!(surface.as_str(), "path" | "query" | "header" | "body"))
        {
            return Err(format!("{label}: unsupported substitution surface"));
        }
    }
    Ok(())
}

pub(crate) fn api_entry_path(reference: &str) -> Result<String, String> {
    let path = reference.trim();
    if path.is_empty() {
        return Err("entry_ref is required".into());
    }
    let path = if let Some(reference) = path.strip_prefix("op://") {
        let parts = reference.split('/').collect::<Vec<_>>();
        if parts.len() < 2 {
            return Err("expected at least vault/entry".into());
        }
        if parts.len() > 2 {
            return Err("entry_ref must reference an entry, not a field".into());
        }
        parts[1]
    } else {
        path
    };
    if path.is_empty() {
        return Err("entry_ref must reference an entry".into());
    }
    if path.starts_with('/')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err("entry_ref must be a normalized vault entry path".into());
    }
    Ok(path.to_owned())
}

fn substitution_surfaces(substitution: &ApiSubstitution) -> &[String] {
    &substitution.surfaces
}

fn substitution_applies(substitution: &ApiSubstitution, surface: &str) -> bool {
    substitution.surfaces.is_empty() && matches!(surface, "path" | "query")
        || substitution_surfaces(substitution)
            .iter()
            .any(|item| item == surface)
}

pub(crate) fn resolve_api_substitutions(
    substitutions: &[ApiSubstitution],
    fields: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for substitution in substitutions {
        let value = fields
            .get(&substitution.field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                format!(
                    "no value for placeholder {:?} (expected vault entry field {:?})",
                    substitution.placeholder, substitution.field
                )
            })?;
        values.insert(substitution.placeholder.clone(), value.to_owned());
    }
    Ok(values)
}

pub(crate) fn api_request_url(
    base_url: &str,
    endpoint: &str,
    substitutions: &[ApiSubstitution],
    values: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut url = reqwest::Url::parse(&format!("{}{}", base_url.trim_end_matches('/'), endpoint))
        .map_err(|_| "invalid template URL")?;
    let mut path = url.path().to_owned();
    let mut query = url.query().unwrap_or_default().to_owned();
    for substitution in substitutions {
        let Some(value) = values.get(&substitution.placeholder) else {
            continue;
        };
        if substitution_applies(substitution, "path") {
            path = path.replace(&substitution.placeholder, value);
        }
        if substitution_applies(substitution, "query") {
            query = query.replace(&substitution.placeholder, value);
        }
    }
    url.set_path(&path);
    if !query.is_empty() || url.query().is_some() {
        url.set_query(Some(&query));
    }
    Ok(url.to_string())
}

pub(crate) fn apply_api_body_substitutions(
    body: &str,
    substitutions: &[ApiSubstitution],
    values: &BTreeMap<String, String>,
) -> String {
    let mut body = body.to_owned();
    for substitution in substitutions {
        if substitution_applies(substitution, "body")
            && let Some(value) = values.get(&substitution.placeholder)
        {
            body = body.replace(&substitution.placeholder, value);
        }
    }
    body
}

pub(crate) fn apply_api_header_substitutions(
    headers: &mut BTreeMap<String, String>,
    substitutions: &[ApiSubstitution],
    values: &BTreeMap<String, String>,
) {
    for substitution in substitutions {
        if substitution_applies(substitution, "header")
            && let Some(value) = values.get(&substitution.placeholder)
        {
            for header in headers.values_mut() {
                *header = header.replace(&substitution.placeholder, value);
            }
        }
    }
}

pub(crate) fn overlay_api_headers(
    target: &mut BTreeMap<String, String>,
    incoming: BTreeMap<String, String>,
) {
    for (name, value) in incoming {
        set_api_header(target, &name, value);
    }
}

pub(crate) fn set_api_header(headers: &mut BTreeMap<String, String>, name: &str, value: String) {
    headers.retain(|existing, _| !existing.eq_ignore_ascii_case(name));
    headers.insert(name.to_owned(), value);
}

fn api_field<'a>(fields: &'a BTreeMap<String, Value>, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|name| {
        fields
            .get(*name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    })
}

type ApiAuthHeader = Option<(String, String)>;
type ApiAuthQuery = Option<(String, String)>;
type ApiAuthResult = Result<(ApiAuthHeader, ApiAuthQuery), String>;

pub(crate) fn api_auth(auth_type: &str, fields: &BTreeMap<String, Value>) -> ApiAuthResult {
    match auth_type {
        "bearer" => {
            let token = api_field(fields, &["credential", "token", "password"])
                .ok_or_else(|| "no bearer token found in vault entry (expected fields: credential, token, or password)".to_owned())?;
            Ok((
                Some(("Authorization".into(), format!("Bearer {token}"))),
                None,
            ))
        }
        "basic" => {
            let username = api_field(fields, &["username"]);
            let password = api_field(fields, &["credential", "password"]);
            let (Some(username), Some(password)) = (username, password) else {
                return Err(
                    "basic auth requires username and password fields in vault entry".into(),
                );
            };
            Ok((
                Some((
                    "Authorization".into(),
                    format!(
                        "Basic {}",
                        BASE64_STANDARD.encode(format!("{username}:{password}"))
                    ),
                )),
                None,
            ))
        }
        "header" => {
            let name = api_field(fields, &["header_name"]);
            let value = api_field(fields, &["header_value", "credential", "token", "password"]);
            let (Some(name), Some(value)) = (name, value) else {
                return Err("header auth requires header_name and header_value (or credential/token/password) fields in vault entry".into());
            };
            Ok((Some((name.to_owned(), value.to_owned())), None))
        }
        "query_param" => {
            let name = api_field(fields, &["param_name"]);
            let value = api_field(fields, &["param_value", "credential", "token", "password"]);
            let (Some(name), Some(value)) = (name, value) else {
                return Err("query_param auth requires param_name and param_value (or credential/token/password) fields in vault entry".into());
            };
            Ok((None, Some((name.to_owned(), value.to_owned()))))
        }
        "none" => Ok((None, None)),
        other => Err(format!("unsupported auth type: {other}")),
    }
}

pub(crate) fn set_api_query_parameter(
    url: &str,
    name: &str,
    value: &str,
) -> Result<String, String> {
    let mut url = reqwest::Url::parse(url).map_err(|_| "invalid template URL")?;
    let mut pairs = BTreeMap::<String, Vec<String>>::new();
    for (key, value) in url.query_pairs() {
        pairs
            .entry(key.into_owned())
            .or_default()
            .push(value.into_owned());
    }
    pairs.insert(name.to_owned(), vec![value.to_owned()]);
    let encoded = pairs
        .into_iter()
        .flat_map(|(key, values)| values.into_iter().map(move |value| (key.clone(), value)))
        .map(|(key, value)| format!("{}={}", api_query_escape(&key), api_query_escape(&value)))
        .collect::<Vec<_>>()
        .join("&");
    url.set_query(Some(&encoded));
    Ok(url.to_string())
}

pub(crate) fn api_query_escape(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            b' ' => "+".into(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

// Go net/url.PathEscape preserves these reserved path-segment bytes.
fn api_path_escape(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'$'
            | b'&'
            | b'+'
            | b':'
            | b'='
            | b'@' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

// Go URL.EscapedPath additionally preserves slash, comma and semicolon.
fn api_escaped_path(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'$'
            | b'&'
            | b'+'
            | b':'
            | b'='
            | b'@'
            | b'/'
            | b','
            | b';' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

pub(crate) fn api_substitution_redaction_values(value: &str) -> Vec<String> {
    // Preserve Go escaping while covering the URL serializer used by the request.
    let mut url = reqwest::Url::parse("http://localhost/").expect("static URL");
    url.set_path(&format!("/{value}"));
    let path = url
        .path()
        .strip_prefix('/')
        .unwrap_or(url.path())
        .to_owned();
    // A placeholder suffix makes trailing dot-segments literal. Retain this
    // contextual spelling as well as the standalone normalized path.
    url.set_path(&format!("/{value}x"));
    let suffixed_path = url
        .path()
        .strip_prefix('/')
        .unwrap_or(url.path())
        .strip_suffix('x')
        .unwrap_or_default()
        .to_owned();
    url.set_query(Some(value));
    // Keep earlier, more aggressively escaped forms for upstream re-encoding.
    let query = api_query_escape(value);
    let percent_encoded = query.replace('+', "%20");
    vec![
        value.to_owned(),
        percent_encoded.replace("%2F", "/"),
        percent_encoded,
        query,
        api_path_escape(value),
        api_escaped_path(value),
        path,
        suffixed_path,
        url.query().unwrap_or_default().to_owned(),
    ]
}

pub(crate) fn api_path_substitution_redaction_values(
    base_url: &str,
    endpoint: &str,
    substitutions: &[ApiSubstitution],
    values: &BTreeMap<String, String>,
    request_url: &str,
) -> Result<Vec<String>, String> {
    let template =
        reqwest::Url::parse(&api_request_url(base_url, endpoint, &[], &BTreeMap::new())?)
            .map_err(|_| "invalid template URL")?;
    let path = template.path();
    let mut first = path.len();
    let mut last = 0;
    for substitution in substitutions {
        if substitution_applies(substitution, "path")
            && values.contains_key(&substitution.placeholder)
            && let Some(start) = path.find(&substitution.placeholder)
        {
            first = first.min(start);
            last = last.max(
                path.rfind(&substitution.placeholder).unwrap() + substitution.placeholder.len(),
            );
        }
    }
    if last == 0 {
        return Ok(Vec::new());
    }
    // Use the actual complete renderer result: literal suffixes and other
    // placeholders can normalize away only part of a credential. Keep static
    // outer context where it survives and mask both the remaining span and
    // individual surviving path segments echoed without their surrounding URI.
    let rendered = reqwest::Url::parse(request_url).map_err(|_| "invalid template URL")?;
    let span = rendered
        .path()
        .strip_prefix(&path[..first])
        .unwrap_or(rendered.path());
    let span = span.strip_suffix(&path[last..]).unwrap_or(span);
    let mut known = vec![span.to_owned()];
    known.extend(
        span.split('/')
            .filter(|part| !part.is_empty())
            .map(str::to_owned),
    );
    // Decode the complete path before trimming context, so percent/UTF-8 bytes
    // spanning a placeholder boundary are not replaced or decoded in isolation.
    // Keep bytes until applying both upstream text decoding and our actual
    // response-body projection. They replace incomplete UTF-8 differently.
    // Tolerant decoding is masking-only; endpoint validation remains strict.
    let decoded_bytes = api_percent_decoded_bytes(rendered.path(), true)?;
    for decoded in [
        String::from_utf8_lossy(&decoded_bytes).into_owned(),
        go_json_text(&decoded_bytes),
    ] {
        let prefix = api_path_unescape(&path[..first]).unwrap_or_default();
        let suffix = api_path_unescape(&path[last..]).unwrap_or_default();
        let span = decoded.strip_prefix(&prefix).unwrap_or(&decoded);
        let span = span.strip_suffix(&suffix).unwrap_or(span);
        known.push(span.to_owned());
        known.extend(
            span.split('/')
                .filter(|part| !part.is_empty())
                .map(str::to_owned),
        );
    }
    Ok(known)
}

pub(crate) fn api_query_substitution_redaction_values(
    base_url: &str,
    endpoint: &str,
    substitutions: &[ApiSubstitution],
    values: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    // Reuse the request renderer without substitutions to retain the actual
    // template query, including literal percent bytes bordering placeholders.
    let mut url = reqwest::Url::parse(&api_request_url(base_url, endpoint, &[], &BTreeMap::new())?)
        .map_err(|_| "invalid template URL")?;
    let template_query = url.query().unwrap_or_default().to_owned();
    let mut known = Vec::new();
    for pair in template_query.split('&') {
        let key = pair.split_once('=').map_or(pair, |(key, _)| key);
        let mut tainted = false;
        let mut tainted_key = false;
        let mut rendered = pair.to_owned();
        for substitution in substitutions {
            if substitution_applies(substitution, "query")
                && let Some(value) = values.get(&substitution.placeholder)
            {
                tainted |= pair.contains(&substitution.placeholder);
                tainted_key |= key.contains(&substitution.placeholder);
                rendered = rendered.replace(&substitution.placeholder, value);
            }
        }
        if !tainted {
            continue;
        }
        // Decode complete rendered fields and mirror query authentication's
        // Go encoding. An injected '=' or '&' can taint both keys and values;
        // unrelated query fields and the original non-secret key stay public.
        url.set_query(Some(&rendered));
        for (index, pair) in url
            .query()
            .unwrap_or_default()
            .split('&')
            .filter(|pair| !pair.is_empty())
            .enumerate()
        {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            for (field, tainted) in [(key, tainted_key || index != 0), (value, true)] {
                if !tainted {
                    continue;
                }
                // Raw fields may be echoed separately after a substituted '&'
                // splits the credential. Keep wire, form-text, Go re-encoding,
                // and binary-body spellings without masking public fields.
                known.push(field.to_owned());
                let bytes = api_percent_decoded_bytes(&field.replace('+', " "), true)?;
                let decoded = String::from_utf8_lossy(&bytes).into_owned();
                known.push(api_query_escape(&decoded));
                known.push(decoded);
                known.push(go_json_text(&bytes));
            }
        }
    }
    Ok(known)
}

pub(crate) fn sanitize_api_value(text: &str, known_values: &[String]) -> (String, bool) {
    let (known_sanitized, exact_count) =
        symvault_core::redact::redact_known_values(text, known_values, "***");
    let mut scanner = symvault_core::redact::Scanner::new(vec![Box::new(
        symvault_core::redact::PatternDetector::new().with_marker("***"),
    )]);
    match scanner.scan(
        &known_sanitized,
        &symvault_core::redact::ScanOptions::default(),
    ) {
        Ok(result) => {
            let changed = exact_count > 0 || result.text != known_sanitized;
            (result.text, changed)
        }
        Err(error) => {
            let safe = error.safe_result.text;
            (safe, true)
        }
    }
}

fn parse_run_file_spec(raw: &Value) -> Result<(String, &str), String> {
    match raw {
        Value::String(reference) => Ok((reference.clone(), "")),
        Value::Object(spec) => {
            let reference = spec
                .get("ref")
                .and_then(Value::as_str)
                .filter(|reference| !reference.is_empty())
                .ok_or_else(|| "missing required \"ref\" string".to_owned())?;
            let encoding = match spec.get("encoding") {
                None | Some(Value::Null) => "",
                Some(Value::String(encoding)) => encoding.as_str(),
                Some(_) => return Err("\"encoding\" must be a string".into()),
            };
            if !encoding.is_empty() && encoding != "base64" {
                return Err(format!(
                    "unsupported encoding {encoding:?} (supported: base64)"
                ));
            }
            Ok((reference.to_owned(), encoding))
        }
        _ => {
            Err("must be a string secret reference or {\"ref\":...,\"encoding\":...} object".into())
        }
    }
}

fn extract_path_from_secret_ref(reference: &str) -> String {
    reference.rfind('.').filter(|index| *index > 0).map_or_else(
        || reference.to_owned(),
        |index| reference[..index].to_owned(),
    )
}

fn denied_env_names<'a>(names: impl Iterator<Item = &'a String>) -> Vec<String> {
    const DENIED: &[&str] = &[
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "BASH_ENV",
        "ENV",
        "RUBYOPT",
        "PERL5OPT",
        "PERL5LIB",
        "PATH",
    ];
    let mut denied = names
        .filter(|name| DENIED.contains(&name.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    denied.sort();
    denied
}

fn parse_op_ref(reference: &str) -> Result<(String, String), &'static str> {
    let Some(reference) = reference.strip_prefix("op://") else {
        return Err("expected op:// prefix");
    };
    let parts = reference.split('/').collect::<Vec<_>>();
    if parts.len() < 2 {
        return Err("expected at least vault/entry");
    }
    if parts.len() == 2 {
        return Ok((parts[1].to_owned(), String::new()));
    }
    Ok((
        parts[1..parts.len() - 1].join("/"),
        parts[parts.len() - 1].to_owned(),
    ))
}

fn generate_env_var_name(entry_path: &str, field: &str) -> String {
    let mut parts = entry_path.split('/').map(str::to_owned).collect::<Vec<_>>();
    if !field.is_empty() {
        parts.push(field.to_owned());
    }
    parts
        .iter()
        .map(|part| {
            part.chars()
                .map(|character| {
                    let code = character as u32;
                    let uppercase = go_unicode_15::SIMPLE_UPPER
                        .binary_search_by_key(&code, |(source, _)| *source)
                        .ok()
                        .and_then(|index| char::from_u32(go_unicode_15::SIMPLE_UPPER[index].1))
                        .unwrap_or(character);
                    if go_unicode15_contains(go_unicode_15::LETTER_RANGES, uppercase)
                        || go_unicode15_contains(go_unicode_15::DECIMAL_DIGIT_RANGES, uppercase)
                        || uppercase == '_'
                    {
                        uppercase
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("_")
}

fn go_unicode15_contains(ranges: &[(u32, u32)], character: char) -> bool {
    let code = character as u32;
    let index = ranges.partition_point(|(_, end)| *end < code);
    ranges
        .get(index)
        .is_some_and(|(start, end)| *start <= code && code <= *end)
}

fn execute_with_secret_audit_path(
    command: &[String],
    secret_refs: &[String],
    known_values: &[String],
    exit_code: i32,
) -> String {
    let redacted_command = command
        .iter()
        .map(|argument| {
            symvault_core::redact::redact_known_values(argument, known_values, "[REDACTED]").0
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "command=[{redacted_command}], refs=[{}], exit={exit_code}",
        secret_refs.join(" ")
    )
}

fn run_files_error(error: RunFilesError) -> String {
    match error {
        RunFilesError::Tool(message) | RunFilesError::Denied(message) => message,
    }
}

pub fn unavailable_tool(
    name: impl Into<String>,
    code: impl Into<String>,
    reason: impl Into<String>,
) -> ReadOnlyUnavailableTool {
    ReadOnlyUnavailableTool {
        name: name.into(),
        code: code.into(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::ApprovalSeam;
    use super::{
        MCP_RATE_LIMIT_WINDOW, MinuteRateLimiter, StoreReadOnlyRuntime, denied_env_names,
        encode_argv, execute_with_secret_audit_path, generate_env_var_name, parse_command_timeout,
        parse_run_file_spec, render_list_shares, test_audit,
    };
    use crate::approval::ApprovalQueue;
    use crate::{CommandExecution, CommandExecutor, ReadOnlyRuntimeConfig, ToolCallRuntime};
    use serde_json::{Value, json};
    use std::time::{Duration, Instant};
    use std::{
        collections::BTreeMap,
        fs,
        path::Path,
        sync::{Arc, Mutex},
    };
    use symvault_platform::approval::{ApprovalRequest, ApprovalResult, RiskLevel};
    use symvault_store::{Entry, Store, sharing::ShareStore};
    use tempfile::tempdir;

    /// Review S7-int4 I3: the argv statement is injective, so two different
    /// argument vectors cannot share a manifest digest.
    #[test]
    fn the_run_argv_statement_is_length_prefixed_and_injective() {
        let compact = vec!["a b".to_owned()];
        let split = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(
            compact.join(" "),
            split.join(" "),
            "a space-joined encoding would collapse the two commands"
        );
        assert_ne!(
            encode_argv(&compact),
            encode_argv(&split),
            "the length prefix keeps the argument boundaries in the digest"
        );
        assert_eq!(
            encode_argv(&["a".to_owned(), "bc".to_owned()]),
            b"1:a2:bc".to_vec()
        );
    }

    #[test]
    fn rate_limit_window_starts_on_first_call_and_resets_without_sleep() {
        let start = Instant::now();
        let mut limiter = MinuteRateLimiter {
            limit: 1,
            window_started: start,
            count: 0,
        };

        assert!(limiter.allow_at(start), "first call starts the window");
        assert!(!limiter.allow_at(start + Duration::from_secs(1)));
        assert!(limiter.allow_at(start + MCP_RATE_LIMIT_WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn list_shares_applies_go_agent_scope_then_exact_filters() {
        let dir = tempdir().expect("external test temp directory");
        let path = dir.path().canonicalize().unwrap().join("mcp-shares.json");
        fs::write(
            &path,
            r#"{"version":1,"grants":[{"id":"one","from_agent":"alice","to_agent":"bob","secret_path":"prod/a","status":"pending","created_at":"2026-01-02T03:04:05Z"},{"id":"two","from_agent":"alice","to_agent":"charlie","secret_path":"prod/b","status":"approved","created_at":"2026-01-02T03:04:05Z"},{"id":"three","from_agent":"mallory","to_agent":"eve","secret_path":"prod/c","status":"approved","created_at":"2026-01-02T03:04:05Z"}]}"#,
        )
        .expect("write Go-shaped share fixture");
        let shares = ShareStore::read(&path).expect("read share fixture");

        let all = render_list_shares(&shares, "alice", &json!({})).expect("list shares");
        let all_json: serde_json::Value = serde_json::from_str(&all.text).expect("JSON result");
        assert_eq!(all_json.as_array().expect("array").len(), 2);
        assert!(
            all_json
                .as_array()
                .expect("array")
                .iter()
                .all(|grant| grant["from_agent"] == "alice")
        );

        let filtered = render_list_shares(
            &shares,
            "alice",
            &json!({"status":"approved", "to_agent":"charlie"}),
        )
        .expect("filtered list shares");
        let filtered_json: serde_json::Value =
            serde_json::from_str(&filtered.text).expect("filtered JSON result");
        assert_eq!(filtered_json.as_array().expect("array").len(), 1);
        assert_eq!(filtered_json[0]["id"], "two");

        // GetString in Go defaults non-string values to empty filters.
        let invalid = render_list_shares(&shares, "alice", &json!({"status":true}))
            .expect("invalid filter defaults");
        let invalid_json: serde_json::Value =
            serde_json::from_str(&invalid.text).expect("invalid-filter JSON result");
        assert_eq!(invalid_json.as_array().expect("array").len(), 2);
    }

    struct FakeCommandExecutor;

    impl CommandExecutor for FakeCommandExecutor {
        fn run(
            &self,
            command: &[String],
            environment: &BTreeMap<String, String>,
            files: &BTreeMap<String, Vec<u8>>,
            additional_redactions: &[Vec<u8>],
            working_directory: Option<&Path>,
            timeout: Duration,
        ) -> Result<CommandExecution, String> {
            assert_eq!(command, ["sh", "-c", "echo ok"]);
            assert_eq!(
                environment,
                &BTreeMap::from([("TOKEN".into(), "synthetic-secret".into())])
            );
            assert_eq!(working_directory, None);
            assert!(files.is_empty());
            assert_eq!(additional_redactions, [b"synthetic-secret".to_vec()]);
            assert_eq!(timeout, Duration::from_secs(30));
            Ok(CommandExecution {
                stdout: "ok\n".into(),
                stderr: String::new(),
                exit_code: 0,
                timed_out: false,
                duration: Duration::from_millis(7),
            })
        }
    }

    struct FileCommandExecutor {
        expected_files: BTreeMap<String, Vec<u8>>,
        expected_redactions: Vec<Vec<u8>>,
    }

    struct SecretCommandExecutor;

    impl CommandExecutor for SecretCommandExecutor {
        fn run(
            &self,
            command: &[String],
            environment: &BTreeMap<String, String>,
            files: &BTreeMap<String, Vec<u8>>,
            additional_redactions: &[Vec<u8>],
            working_directory: Option<&Path>,
            timeout: Duration,
        ) -> Result<CommandExecution, String> {
            assert_eq!(command, ["sh", "-c", "echo ok"]);
            assert_eq!(
                environment,
                &BTreeMap::from([
                    ("GITHUB_PASSWORD".into(), "synthetic-secret".into()),
                    ("PLAIN".into(), "literal-value".into()),
                ])
            );
            assert!(files.is_empty());
            assert_eq!(additional_redactions, [b"synthetic-secret".to_vec()]);
            assert_eq!(working_directory, None);
            assert_eq!(timeout, Duration::from_secs(30));
            Ok(CommandExecution {
                stdout: "synthetic-secret\n".into(),
                stderr: "synthetic-secret\n".into(),
                exit_code: 0,
                timed_out: false,
                duration: Duration::from_millis(7),
            })
        }
    }

    impl CommandExecutor for FileCommandExecutor {
        fn run(
            &self,
            command: &[String],
            environment: &BTreeMap<String, String>,
            files: &BTreeMap<String, Vec<u8>>,
            additional_redactions: &[Vec<u8>],
            working_directory: Option<&Path>,
            timeout: Duration,
        ) -> Result<CommandExecution, String> {
            assert_eq!(command, ["sh", "-c", "echo ok"]);
            assert!(environment.is_empty());
            assert_eq!(files, &self.expected_files);
            assert_eq!(additional_redactions, self.expected_redactions);
            assert_eq!(working_directory, None);
            assert_eq!(timeout, Duration::from_secs(30));
            Ok(CommandExecution {
                stdout: "ok\n".into(),
                stderr: String::new(),
                exit_code: 0,
                timed_out: false,
                duration: Duration::from_millis(1),
            })
        }
    }

    #[test]
    fn execute_with_secret_resolves_op_refs_overlays_env_and_masks_outputs() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open temporary vault")
        .write_new_entry(
            "github",
            &Entry {
                path: "github".into(),
                data: EntryData::from([("password".into(), json!("synthetic-secret"))]),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write source-shaped secret entry");
        let config = ReadOnlyRuntimeConfig {
            available_tools: vec!["execute_with_secret".into()],
            can_run_commands: true,
            allowed_executables: vec!["sh".into()],
            allowed_paths: vec!["github".into()],
            ..ReadOnlyRuntimeConfig::default()
        };
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            config,
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(SecretCommandExecutor));
        let arguments = json!({
            "command": ["sh", "-c", "echo ok"],
            "secret_refs": ["op://vault/github/password"],
            "env_vars": {"PLAIN": "literal-value"},
            "timeout": 30
        });

        runtime
            .authorize("execute_with_secret", &arguments)
            .expect("authorized");
        let result = runtime
            .call("execute_with_secret", &arguments)
            .expect("dispatch");
        assert!(!result.is_error, "{}", result.text);
        let output: serde_json::Value = serde_json::from_str(&result.text).expect("JSON result");
        assert_eq!(output["exit_code"], 0);
        assert_eq!(output["duration_ms"], 7);
        assert!(output["stdout"].as_str().unwrap().contains("***"));
        assert!(output["stderr"].as_str().unwrap().contains("***"));
        assert!(!result.text.contains("synthetic-secret"));
    }

    struct RecordingApproval {
        tty: bool,
        answer: ApprovalResult,
        requests: Mutex<Vec<ApprovalRequest>>,
        tty_checks: std::sync::atomic::AtomicUsize,
    }

    impl RecordingApproval {
        fn new(tty: bool, approved: bool, remembered: bool) -> Arc<Self> {
            Arc::new(Self {
                tty,
                answer: ApprovalResult {
                    approved,
                    remembered,
                    error: None,
                },
                requests: Mutex::new(Vec::new()),
                tty_checks: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn requests(&self) -> Vec<ApprovalRequest> {
            self.requests.lock().expect("approval request lock").clone()
        }
    }

    impl ApprovalSeam for RecordingApproval {
        fn is_tty_present(&self) -> bool {
            self.tty_checks
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.tty
        }

        fn request(&self, request: &ApprovalRequest) -> ApprovalResult {
            self.requests
                .lock()
                .expect("approval request lock")
                .push(request.clone());
            self.answer.clone()
        }
    }

    fn api_approval_runtime(
        root: &Path,
        config: ReadOnlyRuntimeConfig,
        approval: Arc<dyn ApprovalSeam>,
        include_entry: bool,
        base_url: String,
    ) -> StoreReadOnlyRuntime {
        let mut config = config;
        config.available_tools = vec!["execute_api_request".into()];
        fs::create_dir_all(root.join("entries")).expect("entries directory");
        fs::write(
            root.join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(root.join("identity.age"), b"fixture marker").expect("identity marker");
        fs::create_dir_all(root.join("templates")).expect("template directory");
        fs::write(
            root.join("templates/fixture.yaml"),
            format!(
                "base_url: {base_url}\nauth_type: bearer\nentry_ref: api-fixture\nallowed_endpoints: [/v1/*]\nallowed_methods: [GET]\nallow_private: true\n"
            ),
        )
        .expect("write synthetic API template");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(
                symvault_store::data_safety::test_support_pre_marked(root),
            ),
            &identity,
        )
        .expect("open temporary API vault");
        if include_entry {
            store
                .write_new_entry(
                    "api-fixture",
                    &Entry {
                        path: "api-fixture".into(),
                        data: EntryData::from([
                            ("credential".into(), json!("fixture-api-token")),
                            (
                                "nested".into(),
                                json!({"long_secret":"fixture-api-token-extra"}),
                            ),
                        ]),
                        ..Entry::default()
                    },
                    &identity,
                )
                .expect("synthetic API credential entry");
        }
        StoreReadOnlyRuntime::open_with_audit(
            root,
            identity,
            config,
            None,
            Some(std::sync::Arc::new(std::sync::Mutex::new(
                symvault_store::audit::open_with_keyring(
                    "review-agent",
                    root,
                    &symvault_core::session::MemoryKeyring::new(),
                    symvault_store::audit::RotationConfig::default(),
                )
                .expect("synthetic audit logger"),
            ))),
        )
        .expect("API runtime")
        .with_approval_seam(approval)
    }

    #[test]
    fn execute_api_request_approval_is_fail_closed_critical_and_queue_first() {
        let no_tty_dir = tempdir().expect("no-TTY API vault");
        let no_tty = RecordingApproval::new(false, true, false);
        let runtime = api_approval_runtime(
            no_tty_dir.path(),
            ReadOnlyRuntimeConfig {
                agent_name: "alice".into(),
                approval_mode: "prompt".into(),
                can_run_commands: true,
                allowed_paths: vec!["*".into()],
                require_approval: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            Arc::clone(&no_tty) as Arc<dyn ApprovalSeam>,
            false,
            "http://127.0.0.1:9".into(),
        );
        assert_eq!(
            runtime
                .call(
                    "execute_api_request",
                    &json!({"template":"fixture","endpoint":"/v1/status"}),
                )
                .unwrap_err(),
            "execute_api_request requires approval but no TTY or GUI dialog available"
        );
        assert!(no_tty.requests().is_empty());

        let denied_dir = tempdir().expect("denied API vault");
        let denied = RecordingApproval::new(true, false, false);
        let runtime = api_approval_runtime(
            denied_dir.path(),
            ReadOnlyRuntimeConfig {
                agent_name: "alice".into(),
                approval_mode: "prompt".into(),
                approval_timeout: Duration::from_secs(73),
                can_run_commands: true,
                allowed_paths: vec!["*".into()],
                require_approval: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            Arc::clone(&denied) as Arc<dyn ApprovalSeam>,
            false,
            "http://127.0.0.1:9".into(),
        );
        assert_eq!(
            runtime
                .call(
                    "execute_api_request",
                    &json!({"template":"fixture","endpoint":"/v1/status"}),
                )
                .unwrap_err(),
            "execute_api_request denied: user did not approve"
        );
        let denied_request = denied.requests().pop().expect("one denied prompt");
        assert_eq!(denied_request.operation, "execute_api_request");
        assert_eq!(denied_request.risk_level, RiskLevel::Critical);
        assert!(!denied_request.can_remember);
        assert_eq!(denied_request.secrets_accessed, 0);
        assert_eq!(denied_request.timeout, Duration::from_secs(73));
        assert_eq!(
            runtime
                .approval_key_counter
                .load(std::sync::atomic::Ordering::Acquire),
            0,
            "denial happens before credential resolution"
        );

        let granted_dir = tempdir().expect("approved API vault");
        let granted = RecordingApproval::new(true, true, false);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("local API listener");
        let address = listener.local_addr().expect("local API address");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept approved API request");
            stream
                // Setup bound, not the behavior under test: generous so load and coverage
                // instrumentation cannot win the race (#1564-#1567).
                .set_read_timeout(Some(Duration::from_secs(30)))
                .expect("bounded API read");
            let mut reader = std::io::BufReader::new(stream.try_clone().expect("clone stream"));
            use std::io::BufRead as _;
            let mut line = String::new();
            reader.read_line(&mut line).expect("read API request line");
            let mut headers = String::new();
            loop {
                line.clear();
                reader
                    .read_line(&mut line)
                    .expect("read API request headers");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                headers.push_str(&line);
            }
            assert!(
                headers
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-api-token"),
                "{headers}"
            );
            let body = r#"{"token":"fixture-api-token","long":"fixture-api-token-extra"}"#;
            use std::io::Write as _;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .expect("write approved API response");
        });
        let runtime = api_approval_runtime(
            granted_dir.path(),
            ReadOnlyRuntimeConfig {
                agent_name: "alice".into(),
                approval_mode: "prompt".into(),
                approval_timeout: Duration::from_secs(73),
                can_run_commands: true,
                allowed_paths: vec!["*".into()],
                require_approval: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            Arc::clone(&granted) as Arc<dyn ApprovalSeam>,
            true,
            format!("http://{address}"),
        );
        let response = runtime
            .call(
                "execute_api_request",
                &json!({"template":"fixture","endpoint":"/v1/status"}),
            )
            .expect("approved API execution");
        assert!(
            response.text.contains("\\\"token\\\":\\\"***\\\""),
            "{}",
            response.text
        );
        assert!(!response.text.contains("fixture-api-token-extra"));
        server.join().expect("join approved API server");
        let granted_request = granted.requests().pop().expect("one granted prompt");
        assert_eq!(granted_request.risk_level, RiskLevel::Critical);
        assert!(!granted_request.can_remember);
        assert_eq!(granted_request.secrets_accessed, 0);
        assert_eq!(granted_request.timeout, Duration::from_secs(73));
        assert_eq!(
            runtime
                .approval_key_counter
                .load(std::sync::atomic::Ordering::Acquire),
            1,
            "the granted prompt increments the API approval counter"
        );

        let queue_dir = tempdir().expect("queued API vault");
        let queue_fake = RecordingApproval::new(false, true, false);
        let queue = Arc::new(ApprovalQueue::default());
        let runtime = api_approval_runtime(
            queue_dir.path(),
            ReadOnlyRuntimeConfig {
                agent_name: "alice".into(),
                approval_mode: "prompt".into(),
                can_run_commands: true,
                allowed_paths: vec!["*".into()],
                require_approval: true,
                ..ReadOnlyRuntimeConfig::default()
            },
            Arc::clone(&queue_fake) as Arc<dyn ApprovalSeam>,
            false,
            "http://127.0.0.1:9".into(),
        )
        .with_approval_queue(Arc::clone(&queue));
        let runtime = Arc::new(runtime);
        let call_runtime = Arc::clone(&runtime);
        let call = std::thread::spawn(move || {
            call_runtime.call(
                "execute_api_request",
                &json!({"template":"fixture","endpoint":"/v1/status"}),
            )
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let pending = loop {
            if let Some(entry) = queue.pending().expect("read pending approvals").first() {
                break entry.clone();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "API approval was not queued"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            pending.request.reason,
            "agent API request requires approval"
        );
        queue
            .deny(&pending.id, "fixture")
            .expect("deny queued API request");
        assert!(
            call.join()
                .expect("join queued API call")
                .unwrap_err()
                .contains("denied by approval device")
        );
        assert!(
            queue_fake.requests().is_empty(),
            "attached queue takes precedence over the TTY seam"
        );
        assert_eq!(
            queue_fake
                .tty_checks
                .load(std::sync::atomic::Ordering::Acquire),
            0
        );
    }

    #[test]
    fn execute_with_secret_environment_names_match_go_unicode_oracle() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../testdata/port/mcp/execute-with-secret.json"
        ))
        .expect("Go oracle fixture");
        let names = &fixture["name_cases"];
        for (input, key) in [
            (("ß", "password"), "sharp_s"),
            (("service²", "password"), "superscript_two"),
            (("serviceⅫ", "password"), "letter_number"),
            (("i\u{0307}", "password"), "combining_uppercase"),
            (("\u{1f80}", "password"), "greek_simple_upper"),
            (("\u{1f88}", "password"), "greek_upper"),
            (("\u{11f04}", "password"), "kawi_letter"),
            (("service\u{11f50}", ""), "kawi_digit"),
            (("\u{1e4d0}", "password"), "nag_mundari_letter"),
            (("\u{31350}", "password"), "han_ext_h_letter"),
            (("9service", ""), "leading_digit"),
            (("", ""), "empty"),
        ] {
            assert_eq!(generate_env_var_name(input.0, input.1), names[key], "{key}");
        }
        let expected_digest = fixture["unicode_name_digest"]
            .as_str()
            .expect("Go exhaustive Unicode digest");
        assert_eq!(expected_digest.len(), 16);
        let mut digest = 0xcbf29ce484222325_u64;
        let mut add = |byte: u8| {
            digest ^= u64::from(byte);
            digest = digest.wrapping_mul(0x100000001b3);
        };
        for code in 0..=0x10ffff_u32 {
            if (0xd800..=0xdfff).contains(&code) {
                continue;
            }
            let character = char::from_u32(code).expect("Unicode scalar");
            for byte in code.to_be_bytes() {
                add(byte);
            }
            let name = generate_env_var_name(&character.to_string(), "");
            for byte in name.bytes().chain(std::iter::once(0)) {
                add(byte);
            }
        }
        assert_eq!(format!("{digest:016x}"), expected_digest);
        let expected_audit = fixture["audit_path"].as_str().expect("Go audit path");
        let actual_audit = execute_with_secret_audit_path(
            &[
                "go".into(),
                "run".into(),
                "<fixture-child-go-source>".into(),
            ],
            &["op://vault/github/password".into()],
            &["testpass123".into()],
            0,
        );
        assert_eq!(actual_audit, expected_audit);
        assert!(!actual_audit.contains("testpass123"));
    }

    #[test]
    fn run_command_is_dispatched_through_the_store_runtime_contract() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open temporary vault")
        .write_new_entry(
            "service",
            &Entry {
                path: "service".into(),
                data: EntryData::from([("token".into(), json!("synthetic-secret"))]),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write source-shaped secret entry");
        let config = ReadOnlyRuntimeConfig {
            available_tools: vec!["run_command".into()],
            can_run_commands: true,
            allowed_executables: vec!["sh".into()],
            allowed_paths: vec!["*".into()],
            ..ReadOnlyRuntimeConfig::default()
        };
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            config,
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(FakeCommandExecutor));
        let arguments = json!({"command":["sh", "-c", "echo ok"], "env":{"TOKEN":"service.token"}});

        runtime
            .authorize("run_command", &arguments)
            .expect("authorized");
        let result = runtime.call("run_command", &arguments).expect("dispatch");
        let output: serde_json::Value = serde_json::from_str(&result.text).expect("JSON result");
        assert_eq!(output["exit_code"], 0);
        assert!(output["stdout"].as_str().unwrap().contains("ok"));
        assert_eq!(output["duration_ms"], 7);
    }

    #[test]
    fn run_command_resolves_and_decodes_file_refs_before_real_executor_boundary() {
        use base64::Engine as _;

        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        let binary = vec![0x50, 0x4b, 0x03, 0x04, 0x00, 0xff, 0x10];
        let encoded = base64::engine::general_purpose::STANDARD.encode(&binary);
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open store")
        .write_new_entry(
            "service",
            &Entry {
                path: "service".into(),
                data: EntryData::from([
                    ("pin".into(), json!("synthetic-file-pin")),
                    ("certificate".into(), json!(encoded)),
                ]),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write source entry");
        let expected_files = BTreeMap::from([
            ("CERT".into(), binary.clone()),
            ("PIN".into(), b"synthetic-file-pin".to_vec()),
        ]);
        let expected_redactions = vec![
            encoded.as_bytes().to_vec(),
            binary,
            b"synthetic-file-pin".to_vec(),
        ];
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["*".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(FileCommandExecutor {
            expected_files,
            expected_redactions,
        }));
        let arguments = json!({
            "command": ["sh", "-c", "echo ok"],
            "files": {
                "PIN": "service.pin",
                "CERT": {"ref": "service.certificate", "encoding": "base64"}
            }
        });

        runtime
            .authorize("run_command", &arguments)
            .expect("authorized");
        let result = runtime.call("run_command", &arguments).expect("dispatch");
        assert!(!result.is_error);
        assert!(result.text.contains("\"exit_code\":0"));
    }

    struct NeverCommandExecutor;

    impl CommandExecutor for NeverCommandExecutor {
        fn run(
            &self,
            _command: &[String],
            _environment: &BTreeMap<String, String>,
            _files: &BTreeMap<String, Vec<u8>>,
            _additional_redactions: &[Vec<u8>],
            _working_directory: Option<&Path>,
            _timeout: Duration,
        ) -> Result<CommandExecution, String> {
            panic!("a refused secret reference must not reach the executor");
        }
    }

    struct SingleFieldCommandExecutor;

    impl CommandExecutor for SingleFieldCommandExecutor {
        fn run(
            &self,
            command: &[String],
            environment: &BTreeMap<String, String>,
            files: &BTreeMap<String, Vec<u8>>,
            additional_redactions: &[Vec<u8>],
            _working_directory: Option<&Path>,
            _timeout: Duration,
        ) -> Result<CommandExecution, String> {
            assert_eq!(command, ["sh", "-c", "echo ok"]);
            assert_eq!(
                environment,
                &BTreeMap::from([("GITHUB_PASSWORD".into(), "synthetic-notary-password".into())]),
                "a bare reference must inject the only field's value, not a map"
            );
            assert!(files.is_empty());
            assert_eq!(
                additional_redactions,
                [b"synthetic-notary-password".to_vec()]
            );
            Ok(CommandExecution {
                stdout: "ok\n".into(),
                stderr: String::new(),
                exit_code: 0,
                timed_out: false,
                duration: Duration::from_millis(1),
            })
        }
    }

    /// #1619: `run_command`'s env map value that names no field must inject the
    /// only field of a one-field entry, never the Go `map[...]` rendering.
    #[test]
    fn run_command_uses_the_only_field_of_a_bare_entry_reference() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open store")
        .write_new_entry(
            "notary",
            &Entry {
                path: "notary".into(),
                data: EntryData::from([("password".into(), json!("synthetic-notary-password"))]),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write single-field entry");
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["*".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(SingleFieldCommandExecutor));
        let arguments =
            json!({"command":["sh", "-c", "echo ok"], "env":{"GITHUB_PASSWORD":"notary"}});

        runtime
            .authorize("run_command", &arguments)
            .expect("authorized");
        let result = runtime.call("run_command", &arguments).expect("dispatch");
        assert!(!result.is_error, "{}", result.text);
        assert!(result.text.contains("\"exit_code\":0"));
    }

    /// #1619: several fields under a bare reference are refused with the field
    /// names only — no value, no `map[...]` — before the executor runs.
    #[test]
    fn run_command_refuses_a_bare_multi_field_reference_without_map_text() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open store")
        .write_new_entry(
            "multi",
            &Entry {
                path: "multi".into(),
                data: EntryData::from([
                    ("password".into(), json!("synthetic-secret")),
                    ("token".into(), json!("synthetic-token")),
                ]),
                ..Entry::default()
            },
            &identity,
        )
        .expect("write multi-field entry");
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["*".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(NeverCommandExecutor));
        let arguments = json!({"command":["sh", "-c", "echo ok"], "env":{"TOKEN":"multi"}});

        runtime
            .authorize("run_command", &arguments)
            .expect("authorized");
        let result = runtime.call("run_command", &arguments).expect("dispatch");
        assert!(result.is_error, "{}", result.text);
        assert!(result.text.contains("names no field"), "{}", result.text);
        assert!(
            result
                .text
                .contains("the entry has fields: password, token"),
            "{}",
            result.text
        );
        assert!(result.text.contains("use multi.<field>"), "{}", result.text);
        assert!(!result.text.contains("synthetic-secret"), "{}", result.text);
        assert!(!result.text.contains("synthetic-token"), "{}", result.text);
        assert!(!result.text.contains("map["), "{}", result.text);
    }

    #[test]
    fn run_command_scope_checks_dotted_bare_entry_fallback() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open store");
        store
            .write_new_entry(
                "allowed/foo",
                &Entry {
                    path: "allowed/foo".into(),
                    data: EntryData::from([("other".into(), json!("inside"))]),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("write candidate entry");
        store
            .write_new_entry(
                "allowed/foo.bar",
                &Entry {
                    path: "allowed/foo.bar".into(),
                    data: EntryData::from([("token".into(), json!("outside"))]),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("write dotted bare entry");
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["allowed/foo".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(FakeCommandExecutor));
        let arguments = json!({
            "command":["sh", "-c", "echo ok"],
            "env":{"TOKEN":"allowed/foo.bar"}
        });

        runtime
            .authorize("run_command", &arguments)
            .expect("base authorization");
        let error = runtime
            .call("run_command", &arguments)
            .expect_err("resolved bare entry is outside the configured scope");
        assert_eq!(
            error,
            "access denied: secret ref path \"allowed/foo.bar\" outside allowed scope"
        );
    }

    #[test]
    fn run_command_files_scope_checks_dotted_bare_entry_fallback() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .expect("open store");
        store
            .write_new_entry(
                "allowed/foo",
                &Entry {
                    path: "allowed/foo".into(),
                    data: EntryData::from([("other".into(), json!("inside"))]),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("write candidate entry");
        store
            .write_new_entry(
                "allowed/foo.bar",
                &Entry {
                    path: "allowed/foo.bar".into(),
                    data: EntryData::from([("token".into(), json!("outside"))]),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("write dotted bare entry");
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["allowed/foo".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(FakeCommandExecutor));
        let arguments = json!({
            "command": ["sh", "-c", "echo ok"],
            "files": {"TOKEN": "allowed/foo.bar"}
        });

        runtime
            .authorize("run_command", &arguments)
            .expect("base authorization");
        let error = runtime
            .call("run_command", &arguments)
            .expect_err("resolved bare entry is outside configured scope");
        assert_eq!(
            error,
            "access denied: secret ref path \"allowed/foo.bar\" outside allowed scope"
        );
    }

    #[test]
    fn run_command_rejects_invalid_files_and_non_string_working_dir() {
        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            symvault_crypto::generate_identity(),
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["*".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .expect("runtime")
        .with_command_executor(Arc::new(FakeCommandExecutor));

        // Expected texts come from the Go recording (ADR 0037 R13).
        let recorded: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/port/mcp/autotype-run-command.json"
        ))
        .expect("Go recording");
        let recorded_text = |name: &str| -> String {
            recorded["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["name"] == name)
                .and_then(|case| case["output"]["text"].as_str())
                .unwrap_or_else(|| panic!("recorded case {name}"))
                .to_owned()
        };
        for (arguments, expected) in [
            (
                json!({"command":["sh", "-c", "echo ok"], "files":"not an object"}),
                recorded_text("run_files_not_object"),
            ),
            (
                json!({"command":["sh", "-c", "echo ok"], "working_dir":true}),
                recorded_text("run_working_dir_not_string"),
            ),
        ] {
            runtime
                .authorize("run_command", &arguments)
                .expect("base authorization");
            let result = runtime
                .call("run_command", &arguments)
                .expect("invalid argument is a tool result error");
            assert!(result.is_error);
            assert_eq!(result.text, expected);
        }
    }

    #[test]
    fn command_timeout_and_denied_environment_match_go_policy_bounds() {
        assert_eq!(parse_command_timeout(None).unwrap(), 30);
        assert_eq!(parse_command_timeout(Some(&json!(1))).unwrap(), 1);
        assert_eq!(parse_command_timeout(Some(&json!("300"))).unwrap(), 300);
        assert_eq!(
            parse_command_timeout(Some(&json!(1.5))).unwrap_err(),
            "argument \"timeout\" must be a whole number of seconds"
        );
        assert_eq!(
            parse_command_timeout(Some(&json!(301))).unwrap_err(),
            "argument \"timeout\" must be between 1 and 300 seconds"
        );
        let names = [
            "PATH".to_owned(),
            "PYTHONPATH".to_owned(),
            "TOKEN".to_owned(),
        ];
        assert_eq!(denied_env_names(names.iter()), ["PATH", "PYTHONPATH"]);
    }

    #[test]
    fn run_file_specs_match_go_string_and_base64_forms() {
        assert_eq!(
            parse_run_file_spec(&json!("service.pin")).unwrap(),
            ("service.pin".into(), "")
        );
        assert_eq!(
            parse_run_file_spec(&json!({"ref":"service.cert","encoding":"base64"})).unwrap(),
            ("service.cert".into(), "base64")
        );
        assert_eq!(
            parse_run_file_spec(&json!({"encoding":"base64"})).unwrap_err(),
            "missing required \"ref\" string"
        );
        assert!(
            parse_run_file_spec(&json!({"ref":"service.cert","encoding":1}))
                .unwrap_err()
                .contains("encoding\" must be a string")
        );
        assert!(
            parse_run_file_spec(&json!({"ref":"service.cert","encoding":"rot13"}))
                .unwrap_err()
                .contains("unsupported encoding")
        );
    }

    #[test]
    fn run_command_evaluates_run_policy_for_secret_ref_path_before_resolution() {
        use symvault_core::policy::{Action, Conditions, Engine, Policy, Rule};

        let directory = tempdir().expect("temporary vault directory");
        fs::create_dir(directory.path().join("entries")).expect("entries directory");
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("vault config");
        fs::write(directory.path().join("identity.age"), b"fixture marker")
            .expect("identity marker");
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            symvault_crypto::generate_identity(),
            ReadOnlyRuntimeConfig {
                agent_name: "agent".into(),
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_paths: vec!["*".into()],
                ..ReadOnlyRuntimeConfig::default()
            },
            Some(Engine::new([Policy {
                version: "1".into(),
                description: "command denial fixture".into(),
                rules: vec![Rule {
                    name: "deny command use".into(),
                    priority: 1,
                    conditions: Conditions {
                        agent_id: "agent".into(),
                        path: "service".into(),
                        action: "run".into(),
                        ..Conditions::default()
                    },
                    action: Action::Deny,
                }],
            }])),
            None,
        )
        .expect("runtime")
        .with_command_executor(Arc::new(FakeCommandExecutor));
        let arguments = json!({
            "command":["sh", "-c", "echo ok"],
            "env":{"TOKEN":"service.token"}
        });

        runtime
            .authorize("run_command", &arguments)
            .expect("base authorization");
        let error = runtime
            .call("run_command", &arguments)
            .expect_err("run policy denies before resolving the missing entry");
        assert_eq!(error, "policy denied by rule \"deny command use\"");
    }
    #[test]
    fn run_command_secret_refs_share_one_resource_allowance() {
        let directory = tempdir().unwrap();
        fs::create_dir(directory.path().join("entries")).unwrap();
        fs::write(
            directory.path().join("config.yaml"),
            b"vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .unwrap();
        fs::write(directory.path().join("identity.age"), b"fixture marker").unwrap();
        let identity = symvault_crypto::generate_identity();
        let data = ["one", "two", "three", "four"].map(|key| {
            (
                key.into(),
                json!("public-fixture".repeat((1024 * 1024) / 14)),
            )
        });
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(directory.path()),
            &identity,
        )
        .unwrap()
        .write_new_entry(
            "control",
            &Entry {
                data: EntryData::from(data),
                ..Default::default()
            },
            &identity,
        )
        .unwrap();
        let runtime = StoreReadOnlyRuntime::open_with_audit(
            directory.path(),
            identity,
            ReadOnlyRuntimeConfig {
                available_tools: vec!["run_command".into()],
                can_run_commands: true,
                allowed_executables: vec!["sh".into()],
                allowed_paths: vec!["*".into()],
                ..Default::default()
            },
            None,
            Some(test_audit(directory.path())),
        )
        .unwrap()
        .with_command_executor(Arc::new(FakeCommandExecutor));
        let environment: serde_json::Map<String, Value> = (0..8)
            .map(|i| (format!("KEY_{i:02}"), json!("control.one")))
            .collect();
        let arguments = json!({"command":["sh","-c","echo ok"],"env":environment});
        runtime.authorize("run_command", &arguments).unwrap();
        let result = runtime.call("run_command", &arguments).unwrap();
        assert!(
            result.is_error,
            "bounded resolution reached the command executor"
        );
        assert!(result.text.contains("vault resource limit exceeded"));
    }

    include!("api_review_tests.rs");
    include!("r19_diagnostics_tests.rs");
}

/// The audit row Go `handleGenerateTOTP` writes for a finished call, or `None`
/// where Go writes none. Success rows name the destination
/// (`generate_totp.clipboard|autotype|return`); a missing clipboard/autotype
/// backend, an invalid destination and `return_code: false` are not audited;
/// a return-path approval refusal is audited by Go's `requireApproval` as
/// `approval.generate_totp_return.denied`; every other failure is
/// `generate_totp` with `ok = false`.
fn generate_totp_audit(result: Result<&ToolCallResult, &String>) -> Option<(String, bool)> {
    let Ok(value) = result else {
        return Some(("generate_totp".into(), false));
    };
    let text = value.text.as_str();
    if value.is_error {
        if text == "clipboard not available"
            || text == "autotype not available on this platform"
            || text.starts_with("invalid destination ")
            || text.starts_with("return_code must be true")
        {
            return None;
        }
        if text == "generate_totp_return denied: approval mode is 'deny'"
            || text == "generate_totp_return requires approval but no TTY or GUI dialog available"
        {
            return Some(("approval.generate_totp_return.denied".into(), false));
        }
        return Some(("generate_totp".into(), false));
    }
    let parsed: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let destination = if parsed.get("destination").and_then(Value::as_str) == Some("clipboard") {
        "clipboard"
    } else if parsed.get("code").is_some() {
        "return"
    } else {
        "autotype"
    };
    Some((format!("generate_totp.{destination}"), true))
}

#[cfg(test)]
mod generate_totp_audit_tests {
    use super::*;

    fn ok(text: &str) -> ToolCallResult {
        ToolCallResult::text(text)
    }

    #[test]
    fn success_rows_name_the_destination_like_go() {
        let clip = ok(r#"{"clipboard_clears_in":30,"destination":"clipboard","success":true}"#);
        let ret = ok(r#"{"code":"123456","expires_at":"2026-01-01T00:00:00Z","period":30}"#);
        let auto = ok(r#"{"success": true}"#);
        assert_eq!(
            generate_totp_audit(Ok(&clip)),
            Some(("generate_totp.clipboard".into(), true))
        );
        assert_eq!(
            generate_totp_audit(Ok(&ret)),
            Some(("generate_totp.return".into(), true))
        );
        assert_eq!(
            generate_totp_audit(Ok(&auto)),
            Some(("generate_totp.autotype".into(), true))
        );
    }

    #[test]
    fn failures_follow_go_audit_rules() {
        for silent in [
            "clipboard not available",
            "autotype not available on this platform",
            "invalid destination \"x\": must be clipboard, autotype, or return",
            "return_code must be true when destination is \"return\"",
        ] {
            assert_eq!(
                generate_totp_audit(Ok(&ToolCallResult::error(silent))),
                None,
                "{silent}"
            );
        }
        assert_eq!(
            generate_totp_audit(Ok(&ToolCallResult::error(
                "generate_totp_return denied: approval mode is 'deny'"
            ))),
            Some(("approval.generate_totp_return.denied".into(), false))
        );
        assert_eq!(
            generate_totp_audit(Ok(&ToolCallResult::error("clipboard copy failed: boom"))),
            Some(("generate_totp".into(), false))
        );
        let denied = String::from("clipboard operations not permitted for this agent");
        assert_eq!(
            generate_totp_audit(Err(&denied)),
            Some(("generate_totp".into(), false))
        );
    }

    /// Structural guard for the S11a inventory: a new full-entry read in the
    /// shipped adapter must come with an explicit reviewed reason, and the two
    /// removed raw reference helpers must not return.
    #[test]
    fn shipped_adapter_exposes_no_raw_full_entry_reads() {
        let source = include_str!("store_adapter.rs");
        let start = source
            .find("impl ReadOnlyStore for StoreReadOnlyAdapter")
            .expect("adapter impl");
        // Only the adapter impl, not trait defaults defined later in the file.
        let end = source[start..].find("\n}\n").expect("end of impl") + start;
        let body = &source[start..end];
        for removed in ["fn ref_at_path(", "fn ref_path("] {
            assert!(!body.contains(removed), "raw helper returned: {removed}");
        }
        for (method, expected) in [
            ("fn list(&self)", 2),
            ("fn get(&self", 2),
            ("fn is_canary(&self", 1),
        ] {
            let count = body.matches(method).count();
            assert_eq!(count, expected, "{method}: unexpected number of ports");
        }
        assert!(
            body.contains("raw value read is disabled")
                && body.contains("raw value listing is disabled"),
            "production raw reads must fail closed"
        );
    }
}
