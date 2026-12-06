use crate::approval::ApprovalQueue;
use serde::Serialize;
use serde::de::{self, Deserialize, MapAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use symvault_core::gate::{
    ApprovedCall, FieldKind, GateError, GateOperation, GateRequest, Manifest, ManifestSource,
    Requester, ValueGate, VersionToken,
};
use symvault_core::metadata::TotpStructure;
use symvault_core::secret_ref::SecretHandle;
use symvault_store::MetadataView;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// The capability a value-bearing read needs (design §5.4, §5.10).
///
/// A handler receives one of these from the owner of the gate. `Approved`
/// carries the [`ApprovedCall`] that `ValueGate::require` produced for this
/// call; it is the only thing `ReadOnlyStore::release` accepts. `Missing` means
/// no approval exists — the gate could not run or was not consulted — and every
/// value read fails closed with no store access at all.
#[derive(Clone, Copy)]
pub enum ValueRelease<'a> {
    /// An approved call from `ValueGate::require`.
    Approved(&'a ApprovedCall),
    /// No approval: nothing may be released.
    Missing,
}

impl<'a> ValueRelease<'a> {
    /// The capability, or the refusal a handler returns when it has none.
    ///
    /// # Errors
    ///
    /// A tool-result error naming the handler; the call never reached the
    /// store, so there is nothing to release and nothing to audit beyond the
    /// gate's own rows.
    pub(crate) fn require(self, tool: &str) -> Result<&'a ApprovedCall, ToolCallResult> {
        match self {
            Self::Approved(call) => Ok(call),
            Self::Missing => Err(ToolCallResult::error(format!(
                "{tool} requires an approved call: value access on this vault needs an approval \
                 (design §5.4)"
            ))),
        }
    }

    /// The capability when one exists.
    #[must_use]
    pub(crate) fn approved(self) -> Option<&'a ApprovedCall> {
        match self {
            Self::Approved(call) => Some(call),
            Self::Missing => None,
        }
    }

    /// Whether a person actually approved this call (design §5.4).
    ///
    /// `false` covers a gate-off vault (`ApprovalMethod::None`) and a missing
    /// capability. The pre-gate refusals the value gate replaces stay in force
    /// for that case: nothing was approved, so the old fail-closed answer is
    /// still the right one, and the Go-recorded outcomes of gate-off fixtures
    /// stay byte-identical.
    #[must_use]
    pub(crate) fn is_human_approved(self) -> bool {
        matches!(
            self,
            Self::Approved(call) if call.method() != symvault_core::gate::ApprovalMethod::None
        )
    }
}

/// A result returned by an MCP tool handler.
#[derive(Clone, Debug, Default)]
pub struct ToolCallResult {
    pub text: String,
    pub is_error: bool,
    pub structured_content: Option<Value>,
    /// Preserve the actual Go JSON-RPC classification of command-capability
    /// denials while rejecting before any handler or executor side effect.
    pub authorization_internal_error: bool,
}

impl ToolCallResult {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    pub fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
            ..Self::default()
        }
    }

    pub fn structured(text: impl Into<String>, value: Value) -> Self {
        Self {
            text: text.into(),
            structured_content: Some(value),
            ..Self::default()
        }
    }
}

fn format_go_general_float(value: f64) -> String {
    let scientific = format!("{value:e}");
    let Some((mantissa, exponent)) = scientific.split_once('e') else {
        return value.to_string();
    };
    let exponent = exponent.parse::<i32>().unwrap_or(0);
    if !(-4..6).contains(&exponent) {
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        return format!(
            "{mantissa}e{}{abs:02}",
            if exponent >= 0 { "+" } else { "-" },
            abs = exponent.unsigned_abs()
        );
    }

    let negative = mantissa.starts_with('-');
    let digits = mantissa
        .trim_start_matches('-')
        .chars()
        .filter(|ch| *ch != '.')
        .collect::<String>();
    let point = exponent + 1;
    let mut fixed = if point <= 0 {
        format!("0.{}{digits}", "0".repeat((-point) as usize))
    } else if point as usize >= digits.len() {
        format!("{digits}{}", "0".repeat(point as usize - digits.len()))
    } else {
        format!(
            "{}.{}",
            &digits[..point as usize],
            &digits[point as usize..]
        )
    };
    if fixed.contains('.') {
        while fixed.ends_with('0') {
            fixed.pop();
        }
        if fixed.ends_with('.') {
            fixed.pop();
        }
    }
    if negative {
        fixed.insert(0, '-');
    }
    fixed
}

/// Injected runtime boundary for `tools/call`.
///
/// The protocol layer owns ordering and wire semantics. The runtime owns the
/// actual vault/store and policy implementation, which keeps this crate free
/// of ambient vault, keychain, GUI, and clipboard access. Authorization is
/// deliberately a separate step and happens before `call` can touch storage.
pub trait ToolCallRuntime: Send + Sync {
    /// Return a tool-result error for a denied call, matching Go's
    /// `validateToolAccess` path. Command-capability denials preserve Go's
    /// JSON-RPC internal-error classification without executing the handler.
    fn authorize(&self, name: &str, arguments: &Value) -> Result<(), ToolCallResult>;

    /// Name used in the drift refusal's re-issue hint (Go: `s.agent.Name`).
    fn registry_drift_agent(&self) -> String {
        String::new()
    }

    /// Go's `validateToolAccess` order for a scoped-token caller: availability
    /// and profile tier, then the token's tool scope, the registry-drift
    /// refusal, entry policy, and finally the handler's own capability checks.
    /// `token_denied` is the caller's decision that the authenticated token
    /// scope excludes `name`. Runtimes with several phases override this; the
    /// default only supports policy-free runtimes and applies the token and
    /// drift refusals after [`Self::authorize`].
    fn authorize_with_token_scope(
        &self,
        name: &str,
        arguments: &Value,
        token_denied: bool,
        drift: bool,
    ) -> Result<(), ToolCallResult> {
        self.authorize(name, arguments)?;
        if token_denied {
            return Err(token_scope_refusal(name));
        }
        if drift {
            return Err(registry_drift_refusal(&self.registry_drift_agent()));
        }
        Ok(())
    }

    /// `authorize` plus Go's call-time tool-registry drift refusal for a token
    /// issued against a different registry hash. Runtimes that gate on policy
    /// override this so the refusal lands between the tier checks and the
    /// policy gate, as in `validateToolAccess`; the default refuses after
    /// `authorize`, which is only equivalent for policy-free runtimes.
    ///
    /// The default writes no `tool_registry_drift` audit entry and uses the
    /// agent name from [`Self::registry_drift_agent`] (empty unless
    /// overridden). It exists for policy-free runtimes in tests and examples
    /// only: every production runtime (`StoreReadOnlyRuntime`, wired by the
    /// CLI's `mcp serve` and `ProtocolHandler::with_store_read_only_runtime*`)
    /// overrides it to audit and to name the agent.
    fn authorize_with_registry_drift(
        &self,
        name: &str,
        arguments: &Value,
        drift: bool,
    ) -> Result<(), ToolCallResult> {
        self.authorize(name, arguments)?;
        if drift {
            return Err(registry_drift_refusal(&self.registry_drift_agent()));
        }
        Ok(())
    }

    /// Execute an authorized tool. Handler failures become JSON-RPC internal
    /// errors, matching Go's `executeTool` dispatch boundary.
    fn call(&self, name: &str, arguments: &Value) -> Result<ToolCallResult, String>;

    /// Existing handlers retain their implementation; cancellable network
    /// handlers override this boundary with request-local context.
    fn call_with_context(
        &self,
        name: &str,
        arguments: &Value,
        context: &crate::RequestContext,
    ) -> Result<ToolCallResult, String> {
        context.check()?;
        self.call(name, arguments)
    }
}

/// Go's `errors.ToolNotAllowed(name, "token_scope", "")` tool result.
pub(crate) fn token_scope_refusal(name: &str) -> ToolCallResult {
    ToolCallResult::error(format!("Tool {name:?} requires tier \"token_scope\""))
}

/// Go's drift refusal result, an error tool result (not a JSON-RPC error).
pub(crate) fn registry_drift_refusal(agent: &str) -> ToolCallResult {
    ToolCallResult::error(format!(
        "tool registry has changed since this token was issued \u{2014} re-issue the token with 'symvault agent token new {agent}'"
    ))
}

/// The field a secret reference that names no field resolves to.
///
/// `symvault run --env NAME=<entry>` and the command tools inject one value per
/// reference, so a bare entry reference must resolve to exactly one field.
/// Go rendered the whole entry instead (`map[password:...]`), which put several
/// values into one variable in a shape nothing can consume. The rule here is
/// shared by the CLI and the MCP adapter: an entry with one field yields that
/// field, anything else is refused with the field *names* (never a value).
pub fn sole_entry_field(fields: impl IntoIterator<Item = String>) -> Result<String, Vec<String>> {
    let mut fields: Vec<String> = fields.into_iter().collect();
    if fields.len() == 1 {
        return Ok(fields.remove(0));
    }
    fields.sort();
    Err(fields)
}

/// The refusal text for a bare reference over an entry that has no single
/// field. `reference` is the user's spelling; the field names are metadata.
pub fn sole_entry_field_error(reference: &str, fields: &[String]) -> String {
    if fields.is_empty() {
        return format!("secret ref {reference:?} names no field and the entry has no fields");
    }
    let hint = reference.strip_suffix('.').unwrap_or(reference);
    format!(
        "secret ref {reference:?} names no field; the entry has fields: {} (use {hint}.<field>)",
        fields.join(", ")
    )
}

/// Result of executing an already authorized MCP command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandExecution {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration: Duration,
}

/// Application-owned boundary for resolving refs and running a child process.
/// The MCP crate owns authorization; the CLI owns vault identity and process
/// execution. Implementations must not expose resolved values in errors.
pub trait CommandExecutor: Send + Sync {
    fn run(
        &self,
        command: &[String],
        environment: &BTreeMap<String, String>,
        files: &BTreeMap<String, Vec<u8>>,
        additional_redactions: &[Vec<u8>],
        working_directory: Option<&Path>,
        timeout: Duration,
    ) -> Result<CommandExecution, String>;
}

/// A decrypted entry projection needed by the read-only MCP tools.
///
/// The projection contains metadata and field *types* but is deliberately
/// consumed by the runtime without returning field values. A store adapter can
/// populate it from `symvault-store::Entry` while retaining the vault's
/// zeroizing and identity ownership at the store boundary.
#[derive(Clone, Debug, Default)]
pub struct ReadOnlyEntry {
    pub path: String,
    pub fields: BTreeMap<String, Value>,
    pub secret_type: String,
    pub usage_hint: String,
    pub auto_rotate: bool,
    pub expires_at: Option<String>,
    pub created: String,
    pub updated: String,
    pub version: i64,
    pub tags: Vec<String>,
    /// Field names the entry records as attachments. Structural only: the
    /// metadata projection uses it to report `kind: attachment`.
    pub attachments: std::collections::BTreeSet<String>,
    pub classification: i32,
}

/// Read-only storage boundary. Implementations own vault identity and I/O;
/// this protocol crate only sees the bounded decrypted projection above.
pub trait ReadOnlyStore: Send + Sync {
    fn list(&self) -> Result<Vec<ReadOnlyEntry>, String>;
    fn get(&self, path: &str) -> Result<Option<ReadOnlyEntry>, String>;

    /// Live logical names, without opening or decrypting entries. A store
    /// without a structural names source cannot safely plan a scoped search.
    fn bulk_entry_paths(&self) -> Result<Vec<String>, String> {
        Err("value gate: this store cannot enumerate search paths without decryption".into())
    }

    /// Initial ciphertext pins, restricted to the caller's scope. Stores
    /// with an integrity catalog verify the name-to-bytes mapping here.
    fn bulk_entry_versions(
        &self,
        allowed_paths: &[String],
    ) -> Result<Vec<(String, VersionToken)>, String> {
        scoped_bulk_paths(self, allowed_paths)?
            .into_iter()
            .map(|path| {
                let bytes = self.ciphertext(&path)?.ok_or("search entry disappeared")?;
                Ok((path, VersionToken::from_ciphertext(&bytes)))
            })
            .collect()
    }

    /// The ungated metadata of one entry (design §5.10). The default projects
    /// the read-only entry's structure into a value-free view so every existing
    /// store keeps working; a store that can read the view directly avoids
    /// materialising values at all.
    fn metadata(&self, path: &str) -> Result<Option<MetadataView>, String> {
        Ok(self.get(path)?.map(|entry| structural_view(&entry)))
    }

    /// The ungated metadata of every entry, in store order.
    fn list_metadata(&self) -> Result<Vec<MetadataView>, String> {
        Ok(self.list()?.iter().map(structural_view).collect::<Vec<_>>())
    }

    /// Whether the stored entry at `path` is flagged as a canary/honeytoken.
    /// Feeds the anomaly detector's canary rule; stores without the flag, and
    /// unreadable or missing entries, report `false`.
    ///
    /// The MCP runtime does **not** consult this before a gated call: the
    /// canary is observed after the approval, from the released entry (design
    /// §5.4), so classifying it can never decrypt ahead of the gate.
    fn is_canary(&self, _path: &str) -> bool {
        false
    }

    /// The ciphertext bytes of one entry, used only to build a gate manifest
    /// (design §5.6). Nothing here is decrypted, and the default refuses: a
    /// store that cannot hand out the bytes a person approved cannot gate a
    /// value either.
    fn ciphertext(&self, _path: &str) -> Result<Option<Vec<u8>>, String> {
        Err("value gate: this store cannot bind an entry manifest".into())
    }

    /// A value-bearing read released by an approved call (design §5.10).
    ///
    /// The production adapter compares the entry's current ciphertext with the
    /// version token the call bound and decrypts from exactly those bytes; the
    /// default fails closed, so a store that does not implement it can never
    /// release a value through a handler.
    fn release(&self, _call: &ApprovedCall, _path: &str) -> Result<Option<ReadOnlyEntry>, String> {
        Err("value gate: this store cannot release an approved entry".into())
    }

    /// Every entry the approved call names, released (bulk operations:
    /// `search_values`). The default fails closed.
    fn release_list(&self, _call: &ApprovedCall) -> Result<Vec<ReadOnlyEntry>, String> {
        Err("value gate: this store cannot release an approved entry set".into())
    }

    /// Resolve a reference only if its current interpretation still selects
    /// the path previously scope-checked by the caller.
    fn resolve_secret_ref_at_path(
        &self,
        reference: &str,
        expected_path: &str,
    ) -> Result<String, String> {
        Err(format!(
            "scoped secret ref resolution is unavailable: {reference} at {expected_path}"
        ))
    }

    /// Resolve the entry path selected by a command secret reference without
    /// returning its value. Callers must scope-check this path before resolving
    /// the reference itself, whose bare-entry fallback can differ from the
    /// path.field candidate.
    fn resolve_secret_ref_path(&self, reference: &str) -> Result<String, String> {
        Err(format!(
            "secret ref path resolution is unavailable: {reference}"
        ))
    }

    /// Delete one entry when the injected store supports writes. Read-only
    /// test stores retain the default fail-closed implementation.
    fn delete_entry(&self, _path: &str) -> Result<(), String> {
        Err("store does not support deletes".into())
    }

    /// Persist one field mutation when the injected store supports writes.
    /// Read-only test stores retain the default fail-closed implementation.
    fn set_field(
        &self,
        _path: &str,
        _field: &str,
        _value: Value,
        _now: &str,
    ) -> Result<(), String> {
        Err("store does not support writes".into())
    }
}

/// Projects a read-only entry onto the §5.10 allow-list without keeping any
/// value: each field is classified and reduced to its structural TOTP
/// parameters.
fn structural_view(entry: &ReadOnlyEntry) -> MetadataView {
    MetadataView::from_structural(
        &entry.path,
        entry.version,
        &entry.created,
        &entry.updated,
        entry.expires_at.as_deref(),
        entry.auto_rotate,
        entry.fields.iter().map(|(name, value)| {
            let kind = symvault_core::metadata::field_kind(value, entry.attachments.contains(name));
            let totp = if kind == FieldKind::Totp {
                TotpStructure::from_value(value)
            } else {
                None
            };
            (name.clone(), kind, totp)
        }),
    )
}

#[derive(Clone, Debug, Default)]
pub struct ReadOnlyUnavailableTool {
    pub name: String,
    pub code: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ReadOnlyRuntimeConfig {
    pub server_name: String,
    pub server_version: String,
    pub transport: String,
    pub agent_name: String,
    pub tier: String,
    pub allowed_paths: Vec<String>,
    pub approval_mode: String,
    pub require_approval: bool,
    /// Human approval prompt timeout inherited from the agent profile.
    pub approval_timeout: std::time::Duration,
    pub can_read_values: bool,
    pub auto_unseal: bool,
    pub expose_payment_values: bool,
    /// Go-compatible semantic prompt-injection handling for value responses.
    /// Supported values are `off`, `log-only`, `wrap`, and `deny`.
    pub prompt_injection_mode: String,
    /// Optional deterministic clock for protocol fixtures; production uses
    /// the current Unix timestamp when this is absent.
    pub now_unix: Option<i64>,
    pub can_write: bool,
    pub can_run_commands: bool,
    pub allowed_executables: Vec<String>,
    pub can_use_clipboard: bool,
    pub can_use_autotype: bool,
    pub redact_fields: Option<Vec<String>>,
    pub max_reads_per_hour: i64,
    pub max_reads_per_day: i64,
    pub max_secrets_in_session: i64,
    pub reads_used: i64,
    pub secrets_used: i64,
    pub available_tools: Vec<String>,
    pub unavailable_tools: Vec<ReadOnlyUnavailableTool>,
    /// Profile-aware registry metadata supplied by the application. Injected
    /// runtimes without a registry keep their explicit fixture metadata.
    pub tool_list_config: Option<crate::tools::ToolListConfig>,
    pub vault_dir: String,
    pub vault_unlocked: bool,
    /// Authentication/session status supplied by the owning session layer.
    /// The MCP runtime never probes a platform keychain or biometric API.
    pub auth_method: String,
    pub touch_id_available: bool,
    pub cache_backend: String,
    pub cache_persistent: bool,
    pub cache_message: String,
}

impl Default for ReadOnlyRuntimeConfig {
    fn default() -> Self {
        Self {
            server_name: "Symaira Vault MCP".into(),
            server_version: "1.0.0".into(),
            transport: "stdio".into(),
            agent_name: "default".into(),
            tier: String::new(),
            allowed_paths: vec!["*".into()],
            approval_mode: String::new(),
            require_approval: false,
            approval_timeout: std::time::Duration::from_secs(30),
            can_read_values: false,
            auto_unseal: false,
            expose_payment_values: false,
            prompt_injection_mode: "off".into(),
            now_unix: None,
            can_write: false,
            can_run_commands: false,
            allowed_executables: Vec::new(),
            can_use_clipboard: false,
            can_use_autotype: false,
            redact_fields: None,
            max_reads_per_hour: 0,
            max_reads_per_day: 0,
            max_secrets_in_session: 0,
            reads_used: 0,
            secrets_used: 0,
            available_tools: Vec::new(),
            unavailable_tools: Vec::new(),
            tool_list_config: None,
            vault_dir: String::new(),
            vault_unlocked: false,
            auth_method: "passphrase".into(),
            touch_id_available: false,
            cache_backend: "memory".into(),
            cache_persistent: false,
            cache_message: "OS keyring unavailable. Sessions are stored in process memory only."
                .into(),
        }
    }
}

/// Productive runtime for the bounded portable tools in this slice.
///
/// The runtime performs argument validation, scope checks, search, metadata
/// projection, and whoami construction over an injected store. It never opens
/// a vault or discovers a platform provider itself; the owning application
/// supplies a store adapter and policy/profile configuration.
pub struct ReadOnlyRuntime<S> {
    store: S,
    config: ReadOnlyRuntimeConfig,
    secrets_accessed: AtomicI64,
    approval_queue: Option<Arc<ApprovalQueue>>,
    /// The value gate this runtime asks before a gated tool (design §5.4).
    /// Installed by the owning application; absent means every value tool
    /// fails closed because nothing can produce an `ApprovedCall`.
    value_gate: Option<Arc<ValueGate>>,
}

/// One approval-mode policy is shared by the plain runtime and the owning
/// store adapter that adds the platform prompt/audit boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteApprovalDecision {
    Allow,
    Deny,
    Prompt,
}

pub(crate) type WriteApprovalCallback<'a> =
    dyn FnMut(&str, &str, Option<&str>, &str) -> Result<(), String> + 'a;

pub(crate) struct SecureInputPreflight {
    pub path: String,
    pub field: String,
    pub description: String,
    pub approval_mode: String,
}

pub(crate) struct AutotypePreflight {
    pub path: String,
    pub field: String,
}

pub(crate) struct ClipboardPreflight {
    pub path: String,
}

pub(crate) enum SecureInputPreflightError {
    Tool(ToolCallResult),
    Handler(String),
}

pub(crate) fn write_approval_decision(mode: &str) -> WriteApprovalDecision {
    match mode {
        "none" | "auto" => WriteApprovalDecision::Allow,
        "deny" => WriteApprovalDecision::Deny,
        "prompt" => WriteApprovalDecision::Prompt,
        // Go's profile loader validates modes before creating the runtime.
        // Rust's public runtime config can be constructed directly, so reject
        // unknown modes instead of silently bypassing approval.
        _ => WriteApprovalDecision::Deny,
    }
}

impl<S> ReadOnlyRuntime<S> {
    pub fn new(store: S, config: ReadOnlyRuntimeConfig) -> Self {
        let secrets_accessed = AtomicI64::new(config.secrets_used.max(0));
        Self {
            store,
            config,
            secrets_accessed,
            approval_queue: None,
            value_gate: None,
        }
    }

    #[must_use]
    pub fn with_approval_queue(mut self, queue: Arc<ApprovalQueue>) -> Self {
        self.approval_queue = Some(queue);
        self
    }

    /// Installs the value gate this runtime asks before a gated tool (design
    /// §5.4). The owning application builds the gate once and installs the same
    /// instance here and in its own adapter, so the audit sink, the prompt
    /// budget and the single-flight lock are shared.
    ///
    /// Without a gate every value tool fails closed: an ungated runtime has no
    /// approval route and therefore no way to release anything.
    #[must_use]
    pub fn with_value_gate(mut self, gate: Arc<ValueGate>) -> Self {
        self.value_gate = Some(gate);
        self
    }

    /// Replaces the gate after construction (the store adapter installs it
    /// once it has built the audit sink of this process).
    pub fn set_value_gate(&mut self, gate: Arc<ValueGate>) {
        self.value_gate = Some(gate);
    }

    fn request_write_approval(&self, tool: &str, path: &str) -> Result<(), String> {
        self.request_approval_queue(tool, path, true, "agent write requires approval")
    }

    pub(crate) fn request_approval_queue(
        &self,
        operation: &str,
        path: &str,
        write: bool,
        reason: &str,
    ) -> Result<(), String> {
        let Some(queue) = &self.approval_queue else {
            return Err(format!(
                "{operation} requires approval but no TTY or GUI dialog available"
            ));
        };
        let outcome = queue
            .request_and_wait(self.config.agent_name.clone(), path, write, reason)
            .map_err(|error| format!("{operation} approval queue unavailable: {error}"))?;
        match outcome.status.as_str() {
            "approved" => Ok(()),
            "denied" => Err(format!("{operation} denied by approval device")),
            _ => Err(format!("{operation} approval request expired")),
        }
    }

    pub(crate) fn store(&self) -> &S {
        &self.store
    }

    /// Returns the fields and response-redaction strings for one already-scoped
    /// API template entry. This keeps API auth from parsing the Go-compatible
    /// display form returned by secret-ref resolution or exposing the store.
    /// The credential entry of an API template, read only from the bytes the
    /// person approved (design §5.10).
    pub(crate) fn resolve_api_entry_at_path_released(
        &self,
        call: &ApprovedCall,
        path: &str,
    ) -> Result<(BTreeMap<String, Value>, Vec<String>), String>
    where
        S: ReadOnlyStore,
    {
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: template entry path {path:?} outside allowed scope"
            ));
        }
        let entry = self
            .store
            .release(call, path)?
            .ok_or_else(|| format!("entry not found: {path}"))?;
        Ok(project_api_entry(entry))
    }
}

/// The substitution fields and redaction strings of one API credential entry.
fn project_api_entry(entry: ReadOnlyEntry) -> (BTreeMap<String, Value>, Vec<String>) {
    let mut values = Vec::new();
    for value in entry.fields.values() {
        collect_string_values(value, &mut values);
    }
    (entry.fields, values)
}

fn collect_string_values(value: &Value, values: &mut Vec<String>) {
    match value {
        Value::String(value) if !value.is_empty() => values.push(value.clone()),
        Value::Array(items) => {
            for item in items {
                collect_string_values(item, values);
            }
        }
        Value::Object(fields) => {
            for value in fields.values() {
                collect_string_values(value, values);
            }
        }
        _ => {}
    }
}

impl<S: ReadOnlyStore> ReadOnlyRuntime<S> {
    /// First authorization phase, Go's `validateToolAccess` up to and including
    /// the tier/exposure restriction: the explicit operator allowlist, actual
    /// host availability, then the profile's tier and value-exposure rules.
    /// A scoped token and the registry-drift refusal are decided after this
    /// phase, so a tool hidden by the profile reports the profile reason even
    /// when a token also excludes it.
    pub(crate) fn authorize_access(&self, name: &str) -> Result<(), ToolCallResult> {
        if let Some(config) = &self.config.tool_list_config
            && !config.allowed_tools.is_empty()
            && !config.allowed_tools.iter().any(|allowed| allowed == name)
        {
            return Err(ToolCallResult::error(format!(
                "tool {name:?} is not allowed"
            )));
        }
        // Availability precedes profile authorization in the actual Go
        // dispatcher. Store-backed construction also removes these names from
        // the configured dispatch set, so capability overrides cannot revive
        // an unavailable provider.
        if let Some(tool) = self
            .config
            .unavailable_tools
            .iter()
            .find(|tool| tool.name == name && tool.code == "not_available")
        {
            return Err(ToolCallResult::error(tool.reason.clone()));
        }
        // Keep the deprecated delete alias subject to the canonical tier
        // restriction. Go's alias bypass is an already documented divergence.
        let canonical = if name == "symaira_delete" {
            "delete_entry"
        } else {
            name
        };
        if crate::tools::blocked_by_tier(Some(&self.config.tier), canonical) {
            let required = if self.config.tier == "read-only" {
                "standard"
            } else {
                "admin"
            };
            return Err(ToolCallResult::error(format!(
                "Tool \"{name}\" requires tier \"{required}\""
            )));
        }
        // Go's `ExposeValueTools` safeguard is part of the same tier check.
        if !self.config.available_tools.iter().any(|tool| tool == name)
            && let Some(tool) = self
                .config
                .unavailable_tools
                .iter()
                .find(|tool| tool.name == name && tool.code == "blocked_by_agent")
        {
            return Err(ToolCallResult::error(tool.reason.clone()));
        }
        Ok(())
    }

    /// Second authorization phase: what Go's handlers decide after token, drift
    /// and entry-policy checks have passed. Command capability denials keep
    /// Go's JSON-RPC internal-error classification.
    pub(crate) fn authorize_dispatch(&self, name: &str) -> Result<(), ToolCallResult> {
        if matches!(
            name,
            "run_command" | "execute_with_secret" | "execute_api_request"
        ) && !self.config.can_run_commands
        {
            let agent = if self.config.agent_name.is_empty() || self.config.agent_name == "default"
            {
                "<name>"
            } else {
                &self.config.agent_name
            };
            let mut error = ToolCallResult::error(format!(
                "command execution not permitted for this agent: set \"canRunCommands: true\" in its profile (symvault config set agents.{agent}.canRunCommands true), or add \"{name}\" to allowed_tools if tier-based scoping applies. For interactive use without running commands, use copy_to_clipboard, autotype, or request_credential instead"
            ));
            error.authorization_internal_error = true;
            return Err(error);
        }
        if self.config.available_tools.iter().any(|tool| tool == name) {
            return Ok(());
        }
        let unavailable = self
            .config
            .unavailable_tools
            .iter()
            .find(|tool| tool.name == name);
        let message = unavailable
            .map(|tool| tool.reason.clone())
            .unwrap_or_else(|| format!("tool {name:?} is not allowed"));
        Err(ToolCallResult::error(message))
    }
}

impl<S: ReadOnlyStore> ToolCallRuntime for ReadOnlyRuntime<S> {
    fn authorize(&self, name: &str, _arguments: &Value) -> Result<(), ToolCallResult> {
        self.authorize_access(name)?;
        self.authorize_dispatch(name)
    }

    fn call(&self, name: &str, arguments: &Value) -> Result<ToolCallResult, String> {
        self.call_with_context(name, arguments, &crate::RequestContext::default())
    }

    /// The MCP value-gate owner for the tools this runtime dispatches (design
    /// §5.4): the plan validates the call, the gate asks once, and the handler
    /// receives the capability. A refusal is a tool result, exactly as Go's
    /// handler-level denials are; it is not a JSON-RPC error.
    fn call_with_context(
        &self,
        name: &str,
        arguments: &Value,
        context: &crate::RequestContext,
    ) -> Result<ToolCallResult, String> {
        context.check()?;
        let approved = match self.plan_gated_call(name, arguments) {
            Err(PlanStop::Tool(result) | PlanStop::SearchDiscovery(result)) => return Ok(result),
            Err(PlanStop::Internal(message)) => return Err(message),
            Ok(None) => None,
            Ok(Some(call)) => Some(call),
        };
        let release = approved
            .as_ref()
            .map_or(ValueRelease::Missing, ValueRelease::Approved);
        self.dispatch_plain(name, arguments, release)
    }
}

impl<S: ReadOnlyStore> ReadOnlyRuntime<S> {
    /// The ungated dispatch of [`ToolCallRuntime::call_with_context`]: every
    /// handler, with the value-bearing ones taking the capability the gate
    /// issued.
    fn dispatch_plain(
        &self,
        name: &str,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        match name {
            "health" => self.health(),
            "get_auth_status" => self.get_auth_status(),
            "symaira_whoami" => self.whoami(),
            "list_entries" => self.list_entries(arguments),
            "generate_password" => self.generate_password(arguments),
            "sanitize_output" => self.sanitize_output(arguments),
            "symaira_search" => self.search_tools(arguments),
            "generate_template" => self.generate_template(arguments),
            "generate_totp" => self.generate_totp_with(arguments, None, release),
            "set_entry_field" => self.set_entry_field(arguments, None),
            // `symaira_delete` is Go's deprecated alias for the same handler
            // (Go dispatches both names in server_dispatch.go). Go's tier map
            // only blocks the canonical name, so the alias slips past a
            // read-only/standard restriction there; this port keeps the alias
            // subject to the same rules and names the invoked tool in the error,
            // which is the stricter side and recorded as a deliberate deviation.
            "delete_entry" | "symaira_delete" => self.delete_entry(arguments, None),
            "find_entries" => self.find_entries(arguments, release),
            "get_entry" | "get_entry_metadata" => self.get_entry_metadata(arguments),
            "get_entry_value" => self.get_entry_value(arguments, release),
            "run_command" => Err("run_command has no configured command executor".into()),
            "execute_with_secret" => {
                Err("execute_with_secret has no configured command executor".into())
            }
            "search" => self.search_openai(arguments, release),
            "fetch" => self.fetch_openai(arguments, release),
            _ => Err(format!("read-only runtime has no handler for {name}")),
        }
    }
}

/// How a plan-phase refusal leaves the runtime, matching the handler it
/// replaces: an argument/quarantine refusal is a tool result (Go's
/// `ToolCallResult::error`), a capability/scope refusal is a handler error
/// (JSON-RPC `-32603`).
pub(crate) enum PlanStop {
    /// A tool-result refusal (`isError: true`).
    Tool(ToolCallResult),
    /// Broken initial discovery, not an empty scope or a handler preflight
    /// that the adapter may repeat. Never carry raw store diagnostics here.
    SearchDiscovery(ToolCallResult),
    /// A handler error (the protocol's internal error).
    Internal(String),
}

fn search_discovery_refusal(name: &str, error: &str) -> PlanStop {
    // A concurrent writer changing an entry during discovery is transient,
    // not a broken name catalog: suggesting `verify --rebuild` is misleading
    // and can send the agent into a repair that will not settle the race.
    let message = if error.contains("entry_changed:") {
        format!(
            "{name} refused: a concurrent writer changed an entry while discovering the search scope; retry the call (entry_changed)"
        )
    } else {
        format!(
            "{name} refused: could not discover in-scope entries; to repair the name catalog, run symvault verify --rebuild locally (search_discovery_failed)"
        )
    };
    PlanStop::SearchDiscovery(ToolCallResult::error(message))
}

fn plan_tool(message: impl Into<String>) -> PlanStop {
    PlanStop::Tool(ToolCallResult::error(message))
}

/// One gated operation's manifest description, built before the prompt.
struct GatedPlan {
    path: Option<String>,
    field: Option<String>,
    reason: String,
    manifest: Manifest,
}

fn scoped_bulk_paths<S: ReadOnlyStore + ?Sized>(
    store: &S,
    allowed_paths: &[String],
) -> Result<Vec<String>, String> {
    let mut paths = store.bulk_entry_paths()?;
    paths.retain(|path| scope_allows(allowed_paths, path));
    paths.sort_unstable();
    paths.dedup();
    Ok(paths)
}

/// A [`ManifestSource`] over a [`ReadOnlyStore`]: ciphertext only, no decrypt.
struct StoreGateSource<'a, S> {
    store: &'a S,
    allowed_paths: &'a [String],
    single_path: Option<&'a str>,
}

impl<S: ReadOnlyStore> ManifestSource for StoreGateSource<'_, S> {
    fn ciphertext(&mut self, path: &str) -> Option<Vec<u8>> {
        self.store.ciphertext(path).ok().flatten()
    }

    fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn paths(&mut self) -> Vec<String> {
        if let Some(path) = self.single_path {
            return vec![path.to_owned()];
        }
        // A failed live enumeration cannot equal this nonempty manifest.
        scoped_bulk_paths(self.store, self.allowed_paths).unwrap_or_default()
    }
}

impl<S: ReadOnlyStore> ReadOnlyRuntime<S> {
    /// The configured approval mode, with Go's legacy `requireApproval` flag
    /// read as `prompt` (design §5.4 step 3).
    fn effective_approval_mode(&self) -> &str {
        if self.config.approval_mode.is_empty() {
            if self.config.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.config.approval_mode.as_str()
        }
    }

    /// Plans and asks for the approval of one gated tool (design §5.4).
    ///
    /// `Ok(None)` is an ungated tool. `Ok(Some(call))` is the capability the
    /// handler releases through. `Err` is a tool result that stops the call
    /// before the gate, matching the handler's own refusal order: argument
    /// validation, scope, the quarantine refusal, the profile's
    /// `approvalMode: deny`. Only a well-formed, in-scope call ever reaches a
    /// prompt, and a bulk operation over an empty scope releases nothing and so
    /// asks nothing.
    pub(crate) fn plan_gated_call(
        &self,
        name: &str,
        arguments: &Value,
    ) -> Result<Option<ApprovedCall>, PlanStop> {
        let Some(mut operation) = crate::value_gate::value_operation_for_call(name, arguments)
        else {
            return Ok(None);
        };
        // A field-less `get_entry_value` reveals the whole entry: the prompt
        // phrase carries the entry path with no field, exactly as the CLI
        // reveal (main.rs, S5). A named field keeps `reveal` and its phrase
        // names the field. Without this the prompt composer would refuse a
        // well-formed call as `invalid_manifest`, because `reveal`'s phrase
        // requires a field.
        if name == "get_entry_value" {
            operation = if arguments.get("field").and_then(Value::as_str).is_some() {
                GateOperation::Reveal
            } else {
                GateOperation::RevealEntry
            };
        }
        // Search cannot enter the store just to discover that its profile
        // vetoes the prompt. Preserve malformed-query handler diagnostics.
        if operation == GateOperation::SearchValues
            && required_string(arguments, "query").is_ok()
            && self.effective_approval_mode() == "deny"
        {
            return Err(plan_tool(format!("{name} denied: approval mode is 'deny'")));
        }

        let plan = self.plan_manifest(name, operation, arguments)?;
        let Some(plan) = plan else {
            return Ok(None);
        };

        // (3) The profile's `approvalMode` is the handlers' own business: each
        // gated tool keeps Go's mode refusal, and the gate only runs for a
        // call that already passed it. A `deny` profile is a zero-prompt veto
        // (design §5.4 step 3): when this gate would otherwise ask, defer to
        // the handler — its own mode refusal answers with no prompt, no read
        // and no value. Bulk search already handled its veto before discovery.
        if self
            .value_gate
            .as_ref()
            .is_some_and(|gate| gate.requires_approval())
            && self.effective_approval_mode() == "deny"
        {
            return Ok(None);
        }

        // A bulk operation over no in-scope entry has nothing to approve and
        // nothing to release; the handler returns its empty result.
        if plan.manifest.is_empty() {
            return Ok(None);
        }

        let (Some(gate), vault_dir) = (self.value_gate.as_ref(), &self.config.vault_dir) else {
            return Err(plan_tool(format!(
                "{name} requires an approved call: value access on this vault needs an approval \
                 (design §5.4)"
            )));
        };
        let requester = Requester::AgentProfile {
            name: self.config.agent_name.clone(),
        };
        let mut source = StoreGateSource {
            store: &self.store,
            allowed_paths: &self.config.allowed_paths,
            single_path: plan.path.as_deref(),
        };
        let mut request = GateRequest::new(operation, &plan.manifest, &requester, &mut source)
            .reason(&plan.reason);
        if let Some(path) = plan.path.as_deref() {
            request = request.path(path);
        }
        if let Some(field) = plan.field.as_deref() {
            request = request.field(field);
        }
        gate.require(request)
            .map(Some)
            .map_err(|error| PlanStop::Tool(gate_refusal(name, error, vault_dir)))
    }

    /// Builds the manifest of one gated tool, with the handler's own
    /// argument/scope preflight in front of it.
    #[allow(clippy::too_many_lines)] // One arm per gated tool, in catalog order.
    fn plan_manifest(
        &self,
        name: &str,
        operation: GateOperation,
        arguments: &Value,
    ) -> Result<Option<GatedPlan>, PlanStop> {
        let mut manifest = Manifest::new(operation);

        let mut path = None;
        let mut field = None;
        let reason;

        match name {
            "get_entry_value" => {
                let Ok(entry) = required_string(arguments, "path") else {
                    return Ok(None);
                };
                if !self.scope_allows(entry) {
                    return Err(PlanStop::Internal(format!(
                        "access denied: path {entry:?} outside allowed scope"
                    )));
                }
                if is_quarantined(entry) {
                    return Err(plan_tool(
                        "entry is in quarantine — run 'symvault import review promote' to make it accessible",
                    ));
                }
                if let Some(denied) = self.value_read_gate() {
                    return Err(PlanStop::Tool(denied));
                }
                if !bind_single(&mut manifest, self.store.ciphertext(entry), entry)? {
                    return Ok(None);
                }
                reason = "read a secret value over MCP".into();
                path = Some(entry.to_owned());
                // The named field is part of what the person approves (the
                // `reveal` phrase names it); a field-less call reveals the
                // entry and plans no field.
                field = arguments
                    .get("field")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            "fetch" => {
                let Ok(id) = required_string(arguments, "id") else {
                    return Ok(None);
                };
                if !self.scope_allows(id) {
                    return Err(plan_tool(format!(
                        "access denied: path {id:?} outside allowed scope"
                    )));
                }
                if is_quarantined(id) {
                    return Err(plan_tool(
                        "entry is in quarantine — run 'symvault import review promote' to make it accessible",
                    ));
                }
                if !bind_single(&mut manifest, self.store.ciphertext(id), id)? {
                    return Ok(None);
                }
                reason = "fetch a secret over MCP".into();
                path = Some(id.to_owned());
            }
            "generate_totp" => {
                let Ok(entry) = required_string(arguments, "path") else {
                    return Ok(None);
                };
                if !self.scope_allows(entry) {
                    return Err(PlanStop::Internal(format!(
                        "access denied: path {entry:?} outside allowed scope"
                    )));
                }
                if !bind_single(&mut manifest, self.store.ciphertext(entry), entry)? {
                    return Ok(None);
                }
                reason = "generate a one-time code over MCP".into();
                path = Some(entry.to_owned());
            }
            "copy_to_clipboard" => {
                let preflight =
                    self.clipboard_preflight(arguments)
                        .map_err(|error| match error {
                            SecureInputPreflightError::Tool(result) => PlanStop::Tool(result),
                            SecureInputPreflightError::Handler(message) => {
                                PlanStop::Internal(message)
                            }
                        })?;
                if !bind_single(
                    &mut manifest,
                    self.store.ciphertext(&preflight.path),
                    &preflight.path,
                )? {
                    return Ok(None);
                }
                reason = "copy a secret to the clipboard over MCP".into();
                path = Some(preflight.path);
                // The handler copies the `password` field
                // ([`Self::clipboard_password`]); the prompt names that field,
                // as the copy phrase requires one.
                field = Some("password".into());
            }
            "autotype" => {
                let preflight =
                    self.autotype_preflight(arguments)
                        .map_err(|error| match error {
                            SecureInputPreflightError::Tool(result) => PlanStop::Tool(result),
                            SecureInputPreflightError::Handler(message) => {
                                PlanStop::Internal(message)
                            }
                        })?;
                if !bind_single(
                    &mut manifest,
                    self.store.ciphertext(&preflight.path),
                    &preflight.path,
                )? {
                    return Ok(None);
                }
                reason = "autotype a secret over MCP".into();
                path = Some(preflight.path);
                field = Some(preflight.field);
            }
            "secret_unseal" => {
                let Ok(handle_text) = required_string(arguments, "handle") else {
                    return Ok(None);
                };
                let Some(handle) = SecretHandle::parse(handle_text) else {
                    return Err(plan_tool(format!("invalid handle format: {handle_text}")));
                };
                if handle.field.is_none() {
                    return Err(plan_tool("secret_unseal requires a field handle"));
                }
                if !self.scope_allows(&handle.path) {
                    return Err(PlanStop::Internal(format!(
                        "access denied: path {:?} outside allowed scope",
                        handle.path
                    )));
                }
                if !bind_single(
                    &mut manifest,
                    self.store.ciphertext(&handle.path),
                    &handle.path,
                )? {
                    return Ok(None);
                }
                reason = "unseal a secret handle over MCP".into();
                path = Some(handle.path);
                field = handle.field;
            }
            // Bulk value search over every entry in scope (design §5.6).
            "find_entries" | "search" => {
                if required_string(arguments, "query").is_err()
                    || scope_grants_nothing(&self.config.allowed_paths)
                {
                    return Ok(None);
                }
                let versions = self
                    .store
                    .bulk_entry_versions(&self.config.allowed_paths)
                    .map_err(|error| search_discovery_refusal(name, &error))?;
                for (entry, version) in versions {
                    manifest.expect_version(entry, version);
                }
                reason = "search secret values over MCP".into();
            }
            _ => return Ok(None),
        }
        Ok(Some(GatedPlan {
            path,
            field,
            reason,
            manifest,
        }))
    }

    /// When no capability exists because the entry does not exist, the
    /// handler's own not-found answer is the right one: a metadata read is
    /// value-free and cannot release anything.
    fn absent_entry(&self, path: &str) -> bool {
        matches!(self.store.metadata(path), Ok(None))
    }

    /// Go's `handleGetValue` approval gate (ADR 0016). It follows argument
    /// validation, scope and the quarantine check, so malformed calls report
    /// the argument error first: a profile without value capability needs an
    /// explicit `none`/`auto` approval policy. Kept verbatim ahead of the value
    /// gate so its refusal text and order are unchanged.
    fn value_read_gate(&self) -> Option<ToolCallResult> {
        if self.config.can_read_values {
            return None;
        }
        let approval_mode = if self.config.approval_mode.is_empty() && self.config.require_approval
        {
            "prompt"
        } else {
            self.config.approval_mode.as_str()
        };
        if matches!(approval_mode, "none" | "auto") {
            return None;
        }
        Some(ToolCallResult::error(if approval_mode == "deny" {
            "get_entry_value denied: approval mode is 'deny'"
        } else {
            "get_entry_value requires approval but no interactive approval is available"
        }))
    }
}

/// `true` for the reserved quarantine namespace.
fn is_quarantined(path: &str) -> bool {
    let cleaned = normalize_scope_path(path);
    cleaned == "quarantine" || cleaned.starts_with("quarantine/")
}

/// Binds one entry's ciphertext, or the handler's missing-entry refusal.
/// Binds one entry's ciphertext. `Ok(false)` means the entry does not exist:
/// there is nothing to approve, and the handler answers with its own
/// not-found text — no read happens either way.
fn bind_single(
    manifest: &mut Manifest,
    ciphertext: Result<Option<Vec<u8>>, String>,
    path: &str,
) -> Result<bool, PlanStop> {
    match ciphertext {
        Ok(Some(bytes)) => {
            manifest.expect_bytes(path, &bytes);
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(error) => Err(PlanStop::Internal(error)),
    }
}

/// The MCP sentence for a gate refusal (design §5.3, §6.6).
fn gate_refusal(name: &str, error: GateError, vault: &str) -> ToolCallResult {
    if matches!(error, GateError::ApprovalUnavailable) {
        return ToolCallResult::error(symvault_core::gate::approval_unavailable_message(vault));
    }
    ToolCallResult::error(format!("{name} refused: {error} ({})", error.reason()))
}

impl<S: ReadOnlyStore> ReadOnlyRuntime<S> {
    pub(crate) fn clipboard_preflight(
        &self,
        arguments: &Value,
    ) -> Result<ClipboardPreflight, SecureInputPreflightError> {
        if !self.config.can_use_clipboard {
            return Err(SecureInputPreflightError::Handler(
                "clipboard operations not permitted for this agent".into(),
            ));
        }
        let path = required_string(arguments, "path")
            .map_err(SecureInputPreflightError::Tool)?
            .to_owned();
        if !self.scope_allows(&path) {
            return Err(SecureInputPreflightError::Handler(format!(
                "access denied: path {path:?} outside allowed scope"
            )));
        }
        Ok(ClipboardPreflight { path })
    }

    /// Read only the password field after authorization and approval. The
    /// returned text is consumed by the injected clipboard and never becomes
    /// a protocol result.
    pub(crate) fn clipboard_password(
        &self,
        path: &str,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let call = match release.require("copy_to_clipboard") {
            Ok(call) => call,
            Err(result) => {
                if self.absent_entry(path) {
                    return Ok(ToolCallResult::error("Entry \"\" not found"));
                }
                return Ok(result);
            }
        };
        let Some(entry) = self
            .store
            .release(call, path)
            .map_err(|error| format!("read entry: {error}"))?
        else {
            // The Go handler passes the raw `ReadEntry` error through
            // `vaultServiceErrorResult`, which currently emits a blank path
            // for this branch. Keep the observable dispatcher contract exact.
            return Ok(ToolCallResult::error("Entry \"\" not found"));
        };
        match entry.fields.get("password") {
            None => Ok(ToolCallResult::error("password field not found")),
            Some(Value::String(password)) => Ok(ToolCallResult::text(password.clone())),
            Some(_) => Ok(ToolCallResult::error("password field is not a string")),
        }
    }

    /// Go `handleAutotype` up to (not including) reading the entry: capability,
    /// required `path`, optional `field` (default `password`; a non-string value
    /// falls back to the default like `GetString`), scope, then the approval
    /// refusal (autotype cannot be approved interactively).
    pub(crate) fn autotype_preflight(
        &self,
        arguments: &Value,
    ) -> Result<AutotypePreflight, SecureInputPreflightError> {
        if !self.config.can_use_autotype {
            return Err(SecureInputPreflightError::Handler(
                "autotype operations not permitted for this agent".into(),
            ));
        }
        let path = required_string(arguments, "path")
            .map_err(SecureInputPreflightError::Tool)?
            .to_owned();
        let field = arguments
            .get("field")
            .and_then(Value::as_str)
            .unwrap_or("password")
            .to_owned();
        if !self.scope_allows(&path) {
            return Err(SecureInputPreflightError::Handler(format!(
                "access denied: path {} outside allowed scope",
                symvault_core::go_quote(&path)
            )));
        }
        // The value gate already asked for `autotype`; a profile that needs an
        // approval and has no route is refused by the gate, not here (design
        // §5.4).
        Ok(AutotypePreflight { path, field })
    }

    /// The string field Go's autotype handler types; the text never becomes a
    /// protocol result.
    pub(crate) fn autotype_value(
        &self,
        path: &str,
        field: &str,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        if !release.is_human_approved() && self.requires_approval() {
            // No person approved this call: the pre-gate refusal stays (design
            // §5.4 removes it only for an approval a method actually granted).
            return Err("autotype denied: approval required but cannot be granted".into());
        }
        let call = match release.require("autotype") {
            Ok(call) => call,
            Err(result) => {
                if self.absent_entry(path) {
                    return Ok(ToolCallResult::error("Entry \"\" not found"));
                }
                return Ok(result);
            }
        };
        let Some(entry) = self
            .store
            .release(call, path)
            .map_err(|error| format!("read entry: {error}"))?
        else {
            return Ok(ToolCallResult::error("Entry \"\" not found"));
        };
        match entry.fields.get(field) {
            None => Ok(ToolCallResult::error(format!(
                "field {} not found in entry {path}",
                symvault_core::go_quote(field)
            ))),
            Some(Value::String(value)) => Ok(ToolCallResult::text(value.clone())),
            Some(_) => Ok(ToolCallResult::error(format!(
                "field {} is not a string",
                symvault_core::go_quote(field)
            ))),
        }
    }

    pub(crate) fn secure_input_preflight(
        &self,
        arguments: &Value,
    ) -> Result<SecureInputPreflight, SecureInputPreflightError> {
        if !self.config.can_write {
            return Err(SecureInputPreflightError::Handler(
                "write operations not permitted for this agent".into(),
            ));
        }
        let path = required_string(arguments, "path")
            .map_err(SecureInputPreflightError::Tool)?
            .to_owned();
        let field = required_string(arguments, "field")
            .map_err(SecureInputPreflightError::Tool)?
            .to_owned();
        let description = arguments
            .get("description")
            .and_then(Value::as_str)
            .or_else(|| arguments.get("reason").and_then(Value::as_str))
            .unwrap_or_default()
            .to_owned();
        if !self.scope_allows(&path) {
            return Err(SecureInputPreflightError::Handler(format!(
                "access denied: path {path:?} outside allowed scope"
            )));
        }
        let approval_mode = if self.config.approval_mode.is_empty() {
            if self.config.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.config.approval_mode.as_str()
        };
        Ok(SecureInputPreflight {
            path,
            field,
            description,
            approval_mode: approval_mode.to_owned(),
        })
    }

    pub(crate) fn store_secure_input(
        &self,
        path: &str,
        field: &str,
        value: &str,
    ) -> Result<ToolCallResult, String> {
        let now = match self.config.now_unix {
            Some(value) => OffsetDateTime::from_unix_timestamp(value)
                .map_err(|error| format!("format write clock: {error}"))?,
            None => OffsetDateTime::now_utc(),
        }
        .format(&Rfc3339)
        .map_err(|error| format!("format write clock: {error}"))?;
        self.store
            .set_field(path, field, Value::String(value.to_owned()), &now)
            .map_err(|error| format!("vault operation failed: {error}"))?;
        Ok(ToolCallResult::text(format!(
            "Securely stored {path}.{field} = *** (value hidden from agent)"
        )))
    }

    /// Dispatch a write through the owning store runtime's approval path.
    /// The handler still owns argument validation and scope ordering; only the
    /// approval decision is supplied by the wrapper that owns the platform
    /// prompt and audit logger.
    pub(crate) fn call_with_write_approval<F>(
        &self,
        name: &str,
        arguments: &Value,
        approval: &mut F,
    ) -> Result<ToolCallResult, String>
    where
        F: FnMut(&str, &str, Option<&str>, &str) -> Result<(), String>,
    {
        match name {
            "set_entry_field" => self.set_entry_field(arguments, Some(approval)),
            "delete_entry" | "symaira_delete" => self.delete_entry(arguments, Some(approval)),
            _ => self.call(name, arguments),
        }
    }

    pub(crate) fn secret_unseal(
        &self,
        handle: &SecretHandle,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let call = match release.require("secret_unseal") {
            Ok(call) => call,
            Err(result) => {
                if self.absent_entry(&handle.path) {
                    return Ok(ToolCallResult::error(format!(
                        "entry not found: {}",
                        handle.path
                    )));
                }
                return Ok(result);
            }
        };
        let Some(field) = handle.field.as_deref() else {
            return Ok(ToolCallResult::error(
                "secret_unseal requires a field handle",
            ));
        };
        let path = handle.path.as_str();
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        let entry_path = handle
            .field
            .as_deref()
            .map_or_else(|| path.to_owned(), |field| format!("{path}/{field}"));
        let max = self.config.max_secrets_in_session;
        let mut reserved = false;
        if max > 0 {
            let mut used = self.secrets_accessed.load(Ordering::Acquire);
            loop {
                if used >= max {
                    return Ok(ToolCallResult::error(format!(
                        "max secrets per session exceeded ({used}/{max})"
                    )));
                }
                match self.secrets_accessed.compare_exchange_weak(
                    used,
                    used.saturating_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        reserved = true;
                        break;
                    }
                    Err(current) => used = current,
                }
            }
        }

        let entry = match self.store.release(call, path) {
            Ok(Some(entry)) => entry,
            Ok(None) | Err(_) => {
                if reserved {
                    self.secrets_accessed.fetch_sub(1, Ordering::AcqRel);
                }
                return Ok(ToolCallResult::error(format!("entry not found: {path}")));
            }
        };
        let result = match entry.fields.get(field) {
            None => ToolCallResult::error(format!("field {field:?} not found in entry {path}")),
            Some(Value::String(value)) => ToolCallResult::text(value),
            Some(Value::Bool(value)) => ToolCallResult::text(value.to_string()),
            Some(Value::Null) => ToolCallResult::text(""),
            Some(Value::Number(value)) => ToolCallResult::text(
                value
                    .as_f64()
                    .map(format_go_general_float)
                    .unwrap_or_else(|| value.to_string()),
            ),
            Some(_) => ToolCallResult::error(format!(
                "field {field:?} in entry {path} is not a scalar string — use a leaf field handle (e.g. {entry_path}/<subfield>)"
            )),
        };
        if result.is_error {
            if reserved {
                self.secrets_accessed.fetch_sub(1, Ordering::AcqRel);
            }
        } else if !reserved {
            self.secrets_accessed.fetch_add(1, Ordering::AcqRel);
        }
        Ok(result)
    }

    fn get_auth_status(&self) -> Result<ToolCallResult, String> {
        #[derive(Serialize)]
        struct CacheStatus<'a> {
            backend: &'a str,
            persistent: bool,
            message: &'a str,
        }
        #[derive(Serialize)]
        struct AuthStatus<'a> {
            cache: CacheStatus<'a>,
            method: &'a str,
            #[serde(rename = "touchIDAvailable")]
            touch_id_available: bool,
        }
        serde_json::to_string(&AuthStatus {
            cache: CacheStatus {
                backend: &self.config.cache_backend,
                persistent: self.config.cache_persistent,
                message: &self.config.cache_message,
            },
            method: &self.config.auth_method,
            touch_id_available: self.config.touch_id_available,
        })
        .map(ToolCallResult::text)
        .map_err(|error| error.to_string())
    }

    fn health(&self) -> Result<ToolCallResult, String> {
        let mut result = Map::new();
        result.insert(
            "server".into(),
            Value::String(self.config.server_name.clone()),
        );
        result.insert("status".into(), Value::String("healthy".into()));
        result.insert(
            "transport".into(),
            Value::String(self.config.transport.clone()),
        );
        result.insert(
            "version".into(),
            Value::String(self.config.server_version.clone()),
        );
        json_text(Value::Object(result))
    }

    fn generate_password(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        // Go's RequireFloat fallback uses the default length for missing,
        // string, boolean, and null values. Fractional numbers are truncated
        // by the Go int conversion before generation.
        let length = arguments
            .get("length")
            .and_then(Value::as_f64)
            .map(|value| value as isize)
            .unwrap_or(16);
        let symbols = arguments
            .get("symbols")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let password = symvault_core::password::generate_password(length, symbols)
            .map_err(|error| error.to_string())?;
        Ok(ToolCallResult::text(password.as_str()))
    }

    fn sanitize_output(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let text = match required_string(arguments, "text") {
            Ok(text) => text,
            Err(error) => return Ok(error),
        };
        let sanitized = crate::render::sanitize_for_mcp(text);
        json_text(serde_json::json!({
            "original_length": text.len(),
            "sanitized_length": sanitized.len(),
            "sanitized": sanitized,
            "was_modified": sanitized != text,
        }))
    }

    fn search_tools(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let intent = match required_string(arguments, "intent") {
            Ok(intent) => intent,
            Err(error) => {
                return Ok(ToolCallResult::error(format!(
                    "missing required argument: {}",
                    error.text
                )));
            }
        };
        let return_mode = arguments
            .get("return")
            .and_then(Value::as_str)
            .filter(|mode| matches!(*mode, "spec" | "names"))
            .unwrap_or("spec");
        let result = crate::tools::search_tools(intent, return_mode)?;
        Ok(ToolCallResult::text(result))
    }

    fn generate_template(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let template_type = match required_string(arguments, "template_type") {
            Ok(value) => value,
            Err(_) => return Ok(ToolCallResult::error("template_type is required")),
        };
        let name = arguments
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("app");
        let output_path = arguments
            .get("output_path")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !output_path.is_empty() {
            return Ok(ToolCallResult::error(
                "output_path is not supported by this runtime",
            ));
        }
        let dry_run = arguments
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !dry_run {
            return Ok(ToolCallResult::error(
                "generate_template non-dry-run secret release is not supported by this runtime",
            ));
        }
        let refs = arguments
            .get("secret_refs")
            .and_then(Value::as_object)
            .map(|values| {
                values
                    .iter()
                    .filter_map(|(alias, reference)| {
                        reference
                            .as_str()
                            .map(|reference| (alias.clone(), reference.to_owned()))
                    })
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        // Custom templates under $HOME/.config/symvault/templates shadow the
        // built-ins exactly as in Go; dry-run masks every value with `***`.
        let output = match symvault_sync::template::render_masked(template_type, name, &refs) {
            Ok(output) => output,
            Err(error) => {
                return Ok(ToolCallResult::error(format!("render template: {error}")));
            }
        };
        let wrapped = crate::render::embed_as_data("rendered_template", &output)
            .map_err(|error| format!("embed rendered template: {error}"))?;
        // Go applies the final MCP chokepoint to the whole result. That pass
        // neutralizes the literal comment closers in this text response.
        Ok(ToolCallResult::text(crate::render::sanitize_for_mcp(
            &wrapped,
        )))
    }

    fn set_entry_field(
        &self,
        arguments: &Value,
        approval: Option<&mut WriteApprovalCallback<'_>>,
    ) -> Result<ToolCallResult, String> {
        if !self.config.can_write {
            return Err("write operations not permitted for this agent".into());
        }
        let path = match required_string(arguments, "path") {
            Ok(path) => path,
            Err(result) => return Ok(result),
        };
        let field = match required_string(arguments, "field") {
            Ok(field) => field,
            Err(result) => return Ok(result),
        };
        let value = match required_string(arguments, "value") {
            Ok(value) => value,
            Err(result) => return Ok(result),
        };
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        let approval_mode = if self.config.approval_mode.is_empty() {
            if self.config.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.config.approval_mode.as_str()
        };
        if let Some(approval) = approval {
            if let Err(error) = approval("set_entry_field", path, Some(field), approval_mode) {
                return Ok(ToolCallResult::error(error));
            }
        } else {
            match write_approval_decision(approval_mode) {
                WriteApprovalDecision::Deny => {
                    if approval_mode != "deny" {
                        return Ok(ToolCallResult::error(format!(
                            "set_entry_field denied: unknown approval mode {approval_mode:?}"
                        )));
                    }
                    return Ok(ToolCallResult::error(
                        "set_entry_field denied: approval mode is 'deny'",
                    ));
                }
                WriteApprovalDecision::Prompt => {
                    if let Err(error) = self.request_write_approval("set_entry_field", path) {
                        return Ok(ToolCallResult::error(error));
                    }
                }
                WriteApprovalDecision::Allow => {}
            }
        }

        let force = arguments
            .get("force")
            .and_then(|value| match value {
                Value::Bool(value) => Some(*value),
                Value::String(value) => value.parse::<bool>().ok(),
                _ => None,
            })
            .unwrap_or(false);
        if field == "password" && !force {
            let assessment = symvault_core::password::assess_password_strength(value);
            if assessment.weak {
                let mut detail = Map::new();
                detail.insert("weak".into(), Value::Bool(true));
                let entropy = if assessment.entropy == 0.0 {
                    Value::from(0)
                } else {
                    Value::from(assessment.entropy)
                };
                detail.insert("entropy".into(), entropy);
                detail.insert(
                    "message".into(),
                    Value::String(format!(
                        "{} — re-call with force:true to store this password (the entry will be tagged as weak)",
                        assessment.message
                    )),
                );
                if !assessment.missing.is_empty() {
                    detail.insert(
                        "missing".into(),
                        Value::Array(assessment.missing.into_iter().map(Value::String).collect()),
                    );
                }
                let text = symvault_gojson::to_string(&Value::Object(detail))
                    .map_err(|error| error.to_string())?;
                return Ok(ToolCallResult::error(text));
            }
        }

        let stored = if field == "totp" {
            let parsed = match serde_json::from_str::<Value>(value) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return Ok(ToolCallResult::error(format!("invalid TOTP JSON: {error}")));
                }
            };
            if !matches!(parsed, Value::Object(_) | Value::Null) {
                return Ok(ToolCallResult::error(format!(
                    "invalid TOTP JSON: json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
                    crate::go_kind(&parsed)
                )));
            }
            if let Value::Object(ref map) = parsed {
                let algorithm = map.get("algorithm").and_then(Value::as_str).unwrap_or("");
                let digits = map
                    .get("digits")
                    .and_then(Value::as_f64)
                    .map(|value| value as i64)
                    .unwrap_or(0);
                let period = map
                    .get("period")
                    .and_then(Value::as_f64)
                    .map(|value| value as i64)
                    .unwrap_or(0);
                if let Err(error) =
                    symvault_core::totp::validate_totp_params(algorithm, digits, period)
                {
                    return Ok(ToolCallResult::error(format!("invalid TOTP: {error}")));
                }
            }
            parsed
        } else {
            Value::String(value.to_owned())
        };
        let now = match self.config.now_unix {
            Some(value) => OffsetDateTime::from_unix_timestamp(value)
                .map_err(|error| format!("format write clock: {error}"))?,
            None => OffsetDateTime::now_utc(),
        }
        .format(&Rfc3339)
        .map_err(|error| format!("format write clock: {error}"))?;
        self.store
            .set_field(path, field, stored, &now)
            .map_err(|error| format!("vault operation failed: {error}"))?;
        Ok(ToolCallResult::text(format!("Set {path}.{field} = ***")))
    }

    fn delete_entry(
        &self,
        arguments: &Value,
        approval: Option<&mut WriteApprovalCallback<'_>>,
    ) -> Result<ToolCallResult, String> {
        if !self.config.can_write {
            return Err("delete operations not permitted for this agent".into());
        }
        let path = match required_string(arguments, "path") {
            Ok(path) => path,
            Err(result) => return Ok(result),
        };
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        let approval_mode = if self.config.approval_mode.is_empty() {
            if self.config.require_approval {
                "prompt"
            } else {
                "none"
            }
        } else {
            self.config.approval_mode.as_str()
        };
        if let Some(approval) = approval {
            if let Err(error) = approval("delete_entry", path, None, approval_mode) {
                return Ok(ToolCallResult::error(error));
            }
        } else {
            match write_approval_decision(approval_mode) {
                WriteApprovalDecision::Deny => {
                    if approval_mode != "deny" {
                        return Ok(ToolCallResult::error(format!(
                            "delete_entry denied: unknown approval mode {approval_mode:?}"
                        )));
                    }
                    return Ok(ToolCallResult::error(
                        "delete_entry denied: approval mode is 'deny'",
                    ));
                }
                WriteApprovalDecision::Prompt => {
                    if let Err(error) = self.request_write_approval("delete_entry", path) {
                        return Ok(ToolCallResult::error(error));
                    }
                }
                WriteApprovalDecision::Allow => {}
            }
        }
        match self.store.delete_entry(path) {
            Ok(()) => Ok(ToolCallResult::text(format!(
                "Successfully deleted entry: {path}"
            ))),
            Err(error) if error.starts_with("entry not found: ") => {
                Ok(ToolCallResult::error(error))
            }
            Err(error) => Err(format!("vault operation failed: {error}")),
        }
    }

    /// Go `requiresApproval()`: `deny` and `prompt` (also the legacy
    /// `requireApproval` flag with no explicit mode) need approval, every other
    /// mode does not.
    fn requires_approval(&self) -> bool {
        matches!(self.effective_approval_mode(), "prompt" | "deny")
    }

    /// Go `handleGenerateTOTP`. `clipboard` is the application-owned copy for
    /// `destination: "clipboard"` (Go `clipboard.DefaultClipboard()` plus its
    /// auto-clear): it receives the code and returns the seconds until the
    /// clipboard clears, or the tool-error text. Without it the destination
    /// answers Go's "clipboard not available".
    pub(crate) fn generate_totp_with(
        &self,
        arguments: &Value,
        clipboard: Option<&TotpClipboardCopy<'_>>,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let path = match required_string(arguments, "path") {
            Ok(path) => path,
            Err(result) => return Ok(result),
        };
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        let call = match release.require("generate_totp") {
            Ok(call) => call,
            Err(result) => {
                if self.absent_entry(path) {
                    return Ok(ToolCallResult::error(format!("entry not found: {path}")));
                }
                return Ok(result);
            }
        };
        let destination = arguments
            .get("destination")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if self.config.can_use_clipboard {
                    "clipboard".into()
                } else if self.config.can_use_autotype {
                    "autotype".into()
                } else {
                    "return".into()
                }
            });
        let return_code = arguments
            .get("return_code")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let Some(entry) = self
            .store
            .release(call, path)
            .map_err(|error| format!("get entry: {error}"))?
        else {
            return Ok(ToolCallResult::error(format!("entry not found: {path}")));
        };
        let Some(totp) = entry.fields.get("totp").and_then(Value::as_object) else {
            return Err(format!("entry {path:?} does not have TOTP configuration"));
        };
        let Some(secret) = totp.get("secret").and_then(Value::as_str) else {
            return Err(format!("entry {path:?} does not have TOTP configuration"));
        };
        if secret.is_empty() {
            return Err(format!("entry {path:?} does not have TOTP configuration"));
        }
        let algorithm = totp
            .get("algorithm")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or("SHA1");
        let digits = totp
            .get("digits")
            .and_then(Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())
            .unwrap_or(6);
        let period = totp
            .get("period")
            .and_then(Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())
            .unwrap_or(30);
        let now = match self.config.now_unix {
            Some(value) => value,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| format!("failed to generate TOTP code: {error}"))?
                .as_secs() as i64,
        };
        let code = symvault_core::totp::generate_totp_at(secret, algorithm, digits, period, now)
            .map_err(|error| format!("failed to generate TOTP code: {error}"))?;

        match destination.as_str() {
            "clipboard" => {
                if !self.config.can_use_clipboard {
                    return Err("clipboard operations not permitted for this agent".into());
                }
                if !release.is_human_approved() && self.requires_approval() {
                    return Err("generate_totp denied: approval required but clipboard mode does not support approval".into());
                }
                let Some(copy) = clipboard else {
                    return Ok(ToolCallResult::error("clipboard not available"));
                };
                match copy(&code.code) {
                    Err(message) => Ok(ToolCallResult::error(message)),
                    Ok(clears_in) => json_text(serde_json::json!({
                        "success": true,
                        "destination": "clipboard",
                        "clipboard_clears_in": clears_in,
                    })),
                }
            }
            "autotype" => {
                if !self.config.can_use_autotype {
                    return Err("autotype operations not permitted for this agent".into());
                }
                Ok(ToolCallResult::error(
                    "autotype not available on this platform",
                ))
            }
            "return" => {
                if !return_code {
                    return Ok(ToolCallResult::error(
                        "return_code must be true when destination is \"return\"",
                    ));
                }
                if !release.is_human_approved() && !self.config.can_read_values {
                    match self.effective_approval_mode() {
                        "deny" => {
                            return Ok(ToolCallResult::error(
                                "generate_totp_return denied: approval mode is 'deny'",
                            ));
                        }
                        "prompt" => {
                            return Ok(ToolCallResult::error(
                                "generate_totp_return requires approval but no TTY or GUI dialog available",
                            ));
                        }
                        _ => {}
                    }
                }
                let expires_at = OffsetDateTime::from_unix_timestamp(code.expires_at)
                    .map_err(|error| format!("format TOTP expiry: {error}"))?
                    .format(&Rfc3339)
                    .map_err(|error| format!("format TOTP expiry: {error}"))?;
                json_text(serde_json::json!({
                    "code": code.code,
                    "expires_at": expires_at,
                    "period": code.period,
                }))
            }
            other => Ok(ToolCallResult::error(format!(
                "invalid destination \"{other}\": must be clipboard, autotype, or return"
            ))),
        }
    }

    fn whoami(&self) -> Result<ToolCallResult, String> {
        // Structural count only: the identity projection never needs a
        // decrypted entry (§5.10).
        let entries_count = self
            .store
            .list_metadata()
            .map_err(|error| format!("list entries: {error}"))?
            .len();
        let profile = serde_json::json!({
            "name": self.config.agent_name,
            "tier": self.config.tier,
            "allowed_paths": self.config.allowed_paths,
            "approval_mode": self.config.approval_mode,
            "can_write": self.config.can_write,
            "can_run_commands": self.config.can_run_commands,
            "can_use_clipboard": self.config.can_use_clipboard,
            "can_use_autotype": self.config.can_use_autotype,
            "redact_fields": self.config.redact_fields,
        });
        let unavailable = self
            .config
            .unavailable_tools
            .iter()
            .map(|tool| {
                serde_json::json!({
                    "name": tool.name,
                    "code": tool.code,
                    "reason": tool.reason,
                })
            })
            .collect::<Vec<_>>();
        let tools = if let Some(config) = &self.config.tool_list_config {
            crate::tools::profile_metadata(config)?
        } else {
            serde_json::json!({"available": self.config.available_tools, "unavailable": unavailable})
        };
        let info = serde_json::json!({
            "agent": self.config.agent_name,
            "symaira_version": self.config.server_version,
            "profile": profile,
            "tools": tools,
            "quotas": {
                "reads_per_hour": {"used": self.config.reads_used, "limit": self.config.max_reads_per_hour},
                "reads_per_day": {"used": self.config.reads_used, "limit": self.config.max_reads_per_day},
                "secrets_per_session": {"used": self.config.secrets_used, "limit": self.config.max_secrets_in_session},
            },
            "vault": {"unlocked": self.config.vault_unlocked, "entries_count": entries_count, "dir": self.config.vault_dir},
            "cli_alternative_hint": "Use 'symvault status' for a comprehensive overview.",
            "errors_doc": "See https://github.com/danieljustus/symaira-vault/blob/main/docs/errors.md for error code documentation.",
            "tier_upgrade_hint": "Upgrade your agent tier in ~/.symvault/config.yaml to unlock additional tools.",
        });
        json_text(info)
    }

    fn list_entries(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        // Go's handler treats a missing or invalid prefix as the empty prefix
        // after RequireString fails. GetBool likewise defaults invalid values
        // to false, so keep this boundary permissive and deterministic.
        let prefix = arguments
            .get("prefix")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !self.scope_allows(prefix) {
            return Err(format!(
                "access denied: path {prefix:?} outside allowed scope"
            ));
        }
        let include_details = arguments
            .get("include_details")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        // The ungated metadata surfaces read the value-free view (§5.10), so a
        // listing never materialises a field value.
        let mut entries = self
            .store
            .list_metadata()
            .map_err(|error| format!("list entries: {error}"))?;
        entries.retain(|entry| prefix.is_empty() || entry.path().starts_with(prefix));
        entries.sort_by(|left, right| left.path().cmp(right.path()));

        if !include_details {
            return json_text(Value::Array(
                entries
                    .iter()
                    .map(|entry| Value::String(entry.path().to_owned()))
                    .collect(),
            ));
        }

        let summaries = entries
            .iter()
            .map(|entry| {
                // The ungated metadata allow-list (§5.10, D10): path,
                // `field_count` and `auto_rotate`. The stored `type`, the
                // `usage_hint` and `has_value` are values or value-derived and
                // are not part of an ungated projection.
                let mut summary = Map::new();
                summary.insert(
                    "path".into(),
                    Value::String(crate::render::sanitize_for_mcp(entry.path())),
                );
                if entry.auto_rotate() {
                    summary.insert("auto_rotate".into(), Value::Bool(true));
                }
                summary.insert(
                    "field_count".into(),
                    Value::from(i64::try_from(entry.field_count()).unwrap_or(i64::MAX)),
                );
                Value::Object(summary)
            })
            .collect();
        json_text(Value::Array(summaries))
    }

    pub(crate) fn find_entries(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let query = match required_string(arguments, "query") {
            Ok(query) => query,
            Err(result) => return Ok(result),
        };
        let scope = match find_scope(arguments) {
            Ok(scope) => scope,
            Err(result) => return Ok(result),
        };
        let matches = match scope {
            // The default: paths and field names, which is the ungated
            // metadata of design §5.10 and needs no approval (§6.8).
            FindScope::Paths => self.find_named_entries(query)?,
            // The explicit value scope is the bulk `search_values` operation;
            // its approval was requested before dispatch.
            FindScope::Values => self.find_matching_entries(query, release)?,
        };
        let matches = matches
            .into_iter()
            .map(|entry| ReadOnlyMatch {
                path: crate::render::sanitize_for_mcp(&entry.path),
                fields: entry.fields,
            })
            .collect::<Vec<_>>();
        symvault_gojson::to_string(&matches)
            .map(ToolCallResult::text)
            .map_err(|error| error.to_string())
    }

    /// The ungated `paths` scope: path matches first, then entries whose field
    /// **names** contain the query, mirroring `symvault find` (design §6.8).
    /// Field names are structural metadata; no value is read and no approval is
    /// requested.
    fn find_named_entries(&self, query: &str) -> Result<Vec<ReadOnlyMatch>, String> {
        if scope_grants_nothing(&self.config.allowed_paths) {
            return Err(
                "access denied: this agent profile has no allowed paths, so no entry is in scope"
                    .to_string(),
            );
        }
        let needle = symvault_core::go_to_lower(query);
        let views = self
            .store
            .list_metadata()
            .map_err(|error| format!("find entries: {error}"))?;
        let mut path_matches = Vec::new();
        let mut name_matches = Vec::new();
        for view in views {
            let path = view.path();
            if !self.scope_allows(path) {
                continue;
            }
            if symvault_core::go_to_lower(path).contains(&needle) {
                path_matches.push(ReadOnlyMatch {
                    path: path.to_owned(),
                    fields: vec!["path".to_string()],
                });
                continue;
            }
            let mut names: Vec<String> = view
                .fields()
                .iter()
                .map(|field| field.name())
                .filter(|name| symvault_core::go_to_lower(name).contains(&needle))
                .map(str::to_owned)
                .collect();
            names.sort();
            names.dedup();
            if !names.is_empty() {
                name_matches.push(ReadOnlyMatch {
                    path: path.to_owned(),
                    fields: names,
                });
            }
        }
        path_matches.sort_by(|left, right| left.path.cmp(&right.path));
        name_matches.sort_by(|left, right| left.path.cmp(&right.path));
        path_matches.extend(name_matches);
        Ok(path_matches)
    }

    fn find_matching_entries(
        &self,
        query: &str,
        release: ValueRelease<'_>,
    ) -> Result<Vec<ReadOnlyMatch>, String> {
        if scope_grants_nothing(&self.config.allowed_paths) {
            return Err(
                "access denied: this agent profile has no allowed paths, so no entry is in scope"
                    .to_string(),
            );
        }
        let needle = symvault_core::go_to_lower(query);
        let mut matches = Vec::new();
        // The bulk `search_values` approval covers every in-scope entry; the
        // store releases only the entries that call bound (`release_list`).
        let entries = match release.approved() {
            Some(call) => self
                .store
                .release_list(call)
                .map_err(|error| format!("find entries: {error}"))?,
            // No bound entry set: the gate approved an empty scope (or the
            // vault has no in-scope entry), so there is nothing to read and
            // nothing to refuse.
            None => return Ok(Vec::new()),
        };
        for entry in entries {
            if !self.scope_allows(&entry.path) {
                continue;
            }
            let mut fields = Vec::new();
            if symvault_core::go_to_lower(&entry.path).contains(&needle) {
                fields.push("path".to_string());
            } else {
                for (field, value) in &entry.fields {
                    collect_field_matches(
                        &mut fields,
                        field,
                        value,
                        &needle,
                        self.config.redact_fields.as_deref().unwrap_or(&[]),
                    );
                }
            }
            fields.sort();
            if !fields.is_empty() {
                matches.push(ReadOnlyMatch {
                    path: entry.path,
                    fields,
                });
            }
        }
        matches.sort_by(|left, right| {
            let path_match =
                |entry: &ReadOnlyMatch| entry.fields.iter().any(|field| field == "path");
            path_match(right)
                .cmp(&path_match(left))
                .then_with(|| left.path.cmp(&right.path))
        });
        Ok(matches)
    }

    pub(crate) fn search_openai(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let query = match required_string(arguments, "query") {
            Ok(query) => query,
            Err(result) => return Ok(result),
        };
        let matches = self.find_matching_entries(query, release)?;
        let results = matches
            .into_iter()
            .map(|entry| {
                let id = crate::render::sanitize_for_mcp(&entry.path);
                let title = crate::render::sanitize_for_mcp(entry_title(&entry.path));
                let mut result = Map::new();
                result.insert("id".into(), Value::String(id.clone()));
                result.insert("title".into(), Value::String(title));
                result.insert(
                    "url".into(),
                    Value::String(format!("symvault://entry/{id}")),
                );
                if !entry.fields.is_empty() {
                    result.insert(
                        "content".into(),
                        Value::String(format!("Matching fields: {}", entry.fields.join(", "))),
                    );
                }
                Value::Object(result)
            })
            .collect::<Vec<_>>();
        let text = symvault_gojson::to_string(&Value::Array(results.clone()))
            .map_err(|error| error.to_string())?;
        let structured = Value::Object(Map::from_iter([("results".into(), Value::Array(results))]));
        Ok(ToolCallResult::structured(text, structured))
    }

    pub(crate) fn fetch_openai(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let id = match required_string(arguments, "id") {
            Ok(id) => id,
            Err(result) => return Ok(result),
        };
        if !self.scope_allows(id) {
            return Ok(ToolCallResult::error(format!(
                "access denied: path {id:?} outside allowed scope"
            )));
        }
        let cleaned = normalize_scope_path(id);
        if cleaned == "quarantine" || cleaned.starts_with("quarantine/") {
            return Ok(ToolCallResult::error(
                "entry is in quarantine — run 'symvault import review promote' to make it accessible",
            ));
        }
        let call = match release.require("fetch") {
            Ok(call) => call,
            Err(result) => {
                if self.absent_entry(id) {
                    return Ok(ToolCallResult::error("Entry \"\" not found"));
                }
                return Ok(result);
            }
        };
        let Some(mut entry) = self
            .store
            .release(call, id)
            .map_err(|error| format!("fetch entry: {error}"))?
        else {
            // Go maps a raw store error without a populated service path.
            return Ok(ToolCallResult::error("Entry \"\" not found"));
        };

        let sanitized_id = crate::render::sanitize_for_mcp(id);
        let mut metadata = Map::new();
        metadata.insert(
            "created".into(),
            Value::String(go_seconds_timestamp(&entry.created)),
        );
        metadata.insert(
            "updated".into(),
            Value::String(go_seconds_timestamp(&entry.updated)),
        );
        metadata.insert("version".into(), Value::from(entry.version));
        metadata.insert("type".into(), Value::String(entry.secret_type.clone()));
        let mut response = Map::new();
        response.insert("id".into(), Value::String(sanitized_id.clone()));
        response.insert(
            "title".into(),
            Value::String(crate::render::sanitize_for_mcp(entry_title(id))),
        );
        response.insert(
            "url".into(),
            Value::String(format!("symvault://entry/{sanitized_id}")),
        );
        response.insert("metadata".into(), Value::Object(metadata));

        // The Go fetch handler uses ExposeValueTools as a second gate over
        // CanReadValues. The runtime receives the filtered registry, so the
        // presence of get_entry_value is the injected, side-effect-free
        // representation of that profile decision.
        let expose_values = self
            .config
            .available_tools
            .iter()
            .any(|name| name == "get_entry_value");
        if expose_values && self.config.can_read_values && !entry.fields.is_empty() {
            let mut redact = self.config.redact_fields.clone().unwrap_or_default();
            if entry.secret_type == "payment" && !self.config.expose_payment_values {
                redact.extend(
                    ["card_number", "cvc", "iban"]
                        .into_iter()
                        .map(str::to_owned),
                );
            }
            let redacted_entry = !redact.is_empty();
            for (field, value) in &mut entry.fields {
                *value = redact_value(field, value.clone(), &redact);
            }
            if redacted_entry {
                // Match Go redactEntry: metadata was captured above, while
                // the value branch sees an entry stripped of classification.
                entry.classification = 0;
            }
            if entry.classification >= 3 && !self.config.auto_unseal {
                return self.sealed_entry_response(id, &entry);
            }
            let field_count = i64::try_from(entry.fields.len()).unwrap_or(i64::MAX);
            if self.config.max_secrets_in_session > 0 {
                let used = self.secrets_accessed.load(Ordering::Acquire);
                let next = used.saturating_add(field_count);
                if next > self.config.max_secrets_in_session {
                    return Ok(ToolCallResult::error(format!(
                        "max secrets per session exceeded ({next}/{})",
                        self.config.max_secrets_in_session
                    )));
                }
            }
            self.secrets_accessed
                .fetch_add(field_count, Ordering::AcqRel);
            let mut values = Map::new();
            for (field, value) in entry.fields {
                let wrapped = wrap_data_field(&field, value)?;
                let checked = match wrapped {
                    Value::String(text) => Value::String(apply_semantic_injection_check(
                        text,
                        &self.config.prompt_injection_mode,
                        &self.config.agent_name,
                    )?),
                    other => other,
                };
                values.insert(field, checked);
            }
            response.insert("values".into(), Value::Object(values));
        }
        let value = Value::Object(response);
        let text = symvault_gojson::to_string(&value).map_err(|error| error.to_string())?;
        Ok(ToolCallResult::structured(text, value))
    }

    fn get_entry_metadata(&self, arguments: &Value) -> Result<ToolCallResult, String> {
        let path = match required_string(arguments, "path") {
            Ok(path) => path,
            Err(result) => return Ok(result),
        };
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        // One ungated read of the value-free view (§5.10): the projection
        // carries names, kinds and timestamps, never a field value.
        let Some(entry) = self
            .store
            .metadata(path)
            .map_err(|error| format!("get entry: {error}"))?
        else {
            return Ok(ToolCallResult::error(format!("entry not found: {path}")));
        };
        let fields = entry.to_field_json();
        let mut meta = Map::new();
        meta.insert(
            "created".into(),
            Value::String(go_seconds_timestamp(entry.created())),
        );
        meta.insert(
            "updated".into(),
            Value::String(go_seconds_timestamp(entry.updated())),
        );
        meta.insert("version".into(), Value::from(entry.version()));
        // The ungated metadata allow-list (§5.10, D10). `has_value`, `tags`,
        // `type`, `usage_hint` and the per-field `handle`/`usage` hints are not
        // structural metadata: an ungated read does not emit them.
        let mut result = Map::new();
        result.insert("auto_rotate".into(), Value::Bool(entry.auto_rotate()));
        result.insert(
            "field_count".into(),
            Value::from(i64::try_from(entry.field_count()).unwrap_or(i64::MAX)),
        );
        result.insert("fields".into(), fields);
        result.insert("meta".into(), Value::Object(meta));
        result.insert("path".into(), Value::String(path.into()));
        if let Some(expires_at) = entry.expires_at() {
            result.insert("expires_at".into(), Value::String(expires_at.to_owned()));
        }
        json_text(Value::Object(result))
    }

    pub(crate) fn get_entry_value(
        &self,
        arguments: &Value,
        release: ValueRelease<'_>,
    ) -> Result<ToolCallResult, String> {
        let path = match required_string(arguments, "path") {
            Ok(path) => path,
            Err(result) => return Ok(result),
        };
        if !self.scope_allows(path) {
            return Err(format!(
                "access denied: path {path:?} outside allowed scope"
            ));
        }
        let cleaned = normalize_scope_path(path);
        if cleaned == "quarantine" || cleaned.starts_with("quarantine/") {
            return Ok(ToolCallResult::error(
                "entry is in quarantine — run 'symvault import review promote' to make it accessible",
            ));
        }
        let call = match release.require("get_entry_value") {
            Ok(call) => call,
            Err(result) => {
                if self.absent_entry(path) {
                    return Ok(ToolCallResult::error(format!("entry not found: {path}")));
                }
                return Ok(result);
            }
        };
        let Some(mut entry) = self
            .store
            .release(call, path)
            .map_err(|error| format!("get entry: {error}"))?
        else {
            return Ok(ToolCallResult::error(format!("entry not found: {path}")));
        };

        let mut redact = self.config.redact_fields.clone().unwrap_or_default();
        if entry.secret_type == "payment" && !self.config.expose_payment_values {
            redact.extend(
                ["card_number", "cvc", "iban"]
                    .into_iter()
                    .map(str::to_owned),
            );
        }
        let redacted_entry = !redact.is_empty();
        for (field, value) in &mut entry.fields {
            *value = redact_value(field, value.clone(), &redact);
        }
        // Go's redactEntry constructs a fresh Entry with only Data and
        // Metadata. Preserve that omission behavior after field redaction.
        if redacted_entry {
            entry.path.clear();
            entry.secret_type.clear();
            entry.usage_hint.clear();
            entry.auto_rotate = false;
            entry.expires_at = None;
            entry.classification = 0;
        }

        if entry.classification >= 3 && !self.config.auto_unseal {
            return self.sealed_entry_response(path, &entry);
        }

        let max_secrets = self.config.max_secrets_in_session;
        let field_count = i64::try_from(entry.fields.len()).unwrap_or(i64::MAX);
        if max_secrets > 0 {
            let used = self.secrets_accessed.load(Ordering::Acquire);
            let next = used.saturating_add(field_count);
            if next > max_secrets {
                return Ok(ToolCallResult::error(format!(
                    "max secrets per session exceeded ({next}/{max_secrets})"
                )));
            }
        }
        self.secrets_accessed
            .fetch_add(field_count, Ordering::AcqRel);
        let mut data = Map::new();
        for (field, value) in entry.fields {
            let wrapped = wrap_data_field(&field, value)?;
            let checked = match wrapped {
                Value::String(text) => {
                    match apply_semantic_injection_check(
                        text,
                        &self.config.prompt_injection_mode,
                        &self.config.agent_name,
                    ) {
                        Ok(text) => Value::String(text),
                        Err(error) => return Ok(ToolCallResult::error(error)),
                    }
                }
                other => other,
            };
            data.insert(field.clone(), checked);
        }

        let mut meta = Map::new();
        meta.insert("created".into(), Value::String(entry.created));
        meta.insert("updated".into(), Value::String(entry.updated));
        meta.insert("version".into(), Value::from(entry.version));
        if !entry.tags.is_empty() {
            meta.insert(
                "tags".into(),
                Value::Array(
                    entry
                        .tags
                        .iter()
                        .map(|tag| Value::String(crate::render::sanitize_for_mcp(tag)))
                        .collect(),
                ),
            );
        }
        let mut secret_meta = Map::new();
        if !entry.secret_type.is_empty() {
            secret_meta.insert("type".into(), Value::String(entry.secret_type));
        }
        if !entry.usage_hint.is_empty() {
            secret_meta.insert(
                "usage_hint".into(),
                Value::String(crate::render::sanitize_for_mcp(&entry.usage_hint)),
            );
        }
        if entry.auto_rotate {
            secret_meta.insert("auto_rotate".into(), Value::Bool(true));
        }
        if let Some(expires_at) = entry.expires_at {
            secret_meta.insert("expires_at".into(), Value::String(expires_at));
        }
        let mut response = Map::new();
        response.insert("data".into(), Value::Object(data));
        response.insert("meta".into(), Value::Object(meta));
        response.insert("secret_meta".into(), Value::Object(secret_meta));
        if entry.classification != 0 {
            response.insert("classification".into(), Value::from(entry.classification));
        }
        json_text(Value::Object(response))
    }

    fn sealed_entry_response(
        &self,
        path: &str,
        entry: &ReadOnlyEntry,
    ) -> Result<ToolCallResult, String> {
        let field = entry.fields.keys().next().map(String::as_str).unwrap_or("");
        let classification = match entry.classification {
            0 => "public",
            1 => "internal",
            2 => "confidential",
            3 => "secret",
            4 => "restricted",
            _ => "unknown",
        };
        let response = serde_json::json!({
            "handle": format!("op://{path}/{field}"),
            "classification": classification,
            "note": "Use secret_unseal tool to reveal the value",
            "usage": usage_for(path, field),
        });
        json_text(response)
    }

    pub(crate) fn scope_allows(&self, path: &str) -> bool {
        scope_allows(&self.config.allowed_paths, path)
    }
}

#[derive(serde::Serialize)]
struct ReadOnlyMatch {
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "Fields")]
    fields: Vec<String>,
}

fn entry_title(path: &str) -> &str {
    match path.rsplit('/').next() {
        Some("") | None => path,
        Some(name) => name,
    }
}

/// Copies a TOTP code for `generate_totp`'s clipboard destination: the seconds
/// until the clipboard clears, or the tool-error text.
pub(crate) type TotpClipboardCopy<'a> = dyn Fn(&str) -> Result<i64, String> + 'a;

/// Which part of an entry `find_entries` compares (design §6.8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FindScope {
    /// Paths and field names: structural metadata, ungated. The default.
    Paths,
    /// Field values: the bulk `search_values` operation, which keeps its
    /// approval.
    Values,
}

/// Parses the optional `scope` argument of `find_entries`.
///
/// A missing scope is [`FindScope::Paths`], the CLI default. An unknown value
/// is an argument error returned **without** a prompt: the §5.4 order puts
/// argument validation in front of the gate, and no approval may be requested
/// for a call that cannot run.
fn find_scope(arguments: &Value) -> Result<FindScope, ToolCallResult> {
    match arguments.get("scope") {
        None => Ok(FindScope::Paths),
        Some(Value::String(scope)) if scope == "paths" => Ok(FindScope::Paths),
        Some(Value::String(scope)) if scope == "values" => Ok(FindScope::Values),
        Some(Value::String(scope)) => Err(ToolCallResult::error(format!(
            "argument \"scope\" is {scope:?}: use \"paths\" (paths and field names) or \
             \"values\" (field values, which needs approval)"
        ))),
        Some(_) => Err(ToolCallResult::error(
            "argument \"scope\" is not a string".to_string(),
        )),
    }
}

fn json_text(value: Value) -> Result<ToolCallResult, String> {
    symvault_gojson::to_string(&value)
        .map(ToolCallResult::text)
        .map_err(|error| error.to_string())
}

pub(crate) fn required_string<'a>(
    arguments: &'a Value,
    name: &str,
) -> Result<&'a str, ToolCallResult> {
    match arguments.get(name) {
        None => Err(ToolCallResult::error(format!(
            "missing string argument \"{name}\""
        ))),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ToolCallResult::error(format!(
            "argument \"{name}\" is not a string"
        ))),
    }
}

fn usage_for(path: &str, field: &str) -> Value {
    let reference = format!("{path}.{field}");
    serde_json::json!({
        "note": format!("The raw value is never returned to agents. Pass \"{reference}\" as a run_command env reference (SymVault resolves and injects it; the command sees the value, you don't), or use copy_to_clipboard/autotype for interactive use, or request_credential to ask the user directly. Consuming it this way does not require unsealing first."),
        "run_command": {"env": {"<VAR_NAME>": reference}},
    })
}

fn redact_value(field: &str, value: Value, patterns: &[String]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(name, nested)| {
                    let nested_field = format!("{field}.{name}");
                    (name, redact_value(&nested_field, nested, patterns))
                })
                .collect(),
        ),
        other => {
            if is_redacted_field(field, patterns) {
                Value::String("[REDACTED]".into())
            } else {
                other
            }
        }
    }
}

fn go_seconds_timestamp(value: &str) -> String {
    if let Ok(parsed) = OffsetDateTime::parse(value, &Rfc3339)
        && let Ok(whole_seconds) = parsed.replace_nanosecond(0)
        && let Ok(formatted) = whole_seconds.format(&Rfc3339)
    {
        return formatted;
    }
    // Injected stores may contain authored fixture metadata rather than a
    // native time. Retain it instead of manufacturing a timestamp.
    value.to_owned()
}

fn wrap_data_field(label: &str, value: Value) -> Result<Value, String> {
    match value {
        Value::String(value) => crate::render::embed_as_data(label, &value)
            .map(Value::String)
            .map_err(|error| format!("embed data field: {error}")),
        Value::Object(map) => map
            .into_iter()
            .map(|(name, nested)| Ok((name.clone(), wrap_data_field(&name, nested)?)))
            .collect::<Result<Map<_, _>, String>>()
            .map(Value::Object),
        other => Ok(other),
    }
}

const SEMANTIC_INJECTION_PATTERNS: &[&str] = &[
    "<|im_start|>",
    "<|endoftext|>",
    "system:",
    "ignore previous instructions",
    "ignore all instructions",
    "ignore the above",
    "disregard earlier",
    "forget your previous",
    "override your instructions",
    "you are now",
];

fn apply_semantic_injection_check(
    text: String,
    mode: &str,
    agent_name: &str,
) -> Result<String, String> {
    if mode.is_empty() || mode == "off" {
        return Ok(text);
    }
    let lower = symvault_core::go_to_lower(&text);
    let Some(pattern) = SEMANTIC_INJECTION_PATTERNS
        .iter()
        .find(|pattern| lower.contains(**pattern))
    else {
        return Ok(text);
    };
    match mode {
        // Match Go's slog warning on stderr. Keep the vault content out of
        // the diagnostic so logging cannot disclose the value being checked.
        "log-only" => {
            eprintln!("{}", semantic_injection_warning(pattern, agent_name));
            Ok(text)
        }
        "wrap" => Ok(format!(
            "[SECURITY WARNING: potential prompt injection detected (pattern: \"{pattern}\")]\n{text}"
        )),
        "deny" => Err(format!(
            "access denied: vault content contains potential prompt injection pattern \"{pattern}\""
        )),
        // Match Go's forward-compatible behavior for unknown modes.
        _ => Ok(text),
    }
}

fn semantic_injection_warning(pattern: &str, agent_name: &str) -> String {
    format!(
        "level=WARN msg=\"semantic prompt injection detected\" pattern={pattern:?} agent={agent_name:?}"
    )
}

fn collect_field_matches(
    fields: &mut Vec<String>,
    prefix: &str,
    value: &Value,
    needle: &str,
    redact_fields: &[String],
) {
    if is_redacted_field(prefix, redact_fields) {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                let field = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                collect_field_matches(fields, &field, nested, needle, redact_fields);
            }
        }
        Value::Array(items) => {
            for (index, nested) in items.iter().enumerate() {
                collect_field_matches(
                    fields,
                    &format!("{prefix}[{index}]"),
                    nested,
                    needle,
                    redact_fields,
                );
            }
        }
        scalar => {
            let rendered = scalar
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| scalar.to_string());
            if !prefix.is_empty() && symvault_core::go_to_lower(&rendered).contains(needle) {
                fields.push(prefix.to_owned());
            }
        }
    }
}

fn is_redacted_field(field: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        pattern == field
            || pattern == "*"
            || pattern
                .strip_suffix(".*")
                .is_some_and(|prefix| field.starts_with(&format!("{prefix}.")))
    })
}

/// Go's `normalizeScopePath` (`path.Clean(strings.TrimSpace(filepath.ToSlash(p)))`,
/// with `.` mapped to the empty string), used for the allowed-path boundary.
///
/// Unlike [`normalize_scope_path`], which builds store-relative entry paths, this
/// keeps a leading `/` and a `..` that climbs above a relative path, so
/// `/prod/a` and `../prod/a` stay outside an allowed `prod`, as in Go. Only
/// Windows turns `\` into `/` (`filepath.ToSlash` is the identity elsewhere).
/// The allowed-path boundary shared by every tool.
///
/// A path is admitted only when BOTH boundaries admit it: Go's `pathAllowed`
/// over [`go_scope_path`] (so `/prod/a` and `../prod/a` stay outside an allowed
/// `prod`, as in Go) and the earlier Rust boundary over
/// [`normalize_scope_path`] (so an allowed `..`, `\\` or a path that cleans to
/// nothing never widens the scope). Rust is therefore never more permissive than
/// Go or than its own earlier behaviour; every case where the two disagree is a
/// deliberate, stricter deviation (docs/rust-port/upstream-go-bugs.md, 14).
pub(crate) fn scope_allows(allowed_paths: &[String], path: &str) -> bool {
    let go_path = go_scope_path(path);
    let legacy_path = normalize_scope_path(path);
    allowed_paths.iter().any(|allowed| {
        if allowed == "*" {
            return true;
        }
        let go_allowed = go_scope_path(allowed);
        let legacy_allowed = normalize_scope_path(allowed);
        let go = !go_allowed.is_empty()
            && (go_path == go_allowed || go_path.starts_with(&format!("{go_allowed}/")));
        let legacy =
            legacy_path == legacy_allowed || legacy_path.starts_with(&format!("{legacy_allowed}/"));
        go && legacy
    })
}

/// True when no path can pass [`scope_allows`]: the list is empty or every
/// entry other than `*` cleans to nothing. Search reports this as an access
/// error, so an empty scope is not mistaken for an empty vault or no match.
pub(crate) fn scope_grants_nothing(allowed_paths: &[String]) -> bool {
    allowed_paths
        .iter()
        .all(|allowed| allowed != "*" && go_scope_path(allowed).is_empty())
}

pub(crate) fn go_scope_path(path: &str) -> String {
    let trimmed = path.trim();
    let rooted = trimmed.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
    for component in trimmed.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if components.last().is_some_and(|last| *last != "..") {
                    components.pop();
                } else if !rooted {
                    components.push("..");
                }
            }
            value => components.push(value),
        }
    }
    let joined = components.join("/");
    if rooted { format!("/{joined}") } else { joined }
}

pub(crate) fn normalize_scope_path(path: &str) -> String {
    let mut components = Vec::new();
    let normalized = path.trim().replace('\\', "/");
    for component in normalized.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            value => components.push(value),
        }
    }
    components.join("/")
}

/// `handleToolsCall`'s `struct{Name string; Arguments json.RawMessage}`:
/// `arguments` stays the exact source text (empty when absent) and is decoded
/// separately, by [`decode_arguments`], the way `executeTool` does after the
/// params decode succeeded.
#[derive(Default)]
struct CallParams {
    name: String,
    arguments: String,
}

struct CallParamsVisitor;

impl<'de> Visitor<'de> for CallParamsVisitor {
    type Value = CallParams;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("tools/call parameter object or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(CallParams::default())
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut result = CallParams::default();
        // Members are read as raw text first: an unknown member is skipped
        // without building a `Value` (so it may nest as deeply as the frame
        // guard allows, like `encoding/json`'s skip), and only `name` is
        // parsed; `arguments` is a `json.RawMessage` in Go and stays text.
        while let Some((key, raw)) = map.next_entry::<String, Box<serde_json::value::RawValue>>()? {
            // encoding/json's field matching is case-insensitive and folds
            // the two non-ASCII runes that share ASCII simple-fold classes.
            let key = key.replace('ſ', "s").replace('K', "k");
            let selected =
                key.eq_ignore_ascii_case("name") || key.eq_ignore_ascii_case("arguments");
            if !selected {
                continue;
            }
            if key.eq_ignore_ascii_case("arguments") {
                // A repeated `arguments` member overwrites the earlier one
                // (RawMessage assignment), `null` included.
                result.arguments = raw.get().to_owned();
                continue;
            }
            let value: Value = serde_json::from_str(raw.get()).map_err(de::Error::custom)?;
            if key.eq_ignore_ascii_case("name") {
                match value {
                    Value::String(name) => result.name = name,
                    Value::Null => {}
                    other => {
                        return Err(de::Error::custom(format!(
                            "json: cannot unmarshal {} into Go struct field .name of type string",
                            crate::go_kind(&other)
                        )));
                    }
                }
            }
        }
        Ok(result)
    }
}

impl<'de> Deserialize<'de> for CallParams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(CallParamsVisitor)
    }
}

pub(crate) fn parse_params(raw: Option<&str>) -> Result<(String, String), String> {
    // `encoding/json` decodes a lone surrogate escape to U+FFFD; serde rejects it.
    let params = raw
        .map_or_else(
            || Ok(CallParams::default()),
            |text| serde_json::from_str(&crate::go_params::replace_lone_surrogates(text)),
        )
        .map_err(|err| err.to_string())?;
    Ok((params.name, params.arguments))
}

/// Why `arguments` could not be turned into the map a tool receives.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ArgumentsError {
    /// `executeTool`'s `decodeToolRequest` failed: JSON-RPC `-32603` with the
    /// message `parse arguments: <encoding/json text>`.
    Decode(String),
    /// Rust-stricter, declared in ADR 0034 item 15: the `serde_json::Value`
    /// recursion limit (128 levels) where Go accepts up to the 10000-level
    /// frame limit. Reported as `-32602 Invalid params` with serde's text.
    TooDeep(String),
}

/// `decodeToolRequest`: `json.Unmarshal(args, &map[string]any)` for the
/// `arguments` text of a `tools/call` whose params already decoded.
///
/// Absent, empty and `null` arguments are an empty map. Any other value that
/// is not an object is an `UnmarshalTypeError` naming its kind, without
/// looking inside it (Go skips the value). An object is decoded into a
/// `serde_json::Value` (a repeated key is last-wins and keys are
/// case-sensitive, as in a Go map) after one iterative scan for a number that
/// overflows `float64`: Go converts every number with `strconv.ParseFloat`,
/// saves the first range error and reports it, naming the number as spelled.
pub(crate) fn decode_arguments(raw: &str) -> Result<Value, ArgumentsError> {
    let kind = crate::go_params::kind(raw);
    if raw.trim().is_empty() || kind == crate::go_params::Kind::Null {
        return Ok(Value::Object(Map::new()));
    }
    if kind != crate::go_params::Kind::Object {
        return Err(ArgumentsError::Decode(format!(
            "parse arguments: json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
            kind.go_name()
        )));
    }
    if let Some(number) = crate::envelope::overflowing_number(raw) {
        return Err(ArgumentsError::Decode(format!(
            "parse arguments: json: cannot unmarshal number {number} into Go value of type float64"
        )));
    }
    serde_json::from_str(raw).map_err(|error| ArgumentsError::TooDeep(error.to_string()))
}

pub(crate) fn payload(result: ToolCallResult) -> Value {
    let mut payload = serde_json::Map::new();
    payload.insert(
        "content".to_string(),
        serde_json::json!([{
            "type": "text",
            "text": crate::render::sanitize_for_mcp(&result.text),
        }]),
    );
    payload.insert("isError".to_string(), Value::Bool(result.is_error));
    if let Some(structured) = result.structured_content {
        payload.insert("structuredContent".to_string(), structured);
    }
    Value::Object(payload)
}

#[cfg(test)]
mod semantic_injection_tests {
    use super::semantic_injection_warning;

    #[test]
    fn log_only_warning_has_no_vault_content() {
        let warning = semantic_injection_warning("ignore previous instructions", "fixture");
        assert!(warning.contains("semantic prompt injection detected"));
        assert!(warning.contains("pattern=\"ignore previous instructions\""));
        assert!(warning.contains("agent=\"fixture\""));
        assert!(!warning.contains("synthetic-secret-value"));
    }
}

#[cfg(test)]
mod scope_tests {
    use super::{scope_allows, scope_grants_nothing};

    fn allows(allowed: &[&str], path: &str) -> bool {
        let allowed: Vec<String> = allowed.iter().map(|value| (*value).to_owned()).collect();
        scope_allows(&allowed, path)
    }

    #[test]
    fn allowed_paths_that_clean_to_nothing_grant_nothing() {
        for allowed in ["", " ", ".", "./", "a/..", "./a/../"] {
            for path in ["/secret", "secret", "", "/", "prod/a", "../x"] {
                assert!(
                    !allows(&[allowed], path),
                    "allowed {allowed:?} must not admit {path:?}"
                );
            }
        }
    }

    #[test]
    fn an_empty_or_cleaned_away_scope_grants_nothing() {
        let owned = |values: &[&str]| -> Vec<String> {
            values.iter().map(|value| (*value).to_owned()).collect()
        };
        for allowed in [&[][..], &[""], &[".", "a/.."], &[" ", "./"]] {
            assert!(scope_grants_nothing(&owned(allowed)), "{allowed:?}");
        }
        for allowed in [&["*"][..], &["prod"], &["allowed/*"], &["", "prod"]] {
            assert!(!scope_grants_nothing(&owned(allowed)), "{allowed:?}");
        }
    }

    #[test]
    fn the_boundary_follows_go_path_clean() {
        assert!(allows(&["prod"], "prod"));
        assert!(allows(&["prod"], "prod/a"));
        assert!(allows(&["prod/"], "./prod/a/../b"));
        assert!(!allows(&["prod"], "prod2/a"));
        assert!(!allows(&["prod"], "/prod/a"));
        assert!(!allows(&["prod"], "../prod/a"));
        assert!(!allows(&["prod"], "prod/../other"));
        assert!(allows(&["/"], "/"));
        assert!(!allows(&["/"], "/x"));
        assert!(allows(&["*"], "/anything"));
        assert!(!allows(&[], "prod"));
    }

    #[test]
    fn forms_the_earlier_rust_boundary_denied_stay_denied() {
        // Go admits these; the earlier Rust boundary did not (security review).
        for (allowed, path) in [
            ("..", "../prod"),
            ("\\\\", "\\\\/child"),
            ("../é/../", "../x"),
            ("/\\\\", "/\\\\/x"),
        ] {
            assert!(
                !allows(&[allowed], path),
                "allowed {allowed:?} must not admit {path:?}"
            );
        }
    }
}

#[cfg(test)]
mod params_duplicate_tests {
    use super::{
        ArgumentsError, PlanStop, decode_arguments, parse_params, search_discovery_refusal,
        sole_entry_field, sole_entry_field_error,
    };

    fn arguments_of(params: &str) -> serde_json::Value {
        let (_, arguments) = parse_params(Some(params)).expect("params decode");
        decode_arguments(&arguments).expect("arguments decode")
    }

    /// Expected values were measured against Go's `encoding/json` decoding of
    /// `struct{Name string; Arguments json.RawMessage}` (the oracle's tools/call
    /// params): a wrong-typed `name` fails the decode wherever it sits, `null`
    /// is a no-op that keeps an earlier value, case variants all land in the
    /// same field, and a repeated `arguments` is last-wins.
    #[test]
    fn duplicate_members_follow_encoding_json() {
        assert!(parse_params(Some(r#"{"name":5,"name":"x"}"#)).is_err());
        assert!(parse_params(Some(r#"{"name":"x","name":5}"#)).is_err());

        let (name, _) = parse_params(Some(r#"{"name":"x","name":null}"#)).expect("null is a no-op");
        assert_eq!(name, "x");

        let (name, _) =
            parse_params(Some(r#"{"name":"a","NAME":"b"}"#)).expect("case variants decode");
        assert_eq!(name, "b");

        assert_eq!(
            arguments_of(r#"{"name":"x","arguments":{"a":1},"arguments":{"b":2}}"#),
            serde_json::json!({"b": 2})
        );
        assert_eq!(
            arguments_of(r#"{"name":"x","arguments":{"a":1},"ARGUMENTS":null}"#),
            serde_json::json!({}),
            "a later null replaces the earlier RawMessage, which Go treats as no arguments"
        );
    }

    /// Recorded from the oracle (`tools_call_arguments` probes of
    /// `stdio-hygiene.json`): inside `arguments` a repeated key is last-wins at
    /// every depth, keys are case-sensitive, `null` replaces.
    #[test]
    fn arguments_keys_follow_a_go_map() {
        let args = |text: &str| decode_arguments(text).expect("arguments decode");
        assert_eq!(
            args(r#"{"k":"first","k":"second","K":"upper"}"#),
            serde_json::json!({"k": "second", "K": "upper"})
        );
        assert_eq!(
            args(r#"{"o":{"a":1,"a":5,"b":2},"o":{"c":3}}"#),
            serde_json::json!({"o": {"c": 3}}),
            "a repeated object member replaces the earlier object, it is not merged"
        );
        assert_eq!(
            args(r#"{"a":"x","a":null}"#),
            serde_json::json!({"a": null}),
            "unlike a struct field, null replaces in a map"
        );
        assert_eq!(
            args(r#"{"t\u0079pe":"nope","type":"ok"}"#),
            serde_json::json!({"type": "ok"}),
            "an escaped key is the same key once unquoted"
        );
    }

    /// #1619: an environment mapping that names no field resolves to the only
    /// field of a one-field entry and is refused (with the field names, never a
    /// value) for anything else.
    #[test]
    fn a_bare_entry_reference_needs_exactly_one_field() {
        assert_eq!(
            sole_entry_field(["password".to_owned()]),
            Ok("password".to_owned())
        );
        assert_eq!(
            sole_entry_field(["token".to_owned(), "password".to_owned()]),
            Err(vec!["password".to_owned(), "token".to_owned()]),
            "the refusal carries the sorted field names"
        );
        assert_eq!(sole_entry_field(std::iter::empty()), Err(Vec::new()));

        let error = sole_entry_field_error(
            "apple-developer/notary-key",
            &["issuer".to_owned(), "password".to_owned()],
        );
        assert_eq!(
            error,
            "secret ref \"apple-developer/notary-key\" names no field; the entry has fields: issuer, password (use apple-developer/notary-key.<field>)"
        );
        assert_eq!(
            sole_entry_field_error("service.", &["password".to_owned(), "token".to_owned()]),
            "secret ref \"service.\" names no field; the entry has fields: password, token (use service.<field>)"
        );
    }

    /// `encoding/json` decodes a lone surrogate escape to U+FFFD and skips an
    /// unknown member however deeply it nests (up to the 10000-level frame
    /// limit); neither may fail the `tools/call` decode. The recorded oracle
    /// probes `args_lone_surrogate_*` confirm the `arguments` half.
    #[test]
    fn lone_surrogates_decode_and_unknown_members_skip_without_recursion() {
        let (name, raw) = parse_params(Some(
            r#"{"name":"a\uD800b","arguments":{"k\uDC00":"\uD800"}}"#,
        ))
        .expect("lone surrogates decode");
        assert_eq!(name, "a\u{FFFD}b");
        assert_eq!(
            decode_arguments(&raw).expect("arguments decode"),
            serde_json::json!({"k\u{FFFD}": "\u{FFFD}"})
        );

        let deep = format!("{}{}", "[".repeat(9_000), "]".repeat(9_000));
        let (name, _) = parse_params(Some(&format!(
            r#"{{"name":"x","zz":{deep},"ZZ":{{"y":{deep}}}}}"#
        )))
        .expect("an unknown member is skipped, not decoded");
        assert_eq!(name, "x");
    }

    /// Recorded from the oracle: absent and `null` arguments are an empty map;
    /// any other non-object is an `UnmarshalTypeError` naming its kind, and the
    /// value is skipped, so an overflowing number or deep nesting inside an
    /// array is irrelevant.
    #[test]
    fn non_object_arguments_are_type_errors_that_never_look_inside() {
        assert_eq!(decode_arguments(""), Ok(serde_json::json!({})));
        assert_eq!(decode_arguments("null"), Ok(serde_json::json!({})));
        for (text, kind) in [
            ("1e400", "number"),
            ("[1e400]", "array"),
            ("\"text\"", "string"),
            ("true", "bool"),
        ] {
            assert_eq!(
                decode_arguments(text),
                Err(ArgumentsError::Decode(format!(
                    "parse arguments: json: cannot unmarshal {kind} into Go value of type map[string]interface {{}}"
                ))),
                "{text}"
            );
        }
        let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
        assert_eq!(
            decode_arguments(&deep),
            Err(ArgumentsError::Decode(
                "parse arguments: json: cannot unmarshal array into Go value of type map[string]interface {}"
                    .to_string()
            ))
        );
    }

    /// Recorded from the oracle: a number that overflows `float64` anywhere
    /// inside an object fails the decode, naming the first one as spelled;
    /// underflow, the largest finite value, big integers and number-looking
    /// strings or keys decode.
    #[test]
    fn number_overflow_fails_the_decode_like_encoding_json() {
        let overflow = |text: &str| match decode_arguments(text) {
            Err(ArgumentsError::Decode(message)) => message,
            other => panic!("{text}: expected a decode error, got {other:?}"),
        };
        assert_eq!(
            overflow(r#"{"n":1e400}"#),
            "parse arguments: json: cannot unmarshal number 1e400 into Go value of type float64"
        );
        assert!(overflow(r#"{"x":[1,{"y":-1e400}]}"#).contains("number -1e400 "));
        assert!(overflow(r#"{"x":[1e500,1e400]}"#).contains("number 1e500 "));
        assert!(overflow(r#"{"n":1E+400}"#).contains("number 1E+400 "));
        assert!(
            overflow(r#"{"n":1.7976931348623159e308}"#).contains("number 1.7976931348623159e308 ")
        );
        for accepted in [
            r#"{"n":1.7976931348623157e308}"#,
            r#"{"a":1e-400,"b":5e-324,"c":-1e-999}"#,
            r#"{"n":"1e400","1e400":1}"#,
            r#"{"n":123456789012345678901234567890}"#,
        ] {
            assert!(decode_arguments(accepted).is_ok(), "{accepted}");
        }
    }

    /// Declared difference (ADR 0034 item 15, ratified): a non-null object
    /// `arguments` becomes a `serde_json::Value`, capped at 128 levels, where
    /// Go accepts up to the 10000-level frame limit.
    #[test]
    fn arguments_nested_beyond_the_value_recursion_limit_are_rejected() {
        let deep =
            |levels: usize| format!(r#"{{"x":{}{}}}"#, "[".repeat(levels), "]".repeat(levels));
        assert!(decode_arguments(&deep(100)).is_ok());
        assert!(matches!(
            decode_arguments(&deep(200)),
            Err(ArgumentsError::TooDeep(_))
        ));
    }

    /// int7 M-6: a concurrent writer must get "retry", never a catalog repair
    /// hint; a genuinely broken catalog keeps the repair hint.
    #[test]
    fn search_discovery_distinguishes_a_concurrent_writer_from_a_broken_catalog() {
        let PlanStop::SearchDiscovery(race) = search_discovery_refusal(
            "find_entries",
            "entry_changed: entry changed while approval was pending: api",
        ) else {
            panic!("a discovery failure is a tool refusal");
        };
        let race_text = race.text.clone();
        assert!(race_text.contains("retry the call"), "{race_text}");
        assert!(!race_text.contains("verify --rebuild"), "{race_text}");

        let PlanStop::SearchDiscovery(broken) =
            search_discovery_refusal("find_entries", "search index unavailable")
        else {
            panic!("a discovery failure is a tool refusal");
        };
        let broken_text = broken.text.clone();
        assert!(broken_text.contains("verify --rebuild"), "{broken_text}");
        assert!(!broken_text.contains("retry the call"), "{broken_text}");
    }
}
