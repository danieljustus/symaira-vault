//! Gate fixtures for the handler replay tests (design §8.1, §5.4).
//!
//! A replay harness exercises the Go-recorded handler behaviour, not the
//! approval prompt. It therefore serves a vault whose own configuration says
//! `value_approval: off` — the documented gate-off fixture — and hands the
//! runtime a gate built for that state. The gate still runs `require` and still
//! produces the `ApprovedCall` every value handler needs; it simply answers
//! without a prompt and without an audit row, and the capability records
//! `ApprovalMethod::None`.
//!
//! Nothing here can be reached from a release build: it lives in the test
//! crate, and the gate it builds is the same one `security.value_approval: off`
//! produces in production.

#![allow(dead_code)]

use std::sync::Arc;

use symvault_mcp::{
    ApprovedCall, GateAudit, GateAuditRow, GateError, GateRequest, Manifest, ManifestSource,
    MemoryApprovalState, Requester, ToolCallResult, ValueGate,
};

/// The approver of a gate-off fixture: it is never asked, and says so.
pub struct NeverAsked;

impl symvault_mcp::GateApprover for NeverAsked {
    fn availability(&self) -> symvault_mcp::ApprovalAvailability {
        symvault_mcp::ApprovalAvailability::Unavailable
    }

    fn approve(
        &self,
        _: &symvault_mcp::PromptText,
        _: std::time::Duration,
        _: bool,
    ) -> symvault_mcp::ApprovalDecision {
        symvault_mcp::ApprovalDecision::Refused(symvault_mcp::RefusalClass::Unavailable)
    }
}

/// An audit sink that fails closed. Used to prove a gate-off fixture writes no
/// row: the gate never calls it for an `off` policy.
pub struct ClosedAudit;

impl GateAudit for ClosedAudit {
    fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
        Err(GateError::AuditUnavailable)
    }
}

/// The audit sink of one synthetic vault (design §6.5, review S7-int4 I1).
///
/// A gate-off release appends its fail-closed `released` row too (ADR 0042 row
/// 19), so a replay harness that expects a value out of a gate-off vault hands
/// the runtime a real, appendable log. Without one the release fails closed.
pub fn audit_log(
    root: &std::path::Path,
    agent: &str,
) -> std::sync::Arc<std::sync::Mutex<symvault_store::audit::Logger>> {
    std::sync::Arc::new(std::sync::Mutex::new(
        symvault_store::audit::open_with_keyring(
            agent,
            root,
            &symvault_core::session::MemoryKeyring::new(),
            symvault_store::audit::RotationConfig::default(),
        )
        .expect("synthetic audit logger"),
    ))
}

/// The gate of an explicitly `off` vault (design §8.1).
pub fn off_gate() -> Arc<ValueGate> {
    let effective = symvault_mcp::value_gate::off_policy();
    Arc::new(ValueGate::new(
        effective,
        Arc::new(NeverAsked),
        Arc::new(ClosedAudit),
        Arc::new(MemoryApprovalState::new()),
    ))
}

/// An empty manifest source: an `off` gate answers before it is consulted.
pub struct NoSource;

impl ManifestSource for NoSource {
    fn ciphertext(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn subject(&mut self, _: &str) -> Option<Vec<u8>> {
        None
    }

    fn paths(&mut self) -> Vec<String> {
        Vec::new()
    }
}

/// Mints the capability of one operation for a replay that drives the inner
/// runtime with a fake store (which has no ciphertext to bind).
pub fn approved(operation: symvault_mcp::GateOperation) -> ApprovedCall {
    let mut manifest = Manifest::new(operation);
    manifest.bind_statement("fixture", b"gate-off replay");
    let requester = Requester::AgentProfile {
        name: "fixture".into(),
    };
    let mut source = NoSource;
    off_gate()
        .require(GateRequest::new(
            operation,
            &manifest,
            &requester,
            &mut source,
        ))
        .expect("an off gate always issues the capability")
}

/// A tool-result error builder, kept so a replay can assert a refusal shape.
pub fn tool_error(message: &str) -> ToolCallResult {
    ToolCallResult::error(message)
}
