//! Decision E: the destructive-approval seam is backed by a real ValueGate
//! decision; the unconstrained names remain fail-closed.

use std::sync::Arc;

use symvault_hk::{DestructiveApproval, NoApproval, ValueGateApproval};

#[test]
fn no_approval_always_refuses() {
    let approval = NoApproval;
    assert!(!approval.approve("hardening_purge", "symvault:/vault|session"));
    assert!(!approval.approve("auth_change", "authMethod"));
}

#[test]
fn value_gate_approval_only_forwards_the_two_destructive_operations() {
    let approval = ValueGateApproval::new(Arc::new(|operation, item| {
        operation == "hardening_purge" && item == "symvault:/vault|session"
    }));
    assert!(approval.approve("hardening_purge", "symvault:/vault|session"));
    assert!(!approval.approve("hardening_purge", "symvault:/vault|identity"));
    assert!(!approval.approve("auth_change", "symvault:/vault|session"));
    assert!(!approval.approve("unrelated", "anything"));
}
