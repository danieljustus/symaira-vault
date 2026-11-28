//! Decision E: the destructive-approval seam is backed by a real ValueGate
//! decision; the unconstrained names remain fail-closed.

use std::sync::Arc;

use symvault_hk::{
    ApprovalValues, DestructiveApproval, NoApproval, ValueGateApproval, set_auth_change_values,
};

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

#[test]
fn auth_change_values_reach_the_value_gate_seam() {
    set_auth_change_values(ApprovalValues {
        config: b"authMethod: passphrase\n".to_vec(),
        key: "security.passphrase_presence".to_owned(),
        old: Some("migrated".to_owned()),
        new: Some("absent".to_owned()),
    });
    let approval = ValueGateApproval::with_values(Arc::new(|operation, _item, values| {
        operation == "auth_change"
            && values.config == b"authMethod: passphrase\n"
            && values.key == "security.passphrase_presence"
            && values.old.as_deref() == Some("migrated")
            && values.new.as_deref() == Some("absent")
    }));
    assert!(approval.approve("auth_change", "passphrase-presence"));

    set_auth_change_values(ApprovalValues::default());
    assert!(!approval.approve("auth_change", "passphrase-presence"));
}
