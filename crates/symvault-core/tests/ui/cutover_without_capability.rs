// HK4 I5 compile-fail probe: the cutover seal must not be callable without
// the capability token minted by the `cutover` feature.
use symvault_core::gate::{ApprovedGateState, GateMacKey, GateState};
use symvault_core::config::ValueApproval;

fn main() {
    let key = GateMacKey::new(vec![7; 32]).expect("test key");
    let state = GateState {
        vault_id: "0123456789abcdef".to_owned(),
        value_approval: Some(ValueApproval::Required),
        approval_fallback: None,
        counter: 1,
    };
    let _ = ApprovedGateState::for_cutover(state, &key);
}
