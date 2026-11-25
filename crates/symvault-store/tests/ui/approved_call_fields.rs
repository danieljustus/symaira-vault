use symvault_core::gate::ApprovedCall;

fn main() {
    let _ = |call: &mut ApprovedCall| &mut call.operation;
}
