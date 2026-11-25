use symvault_core::gate::ApprovedCall;
use symvault_crypto::Identity;
use symvault_store::{Entry, Store, StoreError};

fn main() {
    let _: fn(&Store, &ApprovedCall, &str, &Identity) -> Result<Entry, StoreError> = Store::release;
}
