use symvault_crypto::Identity;
use symvault_store::{ReadSession, Store};

fn main() {
    let _ = |store: &Store, identity: &Identity| store.release("example", identity);
    let _ = |session: &ReadSession<'_>| session.release("example");
}
