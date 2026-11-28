//! N-I2: FFI `init_vault` never overwrites an existing unmigrated vault.

#[path = "common/mod.rs"]
mod common;

use std::fs;
use std::path::Path;

#[test]
fn init_vault_refuses_to_overwrite_a_pre_hk_vault() {
    common::isolate_backups();
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("vault");
    let dir_text = dir.to_str().expect("utf-8").to_owned();
    symvault_ffi::api::init_vault(&dir_text, b"a-long-synthetic-passphrase").expect("fresh init");
    let sentinel = b"sentinel identity from the existing vault";
    fs::write(dir.join("identity.age"), sentinel).expect("sentinel");
    let error = symvault_ffi::api::init_vault(&dir_text, b"another-long-passphrase")
        .expect_err("a second init must refuse");
    assert!(error.contains("refuses to overwrite"), "{error}");
    assert_eq!(
        fs::read(dir.join("identity.age")).expect("identity bytes"),
        sentinel,
        "the existing identity was overwritten"
    );
    assert!(Path::new(&dir_text).join("config.yaml").is_file());
}
