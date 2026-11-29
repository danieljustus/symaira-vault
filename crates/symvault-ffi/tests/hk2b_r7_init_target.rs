//! R6-I1: the FFI freshness check, the write lock and the writes must name
//! the same directory, including when a path component before `..` is a
//! symlink.

#[path = "common/mod.rs"]
mod common;

use std::fs;
use std::sync::Arc;

use common::isolate_backups;

const PASSPHRASE: &[u8] = b"a-long-synthetic-ffi-passphrase";

#[test]
fn symlink_before_parent_dir_refuses_the_real_vault() {
    isolate_backups();
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    // `link -> real/deep`, so POSIX resolves `link/../vault` to `real/vault`,
    // while a lexical `filepath.Clean` would name `root/vault`.
    fs::create_dir_all(root.join("real/deep")).expect("real tree");
    #[cfg(unix)]
    std::os::unix::fs::symlink("real/deep", root.join("link")).expect("symlink");
    let real_vault = root.join("real/vault");
    fs::create_dir_all(&real_vault).expect("existing vault");
    let identity = b"sentinel identity of the existing vault";
    let config = b"sentinel config of the existing vault";
    fs::write(real_vault.join("identity.age"), identity).expect("identity sentinel");
    fs::write(real_vault.join("config.yaml"), config).expect("config sentinel");

    let spelling = root.join("link/../vault");
    let spelling = spelling.to_str().expect("utf-8").to_owned();
    let error = symvault_ffi::api::init_vault(&spelling, PASSPHRASE)
        .expect_err("a symlink before `..` must not create a vault");
    assert!(
        error.contains("refuses to overwrite") || error.contains("symbolic link"),
        "unexpected refusal: {error}"
    );
    assert_eq!(
        fs::read(real_vault.join("identity.age")).expect("identity bytes"),
        identity,
        "the real vault identity was overwritten"
    );
    assert_eq!(
        fs::read(real_vault.join("config.yaml")).expect("config bytes"),
        config,
        "the real vault config was overwritten"
    );
    assert!(
        !root.join("vault/identity.age").exists(),
        "a stray lexical directory was written"
    );
}

#[test]
fn two_spellings_of_one_vault_share_the_creation_lock() {
    isolate_backups();
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let plain = root.join("vault");
    let plain_text = plain.to_str().expect("utf-8").to_owned();
    let dotted = root.join("./vault");
    let dotted_text = dotted.to_str().expect("utf-8").to_owned();

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = [plain_text, dotted_text]
            .into_iter()
            .map(|spelling| {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    symvault_ffi::api::init_vault(&spelling, PASSPHRASE)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .collect()
    });
    assert_eq!(
        outcomes.iter().filter(|result| result.is_ok()).count(),
        1,
        "both spellings created a vault: {outcomes:?}"
    );
    assert_eq!(
        outcomes.iter().filter(|result| result.is_err()).count(),
        1,
        "the losing spelling was not refused: {outcomes:?}"
    );
    assert!(plain.join("identity.age").is_file());
}
