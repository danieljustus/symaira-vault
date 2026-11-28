//! The shipped `StoreCanary` must canary real ciphertexts, not a directory
//! shape, and must accept an empty vault whose identity file exists (N-9).
//! All fixtures are synthetic age keys and disposable temp directories.

use std::{fs, path::Path};

use symvault_crypto::{
    Identity, encrypt, generate_identity, identity_string, parse_recipient, recipient_string,
};
use symvault_hk::{AgeCrypto, IdentityCanary, StoreCanary};

fn fixture(dir: &Path, identity: &Identity) -> Vec<u8> {
    let recipient = recipient_string(identity);
    fs::write(
        dir.join("recipients.txt"),
        format!("# primary recipient\n{recipient}  # keep this comment\n"),
    )
    .unwrap();
    fs::write(
        dir.join("identity.age"),
        b"placeholder for a scrypt envelope",
    )
    .unwrap();
    identity_string(identity).as_bytes().to_vec()
}

fn ciphertext(recipient: &str, plaintext: &[u8]) -> Vec<u8> {
    let recipient = parse_recipient(recipient).unwrap();
    encrypt(plaintext, &[recipient]).unwrap()
}

#[test]
fn an_empty_vault_with_an_identity_file_passes_the_shipped_canary() {
    let dir = tempfile::tempdir().unwrap();
    let identity = generate_identity();
    let bytes = fixture(dir.path(), &identity);
    assert!(
        StoreCanary
            .verify(dir.path(), &bytes, &AgeCrypto::shipping())
            .unwrap()
    );
}

#[test]
fn a_manifest_ciphertext_passes_and_a_foreign_identity_fails() {
    let dir = tempfile::tempdir().unwrap();
    let identity = generate_identity();
    let other = generate_identity();
    let bytes = fixture(dir.path(), &identity);
    fs::write(
        dir.path().join("manifest.age"),
        ciphertext(&recipient_string(&identity), b"a real manifest"),
    )
    .unwrap();
    assert!(
        StoreCanary
            .verify(dir.path(), &bytes, &AgeCrypto::shipping())
            .unwrap()
    );
    assert!(
        !StoreCanary
            .verify(
                dir.path(),
                identity_string(&other).as_bytes(),
                &AgeCrypto::shipping()
            )
            .unwrap()
    );
}

#[test]
fn nested_and_pseudonymized_entry_shapes_are_both_found() {
    for relative in [
        "entries/group/sub/record.age",
        "entries/ab/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.age",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let identity = generate_identity();
        let bytes = fixture(dir.path(), &identity);
        let path = dir.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            ciphertext(&recipient_string(&identity), b"an entry secret"),
        )
        .unwrap();
        assert!(
            StoreCanary
                .verify(dir.path(), &bytes, &AgeCrypto::shipping())
                .unwrap(),
            "canary missed {relative}"
        );
    }
}

#[test]
fn a_ciphertext_that_cannot_be_decrypted_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let identity = generate_identity();
    let other = generate_identity();
    let bytes = fixture(dir.path(), &identity);
    fs::write(
        dir.path().join("manifest.age"),
        ciphertext(&recipient_string(&other), b"someone else's manifest"),
    )
    .unwrap();
    assert!(
        !StoreCanary
            .verify(dir.path(), &bytes, &AgeCrypto::shipping())
            .unwrap()
    );
}

#[test]
fn a_missing_recipients_file_never_passes() {
    let dir = tempfile::tempdir().unwrap();
    let identity = generate_identity();
    let bytes = identity_string(&identity).as_bytes().to_vec();
    fs::write(dir.path().join("identity.age"), b"placeholder").unwrap();
    assert!(
        !StoreCanary
            .verify(dir.path(), &bytes, &AgeCrypto::shipping())
            .unwrap()
    );
}
