//! Cross-compatibility with the real Go functions (FFI-001), replayed.
//!
//! `mobilebindgen --drive` answered JSON-line calls with the raw result of the
//! actual `pkg/mobilebind` code when the observations in
//! `testdata/port/cli-observations/ffi_interop.json` were recorded. Go is gone
//! from this tree, so this file replays what the current library can still do:
//!
//! * the vaults the recording left behind (one initialised and written by Go,
//!   one by Rust, both extended by the other side) are installed and the
//!   remaining exports must list exactly what Go listed and verify the manifest;
//! * the identity/public-key/fingerprint agreement recorded for a Go identity is
//!   replayed through `IdentityPublicKey` and `PublicKeyFingerprint`.
//!
//! ABI v2 (design §7.5.1) removed `OpenVaultWithPassphrase`, `ReadEntryJSON` and
//! both decrypt exports, so the recorded **read** and **decrypt** directions
//! cannot be replayed any more; the write direction stays covered by
//! `list_entries_metadata` and the frozen fixture replay (ADR 0042).
//!
//! A missing recording fails the test.

mod common;

#[path = "../../symvault-cli/tests/common/go_oracle_ext.rs"]
mod go_oracle_ext;

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Outcome, call};
use go_oracle_ext::Observations;
use serde_json::{Value, json};

/// One call through the C ABI, as the tests have always driven it.
fn rust(function: &str, args: &Value) -> Outcome {
    call(function, args, &Value::Null)
}

fn text(outcome: &Outcome) -> String {
    assert!(outcome.ok, "call failed: {}", outcome.error);
    outcome.string.clone().expect("string result")
}

/// Pinned Go oracle: the clean checkout the `mobilebindgen` driver is built from.
const ORACLE_COMMIT: &str = "c069d3f2b17d704525cedc1bd42840cc6a3e9896";

/// The recordings this replay installs.
const VAULT_OBSERVATION: &str =
    "go_written_vault_is_read_by_rust_and_rust_written_vault_is_read_by_go";
const CRYPTO_OBSERVATION: &str = "ciphertexts_and_identities_cross_decrypt_in_both_directions";

/// The run directories a recorded vault must not carry (`config.yaml` records
/// its `vaultDir`, the backup marker the backup path): the vault itself and the
/// scratch directory around it become `<VAULT>` / `<TMP>`, and replay resolves
/// them to the current run's directories.
fn masks(dir: &Path) -> Vec<(&Path, &'static str)> {
    let mut subs = vec![(dir, "<VAULT>")];
    subs.extend(dir.parent().map(|parent| (parent, "<TMP>")));
    subs
}

fn install(dir: &Path, tree: &Value) {
    let subs = masks(dir);
    for (relative, content) in tree.as_object().expect("tree object") {
        let path = dir.join(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("tree dir");
        fs::write(
            &path,
            go_oracle_ext::unmask_paths(
                &STANDARD
                    .decode(content.as_str().expect("b64"))
                    .expect("base64"),
                &subs,
            ),
        )
        .expect("tree file");
    }
}

/// Recorded vaults written by Go (and by Rust, then extended by Go) list and
/// verify through the exports that remain: `ListEntriesJSON` (plain and
/// prefixed) and `VerifyManifestIntegrity`.
#[test]
fn recorded_go_written_vaults_list_and_verify_through_the_remaining_exports() {
    let observations = Observations::begin("ffi_interop", VAULT_OBSERVATION, Some(ORACLE_COMMIT));
    let temp = tempfile::tempdir().expect("tempdir");
    for name in ["go-first", "rust-first"] {
        let record = observations.observe(name, |_| unreachable!("replay only"));
        let dir = temp.path().join(format!("replay-{name}"));
        fs::create_dir_all(&dir).expect("replay dir");
        install(&dir, &record["tree"]);
        let dir_text = dir.to_str().expect("utf-8 path");
        let identity = record["go"]["identity"]
            .as_str()
            .expect("recorded identity")
            .to_owned();
        assert!(
            identity.starts_with("AGE-SECRET-KEY-1"),
            "{name}: recorded identity"
        );

        for (prefix, recorded) in [("", "list"), ("work/", "list_work")] {
            let listed = rust(
                "ListEntriesJSON",
                &json!({"vaultDir": dir_text, "prefix": prefix, "identity": identity}),
            );
            assert!(listed.ok, "{name}: list {prefix:?}: {}", listed.error);
            assert_eq!(
                json!(listed.string),
                record["go"][recorded],
                "{name}: ListEntriesJSON {prefix:?} differs from the recorded Go listing"
            );
        }

        let verify = rust(
            "VerifyManifestIntegrity",
            &json!({"vaultDir": dir_text, "identity": identity}),
        );
        assert!(verify.ok, "{name}: verify: {}", verify.error);
        assert_eq!(
            record["go"]["verify"],
            json!(true),
            "{name}: recorded manifest verdict"
        );
        assert_eq!(
            verify.flag,
            Some(true),
            "{name}: the recorded vault's manifest verifies"
        );
        eprintln!(
            "INTEROP {name}: recorded Go-written vault lists and verifies through the remaining exports"
        );
    }
    assert_eq!(observations.count(), 2);
}

/// The recorded identity/public-key/fingerprint answers, replayed through the
/// two exports that still exist. Decryption left with F07/F09 (design §7.5.1).
#[test]
fn recorded_identities_and_public_keys_agree() {
    let observations = Observations::begin("ffi_interop", CRYPTO_OBSERVATION, Some(ORACLE_COMMIT));
    let record = observations.observe("crypto", |_| unreachable!("replay only"));
    let text_of = |value: &Value| value.as_str().expect("recorded string").to_owned();

    let secret = text_of(&record["secret"]);
    let recipient = text_of(&record["recipient"]);
    assert_eq!(
        text(&rust("IdentityPublicKey", &json!({"identity": secret}))),
        recipient
    );
    assert_eq!(
        text(&rust("PublicKeyFingerprint", &json!({"pubkey": recipient}))),
        text_of(&record["fingerprint"])
    );
    assert_eq!(
        text(&rust(
            "IdentityPublicKey",
            &json!({"identity": text_of(&record["go_secret"])})
        )),
        text_of(&record["go_public"])
    );
    assert_eq!(observations.count(), 1);
}
