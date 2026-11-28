//! Replays `testdata/port/ffi/mobilebind.json` — recorded from the real Go
//! `pkg/mobilebind` functions — through the exported C ABI.

mod common;

use common::{
    FUNCTIONS, REMOVED_FUNCTIONS, known_divergence_ids, load_fixture, replay, replay_matching,
};

#[test]
fn replays_every_recorded_case_through_the_c_abi() {
    let fixture = load_fixture();
    let (counts, failures) = replay(&fixture);

    for function in FUNCTIONS {
        let replayed = counts.get(function).copied().unwrap_or(0);
        let recorded = fixture["step_counts"][function].as_u64().unwrap_or(0) as usize;
        eprintln!("FFI-001 {function:<26} {replayed:>4} steps");
        assert!(replayed > 0, "{function} was not exercised");
        assert_eq!(
            replayed, recorded,
            "{function}: replayed step count differs from the fixture"
        );
    }
    let total: usize = counts.values().sum();
    eprintln!(
        "FFI-001 replayed {total} steps over {} cases",
        fixture["cases"].as_array().map_or(0, Vec::len)
    );

    for failure in failures.iter().take(60) {
        eprintln!("MISMATCH {failure}");
    }
    assert!(
        failures.is_empty(),
        "{} of {total} steps differ from the Go oracle",
        failures.len()
    );
}

/// N-I2: the two frozen re-init cases must keep failing with the exact
/// fail-closed text. If a future change makes Rust overwrite again, the
/// divergence machinery turns that convergence back into a test failure.
#[test]
fn init_vault_refusal_divergence_is_exercised() {
    let fixture = load_fixture();
    let ids = [
        "InitVault/reinit-existing-overwrites",
        "InitVault/reinit-then-old-passphrase-fails",
    ];
    let known = known_divergence_ids();
    for id in ids {
        assert!(known.iter().any(|entry| entry == id), "{id} is not pinned");
    }
    let (counts, failures) = replay_matching(&fixture, |id| ids.contains(&id));
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(counts.get("InitVault").copied(), Some(ids.len()));
}

#[test]
fn fixture_provenance_is_complete() {
    let fixture = load_fixture();
    let oracle = &fixture["oracle"];
    assert_eq!(oracle["commit"].as_str().map(str::len), Some(40));
    assert_eq!(oracle["commit_sha"], oracle["commit"]);
    for key in ["source_digest", "generator_digest"] {
        let digest = oracle[key].as_str().expect(key);
        assert_eq!(digest.len(), 64, "{key}");
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "{key}");
    }
    assert_eq!(oracle["go_version"], "go1.26.6");
    assert!(oracle["dependencies"]["filippo.io/age"].is_string());
    assert_eq!(fixture["functions"].as_array().map(Vec::len), Some(13));
}

/// The ABI reduction of slice S6: the four exports that returned decrypted
/// data, a whole entry or the vault identity are gone from the library. The
/// frozen fixture still records them, and the C header must not declare them;
/// `nm` on the built artefact is the release probe
/// (`scripts/ffi-symbols-check.sh`).
#[test]
fn the_removed_exports_are_recorded_but_not_exported() {
    let fixture = load_fixture();
    let recorded: Vec<&str> = fixture["functions"]
        .as_array()
        .expect("functions")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let header = include_str!("../swift/Sources/CSymvaultFFI/include/symvault_ffi.h");
    for (recorded_name, symbol) in [
        ("DecryptWithIdentity", "symvault_decrypt_with_identity"),
        ("DecryptWithPassphrase", "symvault_decrypt_with_passphrase"),
        (
            "OpenVaultWithPassphrase",
            "symvault_open_vault_with_passphrase",
        ),
        ("ReadEntryJSON", "symvault_read_entry_json"),
    ] {
        assert!(
            recorded.contains(&recorded_name),
            "{recorded_name} must stay in the frozen fixture"
        );
        assert!(
            !FUNCTIONS.contains(&recorded_name),
            "{recorded_name} must not be replayed"
        );
        assert!(REMOVED_FUNCTIONS.contains(&recorded_name));
        assert!(
            !header.contains(symbol),
            "the C header must not declare {symbol}"
        );
    }
    assert_eq!(
        FUNCTIONS.len() + REMOVED_FUNCTIONS.len(),
        recorded.len(),
        "the fixture records every original export"
    );
}

/// The divergence entries that belong to cases made only of removed exports
/// cannot be reached any more. They stay in the shared file (the Swift replay
/// reads it too); this pins that nothing else disappeared with them.
#[test]
fn the_divergence_entries_of_removed_exports_are_unreachable_only() {
    let fixture = load_fixture();
    let mut removed_only = std::collections::BTreeSet::new();
    for case in fixture["cases"].as_array().expect("cases") {
        let steps = case["steps"].as_array().expect("steps");
        if steps
            .iter()
            .all(|step| REMOVED_FUNCTIONS.contains(&step["function"].as_str().unwrap_or("")))
        {
            removed_only.insert(case["id"].as_str().expect("id").to_owned());
        }
    }
    let unreachable = known_divergence_ids()
        .into_iter()
        .filter(|id| removed_only.contains(id))
        .count();
    assert_eq!(
        unreachable, 12,
        "12 recorded divergences belong to cases made only of removed exports; any other count \
         means a live one moved"
    );
}

/// Stack, in bytes, the deep-document replay runs on. iOS gives secondary
/// threads 512 KiB; half of that must be enough for any input.
const SMALL_STACK: usize = 256 * 1024;

/// A document nested thousands of levels deep used to abort the process (stack
/// overflow, which `catch_unwind` cannot contain). Every deep case of the
/// fixture, up to and beyond `encoding/json`'s 10 000-level limit, must give
/// Go's answer on a thread with a stack far smaller than the default.
#[test]
fn deeply_nested_documents_fit_a_small_stack() {
    fn is_deep_case(id: &str) -> bool {
        id.starts_with("WriteEntryJSON/json-deep-") || id.starts_with("WriteEntryJSON/json-limit-")
    }
    let fixture = load_fixture();
    let expected = fixture["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|case| is_deep_case(case["id"].as_str().expect("id")))
        .count();
    assert!(
        fixture["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .any(|case| case["id"] == "WriteEntryJSON/json-deep-object-10001"),
        "the 10 001-level case is missing from the fixture"
    );
    let handle = std::thread::Builder::new()
        .name("small-stack".to_owned())
        .stack_size(SMALL_STACK)
        .spawn(move || replay_matching(&fixture, is_deep_case))
        .expect("spawn the small-stack thread");
    let (counts, failures) = handle.join().expect("the replay must not panic");
    // Every deep case writes once.
    assert_eq!(
        counts.get("WriteEntryJSON").copied().unwrap_or(0),
        expected,
        "{counts:?}"
    );
    assert!(expected >= 28, "only {expected} deep cases");
    assert!(failures.is_empty(), "{failures:#?}");
}
