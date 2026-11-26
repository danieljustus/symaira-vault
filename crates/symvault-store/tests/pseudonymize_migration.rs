#![cfg(unix)]

//! Vault-wide pseudonymize migration, mirroring the Go command contract and its
//! regression suite (`cmd/admin/migrate_pseudonymize_test.go`, #1088).
//!
//! The Go production code once deleted the whole vault: it enabled
//! `pseudonymize_paths` *after* the rewrite loop, so every write resolved back
//! to the entry's own plaintext path and the following remove deleted it. The
//! Rust resolves the destination layout in memory and persists the flag only
//! after every conversion succeeds.

use std::fs;
use std::path::Path;

use symvault_crypto::{Identity, parse_identity};
use symvault_store::{Entry, PseudonymizeSummary, Store, StoreError};

// Public deterministic test identity already used by the Go/Rust fixture suite.
const IDENTITY: &str = "AGE-SECRET-KEY-1HS3YTK69EJH0ZYM8ANNNDWQMPT7ZMLPYGTMC47F5T4EDJ5N7EYMQ4L5CDL";

fn vault(pseudonymize: bool) -> (tempfile::TempDir, Identity, std::path::PathBuf) {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let root = temp.path().join("vault");
    fs::create_dir_all(root.join("entries")).unwrap();
    fs::write(
        root.join("config.yaml"),
        format!("vault:\n  pseudonymize_paths: {pseudonymize}\n"),
    )
    .unwrap();
    fs::write(root.join("identity.age"), b"non-secret presence fixture").unwrap();
    let identity = parse_identity(IDENTITY).unwrap();
    (temp, identity, root)
}

fn count_entry_files(root: &Path) -> usize {
    fn walk(dir: &Path, count: &mut usize) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, count);
            } else if path.extension().and_then(|value| value.to_str()) == Some("age") {
                *count += 1;
            }
        }
    }
    let mut count = 0;
    walk(&root.join("entries"), &mut count);
    count
}

fn entry_for(path: &str) -> Entry {
    let mut data = std::collections::BTreeMap::new();
    data.insert(
        "username".to_owned(),
        serde_json::json!(format!("user-{path}")),
    );
    Entry {
        path: path.to_owned(),
        data: data.into(),
        ..Entry::default()
    }
}

/// Every entry survives the migration and no plaintext-named file remains.
#[test]
fn migrate_pseudonymize_keeps_every_entry() {
    let (_temp, identity, root) = vault(false);
    let logical_paths = ["example.one", "work/nested/two", "deep/a/b/c/three"];

    {
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&root),
            &identity,
        )
        .unwrap();
        for path in logical_paths {
            store
                .write_entry(path, &entry_for(path), &identity)
                .expect("write entry");
        }
        assert_eq!(count_entry_files(&root), logical_paths.len());
    }
    fs::rename(
        root.join("entries/example.one.age"),
        root.join("example.one.age"),
    )
    .unwrap();

    let summary = Store::migrate_pseudonymize(&root, &identity).expect("migrate");
    assert_eq!(
        summary,
        PseudonymizeSummary {
            scanned: logical_paths.len(),
            migrated: logical_paths.len(),
        }
    );

    // Still exactly one file per entry, and every entry stays readable.
    let store = Store::open(&root, &identity).unwrap();
    assert!(store.config().pseudonymize_paths);
    assert!(!root.join("example.one.age").exists());
    assert!(root.join(".symvault-migrated").is_file());
    assert_eq!(count_entry_files(&root), logical_paths.len());
    let listed = store.list(&identity).unwrap();
    assert_eq!(listed.len(), logical_paths.len());
    for path in logical_paths {
        let read = store.get(path, &identity).expect("read after migration");
        assert_eq!(read.path, path, "embedded logical path preserved");
        let plain = root.join("entries").join(format!("{path}.age"));
        assert!(
            !plain.exists(),
            "plaintext-named entry file still present: {}",
            plain.display()
        );
    }
}

/// A second run must not hash already-derived names again.
#[test]
fn migrate_pseudonymize_second_run_is_noop() {
    let (_temp, identity, root) = vault(false);
    {
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&root),
            &identity,
        )
        .unwrap();
        store
            .write_entry("only.entry", &entry_for("only.entry"), &identity)
            .expect("write entry");
    }
    fs::write(
        root.join("config.yaml"),
        "vault:\n  pseudonymize_paths: true\n",
    )
    .unwrap();

    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(&root),
        &identity,
    )
    .unwrap();
    let first = Store::migrate_pseudonymize(&root, &identity).expect("first run");
    assert_eq!(first.migrated, 1);
    let after_first = count_entry_files(&root);

    let second = Store::migrate_pseudonymize(&root, &identity).expect("second run");
    assert_eq!(
        second.migrated, 0,
        "second run rewrote an already-pseudonymized entry"
    );
    assert_eq!(count_entry_files(&root), after_first);
    assert_eq!(
        store.list(&identity).unwrap(),
        vec!["only.entry".to_owned()]
    );

    // Older migrations skipped already-opaque entries even when the catalog
    // was gone. Repair the logical key without rewriting the ciphertext.
    let target = store
        .configured_entry_path("only.entry", &identity)
        .unwrap();
    let ciphertext = fs::read(&target).unwrap();
    fs::remove_file(root.join("manifest.age")).unwrap();
    assert_eq!(
        Store::migrate_pseudonymize(&root, &identity)
            .unwrap()
            .migrated,
        0
    );
    assert_eq!(fs::read(target).unwrap(), ciphertext);
    assert_eq!(
        store.scoped_search_paths(&identity).unwrap(),
        ["only.entry"]
    );
    assert_eq!(store.verify_manifest(&identity).unwrap().ok, 1);
}

/// Explicit migration must not replay a journal before checking its inputs.
#[test]
fn migrate_pseudonymize_refuses_pending_journal_without_replaying_it() {
    let (_temp, identity, root) = vault(false);
    {
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&root),
            &identity,
        )
        .unwrap();
        store
            .write_entry("kept.entry", &entry_for("kept.entry"), &identity)
            .expect("write entry");
    }
    let journal = root.join(".reencrypt.journal");
    let journal_bytes = br#"{"version":1,"entries":[]}"#;
    fs::write(&journal, journal_bytes).unwrap();
    let config = fs::read(root.join("config.yaml")).unwrap();
    let error = Store::migrate_pseudonymize(&root, &identity).unwrap_err();
    assert!(
        matches!(error, StoreError::Config(_)),
        "expected a config refusal, got {error:?}"
    );
    assert_eq!(
        count_entry_files(&root),
        1,
        "refusal must leave the vault untouched"
    );
    assert_eq!(fs::read(&journal).unwrap(), journal_bytes);
    assert_eq!(fs::read(root.join("config.yaml")).unwrap(), config);
}

#[test]
fn migrate_pseudonymize_rejects_unusable_catalog_target_before_publication() {
    let (_temp, identity, root) = vault(false);
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(&root),
        &identity,
    )
    .unwrap();
    store
        .write_entry("account", &entry_for("account"), &identity)
        .unwrap();
    let source = root.join("entries/account.age");
    let manifest = root.join("manifest.age");
    let config_path = root.join("config.yaml");
    let config = fs::read(&config_path).unwrap();
    let ciphertext = fs::read(&source).unwrap();
    fs::remove_file(&manifest).unwrap();
    fs::create_dir(&manifest).unwrap();
    assert!(Store::migrate_pseudonymize(&root, &identity).is_err());
    assert_eq!(fs::read(&source).unwrap(), ciphertext);
    assert_eq!(fs::read(&config_path).unwrap(), config);
    assert!(manifest.is_dir());
    assert_eq!(count_entry_files(&root), 1);
}

/// Review fix-2 N3: the migration is **one** locked transaction. While another
/// actor holds the vault write lock it rewrites nothing, and after the release
/// it completes the read → write → verify → unlink sequence without a window in
/// which a concurrent writer could recreate the plaintext-named entry.
#[test]
fn migrate_pseudonymize_waits_for_the_vault_lock() {
    use std::sync::mpsc;
    use std::time::Duration;

    let (_temp, identity, root) = vault(false);
    {
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(&root),
            &identity,
        )
        .unwrap();
        store
            .write_entry("example.one", &entry_for("example.one"), &identity)
            .expect("write entry");
    }
    let held = symvault_store::VaultWriteLock::acquire(&root).expect("hold the vault lock");
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let result = Store::migrate_pseudonymize(&root, &identity);
            let _ = done_tx.send(result.map(|summary| summary.migrated));
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "the migration must wait for the vault write lock"
        );
        assert!(
            root.join("entries/example.one.age").is_file(),
            "nothing may be rewritten while the lock is held"
        );
        drop(held);
        let migrated = done_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the migration proceeds after the release")
            .expect("migration");
        assert_eq!(migrated, 1);
    });
    assert!(
        !root.join("entries/example.one.age").exists(),
        "the plaintext-named file is gone after the migration"
    );
}
