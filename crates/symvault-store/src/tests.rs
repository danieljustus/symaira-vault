use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Mutex, OnceLock, mpsc},
    thread,
};

#[cfg(unix)]
use std::{
    env, io,
    path::PathBuf,
    process::{Child, ExitStatus},
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use symvault_crypto::parse_identity;

use super::*;

const IDENTITY: &str = "AGE-SECRET-KEY-1HS3YTK69EJH0ZYM8ANNNDWQMPT7ZMLPYGTMC47F5T4EDJ5N7EYMQ4L5CDL";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testdata/port/store/store.json"
);
#[cfg(unix)]
const MANIFEST_PROCESS_ROOT: &str = "SYMVAULT_MANIFEST_PROCESS_ROOT";
#[cfg(unix)]
const MANIFEST_PROCESS_READY: &str = ".manifest-process-ready";
#[cfg(unix)]
const MANIFEST_PROCESS_START: &str = ".manifest-process-start";
#[cfg(unix)]
const MANIFEST_PROCESS_REBUILD_STARTED: &str = ".manifest-process-rebuild-started";
#[cfg(unix)]
const MANIFEST_PROCESS_REBUILD_DONE: &str = ".manifest-process-rebuild-done";
#[cfg(unix)]
const MANIFEST_PROCESS_WRITERS_READY: &str = ".manifest-process-writers-ready";
#[cfg(unix)]
const MANIFEST_PROCESS_WRITERS_START: &str = ".manifest-process-writers-start";
#[cfg(unix)]
const MANIFEST_PROCESS_WRITES: usize = 16;

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u8,
    oracle: Oracle,
    vaults: Vec<VaultVector>,
    malformed_cases: Vec<Malformed>,
}
#[derive(Debug, Deserialize)]
struct Oracle {
    commit: String,
    release: String,
    source_files: Vec<String>,
    source_digest: String,
    generator_files: Vec<String>,
    generator_digest: String,
}
#[derive(Debug, Deserialize)]
struct VaultVector {
    name: String,
    layout: String,
    files: Vec<FileVector>,
    directories: Vec<DirVector>,
    entries: Vec<EntryVector>,
    presence: Presence,
    migration: MigrationVector,
    type_vectors: Vec<TypeVector>,
}
#[derive(Debug, Deserialize)]
struct TypeVector {
    name: String,
    value: String,
    path: Option<String>,
    field: Option<String>,
    explicit: Option<String>,
    expected: String,
}
#[derive(Debug, Deserialize)]
struct MigrationVector {
    before: TreeVector,
    after: TreeVector,
    marker: String,
    marker_sha256: String,
    data_preserved: bool,
}
#[derive(Debug, Deserialize)]
struct TreeVector {
    files: Vec<FileVector>,
    directories: Vec<DirVector>,
}
#[derive(Debug, Deserialize)]
struct FileVector {
    path: String,
    mode: u32,
    size: i64,
    sha256: String,
    content: String,
}
#[derive(Debug, Deserialize)]
struct DirVector {
    path: String,
    mode: u32,
}
#[derive(Debug, Deserialize)]
struct EntryVector {
    name: String,
    path: String,
    storage_path: String,
    expected: serde_json::Value,
    expected_json: String,
    before_expected: serde_json::Value,
    before_json: String,
}
#[derive(Debug, Deserialize)]
struct Malformed {
    name: String,
    input: String,
}

fn fixture() -> (String, Fixture) {
    let raw = fs::read_to_string(FIXTURE).expect("Go store fixture");
    let value = serde_json::from_str(&raw).expect("valid store fixture");
    (raw, value)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn validate_fixture(value: &Fixture) -> Result<(), String> {
    if value.schema_version != 1 {
        return Err("schema version changed".into());
    }
    if value.oracle.commit != "caadd5e" || value.oracle.release != "v0.22.1" {
        return Err("oracle pin changed".into());
    }
    if value.oracle.source_files.len() != 12
        || value.oracle.generator_files
            != [
                "scripts/rust-port/cmd/storegen/main.go",
                "scripts/rust-port/cmd/storegen/main_test.go",
                "scripts/rust-port/cmd/storegen/archive_extract.go",
                "scripts/rust-port/cmd/storegen/archive_extract_test.go",
                "scripts/rust-port/cmd/storegen/projection.go",
                "scripts/rust-port/cmd/storegen/projection_test.go",
                "docs/rust-port/store-normalization.md",
            ]
        || value.oracle.source_digest.len() != 64
        || value.oracle.generator_digest.len() != 64
    {
        return Err("oracle provenance is incomplete".into());
    }
    let vault_names: Vec<_> = value
        .vaults
        .iter()
        .map(|vault| vault.name.as_str())
        .collect();
    if vault_names != ["fresh", "legacy"] {
        return Err(format!("vault names changed: {vault_names:?}"));
    }
    for (vault, expected_layout) in value.vaults.iter().zip(["fresh", "legacy"]) {
        if vault.layout != expected_layout
            || vault.files.len() != 9
            || vault.entries.len() != 3
            || vault.directories.is_empty()
        {
            return Err(format!("{} cardinality/layout changed", vault.name));
        }
        if !vault.presence.config || !vault.presence.identity || !vault.presence.recipients {
            return Err(format!("{} presence incomplete", vault.name));
        }
        if vault.migration.marker != ".symvault-migrated"
            || vault.migration.marker_sha256 != sha256_hex(b"")
            || !vault.migration.data_preserved
            || vault.migration.before.files.is_empty()
            || vault.migration.after.files.is_empty()
        {
            return Err(format!("{} migration evidence incomplete", vault.name));
        }
        let before_semantic: BTreeMap<_, _> = vault
            .migration
            .before
            .files
            .iter()
            .map(|file| (file.path.trim_start_matches("entries/"), &file.sha256))
            .collect();
        let after_semantic: BTreeMap<_, _> = vault
            .migration
            .after
            .files
            .iter()
            .filter(|file| file.path != ".symvault-migrated")
            .map(|file| (file.path.trim_start_matches("entries/"), &file.sha256))
            .collect();
        if before_semantic != after_semantic {
            return Err(format!("{} migration changed file content", vault.name));
        }
        for entry in &vault.entries {
            if entry.before_expected != entry.expected || entry.before_json != entry.expected_json {
                return Err(format!(
                    "{} entry {} changed during migration",
                    vault.name, entry.name
                ));
            }
            if entry.expected_json.is_empty() || entry.before_json.is_empty() {
                return Err(format!(
                    "{} entry {} lacks exact JSON bytes",
                    vault.name, entry.name
                ));
            }
        }
        if vault.type_vectors.len() != 25 {
            return Err(format!("{} type vector cardinality changed", vault.name));
        }
        let type_names: Vec<_> = vault
            .type_vectors
            .iter()
            .map(|vector| vector.name.as_str())
            .collect();
        if type_names
            != [
                "empty",
                "ssh",
                "certificate",
                "database",
                "github_pat",
                "github_fine_grained",
                "github_malformed",
                "aws",
                "aws_malformed",
                "totp",
                "totp_malformed",
                "jwt",
                "jwt_malformed",
                "basic",
                "basic_malformed",
                "generic_api_key",
                "generic_malformed",
                "password",
                "explicit_custom",
                "explicit_payment",
                "unknown_explicit",
                "path_seed",
                "field_certificate",
                "field_connection_string",
                "path_api_key",
            ]
        {
            return Err(format!("{} type vector names changed", vault.name));
        }
        let entry_names: Vec<_> = vault
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        if entry_names != ["minimal", "full", "nested/large"] {
            return Err(format!("{} entry names changed", vault.name));
        }
        for file in &vault.files {
            let bytes = STANDARD
                .decode(&file.content)
                .map_err(|error| error.to_string())?;
            if bytes.len() as i64 != file.size || sha256_hex(&bytes) != file.sha256 {
                return Err(format!(
                    "{} file digest mismatch for {}",
                    vault.name, file.path
                ));
            }
        }
    }
    let malformed: Vec<_> = value
        .malformed_cases
        .iter()
        .map(|case| case.name.as_str())
        .collect();
    if malformed != ["empty", "not_age", "bad_stanza"] {
        return Err("malformed names changed".into());
    }
    Ok(())
}

fn materialize(root: &Path, vault: &VaultVector) {
    let tree = if vault.layout == "legacy" {
        &vault.migration.before
    } else {
        &vault.migration.after
    };
    for dir in &tree.directories {
        fs::create_dir_all(root.join(&dir.path)).unwrap();
        set_mode(&root.join(&dir.path), dir.mode);
    }
    for file in &tree.files {
        let path = root.join(&file.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, STANDARD.decode(&file.content).unwrap()).unwrap();
        set_mode(&path, file.mode);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

static SEARCH_INDEX_STORE_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn search_index_store_test_guard() -> std::sync::MutexGuard<'static, ()> {
    SEARCH_INDEX_STORE_TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap()
}

#[test]
fn manifest_verification_reports_valid_tampered_missing_and_unknown() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let clean = store.verify_manifest(&identity).unwrap();
    assert_eq!(clean.ok, 3);
    assert!(clean.missing.is_empty());
    assert!(clean.tampered.is_empty());
    assert!(clean.unknown.is_empty());

    fs::remove_file(temp.path().join("entries/minimal.age")).unwrap();
    fs::write(temp.path().join("entries/full.age"), b"tampered").unwrap();
    fs::write(temp.path().join("entries/unknown.age"), b"unknown").unwrap();
    let result = store.verify_manifest(&identity).unwrap();
    assert_eq!(result.missing, vec!["minimal"]);
    assert_eq!(result.tampered, vec!["full"]);
    assert_eq!(result.unknown, vec!["unknown.age"]);
}

#[test]
fn legacy_migration_moves_ciphertext_and_is_idempotent() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[1]);
    let store = Store::open(temp.path(), &identity).unwrap();
    assert_eq!(store.layout(), Layout::Legacy);
    store.migrate_legacy().unwrap();
    store.migrate_legacy().unwrap();
    assert!(temp.path().join(".symvault-migrated").is_file());
    assert_eq!(
        store.list(&identity).unwrap(),
        vec!["full", "minimal", "nested/large"]
    );
    for entry in &value.vaults[1].entries {
        assert!(temp.path().join(&entry.storage_path).is_file());
        assert_eq!(
            store.get(&entry.path, &identity).unwrap(),
            serde_json::from_value::<Entry>(entry.expected.clone()).unwrap()
        );
    }
}

#[test]
fn replacement_is_atomic_and_never_follows_symlink_targets() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let mut data = BTreeMap::new();
    data.insert("token".into(), serde_json::Value::String("old".into()));
    let entry = Entry {
        path: "replace".into(),
        data: data.into(),
        ..Entry::default()
    };
    store.write_entry("replace", &entry, &identity).unwrap();
    let mut updated = entry.clone();
    updated
        .data
        .insert("token".into(), serde_json::Value::String("new".into()));
    let expected = {
        let mut value = updated.clone();
        value.metadata.version = 1;
        value.classification = 2;
        value
    };
    store.write_entry("replace", &updated, &identity).unwrap();
    assert_eq!(store.get("replace", &identity).unwrap(), expected);
    assert!(
        !fs::read_dir(temp.path().join("entries"))
            .unwrap()
            .any(|item| {
                item.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp-")
            })
    );
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("outside");
        fs::write(&target, b"must stay").unwrap();
        fs::remove_file(temp.path().join("entries/replace.age")).unwrap();
        std::os::unix::fs::symlink(&target, temp.path().join("entries/replace.age")).unwrap();
        assert!(matches!(
            store.write_entry("replace", &updated, &identity),
            Err(StoreError::Symlink(_))
        ));
        assert_eq!(fs::read(&target).unwrap(), b"must stay");
    }
}

#[test]
fn remove_path_rejects_targets_outside_root() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("sentinel");
    fs::write(&target, b"must stay").unwrap();

    assert!(matches!(
        store.remove_path(&target),
        Err(StoreError::UnsafePath(_))
    ));
    assert_eq!(fs::read(&target).unwrap(), b"must stay");
}

#[test]
fn write_lock_preserves_existing_contents() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let path = temp.path().join(LOCK_FILE);
    fs::write(&path, b"existing lock contents").unwrap();

    for _ in 0..2 {
        store.with_write_lock(|_| Ok(())).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"existing lock contents");
    }
}

/// Design §6.7: `access set`/`create` write inside `Store::with_write_lock`. A
/// write that takes the lock a second time cannot succeed in the same process
/// (an `flock` belongs to the open file description), so the nested shape used
/// to wait out the 30-second lock deadline and drop the manifest update. The
/// unlocked entry point keeps the manifest record and returns at once.
#[test]
fn a_write_under_a_held_lock_updates_the_manifest_without_taking_the_lock_again() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();

    let mut entry = Entry {
        path: "locked/entry".to_owned(),
        ..Entry::default()
    };
    entry.data.insert(
        "password".to_owned(),
        serde_json::Value::String("locked-canary".to_owned()),
    );

    let started = std::time::Instant::now();
    store
        .with_write_lock(|store| {
            store.write_entry_with_recipients_locked(
                "locked/entry",
                &entry,
                &identity,
                "2026-01-02T03:04:05Z",
                None,
            )
        })
        .expect("write under a held lock");
    // The nested-lock shape waited the full 30-second deadline; a generous
    // ceiling still separates the two behaviours without a tight timing gate.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the write re-took the vault lock: {:?}",
        started.elapsed()
    );

    let written = store.get("locked/entry", &identity).expect("read back");
    assert_eq!(
        written
            .data
            .get("password")
            .map(|value| value.expose_secret()),
        Some(&serde_json::Value::String("locked-canary".to_owned()))
    );
    let manifest = store.load_manifest(&identity).expect("manifest");
    assert!(
        manifest.entries.contains_key("locked/entry"),
        "the manifest record was dropped: {:?}",
        manifest.entries.keys().collect::<Vec<_>>()
    );
}

/// Review S9/S10 I3: every entry writer now serializes on the vault write lock,
/// so the compare-and-set of `access set` cannot be interleaved with an ordinary
/// writer that would publish a stale snapshot.
///
/// The ordinary writer is the exact function the CLI `set`/`edit`/`import` and
/// the MCP write tools call. While another actor holds the lock it must not
/// replace the ciphertext; after the release it must.
#[test]
fn an_entry_write_blocks_while_the_vault_lock_is_held() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);

    let mut original = Entry {
        path: "shared/entry".to_owned(),
        ..Entry::default()
    };
    original.data.insert(
        "password".to_owned(),
        serde_json::Value::String("original".to_owned()),
    );
    Store::open(temp.path(), &identity)
        .unwrap()
        .write_entry_with_recipients_at(
            "shared/entry",
            &original,
            &identity,
            "2026-01-02T03:04:05Z",
            None,
        )
        .expect("seed entry");
    let before = fs::read(temp.path().join("entries/shared/entry.age")).unwrap();

    let holder = Arc::new(Store::open(temp.path(), &identity).unwrap());
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder_thread = {
        let holder = Arc::clone(&holder);
        thread::spawn(move || {
            holder
                .with_write_lock(|_| {
                    held_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok::<_, StoreError>(())
                })
                .unwrap();
        })
    };
    held_rx.recv().unwrap();

    let (done_tx, done_rx) = mpsc::channel();
    let writer_identity = parse_identity(IDENTITY).unwrap();
    let writer_thread = {
        let root = temp.path().to_path_buf();
        let mut stale = original.clone();
        stale.data.insert(
            "password".to_owned(),
            serde_json::Value::String("concurrent".to_owned()),
        );
        thread::spawn(move || {
            let store = Store::open(&root, &writer_identity).unwrap();
            let result = store.write_entry_with_recipients_at(
                "shared/entry",
                &stale,
                &writer_identity,
                "2026-01-02T03:04:06Z",
                None,
            );
            done_tx.send(result.is_ok()).unwrap();
        })
    };

    // The writer must be waiting on the lock, not publishing.
    assert!(
        done_rx
            .recv_timeout(std::time::Duration::from_millis(200))
            .is_err(),
        "an ordinary entry write must wait for the vault lock"
    );
    assert_eq!(
        fs::read(temp.path().join("entries/shared/entry.age")).unwrap(),
        before,
        "the ciphertext must not be replaced while the lock is held"
    );

    release_tx.send(()).unwrap();
    holder_thread.join().unwrap();
    assert!(
        done_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the writer proceeds after the release"),
        "the write succeeded after the lock was released"
    );
    writer_thread.join().unwrap();
    let after = Store::open(temp.path(), &identity)
        .unwrap()
        .get("shared/entry", &identity)
        .unwrap();
    assert_eq!(
        after
            .data
            .get("password")
            .map(|value| value.expose_secret()),
        Some(&serde_json::Value::String("concurrent".to_owned()))
    );
}

/// Review S9/S10 I3: the compare-and-set read must hash the bytes it decrypts.
/// `entry_snapshot` returns the token of exactly the ciphertext the entry was
/// decrypted from, so a stray write between two reads cannot make the compared
/// token describe a snapshot nobody edited.
#[test]
fn an_entry_snapshot_token_describes_the_bytes_it_decrypted() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();

    let mut entry = Entry {
        path: "cas/entry".to_owned(),
        ..Entry::default()
    };
    entry.data.insert(
        "password".to_owned(),
        serde_json::Value::String("first".to_owned()),
    );
    store
        .write_entry_with_recipients_at(
            "cas/entry",
            &entry,
            &identity,
            "2026-01-02T03:04:05Z",
            None,
        )
        .expect("first write");

    let (token, snapshot) = store
        .entry_snapshot("cas/entry", &identity)
        .expect("snapshot");
    let on_disk = fs::read(temp.path().join("entries/cas/entry.age")).unwrap();
    assert_eq!(token, VersionToken::from_ciphertext(&on_disk));
    assert_eq!(
        snapshot
            .data
            .get("password")
            .map(|value| value.expose_secret()),
        Some(&serde_json::Value::String("first".to_owned()))
    );

    // A write between two snapshots moves the token, so a stale token can never
    // be paired with the newer plaintext.
    let mut newer = snapshot.clone();
    newer.data.insert(
        "password".to_owned(),
        serde_json::Value::String("second".to_owned()),
    );
    store
        .write_entry_with_recipients_at(
            "cas/entry",
            &newer,
            &identity,
            "2026-01-02T03:04:06Z",
            None,
        )
        .expect("second write");
    let (moved, _) = store
        .entry_snapshot("cas/entry", &identity)
        .expect("snapshot");
    assert_ne!(moved, token);
}

#[test]
fn encrypted_search_index_matches_case_insensitive_nested_values_and_invalidates() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let mut index = SearchIndex::build(&store, &identity).unwrap();
    let candidates = store.list(&identity).unwrap();
    assert_eq!(
        index
            .search(&candidates, "FIXTURE-USER")
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["minimal"]
    );
    assert_eq!(
        index
            .search(&candidates, "DEEP-FIXTURE")
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["nested/large"]
    );
    let raw = fs::read(temp.path().join(".search-index")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("fixture-user"));
    let mut loaded = SearchIndex::load(&store, &identity).unwrap().unwrap();
    assert_eq!(
        loaded
            .search(&candidates, "fixture-full-user")
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["full"]
    );
    loaded.invalidate().unwrap();
    assert!(!temp.path().join(".search-index").exists());
}

#[test]
fn search_index_rejects_nonempty_vault_without_searchable_values() {
    // The live Go oracle in search_index_empty_crosslang_test.go exercises the
    // same build boundary, including omitted/null/empty values and disk state.
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    for path in store.list(&identity).unwrap() {
        store.delete_entry_with_identity(&path, &identity).unwrap();
    }
    SearchIndex::build(&store, &identity).unwrap();
    let index_path = temp.path().join(".search-index");
    let prior = fs::read(&index_path).unwrap();
    for data in [
        serde_json::json!({}),
        serde_json::json!({"value": null}),
        serde_json::json!({"value": ""}),
        serde_json::json!({"value": [42, true, null, {"nested": ""}]}),
    ] {
        store
            .write_entry(
                "empty",
                &Entry {
                    data: serde_json::from_value(data).unwrap(),
                    ..Entry::default()
                },
                &identity,
            )
            .unwrap();
        for existing in [false, true] {
            if existing {
                fs::write(&index_path, &prior).unwrap();
            } else if index_path.exists() {
                fs::remove_file(&index_path).unwrap();
            }
            let error = SearchIndex::build(&store, &identity).unwrap_err();
            assert_eq!(error.to_string(), "search index build produced no entries");
            if existing {
                assert_eq!(fs::read(&index_path).unwrap(), prior);
            } else {
                assert!(!index_path.exists());
            }
        }
    }
    // One nonempty nested string admits a mixed vault; entries without strings
    // still count toward freshness, so the resulting index must reload.
    store
        .write_entry(
            "searchable",
            &Entry {
                data: serde_json::from_value(serde_json::json!({"nested": ["Synthetic Marker"]}))
                    .unwrap(),
                ..Entry::default()
            },
            &identity,
        )
        .unwrap();
    let mut built = SearchIndex::build(&store, &identity).unwrap();
    let candidates = store.list(&identity).unwrap();
    assert_eq!(candidates.len(), 2);
    let expected = BTreeSet::from(["searchable".to_string()]);
    assert_eq!(built.search(&candidates, "MARKER").unwrap(), expected);
    let mut loaded = SearchIndex::load(&store, &identity).unwrap().unwrap();
    assert_eq!(loaded.search(&candidates, "MARKER").unwrap(), expected);
}

#[test]
fn stale_or_corrupt_search_index_is_discarded() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let _ = SearchIndex::build(&store, &identity).unwrap();
    fs::write(temp.path().join(".search-index"), b"corrupt").unwrap();
    let error = SearchIndex::load(&store, &identity).unwrap_err();
    assert!(matches!(error, StoreError::Decryption(_)));
    assert!(!temp.path().join(".search-index").exists());
    let mut data = BTreeMap::new();
    data.insert("value".into(), serde_json::Value::String("new".into()));
    store
        .write_entry(
            "new",
            &Entry {
                data: data.into(),
                ..Entry::default()
            },
            &identity,
        )
        .unwrap();
    let _ = SearchIndex::build(&store, &identity).unwrap();
    fs::remove_file(temp.path().join("entries/new.age")).unwrap();
    let error = SearchIndex::load(&store, &identity).unwrap_err();
    assert_eq!(error.to_string(), "stale index");
    assert!(!temp.path().join(".search-index").exists());
}

#[test]
fn fixture_has_authoritative_provenance_and_exact_cardinality() {
    let (_, value) = fixture();
    validate_fixture(&value).unwrap();
}

#[test]
fn fixture_omission_and_tamper_checks_fail_closed() {
    let (raw, value) = fixture();
    validate_fixture(&value).unwrap();
    for key in ["vaults", "malformed_cases"] {
        let mut omitted: serde_json::Value = serde_json::from_str(&raw).unwrap();
        omitted[key].as_array_mut().unwrap().pop();
        let parsed: Fixture = serde_json::from_value(omitted).unwrap();
        assert!(validate_fixture(&parsed).is_err(), "accepted omitted {key}");
    }
    let mut tampered: serde_json::Value = serde_json::from_str(&raw).unwrap();
    tampered["vaults"][0]["files"][0]["content"] =
        serde_json::Value::String(STANDARD.encode(b"tampered"));
    let parsed: Fixture = serde_json::from_value(tampered).unwrap();
    assert!(validate_fixture(&parsed).is_err(), "accepted tampered file");
}

#[test]
fn fresh_and_legacy_layouts_open_list_and_get_every_entry() {
    let (_, value) = fixture();
    validate_fixture(&value).unwrap();
    let identity = parse_identity(IDENTITY).unwrap();
    for vault_vector in &value.vaults {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        materialize(&root, vault_vector);
        let store = Store::open(&root, &identity).unwrap();
        assert_eq!(
            store.layout(),
            if vault_vector.layout == "fresh" {
                Layout::Fresh
            } else {
                Layout::Legacy
            }
        );
        assert_eq!(store.presence(), &vault_vector.presence);
        assert_eq!(store.recipients().unwrap().len(), 1);
        assert_eq!(
            store.list(&identity).unwrap(),
            vec!["full", "minimal", "nested/large"]
        );
        for vector in &vault_vector.entries {
            let expected: Entry = serde_json::from_value(vector.expected.clone()).unwrap();
            let storage_path = if vault_vector.layout == "legacy" {
                root.join(format!("{}.age", vector.path))
            } else {
                root.join(&vector.storage_path)
            };
            assert!(storage_path.is_file(), "missing {}", vector.storage_path);
            let got = store.get(&vector.path, &identity).unwrap();
            assert_eq!(got, expected, "{} {}", vault_vector.name, vector.name);
            assert_eq!(
                serde_json::to_vec(&got).unwrap(),
                vector.expected_json.as_bytes(),
                "serialized JSON {} {}",
                vault_vector.name,
                vector.name
            );
            let debug = format!("{got:?}");
            for value in got.data.values() {
                if let serde_json::Value::String(value) = value.expose_secret() {
                    assert!(!debug.contains(value), "debug leaked entry value");
                }
            }
            assert_eq!(
                store.get_metadata(&vector.path, &identity).unwrap(),
                expected.metadata
            );
        }
        let expected_tree = if vault_vector.layout == "legacy" {
            &vault_vector.migration.before
        } else {
            &vault_vector.migration.after
        };
        let files = store.files().unwrap();
        assert_eq!(
            files.len(),
            expected_tree.files.len() + expected_tree.directories.len()
        );
        for file in &expected_tree.files {
            let got = files
                .iter()
                .find(|candidate| candidate.path == file.path)
                .unwrap();
            assert_eq!(got.kind, FileKind::Regular, "kind {}", file.path);
            #[cfg(unix)]
            assert_eq!(got.mode, file.mode, "mode {}", file.path);
            assert_eq!(got.size, file.size as u64, "size {}", file.path);
            assert_eq!(got.sha256, file.sha256, "hash {}", file.path);
        }
        for directory in &expected_tree.directories {
            let got = files
                .iter()
                .find(|candidate| candidate.path == directory.path)
                .unwrap();
            assert_eq!(got.kind, FileKind::Directory, "kind {}", directory.path);
            #[cfg(unix)]
            assert_eq!(got.mode, directory.mode, "mode {}", directory.path);
            assert_eq!(got.sha256, sha256_hex(b""), "hash {}", directory.path);
        }
    }
}

#[test]
fn fresh_layout_writes_a_new_entry_atomically_and_reads_it_back() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    let store = Store::open(root, &identity).unwrap();
    let mut data = BTreeMap::new();
    data.insert(
        "token".to_owned(),
        serde_json::Value::String("write-slice-secret".to_owned()),
    );
    let entry = Entry {
        path: "written".to_owned(),
        data: data.into(),
        ..Entry::default()
    };

    store.write_new_entry("written", &entry, &identity).unwrap();
    let written = store.get("written", &identity).unwrap();
    assert_eq!(written.data, entry.data);
    assert_eq!(written.metadata.version, 1);
    assert_eq!(written.metadata.created, written.metadata.updated);
    assert_ne!(written.metadata.created, "0001-01-01T00:00:00Z");
    assert_eq!(written.classification, 2);
    assert!(
        store
            .load_manifest(&identity)
            .unwrap()
            .entries
            .contains_key("written")
    );
    assert!(root.join("entries/written.age").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("entries/written.age"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(!fs::read_dir(root.join("entries")).unwrap().any(|item| {
        item.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".written.age.tmp-")
    }));

    let error = store
        .write_new_entry("written", &entry, &identity)
        .unwrap_err();
    assert!(matches!(error, StoreError::Config(message) if message.contains("replacement")));
}

/// Crafted `entries/**/*.age` files (they can arrive by git pull or rsync) whose
/// age header is cheap to write and minutes of work for the `age` crate's header
/// parser (debug build: a 64 KiB X25519 line about a minute, 2000 tiny stanzas
/// 67 s, one stanza of 200 body lines 21 s, 32 stanzas of 1 KiB lines 15 s, a
/// 2 MiB header over 100 s; Go needs 0.1-0.5 s for any of them). Opening the
/// store (which reconciles the manifest), listing, reading and verifying must
/// stay fast and fail the read with an ordinary envelope error.
#[test]
fn hostile_entry_headers_never_reach_the_age_parser() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    let crafted = |stanzas: &[u8]| {
        let mut raw = b"age-encryption.org/v1\n".to_vec();
        raw.extend_from_slice(stanzas);
        raw.extend_from_slice(b"--- ");
        raw.extend(std::iter::repeat_n(b'A', 43));
        raw.push(b'\n');
        raw.extend_from_slice(&[0; 64]);
        raw
    };
    let mut body_lines = b"-> X25519 ".to_vec();
    body_lines.extend(std::iter::repeat_n(b'A', 43));
    body_lines.push(b'\n');
    for _ in 0..200 {
        body_lines.extend(std::iter::repeat_n(b'A', 64));
        body_lines.push(b'\n');
    }
    body_lines.push(b'\n');
    let mut kilo_lines = Vec::new();
    for _ in 0..32 {
        kilo_lines.extend_from_slice(b"-> X25519 ");
        kilo_lines.extend(std::iter::repeat_n(b'z', 1000));
        kilo_lines.extend_from_slice(b"\nAAAA\n");
    }
    let mut huge_line = b"-> X25519 ".to_vec();
    huge_line.extend(std::iter::repeat_n(b'z', 64 * 1024));
    huge_line.extend_from_slice(b"\nAAAA\n");
    let mut two_mib = Vec::new();
    while two_mib.len() < (2 << 20) - 2000 {
        two_mib.extend_from_slice(b"-> a\n\n");
    }
    let shapes = [
        ("zz-line", crafted(&huge_line)),
        ("zz-tiny", crafted(&b"-> a\n\n".repeat(2000))),
        ("zz-body", crafted(&body_lines)),
        ("zz-kilo", crafted(&kilo_lines)),
        ("zz-two-mib", crafted(&two_mib)),
    ];
    fs::create_dir_all(root.join("entries/w")).unwrap();
    for (name, bytes) in &shapes {
        fs::write(root.join(format!("entries/w/{name}.age")), bytes).unwrap();
    }

    let started = std::time::Instant::now();
    let store = Store::open(root, &identity).unwrap();
    store.reconcile_manifest_on_open(&identity);
    let listed = store.list(&identity).unwrap();
    for (name, _) in &shapes {
        assert!(listed.contains(&format!("w/{name}")), "{name}");
        let error = store.get(&format!("w/{name}"), &identity).unwrap_err();
        assert!(
            error.to_string().contains("malformed age envelope"),
            "{name}: {error}"
        );
    }
    store.verify_manifest(&identity).unwrap();
    store.rebuild_manifest(&identity).unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "{} hostile headers took {elapsed:?}; the unguarded age parser needs minutes each",
        shapes.len()
    );
    // A legitimate entry next to them is untouched.
    assert!(store.get("minimal", &identity).is_ok());
}

#[test]
fn entry_shape_budget_is_checked_before_entry_deserialization() {
    let too_many =
        serde_json::json!({"data": {"array": vec![serde_json::Value::Null; MAX_ARRAY_ITEMS + 1]}});
    assert!(entry_budget::validate(&serde_json::to_vec(&too_many).unwrap(), "test").is_err());

    let mut deep = serde_json::Value::String("leaf".into());
    for _ in 0..MAX_ENTRY_DEPTH {
        deep = serde_json::json!({"nested": deep});
    }
    let deep = serde_json::json!({"data": {"root": deep}});
    assert!(entry_budget::validate(&serde_json::to_vec(&deep).unwrap(), "test").is_err());
}

#[test]
fn entry_shape_budget_counts_duplicate_raw_keys_like_go() {
    let duplicate_fields = std::iter::repeat_n("\"x\":0", MAX_ENTRY_FIELDS + 1)
        .collect::<Vec<_>>()
        .join(",");
    let plaintext = format!("{{\"data\":{{{duplicate_fields}}}}}");
    assert!(matches!(
        entry_budget::validate(plaintext.as_bytes(), "duplicate-keys"),
        Err(StoreError::ValueLimit(_))
    ));

    // Go merges duplicate map fields; both ports reject ambiguous envelopes.
    assert!(entry_budget::validate(br#"{"data":{},"DATA":{}}"#, "duplicate").is_err());
    let mut value: serde_json::Value =
        serde_json::from_slice(br#"{"DATA":{"secret":"kept"}}"#).unwrap();
    assert!(entry_budget::validate(br#"{"DATA":{"secret":"kept"}}"#, "case").is_ok());
    normalize_entry_data_key(&mut value);
    let entry: Entry = serde_json::from_value(value).unwrap();
    assert_eq!(entry.data["secret"], "kept");
}

#[test]
fn file_manifest_enumeration_obeys_depth_and_entry_limits() {
    let temp = tempfile::tempdir().unwrap();
    let identity = parse_identity(IDENTITY).unwrap();
    let (_, value) = fixture();
    materialize(temp.path(), &value.vaults[0]);
    fs::create_dir_all(temp.path().join("shallow")).unwrap();
    fs::write(temp.path().join("shallow/file"), b"ok").unwrap();
    fs::create_dir_all(temp.path().join("deep/one/two")).unwrap();
    fs::write(temp.path().join("deep/one/two/file"), b"too deep").unwrap();
    let store = Store::open(temp.path(), &identity).unwrap();

    assert!(matches!(
        store.files_with_limits(2, 100),
        Err(StoreError::ResourceLimit)
    ));
    let files = store
        .files_with_limits(MAX_VAULT_ENTRY_PATH_DEPTH + 1, 100)
        .unwrap();
    assert!(files.iter().any(|item| item.path == "shallow/file"));
    assert!(files.iter().any(|item| item.path == "deep/one/two/file"));
    assert!(matches!(
        store.files_with_limits(MAX_VAULT_ENTRY_PATH_DEPTH + 1, 1),
        Err(StoreError::ValueLimit(_))
    ));
}

#[test]
fn writer_refuses_entries_larger_than_the_read_budget() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let mut data = BTreeMap::new();
    let value = "x".repeat(MAX_VALUE_BYTES);
    for index in 0..17 {
        data.insert(
            format!("field-{index:02}"),
            serde_json::Value::String(value.clone()),
        );
    }
    let entry = Entry {
        data: data.into(),
        ..Entry::default()
    };
    assert!(matches!(
        store.write_new_entry("too-large", &entry, &identity),
        Err(StoreError::Limit {
            limit: MAX_ENTRY_PLAINTEXT_BYTES_V1,
            ..
        })
    ));
    assert!(!temp.path().join("entries/too-large.age").exists());
}

#[test]
fn fresh_layout_write_supports_pseudonymized_nested_and_dotted_paths() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    fs::write(
        root.join(CONFIG_FILE),
        b"vault:\n  pseudonymize_paths: true\n",
    )
    .unwrap();
    let store = Store::open(root, &identity).unwrap();
    let entry = Entry {
        data: EntryData::from([(
            "token".to_owned(),
            serde_json::Value::String("pseudonymized-secret".to_owned()),
        )]),
        ..Entry::default()
    };
    store
        .write_new_entry("nested.name/written.v1", &entry, &identity)
        .unwrap();
    let got = store.get("nested.name/written.v1", &identity).unwrap();
    assert_eq!(got.path, "nested.name/written.v1");
    assert_eq!(got.data, entry.data);
    assert!(!root.join("entries/nested.name").exists());
    let hash = symvault_crypto::pseudonymize_path(&identity, "nested.name/written.v1");
    assert!(
        root.join(format!("entries/{}/{}.age", &hash[..2], hash))
            .is_file()
    );
}

#[test]
fn fresh_layout_write_uses_all_configured_recipients_and_preserves_dots() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let other = parse_identity(
        "AGE-SECRET-KEY-18HD87KNMWKY3RW97YR2PYU6HGWDZXAGW6JF74LNNHUA6A8K5ZF9QTWUTK3",
    )
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    fs::write(
        root.join(RECIPIENTS_FILE),
        format!("{}\n", recipient_string(&other)),
    )
    .unwrap();
    let store = Store::open(root, &identity).unwrap();
    let entry = Entry::default();
    store
        .write_new_entry("service.v1", &entry, &identity)
        .unwrap();
    let ciphertext = fs::read(root.join("entries/service.v1.age")).unwrap();
    let decrypted: Entry =
        serde_json::from_slice(&symvault_crypto::decrypt(&ciphertext, &other).unwrap()).unwrap();
    assert_eq!(decrypted.data, entry.data);
    assert_eq!(decrypted.metadata.version, 1);
}

#[test]
fn fresh_layout_write_rejects_invalid_paths_before_touching_disk() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    let store = Store::open(root, &identity).unwrap();
    let error = store
        .write_new_entry("../written", &Entry::default(), &identity)
        .unwrap_err();
    assert!(matches!(error, StoreError::InvalidEntryPath(_)));
    assert!(!root.join("written.age").exists());
}
#[test]
fn malformed_encrypted_vectors_are_rejected() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    materialize(&root, &value.vaults[0]);
    let malformed_root = root.join("entries/malformed");
    fs::create_dir_all(&malformed_root).unwrap();
    for case in &value.malformed_cases {
        let error = symvault_crypto::decrypt(case.input.as_bytes(), &identity).unwrap_err();
        assert_eq!(
            error.class(),
            symvault_crypto::FailureClass::MalformedEnvelope,
            "{}",
            case.name
        );
        fs::write(
            malformed_root.join(format!("{}.age", case.name)),
            case.input.as_bytes(),
        )
        .unwrap();
    }
    let store = Store::open(&root, &identity).unwrap();
    let listed = store.list(&identity).unwrap();
    for case in &value.malformed_cases {
        let path = format!("malformed/{}", case.name);
        assert!(listed.contains(&path), "missing {path} from list");
        assert!(matches!(
            store.get(&path, &identity),
            Err(StoreError::Decryption(_))
        ));
    }
}

#[test]
fn bounded_reads_reject_oversized_config_and_entry() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let config_temp = tempfile::tempdir().unwrap();
    let config_root = config_temp.path();
    materialize(config_root, &value.vaults[0]);
    fs::write(
        config_root.join(CONFIG_FILE),
        vec![b'x'; (MAX_FILE_BYTES + 1) as usize],
    )
    .unwrap();
    assert!(matches!(
        Store::open(config_root, &identity),
        Err(StoreError::Limit { .. })
    ));

    let entry_temp = tempfile::tempdir().unwrap();
    let entry_root = entry_temp.path();
    materialize(entry_root, &value.vaults[0]);
    let store = Store::open(entry_root, &identity).unwrap();
    let entry_path = entry_root.join("entries/minimal.age");
    fs::write(
        &entry_path,
        vec![b'x'; MAX_ENTRY_CIPHERTEXT_BYTES_V1 as usize],
    )
    .unwrap();
    assert!(matches!(
        store.get("minimal", &identity),
        Err(StoreError::Decryption(_))
    ));
    fs::write(
        &entry_path,
        vec![b'x'; (MAX_ENTRY_CIPHERTEXT_BYTES_V1 + 1) as usize],
    )
    .unwrap();
    assert!(matches!(
        store.get("minimal", &identity),
        Err(StoreError::ResourceLimit)
    ));

    let oversized_plaintext = vec![b'x'; (MAX_ENTRY_PLAINTEXT_BYTES_V1 + 1) as usize];
    let encrypted = symvault_crypto::encrypt(
        &oversized_plaintext,
        &[parse_recipient(&recipient_string(&identity)).unwrap()],
    )
    .unwrap();
    fs::write(&entry_path, encrypted).unwrap();
    assert!(matches!(
        store.get("minimal", &identity),
        Err(StoreError::Limit {
            limit: MAX_ENTRY_PLAINTEXT_BYTES_V1,
            ..
        })
    ));
}

#[test]
fn path_validation_and_symlink_reads_fail_closed() {
    for path in [
        "../identity",
        "a/../../b",
        "./entry",
        "/absolute",
        "entries/../identity",
        "",
    ] {
        assert!(validate_entry_path(path).is_err(), "accepted {path:?}");
    }
    assert!(validate_entry_path(&vec!["d"; MAX_VAULT_ENTRY_PATH_DEPTH + 1].join("/")).is_err());
    assert!(validate_entry_path(&vec!["d"; MAX_VAULT_ENTRY_PATH_DEPTH].join("/")).is_ok());
    let (_, value) = fixture();
    let _identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    materialize(&root, &value.vaults[0]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            root.join("entries/minimal.age"),
            root.join("entries/link.age"),
        )
        .unwrap();
        assert!(matches!(
            Store::open(&root, &_identity),
            Err(StoreError::Symlink(_))
        ));
    }
}

#[test]
fn type_inference_matches_read_only_entry_contract() {
    let (_, value) = fixture();
    for vector in &value.vaults[0].type_vectors {
        let got = if vector.path.is_some() || vector.field.is_some() || vector.explicit.is_some() {
            infer_secret_type(
                vector.path.as_deref().unwrap_or_default(),
                vector.field.as_deref().unwrap_or_default(),
                &vector.value,
                vector.explicit.as_deref(),
            )
        } else {
            detect_secret_type(&vector.value)
        };
        assert_eq!(got.as_str(), vector.expected, "{}", vector.name);
    }
    assert_eq!(
        infer_secret_type("service/api-key", "", "ordinary", None),
        SecretType::ApiKey
    );
    assert_eq!(
        infer_secret_type("anything", "token", "ordinary", None),
        SecretType::BearerToken
    );
    assert_eq!(
        infer_secret_type("anything", "", "postgres://fixture", None),
        SecretType::DatabaseUrl
    );
    assert_eq!(
        infer_secret_type("anything", "", "ordinary", Some("certificate")),
        SecretType::Certificate
    );
    assert_eq!(
        infer_secret_type("anything", "", "ordinary", None),
        SecretType::Password
    );
}

#[test]
fn single_recipient_writer_infers_go_classification_from_string_values() {
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (_, fixture) = fixture();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let cases = [
        ("password", "ordinary", 2),
        ("api", concat!("AKIA", "1234567890123456"), 3),
        ("bearer", "header.payload.signature", 3),
        ("basic", "user:password", 3),
        ("database", "postgres://user:password@example", 3),
        ("ssh", concat!("-----BEGIN RSA ", "PRIVATE KEY-----"), 4),
        ("certificate", "-----BEGIN CERTIFICATE-----", 4),
        ("totp", "JBSWY3DPEHPK3PXP", 4),
    ];
    for (name, value, expected) in cases {
        let entry = Entry {
            data: EntryData::from([(
                "value".to_owned(),
                serde_json::Value::String(value.to_owned()),
            )]),
            ..Entry::default()
        };
        let path = format!("classification/{name}");
        store
            .write_entry_at(
                &path,
                &entry,
                &identity,
                "2026-09-08T10:11:12Z",
                false,
                None,
            )
            .unwrap();
        assert_eq!(
            store.get(&path, &identity).unwrap().classification,
            expected,
            "classification for {name}"
        );
    }
}

#[test]
fn file_manifest_is_sorted_and_contains_metadata() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_path_buf();
    materialize(&root, &value.vaults[0]);
    let store = Store::open(&root, &identity).unwrap();
    let files = store.files().unwrap();
    let paths: Vec<_> = files.iter().map(|file| file.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted);
    #[cfg(unix)]
    assert!(files.iter().all(|file| file.mode > 0));
}

#[cfg(unix)]
#[test]
fn file_manifest_replacement_after_traversal_uses_opened_metadata() {
    use std::os::unix::fs::PermissionsExt;

    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let relative = Path::new("replacement-race");
    let path = store.root.join(relative);
    let replacement = temp.path().join("replacement");
    fs::write(&path, b"old").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let observed = rooted::metadata(&store.root_cap, relative, &path).unwrap();

    // Reproduce the boundary between files()' metadata lookup and file_info()'s
    // read, without a scheduler-dependent race or a fabricated oracle fixture.
    let replacement_bytes = b"replacement with a different size and mode";
    fs::write(&replacement, replacement_bytes).unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o640)).unwrap();
    fs::rename(&replacement, &path).unwrap();
    let info = store
        .file_info(relative, observed, &read_admission::Batch::default())
        .unwrap();
    assert_eq!(info.path, "replacement-race");
    assert_eq!(info.kind, FileKind::Regular);
    assert_eq!(info.sha256, sha256_hex(replacement_bytes));
    assert_eq!(info.size, replacement_bytes.len() as u64);
    assert_eq!(info.mode, 0o640);
}

#[cfg(unix)]
#[test]
fn file_manifest_replacement_after_open_keeps_bytes_and_metadata_together() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("entry");
    let replacement = temp.path().join("replacement");
    let original_bytes = b"opened original";
    fs::write(&path, original_bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let opened = fs::File::open(&path).unwrap();

    fs::write(&replacement, b"new").unwrap();
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&replacement, &path).unwrap();
    let (bytes, metadata) = read_open_regular_with_metadata(opened, &path).unwrap();
    assert_eq!(bytes, original_bytes);
    assert_eq!(sha256_hex(&bytes), sha256_hex(original_bytes));
    assert_eq!(metadata.len(), original_bytes.len() as u64);
    assert_eq!(mode_bits(&metadata), 0o640);
    assert_eq!(fs::read(&path).unwrap(), b"new");
}

#[cfg(unix)]
#[test]
fn atomic_create_holds_parent_capability_across_ancestor_replacement() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let checked = root.path().join("checked");
    let outside = root.path().join("outside");
    fs::create_dir(&checked).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"must stay unchanged").unwrap();

    let parent = ensure_directory_recursive(&checked.canonicalize().unwrap()).unwrap();
    fs::rename(&checked, root.path().join("actual")).unwrap();
    symlink(&outside, &checked).unwrap();

    let target = checked.join("published.age");
    atomic_create(&target, b"published only in retained directory", &parent).unwrap();
    assert_eq!(
        fs::read(outside.join("sentinel")).unwrap(),
        b"must stay unchanged"
    );
    assert_eq!(
        fs::read(root.path().join("actual/published.age")).unwrap(),
        b"published only in retained directory"
    );
    assert!(!outside.join("published.age").exists());

    fs::write(
        root.path().join("actual/collision.age"),
        b"collision sentinel",
    )
    .unwrap();
    let collision = root.path().join("checked/collision.age");
    let error = atomic_create(&collision, b"replacement", &parent).unwrap_err();
    assert!(matches!(error, StoreError::Config(message) if message.contains("replacement")));
    assert_eq!(
        fs::read(root.path().join("actual/collision.age")).unwrap(),
        b"collision sentinel"
    );
}

#[cfg(unix)]
#[test]
fn write_new_entry_and_write_entry_at_reject_symlinked_entry_parent() {
    use std::os::unix::fs::symlink;

    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    let store = Store::open(root, &identity).unwrap();

    // Establish "entries/safe" as a real directory the store itself created.
    store
        .write_new_entry("safe/first", &Entry::default(), &identity)
        .unwrap();

    // An attacker who can write next to the vault (but not through it)
    // replaces that directory with a symlink to somewhere else entirely.
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("sentinel"), b"must stay unchanged").unwrap();
    let safe_dir = root.join("entries/safe");
    fs::remove_dir_all(&safe_dir).unwrap();
    symlink(outside.path(), &safe_dir).unwrap();
    let entries_before = fs::read_dir(outside.path()).unwrap().count();

    let new_entry_error = store
        .write_new_entry("safe/second", &Entry::default(), &identity)
        .unwrap_err();
    assert!(
        matches!(new_entry_error, StoreError::Symlink(_)),
        "write_new_entry followed a symlinked parent: {new_entry_error:?}"
    );

    let write_at_error = store
        .write_entry_at(
            "safe/third",
            &Entry::default(),
            &identity,
            "2026-01-01T00:00:00Z",
            false,
            None,
        )
        .unwrap_err();
    assert!(
        matches!(write_at_error, StoreError::Symlink(_)),
        "write_entry_at followed a symlinked parent: {write_at_error:?}"
    );

    assert_eq!(
        fs::read(outside.path().join("sentinel")).unwrap(),
        b"must stay unchanged"
    );
    assert_eq!(
        fs::read_dir(outside.path()).unwrap().count(),
        entries_before,
        "attacker-controlled directory gained new entries"
    );
    assert!(
        fs::symlink_metadata(&safe_dir)
            .unwrap()
            .file_type()
            .is_symlink(),
        "test setup invariant: the swapped path must still be the symlink"
    );
}

#[cfg(unix)]
#[test]
fn concurrent_capability_publication_creates_all_entries_without_temp_leaks() {
    use std::thread;

    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let parent_path = root_path.join("entries/shared/deep");
    let mut workers = Vec::new();
    for index in 0..8 {
        let parent_path = parent_path.clone();
        workers.push(thread::spawn(move || {
            let parent = ensure_directory_recursive(&parent_path).unwrap();
            let target = parent_path.join(format!("entry-{index}.age"));
            atomic_create(&target, format!("payload-{index}").as_bytes(), &parent).unwrap();
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }
    for index in 0..8 {
        assert_eq!(
            fs::read(parent_path.join(format!("entry-{index}.age"))).unwrap(),
            format!("payload-{index}").as_bytes()
        );
    }
    assert!(!fs::read_dir(&parent_path).unwrap().any(|item| {
        item.unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp-")
    }));
}

#[test]
fn malformed_recipient_does_not_create_destination_directories() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    materialize(root, &value.vaults[0]);
    fs::write(root.join(RECIPIENTS_FILE), b"not-an-age-recipient\n").unwrap();
    let store = Store::open(root, &identity).unwrap();
    assert!(matches!(
        store.write_new_entry("new/deep/entry", &Entry::default(), &identity),
        Err(StoreError::Config(_))
    ));
    assert!(!root.join("entries/new").exists());
}

#[test]
fn concurrent_same_target_fresh_writes_have_one_winner_and_no_temp_leak() {
    use std::sync::Arc;
    use std::thread;

    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Arc::new(Store::open(temp.path(), &identity).unwrap());
    let mut workers = Vec::new();
    for index in 0..8 {
        let store = Arc::clone(&store);
        let identity = parse_identity(IDENTITY).unwrap();
        workers.push(thread::spawn(move || {
            let entry = Entry {
                data: EntryData::from([(
                    "winner".to_owned(),
                    serde_json::Value::String(format!("payload-{index}")),
                )]),
                ..Entry::default()
            };
            store.write_new_entry("same-target", &entry, &identity)
        }));
    }
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(results.iter().filter(|result| result.is_err()).count(), 7);
    let stored = store.get("same-target", &identity).unwrap();
    let payload = stored.data["winner"].expose_secret().as_str().unwrap();
    assert!(payload.starts_with("payload-"));
    assert!(
        !fs::read_dir(temp.path().join("entries"))
            .unwrap()
            .any(|item| {
                item.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp-")
            })
    );
}

#[test]
fn go_index_salt_string_is_not_accepted_by_old_rust_schema() {
    #[allow(dead_code)]
    #[derive(serde::Deserialize)]
    struct OldRustIndexDocument {
        #[serde(rename = "v")]
        values: std::collections::BTreeMap<String, Vec<String>>,
        #[serde(rename = "c")]
        entry_count: usize,
        #[serde(rename = "p")]
        paths: std::collections::BTreeMap<String, EmptyIndexValue>,
        #[serde(rename = "s", default)]
        salt: Vec<u8>,
    }

    let go_document = r#"{
        "v":{"go-doc":["go-rust-accepted"]},
        "c":1,
        "p":{"go-doc":{}},
        "s":"AQIDBAUGBwgJCgsMDQ4PEA=="
    }"#;
    let old_result = serde_json::from_str::<OldRustIndexDocument>(go_document);
    assert!(
        old_result.is_err(),
        "old Rust Vec<u8> salt schema accepted Go base64 string"
    );
    let current = serde_json::from_str::<IndexDocument>(go_document).expect("current Go schema");
    assert_eq!(current.salt, (1u8..=16).collect::<Vec<_>>());
    assert_eq!(current.entry_count, 1);
    assert_eq!(current.values["go-doc"], vec!["go-rust-accepted"]);
    assert!(current.paths.contains_key("go-doc"));
}

#[test]
fn persisted_rust_metadata_matches_all_go_writer_vectors() {
    #[derive(Deserialize)]
    struct MetadataFixture {
        vectors: Vec<MetadataVector>,
    }
    #[derive(Deserialize)]
    struct MetadataVector {
        name: String,
        input: Entry,
        pending_write: Option<WriteRecord>,
        path: String,
        pseudonymize: bool,
        now: String,
        expected: Entry,
        expected_json: String,
    }

    let raw = include_str!("../../../testdata/port/store/metadata.json");
    let metadata_fixture: MetadataFixture = serde_json::from_str(raw).unwrap();
    assert_eq!(metadata_fixture.vectors.len(), 8);
    let case_ids: Vec<_> = metadata_fixture
        .vectors
        .iter()
        .map(|vector| vector.name.as_str())
        .collect();
    assert_eq!(
        case_ids,
        [
            "created_zero_pending",
            "nil_data_existing_version",
            "created_nonzero",
            "offset_clock",
            "created_zero_offset",
            "created_zero_walltime_offset",
            "created_near_zero_nonzero",
            "version_overflow",
        ]
    );

    let (_, store_fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &store_fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();

    for vector in metadata_fixture.vectors {
        // The overflow oracle intentionally has no logical path because it is
        // a pure metadata case; give it a valid publication path here without
        // changing the metadata input or expected wire bytes.
        let path = if vector.path.is_empty() {
            "metadata/version-overflow"
        } else {
            vector.path.as_str()
        };
        store
            .write_entry_at(
                path,
                &vector.input,
                &identity,
                &vector.now,
                vector.pseudonymize,
                vector.pending_write.as_ref(),
            )
            .unwrap_or_else(|error| panic!("{}: {error}", vector.name));
        let persisted = store
            .get(path, &identity)
            .unwrap_or_else(|error| panic!("{}: {error}", vector.name));
        assert_eq!(
            persisted.metadata, vector.expected.metadata,
            "{}",
            vector.name
        );
        let mut expected = vector.expected.clone();
        assert_eq!(
            serde_json::to_string(&expected).unwrap(),
            vector.expected_json
        );
        expected.classification = infer_classification(&expected);
        assert_eq!(
            serde_json::to_string(&persisted).unwrap(),
            serde_json::to_string(&expected).unwrap(),
            "persisted wire output for {}",
            vector.name
        );
    }
}

#[cfg(unix)]
#[test]
fn root_acquisition_rejects_replaced_root_before_parsing_invalid_config() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("vault");
    let moved = temp.path().join("moved");
    let replacement = temp.path().join("replacement");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::write(
        root.join("config.yaml"),
        b"vault:\n  pseudonymize_paths: false\n",
    )
    .unwrap();
    fs::write(root.join("identity.age"), b"presence fixture").unwrap();
    let canonical_root = root.canonicalize().unwrap();
    let hook_ran = Arc::new(AtomicBool::new(false));
    let error = Store::open_with_root_acquisition(
        &root,
        {
            let root = root.clone();
            let canonical_root = canonical_root.clone();
            let moved = moved.clone();
            let replacement = replacement.clone();
            let hook_ran = hook_ran.clone();
            move |canonical| {
                assert_eq!(canonical, canonical_root);
                fs::rename(&root, &moved).unwrap();
                fs::rename(&replacement, &root).unwrap();
                fs::write(root.join("config.yaml"), b"vault: invalid\n").unwrap();
                fs::write(root.join("identity.age"), b"outsider identity").unwrap();
                hook_ran.store(true, Ordering::SeqCst);
            }
        },
        false,
    )
    .unwrap_err();
    assert!(hook_ran.load(Ordering::SeqCst));
    assert!(matches!(error, StoreError::RootChanged(path) if path == root));
    assert!(moved.join("config.yaml").exists());
}

#[cfg(unix)]
#[test]
fn open_rejects_user_owned_final_root_symlink() {
    use std::os::unix::{fs::MetadataExt, fs::symlink};

    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    let alias = temp.path().join("alias");
    fs::create_dir_all(&real).unwrap();
    fs::write(
        real.join(CONFIG_FILE),
        b"vault:\n  pseudonymize_paths: false\n",
    )
    .unwrap();
    fs::write(real.join(IDENTITY_FILE), b"identity").unwrap();
    symlink(&real, &alias).unwrap();
    if fs::symlink_metadata(&alias).unwrap().uid() == 0 {
        return;
    }

    let error = Store::open(&alias, &parse_identity(IDENTITY).unwrap()).unwrap_err();
    assert!(matches!(error, StoreError::Symlink(path) if path == alias));
}

#[cfg(unix)]
#[test]
fn legacy_migration_rejects_user_owned_symlink_ancestors() {
    use std::os::unix::{fs::MetadataExt, fs::symlink};

    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    let vault = real.join("vault");
    let alias = temp.path().join("alias");
    fs::create_dir_all(&vault).unwrap();
    fs::write(
        vault.join(CONFIG_FILE),
        b"vault:\n  pseudonymize_paths: false\n",
    )
    .unwrap();
    fs::write(vault.join(IDENTITY_FILE), b"identity").unwrap();
    fs::write(vault.join("legacy.age"), b"ciphertext").unwrap();
    symlink(&real, &alias).unwrap();
    if fs::symlink_metadata(&alias).unwrap().uid() == 0 {
        return;
    }

    let store = Store::open(alias.join("vault"), &parse_identity(IDENTITY).unwrap()).unwrap();
    let error = store.migrate_legacy().unwrap_err();
    assert!(matches!(error, StoreError::Symlink(path) if path == alias));
    assert_eq!(fs::read(vault.join("legacy.age")).unwrap(), b"ciphertext");
    assert!(!vault.join("entries").exists());
}

#[cfg(unix)]
#[test]
fn read_list_verify_and_files_use_the_retained_root_capability() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("vault");
    let moved = temp.path().join("moved");
    fs::create_dir(&root).unwrap();
    materialize(&root, &fixture.vaults[0]);
    let store = Store::open(&root, &identity).unwrap();

    fs::rename(&root, &moved).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(root.join(CONFIG_FILE), b"vault: invalid\n").unwrap();
    fs::write(root.join(IDENTITY_FILE), b"replacement identity").unwrap();

    assert_eq!(
        store.get("minimal", &identity).unwrap(),
        serde_json::from_value::<Entry>(fixture.vaults[0].entries[0].expected.clone()).unwrap()
    );
    let verification = store.verify_manifest(&identity).unwrap();
    assert_eq!(verification.ok, 3);
    assert!(verification.missing.is_empty());
    assert!(verification.tampered.is_empty());
    assert!(
        store
            .list(&identity)
            .unwrap()
            .contains(&"minimal".to_owned())
    );
    assert!(
        store
            .files()
            .unwrap()
            .iter()
            .any(|file| file.path == "entries/minimal.age")
    );
    assert!(moved.join("entries/minimal.age").is_file());
}

#[test]
fn manifest_verification_ignores_size_mismatch_like_go() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let mut manifest = store.load_manifest(&identity).unwrap();
    manifest.entries.get_mut("minimal").unwrap().size += 1;
    store.write_manifest(&manifest, &identity).unwrap();

    let result = store.verify_manifest(&identity).unwrap();
    assert_eq!(result.ok, 3);
    assert!(result.tampered.is_empty());
}

#[test]
fn manifest_rejects_too_many_entries_before_building_map() {
    let mut json = String::from(
        "{\"version\":1,\"generation\":0,\"created\":\"\",\"updated\":\"\",\"entries\":{",
    );
    for index in 0..=MAX_VAULT_ENTRY_COUNT {
        if index != 0 {
            json.push(',');
        }
        json.push_str(&format!(
            "\"entry-{index}\":{{\"sha256\":\"\",\"size\":0,\"mtime\":\"\"}}"
        ));
    }
    json.push_str("}}");
    let error = serde_json::from_str::<Manifest>(&json).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("manifest entry count exceeds limit")
    );
}

#[cfg(unix)]
#[test]
fn manifest_preserves_existing_zero_created_and_crosses_i32_generation_boundary() {
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("entries")).unwrap();
    fs::write(
        root.join(CONFIG_FILE),
        b"vault:\n  pseudonymize_paths: false\n",
    )
    .unwrap();
    fs::write(root.join(IDENTITY_FILE), b"presence fixture").unwrap();
    let store = Store::open(root, &identity).unwrap();
    store
        .write_manifest(
            &Manifest {
                version: 0,
                generation: i64::from(i32::MAX),
                created: go_zero_time(),
                updated: go_zero_time(),
                entries: BTreeMap::new(),
            },
            &identity,
        )
        .unwrap();
    store
        .update_manifest_entry("crossing", b"ciphertext", &identity)
        .unwrap();
    let after_update = store.load_manifest(&identity).unwrap();
    assert_eq!(after_update.version, 1);
    assert_eq!(after_update.generation, i64::from(i32::MAX) + 1);
    assert_eq!(after_update.created, go_zero_time());
    assert!(!after_update.updated.is_empty());
    assert!(!after_update.entries["crossing"].mtime.is_empty());
    store.remove_manifest_entry("crossing", &identity).unwrap();
    let after_remove = store.load_manifest(&identity).unwrap();
    assert_eq!(after_remove.generation, i64::from(i32::MAX) + 2);
    assert_eq!(after_remove.created, go_zero_time());
}

#[test]
fn concurrent_manifest_updates_preserve_every_record() {
    use std::sync::Arc;

    let (_, fixture) = fixture();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let identity = parse_identity(IDENTITY).unwrap();
    let store = Arc::new(Store::open(temp.path(), &identity).unwrap());
    let mut workers = Vec::new();
    for index in 0..8 {
        let store = Arc::clone(&store);
        workers.push(std::thread::spawn(move || {
            let identity = parse_identity(IDENTITY).unwrap();
            store.update_manifest_entry(&format!("concurrent/{index}"), b"ciphertext", &identity)
        }));
    }
    for worker in workers {
        worker.join().unwrap().unwrap();
    }

    let manifest = store.load_manifest(&identity).unwrap();
    assert_eq!(manifest.entries.len(), 11);
    for index in 0..8 {
        assert!(
            manifest
                .entries
                .contains_key(&format!("concurrent/{index}"))
        );
    }
}

#[cfg(unix)]
fn wait_for_process_marker(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.is_file() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for subprocess marker {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
struct ManifestTestChild(Child);

#[cfg(unix)]
impl ManifestTestChild {
    fn wait_for_exit(&mut self, timeout: Duration) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "manifest subprocess did not exit before deadline",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill_and_reap(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            match self.0.kill() {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        // Setup bound, not the behavior under test: generous so load and coverage
        // instrumentation cannot win the race (#1564-#1567).
        self.wait_for_exit(Duration::from_secs(30))?;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for ManifestTestChild {
    fn drop(&mut self) {
        // Also clean up if a marker, lock, or record assertion panics.
        if let Err(error) = self.kill_and_reap() {
            eprintln!("manifest subprocess cleanup failed: {error}");
        }
    }
}

#[cfg(unix)]
#[test]
fn manifest_subprocess_timeout_kills_and_reaps_child() {
    let mut child = ManifestTestChild(Command::new("/bin/sleep").arg("30").spawn().unwrap());
    let error = child.wait_for_exit(Duration::from_millis(50)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    child.kill_and_reap().unwrap();
    assert!(!child.0.try_wait().unwrap().unwrap().success());
}

#[cfg(unix)]
fn write_manifest_process_entries(store: &Store, identity: &Identity, writer: &str) {
    for index in 0..MANIFEST_PROCESS_WRITES {
        store
            .write_entry_with_recipients_at(
                &format!("process/{writer}/{index}"),
                &Entry::default(),
                identity,
                "2026-09-08T10:11:12Z",
                None,
            )
            .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn cross_process_manifest_writers_preserve_records_and_rebuild_recovers() {
    let (_, fixture) = fixture();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let root = temp.path().to_path_buf();
    let identity = parse_identity(IDENTITY).unwrap();
    let store = Store::open(&root, &identity).unwrap();
    let before = store.load_manifest(&identity).unwrap();

    let lock = store.acquire_write_lock().unwrap();
    let mut child = ManifestTestChild(Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::cross_process_manifest_writers_preserve_records_and_rebuild_recovers_worker",
            "--nocapture",
        ])
        .env(MANIFEST_PROCESS_ROOT, &root)
        .spawn()
        .unwrap());
    wait_for_process_marker(&root.join(MANIFEST_PROCESS_READY));
    fs::write(root.join(MANIFEST_PROCESS_START), b"start").unwrap();
    wait_for_process_marker(&root.join(MANIFEST_PROCESS_REBUILD_STARTED));
    // The child now attempts the production rebuild RMW while this process
    // holds the same lock used by production writers. It must stay blocked.
    let blocked_until = Instant::now() + Duration::from_millis(250);
    while Instant::now() < blocked_until {
        assert!(
            !root.join(MANIFEST_PROCESS_REBUILD_DONE).exists(),
            "rebuild completed while the production manifest lock was held"
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "subprocess exited early"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(store.load_manifest(&identity).unwrap(), before);
    lock.unlock().unwrap();
    drop(lock);
    wait_for_process_marker(&root.join(MANIFEST_PROCESS_REBUILD_DONE));
    wait_for_process_marker(&root.join(MANIFEST_PROCESS_WRITERS_READY));
    fs::write(root.join(MANIFEST_PROCESS_WRITERS_START), b"start").unwrap();
    write_manifest_process_entries(&store, &identity, "parent");
    assert!(
        child
            .wait_for_exit(Duration::from_secs(10))
            .unwrap()
            .success(),
        "manifest writer subprocess failed"
    );

    let after_writes = store.load_manifest(&identity).unwrap();
    // Generation counts flushes, not individual writes: Go may coalesce
    // writes inside its 50ms debounce window. Check records and integrity.
    assert_eq!(
        after_writes.entries.len(),
        before.entries.len() + MANIFEST_PROCESS_WRITES * 2
    );
    for writer in ["parent", "child"] {
        for index in 0..MANIFEST_PROCESS_WRITES {
            assert!(
                after_writes
                    .entries
                    .contains_key(&format!("process/{writer}/{index}")),
                "missing {writer} manifest record {index}"
            );
        }
    }

    let verification = store.verify_manifest(&identity).unwrap();
    assert_eq!(verification.ok, after_writes.entries.len());
    assert!(verification.missing.is_empty());
    assert!(verification.tampered.is_empty());
    assert!(verification.unknown.is_empty());

    let malformed = b"malformed manifest bytes";
    fs::write(root.join(MANIFEST_FILE), malformed).unwrap();
    let error = store
        .update_manifest_entry("must-not-write", b"ciphertext", &identity)
        .unwrap_err();
    assert!(matches!(
        error,
        StoreError::Decryption(_) | StoreError::Config(_)
    ));
    assert_eq!(fs::read(root.join(MANIFEST_FILE)).unwrap(), malformed);

    let rebuilt = store.rebuild_manifest(&identity).unwrap();
    let persisted = store.load_manifest(&identity).unwrap();
    assert_eq!(rebuilt, persisted);
    assert_eq!(persisted.generation, 1);
    assert_ne!(persisted.created, go_zero_time());
    assert_ne!(persisted.updated, go_zero_time());
    assert_eq!(
        persisted.entries.len(),
        before.entries.len() + MANIFEST_PROCESS_WRITES * 2
    );
    for writer in ["parent", "child"] {
        for index in 0..MANIFEST_PROCESS_WRITES {
            assert!(
                persisted
                    .entries
                    .contains_key(&format!("process/{writer}/{index}")),
                "rebuild lost {writer} manifest record {index}"
            );
        }
    }
    let verification = store.verify_manifest(&identity).unwrap();
    assert_eq!(verification.ok, persisted.entries.len());
    assert!(verification.missing.is_empty());
    assert!(verification.tampered.is_empty());
    assert!(verification.unknown.is_empty());
}

#[cfg(unix)]
#[test]
fn cross_process_manifest_writers_preserve_records_and_rebuild_recovers_worker() {
    let Some(root) = env::var_os(MANIFEST_PROCESS_ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    let identity = parse_identity(IDENTITY).unwrap();
    let store = Store::open(&root, &identity).unwrap();
    fs::write(root.join(MANIFEST_PROCESS_READY), b"ready").unwrap();
    wait_for_process_marker(&root.join(MANIFEST_PROCESS_START));
    fs::write(root.join(MANIFEST_PROCESS_REBUILD_STARTED), b"started").unwrap();
    store.rebuild_manifest(&identity).unwrap();
    fs::write(root.join(MANIFEST_PROCESS_REBUILD_DONE), b"done").unwrap();
    fs::write(root.join(MANIFEST_PROCESS_WRITERS_READY), b"ready").unwrap();
    wait_for_process_marker(&root.join(MANIFEST_PROCESS_WRITERS_START));
    write_manifest_process_entries(&store, &identity, "child");
}

#[test]
fn metadata_clock_requires_rfc3339_and_preserves_semantic_go_zero() {
    let identity = parse_identity(IDENTITY).unwrap();
    let (_, fixture) = fixture();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let entry = Entry::default();
    let zero = go_zero_time();
    store
        .write_entry_at("clock-zero", &entry, &identity, &zero, false, None)
        .unwrap();
    assert_eq!(
        store.get("clock-zero", &identity).unwrap().metadata.created,
        zero
    );
    let malformed = "2026-09-08T10:11:12Zgarbage";
    assert!(
        store
            .write_entry_at("clock-malformed", &entry, &identity, malformed, false, None)
            .is_err()
    );
}

#[test]
fn write_entry_at_config_layout_remains_authoritative_for_conflicting_flags() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    for (config_pseudo, override_pseudo) in [(false, true), (true, false)] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        materialize(root, &fixture.vaults[0]);
        fs::write(
            root.join(CONFIG_FILE),
            format!(
                "vault:
  pseudonymize_paths: {}
",
                config_pseudo
            ),
        )
        .unwrap();
        let store = Store::open(root, &identity).unwrap();
        let path = format!("override/{}", config_pseudo);
        store
            .write_entry_at(
                &path,
                &Entry::default(),
                &identity,
                "2026-09-08T10:11:12Z",
                override_pseudo,
                None,
            )
            .unwrap();
        let hash = symvault_crypto::pseudonymize_path(&identity, &path);
        let configured_file = if config_pseudo {
            root.join(format!("entries/{}/{}.age", &hash[..2], hash))
        } else {
            root.join(format!("entries/{}.age", path))
        };
        assert!(configured_file.is_file());
        if config_pseudo {
            assert!(!root.join(format!("entries/{}.age", path)).exists());
        } else {
            assert!(
                !root
                    .join(format!("entries/{}/{}.age", &hash[..2], hash))
                    .exists()
            );
        }
        let got = store.get(&path, &identity).unwrap();
        assert_eq!(got.path, path);
        assert!(store.list(&identity).unwrap().contains(&path));
        let manifest = store.load_manifest(&identity).unwrap();
        assert!(manifest.entries.contains_key(&path));
        store.delete_entry_with_identity(&path, &identity).unwrap();
        assert!(!store.entry_exists(&path, &identity).unwrap());
        assert!(!store.list(&identity).unwrap().contains(&path));
        let after = store.load_manifest(&identity).unwrap();
        assert!(!after.entries.contains_key(&path));
    }
}

#[test]
fn open_preserves_legacy_validation_error_order() {
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join(IDENTITY_FILE), b"identity").unwrap();
    fs::write(
        root.join(RECIPIENTS_FILE),
        b"invalid recipient
",
    )
    .unwrap();
    let error = Store::open(root, &identity).unwrap_err();
    assert!(
        matches!(error, StoreError::MissingFile(path) if path == root.canonicalize().unwrap().join(CONFIG_FILE))
    );
    fs::write(
        root.join(CONFIG_FILE),
        b"vault: invalid
",
    )
    .unwrap();
    fs::remove_file(root.join(IDENTITY_FILE)).unwrap();
    let error = Store::open(root, &identity).unwrap_err();
    assert!(
        matches!(error, StoreError::MissingFile(path) if path == root.canonicalize().unwrap().join(IDENTITY_FILE))
    );
    fs::write(root.join(IDENTITY_FILE), b"identity").unwrap();
    let error = Store::open(root, &identity).unwrap_err();
    assert!(matches!(error, StoreError::Config(_)));
}

#[cfg(unix)]
#[test]
fn fresh_and_legacy_scans_keep_the_shared_path_depth_limit() {
    let identity = parse_identity(IDENTITY).unwrap();
    let deep = (0..63).map(|_| "deep").collect::<Vec<_>>().join("/");
    let path = format!("{deep}/entry");
    let fresh_temp = tempfile::tempdir().unwrap();
    fs::create_dir(fresh_temp.path().join("entries")).unwrap();
    fs::write(
        fresh_temp.path().join(CONFIG_FILE),
        b"vault: {}
",
    )
    .unwrap();
    fs::write(fresh_temp.path().join(IDENTITY_FILE), b"identity").unwrap();
    let fresh = Store::open(fresh_temp.path(), &identity).unwrap();
    fresh
        .write_new_entry(&path, &Entry::default(), &identity)
        .unwrap();
    fs::create_dir(fresh_temp.path().join("entries2")).unwrap();
    fs::copy(
        fresh_temp
            .path()
            .join("entries")
            .join(&path)
            .with_extension("age"),
        fresh_temp.path().join("entries2/foo.age"),
    )
    .unwrap();
    assert_eq!(
        fresh.list(&identity).unwrap(),
        vec![path.clone(), "entries2/foo".to_owned()]
    );
    let legacy_temp = tempfile::tempdir().unwrap();
    fs::create_dir(legacy_temp.path().join("entries")).unwrap();
    fs::write(
        legacy_temp.path().join(CONFIG_FILE),
        b"vault: {}
",
    )
    .unwrap();
    fs::write(legacy_temp.path().join(IDENTITY_FILE), b"identity").unwrap();
    let source = Store::open(legacy_temp.path(), &identity).unwrap();
    source
        .write_new_entry(&path, &Entry::default(), &identity)
        .unwrap();
    let source_path = legacy_temp
        .path()
        .join("entries")
        .join(&path)
        .with_extension("age");
    let legacy_path = legacy_temp.path().join(&path).with_extension("age");
    fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
    fs::rename(source_path, &legacy_path).unwrap();
    fs::remove_dir_all(legacy_temp.path().join("entries")).unwrap();
    fs::create_dir(legacy_temp.path().join("entries")).unwrap();
    let legacy = Store::open(legacy_temp.path(), &identity).unwrap();
    assert_eq!(legacy.list(&identity).unwrap(), vec![path]);
}

#[cfg(unix)]
#[test]
fn rooted_walk_depth_matches_walkdir_at_exact_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("a/b/c")).unwrap();
    for relative in ["root.age", "a/one.age", "a/b/two.age", "a/b/c/three.age"] {
        fs::write(temp.path().join(relative), b"fixture").unwrap();
    }
    let root = fs::File::open(temp.path()).unwrap();
    for depth in 0..=4 {
        if depth < 4 {
            assert!(matches!(
                rooted::walk_with_limits(&root, temp.path(), Some(depth), None),
                Err(StoreError::ResourceLimit)
            ));
            continue;
        }
        let mut expected = walkdir::WalkDir::new(temp.path())
            .max_depth(depth)
            .into_iter()
            .map(Result::unwrap)
            .filter(|entry| entry.depth() > 0)
            .map(|entry| {
                entry
                    .path()
                    .strip_prefix(temp.path())
                    .unwrap()
                    .to_path_buf()
            })
            .collect::<Vec<_>>();
        let mut actual = rooted::walk_with_limits(&root, temp.path(), Some(depth), None)
            .unwrap()
            .into_iter()
            .map(|entry| entry.relative)
            .collect::<Vec<_>>();
        expected.sort();
        actual.sort();
        assert_eq!(actual, expected, "depth {depth}");
    }
}

#[cfg(unix)]
#[test]
fn rooted_walk_rejects_entry_count_overflow() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("one.age"), b"1").unwrap();
    fs::write(temp.path().join("two.age"), b"2").unwrap();
    let root = fs::File::open(temp.path()).unwrap();
    assert!(matches!(
        rooted::walk_with_limits(&root, temp.path(), None, Some(1)),
        Err(StoreError::ValueLimit(_))
    ));
}
#[cfg(unix)]
#[test]
fn vault_root_walk_skips_git_like_go_legacy_scan() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    // A `.git` object directory the walker cannot read stands in for one that
    // `git gc --auto` removes while the walk runs; Go never descends into it.
    fs::create_dir_all(temp.path().join(".git/objects/42")).unwrap();
    fs::write(temp.path().join(".git/objects/42/obj"), b"x").unwrap();
    fs::set_permissions(
        temp.path().join(".git/objects"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    fs::create_dir_all(temp.path().join("entries/.git")).unwrap();
    fs::write(temp.path().join("entries/.git/kept.age"), b"1").unwrap();
    fs::write(temp.path().join("legacy.age"), b"2").unwrap();
    let root = fs::File::open(temp.path()).unwrap();
    let walked = rooted::walk_vault_root_with_limits(&root, temp.path(), None, None);
    fs::set_permissions(
        temp.path().join(".git/objects"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let mut relative = walked
        .unwrap()
        .into_iter()
        .map(|entry| entry.relative)
        .collect::<Vec<_>>();
    relative.sort();
    let expected: Vec<PathBuf> = [
        ".git",
        "entries",
        "entries/.git",
        "entries/.git/kept.age",
        "legacy.age",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    assert_eq!(relative, expected);
    // The plain walk still reports everything (and fails on the unreadable dir).
    let root = fs::File::open(temp.path()).unwrap();
    assert!(
        rooted::walk_with_limits(&root, temp.path(), None, None)
            .unwrap()
            .iter()
            .any(|entry| entry.relative == Path::new(".git/objects/42/obj"))
    );
}

/// Issue #1568: `git gc --auto` (detached, so it outlives the git command that
/// started it) packs loose objects and removes `.git/objects/<xx>` while the
/// vault root is scanned. A scan that descended into `.git` saw `readdir`
/// report a directory that had vanished before it was opened and failed with
/// `failed to read .git/objects/<xx>: No such file or directory`. Churn the
/// object directories the way gc does and require every vault-root scan to
/// succeed.
#[cfg(unix)]
#[test]
fn vault_root_walk_survives_git_object_directories_vanishing() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let temp = tempfile::tempdir().unwrap();
    let objects = temp.path().join(".git/objects");
    fs::create_dir_all(&objects).unwrap();
    fs::create_dir_all(temp.path().join("entries")).unwrap();
    fs::write(temp.path().join("entries/a.age"), b"1").unwrap();
    for index in 0..64 {
        fs::create_dir_all(objects.join(format!("{index:02x}"))).unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let churn = {
        let objects = objects.clone();
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for index in 0..64 {
                    let directory = objects.join(format!("{index:02x}"));
                    let _ = fs::remove_dir(&directory);
                    let _ = fs::create_dir(&directory);
                }
            }
        })
    };
    let root = fs::File::open(temp.path()).unwrap();
    let mut failure = None;
    for _ in 0..2000 {
        if let Err(error) = rooted::walk_vault_root_with_limits(&root, temp.path(), None, None) {
            failure = Some(error.to_string());
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    churn.join().unwrap();
    assert_eq!(failure, None);
}

#[derive(Debug, Deserialize, Serialize)]
struct Store004Fixture {
    schema_version: u32,
    oracle: Store004Oracle,
    cases: Vec<Store004Case>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Store004Oracle {
    commit: String,
    release: String,
    source_files: Vec<String>,
    source_digest: String,
    generator_files: Vec<String>,
    generator_digest: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct Store004Case {
    case_id: String,
    pseudonymize: bool,
    highlevel: String,
    entry_exists: bool,
    manifest_kind: String,
    manifest_load: String,
}

/// Frozen digests of the STORE-004 oracle (sha256 over `name\0bytes\0` of the sorted
/// source files at the pinned commit, and of the generator files): the check no
/// longer needs the Go tree or the git history.
const STORE004_SOURCE_DIGEST: &str =
    "ce11654f548221307d12fdfdca54654abdad28eec207df765cca73f6b67ea008";
const STORE004_GENERATOR_DIGEST: &str =
    "81b44be714ba8026ff8e2b2cd3ade27079d022dc59a02062f7ec7a757b4c9011";

type Store004Mutation = (&'static str, fn(&mut Store004Fixture));

/// Replaces the first character of a hex digest with a character guaranteed
/// to differ from it, so the mutation is never an accidental no-op on a
/// digest that happens to already start with the literal replacement.
fn flip_first_hex_char(digest: &mut String) {
    let first = digest.chars().next().expect("non-empty digest");
    let replacement = if first == '0' { '1' } else { '0' };
    digest.replace_range(..1, &replacement.to_string());
}

fn validate_store004_provenance(value: &Store004Fixture) -> Result<(), String> {
    let source_files: Vec<String> = vec![
        "internal/config/config.go".into(),
        "internal/config/config_load.go".into(),
        "internal/config/schema.go".into(),
        "internal/vault/entry.go".into(),
        "internal/vault/entry_readwrite.go".into(),
        "internal/vault/manifest.go".into(),
    ];
    let generator_files: Vec<String> = vec![
        "scripts/rust-port/cmd/store004gen/archive_extract.go".into(),
        "scripts/rust-port/cmd/store004gen/archive_extract_test.go".into(),
        "scripts/rust-port/cmd/store004gen/main.go".into(),
        "scripts/rust-port/cmd/store004gen/main_test.go".into(),
        "scripts/rust-port/cmd/store004gen/process_group_unix.go".into(),
        "scripts/rust-port/cmd/store004gen/process_group_windows.go".into(),
        "scripts/rust-port/cmd/store004gen/process_group_windows_test.go".into(),
    ];
    if value.oracle.commit != "caadd5ef95e8f19fabd3ae3d2c04caa296f2fd44"
        || value.oracle.release != "v0.22.1"
        || value.oracle.source_files != source_files
        || value.oracle.generator_files != generator_files
    {
        return Err("STORE-004 oracle identity/file inventory mismatch".into());
    }
    if value.oracle.source_digest != STORE004_SOURCE_DIGEST {
        return Err("STORE-004 pinned source digest mismatch".into());
    }
    if value.oracle.generator_digest != STORE004_GENERATOR_DIGEST {
        return Err("STORE-004 generator digest mismatch".into());
    }
    Ok(())
}

#[test]
fn store004_fixture_provenance_is_bound_and_mutations_fail_closed() {
    let raw = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/port/store/store004_manifest_failure.json"
    ))
    .unwrap();
    let mut value: Store004Fixture = serde_json::from_str(&raw).unwrap();
    validate_store004_provenance(&value).unwrap();

    let mutations: Vec<Store004Mutation> = vec![
        ("commit", |v: &mut Store004Fixture| {
            v.oracle.commit = "tampered".into()
        }),
        ("source_digest", |v: &mut Store004Fixture| {
            flip_first_hex_char(&mut v.oracle.source_digest)
        }),
        ("generator_digest", |v: &mut Store004Fixture| {
            flip_first_hex_char(&mut v.oracle.generator_digest)
        }),
        ("source_files", |v: &mut Store004Fixture| {
            v.oracle.source_files[0] = "tampered.go".into()
        }),
        ("generator_files", |v: &mut Store004Fixture| {
            v.oracle.generator_files[0] = "tampered.go".into()
        }),
    ];
    for (name, mutate) in mutations {
        let original = serde_json::to_value(&value).unwrap();
        mutate(&mut value);
        assert!(
            validate_store004_provenance(&value).is_err(),
            "provenance validator accepted {name} mutation"
        );
        value = serde_json::from_value(original).unwrap();
    }
}

#[test]
fn store004_high_level_writer_discards_manifest_publication_failure() {
    let raw = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/port/store/store004_manifest_failure.json"
    ))
    .unwrap();
    let store004_fixture: Store004Fixture = serde_json::from_str(&raw).unwrap();
    assert_eq!(store004_fixture.schema_version, 1);
    assert_eq!(store004_fixture.oracle.release, "v0.22.1");
    assert_eq!(
        store004_fixture.oracle.commit,
        "caadd5ef95e8f19fabd3ae3d2c04caa296f2fd44"
    );
    let cases = store004_fixture.cases;
    assert_eq!(cases.len(), 2);
    for (index, case) in cases.into_iter().enumerate() {
        assert_eq!(case.case_id, "WRITE-MANIFEST-FAILURE-001");
        assert_eq!(case.pseudonymize, index == 1);
        let (_, fixture) = fixture();
        let temp = tempfile::tempdir().unwrap();
        materialize(temp.path(), &fixture.vaults[0]);
        if case.pseudonymize {
            fs::write(
                temp.path().join(CONFIG_FILE),
                b"vault:
  pseudonymize_paths: true
",
            )
            .unwrap();
        }
        let identity = parse_identity(IDENTITY).unwrap();
        let store = Store::open(temp.path(), &identity).unwrap();
        fs::remove_file(temp.path().join("manifest.age")).unwrap();
        fs::create_dir(temp.path().join("manifest.age")).unwrap();
        let result = store.write_entry_with_recipients_at(
            "alpha",
            &Entry {
                data: [("value".into(), serde_json::json!("store004"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            &identity,
            "2026-09-08T10:11:12Z",
            None,
        );
        assert_eq!(result.is_ok(), case.highlevel == "ok");
        assert_eq!(
            store.entry_exists("alpha", &identity).unwrap(),
            case.entry_exists
        );
        assert_eq!(
            if temp.path().join("manifest.age").is_dir() {
                "directory"
            } else {
                "file"
            },
            case.manifest_kind
        );
        assert_eq!(
            store.load_manifest(&identity).is_ok(),
            case.manifest_load == "ok"
        );
    }
}

#[test]
fn search_index_store_preserves_errors_and_memory_state() {
    let _test_guard = search_index_store_test_guard();
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let wrong_identity = parse_identity(
        "AGE-SECRET-KEY-18HD87KNMWKY3RW97YR2PYU6HGWDZXAGW6JF74LNNHUA6A8K5ZF9QTWUTK3",
    )
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let indexes = search_index_store::SearchIndexStore::new();
    let index_path = temp.path().join(".search-index");

    assert!(!index_path.exists());
    assert!(!indexes.load(&store, &identity).unwrap());
    assert!(!indexes.is_loaded(&store).unwrap());
    assert!(!index_path.exists());

    // Go's missing-file path returns before the sole load-state commit, so a
    // warm in-memory index survives a disappeared persisted optimization.
    indexes.build(&store, &identity).unwrap();
    assert!(indexes.is_loaded(&store).unwrap());
    fs::remove_file(&index_path).unwrap();
    assert!(!indexes.load(&store, &identity).unwrap());
    assert!(indexes.is_loaded(&store).unwrap());
    assert!(!index_path.exists());

    indexes.build(&store, &identity).unwrap();
    assert!(indexes.is_loaded(&store).unwrap());
    fs::write(&index_path, b"corrupt").unwrap();
    let error = indexes.load(&store, &identity).unwrap_err();
    assert!(matches!(error, StoreError::Decryption(_)));
    assert!(indexes.is_loaded(&store).unwrap());
    assert!(!index_path.exists());

    indexes.build(&store, &identity).unwrap();
    let error = indexes.load(&store, &wrong_identity).unwrap_err();
    assert!(matches!(error, StoreError::Decryption(_)));
    assert!(indexes.is_loaded(&store).unwrap());
    assert!(!index_path.exists());

    indexes.build(&store, &identity).unwrap();
    let mut data = BTreeMap::new();
    data.insert("value".into(), serde_json::Value::String("new".into()));
    store
        .write_entry(
            "new",
            &Entry {
                data: data.into(),
                ..Entry::default()
            },
            &identity,
        )
        .unwrap();
    let error = indexes.load(&store, &identity).unwrap_err();
    assert_eq!(error.to_string(), "stale index");
    assert!(indexes.is_loaded(&store).unwrap());
    assert!(!index_path.exists());

    indexes.invalidate(&store).unwrap();
    assert!(!indexes.is_loaded(&store).unwrap());
}

#[cfg(unix)]
#[test]
fn search_index_store_preserves_list_and_delete_errors() {
    let _test_guard = search_index_store_test_guard();
    use std::os::unix::fs::PermissionsExt;

    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let indexes = search_index_store::SearchIndexStore::new();
    let index_path = temp.path().join(".search-index");

    indexes.build(&store, &identity).unwrap();
    assert!(indexes.is_loaded(&store).unwrap());
    let entries = temp.path().join("entries");
    let entries_mode = fs::metadata(&entries).unwrap().permissions().mode();
    set_mode(&entries, 0);
    let error = indexes.load(&store, &identity).unwrap_err();
    set_mode(&entries, entries_mode);
    assert!(
        matches!(error, StoreError::Read { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied)
    );
    assert!(indexes.is_loaded(&store).unwrap());
    assert!(!index_path.exists());

    indexes.build(&store, &identity).unwrap();
    fs::write(&index_path, b"corrupt").unwrap();
    let root_mode = fs::metadata(temp.path()).unwrap().permissions().mode();
    set_mode(temp.path(), root_mode & !0o222);
    let error = indexes.load(&store, &identity).unwrap_err();
    let loaded_after_failed_load = indexes.is_loaded(&store).unwrap();
    let persisted_after_failed_load = index_path.exists();
    let invalidate_result = indexes.invalidate(&store);
    let unloaded_after_failed_invalidate = !indexes.is_loaded(&store).unwrap();
    let persisted_after_failed_invalidate = index_path.exists();
    set_mode(temp.path(), root_mode);
    assert!(matches!(error, StoreError::Decryption(_)));
    assert!(loaded_after_failed_load);
    assert!(
        persisted_after_failed_load,
        "delete failure must retain persisted bytes"
    );
    assert!(
        invalidate_result.is_ok(),
        "explicit invalidation must discard its best-effort delete failure"
    );
    assert!(
        unloaded_after_failed_invalidate,
        "explicit invalidation must clear memory before attempting deletion"
    );
    assert!(
        persisted_after_failed_invalidate,
        "failed explicit invalidation must retain persisted bytes"
    );

    indexes.invalidate(&store).unwrap();
    assert!(!index_path.exists());
    assert!(!indexes.is_loaded(&store).unwrap());
}

#[test]
fn concurrent_search_index_load_and_invalidate_is_serialized() {
    let _test_guard = search_index_store_test_guard();
    let (_, value) = fixture();
    let identity = Arc::new(parse_identity(IDENTITY).unwrap());
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let indexes = Arc::new(search_index_store::SearchIndexStore::new());
    let index_path = temp.path().join(".search-index");
    let _ = SearchIndex::build(&store, &identity).unwrap();
    let raw_before = fs::read(&index_path).unwrap();
    assert_eq!(raw_before.first(), Some(&0x01));
    assert!(
        raw_before.len() > 17,
        "persisted ciphertext must be nonempty"
    );
    assert!(!indexes.is_loaded(&store).unwrap());

    let (read, wait_read) = mpsc::channel();
    let (release, wait_release) = mpsc::channel();
    let loader_indexes = Arc::clone(&indexes);
    let loader_store = store.clone();
    let loader_identity = Arc::clone(&identity);
    let loader = thread::spawn(move || {
        loader_indexes.load_before_commit(&loader_store, &loader_identity, || {
            read.send(()).unwrap();
            wait_release.recv().unwrap();
        })
    });
    wait_read
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    // Disk validation has completed but its index has not committed. Check the
    // actual coordination lock, not a sleep or a scheduler-dependent workload.
    let protected = indexes.coordination_is_locked();
    let (attempt, wait_attempt) = mpsc::channel();
    let invalidator_indexes = Arc::clone(&indexes);
    let invalidator_store = store.clone();
    let invalidator = thread::spawn(move || {
        attempt.send(()).unwrap();
        invalidator_indexes.invalidate(&invalidator_store).unwrap();
    });
    wait_attempt.recv().unwrap();
    if !protected {
        // A split read/commit mutant must finish invalidating before the stale
        // commit, making the terminal resurrection deterministic.
        invalidator.join().unwrap();
        release.send(()).unwrap();
    } else {
        release.send(()).unwrap();
        invalidator.join().unwrap();
    }
    assert!(loader.join().unwrap().unwrap());
    let unloaded = !indexes.is_loaded(&store).unwrap();
    let absent = !index_path.exists();
    assert!(
        unloaded && absent,
        "terminal state: unloaded={unloaded}, absent={absent}"
    );
    assert!(protected, "load released coordination before commit");
}

#[test]
fn search_index_store_keeps_only_eight_vault_slots() {
    let _test_guard = search_index_store_test_guard();
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let indexes = search_index_store::SearchIndexStore::new();
    let mut roots = Vec::new();
    let mut stores = Vec::new();
    for _ in 0..9 {
        let temp = tempfile::tempdir().unwrap();
        materialize(temp.path(), &value.vaults[0]);
        stores.push(Store::open(temp.path(), &identity).unwrap());
        roots.push(temp);
    }
    for store in &stores {
        indexes.is_loaded(store).unwrap();
    }
    assert_eq!(indexes.cached_vault_count().unwrap(), 8);
    drop(roots);
}

#[test]
fn search_index_store_instances_share_process_state_and_fresh_invalidate_removes_disk() {
    let _test_guard = search_index_store_test_guard();
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();

    SearchIndex::build(&store, &identity).unwrap();
    assert!(temp.path().join(".search-index").is_file());

    let first = search_index_store::SearchIndexStore::new();
    first.invalidate(&store).unwrap();
    assert!(!temp.path().join(".search-index").exists());

    first.build(&store, &identity).unwrap();
    let second = search_index_store::SearchIndexStore::new();
    assert!(second.is_loaded(&store).unwrap());
    second.invalidate(&store).unwrap();
    assert!(!first.is_loaded(&store).unwrap());
    assert!(!temp.path().join(".search-index").exists());
    assert!(!second.load(&store, &identity).unwrap());
}

#[test]
fn read_session_reserves_actual_ciphertext_before_decryption_and_stays_failed() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let reader = store.read_session(&identity);
    let candidate = store
        .candidates_for("minimal", &identity)
        .unwrap()
        .remove(0);
    let size = fs::metadata(&candidate.path).unwrap().len() as usize;
    reader
        .batch
        .consume(read_admission::MAX_BATCH_BYTES as usize - size)
        .unwrap();
    assert!(reader.get("minimal").is_ok());
    assert!(matches!(
        reader.get("minimal"),
        Err(StoreError::ResourceLimit)
    ));
    fs::remove_file(&candidate.path).unwrap();
    assert!(matches!(
        reader.get("minimal"),
        Err(StoreError::ResourceLimit)
    ));
    assert_eq!(
        reader.get("minimal").unwrap_err().to_string(),
        "vault resource limit exceeded"
    );
}

#[test]
fn decoded_batch_is_charged_before_typed_entry_materialization() {
    let batch = read_admission::Batch::default();
    batch
        .consume_decoded(read_admission::MAX_BATCH_BYTES as usize - 256)
        .unwrap();
    entry_resources::validate_with_batch(b"null", "fixture", Some(&batch)).unwrap();
    assert!(matches!(
        entry_resources::validate_with_batch(b"null", "fixture", Some(&batch)),
        Err(StoreError::ResourceLimit)
    ));
    assert!(matches!(batch.consume(0), Err(StoreError::ResourceLimit)));
}

#[test]
fn optional_index_retention_failure_preserves_file_and_entry_read() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    SearchIndex::build(&store, &identity).unwrap();
    let previous = fs::read(temp.path().join(".search-index")).unwrap();
    let text: String = (0..50_000)
        .map(|i| format!("public_token_{i:05} "))
        .collect();
    assert!(text.len() < MAX_VALUE_BYTES);
    let entry = Entry {
        data: EntryData::from([(
            "public_fixture".into(),
            serde_json::Value::String(text.clone()),
        )]),
        ..Entry::default()
    };
    let plain = serde_json::to_vec(&entry).unwrap();
    let recipient = parse_recipient(&recipient_string(&identity)).unwrap();
    let ciphertext = encrypt(&plain, &[recipient]).unwrap();
    fs::write(temp.path().join("entries/large.age"), ciphertext).unwrap();
    assert!(matches!(
        SearchIndex::build(&store, &identity),
        Err(StoreError::ResourceLimit)
    ));
    assert_eq!(
        fs::read(temp.path().join(".search-index")).unwrap(),
        previous
    );
    assert_eq!(
        store.get("large", &identity).unwrap().data["public_fixture"],
        text
    );
}

#[test]
fn legacy_backup_code_strings_obey_normalized_array_limit() {
    for count in [MAX_ARRAY_ITEMS, MAX_ARRAY_ITEMS + 1] {
        let raw = serde_json::to_vec(
            &serde_json::json!({"data":{"backup_codes":"public-code\n".repeat(count)}}),
        )
        .unwrap();
        let result = entry_budget::validate(&raw, "fixture");
        assert_eq!(result.is_ok(), count == MAX_ARRAY_ITEMS);
        if let Err(error) = result {
            assert!(error.is_resource_failure());
        }
    }
    let raw = serde_json::to_vec(&serde_json::json!({"data":{"backup_codes":"\n".repeat(50_000)}}))
        .unwrap();
    entry_budget::validate(&raw, "fixture").unwrap();
}

#[test]
fn integrity_streams_entry_ciphertext_above_generic_root_limit() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let file = fs::File::create(temp.path().join("entries/large.age")).unwrap();
    file.set_len(17 * 1024 * 1024).unwrap();
    drop(file);
    let manifest = store.rebuild_manifest(&identity).unwrap();
    assert_eq!(manifest.entries["large"].size, 17 * 1024 * 1024);
    let files = store.files().unwrap();
    let large = files
        .iter()
        .find(|file| file.path == "entries/large.age")
        .unwrap();
    assert_eq!(large.sha256, manifest.entries["large"].sha256);
    let verified = store.verify_manifest(&identity).unwrap();
    assert!(verified.tampered.is_empty() && verified.missing.is_empty());
}

#[test]
fn recovery_resource_failures_preserve_journal_and_originals() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let original = fs::read(temp.path().join("entries/minimal.age")).unwrap();
    let journal = temp.path().join(".reencrypt.journal");
    let file = fs::File::create(&journal).unwrap();
    file.set_len(MAX_ENTRY_PLAINTEXT_BYTES_V1 + 1).unwrap();
    drop(file);
    assert!(
        Store::open(temp.path(), &identity)
            .unwrap_err()
            .is_resource_failure()
    );
    assert_eq!(
        fs::read(temp.path().join("entries/minimal.age")).unwrap(),
        original
    );
    fs::remove_file(&journal).unwrap();
    let target = temp.path().join("entries/large.age");
    let backup = temp
        .path()
        .join("entries/.large.age.reencrypt-fixture.backup");
    let file = fs::File::create(&target).unwrap();
    file.set_len(MAX_ENTRY_CIPHERTEXT_BYTES_V1 + 1).unwrap();
    drop(file);
    fs::write(&backup, &original).unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&serde_json::json!({
            "version":1,"entries":[{"path":target,"backup":backup,"digest":"0".repeat(64)}]
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        store
            .recover_reencrypt_journal_locked(&identity)
            .unwrap_err()
            .is_resource_failure()
    );
    assert_eq!(fs::read(&backup).unwrap(), original);
    assert!(journal.is_file());
}

#[test]
fn recovery_without_backup_rolls_back_only_with_staged_provenance() {
    let (_, fixture) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &fixture.vaults[0]);
    let store = Store::open(temp.path(), &identity).unwrap();
    let target = temp.path().join("entries/minimal.age");
    let original = fs::read(&target).unwrap();
    let staged = temp
        .path()
        .join("entries/.minimal.age.reencrypt-0123456789abcdef01234567");
    let journal = temp.path().join(".reencrypt.journal");
    let digest = "0".repeat(64);

    // Replacement staged, backup not yet journaled (the Go crash window): the target is still the
    // original, so recovery keeps it, drops the staged file and the journal, and the vault opens.
    fs::write(&staged, b"staged replacement").unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&serde_json::json!({
            "version":1,
            "entries":[{"path":target,"temp":staged,"digest":digest,"installed":false}]
        }))
        .unwrap(),
    )
    .unwrap();
    store.recover_reencrypt_journal_locked(&identity).unwrap();
    assert_eq!(fs::read(&target).unwrap(), original);
    assert!(!staged.exists() && !journal.exists());

    // The same state after cleanup already removed the staged file (crash before the journal went).
    fs::write(
        &journal,
        serde_json::to_vec(&serde_json::json!({
            "version":1,
            "entries":[{"path":target,"temp":staged,"digest":digest}]
        }))
        .unwrap(),
    )
    .unwrap();
    store.recover_reencrypt_journal_locked(&identity).unwrap();
    assert_eq!(fs::read(&target).unwrap(), original);
    assert!(!journal.exists());

    // A changed target with no staged replacement and no backup has no provenance: refuse, change nothing.
    fs::write(&staged, b"unrelated file").unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&serde_json::json!({
            "version":1,
            "entries":[{"path":target,"digest":digest}]
        }))
        .unwrap(),
    )
    .unwrap();
    let error = store
        .recover_reencrypt_journal_locked(&identity)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("re-encryption target changed without an original backup"),
        "{error}"
    );
    assert_eq!(fs::read(&target).unwrap(), original);
    assert_eq!(fs::read(&staged).unwrap(), b"unrelated file");
    assert!(journal.is_file());
}

#[test]
fn keep_negative_zero_rewrites_only_a_leading_minus_zero() {
    let rewrite = |text: &str| {
        super::keep_negative_zero(text.as_bytes())
            .map(|out| String::from_utf8(out.to_vec()).unwrap())
    };
    // Exponents keep their sign: `1e-0` is valid JSON and must stay so.
    assert_eq!(rewrite(r#"{"a":1e-0,"b":[1E-0,2]}"#), None);
    assert_eq!(
        rewrite(r#"{"a":-0,"b":[-0,1e-0],"c":"-0"}"#).as_deref(),
        Some(r#"{"a":-0.0,"b":[-0.0,1e-0],"c":"-0"}"#)
    );
    assert_eq!(rewrite("-0"), Some("-0.0".to_owned()));
    for text in [r#"{"a":1e-0}"#, r#"[1E-0,-0]"#] {
        let bytes = super::keep_negative_zero(text.as_bytes())
            .map_or_else(|| text.as_bytes().to_vec(), |out| out.to_vec());
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("still valid JSON");
    }
}

/// The iOS sandbox lets an app traverse, but not open, its container's
/// parents; a per-component `openat` walk then failed with EPERM on a
/// physical iPhone. A search-only (0311) ancestor reproduces that class on a
/// host: the open needs search access only, and a final symlink is still
/// refused, with or without a trailing slash.
#[cfg(unix)]
#[test]
fn nofollow_open_needs_only_search_access_on_ancestors() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let temp = tempfile::tempdir().unwrap();
    if fs::metadata(temp.path()).unwrap().uid() == 0 {
        return; // root bypasses the permission bits this test relies on
    }
    let locked = temp.path().join("locked");
    let vault = locked.join("vault");
    fs::create_dir_all(&vault).unwrap();
    fs::write(vault.join("config.yaml"), b"x").unwrap();
    symlink(&vault, locked.join("link")).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o311)).unwrap();

    let directory = open_directory_nofollow(&vault);
    let file = open_nofollow_kind(&vault.join("config.yaml"), false);
    let final_link = open_directory_nofollow(&locked.join("link"));
    let mut trailing = locked.join("link").into_os_string();
    trailing.push("/");
    let trailing_link = open_directory_nofollow(Path::new(&trailing));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(directory.is_ok(), "{directory:?}");
    assert!(file.is_ok(), "{file:?}");
    assert!(final_link.is_err(), "a final symlink must not be followed");
    assert!(
        trailing_link.is_err(),
        "a trailing slash must not follow a final symlink"
    );
    assert!(open_directory_nofollow(Path::new("/")).is_err());
    assert!(open_directory_nofollow(&temp.path().join("a/../b")).is_err());
}

/// Review S17-F2: the entry classifier is the enumerator's own rule, so the
/// backup/restore allow-list cannot drift from what a vault reads.
#[test]
fn the_entry_classifier_matches_the_store_enumeration() {
    let (_, value) = fixture();
    let identity = parse_identity(IDENTITY).unwrap();
    let temp = tempfile::tempdir().unwrap();
    materialize(temp.path(), &value.vaults[0]);
    // Both legacy shapes: an entry at the vault root and one below a directory,
    // next to a plaintext sibling that is not content.
    fs::write(temp.path().join("legacy.age"), b"ciphertext").unwrap();
    fs::create_dir_all(temp.path().join("nested")).unwrap();
    fs::write(temp.path().join("nested/notes.age"), b"ciphertext").unwrap();
    fs::write(temp.path().join("nested/notes.txt"), b"plaintext").unwrap();

    let store = Store::open(temp.path(), &identity).unwrap();
    let enumerated: std::collections::BTreeSet<String> = store
        .entry_candidates()
        .unwrap()
        .iter()
        .map(|candidate| candidate.relative.to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(enumerated.contains("legacy.age"), "{enumerated:?}");
    assert!(enumerated.contains("nested/notes.age"), "{enumerated:?}");
    assert!(!enumerated.contains("nested/notes.txt"), "{enumerated:?}");
    for relative in &enumerated {
        assert!(is_entry_path(Path::new(relative)), "{relative}");
    }
    // And the classifier adds nothing for the `*.age` files of the tree: the
    // root vault files are deliberately not entries.
    for file in [
        "legacy.age",
        "nested/notes.age",
        "identity.age",
        "manifest.age",
    ] {
        assert_eq!(
            is_entry_path(Path::new(file)),
            enumerated.contains(file),
            "{file}"
        );
    }
    assert!(is_recipients_path(Path::new("recipients.txt")));
    assert!(!is_recipients_path(Path::new("entries/recipients.txt")));
}
