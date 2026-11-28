//! M-B: concurrent metadata writes must not collide on a per-process temp name.

use std::{fs, sync::Arc, thread};

#[test]
fn concurrent_writers_to_the_same_state_file_all_succeed() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join(".hk-migration.json");
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let handles: Vec<_> = (0..16)
        .map(|index| {
            let target = target.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                let bytes = format!("{{\"writer\":{index}}}").into_bytes();
                barrier.wait();
                symvault_hk::state::atomic_write(&target, &bytes)
                    .expect("a concurrent writer must not collide on the temp name")
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let final_bytes = fs::read(&target).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&final_bytes).unwrap();
    assert!(
        value
            .get("writer")
            .is_some_and(serde_json::Value::is_number)
    );
    assert_eq!(
        fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .count(),
        0,
        "no temporary files may remain"
    );
}
