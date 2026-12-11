//! Round-trip contract for the file-based CXF export: the #736 importer must
//! accept the archive unchanged, entries must keep their path and data, and
//! imported passkeys must be written back exactly as stored.

use std::io::Read;

use serde_json::Value;
use symvault_sync::cxf_export;
use symvault_sync::importer::{ImportedEntry, parse_cxf};

const FIXTURE: &str = include_str!("../../../testdata/port/import/cxf.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("cxf fixture")
}

fn case<'a>(fixture: &'a Value, id: &str) -> &'a Value {
    fixture["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["id"] == id)
        .unwrap_or_else(|| panic!("missing fixture case {id}"))
}

fn exported(imported: &[ImportedEntry]) -> Vec<symvault_sync::export::ExportEntry> {
    imported
        .iter()
        .map(|entry| symvault_sync::export::ExportEntry {
            path: entry.path.clone(),
            data: entry.data.clone(),
        })
        .collect()
}

fn payload(archive: &[u8]) -> String {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive)).expect("exported zip");
    let mut file = zip.by_name("cxf.json").expect("cxf.json member");
    let mut text = String::new();
    file.read_to_string(&mut text).expect("payload is UTF-8");
    text
}

#[test]
fn exported_cxf_reimports_through_the_736_importer_unchanged() {
    let fixture = fixture();
    for id in ["CXF-001-features", "CXF-020-case-insensitive-tags"] {
        let expected: Vec<ImportedEntry> =
            serde_json::from_value(case(&fixture, id)["expected"]["entries"].clone())
                .expect("expected entries");
        let mut archive = Vec::new();
        let mut notices = Vec::new();
        cxf_export::write(&mut archive, &exported(&expected), Some(&mut notices))
            .expect("cxf export");
        assert!(
            !String::from_utf8_lossy(&notices).contains("omitted"),
            "{id} lost a representable field: {}",
            String::from_utf8_lossy(&notices)
        );
        let reimported = parse_cxf(&archive).expect("the importer accepts its own export");
        assert_eq!(reimported.len(), expected.len(), "{id} entry count");
        for (before, after) in expected.iter().zip(&reimported) {
            assert_eq!(before.path, after.path, "{id} path");
            assert_eq!(before.data, after.data, "{id} data for {}", before.path);
        }
    }
}

#[test]
fn opaque_passkeys_are_written_back_as_stored() {
    let fixture = fixture();
    let expected: Vec<ImportedEntry> =
        serde_json::from_value(case(&fixture, "CXF-001-features")["expected"]["entries"].clone())
            .expect("expected entries");
    let mut archive = Vec::new();
    cxf_export::write(&mut archive, &exported(&expected), None).expect("cxf export");
    let document = payload(&archive);

    let mut checked = 0;
    for entry in expected
        .iter()
        .filter(|entry| entry.data.contains_key("passkey"))
    {
        let stored = entry.data.get("passkey").expect("passkey");
        // The exact serialization of the stored opaque JSON appears unchanged.
        let serialized = serde_json::to_string(stored).expect("passkey serializes");
        assert!(
            document.contains(&serialized),
            "passkey JSON changed in the archive for {}",
            entry.path
        );
        for value in entry
            .data
            .get("passkeys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let serialized = serde_json::to_string(value).expect("passkey serializes");
            assert!(document.contains(&serialized), "passkey list changed");
        }
        checked += 1;
    }
    assert!(checked > 0, "fixture must carry a passkey");

    let reimported = parse_cxf(&archive).expect("the importer accepts its own export");
    let before = expected
        .iter()
        .find(|entry| entry.data.contains_key("passkey"))
        .expect("passkey entry");
    let after = reimported
        .iter()
        .find(|entry| entry.path == before.path)
        .expect("passkey entry round-trips");
    assert_eq!(before.data, after.data);
}

#[test]
fn cxf_export_warns_about_entries_something_else_must_carry() {
    let entries = vec![symvault_sync::export::ExportEntry {
        path: "only-tags".into(),
        data: std::collections::BTreeMap::from([(
            "tags".to_owned(),
            serde_json::json!(["fixture"]),
        )]),
    }];
    let mut archive = Vec::new();
    let mut notices = Vec::new();
    cxf_export::write(&mut archive, &entries, Some(&mut notices)).expect("cxf export");
    let notices = String::from_utf8(notices).expect("notices are UTF-8");
    assert!(
        notices.contains("no field is representable in CXF"),
        "{notices}"
    );
    assert!(parse_cxf(&archive).expect("archive parses").is_empty());
}
