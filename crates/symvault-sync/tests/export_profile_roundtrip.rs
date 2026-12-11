//! Round-trip contract for the built-in exporter profiles: import a fixture
//! through the production CSV importer, export it with the matching profile,
//! re-import the result and compare every field the profile carries.

use base64::{Engine as _, engine::general_purpose};
use serde_json::Value;
use symvault_sync::export::{self, ExportEntry, Profile};
use symvault_sync::importer::{self, Format, ImportedEntry};

const FIXTURE: &str = include_str!("../../../testdata/port/sync/csv.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).expect("csv fixture")
}

fn case<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("missing fixture case {name}"))
}

fn format_of(case: &Value) -> Format {
    match case["format"].as_str().expect("format") {
        "apple" => Format::Apple,
        "chrome" => Format::Chrome,
        "firefox" => Format::Firefox,
        other => panic!("unexpected fixture format {other}"),
    }
}

fn imported(case: &Value) -> Vec<ImportedEntry> {
    let bytes = match (
        case.get("input_b64").and_then(Value::as_str),
        case.get("input").and_then(Value::as_str),
    ) {
        (Some(encoded), _) => general_purpose::STANDARD
            .decode(encoded)
            .expect("fixture input"),
        (None, Some(text)) => text.as_bytes().to_vec(),
        (None, None) => panic!("case has no input"),
    };
    importer::parse(format_of(case), &bytes).expect("fixture imports")
}

fn exported(imported: &[ImportedEntry]) -> Vec<ExportEntry> {
    imported
        .iter()
        .map(|entry| ExportEntry {
            path: entry.path.clone(),
            data: entry.data.clone(),
        })
        .collect()
}

fn render(profile: Profile, entries: &[ExportEntry]) -> (String, String) {
    let (mut output, mut notices) = (Vec::new(), Vec::new());
    export::csv_profile(&mut output, entries, profile, Some(&mut notices)).expect("profile export");
    (
        String::from_utf8(output).expect("profile export is UTF-8"),
        String::from_utf8(notices).expect("profile notices are UTF-8"),
    )
}

fn text(entry: &ImportedEntry, key: &str) -> String {
    match entry.data.get(key) {
        Some(Value::String(value)) => value.clone(),
        _ => String::new(),
    }
}

fn assert_flat_profile_cells(name: &str, csv: &str) {
    assert!(!csv.contains("map["), "{name} leaked a Go map: {csv}");
    assert!(!csv.contains("<nil>"), "{name} leaked a nil: {csv}");
}

#[test]
fn apple_profile_round_trips_title_credentials_notes_and_totp() {
    let fixture = fixture();
    for name in ["apple_totp", "apple_empty_title"] {
        let case = case(&fixture, name);
        let before = imported(case);
        let (csv, notices) = render(Profile::Apple, &exported(&before));
        assert!(
            csv.starts_with("Title,URL,Username,Password,Notes,OTPAuth\n"),
            "{name} header: {csv}"
        );
        assert_flat_profile_cells(name, &csv);
        assert_eq!(notices, "", "{name} lost no supported field");
        let after = importer::parse(Format::Apple, csv.as_bytes()).expect("re-import");
        assert_eq!(after.len(), before.len(), "{name} entry count");
        for (before, after) in before.iter().zip(&after) {
            assert_eq!(before.path, after.path, "{name} path");
            for key in ["url", "username", "password", "notes"] {
                assert_eq!(text(before, key), text(after, key), "{name} {key}");
            }
            assert_eq!(
                before.data.get("totp"),
                after.data.get("totp"),
                "{name} TOTP parameters"
            );
        }
        if before.iter().any(|entry| entry.data.contains_key("totp")) {
            assert!(
                csv.contains("otpauth://totp/"),
                "{name} renders OTPAuth: {csv}"
            );
            assert!(csv.contains("algorithm=SHA256"), "{name} carries algorithm");
            assert!(csv.contains("digits=8"), "{name} carries digits");
            assert!(csv.contains("period=45"), "{name} carries period");
        }
    }
}

#[test]
fn chrome_profile_round_trips_every_column_it_carries() {
    let fixture = fixture();
    for name in ["chrome_hosts_collisions", "profile_case_headers"] {
        let case = case(&fixture, name);
        let before = imported(case);
        let (csv, notices) = render(Profile::Chrome, &exported(&before));
        assert!(
            csv.starts_with("name,url,username,password,note\n"),
            "{name} header: {csv}"
        );
        assert_flat_profile_cells(name, &csv);
        assert_eq!(notices, "", "{name} lost no supported field");
        let after = importer::parse(Format::Chrome, csv.as_bytes()).expect("re-import");
        assert_eq!(after.len(), before.len(), "{name} entry count");
        for (before, after) in before.iter().zip(&after) {
            assert_eq!(before.path, after.path, "{name} path");
            for key in ["url", "username", "password", "notes"] {
                assert_eq!(text(before, key), text(after, key), "{name} {key}");
            }
        }
    }
}

#[test]
fn firefox_profile_round_trips_the_columns_firefox_exports() {
    let fixture = fixture();
    let case = case(&fixture, "firefox_ipv6");
    let before = imported(case);
    let (csv, notices) = render(Profile::Firefox, &exported(&before));
    assert!(
        csv.starts_with("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n"),
        "firefox header: {csv}"
    );
    assert_flat_profile_cells("firefox_ipv6", &csv);
    assert_eq!(notices, "");
    let after = importer::parse(Format::Firefox, csv.as_bytes()).expect("re-import");
    assert_eq!(after.len(), before.len());
    for (before, after) in before.iter().zip(&after) {
        assert_eq!(before.path, after.path);
        for key in ["url", "username", "password"] {
            assert_eq!(text(before, key), text(after, key), "{key}");
        }
    }
}

#[test]
fn profiles_warn_instead_of_flattening_fields_they_cannot_carry() {
    let fixture = fixture();
    let totp_case = case(&fixture, "apple_totp");
    let (csv, notices) = render(Profile::Chrome, &exported(&imported(totp_case)));
    assert_flat_profile_cells("chrome", &csv);
    assert!(!csv.contains("otpauth://"), "{csv}");
    assert!(
        notices.contains("TOTP seed omitted: the chrome CSV profile has no OTPAuth column"),
        "{notices}"
    );

    let notes_case = case(&fixture, "profile_case_headers");
    let (csv, notices) = render(Profile::Firefox, &exported(&imported(notes_case)));
    assert_flat_profile_cells("firefox", &csv);
    assert!(!csv.contains("note"), "{csv}");
    assert!(
        notices.contains("notes omitted: the firefox CSV profile has no notes column"),
        "{notices}"
    );
}

#[test]
fn no_built_in_profile_renders_go_map_or_nil_text() {
    let entry = ExportEntry {
        path: "work/example".into(),
        data: std::collections::BTreeMap::from([
            ("username".into(), serde_json::json!("alice")),
            ("password".into(), serde_json::Value::Null),
            (
                "url".into(),
                serde_json::json!(["https://one.test", "https://two.test"]),
            ),
            (
                "totp".into(),
                serde_json::json!({
                    "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30,
                }),
            ),
            ("custom".into(), serde_json::json!({"nested": ["value"]})),
        ]),
    };
    for profile in [Profile::Apple, Profile::Chrome, Profile::Firefox] {
        let (csv, notices) = render(profile, std::slice::from_ref(&entry));
        assert!(
            !csv.contains("map[") && !csv.contains("<nil>"),
            "{profile:?} rendered a Go value: {csv}"
        );
        assert!(
            !notices.trim().is_empty(),
            "{profile:?} must warn about the fields it dropped"
        );
    }
}

#[test]
fn profile_export_leaves_an_empty_vault_empty() {
    for profile in [Profile::Apple, Profile::Chrome, Profile::Firefox] {
        let mut output = Vec::new();
        export::csv_profile(&mut output, &[], profile, None).expect("empty profile export");
        assert!(output.is_empty(), "{profile:?}");
    }
}
