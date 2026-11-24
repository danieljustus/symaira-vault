#![deny(unsafe_code)]

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::{fs, path::Path, process::Command};

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Oracle {
    commit: String,
    commit_sha: String,
    release: String,
    source_files: Vec<String>,
    source_digest: String,
    generator_digest: String,
}

#[derive(Debug, Deserialize)]
struct Expected {
    exit_code: u8,
    #[serde(default)]
    stdout_bytes: Vec<u16>,
    #[serde(default)]
    stderr_contains: String,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    #[allow(dead_code)]
    description: String,
    #[serde(default)]
    config_bytes: Vec<u16>,
    #[serde(default)]
    config_after_bytes: Vec<u16>,
    #[serde(default)]
    write_config: bool,
    #[serde(default)]
    capture_config_after: bool,
    #[serde(default)]
    default_path: bool,
    #[serde(default)]
    clear_home: bool,
    args: Vec<String>,
    expected: Expected,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u32,
    oracle: Oracle,
    cases: Vec<Case>,
}

fn fixture() -> Fixture {
    const CONTENT: &[u8] = include_bytes!("../../../testdata/port/cli/config-inspect.json");
    serde_json::from_slice(CONTENT).expect("config CLI fixture parses")
}

fn run_case(case: &Case, root: &Path) -> (std::process::Output, Option<Vec<u8>>) {
    let home = root.join("home");
    let config = if case.default_path {
        home.join(".symvault/config.yaml")
    } else {
        root.join(format!("{}.yaml", case.name))
    };
    if case.write_config {
        if let Some(parent) = config.parent() {
            fs::create_dir_all(parent).expect("create isolated config directory");
        }
        let bytes: Vec<u8> = case
            .config_bytes
            .iter()
            .map(|value| u8::try_from(*value).expect("fixture byte is in range"))
            .collect();
        fs::write(&config, bytes).expect("write isolated raw config");
    }
    let args: Vec<String> = case
        .args
        .iter()
        .map(|arg| arg.replace("__CONFIG__", config.to_str().expect("config path is UTF-8")))
        .collect();
    let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
    command
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("XDG_DATA_HOME", root.join("xdg-data"))
        .env("XDG_CACHE_HOME", root.join("xdg-cache"))
        .env_remove("SYMVAULT_PASSPHRASE")
        .env_remove("SYMVAULT_ALLOW_ENV_PASSPHRASE");
    if case.clear_home {
        command.env_remove("HOME");
        command.env_remove("USERPROFILE");
    } else {
        command.env("HOME", &home);
    }
    let output = command
        .args(args)
        .output()
        .expect("run symvault config case");
    let after = if case.capture_config_after {
        Some(fs::read(&config).expect("read changed isolated config"))
    } else {
        None
    };
    (output, after)
}

#[test]
fn fixture_pins_go_oracle_and_exercises_config_edges() {
    let fixture = fixture();
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(
        fixture.oracle.commit,
        "fca3f89401833b5e14ec4ec74ef736b0f63bca74"
    );
    assert_eq!(fixture.oracle.commit_sha, fixture.oracle.commit);
    assert_eq!(fixture.oracle.release, "unreleased");
    assert_eq!(
        fixture.oracle.source_files,
        [
            "cmd/admin/config.go",
            "internal/cli/cli.go",
            "internal/cli/output/output.go",
            "internal/config/dottedpath.go"
        ]
    );
    assert_eq!(fixture.oracle.source_digest.len(), 64);
    assert_eq!(fixture.oracle.generator_digest.len(), 64);
    assert!(
        fixture
            .cases
            .iter()
            .any(|case| case.expected.exit_code != 0)
    );
    assert!(
        fixture
            .cases
            .iter()
            .any(|case| case.expected.stdout_bytes.is_empty())
    );
    assert!(
        fixture
            .cases
            .iter()
            .any(|case| !case.expected.stdout_bytes.is_empty())
    );
    assert!(fixture.cases.iter().any(|case| case.clear_home));
    assert!(fixture.cases.iter().any(|case| case.default_path));
    for required in [
        "get_flow_mapping",
        "get_flow_sequence",
        "get_block_scalar",
        "get_folded_scalar",
        "get_quoted_colon_key",
        "get_anchored_quoted_scalar",
        "get_complex_quote_comment",
        "get_mapping_node",
        "get_nested_block_scalar_relative_indent",
        "get_nested_block_scalar_chomping",
        "get_nested_block_scalar_explicit_indent",
        "get_nested_sequence_block_scalars",
        "get_multidoc_first",
        "get_multidoc_second_missing",
        "set_existing_scalar",
        "set_nested_new",
        "set_overwrites_scalar_parent",
        "set_quoted_value",
        "set_empty_value",
        "set_boolean_value",
        "set_number_value",
        "set_null_value",
        "set_quoted_null_value",
        "set_literal_value",
        "set_quiet",
        "set_default_home",
        "set_preserves_comments_anchors",
        "set_flow_mapping_value",
        "set_flow_sequence_value",
        "set_malformed",
        "set_invalid_mcp_bind",
        "set_literal_strip",
        "set_literal_clip",
        "set_literal_keep",
        "set_literal_empty",
        "set_literal_relative_indent",
        "set_literal_explicit_indent",
        "set_newline_quoted",
        "set_newline_literal",
        "get_duplicate_sibling_comments",
        "get_colon_block_scalar_indentation",
    ] {
        assert!(
            fixture.cases.iter().any(|case| case.name == required),
            "fixture is missing required Go oracle case {required}"
        );
    }
}

/// `config list` cases whose recorded Go behaviour is deliberately replaced
/// (review S5-M3, design §5.9.2, ADR 0040 row 10). Go printed the raw file; a
/// document that cannot be analysed for secret-bearing leaves is refused, so a
/// plaintext secret can never be echoed just because the YAML is broken.
///
/// Each entry is `(case, rust exit, stderr fragment)`: the divergence is
/// asserted, never skipped, exactly like `S5_CONTRACT_STEPS`.
const LIST_REFUSAL_CASES: &[(&str, i32, &str)] = &[
    ("list_malformed", 6, "cannot list config"),
    ("list_invalid_utf8", 6, "cannot list config"),
];

#[test]
fn config_cases_match_go_generated_contract() {
    let root = test_temp_root::TempRoot::existing("symvault-config-cli-");
    let fixture = fixture();
    let mut failures = Vec::new();
    for case in &fixture.cases {
        let (output, actual_after) = run_case(case, &root);
        let status = output.status.code().unwrap_or(255);
        let expected_stdout: Vec<u8> = case
            .expected
            .stdout_bytes
            .iter()
            .map(|value| u8::try_from(*value).expect("fixture byte is in range"))
            .collect();
        let expected_after: Vec<u8> = case
            .config_after_bytes
            .iter()
            .map(|value| u8::try_from(*value).expect("fixture byte is in range"))
            .collect();
        let after_matches = !case.capture_config_after
            || actual_after.as_deref() == Some(expected_after.as_slice());
        if let Some((_, rust_exit, stderr_fragment)) = LIST_REFUSAL_CASES
            .iter()
            .find(|(name, _, _)| *name == case.name)
        {
            // The documented divergence: nothing on stdout, the new exit class,
            // and the refusal naming itself.
            let stderr = String::from_utf8_lossy(&output.stderr);
            if status != *rust_exit
                || !output.stdout.is_empty()
                || !stderr.contains(stderr_fragment)
                || !after_matches
            {
                failures.push(format!(
                    "{}: refused case expected exit {rust_exit}, empty stdout and {stderr_fragment:?}; got status={status}, stdout={:?}, stderr={stderr:?}",
                    case.name,
                    String::from_utf8_lossy(&output.stdout)
                ));
            }
            continue;
        }
        if status != i32::from(case.expected.exit_code)
            || output.stdout != expected_stdout
            || !after_matches
            || (!case.expected.stderr_contains.is_empty()
                && !String::from_utf8_lossy(&output.stderr)
                    .contains(&case.expected.stderr_contains))
        {
            failures.push(format!(
                "{}: status={status}, stdout={:?}, stderr={:?}, after={actual_after:?}, expected_after={expected_after:?}",
                case.name,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    let _ = fs::remove_dir_all(&root);
    assert!(failures.is_empty(), "config CLI mismatches: {failures:#?}");
}
