//! Public CLI contract for the hidden `helper` group. Debug binaries refuse
//! with exit 5; no test calls SMAppService, opens a vault or touches a keyring.

use std::process::{Command, Output};

const BINARY: &str = env!("CARGO_BIN_EXE_symvault");

fn run(args: &[&str]) -> Output {
    // The skill's guard pair: no test may reach the user's login keyring.
    Command::new(BINARY)
        .args(args)
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .output()
        .expect("run symvault helper")
}

#[test]
fn helper_verbs_refuse_unsupported_builds_with_exit_5() {
    for (verb, args) in [
        ("status", vec!["helper", "status"]),
        ("register", vec!["helper", "register", "--confirm"]),
        ("unregister", vec!["helper", "unregister", "--confirm"]),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(5), "{verb}");
        assert!(output.stdout.is_empty(), "{verb}");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("helper_unsupported"), "{text}");
        assert!(
            text.contains("signed macOS release CLI"),
            "clear unsupported message expected: {text}"
        );
    }
}

#[test]
fn helper_json_honours_the_global_flag_before_and_after_the_noun() {
    for args in [
        vec!["--json", "helper", "status"],
        vec!["helper", "status", "--json"],
        vec!["helper", "status", "--output=json"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(5), "{args:?}");
        assert!(output.stderr.is_empty(), "{args:?}");
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("value-free JSON refusal");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["ok"], false);
        assert_eq!(value["code"], "helper_unsupported");
        assert_eq!(value["exit_code"], 5);
    }
}

#[test]
fn mutating_verbs_require_the_confirm_flag_with_exit_9() {
    for verb in ["register", "unregister"] {
        let output = run(&["helper", verb]);
        assert_eq!(output.status.code(), Some(9), "{verb}");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("invalid_value"), "{text}");
        assert!(text.contains("--confirm"), "{text}");
        assert!(text.contains(verb), "{text}");
        assert!(
            !text.contains("helper_unsupported"),
            "the missing flag must be refused before the build probe: {text}"
        );
        let output = run(&["--json", "helper", verb]);
        assert_eq!(output.status.code(), Some(9), "{verb}");
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("value-free JSON refusal");
        assert_eq!(value["code"], "invalid_value");
        assert_eq!(value["exit_code"], 9);
        assert!(
            value["message"]
                .as_str()
                .is_some_and(|m| m.contains("--confirm"))
        );
    }
}

#[test]
fn helper_rejects_an_unsupported_output_format_with_exit_9() {
    let output = run(&["helper", "status", "--output", "yaml"]);
    assert_eq!(output.status.code(), Some(9));
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("invalid_value"), "{text}");
}

#[test]
fn helper_help_is_available_without_a_vault() {
    let output = run(&["helper", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("symvault helper status|register|unregister"));
}

#[test]
fn an_unknown_helper_verb_does_not_reach_clap_or_a_vault() {
    let output = run(&["helper", "explode"]);
    assert_eq!(output.status.code(), Some(9));
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("unknown helper command"), "{text}");
}
