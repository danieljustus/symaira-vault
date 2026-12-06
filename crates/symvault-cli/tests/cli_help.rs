#[path = "common/go_oracle.rs"]
mod go_oracle;

use std::process::{Command, Output};

use sha2::{Digest, Sha256};

const BINARY: &str = env!("CARGO_BIN_EXE_symvault");
const ROOT_HELP: &[u8] = include_bytes!("../src/help-root.txt");
const ROOT_HELP_SHA256: &str = "35e3cfbdd20cb69d00d0fc1954ec2482bc1eb6a443d29907f704f1550cb15bd7";

fn run(args: &[&str]) -> Output {
    Command::new(BINARY)
        .args(args)
        .output()
        .expect("run symvault help")
}

#[test]
fn help_matches_frozen_go_root_output_and_ignores_quiet() {
    assert_eq!(
        hex::encode(Sha256::digest(ROOT_HELP)),
        ROOT_HELP_SHA256,
        "root help fixture must remain the captured Go oracle output"
    );

    for args in [&["help"][..], &["--quiet", "help"][..]] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, ROOT_HELP);
    }
}

#[test]
fn unknown_help_topic_uses_go_root_topic_listing_and_succeeds() {
    let output = run(&["help", "missing-topic"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());

    let root = std::str::from_utf8(ROOT_HELP).expect("Go help fixture is UTF-8");
    let (_, root_usage) = root.split_once("Usage:\n").expect("Usage section");
    let root_usage = root_usage.replace("  -h, --help              help for symvault\n", "");
    let expected = format!("Unknown help topic [`missing-topic`]\nUsage:\n{root_usage}");
    assert_eq!(output.stderr, expected.as_bytes());
}

#[test]
fn help_for_known_subcommand_resolves_the_command_path() {
    let output = run(&["help", "generate", "manpages"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("manpages"), "missing topic help: {stdout}");
    assert!(stdout.contains("Usage:"), "missing usage section: {stdout}");
}

#[test]
fn device_pairing_help_describes_verified_git_and_manual_transports() {
    for (verb, expected) in [
        ("pair", ["encrypted invitation", "manual transfer"]),
        ("join", ["pushed and read back", "response artifact"]),
        (
            "accept",
            ["encrypted response from origin", "without overwriting"],
        ),
    ] {
        let subcommand = run(&["device", verb, "--help"]);
        let topic = run(&["help", "device", verb]);
        for output in [&subcommand, &topic] {
            assert!(output.status.success());
            assert!(output.stderr.is_empty());
            let text = std::str::from_utf8(&output.stdout).unwrap();
            assert!(
                expected.iter().all(|phrase| text.contains(phrase)),
                "{text}"
            );
            assert!(text.contains("\nFlags:\n"));
        }
        assert_eq!(subcommand.stdout, topic.stdout);
    }
}

/// Issue #1675: `migrate --help` hid the hidden `hardening` group that
/// completes a half-finished cutover. The frozen page keeps every recorded
/// byte and gains one closing paragraph, on both the flag and the topic form.
#[test]
fn migrate_help_names_the_hardening_cutover_group() {
    let flag = run(&["migrate", "--help"]);
    let topic = run(&["help", "migrate"]);
    for output in [&flag, &topic] {
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let text = std::str::from_utf8(&output.stdout).expect("utf-8 help");
        assert!(
            text.contains("  symvault migrate [command]\n"),
            "frozen usage line: {text}"
        );
        assert!(text.contains("\nHardening cutover:\n"), "{text}");
        assert!(text.contains("symvault hardening status"), "{text}");
        assert!(text.contains("symvault hardening migrate"), "{text}");
        assert!(text.contains("docs/migration-0.26.md"), "{text}");
        // Issue #1661: the post-quantum paragraph precedes the hardening one.
        assert!(text.contains("\nPost-quantum transition:\n"), "{text}");
        assert!(text.contains("symvault migrate pq"), "{text}");
        assert!(text.contains("docs/migration-pq.md"), "{text}");
        // The frozen flag sections after the addition are untouched.
        assert!(text.contains("  -h, --help   help for migrate\n"), "{text}");
    }
    assert_eq!(flag.stdout, topic.stdout);
}

/// Oracle revision the recorded Go help answers come from.
const ORACLE_COMMIT: &str = go_oracle::CONFIG_CLI_ORACLE;

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn help_matches_recorded_go_command_tree() {
    let oracle = go_oracle::GoOracle::begin(
        "cli_help",
        "help_matches_recorded_go_command_tree",
        Some(ORACLE_COMMIT),
    );
    let oracle_bin = oracle.binary();
    let mut cases = 0;
    for args in [
        &["help"][..],
        &["--quiet", "help"][..],
        &["help", "missing-topic"][..],
        &["help", "dynamic", "missing"][..],
        &["help", "dynamic", "generate", "missing"][..],
        &["help", "setup", "missing"][..],
        &["help", "get", "missing"][..],
        &["help", "list", "missing"][..],
    ] {
        let go = go_oracle::output(Command::new(&oracle_bin).args(args)).expect("Go help");
        let rust = run(args);
        assert_eq!(rust.status.code(), go.status.code(), "status {args:?}");
        assert_eq!(rust.stdout, go.stdout, "stdout {args:?}");
        assert_eq!(rust.stderr, go.stderr, "stderr {args:?}");
        cases += 1;
    }
    assert_eq!(oracle.calls(), cases, "every recorded Go call replayed");
    eprintln!("cli_help: {cases} recorded Go help cases replayed");
}
