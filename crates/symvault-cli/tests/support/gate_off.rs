//! Gate-off fixture vaults for the replay harnesses (design §8.1).
//!
//! The V1 value gate is `required` on macOS when `security.value_approval` is
//! absent, and an automated run can never present an approval. A replay that
//! exercises a value-releasing command therefore runs against a vault whose own
//! `config.yaml` sets `value_approval: off` — the documented fixture shape.
//! There is no feature flag and no environment switch: the policy lives in the
//! vault, exactly as it does for an unattended agent vault.
//!
//! The helper is narrow on purpose:
//!
//! * it only writes when a `config.yaml` exists and neither already names a
//!   `value_approval` nor is a deliberately invalid/syntax-test config;
//! * it only writes for a command that can release a value, so byte-exact
//!   recordings of non-value commands keep their frozen config.

// Each replay harness includes this file and uses a subset of the helpers.
#![allow(dead_code)]

use std::path::Path;

/// Commands whose run may release a value and therefore need the gate off in a
/// replay harness.
const GATED_COMMANDS: [&str; 14] = [
    "get",
    "export",
    "edit",
    "run",
    "ui",
    "file",
    // S6: the second half of the CLI.
    "find",
    "search",
    "template",
    "recipients",
    "device",
    "agent",
    "token",
    "broker",
];

/// Whether this argv can release a value (first non-flag token).
#[must_use]
pub fn releases_a_value<S: AsRef<str>>(args: &[S]) -> bool {
    args.iter()
        .map(AsRef::as_ref)
        .find(|arg| !arg.starts_with('-'))
        .is_some_and(|command| GATED_COMMANDS.contains(&command))
}

/// Appends the gate-off block to `<vault>/config.yaml`.
///
/// Returns whether the file was changed. A vault without a config (an
/// *uninitialized* fixture), a config that already sets `value_approval`, or a
/// config the harness deliberately made invalid is left untouched.
pub fn apply(vault: &Path) -> bool {
    let config = vault.join("config.yaml");
    let Ok(text) = std::fs::read_to_string(&config) else {
        return false;
    };
    if text.contains("value_approval") || text.contains("security:") {
        return false;
    }
    // A harness that deliberately seeds an invalid document keeps it invalid:
    // appending to a syntax-error config would move the reported line.
    if serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&text).is_err() {
        return false;
    }
    let mut updated = text;
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str("security:\n  value_approval: off\n");
    std::fs::write(&config, updated).is_ok()
}

/// [`apply`] for one command line: a gate-off vault when the command releases a
/// value, nothing otherwise.
pub fn apply_for_args<S: AsRef<str>>(vault: &Path, args: &[S]) -> bool {
    releases_a_value(args) && apply(vault)
}

/// Fails unless `vault` resolves to an `off` gate — the harness-side assertion
/// the design asks for before a replay runs a value command.
///
/// # Panics
/// When the config is missing, unreadable or still resolves to `required`.
pub fn assert_gate_off(vault: &Path) {
    let config = symvault_core::config::Config::load(vault.join("config.yaml"))
        .expect("gate-off fixture config must parse");
    let approval = config
        .security
        .as_ref()
        .and_then(symvault_core::config::SecurityConfig::value_approval);
    assert_eq!(
        approval,
        Some(symvault_core::config::ValueApproval::Off),
        "replay vault {} is not a gate-off fixture",
        vault.display()
    );
}
