#![cfg(unix)]

//! `--env` / `--env-file` mappings without `.field` (#1619).
//!
//! A mapping that names no field must never inject the Go `map[...]` rendering
//! of the entry. The rule is shared with the MCP `run_command` adapter: an
//! entry with exactly one field yields it, anything else is refused with the
//! field names only.

#[path = "support/gate_off.rs"]
mod gate_off;

use std::{
    path::PathBuf,
    process::{Command, Output},
};

const PASSPHRASE: &str = "synthetic-env-field-passphrase";

struct Vault {
    root: tempfile::TempDir,
    vault: PathBuf,
    home: PathBuf,
}

impl Vault {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary root");
        let home = root.path().join("home");
        std::fs::create_dir_all(&home).expect("home");
        let vault = root.path().join("vault");
        let instance = Self { root, vault, home };
        let init = instance
            .command()
            .args(["init", "--auth", "passphrase"])
            .output()
            .expect("run init");
        assert!(init.status.success(), "init: {:?}", init.stderr);
        // The value gate is `required` by default; the fixture vault is the
        // documented gate-off shape (design §8.1).
        assert!(gate_off::apply(&instance.vault), "gate-off config");
        instance
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
        command
            .args(["--vault", self.vault.to_str().expect("vault path")])
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("CI", "1");
        command
    }

    fn set(&self, target: &str, value: &str) {
        let output = self
            .command()
            .args(["set", target, "--value", value, "--force"])
            .output()
            .expect("run set");
        assert!(output.status.success(), "set {target}: {:?}", output.stderr);
    }

    fn run(&self, args: &[String]) -> Output {
        self.command()
            .arg("run")
            .args(args)
            .output()
            .expect("run command")
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn assert_stderr_has_no_secret(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("synthetic-secret"), "{stderr}");
    assert!(!stderr.contains("synthetic-token"), "{stderr}");
    assert!(!stderr.contains("synthetic-pass"), "{stderr}");
}

#[test]
fn env_mapping_without_a_field_uses_the_only_field() {
    let vault = Vault::new();
    vault.set("notary/password", "synthetic-pass-value");

    let output = vault.run(&strings(&[
        "--env",
        "TOKEN=notary/password",
        "--",
        "sh",
        "-c",
        // The injected value is masked in child output, so the child reports its
        // length: the raw map rendering would be far longer.
        "printf '%s' \"${#TOKEN}\"",
    ]));
    assert!(
        output.status.success(),
        "run: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "synthetic-pass-value".len().to_string()
    );
}

#[test]
fn env_file_mapping_without_a_field_uses_the_only_field() {
    let vault = Vault::new();
    vault.set("notary/password", "synthetic-pass-value");
    let env_file = vault.root.path().join("env");
    std::fs::write(&env_file, b"FROM_FILE=notary/password\n").expect("env file");

    let output = vault.run(&strings(&[
        "--env-file",
        env_file.to_str().expect("env file path"),
        "--",
        "sh",
        "-c",
        "printf '%s' \"${#FROM_FILE}\"",
    ]));
    assert!(
        output.status.success(),
        "run: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "synthetic-pass-value".len().to_string()
    );
    assert!(!output.stdout.starts_with(b"map["), "{:?}", output.stdout);
}

#[test]
fn env_mapping_over_a_multi_field_entry_is_refused_with_field_names() {
    let vault = Vault::new();
    vault.set("multi", "synthetic-secret");
    vault.set("multi.token", "synthetic-token");

    let output = vault.run(&strings(&[
        "--env",
        "TOKEN=multi",
        "--",
        "sh",
        "-c",
        "printf '%s' \"$TOKEN\"",
    ]));
    assert!(!output.status.success(), "a bare mapping must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("names no field"), "{stderr}");
    assert!(
        stderr.contains("the entry has fields: password, token"),
        "{stderr}"
    );
    assert!(stderr.contains("use multi.<field>"), "{stderr}");
    assert!(!stderr.contains("map["), "{stderr}");
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert_stderr_has_no_secret(&output);
}

#[test]
fn env_file_mapping_over_a_multi_field_entry_is_refused_with_field_names() {
    let vault = Vault::new();
    vault.set("multi", "synthetic-secret");
    vault.set("multi.token", "synthetic-token");
    let env_file = vault.root.path().join("env");
    std::fs::write(&env_file, b"FROM_FILE=multi\n").expect("env file");

    let output = vault.run(&strings(&[
        "--env-file",
        env_file.to_str().expect("env file path"),
        "--",
        "sh",
        "-c",
        "printf '%s' \"$FROM_FILE\"",
    ]));
    assert!(!output.status.success(), "a bare mapping must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("names no field"), "{stderr}");
    assert!(
        stderr.contains("the entry has fields: password, token"),
        "{stderr}"
    );
    assert!(!stderr.contains("map["), "{stderr}");
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert_stderr_has_no_secret(&output);
}
