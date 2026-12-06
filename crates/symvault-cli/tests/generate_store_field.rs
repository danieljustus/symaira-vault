#![cfg(unix)]

//! `generate --store <path>.<field>` (#1624).
//!
//! The store path is read exactly like `set` and `run --env` read the same
//! spelling: the suffix after the last dot is the field on the entry before it,
//! and an entry whose name carries the field suffix must never be created.

#[path = "support/gate_off.rs"]
mod gate_off;

use std::{
    path::PathBuf,
    process::{Command, Output},
};

const PASSPHRASE: &str = "synthetic-generate-store-passphrase";
const LENGTH: usize = 24;

struct Vault {
    _root: tempfile::TempDir,
    vault: PathBuf,
    home: PathBuf,
}

impl Vault {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary root");
        let home = root.path().join("home");
        std::fs::create_dir_all(&home).expect("home");
        let vault = root.path().join("vault");
        let instance = Self {
            _root: root,
            vault,
            home,
        };
        let init = instance
            .command()
            .args(["init", "--auth", "passphrase"])
            .output()
            .expect("run init");
        assert!(init.status.success(), "init: {:?}", init.stderr);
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

    fn output(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run symvault")
    }
}

#[test]
fn generate_store_parses_the_field_suffix_like_set() {
    let vault = Vault::new();
    let generate = vault.output(&[
        "generate",
        "--length",
        &LENGTH.to_string(),
        "--store",
        "premium/fewo-owner.password",
        "--quiet",
    ]);
    assert!(
        generate.status.success(),
        "generate --store: {:?}",
        String::from_utf8_lossy(&generate.stderr)
    );
    assert!(generate.stdout.is_empty(), "{:?}", generate.stdout);

    // One entry, named without the field suffix.
    let list = vault.output(&["list"]);
    assert!(list.status.success(), "{:?}", list.stderr);
    let listed = String::from_utf8_lossy(&list.stdout);
    assert!(
        listed.lines().any(|line| line == "premium/fewo-owner"),
        "{listed}"
    );
    assert!(
        !listed.contains("premium/fewo-owner.password"),
        "the field suffix leaked into the entry name: {listed}"
    );

    // `get <entry>` shows the entry the field belongs to.
    let get = vault.output(&["get", "premium/fewo-owner"]);
    assert!(
        get.status.success(),
        "get: {:?}",
        String::from_utf8_lossy(&get.stderr)
    );
    let text = String::from_utf8_lossy(&get.stdout);
    assert!(text.contains("Path: premium/fewo-owner\n"), "{text}");
    assert!(text.contains("password:"), "{text}");
    assert!(
        !text.contains("Path: premium/fewo-owner.password"),
        "{text}"
    );

    // `get path.field` reads that field, with exactly the requested length.
    let field = vault.output(&["get", "premium/fewo-owner.password"]);
    assert!(
        field.status.success(),
        "get field: {:?}",
        String::from_utf8_lossy(&field.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&field.stdout).trim_end().len(),
        LENGTH,
        "{:?}",
        field.stdout
    );
    assert!(!field.stdout.starts_with(b"map["), "{:?}", field.stdout);

    // `run --env` resolves the same notation; the injected value has exactly the
    // requested length (the pre-fix map rendering was 38 characters). The child
    // reports the length because the value itself is masked as output.
    let run = vault.output(&[
        "run",
        "--env",
        "P=premium/fewo-owner.password",
        "--",
        "sh",
        "-c",
        "printf '%s' \"${#P}\"",
    ]);
    assert!(
        run.status.success(),
        "run: {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim_end(),
        LENGTH.to_string(),
        "{:?}",
        run.stdout
    );
    assert!(!run.stdout.starts_with(b"map["), "{:?}", run.stdout);
}

#[test]
fn generate_store_keeps_an_explicitly_named_field() {
    let vault = Vault::new();
    let generate = vault.output(&[
        "generate",
        "--length",
        &LENGTH.to_string(),
        "--store",
        "premium/api.token",
        "--quiet",
    ]);
    assert!(
        generate.status.success(),
        "generate --store: {:?}",
        String::from_utf8_lossy(&generate.stderr)
    );

    let list = vault.output(&["list"]);
    assert!(list.status.success(), "{:?}", list.stderr);
    let listed = String::from_utf8_lossy(&list.stdout);
    assert!(listed.lines().any(|line| line == "premium/api"), "{listed}");
    assert!(!listed.contains("premium/api.token"), "{listed}");

    let field = vault.output(&["get", "premium/api.token"]);
    assert!(
        field.status.success(),
        "get field: {:?}",
        String::from_utf8_lossy(&field.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&field.stdout).trim_end().len(),
        LENGTH,
        "{:?}",
        field.stdout
    );

    let run = vault.output(&[
        "run",
        "--env",
        "T=premium/api.token",
        "--",
        "sh",
        "-c",
        "printf '%s' \"${#T}\"",
    ]);
    assert!(
        run.status.success(),
        "run: {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim_end(),
        LENGTH.to_string(),
        "{:?}",
        run.stdout
    );
}
