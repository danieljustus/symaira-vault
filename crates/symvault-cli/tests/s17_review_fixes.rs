//! V1 slice S17, the four independent-review findings: one binary-level
//! regression per finding (S17-C1, S17-C2, S17-I1, S17-I2).
//!
//! Every case runs the real `symvault` binary against a throw-away vault and a
//! hand-made archive, so the test compiles and runs against the pre-fix code as
//! well as the fixed one: before the fix each case fails on the observable
//! behaviour the review named, after it each case passes. The deeper,
//! library-level coverage lives beside it in `s17_restore_allowlist.rs` (the
//! allow-list and its refusal report) and `s17_backup_approval_order.rs` (the
//! read ordering, the read counter and the snapshot rule).
//!
//! - **C1** a crafted archive must not plant `.config-secret-migration.json`:
//!   the restore is refused (exit 1) and the target keeps no state file.
//! - **C2** a default archive must not carry `entries/config.yaml` or
//!   `templates/api.token`, which the first-component allow-list used to admit.
//! - **I1** an opt-in backup asks the gate before it reads the config, so a
//!   `required` vault refuses with exit 5 instead of reporting
//!   `config_has_secrets` from a pre-approval read.
//! - **I2** a member rewritten after the approval aborts the backup with
//!   `config_changed`, no archive and no manifest.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use flate2::{Compression, write::GzEncoder};
use tar::{Builder, EntryType, Header};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
const CANARY: &str = "nested-plaintext-canary-0042";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

fn command(root: &Path, vault: &Path) -> Command {
    let home = root.join("h");
    let mut command = Command::new(BIN);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".data"))
        .env("XDG_STATE_HOME", home.join(".state"))
        .env("TMPDIR", root)
        .env("TZ", "UTC")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_NO_ENV_WARNING", "1")
        // The guard pair: never the real login keychain, never a real sheet.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("--vault")
        .arg(vault)
        .current_dir(root);
    command
}

impl Fixture {
    fn run(&self, args: &[&str]) -> Output {
        command(&self.root, &self.vault)
            .args(args)
            .output()
            .expect("run symvault")
    }

    fn run_in(&self, vault: &Path, args: &[&str]) -> Output {
        command(&self.root, vault)
            .args(args)
            .output()
            .expect("run symvault")
    }

    fn run_with_env(&self, args: &[&str], key: &str, value: &str) -> Output {
        command(&self.root, &self.vault)
            .env(key, value)
            .args(args)
            .output()
            .expect("run symvault")
    }

    /// Appends `extra` to the vault's config.
    fn append_config(&self, extra: &str) {
        let config = fs::read_to_string(self.vault.join("config.yaml")).expect("config");
        fs::write(self.vault.join("config.yaml"), format!("{config}{extra}")).expect("config");
    }
}

/// An initialized vault; `gate_off` writes the documented unattended fixture.
fn fixture(gate_off: bool) -> Fixture {
    let root = test_temp_root::TempRoot::existing("symvault-s17-review-");
    fs::create_dir_all(root.join("h")).expect("home");
    let vault = root.join("vault");
    let fixture = Fixture { root, vault };
    let init = fixture.run(&["init"]);
    assert!(init.status.success(), "init failed: {}", stderr_of(&init));
    fs::create_dir_all(fixture.vault.join("entries")).expect("entries");
    fs::write(fixture.vault.join("entries/login.age"), b"ciphertext").expect("entry");
    if gate_off {
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
        fs::write(
            fixture.vault.join("config.yaml"),
            format!("{config}security:\n  value_approval: off\n"),
        )
        .expect("gate-off config");
    } else if cfg!(not(target_os = "macos")) {
        // Linux keeps an absent config `off` (design D7). The required case
        // declares the gate there, so the refusal is proven on every CI
        // platform; macOS keeps the absent config and its `required` default.
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
        fs::write(
            fixture.vault.join("config.yaml"),
            format!("{config}security:\n  value_approval: required\n"),
        )
        .expect("required config");
    }
    fixture
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// One archive member, with 0600 for a file and 0700 for a directory.
fn archive(destination: &Path, members: &[(&str, bool, &[u8])]) {
    let file = fs::File::create(destination).expect("create archive");
    let gzip = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(gzip);
    for (name, directory, bytes) in members {
        let mut header = Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(if *directory { 0o700 } else { 0o600 });
        header.set_entry_type(if *directory {
            EntryType::Directory
        } else {
            EntryType::Regular
        });
        header.set_cksum();
        builder
            .append_data(&mut header, *name, *bytes)
            .expect("append member");
    }
    let mut gzip = builder.into_inner().expect("finish tar");
    gzip.flush().expect("flush gzip");
}

/// One path from the archive without trusting the name order.
fn archive_members(archive: &Path) -> Vec<String> {
    let file = fs::File::open(archive).expect("archive");
    let decoder = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(decoder);
    tar.entries()
        .expect("entries")
        .map(|entry| {
            entry
                .expect("entry")
                .path()
                .expect("path")
                .to_string_lossy()
                .trim_end_matches('/')
                .to_owned()
        })
        .collect()
}

/// S17-C1: a crafted member is refused and reported; nothing is written.
#[test]
fn a_crafted_state_member_never_reaches_the_vault() {
    let fixture = fixture(true);
    let crafted = fixture.root.join("crafted.tar.gz");
    archive(
        &crafted,
        &[
            ("identity.age", false, b"planted-identity"),
            ("entries/login.age", false, b"planted-entry"),
            (".config-secret-migration.json", false, b"{}\n"),
        ],
    );
    let target = fixture.root.join("target");

    let restore = fixture.run_in(&target, &["restore", crafted.to_str().expect("utf8")]);
    let stderr = stderr_of(&restore);
    assert_eq!(restore.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("refused archive"), "{stderr}");
    assert!(stderr.contains(".config-secret-migration.json"), "{stderr}");
    assert!(
        !target.join(".config-secret-migration.json").exists(),
        "the archive planted a migration journal"
    );
    assert!(
        !target.join("identity.age").exists(),
        "the archive was applied"
    );
}

/// S17-C2: the deny-list runs before the allow-list inside an allowed subtree.
#[test]
fn the_default_archive_omits_nested_denied_files() {
    let fixture = fixture(true);
    fs::write(
        fixture.vault.join("entries/config.yaml"),
        format!("mcp:\n  perplexity:\n    api_key: {CANARY}\n"),
    )
    .expect("nested config");
    fs::create_dir_all(fixture.vault.join("templates")).expect("templates");
    fs::write(fixture.vault.join("templates/api.token"), "tok-canary\n").expect("nested token");

    let archive_path = fixture.root.join("default");
    let backup = fixture.run(&["backup", archive_path.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let members = archive_members(&fixture.root.join("default.tar.gz"));
    for denied in ["entries/config.yaml", "templates/api.token"] {
        assert!(
            !members.iter().any(|member| member == denied),
            "nested denied member {denied} reached the archive: {members:?}"
        );
    }
    // The canary is not in the archive at all.
    let file = fs::File::open(fixture.root.join("default.tar.gz")).expect("archive");
    let mut inflated = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(file), &mut inflated)
        .expect("inflate");
    assert!(
        !inflated
            .windows(CANARY.len())
            .any(|window| window == CANARY.as_bytes()),
        "the nested config value is in the archive"
    );
}

/// S17-I1: the gate is asked before the config is read.
#[test]
fn an_opt_in_backup_asks_the_gate_before_it_reads_the_config() {
    let fixture = fixture(false);
    fixture.append_config(&format!("mcp:\n  perplexity:\n    api_key: {CANARY}\n"));
    let archive_path = fixture.root.join("refused");
    let backup = fixture.run(&[
        "backup",
        archive_path.to_str().expect("utf8"),
        "--include-config",
    ]);
    let stderr = stderr_of(&backup);
    // A `required` vault in a non-interactive process has no usable method: the
    // refusal proves the approval was asked, which can only happen if no
    // secret-bearing content was read first.
    assert_eq!(backup.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("needs approval at this Mac"), "{stderr}");
    assert!(
        !stderr.contains("config_has_secrets"),
        "the config was read before the approval: {stderr}"
    );
    assert!(
        !stderr.contains(CANARY),
        "the refusal leaked a value: {stderr}"
    );
    assert!(!fixture.root.join("refused.tar.gz").exists());
}

/// S17-I2: a member rewritten after the approval aborts the backup.
#[test]
fn a_member_mutated_after_the_approval_aborts_the_backup() {
    let fixture = fixture(true);
    fixture.append_config(
        "mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n",
    );
    let archive_path = fixture.root.join("drift");
    let backup = fixture.run_with_env(
        &[
            "backup",
            archive_path.to_str().expect("utf8"),
            "--include-config",
        ],
        "SYMVAULT_TEST_MUTATE_BACKUP_MEMBER",
        "config.yaml",
    );
    let stderr = stderr_of(&backup);
    assert_eq!(backup.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("config_changed"), "{stderr}");
    assert!(stderr.contains("changed after the approval"), "{stderr}");
    assert!(!fixture.root.join("drift.tar.gz").exists(), "{stderr}");
    assert!(
        !PathBuf::from(format!(
            "{}.manifest.json",
            fixture.root.join("drift").display()
        ))
        .exists(),
        "a drifted backup left a manifest"
    );
    assert!(
        !stderr.contains("test-hook:"),
        "the refusal leaked the rewritten body: {stderr}"
    );
    assert!(
        stdout_of(&backup).is_empty(),
        "a drifted backup reported success: {}",
        stdout_of(&backup)
    );
}
