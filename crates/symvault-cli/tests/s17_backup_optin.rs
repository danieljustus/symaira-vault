//! V1 slice S17: the backup opt-in classes, the `backup_secrets` approval and
//! the restore write policy.
//!
//! Design §5.9.1 (D11) and §10.1 row S17; T-K6, T-K7a and release probe 13
//! (§8.2 item 13). Every case runs the real binary against a throw-away vault
//! under `TMPDIR` with the guard pair (`CI=1`, `SYMVAULT_TEST_KEYRING=memory`);
//! no real vault, no real keychain, no approval sheet.
//!
//! What the file proves:
//!
//! * **probe 13** — a default archive carries no `config.yaml`, no `mcp-token*`,
//!   no `mcp-tokens.json`, no `.hk-migration.json` and no `.quarantine/` member,
//!   every member is on the allow-list, and restoring it succeeds (minimal
//!   config, entries present);
//! * **T-K6** — `--include-config` refuses a config with a plaintext secret
//!   (`config_has_secrets`, key names only), adds a reference-only one and warns,
//!   `--include-secrets` adds config and tokens and names keys and files, and
//!   every opt-in archive writes a manifest of the classes it carries;
//! * **the `backup_secrets` gate** — a `required` vault refuses an opt-in backup
//!   in a non-interactive process with exit 5 and writes no archive, while the
//!   default backup of the same vault still succeeds; a gate-off vault (the
//!   documented unattended fixture, design §8.1) is the opt-in path;
//! * **T-K7a** — a quarantined conflict copy never becomes an archive member;
//! * **restore** — an archived config or token store is written only with
//!   `--with-config` / `--with-secrets`; without them the local file stays
//!   byte-identical and the command says so on stderr.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use symvault_crypto::{Identity, SecretBytes, decrypt_identity};
use symvault_store::{Entry, EntryMetadata, SecretMetadata, Store};

const BIN: &str = env!("CARGO_BIN_EXE_symvault");
const PASSPHRASE: &str = "correct horse battery staple";
const CONFIG_KEY: &str = "cfg-S17-api-key-0042";
const TOKEN_BODY: &str = "{\"version\":2,\"tokens\":{\"work\":\"tok-S17-canary\"}}";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

impl Fixture {
    fn run(&self, args: &[&str]) -> Output {
        command(&self.root, &self.vault)
            .args(args)
            .output()
            .expect("run symvault")
    }

    /// The same binary against another vault of this fixture.
    fn run_in(&self, vault: &Path, args: &[&str]) -> Output {
        command(&self.root, vault)
            .args(args)
            .output()
            .expect("run symvault")
    }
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

/// A throw-away vault with one entry and the unencrypted local state a default
/// archive must never carry.
///
/// `gate_off` writes the documented unattended fixture (design §8.1): the opt-in
/// backup asks the gate, so the approval cases need a vault that answers
/// without a sheet. `false` keeps the platform default (`required` on macOS),
/// which is what the negative case proves.
fn fixture_with_gate(gate_off: bool) -> Fixture {
    let root = test_temp_root::TempRoot::existing("symvault-s17-");
    fs::create_dir_all(root.join("h")).expect("home");
    let vault = root.join("vault");
    let fixture = Fixture { root, vault };
    let init = fixture.run(&["init"]);
    assert!(init.status.success(), "init failed: {}", stderr_of(&init));
    let encrypted = fs::read(fixture.vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    let identity: Identity = decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
    write_entry(&fixture.vault, &identity, "s17/login");
    if gate_off {
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
        assert!(
            !config.contains("security:"),
            "the fixture config already carries a security block: {config}"
        );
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
    // Local, unencrypted state the default archive must not carry.
    fs::write(fixture.vault.join("mcp-tokens.json"), TOKEN_BODY).unwrap();
    fs::write(fixture.vault.join("mcp-token.work"), "tok-S17-canary\n").unwrap();
    fs::write(fixture.vault.join(".hk-migration.json"), "{}\n").unwrap();
    fs::create_dir_all(fixture.vault.join(".quarantine/quarantine-inner")).unwrap();
    fs::write(
        fixture
            .vault
            .join(".quarantine/config.conflict-laptop.yaml"),
        format!("mcp:\n  perplexity:\n    api_key: {CONFIG_KEY}\n"),
    )
    .unwrap();
    fs::write(
        fixture.vault.join(".quarantine/quarantine-inner/item.age"),
        "ciphertext\n",
    )
    .unwrap();
    fixture
}

/// A gate-off vault: the opt-in switches are reachable without a sheet.
fn fixture() -> Fixture {
    fixture_with_gate(true)
}

impl Fixture {
    /// Appends `extra` to the config (a reference-only or a secret-bearing one).
    fn append_config(&self, extra: &str) {
        let config = fs::read_to_string(self.vault.join("config.yaml")).expect("config");
        fs::write(self.vault.join("config.yaml"), format!("{config}{extra}"))
            .expect("config with extra block");
    }
}

fn write_entry(vault: &Path, identity: &Identity, path: &str) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    store
        .write_new_entry(
            path,
            &Entry {
                data: BTreeMap::from([
                    ("username".to_owned(), serde_json::json!("s17-user")),
                    ("password".to_owned(), serde_json::json!("s17-secret")),
                ])
                .into(),
                metadata: EntryMetadata {
                    created: "2026-01-01T00:00:00Z".to_owned(),
                    updated: "2026-01-02T03:04:05Z".to_owned(),
                    version: 1,
                    ..EntryMetadata::default()
                },
                secret_metadata: SecretMetadata {
                    secret_type: "login".to_owned(),
                    ..SecretMetadata::default()
                },
                ..Entry::default()
            },
            identity,
        )
        .expect("write entry");
}

fn archive_members(archive: &Path) -> Vec<String> {
    let file = fs::File::open(archive).expect("archive");
    let decoder = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(decoder);
    tar.entries()
        .expect("entries")
        .map(|entry| {
            let entry = entry.expect("entry");
            entry
                .path()
                .expect("path")
                .to_string_lossy()
                .trim_end_matches('/')
                .to_owned()
        })
        .collect()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn manifest_of(archive: &Path) -> serde_json::Value {
    let path = PathBuf::from(format!("{}.manifest.json", archive.display()));
    let text = fs::read_to_string(&path).expect("archive manifest");
    serde_json::from_str(&text).expect("manifest json")
}

/// Release probe 13 (§8.2 item 13) and T-K6's member list: the default archive
/// is the allow-list, and restoring it succeeds without a config in the archive.
#[test]
fn probe_13_the_default_archive_carries_only_vault_data_and_restores() {
    let fixture = fixture();
    let archive = fixture.root.join("probe13");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    assert!(
        stderr_of(&backup).is_empty(),
        "a default backup prints no warning: {}",
        stderr_of(&backup)
    );
    let archive = fixture.root.join("probe13.tar.gz");
    let members = archive_members(&archive);

    for required in ["identity.age", "manifest.age", "entries/s17/login.age"] {
        assert!(
            members.iter().any(|member| member == required),
            "missing default member {required}: {members:?}"
        );
    }
    for denied in [
        "config.yaml",
        "mcp-tokens.json",
        "mcp-token.work",
        ".hk-migration.json",
    ] {
        assert!(
            !members.iter().any(|member| member == denied),
            "deny-listed member {denied} reached the archive: {members:?}"
        );
    }
    // Addendum r9.1 A3: the member list equals the allow-list — no member is
    // outside `is_default_backup_member`, so `.symvault/`, `.git/`,
    // `.quarantine/` and a conflict copy cannot slip in by name.
    for member in &members {
        assert!(
            symvault_sync::backup_writer::is_default_backup_member(Path::new(member)),
            "member outside the allow-list: {member} in {members:?}"
        );
    }
    // T-K7a: the quarantine directory is never a member.
    assert!(
        !members
            .iter()
            .any(|member| member.starts_with(".quarantine")),
        "a quarantined copy reached the archive: {members:?}"
    );
    // A default archive writes no manifest: one side effect fewer than the
    // opt-in archives, and the Go observable surface stays exactly one file.
    assert!(
        !PathBuf::from(format!("{}.manifest.json", archive.display())).exists(),
        "a default backup must not write a manifest"
    );

    let restored = fixture.root.join("probe13-restored");
    let restore = fixture.run(&[
        "restore",
        archive.to_str().expect("utf8"),
        "--vault",
        restored.to_str().expect("utf8"),
    ]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    assert!(
        restored.join("entries/s17/login.age").exists(),
        "the entry was not restored"
    );
    let config = fs::read_to_string(restored.join("config.yaml")).expect("minimal config");
    assert!(!config.contains("security"), "{config}");
}

/// §5.9.1: one `backup_secrets` approval covers the extra members, so an opt-in
/// backup of a `required` vault is refused in a non-interactive process — with
/// exit 5 and no archive — while the default backup of the same vault works.
///
/// This is the gate being wired, not merely the warning: the refusal happens
/// before the first byte of the archive is written and names no member content.
#[test]
fn an_opt_in_backup_of_a_required_vault_is_refused_headless() {
    let fixture = fixture_with_gate(false);
    fixture.append_config(
        "mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n",
    );

    // The default archive binds nothing and asks nothing.
    let plain = fixture.root.join("plain");
    let backup = fixture.run(&["backup", plain.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    assert!(fixture.root.join("plain.tar.gz").exists());

    for (case, switch) in [
        ("config", "--include-config"),
        ("secrets", "--include-secrets"),
    ] {
        let archive = fixture.root.join(format!("{case}-refused"));
        let refused = fixture.run(&["backup", archive.to_str().expect("utf8"), switch]);
        assert_eq!(
            refused.status.code(),
            Some(5),
            "{case}: {}",
            stderr_of(&refused)
        );
        assert!(
            stderr_of(&refused).contains("needs approval at this Mac"),
            "{case}: {}",
            stderr_of(&refused)
        );
        assert!(
            !stderr_of(&refused).contains(CONFIG_KEY) && !stderr_of(&refused).contains("tok-S17"),
            "{case}: the refusal leaked a value: {}",
            stderr_of(&refused)
        );
        assert!(
            !fixture.root.join(format!("{case}-refused.tar.gz")).exists(),
            "{case}: a refused backup wrote an archive"
        );
        assert!(
            !PathBuf::from(format!(
                "{}.manifest.json",
                fixture.root.join(format!("{case}-refused")).display()
            ))
            .exists(),
            "{case}: a refused backup wrote a manifest"
        );
    }
}

/// T-K6: `--include-config` refuses a config that still holds a plaintext
/// secret, names the keys, and writes nothing.
///
/// The refusal is a **content** decision, so it happens after the one
/// `backup_secrets` approval (review S17-I1: no secret file is read before the
/// grant) and still before the first archive byte.
#[test]
fn include_config_refuses_a_plaintext_secret_config() {
    let fixture = fixture();
    fixture.append_config(&format!(
        "mcp:\n  perplexity:\n    api_key: {CONFIG_KEY}\n    base_url: https://api.example.test\n"
    ));
    let archive = fixture.root.join("refused");
    let backup = fixture.run(&[
        "backup",
        archive.to_str().expect("utf8"),
        "--include-config",
    ]);
    assert_eq!(backup.status.code(), Some(1), "{}", stderr_of(&backup));
    let stderr = stderr_of(&backup);
    assert!(stderr.contains("config_has_secrets"), "{stderr}");
    assert!(stderr.contains("mcp.perplexity.api_key"), "{stderr}");
    assert!(
        !stderr.contains(CONFIG_KEY),
        "the refusal leaked a value: {stderr}"
    );
    assert!(
        !fixture.root.join("refused.tar.gz").exists(),
        "a refused backup wrote an archive"
    );
}

/// T-K6: a reference-only config is configuration, not a secret — the switch
/// adds it, warns, and writes the manifest beside the archive.
#[test]
fn include_config_adds_a_reference_only_config_and_warns() {
    let fixture = fixture();
    fixture.append_config(
        "mcp:\n  perplexity:\n    api_key: symvault://_config/perplexity/api_key#credential\n",
    );
    let archive = fixture.root.join("with-config");
    let backup = fixture.run(&[
        "backup",
        archive.to_str().expect("utf8"),
        "--include-config",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let stderr = stderr_of(&backup);
    assert!(
        stderr.contains("Warning: Including config.yaml: it holds configuration that is not"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Secret values must be symvault:// references."),
        "{stderr}"
    );
    assert!(
        stdout_of(&backup).contains("Backup created: "),
        "{}",
        stdout_of(&backup)
    );

    let archive_path = fixture.root.join("with-config.tar.gz");
    let members = archive_members(&archive_path);
    assert!(
        members.iter().any(|member| member == "config.yaml"),
        "{members:?}"
    );
    // The token class needs the stronger switch.
    assert!(
        !members.iter().any(|member| member.starts_with("mcp-token")),
        "{members:?}"
    );

    let manifest = manifest_of(&archive_path);
    assert_eq!(manifest["schema_version"], 1);
    assert_eq!(manifest["archive"], "with-config.tar.gz");
    assert_eq!(
        manifest["classes"],
        serde_json::json!(["vault", "config"]),
        "{manifest}"
    );
    let listed: Vec<&str> = manifest["members"]
        .as_array()
        .expect("members array")
        .iter()
        .map(|member| member.as_str().expect("member string"))
        .collect();
    assert!(listed.contains(&"config.yaml"), "{listed:?}");
    assert!(listed.contains(&"identity.age"), "{listed:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let path = PathBuf::from(format!("{}.manifest.json", archive_path.display()));
        let mode = fs::metadata(&path).expect("manifest").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the manifest must be private");
    }
}

/// T-K6: `--include-secrets` implies `--include-config`, adds the token class,
/// warns about them by name, and never prints a value.
#[test]
fn include_secrets_adds_config_and_tokens_and_names_only_keys_and_files() {
    let fixture = fixture();
    fixture.append_config(&format!("mcp:\n  perplexity:\n    api_key: {CONFIG_KEY}\n"));
    let archive = fixture.root.join("with-secrets");
    let backup = fixture.run(&[
        "backup",
        archive.to_str().expect("utf8"),
        "--include-secrets",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let stderr = stderr_of(&backup);
    assert!(stderr.contains("mcp.perplexity.api_key"), "{stderr}");
    assert!(stderr.contains("Including agent tokens"), "{stderr}");
    assert!(stderr.contains("mcp-tokens.json"), "{stderr}");
    assert!(stderr.contains("mcp-token.work"), "{stderr}");
    assert!(
        !stderr.contains(CONFIG_KEY) && !stderr.contains("tok-S17-canary"),
        "a warning leaked a value: {stderr}"
    );

    let archive_path = fixture.root.join("with-secrets.tar.gz");
    let members = archive_members(&archive_path);
    for expected in ["config.yaml", "mcp-tokens.json", "mcp-token.work"] {
        assert!(
            members.iter().any(|member| member == expected),
            "missing opt-in member {expected}: {members:?}"
        );
    }
    // Still never a quarantined copy, and never the migration journal.
    let denied = ".hk-migration.json";
    assert!(
        !members.iter().any(|member| member == denied),
        "{denied} reached the archive: {members:?}"
    );
    assert!(
        !members
            .iter()
            .any(|member| member.starts_with(".quarantine")),
        "{members:?}"
    );
    let manifest = manifest_of(&archive_path);
    assert_eq!(
        manifest["classes"],
        serde_json::json!(["vault", "config", "agent-tokens"]),
        "{manifest}"
    );
}

/// §5.9.1: a restore never replaces a local config or token store silently,
/// even for a `restore` without any switch.
#[test]
fn restore_keeps_the_local_config_and_tokens_without_the_flags() {
    let source = fixture();
    source.append_config(&format!("mcp:\n  perplexity:\n    api_key: {CONFIG_KEY}\n"));
    let archive = source.root.join("opt-in");
    let backup = source.run(&[
        "backup",
        archive.to_str().expect("utf8"),
        "--include-secrets",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = source.root.join("opt-in.tar.gz");

    // A second vault with its own local state the restore must not replace.
    let target = source.root.join("target");
    let init = source.run_in(&target, &["init"]);
    assert!(init.status.success(), "{}", stderr_of(&init));
    let local_config = fs::read(target.join("config.yaml")).expect("local config");
    let local_tokens = b"{\"version\":2,\"tokens\":{\"local\":\"keep-me\"}}";
    fs::write(target.join("mcp-tokens.json"), local_tokens).unwrap();

    let restore = source.run_in(&target, &["restore", archive.to_str().expect("utf8")]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    let stderr = stderr_of(&restore);
    assert!(
        stderr.contains("the archive carries config.yaml; it was not written"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the archive carries agent tokens") && stderr.contains("mcp-tokens.json"),
        "{stderr}"
    );
    assert!(
        !stderr.contains(CONFIG_KEY),
        "the restore warning leaked a value: {stderr}"
    );
    assert_eq!(
        fs::read(target.join("config.yaml")).expect("config"),
        local_config,
        "the local config was replaced"
    );
    assert_eq!(
        fs::read(target.join("mcp-tokens.json")).expect("tokens"),
        local_tokens,
        "the local token store was replaced"
    );
    assert!(
        target.join("entries/s17/login.age").exists(),
        "the vault content was not restored"
    );
}

/// §5.9.1: the flags write the archived config and token store.
#[test]
fn restore_with_the_flags_writes_the_archived_config_and_tokens() {
    let source = fixture();
    source.append_config(&format!("mcp:\n  perplexity:\n    api_key: {CONFIG_KEY}\n"));
    let archived_config = fs::read(source.vault.join("config.yaml")).expect("archived config");
    let archive = source.root.join("opt-in");
    let backup = source.run(&[
        "backup",
        archive.to_str().expect("utf8"),
        "--include-secrets",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = source.root.join("opt-in.tar.gz");

    let target = source.root.join("target");
    let init = source.run_in(&target, &["init"]);
    assert!(init.status.success(), "{}", stderr_of(&init));

    let restore = source.run_in(
        &target,
        &["restore", archive.to_str().expect("utf8"), "--with-secrets"],
    );
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    assert!(
        !stderr_of(&restore).contains("was not written"),
        "{}",
        stderr_of(&restore)
    );
    assert_eq!(
        fs::read(target.join("config.yaml")).expect("config"),
        archived_config,
        "the archived config was not written"
    );
    assert_eq!(
        fs::read(target.join("mcp-token.work")).expect("token"),
        b"tok-S17-canary\n",
        "the archived token was not written"
    );
}

/// §5.9.1: `--with-config` alone writes the config and still leaves the token
/// store alone — the two classes have separate switches.
#[test]
fn restore_with_config_alone_leaves_the_token_store_alone() {
    let source = fixture();
    let archived_config = fs::read(source.vault.join("config.yaml")).expect("archived config");
    let archive = source.root.join("tokens");
    let backup = source.run(&[
        "backup",
        archive.to_str().expect("utf8"),
        "--include-secrets",
    ]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = source.root.join("tokens.tar.gz");

    let target = source.root.join("target");
    let init = source.run_in(&target, &["init"]);
    assert!(init.status.success(), "{}", stderr_of(&init));

    let restore = source.run_in(
        &target,
        &["restore", archive.to_str().expect("utf8"), "--with-config"],
    );
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    assert_eq!(
        fs::read(target.join("config.yaml")).expect("config"),
        archived_config
    );
    assert!(
        !target.join("mcp-token.work").exists(),
        "--with-config wrote a token store"
    );
    assert!(
        stderr_of(&restore).contains("the archive carries agent tokens"),
        "{}",
        stderr_of(&restore)
    );
}

/// Int7 I-3: a default archive must carry the non-secret layout flag, so a
/// restored pseudonymized vault still resolves logical entry names.
#[test]
fn a_default_restore_keeps_the_pseudonymized_layout() {
    let fixture = fixture();
    // The standard fixture includes a fake `.age` file in quarantine; the
    // pseudonymize migration must not be asked to parse that decoy.
    fs::remove_dir_all(fixture.vault.join(".quarantine")).expect("remove decoy");
    let migrate = fixture.run(&["migrate", "pseudonymize", "--yes=true"]);
    assert_eq!(migrate.status.code(), Some(0), "{}", stderr_of(&migrate));
    assert!(
        stdout_of(&migrate).contains("Migration complete"),
        "{}",
        stdout_of(&migrate)
    );

    let archive = fixture.root.join("pseudo");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = fixture.root.join("pseudo.tar.gz");
    assert!(
        archive_members(&archive).contains(&".symvault-layout".to_owned()),
        "the archive must carry the layout marker"
    );

    let restored = fixture.root.join("pseudo-restored");
    let restore = fixture.run(&[
        "restore",
        archive.to_str().expect("utf8"),
        "--vault",
        restored.to_str().expect("utf8"),
    ]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    let config = fs::read_to_string(restored.join("config.yaml")).expect("restored config");
    assert!(
        config.contains("pseudonymize_paths: true"),
        "restored config lost the layout flag: {config}"
    );

    let list = fixture.run_in(&restored, &["list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr_of(&list));
    assert!(
        stdout_of(&list).contains("s17/login"),
        "restored list shows opaque names: {}",
        stdout_of(&list)
    );
    let find = fixture.run_in(&restored, &["find", "s17"]);
    assert_eq!(find.status.code(), Some(0), "{}", stderr_of(&find));
    assert!(
        stdout_of(&find).contains("s17/login"),
        "logical search failed after restore: {}",
        stdout_of(&find)
    );
}

#[test]
fn verify_and_doctor_reject_an_inconsistent_pseudonymized_layout() {
    let fixture = fixture();
    fs::remove_dir_all(fixture.vault.join(".quarantine")).expect("remove decoy");
    let migrate = fixture.run(&["migrate", "pseudonymize", "--yes=true"]);
    assert_eq!(migrate.status.code(), Some(0), "{}", stderr_of(&migrate));
    // Simulate the old restore: the physical layout is pseudonymized but the
    // config does not carry the flag.
    fs::write(
        fixture.vault.join("config.yaml"),
        "vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
    )
    .expect("config without layout flag");

    let verify = fixture.run(&["verify"]);
    assert_ne!(
        verify.status.code(),
        Some(0),
        "verify must fail: {}",
        stdout_of(&verify)
    );
    assert!(
        stderr_of(&verify).contains("pseudonymized layout"),
        "{}",
        stderr_of(&verify)
    );

    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "vault.layout.metadata",
        "--json",
    ]);
    let report: serde_json::Value = serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
    assert_eq!(report["results"][0]["status"], "fail", "{report}");
}

fn identity_of(vault: &Path) -> Identity {
    let encrypted = fs::read(vault.join("identity.age")).expect("identity.age");
    decrypt_identity(&encrypted, &SecretBytes::new(PASSPHRASE.as_bytes()))
        .expect("decrypt identity")
}

/// Builds a physical pseudonymized layout with the flag in config.yaml but
/// without the marker, exactly the state a pre-int8 binary left behind.
fn pre_int8_pseudonymized_fixture() -> Fixture {
    let fixture = fixture();
    fs::remove_dir_all(fixture.vault.join(".quarantine")).expect("remove decoy");
    let migrate = fixture.run(&["migrate", "pseudonymize", "--yes=true"]);
    assert_eq!(migrate.status.code(), Some(0), "{}", stderr_of(&migrate));
    fs::remove_file(fixture.vault.join(".symvault-layout")).expect("remove marker");
    assert!(!fixture.vault.join(".symvault-layout").exists());
    fixture
}

/// int8 re-review I3-R: an authenticated open of a vault pseudonymized before
/// int8 must publish the marker, so its next default backup restores logical
/// names instead of opaque HMAC filenames.
#[test]
fn pre_int8_pseudonymized_vault_publishes_marker_on_open_and_restores_names() {
    let fixture = pre_int8_pseudonymized_fixture();
    let identity = identity_of(&fixture.vault);
    let store = Store::open(&fixture.vault, &identity).expect("authenticated open");
    drop(store);
    assert!(
        fixture.vault.join(".symvault-layout").exists(),
        "open did not publish the layout marker"
    );

    let archive = fixture.root.join("pre-int8");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = fixture.root.join("pre-int8.tar.gz");
    assert!(
        archive_members(&archive).contains(&".symvault-layout".to_owned()),
        "the backup must carry the published marker"
    );

    let restored = fixture.root.join("pre-int8-restored");
    let restore = fixture.run(&[
        "restore",
        archive.to_str().expect("utf8"),
        "--vault",
        restored.to_str().expect("utf8"),
    ]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    let list = fixture.run_in(&restored, &["list"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr_of(&list));
    assert!(
        stdout_of(&list).contains("s17/login"),
        "restored list shows opaque names: {}",
        stdout_of(&list)
    );
    let find = fixture.run_in(&restored, &["find", "s17"]);
    assert_eq!(find.status.code(), Some(0), "{}", stderr_of(&find));
    assert!(
        stdout_of(&find).contains("s17/login"),
        "logical search failed after restore: {}",
        stdout_of(&find)
    );
}

/// int8 re-review I3-R: a legacy archive with opaque entry names and no layout
/// metadata must refuse to restore with a recovery hint, not write a vault
/// whose filenames are mistaken for logical names.
#[test]
fn legacy_archive_without_layout_metadata_fails_closed() {
    let fixture = pre_int8_pseudonymized_fixture();
    let archive = fixture.root.join("legacy-pseudo");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = fixture.root.join("legacy-pseudo.tar.gz");
    assert!(
        !archive_members(&archive).contains(&".symvault-layout".to_owned()),
        "the fixture archive must lack the marker"
    );

    let restored = fixture.root.join("legacy-restored");
    let restore = fixture.run(&[
        "restore",
        archive.to_str().expect("utf8"),
        "--vault",
        restored.to_str().expect("utf8"),
    ]);
    assert_ne!(restore.status.code(), Some(0), "{}", stdout_of(&restore));
    let error = format!("{}{}", stdout_of(&restore), stderr_of(&restore));
    assert!(
        error.contains("pseudonymized") && error.contains("layout"),
        "the refusal must name the missing layout metadata: {error}"
    );
    assert!(
        !restored.join("entries").exists(),
        "the refusal must write no entries: {}",
        restored.display()
    );
}

/// int8 re-review I3-R: doctor and verify must flag the same physical shape
/// when neither config nor marker records the layout.
#[test]
fn unmarked_pseudonymized_store_is_flagged_by_doctor_and_verify() {
    let fixture = pre_int8_pseudonymized_fixture();
    fs::write(
        fixture.vault.join("config.yaml"),
        "vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
    )
    .expect("config without layout flag");

    let verify = fixture.run(&["verify"]);
    assert_ne!(verify.status.code(), Some(0), "{}", stdout_of(&verify));
    assert!(
        stderr_of(&verify).contains("pseudonymized layout"),
        "{}",
        stderr_of(&verify)
    );

    let doctor = fixture.run(&[
        "doctor",
        "--no-network",
        "--only",
        "vault.layout.metadata",
        "--json",
    ]);
    let report: serde_json::Value = serde_json::from_str(&stdout_of(&doctor)).expect("doctor json");
    assert_eq!(report["results"][0]["status"], "fail", "{report}");
}
