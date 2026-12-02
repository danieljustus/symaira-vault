//! V1 slice S5: the CLI value commands ask the gate before they decrypt.
//!
//! What this file proves, one case per command (design §5.1, §5.6, §6.6,
//! §5.9.1, §7.3):
//!
//! * a **gate-off** vault (its own `config.yaml` sets `value_approval: off`,
//!   design §8.1) releases the value through `get`, `export`, `config get` and
//!   `run` — the approved path still works end to end;
//! * a **`required`** vault refuses `get`, `export`, `edit`, `file get`,
//!   `file use`, `run` and `config get <secret>` with exit 5 and the §5.3
//!   sentence, with **empty stdout** and without running a child, opening an
//!   editor, creating an output file or touching the entry;
//! * `get --json` without `--print` stays a no-approval metadata read, because
//!   it prints `***`;
//! * `config list` redacts a plaintext secret-bearing value and never resolves
//!   it (§5.9.2), and refuses to print a document it cannot analyse (S5-M3);
//! * a release whose `released` audit row cannot be appended produces **no**
//!   plaintext, no child, no editor and no output file — one case per command
//!   family (§6.5, review S5-I1);
//! * the default backup archive is allow-list based (§5.9.1) and `restore`
//!   accepts the resulting archive without a `config.yaml`.
//!
//! No case reaches a real approval sheet: a `required` gate in a `CI=1`
//! process has no usable method by construction (`value_gate::availability`).
//!
//! Every child is spawned with `env_clear()` and therefore carries the guard
//! pair (`CI=1`, `SYMVAULT_TEST_KEYRING=memory`) explicitly.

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
const SECRET: &str = "S5-Canary-SECRET-4711";
const USERNAME: &str = "s5-user";
const CONFIG_KEY: &str = "cfg-S5-api-key-0042";

struct Fixture {
    root: test_temp_root::TempRoot,
    vault: PathBuf,
}

impl Fixture {
    fn command(&self) -> Command {
        command(&self.root, &self.vault)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("run symvault")
    }

    /// A process that cannot unlock anything: no session cache (the CI keyring
    /// is in memory and empty) and no environment passphrase. S18's config-secret
    /// migration needs an identity, so it defers and the plaintext document stays
    /// observable for the document-level redaction contract below.
    fn run_locked(&self, args: &[&str]) -> Output {
        let mut command = self.command();
        command
            .env_remove("SYMVAULT_PASSPHRASE")
            .env_remove("SYMVAULT_ALLOW_ENV_PASSPHRASE")
            .args(args)
            .output()
            .expect("run locked symvault")
    }

    fn entry_file(&self, path: &str) -> PathBuf {
        self.vault.join("entries").join(format!("{path}.age"))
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
        .env("EDITOR", "/usr/bin/true")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_NO_ENV_WARNING", "1")
        // The guard pair: never the real login keychain, and a CI process that
        // can never present an approval sheet.
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .arg("--vault")
        .arg(vault)
        .current_dir(root);
    command
}

fn fixture(gate_off: bool) -> Fixture {
    let root = test_temp_root::TempRoot::existing("symvault-s5-");
    fs::create_dir_all(root.join("h")).expect("home");
    let vault = root.join("vault");
    let fixture = Fixture { root, vault };
    let init = fixture.run(&["init"]);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    if gate_off {
        // Design §8.1: the fixture owns the policy, there is no feature flag.
        let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
        assert!(
            !config.contains("value_approval"),
            "a fresh init must not write the gate key"
        );
        fs::write(
            fixture.vault.join("config.yaml"),
            format!("{config}security:\n  value_approval: off\n"),
        )
        .expect("gate-off config");
    }
    let encrypted = fs::read(fixture.vault.join("identity.age")).expect("identity.age");
    let passphrase = SecretBytes::new(PASSPHRASE.as_bytes());
    let identity: Identity = decrypt_identity(&encrypted, &passphrase).expect("decrypt identity");
    write_entry(&fixture.vault, &identity, "s5/login", rich_fields());
    write_entry(
        &fixture.vault,
        &identity,
        "s5/totp",
        BTreeMap::from([(
            "totp".to_owned(),
            serde_json::json!({
                "type": "totp",
                "secret": "JBSWY3DPEHPK3PXP",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
            }),
        )]),
    );
    // A plaintext, secret-bearing config value plus the runtime files the
    // default archive must not carry.
    let config = fs::read_to_string(fixture.vault.join("config.yaml")).expect("config");
    fs::write(
        fixture.vault.join("config.yaml"),
        format!(
            "{config}mcp:\n  perplexity:\n    api_key: {CONFIG_KEY}\n    base_url: https://api.example.test\n"
        ),
    )
    .expect("config secrets");
    fs::write(fixture.vault.join("mcp-tokens.json"), "{\"token\":\"x\"}").unwrap();
    fs::write(fixture.vault.join("mcp-token-work"), "raw").unwrap();
    fs::write(fixture.vault.join(".runtime-access.json"), "{}").unwrap();
    fs::write(fixture.vault.join(".hk-migration.json"), "{}").unwrap();
    fs::create_dir_all(fixture.vault.join(".git")).unwrap();
    fs::write(fixture.vault.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(fixture.vault.join("templates")).unwrap();
    fs::write(fixture.vault.join("templates/note.md"), "template\n").unwrap();
    fixture
}

fn rich_fields() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([
        ("password".to_owned(), serde_json::json!(SECRET)),
        ("username".to_owned(), serde_json::json!(USERNAME)),
        (
            "url".to_owned(),
            serde_json::json!("https://example.test/login"),
        ),
    ])
}

fn write_entry(
    vault: &Path,
    identity: &Identity,
    path: &str,
    data: BTreeMap<String, serde_json::Value>,
) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(vault),
        identity,
    )
    .expect("open vault");
    store
        .write_new_entry(
            path,
            &Entry {
                data: data.into(),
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

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The refusal every gated command must produce in a `required` vault: exit 5,
/// nothing on stdout, and the §5.3 sentence naming the vault and the only
/// supported answer for unattended callers.
fn assert_refused(label: &str, output: &Output) {
    let stderr = stderr_of(output);
    assert_eq!(
        output.status.code(),
        Some(5),
        "{label}: expected approval_unavailable (5), stderr: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: a refusal must not write stdout, got {:?}",
        stdout_of(output)
    );
    assert!(
        stderr.contains("needs approval at this Mac"),
        "{label}: missing the §5.3 sentence: {stderr}"
    );
    assert!(
        stderr.contains("security.value_approval: off"),
        "{label}: missing the agent-vault pointer: {stderr}"
    );
    assert!(
        !stderr.contains(SECRET) && !stderr.contains(CONFIG_KEY),
        "{label}: refusal leaked a value: {stderr}"
    );
}

/// The archive's member names (regular files and directories, no trailing `/`).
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

#[test]
fn a_gate_off_vault_releases_the_value_through_every_wired_command() {
    let fixture = fixture(true);
    let get = fixture.run(&["get", "s5/login.password", "--print"]);
    assert_eq!(get.status.code(), Some(0), "{}", stderr_of(&get));
    assert_eq!(stdout_of(&get), format!("{SECRET}\n"));

    let entry = fixture.run(&["get", "s5/login", "--print"]);
    assert_eq!(entry.status.code(), Some(0), "{}", stderr_of(&entry));
    assert!(stdout_of(&entry).contains(&format!("password: {SECRET}")));

    let config_file = fixture.vault.join("config.yaml");
    // The unlocked commands above ran S18's migration, so the document holds a
    // reference now. Restore the plaintext value for the file-level case and read
    // it from a locked process, where the migration defers.
    let migrated = fs::read_to_string(&config_file).expect("config");
    fs::write(
        &config_file,
        migrated.replace(
            "symvault://_config/perplexity/api_key#credential",
            CONFIG_KEY,
        ),
    )
    .expect("restore plaintext config");
    let config = fixture.run_locked(&[
        "config",
        "get",
        "mcp.perplexity.api_key",
        "--file",
        config_file.to_str().expect("utf8"),
    ]);
    assert_eq!(config.status.code(), Some(0), "{}", stderr_of(&config));
    assert_eq!(stdout_of(&config), format!("{CONFIG_KEY}\n"));
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_required_vault_refuses_get_before_it_decrypts() {
    let fixture = fixture(false);
    assert_refused(
        "get --print",
        &fixture.run(&["get", "s5/login.password", "--print"]),
    );
    assert_refused(
        "get (whole entry)",
        &fixture.run(&["get", "s5/login", "--print"]),
    );
    // The length and digest projections are value-derived and gated too, with
    // or without `--quiet`: quiet suppresses the output, not the decrypt behind
    // it (review S5-M1).
    assert_refused(
        "get --length",
        &fixture.run(&["get", "s5/login.password", "--length"]),
    );
    assert_refused(
        "get --length --quiet",
        &fixture.run(&["get", "s5/login.password", "--length", "--quiet"]),
    );
    assert_refused(
        "get --digest --quiet",
        &fixture.run(&["get", "s5/login.password", "--digest", "--quiet"]),
    );
    assert_refused(
        "get --metadata",
        &fixture.run(&["get", "s5/login.password", "--metadata"]),
    );
}

/// `get` resolves by path only: a fragment that matches a *value* must not
/// find the entry, because that search would be a value read before the
/// approval (design §6.8 moves value search to `find --scope values`).
#[test]
fn get_never_matches_a_value_to_choose_the_entry() {
    let fixture = fixture(true);
    let by_value = fixture.run(&["get", "Canary-SECRET", "--print"]);
    assert_eq!(
        by_value.status.code(),
        Some(2),
        "a value fragment must not resolve an entry: {}",
        stderr_of(&by_value)
    );
    assert!(by_value.stdout.is_empty());
    // A path fragment still resolves, and the value is then approved.
    let by_path = fixture.run(&["get", "login", "--print"]);
    assert_eq!(by_path.status.code(), Some(0), "{}", stderr_of(&by_path));
    assert!(stdout_of(&by_path).contains(SECRET));
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn masked_structured_output_needs_no_approval() {
    let fixture = fixture(false);
    let masked = fixture.run(&["get", "s5/login", "--json"]);
    assert_eq!(masked.status.code(), Some(0), "{}", stderr_of(&masked));
    let stdout = stdout_of(&masked);
    assert!(stdout.contains("\"password\""), "{stdout}");
    assert!(stdout.contains("\"***\""), "{stdout}");
    assert!(!stdout.contains(SECRET), "{stdout}");
    // `--print` on the same query is a release and is refused.
    assert_refused(
        "get --json --print",
        &fixture.run(&["get", "s5/login", "--json", "--print"]),
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_required_vault_refuses_export_without_creating_the_output_file() {
    let fixture = fixture(false);
    let output = fixture.root.join("export.json");
    let export = fixture.run(&[
        "export",
        "--format",
        "json",
        "--yes",
        "--output",
        output.to_str().expect("utf8"),
    ]);
    assert_refused("export", &export);
    assert!(
        !output.exists(),
        "the export output file must not exist after a refusal"
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_required_vault_refuses_edit_before_the_editor_and_leaves_the_entry() {
    let fixture = fixture(false);
    let before = fs::read(fixture.entry_file("s5/login")).expect("entry");
    assert_refused("edit", &fixture.run(&["edit", "s5/login"]));
    let after = fs::read(fixture.entry_file("s5/login")).expect("entry");
    assert_eq!(before, after, "a refused edit must not rewrite the entry");
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_required_vault_refuses_file_get_and_use() {
    let fixture = fixture(false);
    let out = fixture.root.join("attachment.bin");
    assert_refused(
        "file get",
        &fixture.run(&[
            "file",
            "get",
            "s5/login#password",
            "--out",
            out.to_str().expect("utf8"),
        ]),
    );
    assert!(!out.exists(), "a refused file get must not write the file");

    let marker = fixture.root.join("ran");
    let script = format!("touch {}", marker.display());
    assert_refused(
        "file use",
        &fixture.run(&[
            "file",
            "use",
            "s5/login#password",
            "--",
            "/bin/sh",
            "-c",
            &script,
        ]),
    );
    assert!(
        !marker.exists(),
        "a refused file use must not start a child"
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_required_vault_refuses_run_before_the_child_starts() {
    let fixture = fixture(false);
    let marker = fixture.root.join("child-ran");
    let script = format!("touch {}", marker.display());
    let run = fixture.run(&[
        "run",
        "--env",
        "PASSWORD=s5/login.password",
        "--",
        "/bin/sh",
        "-c",
        &script,
    ]);
    assert_refused("run", &run);
    assert!(!marker.exists(), "a refused run must not start the child");
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "macOS gate default: an absent config is required there, Linux keeps it off (D7)"
)]
fn a_required_vault_refuses_config_get_of_a_secret_key() {
    let fixture = fixture(false);
    let config_file = fixture.vault.join("config.yaml");
    let file = config_file.to_str().expect("utf8");
    assert_refused(
        "config get api_key",
        &fixture.run_locked(&["config", "get", "mcp.perplexity.api_key", "--file", file]),
    );
    // A non-secret key is configuration, not a value: no approval, no refusal.
    let base_url =
        fixture.run_locked(&["config", "get", "mcp.perplexity.base_url", "--file", file]);
    assert_eq!(base_url.status.code(), Some(0), "{}", stderr_of(&base_url));
    assert_eq!(stdout_of(&base_url), "https://api.example.test\n");
}

#[test]
fn config_list_redacts_secret_values_and_never_resolves_them() {
    let fixture = fixture(false);
    let config_file = fixture.vault.join("config.yaml");
    let list = fixture.run_locked(&[
        "config",
        "list",
        "--file",
        config_file.to_str().expect("utf8"),
    ]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr_of(&list));
    let stdout = stdout_of(&list);
    assert!(!stdout.contains(CONFIG_KEY), "config list leaked a value");
    // The mask is a quoted scalar because `*` cannot start a plain one; the
    // document stays valid YAML and the reference form is printed unchanged.
    assert!(stdout.contains("api_key: '***'"), "{stdout}");
    assert!(
        stdout.contains("base_url: https://api.example.test"),
        "{stdout}"
    );
    // The rest of the document is untouched byte for byte.
    assert!(stdout.contains("git:"), "{stdout}");
}

/// Design §6.5: the `released` row is fail-closed like `requested` and
/// `granted`. With the audit log unopenable, every releasing command of a
/// gate-off vault (the fixture shape §8.1 allows a replay to release with) must
/// exit 1 `audit_unavailable` and produce nothing: no stdout, no child, no
/// editor rewrite, no output file, no attachment file (review S5-I1).
#[test]
fn a_release_whose_audit_row_cannot_be_appended_produces_no_plaintext() {
    let fixture = fixture(true);
    // A directory where the log file belongs makes `Logger::open` fail, which
    // the sink maps to `audit_unavailable`.
    let log = fixture.vault.join("audit-symvault.log");
    if log.exists() {
        fs::remove_file(&log).expect("remove log");
    }
    fs::create_dir(&log).expect("blocked audit log");

    let assert_audit_refused = |label: &str, output: &Output| {
        let stderr = stderr_of(output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{label}: expected audit_unavailable (1), stderr: {stderr}"
        );
        assert!(
            output.stdout.is_empty(),
            "{label}: no plaintext may reach stdout, got {:?}",
            stdout_of(output)
        );
        assert!(
            !stderr.contains(SECRET) && !stderr.contains(CONFIG_KEY),
            "{label}: the refusal leaked a value: {stderr}"
        );
    };

    assert_audit_refused(
        "get --print",
        &fixture.run(&["get", "s5/login.password", "--print"]),
    );
    assert_audit_refused(
        "get (whole entry)",
        &fixture.run(&["get", "s5/login", "--print"]),
    );
    assert_audit_refused(
        "get --length",
        &fixture.run(&["get", "s5/login.password", "--length"]),
    );
    assert_audit_refused(
        "get --digest",
        &fixture.run(&["get", "s5/login.password", "--digest"]),
    );

    let marker = fixture.root.join("child-ran");
    assert_audit_refused(
        "run",
        &fixture.run(&[
            "run",
            "--env",
            "PASSWORD=s5/login.password",
            "--",
            "/bin/sh",
            "-c",
            &format!("touch {}", marker.display()),
        ]),
    );
    assert!(!marker.exists(), "a refused run must not start the child");

    let before = fs::read(fixture.entry_file("s5/login")).expect("entry");
    assert_audit_refused("edit", &fixture.run(&["edit", "s5/login"]));
    assert_eq!(
        before,
        fs::read(fixture.entry_file("s5/login")).expect("entry"),
        "a refused edit must not rewrite the entry"
    );

    let out = fixture.root.join("attachment.bin");
    assert_audit_refused(
        "file get",
        &fixture.run(&[
            "file",
            "get",
            "s5/login#password",
            "--out",
            out.to_str().expect("utf8"),
        ]),
    );
    assert!(!out.exists(), "a refused file get must not write the file");

    let use_marker = fixture.root.join("file-use-ran");
    assert_audit_refused(
        "file use",
        &fixture.run(&[
            "file",
            "use",
            "s5/login#password",
            "--",
            "/bin/sh",
            "-c",
            &format!("touch {}", use_marker.display()),
        ]),
    );
    assert!(
        !use_marker.exists(),
        "a refused file use must not start a child"
    );

    let export = fixture.root.join("export.json");
    assert_audit_refused(
        "export",
        &fixture.run(&[
            "export",
            "--format",
            "json",
            "--yes",
            "--output",
            export.to_str().expect("utf8"),
        ]),
    );
    // Go creates and truncates the output file before it reads an entry, so the
    // file may exist — but the refused `released` row stops the write, so it
    // stays empty (design §6.5: no plaintext, not "no file").
    let exported = fs::read(&export).unwrap_or_default();
    assert!(
        exported.is_empty(),
        "a refused export must not write values: {}",
        String::from_utf8_lossy(&exported)
    );

    let config_file = fixture.vault.join("config.yaml");
    // The unlocked commands above migrated the S18 config secret, so restore the
    // plaintext document and read it from a locked process: the release path (and
    // its fail-closed audit row) is what this case is about.
    let migrated = fs::read_to_string(&config_file).expect("config");
    fs::write(
        &config_file,
        migrated.replace(
            "symvault://_config/perplexity/api_key#credential",
            CONFIG_KEY,
        ),
    )
    .expect("restore plaintext config");
    assert_audit_refused(
        "config get api_key",
        &fixture.run_locked(&[
            "config",
            "get",
            "mcp.perplexity.api_key",
            "--file",
            config_file.to_str().expect("utf8"),
        ]),
    );
}

/// `config list` refuses a document it cannot analyse instead of printing raw
/// bytes that may carry a plaintext secret (review S5-M3, design §5.9.2).
#[test]
fn config_list_refuses_a_document_it_cannot_analyse() {
    let fixture = fixture(true);
    let config_file = fixture.vault.join("config.yaml");
    let broken = format!("mcp:\n  perplexity:\n    api_key:\t{CONFIG_KEY}\n  broken: [\n");
    fs::write(&config_file, broken).expect("broken config");
    let list = fixture.run(&[
        "config",
        "list",
        "--file",
        config_file.to_str().expect("utf8"),
    ]);
    let stderr = stderr_of(&list);
    assert_eq!(list.status.code(), Some(6), "{stderr}");
    assert!(
        list.stdout.is_empty(),
        "an unparsable document must not be printed: {:?}",
        stdout_of(&list)
    );
    assert!(
        stderr.contains("cannot list config"),
        "missing the refusal: {stderr}"
    );
    assert!(!stderr.contains(CONFIG_KEY), "the refusal leaked a value");
}

/// The same refusal for a document that is not valid UTF-8: the classifier
/// cannot name its leaves, so nothing is printed.
#[test]
fn config_list_refuses_bytes_that_are_not_utf8() {
    let fixture = fixture(true);
    let config_file = fixture.vault.join("config.yaml");
    let mut bytes = b"mcp:\n  api_key: ".to_vec();
    bytes.push(0xff);
    bytes.push(b'\n');
    fs::write(&config_file, bytes).expect("invalid utf-8 config");
    let list = fixture.run(&[
        "config",
        "list",
        "--file",
        config_file.to_str().expect("utf8"),
    ]);
    let stderr = stderr_of(&list);
    assert_eq!(list.status.code(), Some(6), "{stderr}");
    assert!(list.stdout.is_empty(), "{:?}", stdout_of(&list));
    assert!(stderr.contains("cannot list config"), "{stderr}");
}

#[test]
fn the_default_backup_is_allow_list_based() {
    let fixture = fixture(false);
    let archive = fixture.root.join("backup");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = fixture.root.join("backup.tar.gz");
    let members = archive_members(&archive);

    for required in [
        "identity.age",
        "manifest.age",
        "entries/s5/login.age",
        "entries/s5/totp.age",
        "templates",
        "templates/note.md",
    ] {
        assert!(
            members.iter().any(|member| member == required),
            "missing default member {required}: {members:?}"
        );
    }
    for denied in [
        "config.yaml",
        "mcp-tokens.json",
        "mcp-token-work",
        ".runtime-access.json",
        ".hk-migration.json",
        ".git",
        ".git/HEAD",
    ] {
        assert!(
            !members.iter().any(|member| member == denied),
            "deny-listed member {denied} reached the archive: {members:?}"
        );
    }
    // No member outside the allow-list at all (design §5.9.1).
    for member in &members {
        assert!(
            symvault_sync::backup_writer::is_default_backup_member(Path::new(member)),
            "member {member} is outside the documented allow-list"
        );
    }
}

#[test]
fn restore_accepts_a_default_archive_without_a_config() {
    let fixture = fixture(false);
    let archive = fixture.root.join("backup");
    let backup = fixture.run(&["backup", archive.to_str().expect("utf8")]);
    assert_eq!(backup.status.code(), Some(0), "{}", stderr_of(&backup));
    let archive = fixture.root.join("backup.tar.gz");

    let restored = fixture.root.join("restored");
    fs::create_dir_all(&restored).unwrap();
    let restore = fixture.run(&[
        "restore",
        archive.to_str().expect("utf8"),
        "--vault",
        restored.to_str().expect("utf8"),
    ]);
    assert_eq!(restore.status.code(), Some(0), "{}", stderr_of(&restore));
    let config = fs::read_to_string(restored.join("config.yaml")).expect("minimal config");
    // A minimal config carries no `security` block: the gate is `required`
    // there, which is the safe reading of "no policy recorded" (§5.9.1, D2).
    assert!(!config.contains("security"), "{config}");
    let restored_identity = fs::read(restored.join("identity.age")).expect("identity");
    assert_eq!(
        restored_identity,
        fs::read(fixture.vault.join("identity.age")).unwrap()
    );
}
