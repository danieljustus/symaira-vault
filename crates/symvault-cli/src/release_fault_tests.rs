//! In-process-only fault seam; command output is captured by a test child.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    cell::RefCell,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use symvault_core::gate::{
    ApprovalAvailability, ApprovalDecision, ApprovalMethod, GateApprover, PromptText,
};
use symvault_crypto::{Identity, SecretBytes, encrypt_identity_scrypt, generate_identity};
use symvault_store::{Entry, Store};

pub const ORIGINAL: &str = "S11d-Original-Payload-Canary-6de11";
pub const REPLACEMENT: &str = "S11d-Replaced-Payload-Canary-b84ad";
const PASSPHRASE: &str = "synthetic-fixture-passphrase-S11d";
const PATH: &str = "fixture/login";
const CHILD: &str = "SYMVAULT_S11D_UNIT_CHILD";

type Fault = Box<dyn FnOnce()>;
thread_local! {
    static BEFORE_READ: RefCell<Option<Fault>> = RefCell::new(None);
}

pub fn arm(fault: impl FnOnce() + 'static) {
    BEFORE_READ.with(|probe| assert!(probe.borrow_mut().replace(Box::new(fault)).is_none()));
}

pub fn before_read() {
    if let Some(fault) = BEFORE_READ.with(|probe| probe.borrow_mut().take()) {
        fault();
    }
}

pub struct Grant;
impl GateApprover for Grant {
    fn availability(&self) -> ApprovalAvailability {
        ApprovalAvailability::TouchId
    }
    fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
        ApprovalDecision::Granted(ApprovalMethod::TouchId)
    }
}

pub fn active() -> bool {
    std::env::var_os(CHILD).is_some()
}

fn write_entry(root: &Path, identity: &Identity, path: &str, value: &str) {
    let store = Store::open(
        symvault_store::data_safety::test_support_pre_marked(root),
        identity,
    )
    .unwrap();
    let mut entry = Entry {
        path: path.to_owned(),
        ..Default::default()
    };
    entry
        .data
        .insert("password".into(), serde_json::json!(value));
    entry.data.insert(
        "attachment".into(),
        serde_json::json!(STANDARD.encode(value)),
    );
    store.write_entry(path, &entry, identity).unwrap();
}

#[test]
fn s11d_release_probe_child() {
    let Some(sink) = std::env::var_os(CHILD) else {
        return;
    };
    assert_eq!(std::env::var("CI").as_deref(), Ok("1"));
    assert_eq!(
        std::env::var("SYMVAULT_TEST_KEYRING").as_deref(),
        Ok("memory")
    );
    let root = PathBuf::from(std::env::var_os("S11D_FIXTURE").unwrap());
    let vault = root.join("vault");
    fs::create_dir_all(vault.join("entries")).unwrap();
    let pseudonymized = std::env::var_os("S11D_PSEUDONYMIZED").is_some();
    fs::write(vault.join("config.yaml"), format!("vault:\n  format_version: 2\n  pseudonymize_paths: {pseudonymized}\nsecurity:\n  value_approval: required\n  allow_env_passphrase: true\n")).unwrap();
    let identity = generate_identity();
    let encrypted =
        encrypt_identity_scrypt(&identity, &SecretBytes::new(PASSPHRASE.as_bytes()), 10).unwrap();
    fs::write(vault.join("identity.age"), encrypted).unwrap();
    symvault_store::data_safety::mark_created(&vault).unwrap();
    write_entry(&vault, &identity, "fixture/first", "unrelated value");
    write_entry(&vault, &identity, PATH, ORIGINAL);
    let effect = root.join("effect");
    let effect_path = effect.to_str().unwrap();
    let run_script = format!("printf '%s' \"$PAYLOAD\" > '{}'", effect.display());
    let use_script = format!(
        "/bin/cat \"$SYMVAULT_FILE_ATTACHMENT\" > '{}'",
        effect.display()
    );
    let editor = root.join("editor");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(
            &editor,
            format!("#!/bin/sh\n/bin/cat \"$1\" > '{}'\n", effect.display()),
        )
        .unwrap();
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let args: Vec<&str> = match sink.to_str().unwrap() {
        "get" => vec!["get", "fixture/login.password", "--print"],
        "run" => vec![
            "run",
            "--env",
            "PAYLOAD=fixture/login.password",
            "--",
            "/bin/sh",
            "-c",
            &run_script,
        ],
        "export" => vec![
            "export",
            "--format",
            "json",
            "--yes",
            "--output",
            effect_path,
        ],
        "edit" => vec!["edit", PATH, "--editor", editor.to_str().unwrap()],
        "file-get" => vec![
            "file",
            "get",
            "fixture/login#attachment",
            "--out",
            effect_path,
        ],
        "file-use" => vec![
            "file",
            "use",
            "fixture/login#attachment",
            "--",
            "/bin/sh",
            "-c",
            &use_script,
        ],
        "template" => vec![
            "template",
            "generate",
            "--type",
            "env",
            "PAYLOAD=fixture/login.password",
        ],
        "find" => vec!["find", "Payload-Canary", "--scope", "values"],
        _ => panic!("unknown sink"),
    };
    let fault = std::env::var("S11D_FAULT").unwrap_or_default();
    let expect_refusal = !fault.is_empty();
    let write_vault = vault.clone();
    let reached = root.join("reached-read-boundary");
    let reached_path = reached.clone();
    let mut expected_decrypts = 2;
    let _probe = if fault == "unlink-at-open" {
        let target = vault
            .canonicalize()
            .unwrap()
            .join("entries/fixture/login.age");
        let reached = reached.clone();
        let removed = root.join("unlinked-at-open");
        Some(symvault_store::test_hooks::install_ciphertext_read_hook(
            move |_, path| {
                if reached.exists() && Path::new(path) == target {
                    fs::remove_file(&target).unwrap();
                    fs::write(&removed, b"candidate unlinked immediately before open").unwrap();
                }
            },
        ))
    } else {
        None
    };
    if fault == "replace" && pseudonymized {
        expected_decrypts = usize::from(
            symvault_crypto::pseudonymize_path(&identity, "fixture/first")
                < symvault_crypto::pseudonymize_path(&identity, PATH),
        );
    } else if fault == "add" {
        expected_decrypts = 0;
    }
    let read_counts = symvault_store::test_hooks::take_entry_read_counts;
    let _ = read_counts();
    arm(move || {
        if pseudonymized {
            assert_eq!(
                read_counts(),
                (0, 0),
                "bulk discovery decrypted before release"
            );
        }
        match fault.as_str() {
            "replace" => write_entry(&write_vault, &identity, PATH, REPLACEMENT),
            "add" => write_entry(&write_vault, &identity, "fixture/new", REPLACEMENT),
            _ => {}
        }
        fs::write(reached_path, b"after authorization").unwrap();
    });
    let mut argv: Vec<OsString> = vec!["symvault".into(), "--vault".into(), vault.into_os_string()];
    argv.extend(args.into_iter().map(OsString::from));
    let status = crate::run_cli_with_args(argv);
    assert!(reached.exists(), "the release boundary was not exercised");
    if pseudonymized {
        assert_eq!(
            read_counts(),
            (0, expected_decrypts),
            "only unchanged approved snapshots may decrypt"
        );
    }
    assert_eq!(
        status,
        if expect_refusal {
            std::process::ExitCode::from(1)
        } else {
            std::process::ExitCode::SUCCESS
        }
    );
}

#[cfg(unix)]
fn assert_sink(sink: &str) {
    for fault in ["replace", ""] {
        run_sink(sink, fault, false, false);
    }
}

const EXISTING_EXPORT: &[u8] = b"existing output must survive an entry read failure\n";

#[cfg(unix)]
fn run_sink(sink: &str, fault: &str, pseudonymized: bool, existing: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "release_fault_tests::s11d_release_probe_child",
            "--nocapture",
        ])
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env(CHILD, sink)
        .env("S11D_FIXTURE", dir.path())
        .env("S11D_FAULT", fault)
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env_remove("SYMVAULT_VAULT")
        .env_remove("SYMVAULT_PROFILE")
        .env_remove("S11D_PSEUDONYMIZED")
        .stdin(Stdio::null());
    if pseudonymized {
        command.env("S11D_PSEUDONYMIZED", "1");
    }
    let effect = dir.path().join("effect");
    if existing {
        fs::write(&effect, EXISTING_EXPORT).unwrap();
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        dir.path().join("reached-read-boundary").exists(),
        "{sink}: boundary not reached; {stderr}"
    );
    assert!(
        output.status.success(),
        "{sink} fault={fault}: child failed; {stderr}"
    );
    assert!(
        !stdout.contains(REPLACEMENT) && !stderr.contains(REPLACEMENT),
        "{sink}: plaintext leaked"
    );
    let audit = fs::read_to_string(dir.path().join("vault/audit-symvault.log")).unwrap_or_default();
    assert!(audit.contains(".granted"), "{sink}: no grant recorded");
    if fault == "unlink-at-open" {
        assert!(dir.path().join("unlinked-at-open").exists());
    }
    if !fault.is_empty() {
        assert!(!stdout.contains(ORIGINAL) && !stderr.contains(ORIGINAL));
        assert!(
            !stdout.contains("fixture/login"),
            "{sink}: command emitted a result"
        );
        assert!(
            stderr.contains("entry_changed"),
            "{sink}: wrong refusal; {stderr}"
        );
        if existing {
            assert_eq!(fs::read(&effect).unwrap(), EXISTING_EXPORT);
        } else {
            assert!(
                !effect.exists(),
                "{sink}: a file, editor, or child was touched"
            );
        }
        assert!(
            !audit.contains(".released"),
            "{sink}: audit says a release happened"
        );
    } else {
        assert!(
            audit.contains(".released"),
            "{sink}: no audited positive release"
        );
        match sink {
            "get" | "template" => {
                assert!(stdout.contains(ORIGINAL), "{sink}: no positive value")
            }
            "find" => assert!(stdout.contains(PATH), "no positive value match"),
            _ => assert!(
                fs::read_to_string(effect).unwrap().contains(ORIGINAL),
                "{sink}: no positive sink effect"
            ),
        }
    }
}

#[cfg(unix)]
#[test]
fn pseudonymized_bulk_release_checks_scope_and_decrypts_only_approved_snapshots() {
    for sink in ["export", "find"] {
        for fault in ["replace", "add", ""] {
            run_sink(sink, fault, true, false);
        }
    }
}

#[cfg(unix)]
#[test]
fn export_rejects_an_entry_unlinked_at_open_without_touching_output() {
    for existing in [true, false] {
        run_sink("export", "unlink-at-open", false, existing);
    }
}

#[cfg(unix)]
macro_rules! sink_cases {
    ($($test:ident: $sink:literal),* $(,)?) => {$(
        #[test]
        fn $test() { assert_sink($sink); }
    )*};
}

#[cfg(unix)]
sink_cases! {
    get_rejects_a_replacement: "get",
    run_rejects_a_replacement: "run",
    export_rejects_a_replacement: "export",
    edit_rejects_a_replacement: "edit",
    file_get_rejects_a_replacement: "file-get",
    file_use_rejects_a_replacement: "file-use",
    template_rejects_a_replacement: "template",
    find_rejects_a_replacement: "find",
}
