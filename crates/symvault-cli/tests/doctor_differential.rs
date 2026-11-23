#![deny(unsafe_code)]

#[path = "common/go_oracle.rs"]
mod go_oracle;
#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::{
    env, fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
};

fn temporary_root(name: &str) -> test_temp_root::TempRoot {
    test_temp_root::TempRoot::existing(&format!("symvault-doctor-diff-{name}-"))
}

struct TempFixture(Vec<PathBuf>);

impl TempFixture {
    fn new<I, P>(paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        Self(
            paths
                .into_iter()
                .map(|path| path.as_ref().to_path_buf())
                .collect(),
        )
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// Search path of the Rust side: the doctor tooling checks probe `osascript`,
/// `pbcopy`, ... on PATH, so the Rust run must not depend on the host PATH.
const HERMETIC_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

fn run(binary: &Path, args: &[&str], root: &Path, home: &Path) -> Output {
    let mut command = Command::new(binary);
    // Applied to the Rust side only: the Go request (and its recorded key)
    // stays as captured. `tooling.precommit` reads the working directory, so
    // Rust runs in the scratch home instead of the repository checkout.
    if !go_oracle::is_oracle_binary(binary) {
        command.env("PATH", HERMETIC_PATH).current_dir(home);
    }
    go_oracle::output(
        command
            .args(args)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("SYMVAULT_VAULT", root)
            .env("SYMVAULT_PASSPHRASE", "correct horse battery staple")
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .env("CI", "1")
            .env("NO_COLOR", "1"),
    )
    .expect("run CLI")
}

/// The Rust exit status implied by the recorded Go one plus the S4 rule of
/// addendum r9.1 (A9): any `FAIL` row exits 1 without `--strict`, and warnings
/// alone stay 0. A non-zero Go status (a `--strict` run) is compared directly.
fn expect_rust_exit(go_exit: Option<i32>, rust_stdout: &[u8]) -> Option<i32> {
    if go_exit != Some(0) {
        return go_exit;
    }
    let json = first_json(rust_stdout, "Rust doctor (exit projection)");
    let failed = json["results"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row["status"] == "fail"));
    Some(if failed { 1 } else { 0 })
}

fn first_json(stdout: &[u8], command: &str) -> serde_json::Value {
    serde_json::Deserializer::from_slice(stdout)
        .into_iter::<serde_json::Value>()
        .next()
        .unwrap_or_else(|| {
            panic!(
                "{command} did not write a JSON value: {:?}",
                String::from_utf8_lossy(stdout)
            )
        })
        .unwrap_or_else(|error| {
            panic!(
                "{command} JSON error: {error}; stdout={:?}",
                String::from_utf8_lossy(stdout)
            )
        })
}

/// Returns the oracle session (replay or capture), the Go binary path the
/// session answers for, and the freshly built Rust binary.
///
/// Go answers come from `testdata/port/cli-transcripts/doctor_differential.json`
/// (see `common/go_oracle.rs`); a missing recording is a failure.
fn oracle_binaries(test: &str) -> (go_oracle::GoOracle, PathBuf, PathBuf) {
    let oracle = go_oracle::GoOracle::begin(
        "doctor_differential",
        test,
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    // The scrypt benchmark's verdict depends on machine load.
    oracle.stable_under(|bytes| {
        if String::from_utf8_lossy(bytes).contains("crypto.scrypt.benchmark") {
            b"<benchmark>".to_vec()
        } else {
            bytes.to_vec()
        }
    });
    let go = oracle.binary();
    let rust = PathBuf::from(env::var_os("CARGO_BIN_EXE_symvault").expect("Rust binary"));
    assert!(rust.is_file(), "Rust binary does not exist at {rust:?}");
    (oracle, go, rust)
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_missing_vault_text_and_strict() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_missing_vault_text_and_strict");
    let home = temporary_root("home");
    let vault = home.join("nonexistent_vault");
    let _fix = TempFixture::new(vec![home.clone()]);

    // Non-strict: exit code 0 on both
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "vault.initialized",
        "--no-network",
    ];
    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    // Text mode writes no JSON, so the S4 exit rule (addendum r9.1 A9) is read
    // from the rendered `FAIL` marker: the selected check failed, so Rust exits 1
    // where the oracle exits 0.
    let rendered = String::from_utf8_lossy(&out_rust.stderr);
    if rendered.contains('\u{2717}') {
        assert_eq!(out_rust.status.code(), Some(1), "{rendered}");
    } else {
        assert_eq!(out_rust.status.code(), out_go.status.code(), "{rendered}");
    }

    // Text output must be in stderr for both Go and Rust
    let err_go = String::from_utf8_lossy(&out_go.stderr);
    let err_rust = String::from_utf8_lossy(&out_rust.stderr);
    assert!(err_go.contains("Vault initialized"));
    assert!(err_rust.contains("Vault initialized"));
    assert!(err_go.contains("Score: 0/1 OK · 1 failed"));
    assert!(err_rust.contains("Score: 0/1 OK · 1 failed"));

    // Strict: exit code 8 on both
    let strict_args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "vault.initialized",
        "--no-network",
        "--strict",
    ];
    let strict_go = run(&go, &strict_args, &vault, &home);
    let strict_rust = run(&rust, &strict_args, &vault, &home);

    assert_eq!(strict_go.status.code(), Some(8));
    assert_eq!(strict_rust.status.code(), Some(8));
}

/// CLI-005: `doctor --strict` exits 7 when the selected checks only warn (and 0
/// without `--strict`). Hermetic: no oracle, an empty vault directory without a
/// `.gitignore`, one local file check, no network.
#[test]
fn doctor_strict_exits_7_when_a_check_warns() {
    let home = temporary_root("strict-warn-home");
    let vault = temporary_root("strict-warn-vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);
    let rust = PathBuf::from(env::var_os("CARGO_BIN_EXE_symvault").expect("Rust binary"));

    let run_doctor = |strict: bool| {
        let mut command = Command::new(&rust);
        command
            .env_clear()
            .env("PATH", HERMETIC_PATH)
            .env("HOME", &home)
            .env("NO_COLOR", "1")
            .env("CI", "1")
            .arg("--vault")
            .arg(&vault)
            .args(["doctor", "--only", "git.gitignore.protects", "--no-network"])
            .current_dir(&home);
        if strict {
            command.arg("--strict");
        }
        command.output().expect("run symvault doctor")
    };

    let lenient = run_doctor(false);
    assert_eq!(lenient.status.code(), Some(0), "{lenient:?}");
    let strict = run_doctor(true);
    let stderr = String::from_utf8_lossy(&strict.stderr);
    assert_eq!(strict.status.code(), Some(7), "{stderr}");
    assert!(stderr.contains("Error: 1 warning(s)"), "{stderr}");
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_missing_vault_json() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_missing_vault_json");
    let home = temporary_root("home");
    let vault = home.join("nonexistent_vault");
    let _fix = TempFixture::new(vec![home.clone()]);

    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "vault.initialized",
        "--json",
        "--no-network",
    ];
    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_go = first_json(&out_go.stdout, "Go doctor --json");
    let json_rust = first_json(&out_rust.stdout, "Rust doctor --json");

    assert_eq!(json_go["schema_version"], "1.0");
    assert_eq!(json_rust["schema_version"], "1.0");
    assert_eq!(json_go["score"]["fail"], 1);
    assert_eq!(json_rust["score"]["fail"], 1);
    assert_eq!(json_go["score"]["ok"], 0);
    assert_eq!(json_rust["score"]["ok"], 0);

    let res_go = &json_go["results"][0];
    let res_rust = &json_rust["results"][0];
    assert_eq!(res_go["id"], res_rust["id"]);
    assert_eq!(res_go["name"], res_rust["name"]);
    assert_eq!(res_go["status"], res_rust["status"]);
    assert_eq!(res_go["fixable"], res_rust["fixable"]);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_filter_config_matches_nothing() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_filter_config_matches_nothing");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    // Parent measured fact: --only 'config.*' matches nothing -> Score: 0/0 OK, Exit 0
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "config.*",
        "--no-network",
    ];
    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));

    let err_go = String::from_utf8_lossy(&out_go.stderr);
    let err_rust = String::from_utf8_lossy(&out_rust.stderr);
    assert!(err_go.contains("Score: 0/0 OK"));
    assert!(err_rust.contains("Score: 0/0 OK"));

    // JSON mode: empty results
    let json_args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "config.*",
        "--json",
        "--no-network",
    ];
    let out_json_go = run(&go, &json_args, &vault, &home);
    let out_json_rust = run(&rust, &json_args, &vault, &home);

    assert_eq!(out_json_go.status.code(), Some(0));
    assert_eq!(out_json_rust.status.code(), Some(0));

    let json_go = first_json(&out_json_go.stdout, "Go doctor empty");
    let json_rust = first_json(&out_json_rust.stdout, "Rust doctor empty");
    assert_eq!(json_go["score"]["total"], 0);
    assert_eq!(json_rust["score"]["total"], 0);
    assert_eq!(json_go["results"], serde_json::json!([]));
    assert_eq!(json_rust["results"], serde_json::json!([]));
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_output_json_rejected() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_output_json_rejected");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    // Parent measured fact: --output json is not supported: Exit 9
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--output",
        "json",
    ];
    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(9));
    assert_eq!(out_rust.status.code(), Some(9));

    let err_go = String::from_utf8_lossy(&out_go.stderr);
    let err_rust = String::from_utf8_lossy(&out_rust.stderr);
    assert!(err_go.contains("output format \"json\" is not supported by 'symvault doctor'"));
    assert!(err_rust.contains("output format \"json\" is not supported by 'symvault doctor'"));
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_initialized_vault_parity() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_initialized_vault_parity");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    // Initialize vault with Go CLI
    let init_out = run(
        &go,
        &[
            "--vault",
            vault.to_str().unwrap(),
            "init",
            "--auth",
            "passphrase",
        ],
        &vault,
        &home,
    );
    assert!(
        init_out.status.success(),
        "init failed: {:?}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let only_filter = "vault.initialized,vault.config.*,vault.identity.encrypted,vault.permissions,git.*,vault.size,vault.stale_temp_files,vault.conflict_files,auth.passphrase.rotation";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        only_filter,
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_go = first_json(&out_go.stdout, "Go initialized doctor");
    let json_rust = first_json(&out_rust.stdout, "Rust initialized doctor");

    assert_eq!(json_go["schema_version"], json_rust["schema_version"]);
    assert_eq!(json_go["score"]["ok"], json_rust["score"]["ok"]);
    assert_eq!(json_go["score"]["warn"], json_rust["score"]["warn"]);
    assert_eq!(json_go["score"]["fail"], json_rust["score"]["fail"]);
    assert_eq!(json_go["score"]["total"], json_rust["score"]["total"]);

    let items_go = json_go["results"].as_array().unwrap();
    let items_rust = json_rust["results"].as_array().unwrap();
    assert_eq!(items_go.len(), items_rust.len());

    for (g, r) in items_go.iter().zip(items_rust.iter()) {
        assert_eq!(g["id"], r["id"], "ID mismatch");
        assert_eq!(g["name"], r["name"], "Name mismatch for {}", g["id"]);
        assert_eq!(g["status"], r["status"], "Status mismatch for {}", g["id"]);
        assert_eq!(
            g["fixable"], r["fixable"],
            "Fixable mismatch for {}",
            g["id"]
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_corrupted_identity_age() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_corrupted_identity_age");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    fs::write(
        vault.join("identity.age"),
        b"this is not an age encrypted file\n",
    )
    .unwrap();

    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "vault.identity.encrypted",
        "--json",
        "--no-network",
    ];
    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_go = first_json(&out_go.stdout, "Go corrupt identity");
    let json_rust = first_json(&out_rust.stdout, "Rust corrupt identity");

    assert_eq!(json_go["results"][0]["status"], "fail");
    assert_eq!(json_rust["results"][0]["status"], "fail");
    assert_eq!(
        json_go["results"][0]["message"],
        json_rust["results"][0]["message"]
    );
    assert_eq!(
        json_go["results"][0]["hint"],
        json_rust["results"][0]["hint"]
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_exclude_filter() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_exclude_filter");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    // Initialize vault
    let _ = run(
        &go,
        &[
            "--vault",
            vault.to_str().unwrap(),
            "init",
            "--auth",
            "passphrase",
        ],
        &vault,
        &home,
    );

    // Exclude vault.* and git.*
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--exclude",
        "vault.*,git.*",
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_go = first_json(&out_go.stdout, "Go exclude");
    let json_rust = first_json(&out_rust.stdout, "Rust exclude");

    // All results in Rust must not start with vault. or git.
    for r in json_rust["results"].as_array().unwrap() {
        let id = r["id"].as_str().unwrap();
        assert!(!id.starts_with("vault.") && !id.starts_with("git."));
    }

    // Passphrase rotation should be present in both
    let has_rotation_go = json_go["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "auth.passphrase.rotation");
    let has_rotation_rust = json_rust["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "auth.passphrase.rotation");
    assert!(has_rotation_go);
    assert!(has_rotation_rust);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_fix_dry_run_and_apply() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_fix_dry_run_and_apply");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    // Dry-run: does not create git repo
    let dry_args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "git.repo",
        "--fix",
        "--fix-dry-run",
        "--no-network",
    ];
    let out_go = run(&go, &dry_args, &vault, &home);
    let out_rust = run(&rust, &dry_args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));

    let stderr_go = String::from_utf8_lossy(&out_go.stderr);
    let stderr_rust = String::from_utf8_lossy(&out_rust.stderr);
    assert!(stderr_go.contains("Would fix git.repo: no git repository in vault directory"));
    assert!(stderr_rust.contains("Would fix git.repo: no git repository in vault directory"));

    assert!(!vault.join(".git").exists());

    // Apply fix: creates git repo
    let fix_args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "git.repo",
        "--fix",
        "--no-network",
    ];
    let out_fix_rust = run(&rust, &fix_args, &vault, &home);
    assert_eq!(out_fix_rust.status.code(), Some(0));
    assert!(vault.join(".git").exists());
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_new_checks_initialized_vault_parity() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_new_checks_initialized_vault_parity");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    let init_out = run(
        &go,
        &[
            "--vault",
            vault.to_str().unwrap(),
            "init",
            "--auth",
            "passphrase",
        ],
        &vault,
        &home,
    );
    assert!(init_out.status.success());

    let only_filter = "recipients.*,audit.log,crypto.kdf.modern,mcp.approval.tls,password.*";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        only_filter,
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));

    let json_go = first_json(&out_go.stdout, "Go new checks initialized");
    let json_rust = first_json(&out_rust.stdout, "Rust new checks initialized");

    assert_eq!(json_go["schema_version"], json_rust["schema_version"]);
    assert_eq!(json_go["score"]["ok"], json_rust["score"]["ok"]);
    assert_eq!(json_go["score"]["warn"], json_rust["score"]["warn"]);
    assert_eq!(json_go["score"]["fail"], json_rust["score"]["fail"]);
    assert_eq!(json_go["score"]["total"], json_rust["score"]["total"]);

    let items_go = json_go["results"].as_array().unwrap();
    let items_rust = json_rust["results"].as_array().unwrap();
    assert_eq!(items_go.len(), items_rust.len());

    for (g, r) in items_go.iter().zip(items_rust.iter()) {
        assert_eq!(g["id"], r["id"], "ID mismatch");
        assert_eq!(g["name"], r["name"], "Name mismatch for {}", g["id"]);
        assert_eq!(g["status"], r["status"], "Status mismatch for {}", g["id"]);
        assert_eq!(
            g["fixable"], r["fixable"],
            "Fixable mismatch for {}",
            g["id"]
        );
        assert_eq!(g["hint"], r["hint"], "Hint mismatch for {}", g["id"]);
        assert_eq!(
            g["message"], r["message"],
            "Message mismatch for {}",
            g["id"]
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_new_checks_missing_vault() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_new_checks_missing_vault");
    let home = temporary_root("home");
    let vault = home.join("nonexistent_vault");
    let _fix = TempFixture::new(vec![home.clone()]);

    let only_filter = "recipients.*,audit.log,crypto.kdf.modern,mcp.approval.tls,password.*";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        only_filter,
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));

    let json_go = first_json(&out_go.stdout, "Go missing vault new checks");
    let json_rust = first_json(&out_rust.stdout, "Rust missing vault new checks");

    let items_go = json_go["results"].as_array().unwrap();
    let items_rust = json_rust["results"].as_array().unwrap();
    assert_eq!(items_go.len(), items_rust.len());

    for (g, r) in items_go.iter().zip(items_rust.iter()) {
        assert_eq!(g["id"], r["id"], "ID mismatch");
        assert_eq!(g["name"], r["name"], "Name mismatch for {}", g["id"]);
        assert_eq!(g["status"], r["status"], "Status mismatch for {}", g["id"]);
        assert_eq!(
            g["fixable"], r["fixable"],
            "Fixable mismatch for {}",
            g["id"]
        );
        assert_eq!(g["hint"], r["hint"], "Hint mismatch for {}", g["id"]);
        assert_eq!(
            g["message"], r["message"],
            "Message mismatch for {}",
            g["id"]
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_new_checks_corrupt_config() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_new_checks_corrupt_config");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    fs::write(vault.join("config.yaml"), b"invalid: yaml: [\n").unwrap();

    // These two checks do not quote the parser error. The five checks that do
    // are byte-compared in `config_yaml_syntax.rs`.
    let only_filter = "password.*";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        only_filter,
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_go = first_json(&out_go.stdout, "Go corrupt config new checks");
    let json_rust = first_json(&out_rust.stdout, "Rust corrupt config new checks");

    let items_go = json_go["results"].as_array().unwrap();
    let items_rust = json_rust["results"].as_array().unwrap();
    assert_eq!(items_go.len(), items_rust.len());

    for (g, r) in items_go.iter().zip(items_rust.iter()) {
        assert_eq!(g["id"], r["id"], "ID mismatch");
        assert_eq!(g["name"], r["name"], "Name mismatch for {}", g["id"]);
        assert_eq!(g["status"], r["status"], "Status mismatch for {}", g["id"]);
        assert_eq!(
            g["fixable"], r["fixable"],
            "Fixable mismatch for {}",
            g["id"]
        );
        assert_eq!(g["hint"], r["hint"], "Hint mismatch for {}", g["id"]);
        if g["id"] == "password.strength" || g["id"] == "password.reuse" {
            assert_eq!(g["message"], r["message"]);
        }
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_multi_document_config_errors_match_go() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_multi_document_config_errors_match_go");
    let home = temporary_root("multi-document-config-home");
    let vault = temporary_root("multi-document-config-vault");
    let _fixture = TempFixture::new(vec![home.clone(), vault.clone()]);
    let config = b"vaultDir: first\n---\nvaultDir: second\n";
    fs::write(vault.join("config.yaml"), config).unwrap();

    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "vault.config.parses,vault.config.validates,auth.passphrase.rotation,mcp.dynamic.engines,mcp.agents",
        "--json",
        "--no-network",
    ];
    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );
    let json_go = first_json(&out_go.stdout, "Go multi-document config doctor");
    let json_rust = first_json(&out_rust.stdout, "Rust multi-document config doctor");
    let go_results = json_go["results"].as_array().unwrap();
    let rust_results = json_rust["results"].as_array().unwrap();

    for id in [
        "vault.config.parses",
        "vault.config.validates",
        "auth.passphrase.rotation",
        "mcp.dynamic.engines",
        "mcp.agents",
    ] {
        let go_result = go_results.iter().find(|result| result["id"] == id).unwrap();
        let rust_result = rust_results
            .iter()
            .find(|result| result["id"] == id)
            .unwrap();
        for field in ["name", "status", "message", "hint", "fixable"] {
            assert_eq!(go_result[field], rust_result[field], "{id} {field}");
        }
        assert!(
            go_result["message"]
                .as_str()
                .unwrap()
                .contains("config contains more than one YAML document")
        );
    }
    assert_eq!(fs::read(vault.join("config.yaml")).unwrap(), config);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_new_checks_quick_filter() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_new_checks_quick_filter");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    let only_filter = "crypto.scrypt.benchmark,password.strength,password.reuse,crypto.kdf.modern,recipients.count";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        only_filter,
        "--quick",
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));

    let json_go = first_json(&out_go.stdout, "Go quick filter");
    let json_rust = first_json(&out_rust.stdout, "Rust quick filter");

    let items_go = json_go["results"].as_array().unwrap();
    let items_rust = json_rust["results"].as_array().unwrap();
    assert_eq!(items_go.len(), items_rust.len());

    for item in items_rust {
        let id = item["id"].as_str().unwrap();
        assert_ne!(id, "crypto.scrypt.benchmark");
        assert_ne!(id, "password.strength");
        assert_ne!(id, "password.reuse");
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_scrypt_benchmark_shape() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_scrypt_benchmark_shape");
    let home_go = temporary_root("scrypt-go-home");
    let home_rust = temporary_root("scrypt-rust-home");
    let vault_go = temporary_root("scrypt-go-vault");
    let vault_rust = temporary_root("scrypt-rust-vault");
    let _fix = TempFixture::new([
        home_go.clone(),
        home_rust.clone(),
        vault_go.clone(),
        vault_rust.clone(),
    ]);

    for (identity, exact) in [
        (b"age-encryption.org/v1\n-> argon2id\n".as_slice(), true),
        (b"age-encryption.org/v1\n-> scrypt\n".as_slice(), false),
    ] {
        fs::write(vault_go.join("identity.age"), identity).unwrap();
        fs::write(vault_rust.join("identity.age"), identity).unwrap();
        let observe = |binary: &Path, vault: &Path, home: &Path| {
            let output = run(
                binary,
                &[
                    "--vault",
                    vault.to_str().unwrap(),
                    "doctor",
                    "--only",
                    "crypto.scrypt.benchmark",
                    "--json",
                    "--no-network",
                ],
                vault,
                home,
            );
            assert_eq!(output.status.code(), Some(0));
            let json = first_json(&output.stdout, "scrypt doctor");
            let results = json["results"].as_array().unwrap();
            assert_eq!(results.len(), 1);
            results[0].clone()
        };
        let go_result = observe(&go, &vault_go, &home_go);
        let rust_result = observe(&rust, &vault_rust, &home_rust);
        if exact {
            assert_eq!(rust_result, go_result);
        } else {
            // Timings and work factors vary by implementation and host; assert
            // the shared contract shape while pure branch tests pin the text.
            for result in [go_result, rust_result] {
                assert_eq!(result["id"], "crypto.scrypt.benchmark");
                assert_eq!(result["name"], "Scrypt KDF performance");
                assert!(matches!(result["status"].as_str(), Some("ok" | "warn")));
                assert!(result["message"].as_str().unwrap().contains("work factor"));
                if result["status"] == "warn" {
                    assert!(
                        result["hint"]
                            .as_str()
                            .unwrap()
                            .contains("does not re-encrypt")
                    );
                }
            }
        }
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_new_checks_no_network_filter() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_new_checks_no_network_filter");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    let only_filter = "update.available,mcp.server.reachable,recipients.count";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        only_filter,
        "--no-network",
        "--json",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));

    let json_go = first_json(&out_go.stdout, "Go no-network filter");
    let json_rust = first_json(&out_rust.stdout, "Rust no-network filter");

    let items_go = json_go["results"].as_array().unwrap();
    let items_rust = json_rust["results"].as_array().unwrap();
    assert_eq!(items_go.len(), 1);
    assert_eq!(items_rust.len(), 1);
    assert_eq!(items_rust[0]["id"], "recipients.count");
    assert_eq!(items_go[0]["id"], "recipients.count");
}

fn start_mcp_health_server(
    status: u16,
    expected_requests: usize,
) -> (i64, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local health fixture");
    listener
        .set_nonblocking(true)
        .expect("make local fixture accept bounded");
    let port = i64::from(listener.local_addr().expect("fixture address").port());
    let server = thread::spawn(move || {
        // Setup bound, not the behavior under test: generous so load and coverage
        // instrumentation cannot win the race (#1564-#1567).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut requests = Vec::new();
        while requests.len() < expected_requests && std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_nonblocking(false)
                        .expect("make accepted fixture stream blocking");
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
                        .expect("bound local fixture read");
                    let mut request = [0_u8; 2048];
                    let read = stream.read(&mut request).expect("read health request");
                    let first_line = String::from_utf8_lossy(&request[..read])
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    requests.push(first_line);
                    let reason = match status {
                        200 => "OK",
                        503 => "Service Unavailable",
                        _ => "Fixture Status",
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    stream
                        .write_all(response.as_bytes())
                        .expect("write health response");
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("accept local health request: {error}"),
            }
        }
        requests
    });
    (port, server)
}

fn run_mcp_server_doctor(binary: &Path, vault: &Path, home: &Path) -> Output {
    go_oracle::output(
        Command::new(binary)
            .args([
                "--vault",
                vault.to_str().unwrap(),
                "doctor",
                "--only",
                "mcp.server.reachable",
                "--json",
            ])
            .env_clear()
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("SYMVAULT_VAULT", vault)
            .env("CI", "1")
            .env("NO_COLOR", "1")
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost"),
    )
    .expect("run local MCP server doctor check")
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_server_reachability_local_http_cases() {
    let (oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_server_reachability_local_http_cases");
    // Replayed Go answers never reach the fixture server.
    let expected_requests = if oracle.replaying() { 1 } else { 2 };
    for (name, status, token_file) in [
        ("reachable-no-token", Some(200), false),
        ("reachable-with-token", Some(200), true),
        ("http-error", Some(503), false),
        ("unreachable", None, false),
    ] {
        let home = temporary_root(&format!("mcp-server-{name}-home"));
        let vault = temporary_root(&format!("mcp-server-{name}-vault"));
        let _fixture = TempFixture::new(vec![home.clone(), vault.clone()]);
        let (port, server) = match status {
            Some(status) => {
                let (port, server) = start_mcp_health_server(status, expected_requests);
                (port, Some(server))
            }
            None => {
                let listener = TcpListener::bind("127.0.0.1:0").expect("reserve dead port");
                let port = i64::from(listener.local_addr().unwrap().port());
                drop(listener);
                (port, None)
            }
        };
        oracle.track_port(u16::try_from(port).expect("local port"));
        fs::write(vault.join("config.yaml"), format!("mcp:\n  port: {port}\n"))
            .expect("configure local MCP server port");
        if token_file {
            fs::write(vault.join("mcp-token"), b"synthetic test token")
                .expect("seed synthetic token-presence file");
        }

        let out_go = run_mcp_server_doctor(&go, &vault, &home);
        let out_rust = run_mcp_server_doctor(&rust, &vault, &home);
        assert_eq!(
            out_go.status.code(),
            Some(0),
            "Go stderr: {:?}",
            out_go.stderr
        );
        assert_eq!(
            out_rust.status.code(),
            Some(0),
            "Rust stderr: {:?}",
            out_rust.stderr
        );
        let go_result = first_json(&out_go.stdout, "Go MCP server doctor")["results"][0].clone();
        let rust_result =
            first_json(&out_rust.stdout, "Rust MCP server doctor")["results"][0].clone();
        for field in ["id", "name", "status", "message", "hint", "fixable"] {
            assert_eq!(
                go_result.get(field),
                rust_result.get(field),
                "{name} diverged in {field}: Go={go_result}, Rust={rust_result}"
            );
        }
        assert_eq!(go_result["id"], "mcp.server.reachable");
        if let Some(server) = server {
            let requests = server.join().expect("join local health fixture");
            assert_eq!(requests, vec!["GET /health HTTP/1.1"; expected_requests]);
        }
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_new_checks_exclude_filter() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_new_checks_exclude_filter");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    let init_out = run(
        &go,
        &[
            "--vault",
            vault.to_str().unwrap(),
            "init",
            "--auth",
            "passphrase",
        ],
        &vault,
        &home,
    );
    assert!(init_out.status.success());

    let exclude_filter = "recipients.*,mcp.*,crypto.*,password.*";
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--exclude",
        exclude_filter,
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_rust = first_json(&out_rust.stdout, "Rust exclude filter");

    for r in json_rust["results"].as_array().unwrap() {
        let id = r["id"].as_str().unwrap();
        assert!(!id.starts_with("recipients."));
        assert!(!id.starts_with("mcp."));
        assert!(!id.starts_with("crypto."));
        assert!(!id.starts_with("password."));
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_recipients_recovery_invalid() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_recipients_recovery_invalid");
    let home = temporary_root("home");
    let vault = temporary_root("vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    fs::write(vault.join("recipients.txt"), b"invalid-age-key\n").unwrap();

    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "recipients.recovery",
        "--json",
        "--no-network",
    ];

    let out_go = run(&go, &args, &vault, &home);
    let out_rust = run(&rust, &args, &vault, &home);

    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(
        out_rust.status.code(),
        expect_rust_exit(out_go.status.code(), &out_rust.stdout),
        "S4 exit rule (addendum r9.1 A9): a FAIL row exits 1 without --strict"
    );

    let json_go = first_json(&out_go.stdout, "Go recipients recovery invalid");
    let json_rust = first_json(&out_rust.stdout, "Rust recipients recovery invalid");

    assert_eq!(json_go["results"][0]["status"], "fail");
    assert_eq!(json_rust["results"][0]["status"], "fail");
    assert_eq!(
        json_go["results"][0]["hint"],
        "run `symvault recipients list`"
    );
    assert_eq!(
        json_rust["results"][0]["hint"],
        "run `symvault recipients list`"
    );
}

/// Wave 2a: session/tooling/manifest checks must match the pinned oracle field
/// by field on a missing vault and on a corrupt `config.yaml`. None of these IDs
/// quotes a YAML parser error, so the documented go-yaml-vs-Rust dialect
/// divergence does not apply here — any deviation is a real port defect.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_session_tooling_checks() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_session_tooling_checks");
    let home = temporary_root("wave2a_home");
    let _fix = TempFixture::new(vec![home.clone()]);

    let missing = home.join("missing_vault");
    compare_wave2a_checks(&go, &rust, &missing, &home);

    let corrupt = home.join("corrupt_vault");
    fs::create_dir_all(&corrupt).unwrap();
    fs::write(
        corrupt.join("config.yaml"),
        "agents:\n  - this: [is: broken\n",
    )
    .unwrap();
    compare_wave2a_checks(&go, &rust, &corrupt, &home);
}

fn compare_wave2a_checks(go: &Path, rust: &Path, vault: &Path, home: &Path) {
    // The recorded Go request is replayed verbatim (the oracle is keyed by the
    // exact arguments), and `security.env_passphrase` is dropped from the
    // comparison inside `compare_doctor_ids`: S4 turns that row into a real
    // presence check (`passphrase_env: present (FAIL)`) where the recording
    // always says "not set". `tests/doctor_gate.rs` asserts the new row.
    const IDS: &str = "auth.method,session.cache,audit.keyring.orphans,vault.manifest.intact,\
tooling.autotype.backend,tooling.clipboard.backend,daemon.status,tooling.secureui,\
tooling.precommit,session.keyring,security.env_passphrase";
    compare_doctor_ids(go, rust, vault, home, IDS);
    compare_gate_rows(rust, vault, home);
}

/// The four gate rows the Rust binary reports for `security.*`, and the liveness
/// control that every one of them is present (a silently missing row would make
/// `doctor` claim less than it checks).
fn compare_gate_rows(rust: &Path, vault: &Path, home: &Path) {
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--only",
        "security.*",
        "--json",
        "--no-network",
    ];
    let out = run(rust, &args, vault, home);
    let json = first_json(&out.stdout, "Rust doctor security rows");
    let ids: Vec<&str> = json["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|row| row["id"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        ids,
        vec![
            "security.env_passphrase",
            "security.value_approval",
            "security.value_gate",
            "security.approval"
        ],
        "the gate rows are missing or out of order"
    );
    // The test process carries `CI=1`, so the environment check must fail here.
    assert_eq!(json["results"][0]["status"], "fail");
    assert_eq!(json["results"][0]["message"], "present (FAIL)");
}

/// Compares the selected doctor IDs field by field between the pinned oracle and
/// the Rust binary. Used where no documented divergence applies.
fn compare_doctor_ids(go: &Path, rust: &Path, vault: &Path, home: &Path, ids: &str) {
    let args = [
        "--vault",
        vault.to_str().unwrap(),
        "doctor",
        "--json",
        "--no-network",
        "--only",
        ids,
    ];
    let out_go = run(go, &args, vault, home);
    let out_rust = run(rust, &args, vault, home);
    let json_go = first_json(&out_go.stdout, "Go wave 2a checks");
    let json_rust = first_json(&out_rust.stdout, "Rust wave 2a checks");

    // `security.env_passphrase` is compared by `compare_gate_rows` instead: the
    // S4 row reports presence, which the Go recording cannot express.
    let items = |json: &serde_json::Value| -> Vec<serde_json::Value> {
        json["results"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|row| row["id"] != "security.env_passphrase")
            .collect()
    };
    let go_items = items(&json_go);
    let rust_items = items(&json_rust);
    assert_eq!(
        go_items.len(),
        rust_items.len(),
        "different number of checks for vault {vault:?}: go={go_items:?} rust={rust_items:?}"
    );
    assert!(!go_items.is_empty(), "no checks selected for {vault:?}");

    for (a, b) in go_items.iter().zip(rust_items.iter()) {
        for field in ["id", "name", "status", "message", "hint", "fixable"] {
            assert_eq!(
                a.get(field),
                b.get(field),
                "field {field} diverged for vault {vault:?}: go={a} rust={b}"
            );
        }
    }
}

fn run_mcp_tokens_doctor(
    binary: &Path,
    vault: &Path,
    home: &Path,
    env_token: Option<&str>,
) -> Output {
    let mut command = Command::new(binary);
    command
        .args([
            "--vault",
            vault.to_str().unwrap(),
            "doctor",
            "--only",
            "mcp.tokens",
            "--json",
            "--no-network",
        ])
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("SYMVAULT_VAULT", vault)
        .env("CI", "1")
        .env("NO_COLOR", "1");
    if let Some(token) = env_token {
        command.env("SYMVAULT_MCP_TOKEN", token);
    }
    go_oracle::output(&mut command).expect("run MCP token doctor check in isolated environment")
}

fn run_mcp_approval_tls_doctor(binary: &Path, vault: &Path, home: &Path) -> Output {
    go_oracle::output(
        Command::new(binary)
            .args([
                "--vault",
                vault.to_str().unwrap(),
                "doctor",
                "--only",
                "mcp.approval.tls",
                "--json",
                "--no-network",
            ])
            .env_clear()
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("SYMVAULT_VAULT", vault)
            .env("SYMVAULT_PASSPHRASE", "synthetic-doctor-fixture")
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .env("CI", "1")
            .env("NO_COLOR", "1"),
    )
    .expect("run approval TLS doctor check in isolated environment")
}

fn assert_migration_warning(output: &Output, id: &str) {
    let expected = format!(
        "WARNING: legacy MCP token migrated to scoped registry with wildcard (*) tool access (id={id}).\n         To restrict scope, run: symvault agent token new <agent> --label <label> --tools <list>\n         Then revoke the legacy token: symvault agent token revoke legacy {id}"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&expected),
        "migration warning with generated ID {id} was not emitted"
    );
}

fn doctor_result(output: &Output) -> serde_json::Value {
    first_json(&output.stdout, "MCP token doctor")["results"][0].clone()
}

fn private_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

fn set_fixture_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set fixture mode");
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn write_private_fixture(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write isolated token fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("restrict isolated token fixture permissions");
    }
}

fn normalized_registry_bytes(bytes: &[u8], generated_hash: bool) -> Vec<u8> {
    let mut value: serde_json::Value = serde_json::from_slice(bytes).expect("registry JSON");
    let tokens = value["tokens"].as_object_mut().expect("tokens map");
    assert_eq!(tokens.len(), 1, "one migrated legacy token");
    let (key, mut token) = tokens
        .iter_mut()
        .next()
        .map(|(key, token)| (key.clone(), token.take()))
        .expect("token entry");
    assert_eq!(token["id"], key, "registry key and token ID match");
    token["id"] = serde_json::Value::String("<generated-id>".into());
    token["created_at"] = serde_json::Value::String("<generated-time>".into());
    if generated_hash {
        token["hash"] = serde_json::Value::String("<generated-hash>".into());
        token["prefix"] = serde_json::Value::String("<generated-prefix>".into());
    }
    let tokens = value["tokens"].as_object_mut().expect("tokens map");
    tokens.clear();
    tokens.insert("<generated-id>".into(), token);
    serde_json::to_vec(&value).expect("normalized registry JSON")
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_tokens_existing_registry_is_read_only() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_tokens_existing_registry_is_read_only");
    let home = temporary_root("mcp-tokens-readonly-home");
    let go_vault = temporary_root("mcp-tokens-readonly-go-vault");
    let rust_vault = temporary_root("mcp-tokens-readonly-rust-vault");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
    let registry = br#"{"version":2,"tokens":{"tok-fixture":{"id":"tok-fixture","label":"fixture","hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","prefix":"0123","allowed_tools":["*"],"agent_name":"fixture","created_at":"2026-09-26T00:00:00Z","revoked":false}}}
"#;
    for vault in [&go_vault, &rust_vault] {
        write_private_fixture(&vault.join("mcp-tokens.json"), registry);
        set_fixture_mode(&vault.join("mcp-tokens.json"), 0o644);
        write_private_fixture(&vault.join("mcp-token"), b"synthetic-unused-legacy-token\n");
    }

    let out_go = run_mcp_tokens_doctor(&go, &go_vault, &home, None);
    let out_rust = run_mcp_tokens_doctor(&rust, &rust_vault, &home, None);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    let result_go = doctor_result(&out_go);
    let result_rust = doctor_result(&out_rust);
    for field in ["id", "name", "status", "message", "hint", "fixable"] {
        assert_eq!(
            result_go.get(field),
            result_rust.get(field),
            "field {field}"
        );
    }
    for vault in [&go_vault, &rust_vault] {
        let registry_path = vault.join("mcp-tokens.json");
        assert_eq!(
            fs::read(&registry_path).expect("registry unchanged"),
            registry
        );
        assert_eq!(private_mode(&registry_path), 0o644);
        assert_eq!(
            fs::read(vault.join("mcp-token")).expect("legacy file unchanged"),
            b"synthetic-unused-legacy-token\n"
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_approval_tls_initializes_private_device_sessions() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_approval_tls_initializes_private_device_sessions");
    let home = temporary_root("mcp-approval-tls-home");
    let go_vault = temporary_root("mcp-approval-tls-go-vault");
    let rust_vault = temporary_root("mcp-approval-tls-rust-vault");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);

    let out_go = run_mcp_approval_tls_doctor(&go, &go_vault, &home);
    let out_rust = run_mcp_approval_tls_doctor(&rust, &rust_vault, &home);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    assert_eq!(doctor_result(&out_go), doctor_result(&out_rust));

    let go_file = go_vault.join(".symvault/device-sessions.json");
    let rust_file = rust_vault.join(".symvault/device-sessions.json");
    assert_eq!(fs::read(&go_file).unwrap(), b"{}");
    assert_eq!(fs::read(&go_file).unwrap(), fs::read(&rust_file).unwrap());
    assert_eq!(private_mode(&go_file), 0o600);
    assert_eq!(private_mode(&rust_file), 0o600);
    assert_eq!(private_mode(go_file.parent().unwrap()), 0o700);
    assert_eq!(private_mode(rust_file.parent().unwrap()), 0o700);
    for vault in [&go_vault, &rust_vault] {
        let names = fs::read_dir(vault.join(".symvault"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(names, [std::ffi::OsString::from("device-sessions.json")]);
    }
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_approval_tls_reads_existing_store_without_parent_write_access() {
    use std::os::unix::fs::PermissionsExt;

    let (_oracle, go, rust) = oracle_binaries(
        "differential_doctor_mcp_approval_tls_reads_existing_store_without_parent_write_access",
    );
    let home = temporary_root("mcp-approval-tls-readonly-home");
    let go_vault = temporary_root("mcp-approval-tls-readonly-go-vault");
    let rust_vault = temporary_root("mcp-approval-tls-readonly-rust-vault");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
    let go_dir = go_vault.join(".symvault");
    let rust_dir = rust_vault.join(".symvault");
    fs::create_dir(&go_dir).unwrap();
    fs::create_dir(&rust_dir).unwrap();
    let go_file = go_dir.join("device-sessions.json");
    let rust_file = rust_dir.join("device-sessions.json");
    for file in [&go_file, &rust_file] {
        fs::write(file, b"{}\n").unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(file.parent().unwrap(), fs::Permissions::from_mode(0o500)).unwrap();
    }

    let out_go = run_mcp_approval_tls_doctor(&go, &go_vault, &home);
    let out_rust = run_mcp_approval_tls_doctor(&rust, &rust_vault, &home);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    assert_eq!(doctor_result(&out_go), doctor_result(&out_rust));
    for file in [&go_file, &rust_file] {
        assert_eq!(fs::read(file).unwrap(), b"{}\n");
        assert_eq!(private_mode(file), 0o400);
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
        fs::set_permissions(file.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_approval_tls_migrates_legacy_keys_and_counts_zero_expiry() {
    let (_oracle, go, rust) = oracle_binaries(
        "differential_doctor_mcp_approval_tls_migrates_legacy_keys_and_counts_zero_expiry",
    );
    let home = temporary_root("mcp-approval-tls-legacy-home");
    let go_vault = temporary_root("mcp-approval-tls-legacy-go-vault");
    let rust_vault = temporary_root("mcp-approval-tls-legacy-rust-vault");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
    let raw_token = "SYNTHETIC-LEGACY-DEVICE-BEARER";
    let already_hashed_key = "f".repeat(64);
    let mut sessions = serde_json::Map::new();
    sessions.insert(
        raw_token.into(),
        serde_json::json!({
            "prefix": "",
            "device_id": "legacy-device",
            "public_key": "synthetic-public-key",
            "created_at": "2026-01-02T03:04:05Z",
            "revoked": false
        }),
    );
    sessions.insert(
        already_hashed_key,
        serde_json::json!({
            "prefix": "SYN2",
            "device_id": "zero-expiry-device",
            "public_key": "synthetic-public-key-2",
            "created_at": "2026-01-02T03:04:05Z",
            "expires_at": "0001-01-01T00:00:00Z",
            "revoked": false
        }),
    );
    let input = serde_json::to_vec(&sessions).unwrap();
    for vault in [&go_vault, &rust_vault] {
        fs::create_dir(vault.join(".symvault")).unwrap();
        write_private_fixture(&vault.join(".symvault/device-sessions.json"), &input);
    }

    let out_go = run_mcp_approval_tls_doctor(&go, &go_vault, &home);
    let out_rust = run_mcp_approval_tls_doctor(&rust, &rust_vault, &home);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    let go_result = doctor_result(&out_go);
    let rust_result = doctor_result(&out_rust);
    assert_eq!(go_result, rust_result);
    assert!(
        go_result["message"]
            .as_str()
            .unwrap()
            .contains("0 approval device(s) active, 2 expired, 0 revoked")
    );

    let go_path = go_vault.join(".symvault/device-sessions.json");
    let rust_path = rust_vault.join(".symvault/device-sessions.json");
    let go_bytes = fs::read(&go_path).unwrap();
    let rust_bytes = fs::read(&rust_path).unwrap();
    assert_eq!(go_bytes, rust_bytes, "persisted migration bytes match");
    assert!(
        !go_bytes
            .windows(raw_token.len())
            .any(|window| window == raw_token.as_bytes())
    );
    let migrated: serde_json::Value = serde_json::from_slice(&rust_bytes).unwrap();
    let expected_legacy_hash = symvault_store::sha256_hex(raw_token.as_bytes());
    assert!(migrated.get(&expected_legacy_hash).is_some());
    assert!(migrated.get(raw_token).is_none());
    assert_eq!(migrated[&expected_legacy_hash]["prefix"], "SYNT");
    assert_eq!(
        migrated[&expected_legacy_hash]["expires_at"],
        "0001-01-01T00:00:00Z"
    );
    assert_eq!(private_mode(&go_path), 0o600);
    assert_eq!(private_mode(&rust_path), 0o600);
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn doctor_mcp_approval_tls_refuses_symlinked_store_parent() {
    use std::os::unix::fs::symlink;

    let (_oracle, go, rust) =
        oracle_binaries("doctor_mcp_approval_tls_refuses_symlinked_store_parent");
    let home = temporary_root("mcp-approval-tls-symlink-home");
    let go_vault = temporary_root("mcp-approval-tls-symlink-go-vault");
    let rust_vault = temporary_root("mcp-approval-tls-symlink-rust-vault");
    let go_target = temporary_root("mcp-approval-tls-symlink-go-target");
    let rust_target = temporary_root("mcp-approval-tls-symlink-rust-target");
    let _fixture = TempFixture::new(vec![
        home.clone(),
        go_vault.clone(),
        rust_vault.clone(),
        go_target.clone(),
        rust_target.clone(),
    ]);
    let mut input = serde_json::Map::new();
    input.insert(
        "a".repeat(64),
        serde_json::json!({
            "prefix": "TOKN",
            "device_id": "synthetic-device",
            "public_key": "synthetic-public-key",
            "created_at": "2026-01-02T03:04:05Z",
            "expires_at": "2999-01-02T03:04:05Z",
            "revoked": false
        }),
    );
    let bytes = serde_json::to_vec(&input).unwrap();
    let go_file = go_target.join("device-sessions.json");
    let rust_file = rust_target.join("device-sessions.json");
    write_private_fixture(&go_file, &bytes);
    write_private_fixture(&rust_file, &bytes);
    symlink(&go_target, go_vault.join(".symvault")).unwrap();
    symlink(&rust_target, rust_vault.join(".symvault")).unwrap();

    let out_go = run_mcp_approval_tls_doctor(&go, &go_vault, &home);
    let out_rust = run_mcp_approval_tls_doctor(&rust, &rust_vault, &home);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    let result_go = doctor_result(&out_go);
    let result_rust = doctor_result(&out_rust);
    assert!(
        result_go["message"]
            .as_str()
            .unwrap()
            .contains("1 approval device(s) active, 0 expired, 0 revoked")
    );
    assert!(
        result_rust["message"]
            .as_str()
            .unwrap()
            .contains("approval devices: cannot load (open approval store directory")
    );
    assert_eq!(fs::read(go_file).unwrap(), bytes);
    assert_eq!(fs::read(rust_file).unwrap(), bytes);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_approval_tls_rejects_malformed_expiry_like_go() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_approval_tls_rejects_malformed_expiry_like_go");
    let home = temporary_root("mcp-approval-tls-malformed-expiry-home");
    let go_vault = temporary_root("mcp-approval-tls-malformed-expiry-go-vault");
    let rust_vault = temporary_root("mcp-approval-tls-malformed-expiry-rust-vault");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
    let mut input = serde_json::Map::new();
    input.insert(
        "f".repeat(64),
        serde_json::json!({
            "prefix": "TOKN",
            "device_id": "synthetic-device",
            "public_key": "synthetic-public-key",
            "created_at": "2026-01-02T03:04:05Z",
            "expires_at": "not-a-time",
            "revoked": false
        }),
    );
    let bytes = serde_json::to_vec(&input).unwrap();
    for vault in [&go_vault, &rust_vault] {
        fs::create_dir(vault.join(".symvault")).unwrap();
        write_private_fixture(&vault.join(".symvault/device-sessions.json"), &bytes);
    }

    let out_go = run_mcp_approval_tls_doctor(&go, &go_vault, &home);
    let out_rust = run_mcp_approval_tls_doctor(&rust, &rust_vault, &home);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    let result_go = doctor_result(&out_go);
    let result_rust = doctor_result(&out_rust);
    assert_eq!(result_go["status"], result_rust["status"]);
    assert_eq!(result_go["status"], "ok");
    for result in [&result_go, &result_rust] {
        assert!(
            result["message"]
                .as_str()
                .unwrap()
                .contains("approval devices: cannot load (")
        );
    }
    for vault in [&go_vault, &rust_vault] {
        assert_eq!(
            fs::read(vault.join(".symvault/device-sessions.json")).unwrap(),
            bytes
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_tokens_rejects_corrupt_registry_without_migrating_legacy() {
    let (_oracle, go, rust) = oracle_binaries(
        "differential_doctor_mcp_tokens_rejects_corrupt_registry_without_migrating_legacy",
    );
    let home = temporary_root("mcp-tokens-corrupt-home");
    let go_vault = temporary_root("mcp-tokens-corrupt-go-vault");
    let rust_vault = temporary_root("mcp-tokens-corrupt-rust-vault");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
    for vault in [&go_vault, &rust_vault] {
        write_private_fixture(&vault.join("mcp-tokens.json"), b"{broken registry\n");
        write_private_fixture(
            &vault.join("mcp-token"),
            b"synthetic-preserved-legacy-token\n",
        );
    }

    let out_go = run_mcp_tokens_doctor(&go, &go_vault, &home, None);
    let out_rust = run_mcp_tokens_doctor(&rust, &rust_vault, &home, None);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    let result_go = doctor_result(&out_go);
    let result_rust = doctor_result(&out_rust);
    for field in ["id", "name", "status", "fixable"] {
        assert_eq!(
            result_go.get(field),
            result_rust.get(field),
            "field {field}"
        );
    }
    assert_eq!(result_go["status"], "warn");
    for (vault, raw_error) in [(&go_vault, &result_go), (&rust_vault, &result_rust)] {
        assert!(
            raw_error["message"]
                .as_str()
                .expect("warning message")
                .starts_with("cannot load MCP token registry: ")
        );
        let registry = vault.join("mcp-tokens.json");
        assert_eq!(fs::read(&registry).unwrap(), b"{broken registry\n");
        assert_eq!(private_mode(&registry), 0o600);
        assert_eq!(
            fs::read(vault.join("mcp-token")).unwrap(),
            b"synthetic-preserved-legacy-token\n"
        );
        assert!(!vault.join("mcp-tokens.json.tmp").exists());
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_tokens_empty_environment_value_creates_registry() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_tokens_empty_environment_value_creates_registry");
    for (case, env_token, migrated) in [
        ("empty", "", true),
        ("nonempty", "synthetic-environment-token", false),
    ] {
        let home = temporary_root(&format!("mcp-tokens-env-{case}-home"));
        let go_vault = temporary_root(&format!("mcp-tokens-env-{case}-go-vault"));
        let rust_vault = temporary_root(&format!("mcp-tokens-env-{case}-rust-vault"));
        let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);

        let out_go = run_mcp_tokens_doctor(&go, &go_vault, &home, Some(env_token));
        let out_rust = run_mcp_tokens_doctor(&rust, &rust_vault, &home, Some(env_token));
        assert_eq!(out_go.status.code(), Some(0));
        assert_eq!(out_rust.status.code(), Some(0));
        let result_go = doctor_result(&out_go);
        let result_rust = doctor_result(&out_rust);
        for field in ["id", "name", "status", "fixable"] {
            assert_eq!(
                result_go.get(field),
                result_rust.get(field),
                "{case}: field {field}"
            );
        }
        if migrated {
            assert_eq!(
                result_go["message"],
                "1 active token(s), all within rotation policy"
            );
            assert_eq!(result_rust["message"], "no MCP tokens configured");
            let bytes = fs::read(rust_vault.join("mcp-tokens.json")).unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["tokens"], serde_json::json!({}));
            assert_eq!(private_mode(&rust_vault.join("mcp-tokens.json")), 0o600);
            assert!(
                !String::from_utf8_lossy(&out_rust.stderr).contains("legacy MCP token migrated")
            );
            {
                let (vault, output) = (&go_vault, &out_go);
                let bytes = fs::read(vault.join("mcp-tokens.json")).expect("empty env migrates");
                assert_eq!(private_mode(&vault.join("mcp-tokens.json")), 0o600);
                if !env_token.is_empty() {
                    assert!(!String::from_utf8_lossy(&bytes).contains(env_token));
                }
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let id = json["tokens"].as_object().unwrap().values().next().unwrap()["id"]
                    .as_str()
                    .unwrap();
                assert_migration_warning(output, id);
                assert!(!vault.join("mcp-token").exists());
            }
        } else {
            for field in ["message", "hint"] {
                assert_eq!(
                    result_go.get(field),
                    result_rust.get(field),
                    "{case}: field {field}"
                );
            }
            for vault in [&go_vault, &rust_vault] {
                assert!(!vault.join("mcp-tokens.json").exists());
                assert!(!vault.join("mcp-token").exists());
            }
        }
    }
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_tokens_surfaces_legacy_symlink_removal_failure() {
    use std::os::unix::fs::symlink;

    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_tokens_surfaces_legacy_symlink_removal_failure");
    let home = temporary_root("mcp-tokens-symlink-home");
    let go_vault = temporary_root("mcp-tokens-symlink-go-vault");
    let rust_vault = temporary_root("mcp-tokens-symlink-rust-vault");
    let go_target = home.join("go-legacy-token");
    let rust_target = home.join("rust-legacy-token");
    let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
    write_private_fixture(&go_target, b"synthetic-symlink-token-go\n");
    write_private_fixture(&rust_target, b"synthetic-symlink-token-rust\n");
    symlink(&go_target, go_vault.join("mcp-token")).unwrap();
    symlink(&rust_target, rust_vault.join("mcp-token")).unwrap();

    let out_go = run_mcp_tokens_doctor(&go, &go_vault, &home, None);
    let out_rust = run_mcp_tokens_doctor(&rust, &rust_vault, &home, None);
    assert_eq!(out_go.status.code(), Some(0));
    assert_eq!(out_rust.status.code(), Some(0));
    assert_eq!(
        doctor_result(&out_go)["status"],
        doctor_result(&out_rust)["status"]
    );
    for (vault, target, output) in [
        (&go_vault, &go_target, &out_go),
        (&rust_vault, &rust_target, &out_rust),
    ] {
        let link = vault.join("mcp-token");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&link).unwrap(), fs::read(target).unwrap());
        let registry = fs::read(vault.join("mcp-tokens.json")).unwrap();
        assert_eq!(private_mode(&vault.join("mcp-tokens.json")), 0o600);
        let json: serde_json::Value = serde_json::from_slice(&registry).unwrap();
        let id = json["tokens"].as_object().unwrap().values().next().unwrap()["id"]
            .as_str()
            .unwrap();
        assert_migration_warning(output, id);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.lines().any(|line| {
                line.starts_with("failed to remove legacy token file ")
                    && line.contains(" after migration:")
            }),
            "failed legacy-token cleanup must be reported: {stderr:?}"
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_tokens_migrates_isolated_legacy_and_empty_cases() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_mcp_tokens_migrates_isolated_legacy_and_empty_cases");
    for (case, legacy, env_token) in [
        (
            "existing-legacy",
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            Some("synthetic-environment-token"),
        ),
        ("new-legacy", None, None),
    ] {
        let home = temporary_root(&format!("mcp-tokens-{case}-home"));
        let go_vault = temporary_root(&format!("mcp-tokens-{case}-go-vault"));
        let rust_vault = temporary_root(&format!("mcp-tokens-{case}-rust-vault"));
        let _fixture = TempFixture::new(vec![home.clone(), go_vault.clone(), rust_vault.clone()]);
        if let Some(raw) = legacy {
            write_private_fixture(&go_vault.join("mcp-token"), format!("{raw}\n").as_bytes());
            write_private_fixture(&rust_vault.join("mcp-token"), format!("{raw}\n").as_bytes());
            set_fixture_mode(&go_vault.join("mcp-token"), 0o644);
            set_fixture_mode(&rust_vault.join("mcp-token"), 0o644);
        }

        let out_go = run_mcp_tokens_doctor(&go, &go_vault, &home, env_token);
        let out_rust = run_mcp_tokens_doctor(&rust, &rust_vault, &home, env_token);
        assert_eq!(
            out_go.status.code(),
            Some(0),
            "Go {case}: {:?}",
            out_go.stderr
        );
        assert_eq!(
            out_rust.status.code(),
            Some(0),
            "Rust {case}: {:?}",
            out_rust.stderr
        );
        let result_go = doctor_result(&out_go);
        let result_rust = doctor_result(&out_rust);
        if legacy.is_none() {
            for field in ["id", "name", "status", "fixable"] {
                assert_eq!(
                    result_go.get(field),
                    result_rust.get(field),
                    "{case}: {field}"
                );
            }
            assert_eq!(
                result_go["message"],
                "1 active token(s), all within rotation policy"
            );
            assert_eq!(result_rust["message"], "no MCP tokens configured");
            let go_json: serde_json::Value =
                serde_json::from_slice(&fs::read(go_vault.join("mcp-tokens.json")).unwrap())
                    .unwrap();
            let id = go_json["tokens"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()["id"]
                .as_str()
                .unwrap();
            assert_migration_warning(&out_go, id);
            let path = rust_vault.join("mcp-tokens.json");
            let rust_json: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(rust_json["tokens"], serde_json::json!({}));
            assert_eq!(private_mode(&path), 0o600);
            assert!(
                !String::from_utf8_lossy(&out_rust.stderr).contains("legacy MCP token migrated")
            );
            continue;
        }
        for field in ["id", "name", "status", "message", "hint", "fixable"] {
            assert_eq!(
                result_go.get(field),
                result_rust.get(field),
                "{case}: field {field}"
            );
        }

        for vault in [&go_vault, &rust_vault] {
            assert!(
                !vault.join("mcp-token").exists(),
                "{case}: legacy file removed"
            );
            let registry_path = vault.join("mcp-tokens.json");
            let registry = fs::read(&registry_path).expect("migrated registry bytes");
            assert!(registry.ends_with(b"\n"), "{case}: newline-terminated JSON");
            assert_eq!(
                private_mode(&registry_path),
                0o600,
                "{case}: private registry mode"
            );
            let _: serde_json::Value = serde_json::from_slice(&registry).expect("valid registry");
        }
        // `--only mcp.tokens` still runs every Go doctor check before filtering
        // output. Its unrelated `mcp.approval.tls` check creates
        // `.symvault/device-sessions.json`; the dedicated differential below
        // pins that separate side effect rather than treating it as token
        // registry behavior.
        let go_registry = fs::read(go_vault.join("mcp-tokens.json")).unwrap();
        let rust_registry = fs::read(rust_vault.join("mcp-tokens.json")).unwrap();
        let go_id = serde_json::from_slice::<serde_json::Value>(&go_registry).unwrap()["tokens"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let rust_id =
            serde_json::from_slice::<serde_json::Value>(&rust_registry).unwrap()["tokens"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned();
        assert_migration_warning(&out_go, &go_id);
        assert_migration_warning(&out_rust, &rust_id);
        if env_token.is_some() && legacy.is_some() {
            for output in [&out_go, &out_rust] {
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr.lines().any(|line| {
                        line.starts_with(
                            "Warning: SYMVAULT_MCP_TOKEN is set but file token exists at ",
                        ) && line.ends_with("; using file token")
                    }),
                    "file-token precedence warning missing for {case}: {:?}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        assert_eq!(
            normalized_registry_bytes(&go_registry, legacy.is_none()),
            normalized_registry_bytes(&rust_registry, legacy.is_none()),
            "{case}: registry bytes match after replacing generated ID/time"
        );
        if let Some(raw) = legacy {
            assert!(!String::from_utf8_lossy(&go_registry).contains(raw));
            assert!(!String::from_utf8_lossy(&rust_registry).contains(raw));
        }
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_auth_method_touchid_availability() {
    let (_oracle, go, rust) =
        oracle_binaries("differential_doctor_auth_method_touchid_availability");
    let home = temporary_root("touchid-home");
    let vault = temporary_root("touchid-vault");
    let _fixture = TempFixture::new(vec![home.clone(), vault.clone()]);
    fs::write(vault.join("config.yaml"), "auth_method: touchid\n")
        .expect("configure Touch ID auth method");

    compare_doctor_ids(&go, &rust, &vault, &home, "auth.method");
}

/// Wave 2b: the two MCP config checks must match on a missing vault and on an
/// oracle-initialized vault (loadable config -> agent list). The corrupt-config
/// case is excluded here by design: both IDs quote the config-loader error, which
/// is the documented go-yaml-vs-Rust dialect divergence.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn differential_doctor_mcp_config_checks() {
    let (_oracle, go, rust) = oracle_binaries("differential_doctor_mcp_config_checks");
    const IDS: &str = "mcp.dynamic.engines,mcp.agents";

    let home = temporary_root("wave2b_home");
    let vault = temporary_root("wave2b_vault");
    let _fix = TempFixture::new(vec![home.clone(), vault.clone()]);

    // Missing vault: "cannot load config: open <path>: no such file or directory"
    compare_doctor_ids(&go, &rust, &vault, &home, IDS);

    // Initialized vault: the config is loadable, so the agent list must match.
    let init_out = run(
        &go,
        &[
            "--vault",
            vault.to_str().unwrap(),
            "init",
            "--auth",
            "passphrase",
        ],
        &vault,
        &home,
    );
    assert!(
        init_out.status.success(),
        "oracle init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    compare_doctor_ids(&go, &rust, &vault, &home, IDS);
}
