#![deny(unsafe_code)]

#[path = "common/go_oracle.rs"]
mod go_oracle;
#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct TempDir(test_temp_root::TempRoot);

impl TempDir {
    fn new(label: &str) -> Self {
        Self(test_temp_root::TempRoot::existing(&format!(
            "symvault-auth-diff-{label}-"
        )))
    }
}

fn run(binary: &Path, vault: &Path, home: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("SYMVAULT_VAULT", vault)
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("NO_COLOR", "1");
    if matches!(args.first(), Some(&"init" | &"add"))
        && let Some(data) = input
    {
        let pass = String::from_utf8_lossy(data)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        cmd.env("SYMVAULT_PASSPHRASE", pass);
    }
    go_oracle::output_with_input(&mut cmd, input).expect("run command")
}

fn assert_same(go: &Output, rust: &Output, case: &str) {
    assert_eq!(
        rust.status.code(),
        go.status.code(),
        "{case}: exit code differs\ngo stderr: {:?}\nrust stderr: {:?}",
        String::from_utf8_lossy(&go.stderr),
        String::from_utf8_lossy(&rust.stderr)
    );
    assert_eq!(
        rust.stdout,
        go.stdout,
        "{case}: stdout differs\ngo: {:?}\nrust: {:?}",
        String::from_utf8_lossy(&go.stdout),
        String::from_utf8_lossy(&rust.stdout)
    );
    assert_eq!(
        rust.stderr,
        go.stderr,
        "{case}: stderr differs\ngo: {:?}\nrust: {:?}",
        String::from_utf8_lossy(&go.stderr),
        String::from_utf8_lossy(&rust.stderr)
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn auth_set_matches_go_contract() {
    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "auth_set_matches_go_contract",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let home = TempDir::new("home");
    let uninit_vault = home.0.join("uninit");

    // Case 1: Invalid auth method
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "set", "invalid-method"],
        None,
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "set", "invalid-method"],
        None,
    );
    assert_same(&res_go, &res_rust, "auth set invalid method");

    // Case 2: Uninitialized vault with valid method
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "set", "passphrase"],
        None,
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "set", "passphrase"],
        None,
    );
    assert_same(&res_go, &res_rust, "auth set uninitialized");

    // Case 3: Initialized vault happy path
    let init_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["init"],
        Some(b"passphrase-for-test\npassphrase-for-test\n"),
    );
    assert!(init_go.status.success(), "init failed");

    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "set", "passphrase"],
        None,
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "set", "passphrase"],
        None,
    );
    assert_same(&res_go, &res_rust, "auth set passphrase happy path");

    // Case 4: Quiet mode
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["--quiet", "auth", "set", "passphrase"],
        None,
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["--quiet", "auth", "set", "passphrase"],
        None,
    );
    assert_same(&res_go, &res_rust, "auth set quiet");
}

#[test]
fn auth_rotate_passphrase_matches_go_contract() {
    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "auth_rotate_passphrase_matches_go_contract",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let home = TempDir::new("home");
    let uninit_vault = home.0.join("uninit");

    // Case 1: Uninitialized vault
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        None,
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        None,
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase uninitialized");

    // Initialize vault with Go
    let init_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["init"],
        Some(b"original-passphrase-123\noriginal-passphrase-123\n"),
    );
    assert!(init_go.status.success(), "init failed");

    // Case 2: Wrong current passphrase
    let input = b"wrong-passphrase\n";
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase wrong current");

    // Case 3: Short new passphrase
    let input = b"original-passphrase-123\nshort\n";
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase short new");

    // Case 4: Mismatched new passphrase
    let input = b"original-passphrase-123\nnew-passphrase-long-1\nnew-passphrase-long-2\n";
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase mismatch");

    // Case 5: Same new passphrase as current
    let input = b"original-passphrase-123\noriginal-passphrase-123\noriginal-passphrase-123\n";
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase same passphrase");

    // Case 6: Confirmation canceled
    let input = b"original-passphrase-123\nnew-rotated-passphrase-1\nnew-rotated-passphrase-1\nn\n";
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase"],
        Some(input),
    );
    let res_rust = run(
        &rust,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase"],
        Some(input),
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase canceled");

    // Case 7: Successful rotation
    let rust_vault = home.0.join("rust-vault");
    copy_dir_all(&uninit_vault, &rust_vault);
    let input = b"original-passphrase-123\nnew-rotated-passphrase-1\nnew-rotated-passphrase-1\n";
    let res_go = run(
        &go,
        &uninit_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let res_rust = run(
        &rust,
        &rust_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_same(&res_go, &res_rust, "auth rotate-passphrase success");
}

#[test]
fn auth_rotate_legacy_migration_matches_go_on_normal_root() {
    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "auth_rotate_legacy_migration_matches_go_on_normal_root",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let home = TempDir::new("legacy-normal");
    let (go_vault, rust_vault) = legacy_vault_pair(&go, &home.0);
    let input = b"original-passphrase-123\nnew-passphrase-1234\nnew-passphrase-1234\n";

    let result_go = run(
        &go,
        &go_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let result_rust = run(
        &rust,
        &rust_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_eq!(
        result_go.status.code(),
        Some(0),
        "Go rotation: {:?}",
        result_go.stderr
    );
    assert_eq!(result_rust.status.code(), result_go.status.code());
    assert_eq!(result_rust.stdout, result_go.stdout);
    assert_eq!(result_rust.stderr, result_go.stderr);
    for vault in [&go_vault, &rust_vault] {
        assert!(!vault.join("legacy.age").exists());
        assert!(vault.join(".symvault-migrated").is_file());
        assert!(fs::read_dir(vault.join("entries")).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "age")
        }));
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
#[cfg(unix)]
fn find_legacy_migration_matches_go_root_trust_boundary() {
    use std::os::unix::fs::symlink;

    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "find_legacy_migration_matches_go_root_trust_boundary",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let input = b"original-passphrase-123\n";

    let normal_home = TempDir::new("find-legacy-normal");
    let (go_vault, rust_vault) = legacy_vault_pair(&go, &normal_home.0);
    let result_go = run(
        &go,
        &go_vault,
        &normal_home.0,
        &["find", "legacy-secret"],
        Some(input),
    );
    let result_rust = run(
        &rust,
        &rust_vault,
        &normal_home.0,
        &["find", "legacy-secret"],
        Some(input),
    );
    assert_eq!(
        result_go.status.code(),
        Some(0),
        "Go find: {:?}",
        result_go.stderr
    );
    assert_eq!(
        result_rust.status.code(),
        Some(0),
        "Rust find: {:?}",
        result_rust.stderr
    );
    // ADR 0042 row 1 / design §6.8: the default scope matches paths and field
    // names only, so the value match Go printed cannot appear in this run. The
    // legacy migration this case is about still happened. The gated value scope
    // would need a gate-off fixture, which this case is not about.
    assert!(
        result_rust.stdout.is_empty(),
        "{:?}",
        String::from_utf8_lossy(&result_rust.stdout)
    );
    for vault in [&go_vault, &rust_vault] {
        assert!(vault.join(".symvault-migrated").is_file());
        assert!(vault.join("entries/legacy.age").is_file());
        assert!(!vault.join("legacy.age").exists());
    }

    let symlink_home = TempDir::new("find-legacy-user-symlink");
    let (go_real, rust_real) = legacy_vault_pair(&go, &symlink_home.0);
    let alias = symlink_home.0.join("user-owned-alias");
    symlink(&symlink_home.0, &alias).expect("create user-owned ancestor symlink");
    let go_vault = alias.join("go-vault");
    let rust_vault = alias.join("rust-vault");
    let before_go = tree_snapshot(&go_real);
    let before_rust = tree_snapshot(&rust_real);
    let result_go = run(
        &go,
        &go_vault,
        &symlink_home.0,
        &["find", "legacy-secret"],
        Some(input),
    );
    let result_rust = run(
        &rust,
        &rust_vault,
        &symlink_home.0,
        &["find", "legacy-secret"],
        Some(input),
    );
    assert_ne!(
        result_go.status.code(),
        Some(0),
        "Go accepted user-owned symlink"
    );
    assert_ne!(
        result_rust.status.code(),
        Some(0),
        "Rust accepted user-owned symlink"
    );
    assert!(result_go.stdout.is_empty());
    assert_eq!(result_rust.stdout, result_go.stdout);
    for result in [&result_go, &result_rust] {
        let error = String::from_utf8_lossy(&result.stderr).to_lowercase();
        assert!(
            error.contains("symlink")
                || error.contains("symbolic link")
                || error.contains("too many levels"),
            "{error}"
        );
    }
    assert_eq!(
        tree_snapshot(&go_real),
        before_go,
        "Go changed rejected vault"
    );
    assert_eq!(
        tree_snapshot(&rust_real),
        before_rust,
        "Rust changed rejected vault"
    );
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn device_accept_matches_go_open_error_order_for_symlinked_entries_root() {
    use std::os::unix::fs::symlink;

    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "device_accept_matches_go_open_error_order_for_symlinked_entries_root",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let home = TempDir::new("device-accept-symlink-entries");
    let (go_vault, rust_vault) = legacy_vault_pair(&go, &home.0);
    let outside = home.0.join("outside-entries");
    fs::create_dir(&outside).unwrap();
    for vault in [&go_vault, &rust_vault] {
        fs::remove_dir_all(vault.join("entries")).unwrap();
        symlink(&outside, vault.join("entries")).unwrap();
    }
    let before_go = fs::read(go_vault.join("legacy.age")).unwrap();
    let before_rust = fs::read(rust_vault.join("legacy.age")).unwrap();
    let token = "0123456789ABCDEF0123456789ABCDEF";
    let input = b"original-passphrase-123\n";
    let result_go = run(
        &go,
        &go_vault,
        &home.0,
        &["device", "accept", token],
        Some(input),
    );
    let result_rust = run(
        &rust,
        &rust_vault,
        &home.0,
        &["device", "accept", token],
        Some(input),
    );
    assert_eq!(result_go.status.code(), result_rust.status.code());
    assert_ne!(result_go.status.code(), Some(0));
    for result in [&result_go, &result_rust] {
        let error = String::from_utf8_lossy(&result.stderr).to_lowercase();
        assert!(
            error.contains("symlink")
                || error.contains("symbolic link")
                || error.contains("too many levels"),
            "{error}"
        );
    }
    assert_eq!(fs::read(go_vault.join("legacy.age")).unwrap(), before_go);
    assert_eq!(
        fs::read(rust_vault.join("legacy.age")).unwrap(),
        before_rust
    );
    for vault in [&go_vault, &rust_vault] {
        assert!(
            fs::symlink_metadata(vault.join("entries"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!vault.join(".symvault-migrated").exists());
    }
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn device_accept_matches_go_open_error_order_for_non_directory_entries_root() {
    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "device_accept_matches_go_open_error_order_for_non_directory_entries_root",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let home = TempDir::new("device-accept-file-entries");
    let (go_vault, rust_vault) = legacy_vault_pair(&go, &home.0);
    for vault in [&go_vault, &rust_vault] {
        fs::remove_dir_all(vault.join("entries")).unwrap();
        fs::write(vault.join("entries"), b"not a directory").unwrap();
    }
    let before_go = fs::read(go_vault.join("legacy.age")).unwrap();
    let before_rust = fs::read(rust_vault.join("legacy.age")).unwrap();
    let token = "0123456789ABCDEF0123456789ABCDEF";
    let input = b"original-passphrase-123\n";
    let result_go = run(
        &go,
        &go_vault,
        &home.0,
        &["device", "accept", token],
        Some(input),
    );
    let result_rust = run(
        &rust,
        &rust_vault,
        &home.0,
        &["device", "accept", token],
        Some(input),
    );
    assert_eq!(result_go.status.code(), result_rust.status.code());
    assert_ne!(result_go.status.code(), Some(0));
    for result in [&result_go, &result_rust] {
        let error = String::from_utf8_lossy(&result.stderr).to_lowercase();
        assert!(error.contains("not a directory"), "{error}");
    }
    assert_eq!(fs::read(go_vault.join("legacy.age")).unwrap(), before_go);
    assert_eq!(
        fs::read(rust_vault.join("legacy.age")).unwrap(),
        before_rust
    );
    for vault in [&go_vault, &rust_vault] {
        assert!(vault.join("entries").is_file());
        assert!(!vault.join(".symvault-migrated").exists());
    }
}

#[cfg(unix)]
#[test]
fn auth_rotate_rejects_user_owned_ancestor_symlink_before_new_passphrase_validation() {
    use std::os::unix::fs::symlink;

    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "auth_rotate_rejects_user_owned_ancestor_symlink_before_new_passphrase_validation",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    let home = TempDir::new("legacy-user-symlink");
    let (go_vault, rust_vault) = legacy_vault_pair(&go, &home.0);
    let alias = home.0.join("user-owned-alias");
    symlink(&home.0, &alias).expect("create user-owned ancestor symlink");
    let alias_go_vault = alias.join("go-vault");
    let alias_rust_vault = alias.join("rust-vault");
    let before_go = tree_snapshot(&go_vault);
    let input = b"original-passphrase-123\nshort\n";

    let result_go = run(
        &go,
        &alias_go_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_eq!(
        tree_snapshot(&go_vault),
        before_go,
        "Go changed rejected vault"
    );
    let before_rust = tree_snapshot(&rust_vault);
    let result_rust = run(
        &rust,
        &alias_rust_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_eq!(
        tree_snapshot(&rust_vault),
        before_rust,
        "Rust changed rejected vault"
    );

    for result in [&result_go, &result_rust] {
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let error = String::from_utf8_lossy(&result.stderr).to_lowercase();
        assert!(error.contains("current passphrase is incorrect"), "{error}");
        assert!(
            error.contains("symlink")
                || error.contains("symbolic link")
                || error.contains("too many levels"),
            "{error}"
        );
        assert!(
            !error.contains("passphrase must be at least 12 characters"),
            "{error}"
        );
    }
    assert_eq!(result_go.stdout, result_rust.stdout);
}

#[cfg(target_os = "macos")]
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn auth_rotate_accepts_root_owned_macos_alias_and_migrates_legacy_entry() {
    use std::os::unix::fs::MetadataExt;

    let oracle = go_oracle::GoOracle::begin(
        "auth_differential",
        "auth_rotate_accepts_root_owned_macos_alias_and_migrates_legacy_entry",
        Some(go_oracle::CONFIG_CLI_ORACLE),
    );
    let go = oracle.binary();
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_symvault"));
    // The fixture needs the root-owned /var -> /private/var alias, so it is
    // allocated in the per-user macOS temp dir whatever TMPDIR points at.
    let user_temp = go_oracle::darwin_user_temp_dir()
        .expect("native trusted-alias fixture requires `getconf DARWIN_USER_TEMP_DIR` on macOS");
    let home = TempDir(test_temp_root::TempRoot::existing_in(
        &user_temp,
        "symvault-auth-diff-legacy-trusted-alias-",
    ));
    let home_alias = macos_var_alias(&home.0).expect(
        "native trusted-alias fixture requires the per-user temp dir to canonicalize below /private/var; unsupported temporary layout is not migration acceptance",
    );
    assert!(
        home_alias
            .ancestors()
            .filter_map(|path| fs::symlink_metadata(path).ok())
            .any(|metadata| metadata.file_type().is_symlink() && metadata.uid() == 0),
        "native trusted-alias fixture requires a real root-owned /var system alias before vault initialization"
    );
    let (go_real, rust_real) = legacy_vault_pair(&go, &home.0);
    let go_vault = macos_var_alias(&go_real).expect("/var alias for Go fixture");
    let rust_vault = macos_var_alias(&rust_real).expect("/var alias for Rust fixture");
    assert!(
        go_vault
            .ancestors()
            .filter_map(|path| fs::symlink_metadata(path).ok())
            .any(|metadata| metadata.file_type().is_symlink() && metadata.uid() == 0),
        "fixture must traverse a root-owned system alias"
    );
    let input = b"original-passphrase-123\nnew-passphrase-1234\nnew-passphrase-1234\n";
    let result_go = run(
        &go,
        &go_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    let result_rust = run(
        &rust,
        &rust_vault,
        &home.0,
        &["auth", "rotate-passphrase", "-y"],
        Some(input),
    );
    assert_eq!(
        result_go.status.code(),
        Some(0),
        "Go rotation: {:?}",
        result_go.stderr
    );
    assert_eq!(result_rust.status.code(), result_go.status.code());
    assert_eq!(result_rust.stdout, result_go.stdout);
    assert_eq!(result_rust.stderr, result_go.stderr);
    for vault in [&go_real, &rust_real] {
        assert!(vault.join(".symvault-migrated").is_file());
        assert!(fs::read_dir(vault.join("entries")).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "age")
        }));
    }
}

fn legacy_vault_pair(go: &Path, home: &Path) -> (PathBuf, PathBuf) {
    let seed = home.join("seed-vault");
    let init = run(
        go,
        &seed,
        home,
        &["init"],
        Some(b"original-passphrase-123\noriginal-passphrase-123\n"),
    );
    assert_eq!(
        init.status.code(),
        Some(0),
        "Go vault initialization: {:?}",
        init.stderr
    );
    let add = run(
        go,
        &seed,
        home,
        &["add", "legacy", "--value", "legacy-secret"],
        Some(b"original-passphrase-123\n"),
    );
    assert_eq!(
        add.status.code(),
        Some(0),
        "Go entry creation: {:?}",
        add.stderr
    );
    fs::rename(seed.join("entries/legacy.age"), seed.join("legacy.age")).unwrap();
    fs::remove_file(seed.join(".symvault-migrated")).unwrap();
    let go_vault = home.join("go-vault");
    let rust_vault = home.join("rust-vault");
    copy_dir_all(&seed, &go_vault);
    copy_dir_all(&seed, &rust_vault);
    (go_vault, rust_vault)
}

#[cfg(target_os = "macos")]
fn macos_var_alias(path: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(path).ok()?;
    Some(Path::new("/var").join(canonical.strip_prefix("/private/var").ok()?))
}

#[cfg(unix)]
fn tree_snapshot(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    let mut pending = vec![root.to_path_buf()];
    let mut result = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            let metadata = entry.file_type().unwrap();
            if metadata.is_dir() {
                result.push((relative, false, Vec::new()));
                pending.push(path);
            } else if metadata.is_file() {
                result.push((relative, true, fs::read(path).unwrap()));
            } else {
                panic!("unexpected fixture item: {}", path.display());
            }
        }
    }
    result.sort_by(|left, right| left.0.cmp(&right.0));
    result
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let dest_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dest_path);
        } else {
            fs::copy(entry.path(), &dest_path).expect("copy file");
        }
    }
}
