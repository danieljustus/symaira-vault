//! Device-join custody checks against an isolated local Git repository.
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use symvault_sync::{GoTime, PairingFile, marshal_pairing_file};

const TOKEN: &str = "JoinCustod71afc88e";
const OTHER: &str = "JoinMismatch291b5d07";

fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let result = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "local fixture git command failed: {args:?}"
    );
    result.stdout
}

fn join(root: &Path, args: &[&str], input: Option<fs::File>) -> Output {
    let home = root.parent().unwrap();
    Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home)
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("SYMVAULT_PASSPHRASE")
        .env_remove("SYMVAULT_VAULT")
        .stdin(input.map_or_else(std::process::Stdio::null, std::process::Stdio::from))
        .arg("--vault")
        .arg(root)
        .args(["device", "join"])
        .args(args)
        .output()
        .unwrap()
}

fn assert_no_token(bytes: &[u8]) {
    for canary in [TOKEN, OTHER] {
        assert!(
            !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
            "pairing token found outside the invitation"
        );
    }
}

fn files(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, result: &mut Vec<(String, Vec<u8>)>) {
        for child in fs::read_dir(dir).unwrap() {
            let child = child.unwrap().path();
            if child.is_dir() {
                walk(root, &child, result);
            } else {
                result.push((
                    child
                        .strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    fs::read(child).unwrap(),
                ));
            }
        }
    }
    let mut result = Vec::new();
    walk(root, root, &mut result);
    result.sort();
    result
}

fn required_git_vault(root: &Path) -> Vec<u8> {
    fs::create_dir(root).unwrap();
    fs::write(
        root.join("config.yaml"),
        b"security:\n  value_approval: required\n",
    )
    .unwrap();
    git(root, &["init", "-q"]);
    git(
        root,
        &[
            "-c",
            "user.name=Join Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "Initial fixture",
        ],
    );
    git(root, &["rev-parse", "HEAD"])
}

fn invitation(root: &Path) -> std::path::PathBuf {
    let invitation = root.join(format!("{TOKEN}.json"));
    fs::write(
        &invitation,
        marshal_pairing_file(&PairingFile {
            token: TOKEN.to_owned(),
            public_key: symvault_crypto::recipient_string(&symvault_crypto::generate_identity()),
            created_at: GoTime::now(),
        })
        .unwrap(),
    )
    .unwrap();
    invitation
}

#[test]
fn unreadable_token_named_invitation_does_not_disclose_either_token() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("vault");
    let head = required_git_vault(&root);
    let invitation = fixture.path().join(format!("{TOKEN}.json"));
    let before = files(&root);
    for reason in ["no such file or directory", "is a directory"] {
        let result = join(
            &root,
            &["--pairing-file", invitation.to_str().unwrap(), OTHER],
            None,
        );
        assert!(!result.status.success());
        assert_no_token(&result.stdout);
        assert_no_token(&result.stderr);
        assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
        assert_eq!(git(&root, &["rev-parse", "HEAD"]), head);
        assert_eq!(files(&root), before);
        if !invitation.exists() {
            fs::create_dir(&invitation).unwrap();
        }
    }
}

#[test]
fn git_join_never_checks_out_a_legacy_tracked_invitation() {
    let fixture = tempfile::tempdir().unwrap();
    let remote = fixture.path().join("remote");
    required_git_vault(&remote);
    let pairing = remote.join(".symvault/pairing");
    fs::create_dir_all(&pairing).unwrap();
    invitation(&pairing);
    git(&remote, &["add", "--", ".symvault/pairing"]);
    git(
        &remote,
        &[
            "-c",
            "user.name=Join Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Legacy invitation fixture",
        ],
    );
    let vault = fixture.path().join("vault");
    let stdin = fixture.path().join("stdin");
    fs::write(&stdin, b"joining-device-fixture-passphrase\n").unwrap();
    let head = git(&remote, &["rev-parse", "HEAD"]);
    let before = files(&remote);
    let result = join(
        &vault,
        &[remote.to_str().unwrap(), TOKEN],
        Some(fs::File::open(&stdin).unwrap()),
    );
    assert_no_token(&result.stdout);
    assert_no_token(&result.stderr);
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("no verified Git pairing invitation"));
    assert!(!stderr.contains("Join Successful"));
    assert!(vault.join(".git").is_dir());
    assert!(!vault.join(".symvault").exists());
    assert!(!vault.join("identity.age").exists());
    assert_eq!(git(&remote, &["rev-parse", "HEAD"]), head);
    assert_eq!(files(&remote), before);
}

#[test]
fn git_join_does_not_echo_an_initialized_token_named_vault() {
    let fixture = tempfile::tempdir().unwrap();
    let vault = fixture.path().join(TOKEN);
    let head = required_git_vault(&vault);
    fs::write(vault.join("identity.age"), b"fixture marker").unwrap();
    let before = files(&vault);
    let result = join(&vault, &["unused-local-remote", TOKEN], None);
    assert!(!result.status.success());
    assert_no_token(&result.stdout);
    assert_no_token(&result.stderr);
    assert_eq!(git(&vault, &["rev-parse", "HEAD"]), head);
    assert_eq!(files(&vault), before);
}

#[test]
fn required_join_mismatch_names_no_token_and_writes_nothing() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("vault");
    let head = required_git_vault(&root);
    let invitation = invitation(fixture.path());
    let before = files(&root);
    let result = join(
        &root,
        &["--pairing-file", invitation.to_str().unwrap(), OTHER],
        None,
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("does not match"));
    assert_no_token(&result.stdout);
    assert_no_token(&result.stderr);
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), head);
    assert_eq!(files(&root), before);
}

#[test]
fn required_join_writes_a_digest_response_without_publishing_the_token() {
    use sha2::{Digest, Sha256};
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("vault");
    let head = required_git_vault(&root);
    let invitation = invitation(fixture.path());
    let stdin = fixture.path().join("stdin");
    fs::write(&stdin, b"joining-device-fixture-passphrase\n").unwrap();
    let result = join(
        &root,
        &["--pairing-file", invitation.to_str().unwrap(), TOKEN],
        Some(fs::File::open(&stdin).unwrap()),
    );
    assert!(result.status.success(), "device join failed");
    assert_no_token(&result.stdout);
    assert_no_token(&result.stderr);
    assert_ne!(git(&root, &["rev-parse", "HEAD"]), head);
    assert_no_token(&git(&root, &["log", "-1", "--format=%B"]));
    let tree = git(&root, &["ls-tree", "-rz", "--name-only", "HEAD"]);
    assert_no_token(&tree);
    for path in tree.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        let spec = format!("HEAD:{}", std::str::from_utf8(path).unwrap());
        assert_no_token(&git(&root, &["cat-file", "blob", &spec]));
    }
    for (path, bytes) in files(&root) {
        assert_no_token(path.as_bytes());
        assert_no_token(&bytes);
    }
    let digest = hex::encode(Sha256::digest(TOKEN));
    let response = root.join(format!(".symvault/pairing/{digest}-response.json"));
    let data = symvault_sync::parse_join_response(&fs::read(&response).unwrap()).unwrap();
    assert_eq!(data.token, digest);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(response).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn join_rejects_password_bearing_remote_before_git_or_vault_writes() {
    let fixture = tempfile::tempdir().unwrap();
    let vault = fixture.path().join("vault");
    let remote = format!("https://fixture%3A{TOKEN}@example.invalid/vault.git");
    let result = join(&vault, &[&remote, TOKEN], None);
    assert!(!result.status.success());
    assert_no_token(&result.stdout);
    assert_no_token(&result.stderr);
    assert!(String::from_utf8_lossy(&result.stderr).contains("stores a password"));
    assert!(!vault.exists());
}
