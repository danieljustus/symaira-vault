#![deny(unsafe_code)]

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use symvault_crypto::{
    Identity, SecretBytes, decrypt, decrypt_identity, encrypt, encrypt_identity_scrypt,
    parse_recipient, recipient_string,
};
use symvault_sync::{Device, DeviceRegistry, GoTime};

struct TestVault {
    path: PathBuf,
    identity: Identity,
    passphrase: String,
}

impl TestVault {
    fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "sv-test-vault-{}-{}-{}",
            name,
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("entries")).unwrap();
        fs::create_dir_all(path.join(".symvault/pairing")).unwrap();

        // ADR 0005: a vault created by a current release is hybrid, and the
        // joining device mints a hybrid identity too, so `device accept` has
        // one family to add to. The scrypt envelope is kept to keep the fixture
        // cheap; the family check reads the identity, not the envelope.
        let identity = symvault_crypto::generate_hybrid_identity();
        let passphrase = "correct-test-passphrase-123".to_owned();

        // Write config.yaml
        // The pairing mechanics under test are not value reads: the fixture
        // declares the agent-vault policy (design §8.1) so the `access_grant`
        // that now guards `device pair/accept` resolves without a sheet.
        let config = symvault_core::config::Config {
            vault_dir: path.to_str().unwrap().to_owned(),
            security: Some(symvault_core::config::SecurityConfig {
                value_approval: Some(symvault_core::config::ValueApproval::Off),
                ..Default::default()
            }),
            ..Default::default()
        }
        .to_yaml_bytes()
        .unwrap();
        fs::write(path.join("config.yaml"), config).unwrap();

        // Write identity.age
        let sec_pass = SecretBytes::new(passphrase.as_bytes());
        // Lower fixture cost only; production joins retain the Go work factor.
        let enc_id = encrypt_identity_scrypt(&identity, &sec_pass, 10).unwrap();
        fs::write(path.join("identity.age"), enc_id).unwrap();
        // A vault Rust created itself: no pre-migration backup (D1).
        symvault_store::data_safety::mark_created(&path).unwrap();

        // Write recipients.txt
        let pubkey = recipient_string(&identity);
        fs::write(path.join("recipients.txt"), format!("{pubkey}\n")).unwrap();

        Self {
            path,
            identity,
            passphrase,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
        command
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .env("SYMVAULT_PASSPHRASE", &self.passphrase)
            .env("HOME", &self.path)
            .env("USERPROFILE", &self.path)
            .arg("--vault")
            .arg(&self.path)
            .args(args);
        command
    }

    fn write_secret_entry(&self, name: &str, content: &[u8]) {
        let own_pubkey = recipient_string(&self.identity);
        let recip = parse_recipient(&own_pubkey).unwrap();
        let ciphertext = encrypt(content, &[recip]).unwrap();
        let file_path = self.path.join("entries").join(format!("{name}.age"));
        fs::write(file_path, ciphertext).unwrap();
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn test_input(vault: &TestVault, input: &[u8]) -> fs::File {
    let path = vault.path.join("test-only-stdin");
    fs::write(&path, input).unwrap();
    fs::File::open(path).unwrap()
}

fn assert_catalog_maintenance_preserves_mcp_search(args: &[&str], remove_catalog: bool) {
    use std::{sync::Arc, time::Duration};
    use symvault_core::gate::{
        ApprovalAvailability, ApprovalDecision, ApprovalMethod, EffectiveGate, GateApprover,
        GateAudit, GateAuditRow, GateError, GatePlatform, MemoryApprovalState, PromptText,
        SealCheck, ValueGate,
    };
    use symvault_mcp::{ReadOnlyRuntimeConfig, StoreReadOnlyRuntime, ToolCallRuntime};
    use symvault_store::test_hooks::take_entry_read_counts;
    use symvault_store::{Entry, EntryData, Store};

    struct Approver(AtomicUsize);
    impl GateApprover for Approver {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }

        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            assert_eq!(take_entry_read_counts(), (0, 0), "before granting search");
            self.0.fetch_add(1, Ordering::SeqCst);
            ApprovalDecision::Granted(ApprovalMethod::TouchId)
        }
    }

    struct TestAudit;
    impl GateAudit for TestAudit {
        fn append(&self, _: GateAuditRow<'_>) -> Result<(), GateError> {
            Ok(())
        }
    }

    let vault = TestVault::new("mcp-catalog-maintenance");
    let config_path = vault.path.join("config.yaml");
    let mut config = symvault_core::config::Config::load(&config_path).unwrap();
    let settings = config.vault.get_or_insert_with(Default::default);
    settings.format_version = 2;
    settings.pseudonymize_paths = true;
    fs::write(&config_path, config.to_yaml_bytes().unwrap()).unwrap();
    let store = Store::open(&vault.path, &vault.identity).unwrap();
    for (path, value) in [("in/scope", "catalog-probe"), ("outside", "out-of-scope")] {
        store
            .write_new_entry(
                path,
                &Entry {
                    data: EntryData::from([("password".into(), serde_json::json!(value))]),
                    ..Entry::default()
                },
                &vault.identity,
            )
            .unwrap();
    }
    assert!(!vault.path.join("entries/in/scope.age").exists());
    if remove_catalog {
        fs::remove_file(vault.path.join("manifest.age")).unwrap();
        let search = vault.run(&["find", "--scope", "values", "catalog-probe"]);
        assert!(!search.status.success(), "{search:?}");
        assert!(String::from_utf8_lossy(&search.stderr).contains("symvault verify --rebuild"));
        assert!(!vault.path.join("manifest.age").exists());
    }
    let output = vault.run(args);
    assert!(output.status.success(), "{args:?}: {output:?}");
    if remove_catalog {
        let search = vault.run(&["find", "--scope", "values", "catalog-probe"]);
        assert!(search.status.success(), "{search:?}");
        assert!(String::from_utf8_lossy(&search.stdout).contains("in/scope"));
    }
    let manifest = store.load_manifest(&vault.identity).unwrap();
    assert_eq!(
        manifest
            .entries
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["in/scope", "outside"],
        "{args:?} must write logical keys"
    );
    let approver = Arc::new(Approver(AtomicUsize::new(0)));
    let runtime = StoreReadOnlyRuntime::open_with_audit(
        &vault.path,
        decrypt_identity(
            &fs::read(vault.path.join("identity.age")).unwrap(),
            &SecretBytes::new(vault.passphrase.as_bytes()),
        )
        .unwrap(),
        ReadOnlyRuntimeConfig {
            allowed_paths: vec!["in/scope".into()],
            available_tools: vec!["find_entries".into(), "search".into()],
            ..ReadOnlyRuntimeConfig::default()
        },
        None,
        None,
    )
    .unwrap()
    .with_value_gate(Arc::new(ValueGate::new(
        EffectiveGate::resolve(None, None, GatePlatform::MacOs, SealCheck::Unavailable),
        approver.clone(),
        Arc::new(TestAudit),
        Arc::new(MemoryApprovalState::new()),
    )));
    // `find_entries` matches paths and field names unless it asks for the
    // value scope (#1679); `search` is always a value search.
    for (tool, arguments) in [
        (
            "find_entries",
            serde_json::json!({"query":"catalog-probe","scope":"values"}),
        ),
        ("search", serde_json::json!({"query":"catalog-probe"})),
    ] {
        let _ = take_entry_read_counts();
        let result = runtime.call(tool, &arguments).unwrap();
        assert!(!result.is_error, "{tool}: {}", result.text);
        assert!(result.text.contains("in/scope"), "{tool}: {}", result.text);
        assert!(!result.text.contains("outside"), "{tool}: {}", result.text);
        assert_eq!(take_entry_read_counts(), (0, 1), "{tool}");
    }
    assert_eq!(approver.0.load(Ordering::SeqCst), 2);
}

#[test]
fn verify_rebuild_preserves_the_pseudonymized_mcp_search_catalog() {
    assert_catalog_maintenance_preserves_mcp_search(&["verify", "--rebuild"], false);
}

#[test]
fn missing_catalog_refuses_cli_search_until_explicit_rebuild() {
    assert_catalog_maintenance_preserves_mcp_search(&["verify", "--rebuild"], true);
}

#[test]
fn pseudonymize_migrates_a_plain_logical_name_that_looks_opaque() {
    let vault = TestVault::new("migration-shape");
    let logical = format!("ab/ab{}", "c".repeat(62));
    let store = symvault_store::Store::open(&vault.path, &vault.identity).unwrap();
    store
        .write_new_entry(&logical, &symvault_store::Entry::default(), &vault.identity)
        .unwrap();
    let plain = store
        .configured_entry_path(&logical, &vault.identity)
        .unwrap();
    let result = vault.run(&["migrate", "pseudonymize", "--yes"]);
    assert!(result.status.success(), "{result:?}");
    assert!(!plain.exists());
    let store = symvault_store::Store::open(&vault.path, &vault.identity).unwrap();
    assert_eq!(store.get(&logical, &vault.identity).unwrap().path, logical);
    assert_eq!(
        store.scoped_search_paths(&vault.identity).unwrap(),
        [logical]
    );
}

#[test]
fn pseudonymize_rejects_mismatched_opaque_file_before_changing_vault() {
    let vault = TestVault::new("migration-mismatch");
    let store = symvault_store::Store::open(&vault.path, &vault.identity).unwrap();
    let plain = ".first";
    store
        .write_new_entry(plain, &symvault_store::Entry::default(), &vault.identity)
        .unwrap();
    let plain = store.configured_entry_path(plain, &vault.identity).unwrap();
    let wrong = symvault_crypto::pseudonymize_path(&vault.identity, "different-name");
    let misplaced = vault
        .path
        .join("entries")
        .join(&wrong[..2])
        .join(format!("{wrong}.age"));
    fs::create_dir_all(misplaced.parent().unwrap()).unwrap();
    let recipient = parse_recipient(&recipient_string(&vault.identity)).unwrap();
    fs::write(
        &misplaced,
        encrypt(br#"{"path":"embedded-name","data":{}}"#, &[recipient]).unwrap(),
    )
    .unwrap();
    let tracked = [
        vault.path.join("config.yaml"),
        vault.path.join("manifest.age"),
        plain,
        misplaced,
    ];
    let before = tracked.each_ref().map(|path| fs::read(path).unwrap());
    let result = vault.run(&["migrate", "pseudonymize", "--yes"]);
    assert!(!result.status.success(), "{result:?}");
    let unchanged =
        std::array::from_fn(|i| fs::read(&tracked[i]).is_ok_and(|after| after == before[i]));
    assert_eq!(
        unchanged, [true; 4],
        "config, catalog, plain and opaque source"
    );
    let moved = symvault_crypto::pseudonymize_path(&vault.identity, ".first");
    assert!(
        !vault
            .path
            .join("entries")
            .join(&moved[..2])
            .join(format!("{moved}.age"))
            .exists()
    );
}

#[test]
fn device_pair_creates_pairing_file_and_prints_token_info() {
    let vault = TestVault::new("pair");
    let output = vault.run(&["device", "pair"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("=== Pairing Token ==="));
    assert!(stdout.contains("Token: "));
    assert!(stdout.contains("This device's public key: "));
    assert!(stdout.contains("Key fingerprint: "));

    // Verify .symvault/pairing/<token>.json was created
    let pairing_dir = vault.path.join(".symvault/pairing");
    let entries: Vec<_> = fs::read_dir(pairing_dir).unwrap().collect();
    assert_eq!(entries.len(), 1);
    let pairing_file_path = entries[0].as_ref().unwrap().path();
    assert!(pairing_file_path.to_string_lossy().ends_with(".json"));

    let content = fs::read(&pairing_file_path).unwrap();
    let pf = symvault_sync::parse_pairing_file(&content).unwrap();
    assert_eq!(pf.public_key, recipient_string(&vault.identity));
    assert_eq!(
        pairing_file_path.file_stem().unwrap().to_str().unwrap(),
        pf.token
    );
}

#[test]
fn device_join_and_accept_file_transport_end_to_end() {
    let primary = TestVault::new("primary");
    primary.write_secret_entry("mysecret", b"sensitive-data-payload");

    // 1. Primary generates pairing token
    let output = primary.run(&["device", "pair"]);
    assert!(output.status.success());

    let pairing_dir = primary.path.join(".symvault/pairing");
    let entries: Vec<_> = fs::read_dir(&pairing_dir).unwrap().collect();
    assert_eq!(entries.len(), 1);
    let pairing_file = entries[0].as_ref().unwrap().path();
    let token = pairing_file
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 2. Joining device joins using --pairing-file
    let join_dir = std::env::temp_dir().join(format!("sv-join-{}", std::process::id()));
    let _ = fs::remove_dir_all(&join_dir);

    let join_output = Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("CI", "1")
        .env_remove("SYMVAULT_PASSPHRASE")
        .stdin(test_input(&primary, b"joining-device-passphrase-123\n"))
        .env("HOME", &join_dir)
        .env("USERPROFILE", &join_dir)
        .arg("--vault")
        .arg(&join_dir)
        .args([
            "device",
            "join",
            "--pairing-file",
            pairing_file.to_str().unwrap(),
            &token,
            "--name",
            "joining-laptop",
        ])
        .output()
        .unwrap();

    assert!(
        join_output.status.success(),
        "join stderr: {}",
        String::from_utf8_lossy(&join_output.stderr)
    );

    // Verify joining device vault initialized
    assert!(join_dir.join("identity.age").exists());
    assert!(join_dir.join("config.yaml").exists());
    let joined_config = symvault_core::config::Config::load(join_dir.join("config.yaml")).unwrap();
    assert_eq!(joined_config.vault_dir, join_dir.to_str().unwrap());
    assert!(join_dir.join("recipients.txt").exists());

    // The response is identified by the digest, not the reusable invitation.
    use sha2::{Digest, Sha256};
    let digest = hex::encode(Sha256::digest(&token));
    let resp_file = join_dir
        .join(".symvault/pairing")
        .join(format!("{digest}-response.json"));
    assert!(resp_file.exists());
    let resp_bytes = fs::read(&resp_file).unwrap();
    let join_resp = symvault_sync::parse_join_response(&resp_bytes).unwrap();
    assert_eq!(join_resp.token, digest);
    assert_eq!(join_resp.name, "joining-laptop");

    // Read joining identity to verify decrypt capability later
    let join_sec_pass = SecretBytes::new(b"joining-device-passphrase-123");
    let join_id_bytes = fs::read(join_dir.join("identity.age")).unwrap();
    let join_identity = decrypt_identity(&join_id_bytes, &join_sec_pass).unwrap();
    assert_eq!(recipient_string(&join_identity), join_resp.public_key);

    // 3. Deliver response artifact to primary vault
    let primary_resp_file = primary
        .path
        .join(".symvault/pairing")
        .join(format!("{digest}-response.json"));
    fs::copy(&resp_file, &primary_resp_file).unwrap();

    // 4. Primary accepts device
    let accept_output = primary.run(&["device", "accept", &token]);
    assert!(
        accept_output.status.success(),
        "accept stderr: {}",
        String::from_utf8_lossy(&accept_output.stderr)
    );
    let guidance = String::from_utf8_lossy(&accept_output.stdout);
    assert!(guidance.contains("Transfer the re-encrypted entries"));
    assert!(!guidance.contains("git pull"));

    // Verify response artifact was removed on accept
    assert!(!primary_resp_file.exists());

    // Verify joining device's public key was added to primary's recipients.txt
    let recipients_content = fs::read_to_string(primary.path.join("recipients.txt")).unwrap();
    assert!(recipients_content.contains(&join_resp.public_key));

    // 5. Verify the entry was re-encrypted and joining device can decrypt it
    let joined_entry = join_dir.join("entries/mysecret.age");
    fs::copy(primary.path.join("entries/mysecret.age"), &joined_entry).unwrap();
    assert_eq!(
        fs::read(join_dir.join("identity.age")).unwrap(),
        join_id_bytes
    );
    let reencrypted_entry = fs::read(joined_entry).unwrap();
    let decrypted_by_joining = decrypt(&reencrypted_entry, &join_identity).unwrap();
    assert_eq!(decrypted_by_joining, b"sensitive-data-payload");

    // Primary can still decrypt as well
    let decrypted_by_primary = decrypt(&reencrypted_entry, &primary.identity).unwrap();
    assert_eq!(decrypted_by_primary, b"sensitive-data-payload");

    let _ = fs::remove_dir_all(&join_dir);
}

fn git(path: &std::path::Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "fixture git failed: {args:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn join_git(primary: &TestVault, join_dir: &std::path::Path, remote: &str, token: &str) -> Output {
    join_git_command(primary, join_dir, remote, token)
        .output()
        .unwrap()
}

fn join_git_command(
    primary: &TestVault,
    join_dir: &std::path::Path,
    remote: &str,
    token: &str,
) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
    command
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("SYMVAULT_PASSPHRASE")
        .stdin(test_input(primary, b"joining-device-passphrase-123\n"))
        .env("HOME", &primary.path)
        .env("USERPROFILE", &primary.path)
        .arg("--vault")
        .arg(join_dir)
        .args(["device", "join", remote, token, "--name", token]);
    command
}

#[test]
fn git_join_delivers_an_encrypted_response_and_acceptor_can_use_it() {
    git_pairing_roundtrip(None);
}

#[cfg(unix)]
#[test]
fn git_join_refuses_rejected_push_or_missing_ref_after_successful_push() {
    git_pairing_roundtrip(Some("pre-receive"));
    git_pairing_roundtrip(Some("post-receive"));
}

#[test]
fn git_pairing_uses_the_non_default_vault_branch() {
    git_pairing_roundtrip(Some("non-default"));
}

#[test]
fn authenticated_branchless_git_invitation_is_refused_by_join_and_accept() {
    git_pairing_roundtrip(Some("branchless-invitation"));
}

#[test]
fn git_pairing_refuses_missing_or_mismatched_vault_branch() {
    git_pairing_roundtrip(Some("missing-branch"));
    git_pairing_roundtrip(Some("branch-mismatch"));
    git_pairing_roundtrip(Some("tampered-branch"));
}

#[test]
fn git_accept_with_automatic_push_disabled_does_not_claim_delivery() {
    git_pairing_roundtrip(Some("no-auto-push"));
}

#[cfg(unix)]
#[test]
fn git_accept_refuses_a_rejected_content_push() {
    git_pairing_roundtrip(Some("reject-content-push"));
}

#[cfg(unix)]
#[test]
fn git_pairing_child_environment_is_allowlisted() {
    git_pairing_roundtrip(Some("environment"));
}

#[cfg(unix)]
fn record_git_environment(root: &std::path::Path, command: &mut Command) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let inherited = std::env::var_os("PATH").unwrap();
    let git = std::env::split_paths(&inherited)
        .map(|path| path.join("git"))
        .find(|path| path.is_file())
        .unwrap();
    let log = root.join("git-environment.log");
    let shim = root.join("git");
    fs::write(
        &shim,
        format!(
            "#!/bin/sh\n{{\nprintf '%s\\n' \"$@\"\nif [ \"${{GIT_TERMINAL_PROMPT-}}\" = 0 ]; then printf '%s\\n' 'non-interactive'; fi\nif [ \"${{SYMVAULT_PASSPHRASE+x}}${{OPENPASS_PASSPHRASE+x}}${{GITHUB_TOKEN+x}}${{SECRET_CANARY+x}}${{GIT_ASKPASS+x}}${{SSH_ASKPASS+x}}\" ]; then printf '%s\\n' 'credential-inherited'; fi\n}} >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            git.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(root.to_path_buf()).chain(std::env::split_paths(&inherited)),
    )
    .unwrap();
    command.env("PATH", path);
    for name in [
        "SYMVAULT_PASSPHRASE",
        "OPENPASS_PASSPHRASE",
        "GITHUB_TOKEN",
        "SECRET_CANARY",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
    ] {
        command.env(name, "fixture-env-canary");
    }
    log
}

#[allow(clippy::too_many_lines)]
fn git_pairing_roundtrip(hook: Option<&str>) {
    use sha2::{Digest, Sha256};

    let primary = TestVault::new("git-primary");
    let isolated = tempfile::tempdir().unwrap();
    let remote = isolated.path().join("remote.git");
    let url = remote.to_str().unwrap();
    let join_dir = isolated.path().join("joining");
    git(
        isolated.path(),
        &["init", "--bare", "-q", "-b", "main", url],
    );
    git(&primary.path, &["init", "-q", "-b", "main"]);
    primary.write_secret_entry("git-payload", b"git-pairing-fixture");
    git(&primary.path, &["add", "entries"]);
    git(
        &primary.path,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Fixture",
        ],
    );
    git(&primary.path, &["remote", "add", "origin", url]);
    git(&primary.path, &["push", "-qu", "origin", "main"]);
    let branch = if matches!(
        hook,
        Some("non-default" | "missing-branch" | "branch-mismatch" | "tampered-branch")
    ) {
        let branch = "pairing/vault";
        git(&primary.path, &["switch", "-c", branch]);
        git(&primary.path, &["push", "-qu", "origin", branch]);
        branch
    } else {
        "main"
    };
    let config_file = primary.path.join("config.yaml");
    let mut config = symvault_core::config::Config::load(&config_file).unwrap();
    config.git = Some(symvault_core::config::GitConfig {
        auto_push: hook != Some("no-auto-push"),
        ..Default::default()
    });
    fs::write(&config_file, config.to_yaml_bytes().unwrap()).unwrap();
    let base = git(&remote, &["rev-parse", "refs/heads/main"]);

    let issued = primary.run(&["device", "pair"]);
    assert!(issued.status.success(), "could not issue Git invitation");
    let issuance = String::from_utf8(issued.stdout).unwrap();
    let token = issuance
        .lines()
        .find_map(|line| line.strip_prefix("Token: "))
        .unwrap();
    let digest = hex::encode(Sha256::digest(token));
    let invitation_ref = format!("refs/heads/symvault-pairing/{digest}/invite");
    let response_ref = format!("refs/heads/symvault-pairing/{digest}/response");
    assert!(
        !git(
            &remote,
            &["for-each-ref", "--format=%(refname)", &invitation_ref]
        )
        .is_empty()
    );

    if hook == Some("branchless-invitation") {
        use symvault_sync::git::pairing::{ArtifactKind, PairingRemote};

        let path = primary
            .path
            .join(format!(".symvault/pairing/{digest}-invite.json"));
        let mut invitation: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            invitation
                .as_object_mut()
                .unwrap()
                .remove("vault_branch")
                .unwrap(),
            "refs/heads/main"
        );
        let invitation = serde_json::to_vec(&invitation).unwrap();
        fs::write(path, &invitation).unwrap();
        git(&remote, &["update-ref", "-d", &invitation_ref]);
        let transport = PairingRemote::configured(&primary.path, token)
            .unwrap()
            .unwrap();
        transport
            .publish(ArtifactKind::Invitation, &invitation)
            .unwrap();
        assert!(
            transport
                .receive(ArtifactKind::Invitation)
                .unwrap()
                .unwrap()
                .bytes
                == invitation
        );

        let joined = join_git(&primary, &join_dir, url, token);
        let accepted = primary.run(&["device", "accept", token]);
        for result in [joined, accepted] {
            let diagnostic = String::from_utf8_lossy(&result.stderr);
            assert!(!result.status.success());
            assert!(result.stdout.is_empty());
            assert!(diagnostic.contains(
                "Git pairing invitation is missing the vault branch; reissue the invitation"
            ));
            assert!(!diagnostic.contains(token));
            assert!(
                !diagnostic.contains("Join Successful") && !diagnostic.contains("Pairing Complete")
            );
        }
        assert_eq!(git(&remote, &["rev-parse", "refs/heads/main"]), base);
        assert!(
            git(
                &remote,
                &["for-each-ref", "--format=%(refname)", &response_ref]
            )
            .is_empty()
        );
        return;
    }

    #[cfg(unix)]
    if let Some(hook @ ("pre-receive" | "post-receive")) = hook {
        use std::os::unix::fs::PermissionsExt;
        let path = remote.join("hooks").join(hook);
        let script = if hook == "pre-receive" {
            "#!/bin/sh\nexit 1\n".to_owned()
        } else {
            format!("#!/bin/sh\ngit update-ref -d {response_ref}\n")
        };
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    if hook == Some("missing-branch") {
        git(&remote, &["update-ref", "-d", "refs/heads/pairing/vault"]);
    }
    let join_command = join_git_command(&primary, &join_dir, url, token);
    #[cfg(unix)]
    let (join_command, environment_log) = {
        let mut command = join_command;
        let log = (hook == Some("environment"))
            .then(|| record_git_environment(isolated.path(), &mut command));
        (command, log)
    };
    let joined = { join_command }.output().unwrap();
    #[cfg(unix)]
    if let Some(log) = &environment_log {
        let trace = fs::read_to_string(log).unwrap();
        assert!(trace.lines().any(|line| line == "push"));
        assert!(trace.contains("non-interactive"));
        assert!(
            !trace.contains("credential-inherited"),
            "caller credential inherited by Git"
        );
        assert!(!trace.contains(token));
        assert!(
            !fs::read_to_string(join_dir.join(".git/config"))
                .unwrap()
                .contains(token)
        );
    }
    for output in [&joined.stdout, &joined.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(token));
    }
    let diagnostic = String::from_utf8_lossy(&joined.stderr);
    assert_eq!(git(&remote, &["rev-parse", "refs/heads/main"]), base);
    if hook == Some("missing-branch") {
        assert!(!joined.status.success());
        assert!(
            diagnostic.contains("invited vault branch is missing"),
            "{diagnostic}"
        );
        assert!(!diagnostic.contains("Join Successful"));
        assert!(joined.stdout.is_empty());
        assert!(
            git(
                &remote,
                &["for-each-ref", "--format=%(refname)", &response_ref]
            )
            .is_empty()
        );
        return;
    }
    if matches!(hook, Some("pre-receive" | "post-receive")) {
        assert!(!joined.status.success());
        assert!(
            diagnostic.contains("could not verify Git pairing response delivery"),
            "{diagnostic}"
        );
        assert!(!diagnostic.contains("Join Successful"));
        assert!(joined.stdout.is_empty());
        assert!(
            git(
                &remote,
                &["for-each-ref", "--format=%(refname)", &response_ref]
            )
            .is_empty()
        );
        return;
    }
    assert!(joined.status.success(), "{diagnostic}");
    assert!(diagnostic.contains("Join Successful"));
    if hook == Some("branch-mismatch") {
        git(&primary.path, &["switch", "main"]);
        let refused = primary.run(&["device", "accept", token]);
        assert!(!refused.status.success());
        assert!(!String::from_utf8_lossy(&refused.stdout).contains("Pairing Complete"));
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("invited vault branch does not match")
        );
        assert_eq!(git(&remote, &["rev-parse", "refs/heads/main"]), base);
        return;
    }
    assert_eq!(git(&join_dir, &["branch", "--show-current"]).trim(), branch);
    for reference in [&invitation_ref, &response_ref] {
        let log = git(&remote, &["rev-list", "--count", reference]);
        assert_eq!(
            log.trim(),
            "1",
            "pairing commits must not inherit the vault tree"
        );
        assert!(!git(&remote, &["cat-file", "commit", reference]).contains(token));
        assert_eq!(
            git(&remote, &["ls-tree", "--name-only", reference]).trim(),
            "artifact.age"
        );
        let encrypted = git(&remote, &["show", &format!("{reference}:artifact.age")]);
        assert!(encrypted.starts_with("age-encryption.org/v1\n"));
        assert!(!encrypted.contains(token));
    }
    if hook == Some("tampered-branch") {
        let path = primary
            .path
            .join(format!(".symvault/pairing/{digest}-invite.json"));
        let mut invitation: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(invitation["vault_branch"], "refs/heads/pairing/vault");
        invitation["vault_branch"] = serde_json::json!("refs/heads/main");
        fs::write(path, serde_json::to_vec(&invitation).unwrap()).unwrap();
    }
    #[cfg(unix)]
    if hook == Some("reject-content-push") {
        use std::os::unix::fs::PermissionsExt;
        let path = remote.join("hooks/pre-receive");
        fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let accept = primary.command(&["device", "accept", token]);
    #[cfg(unix)]
    let accept = {
        let mut command = accept;
        if environment_log.is_some() {
            record_git_environment(isolated.path(), &mut command);
            command.env("SYMVAULT_PASSPHRASE", &primary.passphrase);
        }
        command
    };
    let accepted = { accept }.output().unwrap();
    #[cfg(unix)]
    if let Some(log) = &environment_log {
        let trace = fs::read_to_string(log).unwrap();
        assert!(trace.contains("Accept device join"));
        assert!(!trace.contains("credential-inherited"));
        assert!(!trace.contains(token));
    }
    if let Some(expected) = match hook {
        Some("tampered-branch") => Some("invitation does not match the one issued"),
        Some("no-auto-push") => Some("automatic push is disabled"),
        Some("reject-content-push") => Some("could not verify delivery of accepted entries"),
        _ => None,
    } {
        assert!(!accepted.status.success());
        let output = String::from_utf8_lossy(&accepted.stdout);
        let diagnostic = String::from_utf8_lossy(&accepted.stderr);
        assert!(diagnostic.contains(expected), "{diagnostic}");
        assert!(!output.contains("Pairing Complete"));
        assert!(!output.contains("can now access"));
        assert!(!output.contains(token) && !diagnostic.contains(token));
        assert_eq!(
            git(&remote, &["rev-parse", &format!("refs/heads/{branch}")]),
            base
        );
        assert!(
            !git(
                &remote,
                &["for-each-ref", "--format=%(refname)", &response_ref]
            )
            .is_empty()
        );
        return;
    }
    assert!(
        accepted.status.success(),
        "could not accept Git response: {}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(!String::from_utf8_lossy(&accepted.stderr).contains(token));
    assert!(!String::from_utf8_lossy(&accepted.stdout).contains(token));
    if branch != "main" {
        assert_eq!(git(&remote, &["rev-parse", "refs/heads/main"]), base);
        assert_ne!(
            git(&remote, &["rev-parse", "refs/heads/pairing/vault"]),
            base
        );
    }
    assert!(
        git(
            &remote,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads/symvault-pairing/"
            ]
        )
        .is_empty()
    );

    let pulled = Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", &join_dir)
        .env("USERPROFILE", &join_dir)
        .arg("--vault")
        .arg(&join_dir)
        .args(["git", "pull"])
        .output()
        .unwrap();
    let diagnostics = String::from_utf8_lossy(&pulled.stderr);
    assert!(
        pulled.status.success(),
        "could not pull accepted entries: {diagnostics}"
    );
    assert!(!diagnostics.contains(token));
    assert!(!String::from_utf8_lossy(&pulled.stdout).contains(token));
    let join_identity = decrypt_identity(
        &fs::read(join_dir.join("identity.age")).unwrap(),
        &SecretBytes::new(b"joining-device-passphrase-123"),
    )
    .unwrap();
    assert_eq!(
        decrypt(
            &fs::read(join_dir.join("entries/git-payload.age")).unwrap(),
            &join_identity
        )
        .unwrap(),
        b"git-pairing-fixture"
    );
}

#[test]
fn git_join_unreachable_remote_never_reports_success() {
    let primary = TestVault::new("missing-git-remote");
    let isolated = tempfile::tempdir().unwrap();
    let missing = isolated.path().join("missing.git");
    let token = "ABCDEFGHIJKLMNOPQRSTUV0123456789";
    let output = join_git(
        &primary,
        &isolated.path().join("join"),
        missing.to_str().unwrap(),
        token,
    );
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(diagnostic.contains("clone vault:"), "{diagnostic}");
    assert!(!diagnostic.contains("Join Successful"));
    assert!(!diagnostic.contains(token));
    assert!(output.stdout.is_empty());
}

#[test]
fn device_add_with_pair_flag_and_revoke_flow() {
    let primary = TestVault::new("add-primary");
    primary.write_secret_entry("credential", b"top-secret");

    let primary_pubkey = recipient_string(&primary.identity);
    let token = "0123456789ABCDEF0123456789ABCDEF";
    let qr_data = format!("{token}:{primary_pubkey}");

    let add_dir = std::env::temp_dir().join(format!("sv-add-{}", std::process::id()));
    let _ = fs::remove_dir_all(&add_dir);

    // Run device add --pair on second device
    let add_output = Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("CI", "1")
        .env_remove("SYMVAULT_PASSPHRASE")
        .stdin(test_input(&primary, b"second-device-passphrase-123\n"))
        .env("HOME", &add_dir)
        .env("USERPROFILE", &add_dir)
        .arg("--vault")
        .arg(&add_dir)
        .args([
            "device",
            "add",
            "--pair",
            &qr_data,
            "--name",
            "second-device",
        ])
        .output()
        .unwrap();

    assert!(
        add_output.status.success(),
        "add stderr: {}",
        String::from_utf8_lossy(&add_output.stderr)
    );

    let joined_file = add_dir
        .join(".symvault/pairing")
        .join(format!("{token}-joined.json"));
    assert!(joined_file.exists());
    let joined_bytes = fs::read(&joined_file).unwrap();
    let joined_resp = symvault_sync::parse_join_response(&joined_bytes).unwrap();

    let sec_id_bytes = fs::read(add_dir.join("identity.age")).unwrap();
    let sec_identity = decrypt_identity(
        &sec_id_bytes,
        &SecretBytes::new(b"second-device-passphrase-123"),
    )
    .unwrap();

    // Deliver to primary and accept
    let primary_joined = primary
        .path
        .join(".symvault/pairing")
        .join(format!("{token}-joined.json"));
    fs::copy(&joined_file, &primary_joined).unwrap();

    // Add device to registry on primary so revoke can find it by name
    let dm = DeviceRegistry::new(&primary.path);
    dm.add(Device {
        name: "second-device".to_owned(),
        public_key: joined_resp.public_key.clone(),
        added_at: GoTime::now(),
        last_seen: None,
    })
    .unwrap();

    let accept_output = primary.run(&["device", "accept", token]);
    assert!(accept_output.status.success());

    // Both can decrypt
    let reencrypted = fs::read(primary.path.join("entries/credential.age")).unwrap();
    assert_eq!(decrypt(&reencrypted, &sec_identity).unwrap(), b"top-secret");
    assert_eq!(
        decrypt(&reencrypted, &primary.identity).unwrap(),
        b"top-secret"
    );

    // Revoke second-device with --yes
    let revoke_output = primary.run(&["device", "revoke", "second-device", "--yes"]);
    assert!(
        revoke_output.status.success(),
        "revoke stderr: {}",
        String::from_utf8_lossy(&revoke_output.stderr)
    );

    // Verify removed from registry and recipients.txt
    assert!(dm.get("second-device").unwrap().is_none());
    let recipients_after = fs::read_to_string(primary.path.join("recipients.txt")).unwrap();
    assert!(!recipients_after.contains(&joined_resp.public_key));

    // Verify revoked device can no longer decrypt newly re-encrypted entries
    let post_revoke_entry = fs::read(primary.path.join("entries/credential.age")).unwrap();
    assert!(decrypt(&post_revoke_entry, &sec_identity).is_err());
    assert_eq!(
        decrypt(&post_revoke_entry, &primary.identity).unwrap(),
        b"top-secret"
    );

    let _ = fs::remove_dir_all(&add_dir);
}

#[test]
fn cannot_revoke_current_device() {
    let vault = TestVault::new("self-revoke");
    let dm = DeviceRegistry::new(&vault.path);
    dm.add(Device {
        name: "current-machine".to_owned(),
        public_key: recipient_string(&vault.identity),
        added_at: GoTime::now(),
        last_seen: None,
    })
    .unwrap();

    let output = vault.run(&["device", "revoke", "current-machine", "--yes"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot revoke the current device"));
}

#[test]
fn invalid_pairing_token_format_is_refused() {
    let vault = TestVault::new("invalid-token");
    let output = vault.run(&["device", "accept", "invalid/traversal/token"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid pairing token"));
}

#[cfg(unix)]
#[test]
fn accept_refuses_symlinked_entries_root() {
    let vault = TestVault::new("symlink-entries");
    let real_entries = vault.path.join("real_entries");
    fs::create_dir_all(&real_entries).unwrap();
    fs::remove_dir_all(vault.path.join("entries")).unwrap();
    std::os::unix::fs::symlink(&real_entries, vault.path.join("entries")).unwrap();

    let token = "0123456789ABCDEF0123456789ABCDEF";
    let join_resp = symvault_sync::JoinResponse {
        token: token.to_owned(),
        name: "test-device".to_owned(),
        public_key: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".to_owned(),
        created_at: symvault_sync::GoTime::now(),
    };
    let encoded = symvault_sync::marshal_join_response(&join_resp).unwrap();
    fs::write(
        vault
            .path
            .join(format!(".symvault/pairing/{token}-joined.json")),
        encoded,
    )
    .unwrap();

    let output = vault.run(&["device", "accept", token]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(
        stderr.contains("too many levels")
            || stderr.contains("symbolic link")
            || stderr.contains("symlink"),
        "{stderr}"
    );
}

#[test]
fn accept_refuses_non_directory_entries_root() {
    let vault = TestVault::new("file-entries");
    fs::remove_dir_all(vault.path.join("entries")).unwrap();
    fs::write(vault.path.join("entries"), b"regular file entries").unwrap();

    let token = "0123456789ABCDEF0123456789ABCDEF";
    let join_resp = symvault_sync::JoinResponse {
        token: token.to_owned(),
        name: "test-device".to_owned(),
        public_key: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".to_owned(),
        created_at: symvault_sync::GoTime::now(),
    };
    let encoded = symvault_sync::marshal_join_response(&join_resp).unwrap();
    fs::write(
        vault
            .path
            .join(format!(".symvault/pairing/{token}-joined.json")),
        encoded,
    )
    .unwrap();

    let output = vault.run(&["device", "accept", token]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(stderr.contains("not a directory"), "{stderr}");
}

#[test]
fn environment_unlock_requires_explicit_opt_in() {
    let vault = TestVault::new("env-denied");
    let output = Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("CI", "1")
        .env("HOME", &vault.path)
        .env("USERPROFILE", &vault.path)
        .env("SYMVAULT_PASSPHRASE", &vault.passphrase)
        .env_remove("SYMVAULT_ALLOW_ENV_PASSPHRASE")
        .arg("--vault")
        .arg(&vault.path)
        .args(["device", "pair"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "environment unlock must default-deny"
    );
    assert!(
        fs::read_dir(vault.path.join(".symvault/pairing"))
            .unwrap()
            .next()
            .is_none()
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&vault.passphrase));
}

#[test]
fn explicit_disable_blocks_env_but_touchid_allows_opted_in_fallback() {
    // Every case declares the agent-vault policy too: `device pair` is an
    // `access_grant` now (§5.6) and a `required` gate in CI can never approve.
    for (index, (config, allowed)) in [
        (
            "security:\n  disable_env_passphrase: true\n  allow_env_passphrase: true\n  value_approval: off\n",
            false,
        ),
        ("authMethod: touchid\nsecurity:\n  value_approval: off\n", true),
        ("useTouchID: true\nsecurity:\n  value_approval: off\n", true),
        (
            "vault:\n  authMethod: touchid\nsecurity:\n  value_approval: off\n",
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let vault = TestVault::new(&format!("policy-{index}"));
        fs::write(vault.path.join("config.yaml"), config).unwrap();
        let output = vault.run(&["device", "pair"]);
        assert_eq!(
            output.status.success(),
            allowed,
            "policy {config}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::read_dir(vault.path.join(".symvault/pairing"))
                .unwrap()
                .count(),
            usize::from(allowed)
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains(&vault.passphrase));
    }
}

#[test]
fn configuration_can_explicitly_allow_environment_unlock() {
    let vault = TestVault::new("config-env-allowed");
    fs::write(
        vault.path.join("config.yaml"),
        "security:\n  allow_env_passphrase: true\n  value_approval: off\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("CI", "1")
        .env("HOME", &vault.path)
        .env("USERPROFILE", &vault.path)
        .env("SYMVAULT_PASSPHRASE", &vault.passphrase)
        .env_remove("SYMVAULT_ALLOW_ENV_PASSPHRASE")
        .arg("--vault")
        .arg(&vault.path)
        .args(["device", "pair"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_dir(vault.path.join(".symvault/pairing"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn join_does_not_take_new_device_passphrase_from_environment() {
    let primary = TestVault::new("join-env-only");
    assert!(primary.run(&["device", "pair"]).status.success());
    let pairing_file = fs::read_dir(primary.path.join(".symvault/pairing"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let token = pairing_file.file_stem().unwrap();
    let target = primary.path.join("joining");
    let output = Command::new(env!("CARGO_BIN_EXE_symvault"))
        .env("CI", "1")
        .env("HOME", &primary.path)
        .env("USERPROFILE", &primary.path)
        .env("SYMVAULT_PASSPHRASE", &primary.passphrase)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .arg("--vault")
        .arg(&target)
        .args(["device", "join", "--pairing-file"])
        .arg(pairing_file.as_os_str())
        .arg(token)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!target.join("identity.age").exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("EOF"));
}

#[test]
fn device_list_resolves_environment_and_profile_vaults() {
    let vault = TestVault::new("device-path-resolution");
    let expected = vault.run(&["device", "list", "--json"]);
    assert!(expected.status.success());
    let home = vault.path.join("isolated-home");
    fs::create_dir_all(&home).unwrap();
    let config_home = vault.path.join("test-config");
    fs::create_dir_all(config_home.join("symaira-vault")).unwrap();
    fs::write(
        config_home.join("symaira-vault/config.yaml"),
        format!(
            "profiles:\n  personal:\n    vault: {}\n",
            serde_json::to_string(&vault.path).unwrap()
        ),
    )
    .unwrap();
    for profile in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
        command
            .env("CI", "1")
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("XDG_CONFIG_HOME", &config_home)
            .env_remove("SYMVAULT_PROFILE");
        if profile {
            command
                .env_remove("SYMVAULT_VAULT")
                .args(["--profile", "personal"]);
        } else {
            command.env("SYMVAULT_VAULT", &vault.path);
        }
        let actual = command.args(["device", "list", "--json"]).output().unwrap();
        assert!(
            actual.status.success(),
            "{}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(actual.stdout, expected.stdout);
    }
}
