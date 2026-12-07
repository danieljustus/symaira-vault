#![deny(unsafe_code)]
//! ADR 0005 (#1661): `symvault migrate pq` on a realistic X25519 vault.
//!
//! The acceptance shape is the ADR's: a vault with dozens of entries and
//! several fields per entry migrates, every entry decrypts with the hybrid
//! identity alone, the backup restores to a working X25519 vault, and the
//! current files no longer need the old key.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::collections::BTreeMap;
use std::process::{Command, Output, Stdio};

use symvault_crypto::{
    Argon2idParams, Identity, KeyFamily, SecretBytes, decrypt_identity, encrypt_identity_argon2id,
    generate_hybrid_identity, parse_recipient, recipient_string,
};
use symvault_store::{Entry, Store};

const PASSPHRASE: &str = "correct horse battery staple";

struct Vault {
    root: test_temp_root::TempRoot,
}

impl Vault {
    fn new(label: &str) -> Self {
        Self {
            root: test_temp_root::TempRoot::existing(&format!("symvault-migrate-pq-{label}-")),
        }
    }

    fn home(&self) -> std::path::PathBuf {
        self.root.join("home")
    }

    fn path(&self) -> std::path::PathBuf {
        self.root.join("vault")
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
        command
            .args(args)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("SYMVAULT_VAULT", self.path())
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("NO_COLOR", "1")
            .env_remove("SYMVAULT_PASSPHRASE");
        match stdin {
            Some(text) => {
                use std::io::Write as _;
                command
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = command.spawn().expect("spawn symvault");
                child
                    .stdin
                    .take()
                    .expect("stdin")
                    .write_all(text.as_bytes())
                    .expect("write stdin");
                child.wait_with_output().expect("wait for symvault")
            }
            None => command.output().expect("run symvault"),
        }
    }

    fn init_x25519(&self) {
        let prompts = format!("{PASSPHRASE}\n{PASSPHRASE}\n");
        let output = self.run(&["init", "--recipient-type", "x25519"], Some(&prompts));
        assert!(
            output.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn identity(&self) -> Identity {
        let envelope = std::fs::read(self.path().join("identity.age")).expect("identity.age");
        decrypt_identity(&envelope, &SecretBytes::new(PASSPHRASE.as_bytes()))
            .expect("identity decrypts")
    }

    /// A vault with `count` entries, each in `group/` with several fields.
    fn write_entries(&self, count: usize) -> BTreeMap<String, String> {
        let identity = self.identity();
        assert_eq!(
            identity.family(),
            KeyFamily::X25519,
            "the fixture starts on X25519"
        );
        let store = Store::open(self.path(), &identity).expect("open store");
        let mut secrets = BTreeMap::new();
        for index in 0..count {
            let group = ["personal", "work", "servers", "finance"][index % 4];
            let name = format!("{group}/entry-{index:02}");
            let mut entry = Entry {
                path: name.clone(),
                ..Entry::default()
            };
            entry
                .data
                .insert("password".to_string(), "s3cret-value".into());
            entry.data.insert("username".to_string(), "alice".into());
            entry
                .data
                .insert("url".to_string(), "https://example.com".into());
            entry
                .data
                .insert("notes".to_string(), "purpose: acceptance fixture".into());
            entry.data.insert(
                "otp".to_string(),
                "otpauth://totp/Example?secret=JBSWY3DP".into(),
            );
            secrets.insert(name.clone(), format!("s3cret-value-{index}"));
            // Distinct values per entry make a wrong-key or wrong-file read
            // visible rather than plausibly successful.
            entry
                .data
                .insert("password".to_string(), secrets[&name].clone().into());
            store
                .write_entry(&name, &entry, &identity)
                .expect("write entry");
        }
        secrets
    }

    fn entry_files(&self) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        let mut stack = vec![self.path().join("entries")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read entries") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files.sort();
        files
    }

    fn header(&self, file: &std::path::Path) -> String {
        let bytes = std::fs::read(file).expect("read entry");
        header_text(&bytes)
    }
}

/// The age header of a ciphertext as text: every line up to and including the
/// `--- <mac>` footer.
fn header_text(bytes: &[u8]) -> String {
    let mut end = 0;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        end += line.len();
        if line.starts_with(b"---") {
            break;
        }
    }
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Whether `header` carries a stanza of `kind`.
fn has_stanza(header: &str, kind: &str) -> bool {
    header
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("---"))
        .filter_map(|line| line.strip_prefix("-> "))
        .any(|line| line == kind || line.starts_with(&format!("{kind} ")))
}

#[test]
fn migrates_a_realistic_vault_and_the_backup_restores() {
    let vault = Vault::new("realistic");
    vault.init_x25519();
    let secrets = vault.write_entries(36);

    for file in vault.entry_files() {
        let header = vault.header(&file);
        assert!(
            has_stanza(&header, "X25519"),
            "{} starts on X25519",
            file.display()
        );
    }

    let output = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(
        output.status.success(),
        "migrate pq failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // The primary identity is hybrid, and the old key is kept beside it.
    let hybrid = vault.identity();
    assert_eq!(hybrid.family(), KeyFamily::MlKem768X25519);
    assert!(vault.path().join("identity-legacy.age").is_file());

    // The legacy file holds the pre-migration key, wrapped with the passphrase.
    let legacy_env = std::fs::read(vault.path().join("identity-legacy.age")).expect("legacy");
    let legacy = decrypt_identity(&legacy_env, &SecretBytes::new(PASSPHRASE.as_bytes()))
        .expect("legacy identity decrypts");
    assert_eq!(legacy.family(), KeyFamily::X25519);

    // Every entry carries the hybrid stanza only.
    for file in vault.entry_files() {
        let header = vault.header(&file);
        assert!(
            !has_stanza(&header, "X25519"),
            "{} still has an X25519 stanza",
            file.display()
        );
        assert!(
            has_stanza(&header, "mlkem768x25519"),
            "{} lacks the hybrid stanza:\n{header}",
            file.display()
        );
    }

    // Current files no longer need the X25519 identity: the hybrid key alone
    // lists and reads every entry with its own value.
    let store = Store::open(vault.path(), &hybrid).expect("open with the hybrid identity");
    let listed = store.list(&hybrid).expect("list");
    assert_eq!(listed.len(), secrets.len(), "listed: {listed:?}");
    let session = store.read_session(&hybrid);
    for (name, expected) in &secrets {
        let entry = session.get(name).expect("read entry");
        let password = entry
            .data
            .get("password")
            .expect("password field")
            .expose_secret()
            .as_str()
            .expect("string password")
            .to_owned();
        assert_eq!(&password, expected, "{name} decrypted with the hybrid key");
    }

    // The verified backup restores to a vault the old key still opens.
    let parent = vault.path().parent().expect("parent").to_path_buf();
    let backups: Vec<_> = std::fs::read_dir(&parent)
        .expect("read parent")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("vault-pq-migration-") && name.ends_with(".tar.gz")
                })
        })
        .collect();
    assert_eq!(backups.len(), 1, "one migration backup: {backups:?}");
    let restored_dir = vault.root.join("restored");
    std::fs::create_dir_all(&restored_dir).expect("create restore dir");
    symvault_sync::archive::restore(&backups[0], &restored_dir, false).expect("restore backup");

    let restored_env = std::fs::read(restored_dir.join("identity.age")).expect("restored identity");
    let restored_identity =
        decrypt_identity(&restored_env, &SecretBytes::new(PASSPHRASE.as_bytes()))
            .expect("restored identity decrypts");
    assert_eq!(
        restored_identity.family(),
        KeyFamily::X25519,
        "the backup predates the migration"
    );
    let restored_store =
        Store::open(&restored_dir, &restored_identity).expect("open restored vault");
    assert_eq!(
        restored_store.list(&restored_identity).expect("list").len(),
        secrets.len()
    );
    let restored_session = restored_store.read_session(&restored_identity);
    assert_eq!(
        restored_session
            .get("servers/entry-02")
            .expect("restored entry")
            .data
            .get("password")
            .expect("password")
            .expose_secret()
            .as_str(),
        Some(secrets["servers/entry-02"].as_str())
    );

    // doctor no longer warns about post-quantum readiness, on either stream.
    let doctor = vault.run(&["doctor", "--no-network"], None);
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        !text.contains("Post-quantum readiness"),
        "migrated vault still warns:\n{text}"
    );
    let stderr = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        !stderr.contains("Post-quantum readiness"),
        "migrated vault still warns on stderr:\n{stderr}"
    );
}

/// The state a crash between the identity swap and the re-encryption leaves:
/// `identity.age` is hybrid, `identity-legacy.age` holds the old key, and every
/// entry is still classic. Built with the library, not by the command.
fn leave_the_identity_swap_behind(vault: &Vault) -> String {
    let secret = SecretBytes::new(PASSPHRASE.as_bytes());
    let old = vault.identity();
    assert_eq!(old.family(), KeyFamily::X25519);
    let hybrid = generate_hybrid_identity();
    let hybrid_text = String::from_utf8(
        symvault_crypto::identity_string(&hybrid)
            .as_bytes()
            .to_vec(),
    )
    .expect("hybrid identity text");
    std::fs::write(
        vault.path().join("identity-legacy.age"),
        encrypt_identity_argon2id(&old, &secret, Argon2idParams::default()).expect("legacy"),
    )
    .expect("write legacy identity");
    std::fs::write(
        vault.path().join("identity.age"),
        encrypt_identity_argon2id(&hybrid, &secret, Argon2idParams::default()).expect("hybrid"),
    )
    .expect("write identity");
    hybrid_text
}

/// ADR 0005 review: a rerun must finish a half-migrated vault instead of
/// reporting "already migrated" from the identity alone.
#[test]
fn resumes_after_a_crash_between_the_identity_swap_and_re_encryption() {
    let vault = Vault::new("resume-swap");
    vault.init_x25519();
    let secrets = vault.write_entries(3);
    for file in vault.entry_files() {
        assert!(has_stanza(&vault.header(&file), "X25519"));
    }

    leave_the_identity_swap_behind(&vault);
    let swapped_identity = std::fs::read(vault.path().join("identity.age")).expect("identity");

    let output = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(
        output.status.success(),
        "resume failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("No migration is needed"),
        "the half-migrated vault was reported as migrated: {stdout}"
    );
    assert!(stdout.contains("Re-encrypted 3 entries"), "{stdout}");

    // The hybrid key is the one from the interrupted run, not a third identity.
    assert_eq!(
        std::fs::read(vault.path().join("identity.age")).expect("identity"),
        swapped_identity,
        "a resume must keep the identity the interrupted run installed"
    );
    for file in vault.entry_files() {
        let header = vault.header(&file);
        assert!(
            has_stanza(&header, "mlkem768x25519"),
            "{} was not resumed:\n{header}",
            file.display()
        );
        assert!(!has_stanza(&header, "X25519"), "{}", file.display());
    }

    // Everything is readable through the hybrid identity alone.
    let hybrid = vault.identity();
    assert_eq!(hybrid.family(), KeyFamily::MlKem768X25519);
    let store = Store::open(vault.path(), &hybrid).expect("open");
    let session = store.read_session(&hybrid);
    for (name, expected) in &secrets {
        assert_eq!(
            session
                .get(name)
                .expect("read")
                .data
                .get("password")
                .expect("password")
                .expose_secret()
                .as_str(),
            Some(expected.as_str())
        );
    }
}

/// A rerun after an error inside the re-encryption step — here an unreadable
/// entry — must leave a state the next run finishes, and the second run must
/// actually complete it.
#[test]
fn an_error_mid_run_leaves_a_resumable_state() {
    let vault = Vault::new("resume-error");
    vault.init_x25519();
    vault.write_entries(2);
    // A readable but undecryptable entry makes the re-encryption step fail
    // after the identity files are already written — the crash shape the
    // resume path exists for.
    let broken = vault.path().join("entries/work/entry-01.age");
    std::fs::write(&broken, b"not an age file\n").expect("broken entry");

    let output = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(
        !output.status.success(),
        "the run must fail on the broken entry"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("re-encrypt entries"), "{stderr}");
    // The interrupt happened after the identity swap, on disk.
    assert_eq!(vault.identity().family(), KeyFamily::MlKem768X25519);
    assert!(vault.path().join("identity-legacy.age").is_file());

    // The operator replaces the bad file with a classic entry, which is what a
    // restored or pre-migration writer leaves.
    let secret = SecretBytes::new(PASSPHRASE.as_bytes());
    let legacy_env = std::fs::read(vault.path().join("identity-legacy.age")).expect("legacy");
    let x25519 = decrypt_identity(&legacy_env, &secret).expect("legacy identity");
    let x25519_recipient = parse_recipient(&recipient_string(&x25519)).expect("recipient");
    let replacement =
        symvault_crypto::encrypt(b"replacement", &[x25519_recipient]).expect("classic entry");
    std::fs::write(&broken, replacement).expect("write replacement");

    let retry = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(
        retry.status.success(),
        "retry failed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    for file in vault.entry_files() {
        let header = vault.header(&file);
        assert!(has_stanza(&header, "mlkem768x25519"), "{}", file.display());
        assert!(!has_stanza(&header, "X25519"), "{}", file.display());
    }
}

/// Adopting an entry written before the migration back to X25519 (the shape a
/// rolled-back state has) is what the resume path re-encrypts.
#[test]
fn resumes_after_one_entry_is_still_classic() {
    let vault = Vault::new("resume-one");
    vault.init_x25519();
    vault.write_entries(3);
    let output = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(output.status.success());

    // Roll one entry back to the legacy key, as a pre-migration writer or a
    // restored file would leave it.
    let secret = SecretBytes::new(PASSPHRASE.as_bytes());
    let hybrid = vault.identity();
    let legacy_env = std::fs::read(vault.path().join("identity-legacy.age")).expect("legacy");
    let x25519 = decrypt_identity(&legacy_env, &secret).expect("legacy identity");
    let x25519_recipient = parse_recipient(&recipient_string(&x25519)).expect("recipient");
    let combined = hybrid.with_legacy(x25519);
    let target = vault.path().join("entries/personal/entry-00.age");
    let raw = std::fs::read(&target).expect("entry");
    let plaintext = symvault_crypto::decrypt(&raw, &combined).expect("decrypt");
    let classic = symvault_crypto::encrypt(&plaintext, &[x25519_recipient]).expect("encrypt");
    std::fs::write(&target, &classic).expect("write classic entry");
    assert!(has_stanza(&vault.header(&target), "X25519"));

    let retry = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(
        retry.status.success(),
        "resume failed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let header = vault.header(&target);
    assert!(has_stanza(&header, "mlkem768x25519"), "{header}");
    assert!(!has_stanza(&header, "X25519"), "{header}");
    // The rolled-back value survived the resume.
    let store = Store::open(vault.path(), &vault.identity()).expect("open");
    assert!(
        store
            .read_session(&vault.identity())
            .get("personal/entry-00")
            .expect("read")
            .data
            .get("password")
            .expect("password")
            .expose_secret()
            .as_str()
            .is_some_and(|value| value.starts_with("s3cret-value-"))
    );
}

#[test]
fn dry_run_writes_nothing() {
    let vault = Vault::new("dry-run");
    vault.init_x25519();
    vault.write_entries(4);

    let before = tree_state(&vault.path());
    let output = vault.run(
        &["migrate", "pq", "--dry-run"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(
        output.status.success(),
        "dry run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Would re-encrypt 4 entries"), "{stdout}");
    assert_eq!(before, tree_state(&vault.path()), "dry run wrote nothing");
    assert!(!vault.path().join("identity-legacy.age").exists());
    let parent = vault.path().parent().expect("parent").to_path_buf();
    assert!(
        !std::fs::read_dir(&parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .any(|path| path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains("-pq-migration-"))),
        "dry run took a backup"
    );
}

#[test]
fn refuses_x25519_device_recipients() {
    let vault = Vault::new("mixed");
    vault.init_x25519();
    vault.write_entries(3);

    // A device recipient generated at runtime — never a literal in the tree.
    let device = recipient_string(&symvault_crypto::generate_identity());
    std::fs::write(
        vault.path().join("recipients.txt"),
        format!("# paired device\n{device}\n"),
    )
    .expect("write recipients.txt");

    let output = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(!output.status.success(), "mixed family must be refused");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to migrate"), "{stderr}");
    assert!(stderr.contains("X25519 recipient"), "{stderr}");

    // Nothing changed: still an X25519 vault without a legacy file.
    assert_eq!(vault.identity().family(), KeyFamily::X25519);
    assert!(!vault.path().join("identity-legacy.age").exists());
}

#[test]
fn refuses_a_pseudonymized_layout() {
    let vault = Vault::new("pseudonymized");
    vault.init_x25519();
    vault.write_entries(2);

    let set = vault.run(&["config", "set", "vault.pseudonymize_paths", "true"], None);
    assert!(
        set.status.success(),
        "config set failed: {}",
        String::from_utf8_lossy(&set.stderr)
    );

    let output = vault.run(
        &["migrate", "pq", "--yes"],
        Some(&format!("{PASSPHRASE}\n")),
    );
    assert!(!output.status.success(), "pseudonymized layout is refused");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("pseudonymized storage paths"), "{stderr}");
    assert_eq!(vault.identity().family(), KeyFamily::X25519);
}

/// Every regular file under `root` with its SHA-256, sorted by path. Cheap
/// fingerprint for "this command wrote nothing".
fn tree_state(root: &std::path::Path) -> Vec<(String, String)> {
    use sha2::{Digest, Sha256};
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read tree") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let bytes = std::fs::read(&path).expect("read file");
            let digest = Sha256::digest(&bytes);
            let relative = path
                .strip_prefix(root)
                .expect("relative")
                .to_string_lossy()
                .into_owned();
            let hex = digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            out.push((relative, hex));
        }
    }
    out.sort();
    out
}
