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

use symvault_crypto::{Identity, KeyFamily, SecretBytes, decrypt_identity, recipient_string};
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

    // doctor no longer warns about post-quantum readiness.
    let doctor = vault.run(&["doctor", "--no-network"], None);
    let text = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        !text.contains("Post-quantum readiness"),
        "migrated vault still warns:\n{text}"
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
