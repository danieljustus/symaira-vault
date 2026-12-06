#![deny(unsafe_code)]
//! ADR 0005 (#1661): a new vault is post-quantum hybrid, an existing X25519
//! vault keeps working, and the compatibility switch still produces the classic
//! family for frozen Go-oracle replays.

#[path = "support/temp_root.rs"]
mod test_temp_root;

use std::process::{Command, Output, Stdio};

use symvault_crypto::{Identity, KeyFamily, SecretBytes, decrypt_identity};
use symvault_store::{Entry, Store};

const PASSPHRASE: &str = "correct horse battery staple";

struct Vault {
    root: test_temp_root::TempRoot,
}

impl Vault {
    fn new(label: &str) -> Self {
        Self {
            root: test_temp_root::TempRoot::existing(&format!("symvault-pq-{label}-")),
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
                    .expect("write passphrase");
                child.wait_with_output().expect("wait for symvault")
            }
            None => command.output().expect("run symvault"),
        }
    }

    fn init(&self, extra: &[&str]) {
        let prompts = format!("{PASSPHRASE}\n{PASSPHRASE}\n");
        let mut args = vec!["init"];
        args.extend_from_slice(extra);
        let output = self.run(&args, Some(&prompts));
        assert!(
            output.status.success(),
            "init {extra:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The on-disk identity, unwrapped with the vault passphrase.
    fn identity(&self) -> Identity {
        let envelope = std::fs::read(self.path().join("identity.age")).expect("identity.age");
        decrypt_identity(&envelope, &SecretBytes::new(PASSPHRASE.as_bytes()))
            .expect("identity decrypts")
    }

    fn write_entry(&self, identity: &Identity, name: &str) -> String {
        let store = Store::open(self.path(), identity).expect("open store");
        let mut entry = Entry {
            path: name.to_owned(),
            ..Entry::default()
        };
        entry
            .data
            .insert("password".to_string(), "s3cret-value".into());
        entry.data.insert("username".to_string(), "alice".into());
        store
            .write_entry(name, &entry, identity)
            .expect("write entry");
        let relative = format!("entries/{name}.age");
        let bytes = std::fs::read(self.path().join(&relative))
            .unwrap_or_else(|error| panic!("read {relative}: {error}"));
        header_text(&bytes)
    }
}

/// The age header of a ciphertext as text: every line up to and including the
/// `--- <mac>` footer. The payload after it is binary.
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

/// The recipient stanzas of an age header, in file order, without grease.
fn stanza_tags(header: &str) -> Vec<String> {
    header
        .lines()
        .take_while(|line| !line.starts_with("---"))
        .filter_map(|line| line.strip_prefix("-> "))
        .map(|rest| rest.split(' ').next().unwrap_or_default().to_owned())
        .filter(|tag| !tag.ends_with("-grease"))
        .collect()
}

#[test]
fn a_new_vault_writes_only_hybrid_stanzas_and_reads_them_back() {
    let vault = Vault::new("default");
    vault.init(&[]);

    let identity = vault.identity();
    assert_eq!(identity.family(), KeyFamily::MlKem768X25519);
    let recipient = symvault_crypto::recipient_string(&identity);
    assert!(
        recipient.starts_with("age1pq1"),
        "hybrid recipient expected, got {recipient}"
    );
    assert!(
        symvault_crypto::identity_string(&identity)
            .as_bytes()
            .starts_with(b"AGE-SECRET-KEY-PQ-1")
    );

    let header = vault.write_entry(&identity, "mail/personal");
    assert_eq!(stanza_tags(&header), vec!["mlkem768x25519".to_owned()]);
    assert!(
        !header.contains("-> X25519 "),
        "a hybrid entry must not carry a classic stanza: {header}"
    );

    let store = Store::open(vault.path(), &identity).expect("reopen store");
    let read = store.get("mail/personal", &identity).expect("read entry");
    assert_eq!(
        read.data
            .get("password")
            .expect("password field")
            .expose_secret(),
        &serde_json::Value::String("s3cret-value".to_owned())
    );
}

#[test]
fn an_existing_x25519_vault_still_reads_through_the_compatibility_switch() {
    let vault = Vault::new("legacy");
    vault.init(&["--recipient-type", "x25519"]);

    let identity = vault.identity();
    assert_eq!(identity.family(), KeyFamily::X25519);
    let recipient = symvault_crypto::recipient_string(&identity);
    assert!(recipient.starts_with("age1") && !recipient.starts_with("age1pq1"));

    let header = vault.write_entry(&identity, "classic/entry");
    assert_eq!(stanza_tags(&header), vec!["X25519".to_owned()]);

    let store = Store::open(vault.path(), &identity).expect("reopen store");
    let read = store.get("classic/entry", &identity).expect("read entry");
    assert_eq!(read.path, "classic/entry");
}

#[test]
fn the_hybrid_and_classic_identities_do_not_decrypt_each_other() {
    let hybrid = symvault_crypto::generate_hybrid_identity();
    let classic = symvault_crypto::generate_identity();
    let hybrid_recipient =
        symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(&hybrid))
            .expect("hybrid recipient");
    let classic_recipient =
        symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(&classic))
            .expect("classic recipient");

    let hybrid_entry =
        symvault_crypto::encrypt(b"hybrid", &[hybrid_recipient]).expect("encrypt hybrid");
    let classic_entry =
        symvault_crypto::encrypt(b"classic", &[classic_recipient]).expect("encrypt classic");

    assert_eq!(
        symvault_crypto::decrypt(&hybrid_entry, &hybrid).expect("hybrid decrypt"),
        b"hybrid"
    );
    assert!(
        symvault_crypto::decrypt(&hybrid_entry, &classic).is_err(),
        "the classic identity must not open a hybrid entry"
    );
    assert!(
        symvault_crypto::decrypt(&classic_entry, &hybrid).is_err(),
        "the hybrid identity must not open a classic entry without its legacy key"
    );
}
