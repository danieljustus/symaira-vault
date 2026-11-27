//! Standalone and child-owned broker share one runtime and credential boundary.
//!
//! The broker is human-started and CLI-only (design §5.8): one `broker`
//! approval covers the host and template set and every credential entry that
//! exists at grant time, for at most fifteen minutes. Every injection re-checks
//! its entry against that approval — a changed entry stops the injection
//! (`broker.drift`) instead of re-prompting — and writes `broker.injected`
//! fail-closed, so an injection the audit trail cannot record never happens.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    net::{TcpListener, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use symvault_core::gate::ApprovedCall;
use symvault_crypto::Identity;
use symvault_mcp::broker::{BrokerAuthorization, BrokerRefusal, EgressBroker, EgressOptions};
use symvault_store::Store;

/// The longest a broker approval stays valid (design §5.8).
pub(crate) const BROKER_APPROVAL_TTL: Duration = Duration::from_secs(15 * 60);

struct PreparedBroker<'a> {
    broker: EgressBroker<'a>,
    listener: TcpListener,
    environment: BTreeMap<String, String>,
    ca_directory: tempfile::TempDir,
}

/// One broker instance's approval: the call, its window and the audit rows.
struct CliBrokerAuthorization {
    vault: PathBuf,
    call: ApprovedCall,
    expires: Instant,
}

impl BrokerAuthorization for CliBrokerAuthorization {
    fn authorize_injection(&self, path: &str, ciphertext: &[u8]) -> Result<(), BrokerRefusal> {
        if Instant::now() > self.expires {
            let _ = crate::value_gate::record_action(
                &self.vault,
                "broker.refused",
                path,
                false,
                "approval expired",
            );
            return Err(BrokerRefusal::Expired);
        }
        match self.call.version_of(path) {
            None => {
                let _ = crate::value_gate::record_action(
                    &self.vault,
                    "broker.refused",
                    path,
                    false,
                    "no approval for this credential",
                );
                Err(BrokerRefusal::Unapproved)
            }
            Some(token) if token.matches_ciphertext(ciphertext) => Ok(()),
            Some(_) => {
                let _ = crate::value_gate::record_action(
                    &self.vault,
                    "broker.drift",
                    path,
                    false,
                    "credential changed since approval",
                );
                Err(BrokerRefusal::Drift)
            }
        }
    }

    fn release_injection(
        &self,
        path: &str,
        ciphertext: &[u8],
        store: &Store,
        identity: &Identity,
    ) -> Result<symvault_store::Entry, BrokerRefusal> {
        self.authorize_injection(path, ciphertext)?;
        // `release` compares the entry's current bytes to the version token
        // that was approved (and just checked) before decrypting them. A swap
        // in between returns `entry_changed` with no plaintext.
        #[cfg(test)]
        crate::release_fault_tests::before_read();
        store
            .release(&self.call, path, identity)
            .map_err(|error| match error {
                symvault_store::StoreError::ApprovedEntryChanged(_) => {
                    // The re-check above saw approved bytes; this later read did
                    // not. Record the narrowed race itself, not just a generic
                    // release error (int8 re-review I1-R).
                    let _ = crate::value_gate::record_action(
                        &self.vault,
                        "broker.drift",
                        path,
                        false,
                        "credential changed between approval check and release",
                    );
                    BrokerRefusal::Drift
                }
                _ => BrokerRefusal::Release,
            })
    }

    fn record_injection(&self, path: &str) -> Result<(), String> {
        crate::value_gate::record_action(&self.vault, "broker.injected", path, true, "")
    }
}

/// Asks for the one `broker` approval and returns the broker's authorization.
///
/// The manifest binds the template selection and the strict/passthrough
/// statements, plus every credential entry that exists now — an entry created
/// later is not covered and is refused until the broker is restarted.
fn authorize_broker<'a>(
    root: &'a Path,
    store: &'a Store,
    identity: &'a Identity,
    strict: bool,
    passthrough: &[String],
    templates: Option<Vec<String>>,
) -> Result<Arc<CliBrokerAuthorization>, String> {
    // Go validates the template selection before it starts anything, and its
    // message is what the operator sees: no prefix here.
    let names = symvault_mcp::broker::template_names(root, templates.as_deref())?;
    let candidates = symvault_mcp::broker::credential_paths(root, templates.as_deref())?;
    let mut entries = Vec::new();
    for path in candidates {
        if let Ok(Some(bytes)) = store.ciphertext(&path, identity) {
            entries.push((path, bytes));
        }
    }
    let template_text = names.join(",");
    let passthrough_text = passthrough.join(",");
    let strict_text = if strict { "strict" } else { "permissive" };
    let mut statements: Vec<(&str, Vec<u8>)> = vec![
        ("templates", template_text.clone().into_bytes()),
        ("passthrough", passthrough_text.clone().into_bytes()),
        ("mode", strict_text.as_bytes().to_vec()),
    ];
    if entries.is_empty() {
        // A broker with no credential entry has nothing to approve; binding the
        // statements alone still records which host set the person started.
        statements.push(("credentials", b"none".to_vec()));
    }
    let signed: Vec<(&str, &[u8])> = statements
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    let referenced: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let manifest = symvault_core::gate::access_grant(&symvault_core::gate::AccessGrant {
        subject: symvault_core::gate::GrantSubject::AgentName("egress-broker"),
        registry: None,
        reencrypted: &referenced,
        statements: &signed,
    })
    .map_err(|error| crate::value_gate::gate_failure(root, error))?;
    let templates_note = format!("Templates: {template_text}");
    let passthrough_note = format!("Passthrough: {passthrough_text}");
    let mut prompt = crate::value_gate::PromptSpec::new()
        .path("broker")
        .reason("run the egress broker with these credentials for 15 minutes")
        .note(templates_note.as_str())
        .note(passthrough_note.as_str());
    if entries.is_empty() {
        prompt = prompt.note("No credential entry exists yet: nothing is injected");
    }
    let approval = crate::value_gate::ManifestApproval::for_store(root, store, identity);
    let mut snapshot = crate::value_gate::VaultSnapshot::entries(
        store,
        identity,
        entries.iter().map(|(path, _)| path.clone()).collect(),
    );
    let call = approval
        .authorize(&manifest, &mut snapshot, &prompt)
        .map_err(|error| crate::value_gate::gate_failure(root, error))?;
    Ok(Arc::new(CliBrokerAuthorization {
        vault: root.to_path_buf(),
        call,
        expires: Instant::now() + BROKER_APPROVAL_TTL,
    }))
}

/// Reads the repeatable, comma-separated template selection of `--templates` /
/// `--broker-templates`. `None` means the flag was not given (every template
/// applies). Names are plain identifiers, so there is no CSV quoting; an empty
/// element is an error rather than a silently ignored one.
pub(crate) fn parse_templates(
    flag: &str,
    occurrences: &[String],
) -> Result<Option<Vec<String>>, String> {
    if occurrences.is_empty() {
        return Ok(None);
    }
    let mut names = Vec::new();
    for name in occurrences.iter().flat_map(|value| value.split(',')) {
        let name = name.trim();
        if name.is_empty() {
            return Err(format!("{flag}: template names must not be empty"));
        }
        if !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    Ok(Some(names))
}

fn prepare<'a>(
    root: &'a Path,
    store: &'a Store,
    identity: &'a Identity,
    addr: &str,
    strict: bool,
    passthrough: &[String],
    templates: Option<Vec<String>>,
) -> Result<PreparedBroker<'a>, String> {
    // One `broker` approval before the listener exists (design §5.8); the
    // broker then re-checks every injection against it for at most 15 minutes.
    let authorization = authorize_broker(
        root,
        store,
        identity,
        strict,
        passthrough,
        templates.clone(),
    )?;
    let broker = EgressBroker::new(
        root,
        store,
        identity,
        EgressOptions {
            strict,
            passthrough: passthrough.to_vec(),
            templates,
            authorization: Some(authorization),
            ..EgressOptions::default()
        },
    )?;
    let addresses = addr
        .to_socket_addrs()
        .map_err(|_| "listen: invalid broker address")?
        .take(33)
        .collect::<Vec<_>>();
    if addresses.is_empty()
        || addresses.len() > 32
        || addresses.iter().any(|a| !a.ip().is_loopback())
    {
        return Err("listen: broker address must be loopback".into());
    }
    let listener = TcpListener::bind(addresses.as_slice())
        .map_err(|_| "listen: cannot bind broker address")?;
    let proxy = format!(
        "http://{}",
        listener
            .local_addr()
            .map_err(|_| "inspect broker address")?
    );
    // Concurrent brokers must never replace another live instance's CA. Only
    // the public certificate is written; the key stays in the owned runtime.
    //
    // Residual (CLI-007): the signal handler that removes this directory needs
    // its path, so it can only be installed after the directory exists. A
    // catchable signal in that short window (before `process_signals::install`
    // in the caller) takes the default action and leaves the directory behind,
    // exactly like SIGKILL at any time. Closing it would need a pre-chosen
    // name or a shared cleanup slot and is not worth the added machinery for a
    // public-certificate-only directory.
    let mut ca_directory_builder = tempfile::Builder::new();
    ca_directory_builder.prefix(".broker-ca-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ca_directory_builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let ca_directory = ca_directory_builder
        .tempdir_in(root)
        .map_err(|_| "create broker CA directory")?;
    let ca = ca_directory.path().join("broker-ca.pem");
    symvault_sync::safeio::write_atomic(&ca, broker.ca_pem().as_bytes())
        .map_err(|_| "write CA certificate")?;
    let ca = ca.to_str().ok_or("broker CA path is not UTF-8")?.to_owned();
    let environment = BTreeMap::from([
        ("HTTPS_PROXY".into(), proxy.clone()),
        ("HTTP_PROXY".into(), proxy),
        ("SSL_CERT_FILE".into(), ca.clone()),
        ("NODE_EXTRA_CA_CERTS".into(), ca.clone()),
        ("REQUESTS_CA_BUNDLE".into(), ca),
        ("NO_PROXY".into(), "127.0.0.1,localhost".into()),
    ]);
    Ok(PreparedBroker {
        broker,
        listener,
        environment,
        ca_directory,
    })
}

fn finish_ca<T>(result: Result<T, String>, ca_directory: tempfile::TempDir) -> Result<T, String> {
    let cleanup = ca_directory
        .close()
        .map_err(|_| "remove broker public CA directory".to_owned());
    result.and_then(|value| cleanup.map(|()| value))
}

pub(crate) fn with_broker<T: Send>(
    root: &Path,
    store: &Store,
    identity: &Identity,
    strict: bool,
    passthrough: &[String],
    templates: Option<Vec<String>>,
    action: impl FnOnce(BTreeMap<String, String>) -> Result<T, String>,
) -> Result<T, String> {
    let PreparedBroker {
        broker,
        listener,
        environment,
        ca_directory,
    } = prepare(
        root,
        store,
        identity,
        "127.0.0.1:0",
        strict,
        passthrough,
        templates,
    )
    .map_err(|error| {
        // A gate refusal is already reported with its own exit class (§5.3).
        if error.starts_with(crate::REPORTED_PREFIX) {
            error
        } else {
            format!("start broker: {error}")
        }
    })?;
    // Go subscribes nothing here, so a signal ends `run --broker` by the signal;
    // only the per-instance CA directory must not outlive that death.
    crate::process_signals::install(Some(ca_directory.path().to_path_buf()), None)
        .map_err(|error| format!("start broker: {error}"))?;
    finish_ca(
        broker.with_running(listener, || action(environment)),
        ca_directory,
    )
}

pub(crate) fn run(
    root: &Path,
    store: &Store,
    identity: &Identity,
    addr: &str,
    strict: bool,
    passthrough: &[String],
    templates: Option<Vec<String>>,
) -> Result<(), String> {
    let PreparedBroker {
        broker,
        listener,
        environment,
        ca_directory,
    } = prepare(
        root,
        store,
        identity,
        addr,
        strict,
        passthrough,
        templates.clone(),
    )?;
    let hosts = passthrough;
    let (sender, receiver) = mpsc::channel();
    let stop = broker.shutdown();
    crate::process_signals::install(
        Some(ca_directory.path().to_path_buf()),
        Some(Box::new(move || {
            let _ = stop.cancel();
            let _ = sender.send(());
        })),
    )
    .map_err(|_| "register broker stop handler")?;
    println!(
        "Symaira Vault egress broker listening on {}",
        environment["HTTPS_PROXY"]
    );
    println!("CA certificate written to {}", environment["SSL_CERT_FILE"]);
    println!("Export the following in the agent's environment:");
    for key in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "NO_PROXY",
    ] {
        println!("  {key}={}", environment[key]);
    }
    if strict {
        println!("Strict mode: requests to hosts without a template are rejected with 403.");
    }
    if let Some(templates) = &templates {
        println!(
            "Template restriction: credentials are injected only for [{}]; other template hosts are treated as hosts without a template.",
            templates.join(" ")
        );
    }
    if !hosts.is_empty() {
        println!(
            "Passthrough hosts (no TLS interception): [{}]",
            hosts.join(" ")
        );
    }
    io::stdout().flush().map_err(|_| "flush broker startup")?;
    let result = broker.with_running(listener, || {
        loop {
            match receiver.recv_timeout(Duration::from_millis(25)) {
                Ok(()) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("broker stop handler disconnected".into());
                }
                Err(mpsc::RecvTimeoutError::Timeout) if broker.is_stopping() => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    });
    finish_ca(result, ca_directory)
}

#[cfg(test)]
mod bound_release_tests {
    use super::*;
    use crate::value_gate::{ManifestApproval, PromptSpec, VaultSnapshot};
    use serde_json::json;
    use std::fs;
    use symvault_core::gate::{AccessGrant, GrantSubject, access_grant};
    use symvault_store::EntryData;

    fn approved_broker(
        root: &Path,
        store: &Store,
        identity: &Identity,
        path: &str,
    ) -> Arc<CliBrokerAuthorization> {
        let ciphertext = store
            .ciphertext(path, identity)
            .expect("ciphertext")
            .expect("entry exists");
        let manifest = access_grant(&AccessGrant {
            subject: GrantSubject::AgentName("egress-broker"),
            registry: None,
            reencrypted: &[(path, ciphertext.as_slice())],
            statements: &[
                ("templates", b"fixture".as_slice()),
                ("passthrough", b"".as_slice()),
                ("mode", b"permissive".as_slice()),
            ],
        })
        .expect("manifest");
        let mut snapshot = VaultSnapshot::entries(store, identity, vec![path.to_owned()]);
        let call = ManifestApproval::for_store(root, store, identity)
            .authorize(
                &manifest,
                &mut snapshot,
                &PromptSpec::new().path("broker").reason("test approval"),
            )
            .expect("approval");
        Arc::new(CliBrokerAuthorization {
            vault: root.to_path_buf(),
            call,
            expires: Instant::now() + BROKER_APPROVAL_TTL,
        })
    }

    fn vault() -> (tempfile::TempDir, Identity, Store) {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(
            root.path().join("config.yaml"),
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .expect("config");
        fs::write(root.path().join("identity.age"), b"test layout marker").expect("identity");
        fs::create_dir(root.path().join("entries")).expect("entries");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root.path()),
            &identity,
        )
        .expect("store");
        let entry = symvault_store::Entry {
            data: EntryData::from([("credential".to_owned(), json!("i1-original-canary"))]),
            ..symvault_store::Entry::default()
        };
        store
            .write_entry("fixture", &entry, &identity)
            .expect("write");
        (root, identity, store)
    }

    #[test]
    fn a_replaced_entry_is_not_decrypted_after_broker_approval() {
        let (root, identity, store) = vault();
        let authorization = approved_broker(root.path(), &store, &identity, "fixture");
        let approved = store
            .ciphertext("fixture", &identity)
            .expect("ciphertext")
            .expect("entry exists");
        authorization
            .authorize_injection("fixture", &approved)
            .expect("positive control: approved bytes still match");
        let positive = authorization
            .release_injection("fixture", &approved, &store, &identity)
            .expect("positive control: approved release");
        assert_eq!(
            positive
                .data
                .get("credential")
                .map(|value| value.expose_secret().to_string()),
            Some("\"i1-original-canary\"".to_owned())
        );

        store
            .write_entry(
                "fixture",
                &symvault_store::Entry {
                    data: EntryData::from([(
                        "credential".to_owned(),
                        json!("i1-replacement-canary"),
                    )]),
                    ..symvault_store::Entry::default()
                },
                &identity,
            )
            .expect("replace after approval");

        let refused = authorization.release_injection("fixture", &approved, &store, &identity);
        assert!(
            matches!(refused, Err(BrokerRefusal::Drift)),
            "a swapped entry must be entry_changed, not released: {refused:?}"
        );
    }

    /// int8 re-review I1-R: the narrow race between the approval re-check and
    /// the bound release must be refused *and* audited as `broker.drift`.
    #[test]
    fn a_release_race_writes_a_broker_drift_audit_row() {
        let (root, identity, store) = vault();
        let authorization = approved_broker(root.path(), &store, &identity, "fixture");
        let approved = store
            .ciphertext("fixture", &identity)
            .expect("ciphertext")
            .expect("entry exists");
        let other = symvault_store::Entry {
            data: EntryData::from([("credential".to_owned(), json!("i1-race-replacement"))]),
            ..symvault_store::Entry::default()
        };
        store
            .write_entry("replacement", &other, &identity)
            .expect("write replacement");
        let replacement = store
            .ciphertext("replacement", &identity)
            .expect("replacement ciphertext")
            .expect("replacement exists");
        let target = store
            .configured_entry_path("fixture", &identity)
            .expect("target path");
        crate::release_fault_tests::arm(move || {
            fs::write(&target, &replacement).expect("swap between check and release");
        });

        let refused = authorization.release_injection("fixture", &approved, &store, &identity);
        assert!(
            matches!(refused, Err(BrokerRefusal::Drift)),
            "a post-check swap must be drift: {refused:?}"
        );
        let audit = fs::read_to_string(root.path().join("audit-symvault.log")).unwrap_or_default();
        assert!(
            audit.lines().any(|row| row.contains("broker.drift")),
            "the post-check race must be audited: {audit}"
        );
    }
}
