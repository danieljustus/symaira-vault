//! Vault entry export for the user-facing CLI.
//!
//! The dispatcher supplies confirmation, unlock, and audit callbacks. Keeping
//! those boundaries injectable lets the export contract be tested without a
//! real keychain while preserving the production order: warn and confirm,
//! unlock, list entries, read the approved snapshots, record the fail-closed
//! `released` row, write output, then record the audit event. Approval drift
//! must not create or truncate the destination.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
};

use symvault_core::gate::ApprovedCall;
use symvault_crypto::Identity;
use symvault_sync::export::{self, ExportEntry};

use symvault_store::audit::{self, LogEntry, RotationConfig};
use symvault_sync::GoTime;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportFormat {
    Csv,
    Json,
}

impl ExportFormat {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "csv" => Ok(Self::Csv),
            "json" => Ok(Self::Json),
            other => Err(format!("unsupported export format: {other}")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportOptions {
    pub format: ExportFormat,
    pub mapping: BTreeMap<String, String>,
    pub output: Option<std::path::PathBuf>,
    pub yes: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportResult {
    pub entries: usize,
    pub wrote_output: bool,
    pub canceled: bool,
}

/// Records the successful export through the production Go-compatible keyring
/// adapter. The CLI's runtime factory owns the native keyring and fallback
/// policy; this child module only supplies the audit event.
pub(crate) fn audit_export(
    vault: &Path,
    keyring: &dyn symvault_core::session::Keyring,
) -> Result<(), String> {
    let mut logger =
        audit::open_with_keyring("symvault", vault, keyring, RotationConfig::default())
            .map_err(|error| format!("open audit log: {error}"))?;
    logger
        .append(LogEntry {
            timestamp: go_timestamp_seconds(),
            // Go builds the logger as audit.New("symvault", ...) (the file name)
            // but never sets LogEntry.Agent, so the record's agent is empty.
            agent: String::new(),
            action: "export".to_owned(),
            ok: true,
            ..LogEntry::default()
        })
        .map_err(|error| format!("write audit log: {error}"))
}

pub(crate) fn go_timestamp_seconds() -> String {
    let value = GoTime::now().to_rfc3339_nano();
    value
        .find('.')
        .map(|index| {
            let suffix = value[index..]
                .find('Z')
                .map_or(value.len(), |offset| index + offset);
            format!("{}{}", &value[..index], &value[suffix..])
        })
        .unwrap_or(value)
}

pub use symvault_sync::importer::parse_mapping;

/// Renders the same JSON or CSV byte contract as the sync exporter.
///
/// The shared formatters own mapping order and attachment handling.
pub fn render(
    format: ExportFormat,
    entries: &[ExportEntry],
    mapping: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    match format {
        ExportFormat::Json => export::json_with_mapping(&mut output, entries, mapping),
        ExportFormat::Csv => export::csv_with_mapping(&mut output, entries, mapping, None),
    }
    .map_err(|error| error.to_string())?;
    Ok(output)
}

/// Runs export after the dispatcher has supplied the security-sensitive
/// callbacks. `confirm` is called before `unlock`, `authorize` after the entry
/// list is known and before the first value is read (slice S5: one `export`
/// approval over the whole vault, design §5.6), and `audit` is called only
/// after successful output. Audit failure follows Go: it is reported as a
/// warning and does not discard an already completed export.
#[allow(clippy::too_many_arguments)]
pub fn run_export<Confirm, Unlock, Authorize, Release, Audit>(
    vault: &Path,
    options: &ExportOptions,
    confirm: Confirm,
    unlock: Unlock,
    authorize: Authorize,
    release: Release,
    audit: Audit,
) -> Result<ExportResult, String>
where
    Confirm: FnOnce() -> Result<bool, String>,
    Unlock: FnOnce() -> Result<Identity, String>,
    Authorize: FnOnce(&symvault_store::Store, &Identity, &[String]) -> Result<ApprovedCall, String>,
    Release: FnOnce(&symvault_store::Store, &Identity, &ApprovedCall) -> Result<(), String>,
    Audit: FnOnce(&Path, usize) -> Result<(), String>,
{
    const WARNING: &str =
        "WARNING: Vault export produces unencrypted output. All secrets will be in plaintext.";
    // Go prints it through cliout.Warnf with --yes and plainly otherwise; the
    // quiet switch only reaches cliout before the flags are parsed, so --quiet
    // never hides it.
    eprintln!("{WARNING}");
    if !options.yes && !confirm()? {
        eprintln!("Export canceled.");
        return Ok(ExportResult {
            entries: 0,
            wrote_output: false,
            canceled: true,
        });
    }

    let identity = unlock()?;
    let store = symvault_store::Store::open_with_legacy_migration(vault, &identity)
        .map_err(|error| format!("open vault: {error}"))?;
    let reader = store.read_session(&identity);
    let paths = reader
        .list()
        .map_err(|error| format!("list entries: {error}"))?;
    if paths.is_empty() {
        return Ok(ExportResult {
            entries: 0,
            wrote_output: false,
            canceled: false,
        });
    }
    // The approval covers every entry in scope; the gate re-hashes them after
    // the grant and refuses with `entry_changed` on any drift (§5.6).
    let approved = authorize(&store, &identity, &paths)?;
    let paths = reader
        .approved_scope(&approved)
        .map_err(|error| error.to_string())?;
    let mut entries = Vec::with_capacity(paths.len());
    let mut read_error = None;
    for path in paths {
        match reader.release(&approved, &path) {
            Ok(entry) if read_error.is_none() => entries.push(ExportEntry {
                path,
                data: entry
                    .data
                    .into_iter()
                    .map(|(name, value)| (name, value.expose_secret().clone()))
                    .collect(),
            }),
            Ok(_) => {}
            Err(error) => {
                let prefix = match options.format {
                    ExportFormat::Json => "export entries: ",
                    ExportFormat::Csv => "",
                };
                let diagnostic =
                    format!("{prefix}read entry {path}: cannot read entry {path}: {error}");
                if error.is_resource_failure()
                    || matches!(error, symvault_store::StoreError::ApprovedEntryChanged(_))
                {
                    return Err(diagnostic);
                }
                // An unchanged corrupt entry preserves Go's empty-file result,
                // but not when any later entry in the same batch drifted.
                read_error.get_or_insert(diagnostic);
            }
        }
    }
    if let Some(error) = read_error {
        open_output(options.output.as_deref())?;
        return Err(error);
    }
    let mut sink = open_output(options.output.as_deref())?;
    if options.format == ExportFormat::Csv {
        for entry in &entries {
            if has_attachment(&entry.data) {
                eprintln!(
                    "attachment data omitted for entry {}; use --format json for a lossless export",
                    entry.path
                );
            }
        }
    }
    let output = render(options.format, &entries, &options.mapping)?;
    // The values are read into memory and not one byte has left: the
    // fail-closed `released` row goes in here, so a refused row writes nothing
    // to stdout or to the output file (design §6.5).
    release(&store, &identity, &approved)?;
    sink.write_all(&output)
        .and_then(|()| sink.flush())
        .map_err(|error| format!("export entries: {error}"))?;
    if let Err(error) = audit(vault, entries.len()) {
        eprintln!("Warning: audit log write failed: {error}");
    }
    Ok(ExportResult {
        entries: entries.len(),
        wrote_output: true,
        canceled: false,
    })
}

fn has_attachment(data: &BTreeMap<String, serde_json::Value>) -> bool {
    data.keys().any(|key| {
        key.starts_with("file_b64_") || matches!(key.as_str(), "chunk_count" | "chunk_size")
    })
}

/// `fsutil.CreateSensitiveOutput`: stdout for no path, otherwise
/// `OpenFile(O_CREATE|O_WRONLY|O_TRUNC, 0600)`. The mode only applies to a file
/// created here (and is subject to the umask); an existing file keeps its mode.
fn open_output(path: Option<&Path>) -> Result<Box<dyn Write>, String> {
    let Some(path) = path else {
        return Ok(Box::new(io::stdout()));
    };
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map(|file| Box::new(file) as Box<dyn Write>)
        .map_err(|error| {
            format!(
                "create output file: open {}: {}",
                path.display(),
                symvault_sync::archive::go_reason(&error)
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entries() -> Vec<ExportEntry> {
        vec![ExportEntry {
            path: "work/example".into(),
            data: BTreeMap::from([
                ("password".into(), json!("secret")),
                ("username".into(), json!("alice")),
                ("file_b64_0001".into(), json!("ignored-in-csv")),
            ]),
        }]
    }

    #[test]
    fn mapping_matches_go_whitespace_and_error_rules() {
        assert_eq!(
            parse_mapping(" title = Name, username=Login, ").unwrap(),
            BTreeMap::from([
                (String::from("title"), String::from("Name")),
                (String::from("username"), String::from("Login"))
            ])
        );
        assert!(parse_mapping("title").is_err());
        assert!(parse_mapping("=Name").is_err());
        assert!(parse_mapping("title=").is_err());
    }

    #[test]
    fn json_and_csv_apply_mapping_and_csv_omits_attachments() {
        let mapping = BTreeMap::from([
            (String::from("username"), String::from("user")),
            (String::from("password"), String::from("secret")),
        ]);
        let json =
            String::from_utf8(render(ExportFormat::Json, &entries(), &mapping).unwrap()).unwrap();
        assert!(json.contains("\"user\": \"alice\""));
        assert!(json.contains("file_b64_0001"));
        let csv =
            String::from_utf8(render(ExportFormat::Csv, &entries(), &mapping).unwrap()).unwrap();
        assert!(csv.starts_with("path,secret,user\n"));
        assert!(!csv.contains("file_b64_0001"));
    }

    #[test]
    fn empty_render_matches_go() {
        assert_eq!(
            render(ExportFormat::Json, &[], &BTreeMap::new()).unwrap(),
            b"[]"
        );
        assert!(
            render(ExportFormat::Csv, &[], &BTreeMap::new())
                .unwrap()
                .is_empty()
        );
    }
}
