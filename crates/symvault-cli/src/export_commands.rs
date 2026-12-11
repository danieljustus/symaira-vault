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
    Apple,
    Chrome,
    Firefox,
    Cxf,
}

impl ExportFormat {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "csv" => Ok(Self::Csv),
            "json" => Ok(Self::Json),
            "apple" => Ok(Self::Apple),
            "chrome" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
            "cxf" => Ok(Self::Cxf),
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

/// Renders the same JSON or CSV byte contract as the sync exporter, plus the
/// Apple/Chrome/Firefox CSV profiles and the file-based CXF archive.
///
/// The shared formatters own mapping order and attachment handling.
#[allow(dead_code)] // The dispatcher renders through `render_with_notices`; tests use this form.
pub fn render(
    format: ExportFormat,
    entries: &[ExportEntry],
    mapping: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    render_with_notices(format, entries, mapping).map(|(output, _)| output)
}

/// [`render`] plus the per-entry notices both the CSV attachment path and the
/// profile exports print on stderr. The bytes are untouched: notices never
/// reach the output stream.
pub fn render_with_notices(
    format: ExportFormat,
    entries: &[ExportEntry],
    mapping: &BTreeMap<String, String>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut output = Vec::new();
    let mut notices = Vec::new();
    match format {
        ExportFormat::Json => export::json_with_mapping(&mut output, entries, mapping),
        ExportFormat::Csv => {
            export::csv_with_mapping(&mut output, entries, mapping, Some(&mut notices))
        }
        ExportFormat::Apple => export::csv_profile(
            &mut output,
            entries,
            export::Profile::Apple,
            Some(&mut notices),
        ),
        ExportFormat::Chrome => export::csv_profile(
            &mut output,
            entries,
            export::Profile::Chrome,
            Some(&mut notices),
        ),
        ExportFormat::Firefox => export::csv_profile(
            &mut output,
            entries,
            export::Profile::Firefox,
            Some(&mut notices),
        ),
        ExportFormat::Cxf => {
            symvault_sync::cxf_export::write(&mut output, entries, Some(&mut notices))
        }
    }
    .map_err(|error| error.to_string())?;
    Ok((output, notices))
}

/// Runs export after the dispatcher has supplied the security-sensitive
/// callbacks. `confirm` is called before `unlock`, `authorize` after the entry
/// list is known and before the first value is read (slice S5: one `export`
/// approval over the whole vault, design §5.6), and `audit` is called only
/// after successful output. Audit failure follows Go: it is reported as a
/// warning and does not discard an already completed export.
#[allow(clippy::too_many_arguments)]
#[allow(
    clippy::disallowed_methods,
    reason = "load and serialize the manifest-authorized entries only"
)]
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
        .bulk_paths()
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
        match reader.release_bulk(&approved, &path) {
            Ok(entry) if read_error.is_none() => entries.push(ExportEntry {
                path: entry.path,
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
                    _ => "",
                };
                let diagnostic =
                    format!("{prefix}read entry {path}: cannot read entry {path}: {error}");
                if !matches!(
                    error,
                    symvault_store::StoreError::Decryption(_)
                        | symvault_store::StoreError::Entry { .. }
                ) {
                    return Err(diagnostic);
                }
                // An unchanged corrupt entry preserves Go's empty-file result,
                // but not when any later entry in the same batch drifted.
                read_error.get_or_insert(diagnostic);
            }
        }
    }
    if let Some(error) = read_error {
        if let Some(path) = options.output.as_deref() {
            let result = sensitive_output_options().create_new(true).open(path);
            if let Err(error) = result
                && error.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(open_error(path, &error));
            }
        }
        return Err(error);
    }
    entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let sink = options
        .output
        .as_deref()
        .map(OutputFile::open)
        .transpose()?;
    let (output, notices) = render_with_notices(options.format, &entries, &options.mapping)?;
    for line in String::from_utf8_lossy(&notices).lines() {
        eprintln!("{line}");
    }
    // The values are read into memory and not one byte has left: the
    // fail-closed `released` row goes in here, so a refused row writes nothing
    // to stdout or to the output file (design §6.5).
    release(&store, &identity, &approved)?;
    if let Some(sink) = sink {
        sink.write(&output)?;
    } else {
        write_export(&mut io::stdout().lock(), &output)?;
    }
    if let Err(error) = audit(vault, entries.len()) {
        eprintln!("Warning: audit log write failed: {error}");
    }
    Ok(ExportResult {
        entries: entries.len(),
        wrote_output: true,
        canceled: false,
    })
}

fn sensitive_output_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

fn open_error(path: &Path, error: &io::Error) -> String {
    let reason = match error.kind() {
        // tempfile's path context wraps these OS errors and strips raw_os_error.
        io::ErrorKind::NotFound => "no such file or directory".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        _ => symvault_sync::archive::go_reason(error),
    };
    format!("create output file: open {}: {reason}", path.display())
}

fn write_export(sink: &mut impl Write, bytes: &[u8]) -> Result<(), String> {
    sink.write_all(bytes)
        .and_then(|()| sink.flush())
        .map_err(|error| format!("export entries: {error}"))
}

/// A private staging file replaces an existing writable regular destination
/// only after the complete export has been written successfully. Opening the
/// existing file as a permission check never truncates or follows a symlink.
struct OutputFile<'a> {
    path: &'a Path,
    temp: tempfile::NamedTempFile,
    previous: Option<std::fs::Metadata>,
}

impl<'a> OutputFile<'a> {
    fn open(path: &'a Path) -> Result<Self, String> {
        let previous = match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => {
                let file = sensitive_output_options()
                    .open(path)
                    .map_err(|e| open_error(path, &e))?;
                let opened = file.metadata().map_err(|e| open_error(path, &e))?;
                check_same_destination(path, &metadata, &opened)?;
                Some(opened)
            }
            Ok(metadata) if metadata.is_dir() => {
                return Err(format!(
                    "create output file: open {}: is a directory",
                    path.display()
                ));
            }
            Ok(_) => {
                return Err(format!(
                    "create output file: {} is not a regular file",
                    path.display()
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(open_error(path, &e)),
        };
        let directory = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temp = tempfile::NamedTempFile::new_in(directory).map_err(|e| open_error(path, &e))?;
        Ok(Self {
            path,
            temp,
            previous,
        })
    }

    fn write(mut self, bytes: &[u8]) -> Result<(), String> {
        write_export(&mut self.temp, bytes)?;
        if let Some(previous) = self.previous {
            let current = self
                .path
                .symlink_metadata()
                .map_err(|e| open_error(self.path, &e))?;
            check_same_destination(self.path, &previous, &current)?;
            self.temp
                .as_file()
                .set_permissions(previous.permissions())
                .map_err(|e| open_error(self.path, &e))?;
            self.temp.persist(self.path)
        } else {
            self.temp.persist_noclobber(self.path)
        }
        .map_err(|e| open_error(self.path, &e.error))?;
        Ok(())
    }
}

fn check_same_destination(
    path: &Path,
    previous: &std::fs::Metadata,
    current: &std::fs::Metadata,
) -> Result<(), String> {
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        previous.dev() == current.dev() && previous.ino() == current.ino()
    };
    #[cfg(not(unix))]
    let same = previous.created().ok() == current.created().ok();
    if !current.is_file() || !same {
        return Err(format!(
            "create output file: {} changed during export",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_replaced_output_destination_survives_failed_export() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("export.json");
        let moved = root.path().join("previous.json");
        std::fs::write(&path, b"previous destination").unwrap();
        let sink = OutputFile::open(&path).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, b"replacement destination").unwrap();
        assert!(sink.write(b"approved export").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement destination");
        assert_eq!(std::fs::read(&moved).unwrap(), b"previous destination");

        std::fs::remove_file(&path).unwrap();
        let sink = OutputFile::open(&path).unwrap();
        std::fs::write(&path, b"new destination").unwrap();
        assert!(sink.write(b"approved export").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"new destination");
    }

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

    #[test]
    fn profile_and_cxf_formats_are_importable_again() {
        assert_eq!(ExportFormat::parse("apple").unwrap(), ExportFormat::Apple);
        assert_eq!(ExportFormat::parse("chrome").unwrap(), ExportFormat::Chrome);
        assert_eq!(
            ExportFormat::parse("firefox").unwrap(),
            ExportFormat::Firefox
        );
        assert_eq!(ExportFormat::parse("cxf").unwrap(), ExportFormat::Cxf);
        assert_eq!(
            ExportFormat::parse("yaml").unwrap_err(),
            "unsupported export format: yaml"
        );

        let apple =
            String::from_utf8(render(ExportFormat::Apple, &entries(), &BTreeMap::new()).unwrap())
                .unwrap();
        assert!(apple.starts_with("Title,URL,Username,Password,Notes,OTPAuth\n"));
        assert!(apple.contains("work/example,,alice,secret,,\n"), "{apple}");
        let imported = symvault_sync::importer::parse(
            symvault_sync::importer::Format::Apple,
            apple.as_bytes(),
        )
        .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].path, "work/example");
        assert_eq!(imported[0].data["username"], json!("alice"));
        assert_eq!(imported[0].data["password"], json!("secret"));

        let archive = render(ExportFormat::Cxf, &entries(), &BTreeMap::new()).unwrap();
        let reimported = symvault_sync::importer::parse_cxf(&archive).unwrap();
        assert_eq!(reimported.len(), 1);
        assert_eq!(reimported[0].path, "work/example");
        assert_eq!(reimported[0].data["username"], json!("alice"));
        assert_eq!(reimported[0].data["password"], json!("secret"));
    }

    #[test]
    fn profile_and_cxf_notices_stay_on_stderr_side() {
        for format in [
            ExportFormat::Apple,
            ExportFormat::Chrome,
            ExportFormat::Firefox,
            ExportFormat::Cxf,
        ] {
            let (output, notices) =
                render_with_notices(format, &entries(), &BTreeMap::new()).unwrap();
            assert!(
                String::from_utf8_lossy(&notices).contains("attachment data omitted"),
                "{format:?} must warn about the omitted attachment"
            );
            assert!(
                !String::from_utf8_lossy(&output).contains("attachment"),
                "{format:?} leaked a notice into the output"
            );
            if format != ExportFormat::Cxf {
                assert!(!String::from_utf8_lossy(&output).contains("map["));
                assert!(!String::from_utf8_lossy(&output).contains("<nil>"));
            }
        }
    }
}
