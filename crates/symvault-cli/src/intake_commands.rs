//! Polling intake CLI. Private spool ownership, encrypted quarantine and
//! process-local deduplication follow the production Go watcher.
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::mpsc,
    time::Duration,
};
use symvault_crypto::Identity;
use symvault_store::{AttachmentInfo, Entry, Store, StoreError};
use symvault_sync::{
    GoTime,
    intake::{self, FileResult, Options, Spool, Watcher},
};

type Error = (u8, String);
const PLIST: &str = "Library/LaunchAgents/com.symaira.vault-intake.plist";

#[derive(Debug, clap::Args)]
#[command(args_override_self = true)]
pub struct IntakeOptions {
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = parse_bool)]
    dry_run: bool,
    #[arg(long, default_value_t = intake::MAX_BATCH_SIZE as i64, allow_hyphen_values = true,
        value_parser = crate::cobra_usage::parse_go_int)]
    batch_limit: i64,
    #[arg(long, default_value_t = intake::MAX_FILES as i64, allow_hyphen_values = true,
        value_parser = crate::cobra_usage::parse_go_int)]
    max_files: i64,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = parse_bool)]
    move_to_trash: bool,
    #[arg(long)]
    ocr_text: Option<PathBuf>,
    /// Rust-only (#1605): the entry path of the one text source read from stdin.
    #[arg(long, allow_hyphen_values = true)]
    stdin_as: Option<String>,
}

/// `--stdin-as <path>`: where the source read from stdin is staged. It
/// replaces the file arguments, so nothing that names a file may accompany it.
fn stdin_target(options: &IntakeOptions) -> Result<Option<String>, Error> {
    let Some(entry) = &options.stdin_as else {
        return Ok(None);
    };
    let entry = entry.trim();
    if entry.is_empty() || entry == "quarantine" || entry.starts_with("quarantine/") {
        return Err((
            9,
            "--stdin-as needs an entry path outside quarantine/".into(),
        ));
    }
    if !options.files.is_empty() || options.move_to_trash || options.ocr_text.is_some() {
        return Err((
            9,
            "--stdin-as reads its only source from stdin: file arguments, --move-to-trash and --ocr-text are not accepted".into(),
        ));
    }
    Ok(Some(entry.to_owned()))
}

/// Reads stdin (bounded by the per-file limit) into a 0600 file of the private
/// spool, so the caller never has to put the text on disk itself. Reading to
/// EOF first also keeps a later passphrase prompt from consuming the source.
fn spool_stdin(spool: &Spool) -> Result<tempfile::NamedTempFile, Error> {
    let limit = Options::default().max_file_size;
    // Sized up front: a growing buffer would leave unwiped copies of the text.
    let mut text = zeroize::Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    io::stdin()
        .lock()
        .take(limit + 1)
        .read_to_end(&mut text)
        .map_err(|e| (1, format!("read stdin: {e}")))?;
    if text.is_empty() {
        return Err((9, "--stdin-as: stdin is empty".into()));
    }
    if text.len() as u64 > limit {
        return Err((
            9,
            format!("--stdin-as: stdin exceeds the {limit} byte limit"),
        ));
    }
    let mut file = tempfile::Builder::new()
        .prefix("stdin-")
        .suffix(".txt")
        .tempfile_in(spool.root())
        .map_err(|e| (1, format!("stage stdin: {e}")))?;
    file.write_all(&text)
        .and_then(|()| file.flush())
        .map_err(|e| (1, format!("stage stdin: {e}")))?;
    Ok(file)
}

/// The lines of a text selection that did not supply one of `fields`: prose,
/// repeated labels and oversized values. They are kept as the entry's notes, so
/// dropping the source copy loses nothing.
fn unclaimed_lines(text: &[u8], fields: &BTreeMap<String, String>) -> Option<String> {
    let text = String::from_utf8_lossy(text);
    let mut claimed = BTreeSet::new();
    let notes: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| {
            let field = intake::suggestions(line.as_bytes(), intake::SourceType::Text, "")
                .into_iter()
                .find(|suggestion| !suggestion.attachment)
                .map(|suggestion| suggestion.field);
            // 4096 is the field value cap of `quarantine_fields`.
            let supplied = line.len() <= 4096
                && field.is_some_and(|field| fields.contains_key(&field) && claimed.insert(field));
            !line.is_empty() && !supplied
        })
        .collect();
    (!notes.is_empty()).then(|| notes.join("\n"))
}

/// The stdin source has no path of its own: report `-` and the chosen entry.
fn name_stdin_result(result: &mut FileResult, target: &str) {
    result.file = "-".into();
    if let Some(provenance) = &mut result.provenance {
        provenance.source_path = "-".into();
        provenance.source_name = "stdin.txt".into();
    }
    for suggestion in &mut result.suggestions {
        suggestion.path = target.to_owned();
    }
}

pub fn parse_bool(value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!(
            "strconv.ParseBool: parsing {}: invalid syntax",
            crate::cli_artifacts::quote_go_string(value)
        )),
    }
}

pub fn files(
    options: &IntakeOptions,
    json: bool,
    quiet: bool,
    mut unlock: impl FnMut() -> Result<(PathBuf, Identity), Error>,
) -> ExitCode {
    finish((|| {
        let target = stdin_target(options)?;
        if options.files.is_empty() && target.is_none() {
            return Err((1, "requires at least 1 arg(s), only received 0".into()));
        }
        if options.move_to_trash && !cfg!(target_os = "macos") {
            return Err((9, "--move-to-trash is only supported on macOS".into()));
        }
        let max_files = if options.max_files <= 0 {
            intake::MAX_FILES
        } else {
            options.max_files as usize
        };
        let max_bytes = if options.batch_limit <= 0 {
            intake::MAX_BATCH_SIZE
        } else {
            options.batch_limit as u64
        };
        if options.files.len() > max_files {
            return Err((
                9,
                format!(
                    "intake: batch exceeds the {max_files} file limit ({} given)",
                    options.files.len()
                ),
            ));
        }
        let spool = Spool::new(std::env::temp_dir())
            .map_err(|e| (1, format!("create intake spool: {e}")))?;
        let stdin_source = match &target {
            Some(_) => Some(spool_stdin(&spool)?),
            None => None,
        };
        let sources: Vec<&Path> = match &stdin_source {
            Some(source) => vec![source.path()],
            None => options.files.iter().map(PathBuf::as_path).collect(),
        };
        let mut results = Vec::new();
        let mut total = 0u64;
        for path in sources {
            let mut result = intake::process(&spool, path, &Options::default());
            if let Some(target) = &target {
                name_stdin_result(&mut result, target);
            }
            if result.status == "ok"
                && result.provenance.as_ref().is_some_and(|p| {
                    matches!(
                        p.source_type,
                        intake::SourceType::Image | intake::SourceType::Pdf
                    )
                })
                && let Some(ocr) = &options.ocr_text
            {
                match fs::read(ocr) {
                    Ok(text) => {
                        result.suggestions = intake::suggestions(
                            &text,
                            intake::SourceType::Text,
                            &result
                                .provenance
                                .as_ref()
                                .expect("checked source provenance")
                                .source_name,
                        );
                    }
                    Err(e) => {
                        result.status = "error".into();
                        result.reason = Some(format!("read OCR text: {e}"));
                        result.suggestions.clear();
                    }
                }
            }
            if let Some(provenance) = &result.provenance {
                total = total.saturating_add(provenance.size);
                if total > max_bytes {
                    result.status = "skipped".into();
                    result.reason = Some(format!("batch exceeds the {max_bytes} byte total limit"));
                    result.provenance = None;
                    result.suggestions.clear();
                }
            }
            results.push(result);
        }
        let batch = if options.dry_run {
            None
        } else {
            let (root, identity) = unlock()?;
            Some(write_batch(
                &root,
                &identity,
                &mut results,
                target.as_deref(),
            )?)
        };
        if json {
            let mut out = Vec::new();
            if let Some(batch) = &batch {
                out.push(("import_id", Ordered::Value(batch.id.clone().into())));
            }
            out.push((
                "results",
                Ordered::Array(
                    results
                        .iter()
                        .map(public_result)
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            ));
            // Keep all secret suggestion values out of output. Go marshals
            // structs, so fields keep declaration order.
            let mut encoded = String::new();
            Ordered::Object(out)
                .write_pretty(0, &mut encoded)
                .map_err(|e| (1, e))?;
            println!("{encoded}");
        } else {
            let mut accepted = 0;
            for result in &results {
                if result.status == "ok" {
                    accepted += 1;
                }
                if quiet {
                    continue;
                }
                match result.status.as_str() {
                    "ok" => {
                        if let Some(p) = &result.provenance {
                            println!(
                                "OK    {}  ({}, {} bytes, sha256 {})",
                                result.file,
                                source_type(p.source_type),
                                p.size,
                                &p.sha256[..12.min(p.sha256.len())]
                            );
                            for s in &result.suggestions {
                                let label = if s.attachment { "attachment" } else { "field" };
                                let warning = s
                                    .warning
                                    .as_ref()
                                    .map_or(String::new(), |w| format!("  [!] {w}"));
                                println!(
                                    "      → {label}: {} (conf {:.2}){warning}",
                                    s.field, s.confidence
                                );
                            }
                        }
                    }
                    "skipped" => println!(
                        "SKIP  {}  {}",
                        result.file,
                        result.reason.as_deref().unwrap_or_default()
                    ),
                    "error" => println!(
                        "ERROR {}  {}",
                        result.file,
                        result.reason.as_deref().unwrap_or_default()
                    ),
                    _ => {}
                }
            }
            if options.dry_run {
                if !quiet {
                    println!(
                        "Dry run: {} file(s) processed, nothing written.",
                        results.len()
                    );
                }
            } else {
                if accepted == 0 {
                    return Err((1, "no files were accepted for intake".into()));
                }
                if !quiet {
                    let id = &batch.as_ref().expect("ordinary intake wrote batch").id;
                    println!("Quarantine import ID: {id}");
                    println!("Review and promote with: symvault import review promote {id}");
                }
            }
        }
        #[cfg(target_os = "macos")]
        if options.move_to_trash && !options.dry_run {
            for result in results.iter().filter(|r| r.status == "ok") {
                let script = format!(
                    "tell application \"Finder\" to delete POSIX file {:?}",
                    result.file
                );
                let output = std::process::Command::new("/usr/bin/osascript")
                    .args(["-e", &script])
                    .output();
                if !matches!(output, Ok(ref out) if out.status.success()) && !quiet {
                    println!("Warning: source cleanup incomplete: {}", result.file);
                }
            }
        }
        Ok(())
    })())
}

fn source_type(kind: intake::SourceType) -> &'static str {
    match kind {
        intake::SourceType::Text => "text",
        intake::SourceType::Env => "env",
        intake::SourceType::Json => "json",
        intake::SourceType::Certificate => "certificate",
        intake::SourceType::Key => "key",
        intake::SourceType::Image => "image",
        intake::SourceType::Pdf => "pdf",
        intake::SourceType::Archive => "archive",
        intake::SourceType::Other => "other",
    }
}

/// UTC offset the host zone (`TZ`, then the system zone) applies at `moment`.
/// The `time` crate refuses to read it once the process has a second thread,
/// and the CLI always runs on a spawned worker, so ask libc directly.
#[cfg(unix)]
#[allow(unsafe_code)] // One localtime_r(3) call on a stack-allocated `tm`.
fn local_offset_at(moment: time::OffsetDateTime) -> time::UtcOffset {
    let seconds: libc::time_t = moment.unix_timestamp();
    // SAFETY: `seconds` and `local` are valid for the call; localtime_r is the
    // reentrant variant and does not retain either pointer.
    let local = unsafe {
        let mut local: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&seconds, &mut local).is_null() {
            return time::UtcOffset::UTC;
        }
        local
    };
    i32::try_from(local.tm_gmtoff)
        .ok()
        .and_then(|offset| time::UtcOffset::from_whole_seconds(offset).ok())
        .unwrap_or(time::UtcOffset::UTC)
}

#[cfg(not(unix))]
fn local_offset_at(moment: time::OffsetDateTime) -> time::UtcOffset {
    time::UtcOffset::local_offset_at(moment).unwrap_or(time::UtcOffset::UTC)
}

/// JSON whose object fields keep insertion order (Go struct declaration order),
/// printed like `json.MarshalIndent(v, "", "  ")` with HTML escaping.
enum Ordered {
    Value(serde_json::Value),
    Object(Vec<(&'static str, Ordered)>),
    Array(Vec<Ordered>),
}

impl Ordered {
    fn write_pretty(&self, depth: usize, out: &mut String) -> Result<(), String> {
        let pad = |level: usize| "  ".repeat(level);
        match self {
            Self::Value(value) => {
                out.push_str(&symvault_gojson::to_string(value).map_err(|e| e.to_string())?);
            }
            Self::Object(fields) if fields.is_empty() => out.push_str("{}"),
            Self::Array(items) if items.is_empty() => out.push_str("[]"),
            Self::Object(fields) => {
                out.push_str("{\n");
                for (index, (key, value)) in fields.iter().enumerate() {
                    out.push_str(&pad(depth + 1));
                    out.push_str(&symvault_gojson::to_string(key).map_err(|e| e.to_string())?);
                    out.push_str(": ");
                    value.write_pretty(depth + 1, out)?;
                    out.push_str(if index + 1 == fields.len() {
                        "\n"
                    } else {
                        ",\n"
                    });
                }
                out.push_str(&pad(depth));
                out.push('}');
            }
            Self::Array(items) => {
                out.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    out.push_str(&pad(depth + 1));
                    item.write_pretty(depth + 1, out)?;
                    out.push_str(if index + 1 == items.len() {
                        "\n"
                    } else {
                        ",\n"
                    });
                }
                out.push_str(&pad(depth));
                out.push(']');
            }
        }
        Ok(())
    }
}

fn public_result(result: &FileResult) -> Result<Ordered, Error> {
    let mut out = vec![
        ("file", Ordered::Value(result.file.clone().into())),
        ("status", Ordered::Value(result.status.clone().into())),
    ];
    if let Some(reason) = &result.reason {
        out.push(("reason", Ordered::Value(reason.clone().into())));
    }
    if let Some(p) = &result.provenance {
        let stamp = time::OffsetDateTime::from_unix_timestamp_nanos(p.mtime_unix_nanoseconds)
            .map_err(|e| (1, format!("encode intake output: {e}")))?;
        // Go keeps `fi.ModTime()` in time.Local, so the JSON carries the host offset.
        let stamp = stamp.to_offset(local_offset_at(stamp));
        out.push((
            "provenance",
            Ordered::Object(vec![
                ("source_path", Ordered::Value(p.source_path.clone().into())),
                ("source_name", Ordered::Value(p.source_name.clone().into())),
                (
                    "source_type",
                    Ordered::Value(source_type(p.source_type).into()),
                ),
                ("size", Ordered::Value(p.size.into())),
                ("sha256", Ordered::Value(p.sha256.clone().into())),
                (
                    "mtime",
                    Ordered::Value(GoTime::from_offset_datetime(stamp).to_rfc3339_nano().into()),
                ),
            ]),
        ));
    }
    if !result.suggestions.is_empty() {
        out.push((
            "suggestions",
            Ordered::Array(
                result
                    .suggestions
                    .iter()
                    .map(|s| {
                        let mut v = vec![
                            ("path", Ordered::Value(s.path.clone().into())),
                            ("field", Ordered::Value(s.field.clone().into())),
                            ("confidence", Ordered::Value(s.confidence.into())),
                        ];
                        if let Some(w) = &s.warning
                            && !w.is_empty()
                        {
                            v.push(("warning", Ordered::Value(w.clone().into())));
                        }
                        if s.attachment {
                            v.push(("attachment", Ordered::Value(true.into())));
                        }
                        Ordered::Object(v)
                    })
                    .collect(),
            ),
        ));
    }
    if !result.duplicate_paths.is_empty() {
        out.push((
            "duplicates",
            Ordered::Value(result.duplicate_paths.clone().into()),
        ));
    }
    Ok(Ordered::Object(out))
}

pub fn finish(result: Result<(), Error>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            if let Some(locked) = crate::report_failed_passphrase_read(&message, false) {
                return locked;
            }
            if code == 3 && crate::is_not_initialized(&message) {
                crate::write_not_initialized(&message);
            } else {
                crate::print_error_like_go(&message);
            }
            ExitCode::from(code)
        }
    }
}

pub fn disable(quiet: bool) -> Result<(), Error> {
    // Match Go's HOME-derived fixed path; no daemon is installed automatically.
    // Go expands the literal "$HOME/Library/..." spelling. PathBuf::join
    // would add a backslash on Windows and change this public status line.
    let mut spelling = std::env::var_os("HOME").unwrap_or_default();
    spelling.push("/");
    spelling.push(PLIST);
    let path = PathBuf::from(spelling);
    if matches!(fs::metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        if !quiet {
            println!(
                "No intake LaunchAgent found at {} — nothing to disable.",
                path.display()
            );
        }
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err((9, "LaunchAgent disable is only supported on macOS".into()))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/bin/launchctl")
            .arg("unload")
            .arg(&path)
            .output();
        fs::remove_file(&path).map_err(|e| (1, format!("remove LaunchAgent plist: {e}")))?;
        if !quiet {
            println!("Removed intake LaunchAgent {}", path.display());
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn watch(
    directory: Option<&Path>,
    interval: &str,
    debounce: &str,
    once: bool,
    json: bool,
    quiet: bool,
    mut unlock: impl FnMut() -> Result<(PathBuf, Identity), Error>,
) -> ExitCode {
    finish((|| {
        let directory = directory.ok_or_else(|| (1, "accepts 1 arg(s), received 0".into()))?;
        let interval_ns = symvault_core::config::parse_go_duration(interval).map_err(|e| {
            (
                1,
                format!("invalid argument {interval:?} for \"--interval\" flag: {e}"),
            )
        })?;
        let debounce_ns = symvault_core::config::parse_go_duration(debounce).map_err(|e| {
            (
                1,
                format!("invalid argument {debounce:?} for \"--debounce\" flag: {e}"),
            )
        })?;
        validate_directory(directory)?;
        let options = Options {
            interval: Duration::from_nanos(interval_ns.max(0) as u64),
            debounce: Duration::from_nanos(debounce_ns.max(0) as u64),
            ..Default::default()
        };
        let mut watcher =
            Watcher::new(directory, options).map_err(|e| (9, format!("watch: {e}")))?;
        let spool = Spool::new(std::env::temp_dir()).map_err(|e| (9, e.to_string()))?;
        if once {
            let scan = watcher
                .scan_result(&spool)
                .map_err(|e| (1, format!("scan: {e}")))?;
            // Go's --once --json reports staging only and does not open a vault.
            if json {
                serde_json::to_writer(io::stdout().lock(), &scan)
                    .map_err(|e| (1, e.to_string()))?;
                println!();
                return Ok(());
            }
            if !quiet {
                println!(
                    "Scanned {} candidate(s), staged {}, skipped {}, errors {}",
                    scan.scanned,
                    scan.staged.as_ref().map_or(0, Vec::len),
                    scan.skipped.len(),
                    scan.errors.len()
                );
                for s in scan.skipped {
                    println!("  skip: {s}");
                }
                for e in scan.errors {
                    println!("  error: {e}");
                }
            }
            if !scan.staged_results.is_empty() {
                let (root, identity) = unlock()?;
                stage_batch(&root, &identity, &scan.staged_results, json, quiet)?;
            }
            return Ok(());
        }
        let (sender, stop) = mpsc::channel();
        crate::process_signals::install(
            None,
            Some(Box::new(move || {
                let _ = sender.send(());
            })),
        )
        .map_err(|e| (1, format!("register intake stop handler: {e}")))?;
        if !quiet {
            println!(
                "Watching {} (interval {}, debounce {}). Ctrl-C to stop.",
                directory.display(),
                signed_duration(interval_ns),
                signed_duration(debounce_ns)
            );
            io::stdout().flush().map_err(|e| (1, e.to_string()))?;
        }
        // Poll once even if the stop arrived before the first scan, like Go.
        loop {
            let scan = watcher
                .scan_result(&spool)
                .map_err(|e| (1, e.to_string()))?;
            if !scan.staged_results.is_empty() {
                let (root, identity) = unlock()?;
                stage_batch(&root, &identity, &scan.staged_results, json, quiet)?;
            }
            match stop.recv_timeout(watcher.options.interval) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    })())
}

fn validate_directory(path: &Path) -> Result<(), Error> {
    if path.as_os_str().is_empty() {
        return Err((9, "watch: watch directory is required".into()));
    }
    let meta = fs::metadata(path).map_err(|e| {
        (
            9,
            format!(
                "watch: stat watch directory: stat {}: {}",
                path.display(),
                symvault_sync::importer::go_io_reason(&e)
            ),
        )
    })?;
    if !meta.is_dir() {
        return Err((
            9,
            format!("watch: watch path is not a directory: {}", path.display()),
        ));
    }
    Ok(())
}

fn signed_duration(ns: i64) -> String {
    let rendered =
        symvault_platform::approval::format_go_duration(Duration::from_nanos(ns.unsigned_abs()));
    if ns < 0 {
        format!("-{rendered}")
    } else {
        rendered
    }
}

fn stage_batch(
    root: &Path,
    identity: &Identity,
    results: &[FileResult],
    json: bool,
    quiet: bool,
) -> Result<(), Error> {
    let batch = write_batch(root, identity, &mut results.to_vec(), None)?;
    let id = batch.id;
    let written = batch.written;
    print_batch(&id, &written, json, quiet)
}

struct Batch {
    id: String,
    written: Vec<String>,
}

/// `target` (`--stdin-as`) replaces the path proposed from the source name.
#[allow(
    clippy::disallowed_methods,
    reason = "internal collision, dedupe and verification for intake writes"
)]
fn write_batch(
    root: &Path,
    identity: &Identity,
    results: &mut [FileResult],
    target: Option<&str>,
) -> Result<Batch, Error> {
    let store =
        Store::open_with_legacy_migration(root, identity).map_err(|e| (1, e.to_string()))?;
    let session = store.read_session(identity);
    // Refuse before writing: a batch that cannot be promoted would stay in
    // quarantine. This is the early refusal, so nothing is staged at all; the
    // authoritative check runs inside each staged file's locked transaction
    // below.
    if let Some(target) = target {
        match session.get(target) {
            Ok(_) => {
                return Err((9, format!("--stdin-as: entry {target:?} already exists")));
            }
            Err(StoreError::EntryNotFound(_)) => {}
            Err(e) if e.is_resource_failure() => return Err((1, e.to_string())),
            Err(e) => return Err((9, format!("--stdin-as: {e}"))),
        }
    }
    let mut hashes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in session
        .list()
        .map_err(|e| (1, e.to_string()))?
        .into_iter()
        .filter(|p| p.starts_with("quarantine/"))
    {
        match session.get(&path) {
            Ok(entry) => {
                for attachment in entry.secret_metadata.attachments.values() {
                    hashes
                        .entry(attachment.sha256.clone())
                        .or_default()
                        .push(path.clone());
                }
            }
            Err(e) if e.is_resource_failure() => return Err((1, e.to_string())),
            Err(_) => {} // Go skips unreadable existing entries for hash deduplication.
        }
    }
    let mut random = [0u8; 4];
    getrandom::fill(&mut random).map_err(|e| (1, format!("generate intake batch id: {e}")))?;
    let day = time::OffsetDateTime::now_utc();
    let id = format!(
        "intake-{:04}{:02}{:02}-{}",
        day.year(),
        u8::from(day.month()),
        day.day(),
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let mut written = Vec::new();
    for result in results {
        if result.status != "ok" {
            continue;
        }
        let Some(provenance) = &result.provenance else {
            continue;
        };
        let Some(staged) = &result.spool_path else {
            continue;
        };
        let bytes = fs::read(staged)
            .map_err(|e| (1, format!("read staged copy for {:?}: {e}", result.file)))?;
        let hash = hex::encode(Sha256::digest(&bytes));
        if hash != provenance.sha256 {
            return Err((
                1,
                format!(
                    "staged copy hash mismatch for {:?} before write",
                    result.file
                ),
            ));
        }
        let path = format!(
            "quarantine/{id}/{}",
            target.map_or_else(
                || intake::proposed_path(&provenance.source_name),
                str::to_owned
            )
        );
        // One locked transaction per staged file for the "already exists"
        // check, the duplicate decision, the write and the read-back
        // verification (review fix-2 N4): `--stdin-as` maps every file of a
        // batch onto the same path, so an unlocked check would let a second
        // writer replace the first staged entry. The batch listing and the hash
        // map stay snapshots; the decision is made by the state under the lock.
        let outcome: Result<StageOutcome, (u8, String)> = store
            .with_write_lock(|store| {
                Ok((|| -> Result<StageOutcome, (u8, String)> {
                    match store.get(&path, identity) {
                        Ok(_) => return Ok(StageOutcome::PathExists),
                        Err(StoreError::EntryNotFound(_)) => {}
                        Err(e) => return Err((1, e.to_string())),
                    }
                    if hashes.contains_key(&hash) {
                        return Ok(StageOutcome::Duplicate(
                            hashes.get(&hash).expect("checked duplicate hash").clone(),
                        ));
                    }
                    let fields = result.quarantine_fields();
                    // A selection read from stdin that yielded fields is stored
                    // as those fields plus its remaining lines as notes. The
                    // attachment would repeat every secret in a field that
                    // structured output does not mask (#1605).
                    let keep_source = target.is_none() || fields.is_empty();
                    let mut entry = Entry::default();
                    if !keep_source
                        && provenance.source_type == intake::SourceType::Text
                        && let Some(notes) = unclaimed_lines(&bytes, &fields)
                    {
                        entry.data.insert("notes".into(), notes.into());
                    }
                    for (key, value) in fields {
                        entry.data.insert(key, value.into());
                    }
                    if keep_source {
                        entry.data.insert(
                            intake::ATTACHMENT_FIELD.into(),
                            STANDARD.encode(&bytes).into(),
                        );
                        entry.secret_metadata.attachments.insert(
                            intake::ATTACHMENT_FIELD.into(),
                            AttachmentInfo {
                                filename: provenance.source_name.clone(),
                                size: provenance.size as i64,
                                sha256: hash.clone(),
                            },
                        );
                    }
                    let now = GoTime::now().to_rfc3339_nano();
                    entry.metadata.created = now.clone();
                    entry.metadata.updated = now.clone();
                    entry.metadata.version = 1;
                    store
                        .write_entry_with_recipients_locked(&path, &entry, identity, &now, None)
                        .map_err(|e| (1, format!("write quarantine entry {path:?}: {e}")))?;
                    // A source may be moved to Trash only after the encrypted
                    // attachment has actually been read back. The read-back
                    // runs inside the same transaction, on exactly the entry
                    // the write published.
                    let persisted = store
                        .get(&path, identity)
                        .map_err(|e| (1, format!("verify quarantine entry {path:?}: {e}")))?;
                    if persisted.data != entry.data
                        || persisted.secret_metadata.attachments
                            != entry.secret_metadata.attachments
                    {
                        return Err((
                            1,
                            format!("quarantine attachment verification failed for {path:?}"),
                        ));
                    }
                    Ok(StageOutcome::Written)
                })())
            })
            .map_err(|e| (1, e.to_string()))?;
        match outcome? {
            StageOutcome::PathExists => {
                result.status = "skipped".into();
                result.reason = Some(format!("quarantine entry already exists: {path}"));
                continue;
            }
            StageOutcome::Duplicate(paths) => {
                result.status = "skipped".into();
                result.reason = Some("duplicate source hash already quarantined".into());
                result.duplicate_paths = paths;
                continue;
            }
            StageOutcome::Written => {}
        }
        hashes.entry(hash).or_default().push(path.clone());
        written.push(path);
    }
    Ok(Batch { id, written })
}

/// What one locked staging transaction decided.
enum StageOutcome {
    /// A quarantine entry already exists at the path (`--stdin-as` collision).
    PathExists,
    /// The source hash is already quarantined; the paths it lives at.
    Duplicate(Vec<String>),
    Written,
}

fn print_batch(id: &str, written: &[String], json: bool, quiet: bool) -> Result<(), Error> {
    if json {
        let out = if written.is_empty() {
            serde_json::json!({"import_id": null, "written": 0})
        } else {
            serde_json::json!({"import_id": id, "written": written})
        };
        serde_json::to_writer(io::stdout().lock(), &out).map_err(|e| (1, e.to_string()))?;
        println!();
    } else if !quiet {
        if written.is_empty() {
            println!("No new files to stage.");
        } else {
            println!("Staged batch {id} ({} entries)", written.len());
            println!("Review with: symvault import review promote {id}");
            notify_local(id, written.len());
        }
    }
    Ok(())
}

fn notify_local(id: &str, count: usize) {
    #[cfg(target_os = "macos")]
    {
        let message = format!("Batch {id} bereit zur Prüfung ({count} Einträge)");
        let script =
            format!("display notification {message:?} with title \"Symaira Vault Intake\"");
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (id, count);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn local_offset_follows_tz_for_worker_threads() {
        // localtime_r reads TZ; the offset for 2023-11-14 is CET (+01:00) in
        // Berlin and UTC otherwise. Run in a child so TZ is not shared.
        if std::env::var_os("SYMVAULT_TZ_CHILD").is_some() {
            let moment = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
            // stderr, not stdout: in sequential libtest mode (RUST_TEST_THREADS=1,
            // as in CI) the "test ... " status line shares stdout with the child.
            eprintln!(
                "SYMVAULT_TZ_OFFSET={}",
                local_offset_at(moment).whole_seconds()
            );
            return;
        }
        for (zone, expected) in [("Europe/Berlin", "3600"), ("UTC", "0")] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "intake_commands::tests::local_offset_follows_tz_for_worker_threads",
                    "--nocapture",
                ])
                .env("TZ", zone)
                .env("SYMVAULT_TZ_CHILD", "1")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let marker = format!("SYMVAULT_TZ_OFFSET={expected}");
            assert!(
                stderr.lines().any(|l| l == marker),
                "{zone}: expected {marker}; stdout={:?} stderr={stderr:?}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
}
