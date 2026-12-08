//! Secret environment construction and bounded process execution for `run`.
//!
//! Command policy and vault/session authorization remain with the caller. This
//! module parses mappings, resolves requested vault references, and provides a
//! shared process seam for `run` and attachment commands after authorization.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;
use symvault_core::redact::{PatternDetector, ScanOptions, Scanner, redact_known_values};
use symvault_crypto::Identity;
use symvault_mcp::{CommandExecution, CommandExecutor};
use symvault_store::{Entry, StoreError};
use zeroize::Zeroizing;

/// Environment inherited by Go's `secrets.RunCommand` before caller-selected
/// passthrough names and resolved secret mappings are applied.
pub(crate) const RUN_ENV_WHITELIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "SHELL",
    "TERM",
    "COLORTERM",
    "DISPLAY",
    "XAUTHORITY",
    "GIT_ASKPASS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_LAUNCHER",
    "GNUPGHOME",
];

const MAX_PROCESS_OUTPUT: usize = 100 * 1024;

/// How long the readers get after the child exited without making progress.
/// A reader that keeps draining (a fast producer, a starved thread) extends it;
/// a reader blocked on a pipe a descendant inherited is dropped after this.
const READER_GRACE: Duration = Duration::from_millis(250);

/// The same grace while a sink streams the child's output (#1623).
///
/// `run` promises to forward every line the child wrote, and a starved reader
/// under a loaded machine can sleep far longer than [`READER_GRACE`] between two
/// reads of a shell that writes line by line. Only a stream that is still open
/// because a descendant inherited the pipe pays this bound.
const STREAMING_READER_GRACE: Duration = Duration::from_millis(2000);

/// Production MCP adapter: delegates child lifecycle/capture/redaction to the
/// shared runner after the MCP-owned store boundary resolves explicit refs.
pub(crate) struct McpCommandExecutor;

impl McpCommandExecutor {
    pub(crate) fn new() -> Self {
        Self
    }
}

impl CommandExecutor for McpCommandExecutor {
    fn run(
        &self,
        command: &[String],
        environment: &BTreeMap<String, String>,
        files: &BTreeMap<String, Vec<u8>>,
        additional_redactions: &[Vec<u8>],
        working_directory: Option<&Path>,
        timeout: Duration,
    ) -> Result<CommandExecution, String> {
        let redactions = additional_redactions
            .iter()
            .filter(|value| !value.is_empty())
            .cloned()
            .collect::<Vec<_>>();
        let result = run_process(ProcessOptions {
            command,
            environment,
            files,
            extra_environment: &[],
            passthrough: &[],
            working_directory,
            timeout: Some(timeout),
            redactions: &redactions,
            generic_redaction: true,
            whitelist: RUN_ENV_WHITELIST,
        })?;
        Ok(CommandExecution {
            stdout: result.stdout,
            stderr: result.stderr,
            exit_code: result.exit_code,
            timed_out: result.timed_out,
            duration: result.duration,
        })
    }
}

/// One of the child's two output streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutputStream {
    Stdout,
    Stderr,
}

/// Line-oriented outlet for child output (#1623).
///
/// Each call receives one complete line that already passed the same masking
/// the captured result gets: the known injected values, then — when the caller
/// enabled it — the shared pattern scanner. A line is written as soon as it is
/// read, so a long-running service logs while it runs; the returned
/// [`ProcessResult`] still carries the bounded capture.
pub(crate) trait OutputSink: Send + Sync {
    /// Writes one masked line. `text` keeps the trailing `\n` unless it is the
    /// unterminated tail of the stream.
    fn line(&self, stream: OutputStream, text: &str);
}

/// Writes each line to this process's standard streams and flushes, so a
/// redirected or piped `symvault run` shows the child's output immediately.
pub(crate) struct StdioSink;

impl OutputSink for StdioSink {
    fn line(&self, stream: OutputStream, text: &str) {
        let result = match stream {
            OutputStream::Stdout => {
                let mut out = std::io::stdout().lock();
                out.write_all(text.as_bytes()).and_then(|()| out.flush())
            }
            OutputStream::Stderr => {
                let mut out = std::io::stderr().lock();
                out.write_all(text.as_bytes()).and_then(|()| out.flush())
            }
        };
        // A closed pipe (for example `| head`) must not stop the drain: the
        // child still owns the pipes and would block on a full one.
        let _ = result;
    }
}

/// Inputs shared by `run` and `file use` after each command has performed its
/// own policy and vault work. `whitelist` is deliberately supplied by the
/// caller because `run` has Go's broad safe set while attachment commands
/// retain their narrower legacy set.
pub(crate) struct ProcessOptions<'a> {
    pub(crate) command: &'a [String],
    pub(crate) environment: &'a BTreeMap<String, String>,
    /// Secret file bytes materialized into private, short-lived files and
    /// exposed to the child as `SYMVAULT_FILE_<name>` paths.
    pub(crate) files: &'a BTreeMap<String, Vec<u8>>,
    /// Additional native environment assignments, used when a value is not
    /// guaranteed to be valid UTF-8 (for example a materialized file path).
    pub(crate) extra_environment: &'a [(OsString, OsString)],
    pub(crate) passthrough: &'a [String],
    pub(crate) working_directory: Option<&'a Path>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) redactions: &'a [Vec<u8>],
    /// Apply the shared generic redaction pass after exact known-value masks.
    /// Attachment commands leave this disabled to preserve their established
    /// byte-oriented output behavior.
    pub(crate) generic_redaction: bool,
    pub(crate) whitelist: &'a [&'a str],
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ProcessResult {
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) exit_code: i32,
    pub(crate) timed_out: bool,
    pub(crate) duration: Duration,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) rejected_env_vars: Vec<String>,
}

/// Resolved values to overlay on the child environment.  A caller that needs
/// output redaction can borrow or clone this map at the process boundary.
/// Values must never be formatted into an error or diagnostic by this module.
#[derive(Default, Eq, PartialEq)]
pub(crate) struct SecretEnvironment {
    pub(crate) values: BTreeMap<String, String>,
}

/// One `--env`/`--env-file` mapping, parsed but not resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SecretMapping {
    pub(crate) name: String,
    pub(crate) reference: String,
}

/// Parses `--env` and `--env-file` into mappings **without resolving** them.
///
/// The value gate needs the reference list before it may decrypt anything
/// (design §5.6: "all resolved refs and argv hash"), so the parse and the
/// resolution are separate steps with the same order and duplicate rules as
/// `resolve_environment`.
pub(crate) fn parse_reference_mappings(
    env_flags: &[String],
    env_files: &[PathBuf],
) -> Result<Vec<SecretMapping>, String> {
    let mut mappings: Vec<SecretMapping> = Vec::new();
    for env_flag in env_flags {
        let (name, reference) = env_flag
            .split_once('=')
            .ok_or_else(|| invalid_env_format(env_flag))?;
        mappings.push(SecretMapping {
            name: name.to_owned(),
            reference: reference.to_owned(),
        });
    }
    let mut seen: std::collections::BTreeSet<String> = mappings
        .iter()
        .map(|mapping| mapping.name.clone())
        .collect();
    for env_file in env_files {
        for (name, reference) in read_env_file(env_file)? {
            if !seen.insert(name.clone()) {
                return Err(format!(
                    "duplicate env var {name:?}: defined in both --env and --env-file (or in multiple --env-file)"
                ));
            }
            mappings.push(SecretMapping { name, reference });
        }
    }
    Ok(mappings)
}

/// Candidate paths in Go's dot-disambiguation rule, including absent paths.
pub(crate) fn candidate_paths(reference: &str) -> impl Iterator<Item = &str> {
    reference
        .rfind('.')
        .filter(|&index| index > 0)
        .map(|index| &reference[..index])
        .into_iter()
        .chain(std::iter::once(reference))
}

/// Parse and resolve all `--env` and `--env-file` mappings.
///
/// The order mirrors Go's `newRunCmd`: repeated `--env` flags are processed
/// first and the last value for a name wins; env-file names colliding with a
/// previous mapping are rejected.  Duplicate names within one env file keep
/// the last line because Go's parser stores them in a map before the caller
/// checks cross-source duplicates.
#[cfg(test)]
pub(crate) fn build_secret_environment<R>(
    env_flags: &[String],
    env_files: &[PathBuf],
    resolve: R,
) -> Result<SecretEnvironment, String>
where
    R: FnMut(&str) -> Result<String, String>,
{
    resolve_environment(parse_reference_mappings(env_flags, env_files)?, resolve)
}

pub(crate) fn resolve_environment<R>(
    mappings: Vec<SecretMapping>,
    mut resolve: R,
) -> Result<SecretEnvironment, String>
where
    R: FnMut(&str) -> Result<String, String>,
{
    let mut environment = SecretEnvironment::default();
    for mapping in mappings {
        let value = resolve(&mapping.reference)?;
        // Repeated `--env` flags keep the last value for a name; the duplicate
        // check above only rejects a collision between the two sources.
        environment.values.insert(mapping.name, value);
    }
    Ok(environment)
}

/// Resolves one environment reference using Go's path/field disambiguation.
///
/// A final dot is treated as a field separator only when the candidate entry
/// exists and contains that field. Otherwise the full reference is read as
/// an entry path, which permits dotted entry names. The Store and Identity
/// are borrowed so this helper performs no writes or session changes.
#[cfg(test)]
pub(crate) fn resolve_secret_ref(
    root: &Path,
    identity: &Identity,
    reference: &str,
) -> Result<String, String> {
    let store = symvault_store::Store::open_with_legacy_migration(root, identity)
        .map_err(|error| resolve_error(reference, error))?;
    let reader = store.read_session(identity);
    let entries = candidate_paths(reference)
        .map(|path| (path.to_owned(), reader.get(path).map_err(|e| e.to_string())))
        .collect();
    resolve_secret_ref_from_entries(&entries, reference)
}

/// Read every present candidate once. An unapproved candidate cannot affect
/// precedence, and drift in even an unused fallback refuses the operation.
pub(crate) fn read_reference_candidates(
    store: &symvault_store::Store,
    identity: &Identity,
    reader: &symvault_store::ReadSession<'_>,
    call: &symvault_core::gate::ApprovedCall,
) -> Result<BTreeMap<String, Result<Entry, String>>, String> {
    let mut entries = BTreeMap::new();
    for target in call.targets() {
        let path = target.path();
        if target.expectation().token().is_none() {
            // The absent alternate may not become present after authorization.
            match store.ciphertext(path, identity) {
                Ok(None) | Err(StoreError::InvalidEntryPath(_)) => continue,
                Ok(Some(_)) => {
                    return Err(StoreError::ApprovedEntryChanged(path.to_owned()).to_string());
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        let entry = match reader.release(call, path) {
            Ok(entry) => Ok(entry),
            Err(error)
                if error.is_resource_failure()
                    || matches!(error, StoreError::ApprovedEntryChanged(_)) =>
            {
                return Err(error.to_string());
            }
            // Preserve the optional dotted-prefix fallback for an unchanged
            // ciphertext that is unreadable with this vault identity.
            Err(error) => Err(error.to_string()),
        };
        entries.insert(path.to_owned(), entry);
    }
    Ok(entries)
}

pub(crate) fn resolve_secret_ref_from_entries(
    entries: &BTreeMap<String, Result<Entry, String>>,
    reference: &str,
) -> Result<String, String> {
    if let Some(index) = reference.rfind('.').filter(|index| *index > 0) {
        let candidate_path = &reference[..index];
        let candidate_field = &reference[index + 1..];
        if let Some(Ok(entry)) = entries.get(candidate_path)
            && entry.data.contains_key(candidate_field)
        {
            return format_resolved_value(
                reference,
                candidate_path,
                (!candidate_field.is_empty()).then_some(candidate_field),
                entry,
            );
        }
    }
    match entries.get(reference) {
        Some(Ok(entry)) => format_resolved_value(reference, reference, None, entry),
        Some(Err(error)) if !error.starts_with("entry not found:") => {
            Err(format!("cannot resolve secret ref {reference}: {error}"))
        }
        _ => Err(format!("secret ref not found: {reference}")),
    }
}

#[cfg(test)]
fn resolve_error(reference: &str, error: StoreError) -> String {
    match error {
        StoreError::EntryNotFound(path) => format!("secret ref not found: {path}"),
        error => format!("cannot resolve secret ref {reference}: {error}"),
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "format the selected value for the approved execution sink"
)]
fn format_resolved_value(
    reference: &str,
    path: &str,
    field: Option<&str>,
    entry: &Entry,
) -> Result<String, String> {
    if let Some(field) = field {
        let value = entry
            .data
            .get(field)
            .ok_or_else(|| format!("field not found in secret ref {path}.{field}"))?;
        return Ok(format_go_value(value.expose_secret()));
    }
    // #1619: `--env NAME=<entry>` without `.field` must never receive the Go
    // `map[...]` rendering of the entry. The shared rule takes the only field
    // of a one-field entry and refuses anything else with its field names.
    let field = symvault_mcp::sole_entry_field(entry.data.keys().cloned())
        .map_err(|fields| symvault_mcp::sole_entry_field_error(reference, &fields))?;
    let value = entry
        .data
        .get(&field)
        .ok_or_else(|| format!("field not found in secret ref {path}.{field}"))?;
    Ok(format_go_value(value.expose_secret()))
}

pub(crate) fn format_go_value(value: &Value) -> String {
    match value {
        Value::Null => "<nil>".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => {
            let value = value.as_f64().expect("finite JSON number");
            if value == 0.0 && value.is_sign_negative() {
                return "-0".to_owned();
            }
            let scientific = zeroize::Zeroizing::new(format!("{value:e}"));
            let (mantissa, exponent) = scientific.split_once('e').expect("scientific float");
            let exponent: i32 = exponent.parse().expect("float exponent");
            if !(-4..6).contains(&exponent) {
                format!(
                    "{mantissa}e{}{:02}",
                    if exponent < 0 { "-" } else { "+" },
                    exponent.abs()
                )
            } else {
                value.to_string()
            }
        }
        Value::String(value) => value.clone(),
        // The element texts and the joined text are copies of the value: wipe
        // them. Only the returned string is left to the caller.
        Value::Array(values) => {
            let parts: Vec<Zeroizing<String>> = values
                .iter()
                .map(|value| Zeroizing::new(format_go_value(value)))
                .collect();
            let joined = Zeroizing::new(
                parts
                    .iter()
                    .map(|part| part.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            format!("[{}]", *joined)
        }
        Value::Object(values) => {
            let parts: Vec<Zeroizing<String>> = values
                .iter()
                .map(|(key, value)| {
                    let inner = Zeroizing::new(format_go_value(value));
                    Zeroizing::new(format!("{key}:{}", *inner))
                })
                .collect();
            let joined = Zeroizing::new(
                parts
                    .iter()
                    .map(|part| part.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            format!("map[{}]", *joined)
        }
    }
}

fn invalid_env_format(value: &str) -> String {
    format!("invalid --env format: {value:?} (expected NAME=path.field)")
}

fn read_env_file(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let bytes = fs::read(path).map_err(|error| format!("open env file {path:?}: {error}"))?;
    // Go's bufio.Scanner accepts arbitrary bytes.  The command's references
    // are text at the Rust API boundary, so retain the non-failing behavior
    // and replace invalid UTF-8 only at that boundary.
    let contents = String::from_utf8_lossy(&bytes);
    parse_env_file_contents(path, &contents)
}

fn parse_env_file_contents(
    path: &Path,
    contents: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut result = BTreeMap::new();
    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index + 1;
        if raw_line.len() >= 64 * 1024 {
            return Err(format!(
                "read env file {path:?}: bufio.Scanner: token too long"
            ));
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, reference)) = line.split_once('=') else {
            return Err(format!(
                "invalid format in {}:{line_number}: {line:?} (expected NAME=path.field)",
                path.display()
            ));
        };
        let name = name.trim();
        let reference = reference.trim();
        if name.is_empty() || reference.is_empty() {
            return Err(format!(
                "empty name or ref in {}:{line_number}: {line:?}",
                path.display()
            ));
        }
        result.insert(name.to_owned(), reference.to_owned());
    }
    Ok(result)
}

/// The process group of a bounded `run` child, so a fatal signal can be
/// forwarded to it (see `process_signals`). Single slot: the CLI runs one
/// command; the MCP server never reads it.
#[cfg(unix)]
pub(crate) mod child_group {
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::time::{Duration, Instant};

    const NONE: i32 = 0;
    const SPAWNING: i32 = -1;
    /// Upper bound for a signal that lands between `begin` and the child's pid
    /// being known (fork/exec is microseconds; this only guards a stalled box).
    const SPAWN_WAIT: Duration = Duration::from_secs(2);

    /// One process-group slot. The production code uses the single `SLOT`;
    /// tests build their own so they never touch the shared one (a test that
    /// signalled the shared slot would kill another test's child).
    struct Slot(AtomicI32);

    impl Slot {
        const fn new() -> Self {
            Self(AtomicI32::new(NONE))
        }

        fn begin(&self) {
            self.0.store(SPAWNING, Ordering::SeqCst);
        }

        fn set(&self, pid: u32) {
            self.0
                .store(i32::try_from(pid).unwrap_or(NONE), Ordering::SeqCst);
        }

        fn clear(&self) {
            self.0.store(NONE, Ordering::SeqCst);
        }

        fn forward(&self, signal: i32) {
            if let Some(pid) = self.wait()
                && let Some(signal) = rustix::process::Signal::from_named_raw(signal)
            {
                let _ = rustix::process::kill_process_group(pid, signal);
            }
        }

        /// The pid once a spawn is registered, waiting out the fork window.
        fn wait(&self) -> Option<rustix::process::Pid> {
            let deadline = Instant::now() + SPAWN_WAIT;
            let mut group = self.0.load(Ordering::SeqCst);
            while group == SPAWNING && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
                group = self.0.load(Ordering::SeqCst);
            }
            // `NONE` (0) and a still-pending `SPAWNING` (-1) are not pids.
            (group > 0)
                .then_some(group)
                .and_then(rustix::process::Pid::from_raw)
        }

        fn forward_registered(&self, signal: i32) {
            if let Some(pid) = self.wait()
                && let Some(signal) = rustix::process::Signal::from_named_raw(signal)
            {
                let _ = rustix::process::kill_process(pid, signal);
            }
        }
    }

    static SLOT: Slot = Slot::new();

    /// The single unbounded child, which shares this process's group: a signal
    /// aimed at `symvault run` alone must reach the child's pid, never the
    /// group (that would signal the CLI itself).
    static CHILD: Slot = Slot::new();

    /// Registration of one child's group; cleared on drop.
    pub(crate) struct Guard(());

    /// Marks a spawn as imminent. A signal arriving before [`Guard::set`]
    /// waits for the pid instead of dying with the child unreachable.
    pub(crate) fn begin() -> Guard {
        SLOT.begin();
        Guard(())
    }

    impl Guard {
        /// Registers the spawned child (its own group leader).
        pub(crate) fn set(&self, pid: u32) {
            SLOT.set(pid);
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            SLOT.clear();
        }
    }

    /// Delivers `signal` to the registered child group, if any.
    pub(crate) fn forward(signal: i32) {
        SLOT.forward(signal);
    }

    /// Registration of the unbounded child's pid; cleared on drop.
    pub(crate) struct ChildGuard(());

    /// Marks an unbounded spawn as imminent (#1623). The child stays in this
    /// process's group, so the signal goes to its pid when
    /// [`forward_registered`] runs.
    pub(crate) fn begin_child() -> ChildGuard {
        CHILD.begin();
        ChildGuard(())
    }

    impl ChildGuard {
        /// Registers the spawned child's pid.
        pub(crate) fn set(&self, pid: u32) {
            CHILD.set(pid);
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            CHILD.clear();
        }
    }

    /// Delivers `signal` to the registered unbounded child's pid, if any.
    pub(crate) fn forward_registered(signal: i32) {
        CHILD.forward_registered(signal);
    }

    /// Set by the signal thread just before it forwards a signal that ends
    /// this process (`process_signals`).
    static TERMINATING: AtomicBool = AtomicBool::new(false);

    /// Marks the process as ending by a signal. Call before forwarding it.
    pub(crate) fn begin_termination() {
        TERMINATING.store(true, Ordering::SeqCst);
    }

    /// Called once the child is gone. When it died because the CLI is ending
    /// by a forwarded signal, this thread must not race the signal thread to
    /// an ordinary exit (status 1 for the killed child): park until that
    /// thread ends the process by the signal, as Go dies by it.
    pub(crate) fn wait_if_terminating() {
        while TERMINATING.load(Ordering::SeqCst) {
            std::thread::park();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::process::{CommandExt, ExitStatusExt};

        #[test]
        fn slot_registers_and_clears_the_group() {
            let slot = Slot::new();
            slot.begin();
            assert_eq!(slot.0.load(Ordering::SeqCst), SPAWNING);
            slot.set(4242);
            assert_eq!(slot.0.load(Ordering::SeqCst), 4242);
            slot.clear();
            assert_eq!(slot.0.load(Ordering::SeqCst), NONE);
        }

        #[test]
        fn forward_signals_the_registered_child_group_only() {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .process_group(0)
                .spawn()
                .expect("spawn sleep");
            let slot = Slot::new();
            // Nothing registered: the signal goes nowhere.
            slot.forward(libc::SIGTERM);
            assert!(child.try_wait().expect("try_wait").is_none());
            slot.begin();
            slot.set(child.id());
            slot.forward(libc::SIGTERM);
            let status = child.wait().expect("child ends");
            assert_eq!(status.signal(), Some(libc::SIGTERM));
        }

        #[test]
        fn forward_registered_signals_the_child_pid_without_its_group() {
            // The unbounded `run` child shares this process's group, so the
            // signal must go to its pid: signalling the group would hit us.
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn sleep");
            let slot = Slot::new();
            slot.begin();
            slot.set(child.id());
            slot.forward_registered(libc::SIGTERM);
            let status = child.wait().expect("child ends");
            assert_eq!(status.signal(), Some(libc::SIGTERM));
        }
    }
}

/// Execute a command using the caller-selected environment policy.
///
/// The process itself is deliberately kept behind this small seam so `run`
/// and `file use` share bounded capture, timeout handling, and redaction. A
/// timeout returns a result with `timed_out` set, allowing a caller to retain
/// Go's result-plus-error semantics while attachment commands can keep their
/// existing string error API.
pub(crate) fn run_process(options: ProcessOptions<'_>) -> Result<ProcessResult, String> {
    run_process_with_output(options, None)
}

/// [`run_process`] that also forwards each masked line to `output` as soon as
/// the child writes it (#1623). `run` uses this so a long-running service logs
/// while it runs.
pub(crate) fn run_process_streaming(
    options: ProcessOptions<'_>,
    output: Arc<dyn OutputSink>,
) -> Result<ProcessResult, String> {
    run_process_with_output(options, Some(output))
}

fn run_process_with_output(
    options: ProcessOptions<'_>,
    output: Option<Arc<dyn OutputSink>>,
) -> Result<ProcessResult, String> {
    if options.command.is_empty() {
        return Err("command must contain at least one element".to_owned());
    }
    let mut materialized_files = materialize_secret_files(options.files)?;
    // Go creates the timeout context here, before it builds the environment, and
    // `exec.Cmd.Start` refuses to start a process whose context already expired.
    let deadline_began = Instant::now();

    let mut child_command = Command::new(&options.command[0]);
    child_command.args(&options.command[1..]);
    #[cfg(unix)]
    if options.timeout.is_some() {
        use std::os::unix::process::CommandExt;
        // Only a bounded run needs its own group, so a timeout can kill the
        // whole tree. An unbounded run stays in the caller's group like Go's
        // os/exec child: a terminal Ctrl-C (SIGINT to the foreground group)
        // then reaches the child instead of orphaning it, and the child keeps
        // terminal reads. ponytail: process-group scope; detached descendants
        // need OS-specific supervision.
        // A terminal Ctrl-C then reaches only this process, so the CLI's
        // signal thread forwards SIGINT/SIGTERM/SIGHUP/SIGQUIT to this group
        // before dying (`run_commands::child_group`, ADR 0034 item 12).
        child_command.process_group(0);
    }
    // Registered before the spawn so a signal in the fork window still waits
    // for the pid; cleared on every exit path when the guard drops.
    #[cfg(unix)]
    let group_guard = options.timeout.is_some().then(child_group::begin);
    // An unbounded child shares this process's group (a terminal Ctrl-C reaches
    // it), so a signal aimed at `symvault run` alone must be forwarded to the
    // child's pid instead (#1623). Only the `run` path registers it: the
    // attachment and MCP callers keep the old lifecycle.
    #[cfg(unix)]
    let child_guard =
        (options.timeout.is_none() && output.is_some()).then(child_group::begin_child);
    child_command.env_clear();
    for &key in options.whitelist {
        if let Some(value) = std::env::var_os(key) {
            child_command.env(key, value);
        }
    }

    let mut rejected_env_vars = Vec::new();
    for name in options
        .passthrough
        .iter()
        .flat_map(|names| names.split(','))
        .filter(|name| !name.is_empty())
    {
        if is_sensitive_env_name(name) {
            rejected_env_vars.push(name.to_owned());
            continue;
        }
        if let Some(value) = std::env::var_os(name) {
            child_command.env(name, value);
        }
    }
    rejected_env_vars.sort();

    for (name, value) in options.environment {
        child_command.env(name, value);
    }
    for (name, value) in options.extra_environment {
        child_command.env(name, value);
    }
    for (name, value) in &materialized_files.environment {
        child_command.env(name, value);
    }
    if let Some(directory) = options.working_directory {
        child_command.current_dir(directory);
    }
    child_command.stdout(Stdio::piped()).stderr(Stdio::piped());

    if options
        .timeout
        .is_some_and(|limit| deadline_began.elapsed() >= limit)
    {
        return Err(cleanup_after_command_error(
            &mut materialized_files,
            "failed to run command: context deadline exceeded".to_owned(),
        ));
    }
    let mut child = match child_command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return Err(cleanup_after_command_error(
                &mut materialized_files,
                format!(
                    "failed to run command: {}",
                    go_exec_error(
                        &options.command[0],
                        options.working_directory.is_none_or(Path::exists),
                        &error
                    )
                ),
            ));
        }
    };
    #[cfg(unix)]
    if let Some(guard) = &group_guard {
        guard.set(child.id());
    }
    #[cfg(unix)]
    if let Some(guard) = &child_guard {
        guard.set(child.id());
    }
    let stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let error = terminate_after_spawn_failure::<ProcessResult>(
                &mut child,
                "failed to capture command stdout",
            )
            .expect_err("spawn failure helper always returns an error");
            return Err(cleanup_after_command_error(&mut materialized_files, error));
        }
    };
    let stderr = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            let error = terminate_after_spawn_failure::<ProcessResult>(
                &mut child,
                "failed to capture command stderr",
            )
            .expect_err("spawn failure helper always returns an error");
            return Err(cleanup_after_command_error(&mut materialized_files, error));
        }
    };
    // #1623: with a sink, every line is masked and written as soon as it is
    // read. Both threads own their redaction copy so they stay detached (a
    // timed-out descendant may keep the pipe open).
    let stream_redactions = output
        .is_some()
        .then(|| Arc::new(options.redactions.to_vec()));
    let generic_redaction = options.generic_redaction;
    let progress = Arc::new(AtomicU64::new(0));
    let stdout_watch = pipe_watch(&stdout);
    let stderr_watch = pipe_watch(&stderr);
    let stdout_reader = {
        let sink = output.clone();
        let redactions = stream_redactions.clone();
        let progress = Arc::clone(&progress);
        thread::spawn(move || {
            read_process_output(
                stdout,
                OutputStream::Stdout,
                sink.as_deref(),
                redactions.as_deref().map(Vec::as_slice),
                generic_redaction,
                &progress,
            )
        })
    };
    let stderr_reader = {
        let sink = output.clone();
        let redactions = stream_redactions.clone();
        let progress = Arc::clone(&progress);
        thread::spawn(move || {
            read_process_output(
                stderr,
                OutputStream::Stderr,
                sink.as_deref(),
                redactions.as_deref().map(Vec::as_slice),
                generic_redaction,
                &progress,
            )
        })
    };
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if options
                    .timeout
                    .is_some_and(|limit| started.elapsed() >= limit)
                {
                    timed_out = true;
                    terminate_process_tree(&mut child);
                    match child.wait() {
                        Ok(status) => break status,
                        Err(error) => {
                            return Err(cleanup_after_command_error(
                                &mut materialized_files,
                                format!("wait for timed out command: {error}"),
                            ));
                        }
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                terminate_process_tree(&mut child);
                let _ = child.wait();
                return Err(cleanup_after_command_error(
                    &mut materialized_files,
                    format!("wait for command: {error}"),
                ));
            }
        }
    };
    #[cfg(unix)]
    child_group::wait_if_terminating();
    let duration = started.elapsed();

    if timed_out {
        // A descendant may inherit a pipe and keep it open after the direct
        // child is killed. Detach bounded readers so timeout cleanup does not
        // wait for an unrelated descendant.
        drop(stdout_reader);
        drop(stderr_reader);
        if let Err(error) = materialized_files.cleanup() {
            return Err(cleanup_error_message(error));
        }
        return Ok(ProcessResult {
            stdout: String::new(),
            stderr: String::new(),
            // Go reports -1 for deadline cancellation regardless of the
            // platform-specific status produced after killing the child.
            exit_code: -1,
            timed_out: true,
            duration,
            stdout_truncated: false,
            stderr_truncated: false,
            rejected_env_vars,
        });
    }

    let reader_grace = if output.is_some() {
        STREAMING_READER_GRACE
    } else {
        READER_GRACE
    };
    let ((stdout, stdout_truncated), (stderr, stderr_truncated)) = join_process_readers(
        stdout_reader,
        stderr_reader,
        [&stdout_watch, &stderr_watch],
        &progress,
        reader_grace,
    );
    let stdout = redact_process_output(&stdout, options.redactions, options.generic_redaction);
    let stderr = redact_process_output(&stderr, options.redactions, options.generic_redaction);
    if let Err(error) = materialized_files.cleanup() {
        return Err(cleanup_error_message(error));
    }
    Ok(ProcessResult {
        stdout,
        stderr,
        exit_code: status.code().unwrap_or(-1),
        timed_out: false,
        duration,
        stdout_truncated,
        stderr_truncated,
        rejected_env_vars,
    })
}

static SECRET_FILE_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct MaterializedSecretFile {
    path: PathBuf,
    handle: Option<fs::File>,
    length: u64,
}

struct MaterializedSecretFiles {
    directory: Option<PathBuf>,
    files: Vec<MaterializedSecretFile>,
    environment: Vec<(OsString, OsString)>,
}

impl Drop for MaterializedSecretFiles {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl MaterializedSecretFiles {
    fn cleanup(&mut self) -> std::io::Result<()> {
        let mut cleanup_error = None;
        for file in &mut self.files {
            let zeros = [0u8; 8192];
            if let Some(mut handle) = file.handle.take() {
                let zero_result = (|| {
                    std::io::Seek::seek(&mut handle, std::io::SeekFrom::Start(0))?;
                    let mut remaining = file.length;
                    while remaining > 0 {
                        let count = remaining.min(zeros.len() as u64) as usize;
                        std::io::Write::write_all(&mut handle, &zeros[..count])?;
                        remaining -= count as u64;
                    }
                    handle.sync_all()
                })();
                match zero_result {
                    Ok(()) => drop(handle),
                    Err(error) => {
                        cleanup_error.get_or_insert(error);
                        // Keep the writer for Drop's best-effort retry. The
                        // command result already fails closed on this cleanup
                        // error, and a transient sharing error may clear on a
                        // second attempt.
                        file.handle = Some(handle);
                    }
                }
            }
            if let Err(error) = fs::remove_file(&file.path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                cleanup_error.get_or_insert(error);
            }
        }
        if let Some(directory) = self.directory.as_ref() {
            // Never recurse into child-controlled contents. An unexpected
            // replacement remains on disk instead of deleting outside data.
            match fs::remove_dir(directory) {
                Ok(()) => self.directory = None,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.directory = None;
                }
                Err(error) => {
                    cleanup_error.get_or_insert(error);
                }
            }
        }
        cleanup_error.map_or(Ok(()), Err)
    }
}

fn materialize_secret_files(
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<MaterializedSecretFiles, String> {
    let mut materialized = MaterializedSecretFiles {
        directory: None,
        files: Vec::with_capacity(files.len()),
        environment: Vec::with_capacity(files.len()),
    };
    if files.is_empty() {
        return Ok(materialized);
    }

    let mut directory = None;
    for _ in 0..64 {
        let sequence = SECRET_FILE_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate =
            std::env::temp_dir().join(format!("symvault-file-{}-{sequence}", std::process::id()));
        match create_secret_file_directory(&candidate) {
            Ok(()) => {
                directory = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("create ephemeral file directory: {error}")),
        }
    }
    let directory = directory.ok_or_else(|| {
        "create ephemeral file directory: temporary name space exhausted".to_owned()
    })?;
    materialized.directory = Some(directory.clone());

    for (name, content) in files {
        if !is_safe_secret_file_name(name) {
            return Err(format!(
                "invalid file name {name:?}: must match [A-Za-z0-9_]+"
            ));
        }
        let path = directory.join(name);
        let handle = create_secret_file(&path)
            .map_err(|error| format!("materialize file {name:?}: {error}"))?;
        materialized.files.push(MaterializedSecretFile {
            path: path.clone(),
            handle: Some(handle),
            length: content.len() as u64,
        });
        let file = materialized
            .files
            .last_mut()
            .and_then(|file| file.handle.as_mut())
            .expect("newly materialized file has an open handle");
        std::io::Write::write_all(file, content)
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("materialize file {name:?}: {error}"))?;
        materialized.environment.push((
            OsString::from(format!("SYMVAULT_FILE_{name}")),
            path.as_os_str().to_os_string(),
        ));
    }
    Ok(materialized)
}

fn is_safe_secret_file_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(unix)]
fn create_secret_file_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_secret_file_directory(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn create_secret_file(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_secret_file(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn terminate_process_tree(child: &mut std::process::Child) {
    // ponytail: Windows kills the direct child; Job Objects can extend this later.
    #[cfg(unix)]
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32)
        && rustix::process::kill_process_group(pid, rustix::process::Signal::KILL).is_ok()
    {
        return;
    }
    let _ = child.kill();
}

fn terminate_after_spawn_failure<T>(
    child: &mut std::process::Child,
    message: &str,
) -> Result<T, String> {
    terminate_process_tree(child);
    let _ = child.wait();
    Err(message.to_owned())
}

fn cleanup_after_command_error(
    materialized: &mut MaterializedSecretFiles,
    message: String,
) -> String {
    if materialized.cleanup().is_err() {
        format!("{message}; failed to securely clean temporary secret files")
    } else {
        message
    }
}

fn cleanup_error_message(_error: std::io::Error) -> String {
    "failed to securely clean temporary secret files".to_owned()
}

fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let normalized: String = upper
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect();
    let joined = normalized.replace('_', "");
    [
        "PASSPHRASE",
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "APIKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "PRIVATEKEY",
    ]
    .iter()
    .any(|token| joined.contains(token) || normalized.split('_').any(|part| part == *token))
}

/// A duplicate of one reader's pipe end, polled while that reader looks stalled
/// (#1720). It is a read end, so holding it never delays the stream's EOF.
#[cfg(unix)]
type PipeWatch = Option<std::os::fd::OwnedFd>;
#[cfg(not(unix))]
type PipeWatch = Option<std::convert::Infallible>;

#[cfg(unix)]
fn pipe_watch(stream: &impl std::os::fd::AsFd) -> PipeWatch {
    stream.as_fd().try_clone_to_owned().ok()
}

// ponytail: Windows keeps the progress-only grace; PeekNamedPipe could add the
// same check there.
#[cfg(not(unix))]
fn pipe_watch<T>(_: &T) -> PipeWatch {
    None
}

/// Whether the reader of this pipe will make progress once it is scheduled:
/// unread bytes wait in the pipe, or every writer has closed it so the next read
/// ends the stream. Only an empty pipe that a live writer (a descendant that
/// inherited it) keeps open reports neither.
#[cfg(unix)]
fn pipe_has_pending_input(watch: &PipeWatch) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let Some(fd) = watch else {
        return false;
    };
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&now)).is_ok_and(|ready| ready > 0)
}

#[cfg(not(unix))]
fn pipe_has_pending_input(_: &PipeWatch) -> bool {
    false
}

/// Join both readers, giving a reader that is still making progress as long as
/// it needs; a reader blocked on a pipe a descendant inherited is dropped after
/// `grace` without progress, exactly as before.
///
/// #1720: a reader that is only starved (a loaded machine did not schedule it)
/// shows no progress either, yet its pipe still holds the child's last lines or
/// is already at EOF. While a watched pipe reports pending input the deadline
/// keeps moving, so those lines are forwarded instead of dropped.
fn join_process_readers(
    stdout_reader: thread::JoinHandle<(Vec<u8>, bool)>,
    stderr_reader: thread::JoinHandle<(Vec<u8>, bool)>,
    watches: [&PipeWatch; 2],
    progress: &AtomicU64,
    grace: Duration,
) -> ((Vec<u8>, bool), (Vec<u8>, bool)) {
    let mut deadline = Instant::now() + grace;
    let mut seen = progress.load(Ordering::Relaxed);
    while !stdout_reader.is_finished() || !stderr_reader.is_finished() {
        let now = Instant::now();
        let current = progress.load(Ordering::Relaxed);
        let pending = (!stdout_reader.is_finished() && pipe_has_pending_input(watches[0]))
            || (!stderr_reader.is_finished() && pipe_has_pending_input(watches[1]));
        if current != seen || pending {
            seen = current;
            deadline = now + grace;
        }
        if now >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    let stdout = if stdout_reader.is_finished() {
        stdout_reader.join().unwrap_or_default()
    } else {
        drop(stdout_reader);
        (Vec::new(), false)
    };
    let stderr = if stderr_reader.is_finished() {
        stderr_reader.join().unwrap_or_default()
    } else {
        drop(stderr_reader);
        (Vec::new(), false)
    };
    (stdout, stderr)
}

/// Read one child stream, bounded at [`MAX_PROCESS_OUTPUT`], and — when a sink
/// is present — forward each masked line as soon as it is complete (#1623).
///
/// The byte cap from #634 is applied twice: the retained capture keeps the
/// first [`MAX_PROCESS_OUTPUT`] bytes, and one forwarded line may not exceed it
/// either. A line past that bound is written as its capped prefix plus the
/// newline that ends it, the excess is dropped, and the result is flagged as
/// truncated; the reader keeps draining so the child never blocks.
fn read_process_output(
    mut reader: impl Read,
    stream: OutputStream,
    sink: Option<&dyn OutputSink>,
    redactions: Option<&[Vec<u8>]>,
    generic_redaction: bool,
    progress: &AtomicU64,
) -> (Vec<u8>, bool) {
    let mut captured = Vec::with_capacity(MAX_PROCESS_OUTPUT);
    let mut buffer = [0u8; 8192];
    let mut truncated = false;
    let mut line = Vec::new();
    let mut overlong = false;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                progress.fetch_add(count as u64, Ordering::Relaxed);
                let chunk = &buffer[..count];
                let remaining = MAX_PROCESS_OUTPUT.saturating_sub(captured.len());
                captured.extend_from_slice(&chunk[..count.min(remaining)]);
                truncated |= count > remaining;
                let Some(sink) = sink else { continue };
                for &byte in chunk {
                    if byte == b'\n' {
                        let mut text = masked_line(&line, redactions, generic_redaction);
                        text.push('\n');
                        sink.line(stream, &text);
                        line.clear();
                        overlong = false;
                    } else if overlong {
                        // Past the per-line masking limit: drain without
                        // buffering, the prefix was already forwarded.
                    } else if line.len() >= MAX_PROCESS_OUTPUT {
                        let text = masked_line(&line, redactions, generic_redaction);
                        sink.line(stream, &text);
                        line.clear();
                        overlong = true;
                        truncated = true;
                    } else {
                        line.push(byte);
                    }
                }
            }
            Err(_) => break,
        }
    }
    if let Some(sink) = sink
        && !line.is_empty()
    {
        let text = masked_line(&line, redactions, generic_redaction);
        sink.line(stream, &text);
    }
    (captured, truncated)
}

/// The masked text of one line without its terminator.
fn masked_line(line: &[u8], redactions: Option<&[Vec<u8>]>, generic_redaction: bool) -> String {
    match redactions {
        Some(redactions) => redact_process_output(line, redactions, generic_redaction),
        None => String::from_utf8_lossy(line).into_owned(),
    }
}

fn redact_process_output(output: &[u8], redactions: &[Vec<u8>], generic_redaction: bool) -> String {
    let mut output = output.to_vec();
    if generic_redaction {
        let text = String::from_utf8_lossy(&output).into_owned();
        let values = redactions
            .iter()
            .filter_map(|value| String::from_utf8(value.clone()).ok())
            .collect::<Vec<_>>();
        let (text, _) = redact_known_values(&text, &values, "***");
        output = text.into_bytes();
    }
    // Replace longer values first so a short secret that is a prefix of a
    // longer one cannot expose the longer value's suffix. The generic run
    // path above already merged all exact spans against the original text;
    // retain this byte-oriented path for attachment commands.
    if !generic_redaction {
        let mut order: Vec<_> = (0..redactions.len()).collect();
        order.sort_by_key(|&index| std::cmp::Reverse(redactions[index].len()));
        for index in order {
            output = replace_bytes(&output, &redactions[index], b"***");
        }
    }
    let output = String::from_utf8_lossy(&output).into_owned();
    if !generic_redaction {
        return output;
    }

    // The core scanner is the shared Rust redaction boundary. Keep scanning
    // after exact masking so pattern matches cannot expose a known-value
    // suffix; detector failures fail closed through ScanError::safe_result.
    let mut scanner = Scanner::new(vec![Box::new(PatternDetector::new())]);
    match scanner.scan(&output, &ScanOptions::default()) {
        Ok(result) => result.text,
        Err(error) => error.safe_result.text,
    }
}

fn replace_bytes(input: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return input.to_vec();
    }
    let mut result = Vec::with_capacity(input.len());
    let mut cursor = 0;
    while cursor < input.len() {
        if input[cursor..].starts_with(needle) {
            result.extend_from_slice(replacement);
            cursor += needle.len();
        } else {
            result.push(input[cursor]);
            cursor += 1;
        }
    }
    result
}

pub(crate) fn format_timeout(timeout: Duration) -> String {
    let nanos = timeout.as_nanos();
    if nanos == 0 {
        return "0s".to_owned();
    }
    if nanos < 1_000 {
        return format!("{nanos}ns");
    }
    if nanos < 1_000_000 {
        return format_go_decimal(nanos, 1_000, "µs");
    }
    if nanos < 1_000_000_000 {
        return format_go_decimal(nanos, 1_000_000, "ms");
    }

    let seconds = nanos / 1_000_000_000;
    let remainder = nanos % 1_000_000_000;
    let mut result = String::new();
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    if hours > 0 {
        result.push_str(&format!("{hours}h"));
    }
    if hours > 0 || minutes > 0 {
        result.push_str(&format!("{minutes}m"));
    }
    result.push_str(&format_decimal_component(seconds, remainder));
    result.push('s');
    result
}

fn format_go_decimal(value: u128, unit: u128, suffix: &str) -> String {
    let whole = value / unit;
    let remainder = value % unit;
    if remainder == 0 {
        return format!("{whole}{suffix}");
    }
    format!("{}{}", format_fraction(whole, remainder, unit), suffix)
}

fn format_decimal_component(whole: u128, nanos: u128) -> String {
    if nanos == 0 {
        return whole.to_string();
    }
    format_fraction(whole, nanos, 1_000_000_000)
}

fn format_fraction(whole: u128, fraction: u128, unit: u128) -> String {
    let mut digits = fraction.to_string();
    let width = match unit {
        1_000 => 3,
        1_000_000 => 6,
        _ => 9,
    };
    while digits.len() < width {
        digits.insert(0, '0');
    }
    while digits.ends_with('0') {
        digits.pop();
    }
    format!("{whole}.{digits}")
}

/// Renders a spawn failure the way Go's `os/exec` does: a name without a path
/// separator that is not on `PATH` is `exec.ErrNotFound`, a missing path is the
/// `fork/exec` error. A missing working directory keeps the system text.
fn go_exec_error(program: &str, working_directory_exists: bool, error: &std::io::Error) -> String {
    if error.kind() != std::io::ErrorKind::NotFound || !working_directory_exists {
        return error.to_string();
    }
    if program.contains(std::path::is_separator) {
        return format!("fork/exec {program}: no such file or directory");
    }
    format!(
        "exec: {}: executable file not found in $PATH",
        symvault_core::go_quote(program)
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;
    use symvault_crypto::generate_identity;
    use symvault_store::Store;

    use super::*;

    static TEST_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TemporaryEnvFile(PathBuf);

    impl TemporaryEnvFile {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TemporaryEnvFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn temporary_env_file(contents: &[u8]) -> TemporaryEnvFile {
        let sequence = TEST_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "symvault-run-env-{}-{sequence}.env",
            std::process::id()
        ));
        fs::write(&path, contents).expect("temporary env file");
        TemporaryEnvFile(path)
    }

    struct TemporaryVault(PathBuf);

    impl TemporaryVault {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TemporaryVault {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temporary_vault() -> (TemporaryVault, Identity) {
        let sequence = TEST_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "symvault-run-resolver-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(path.join("entries")).expect("temporary vault entries");
        fs::write(path.join("config.yaml"), b"vault:\n  format_version: 2\n")
            .expect("temporary vault config");
        fs::write(path.join("identity.age"), b"synthetic identity marker")
            .expect("temporary vault identity marker");
        (TemporaryVault(path), generate_identity())
    }

    fn write_test_entry(
        root: &Path,
        identity: &Identity,
        path: &str,
        data: BTreeMap<String, Value>,
    ) {
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root),
            identity,
        )
        .expect("open temporary vault");
        store
            .write_new_entry(
                path,
                &Entry {
                    path: path.to_owned(),
                    data: data.into(),
                    ..Entry::default()
                },
                identity,
            )
            .expect("write temporary entry");
    }

    fn resolver<'a>(
        values: &'a BTreeMap<&'a str, &'a str>,
    ) -> impl FnMut(&str) -> Result<String, String> + 'a {
        move |reference| {
            values
                .get(reference)
                .map(|value| (*value).to_owned())
                .ok_or_else(|| format!("secret ref not found: {reference}"))
        }
    }

    #[test]
    fn builds_mappings_with_go_order_and_last_flag_wins() {
        let values = BTreeMap::from([
            ("first.value", "one"),
            ("second.value", "two"),
            ("replacement.value", "three"),
        ]);
        let env_flags = vec![
            "VALUE=first.value".to_owned(),
            "VALUE=replacement.value".to_owned(),
        ];
        // File parsing is tested independently; this test only exercises the
        // resolver/overlay path without touching a filesystem.
        let parsed =
            parse_env_file_contents(Path::new(".env.one"), "# comment\nOTHER=second.value\n\n")
                .expect("env file contents");
        assert_eq!(parsed.get("OTHER"), Some(&"second.value".to_owned()));

        let mut resolve = resolver(&values);
        let direct =
            build_secret_environment(&env_flags, &[], &mut resolve).expect("direct mappings");
        assert_eq!(direct.values.get("VALUE"), Some(&"three".to_owned()));
    }

    #[test]
    fn rejects_cross_source_duplicate_without_resolving_or_disclosing_values() {
        let values = BTreeMap::from([("value", "secret-value")]);
        let env_file = temporary_env_file(b"TOKEN=value\n");
        let parsed = parse_env_file_contents(env_file.path(), "TOKEN=value\n").unwrap();
        assert_eq!(parsed.get("TOKEN"), Some(&"value".to_owned()));

        let env_flags = vec!["TOKEN=value".to_owned()];
        let mut resolve = resolver(&values);
        let error =
            build_secret_environment(&env_flags, &[env_file.path().to_path_buf()], &mut resolve)
                .err()
                .expect("duplicate mapping");
        assert!(error.contains("duplicate env var"));
        assert!(!error.contains("secret-value"));
    }

    #[test]
    fn matches_env_file_validation_cases() {
        let path = Path::new(".env.symvault");
        assert!(parse_env_file_contents(path, "\n # comment\nNAME=work.value\r\n").is_ok());
        assert!(
            parse_env_file_contents(path, "NOEQUALSIGN\n")
                .expect_err("missing separator")
                .contains("invalid format")
        );
        assert!(
            parse_env_file_contents(path, "=work.value\n")
                .expect_err("empty name")
                .contains("empty name or ref")
        );
        assert!(
            parse_env_file_contents(path, "NAME=\n")
                .expect_err("empty reference")
                .contains("empty name or ref")
        );
        assert!(
            parse_env_file_contents(path, &"A".repeat(64 * 1024))
                .expect_err("overlong line")
                .contains("read env file")
        );
        let invalid_utf8 = temporary_env_file(b"NAME=work.\xFFvalue\n");
        assert!(read_env_file(invalid_utf8.path()).is_ok());
    }

    #[test]
    fn rejects_invalid_flag_syntax_without_resolving() {
        let mut called = false;
        let error = build_secret_environment(&["NOEQUALSIGN".to_owned()], &[], |reference| {
            called = true;
            Ok(reference.to_owned())
        })
        .err()
        .expect("invalid flag");
        assert!(error.contains("invalid --env format"));
        assert!(!called);
    }

    #[test]
    fn resolves_dotted_paths_and_scalar_values_like_go() {
        let (vault, identity) = temporary_vault();
        write_test_entry(
            vault.path(),
            &identity,
            "service",
            BTreeMap::from([
                (
                    "password".to_owned(),
                    Value::String("synthetic-secret".into()),
                ),
                ("count".to_owned(), json!(42)),
                ("enabled".to_owned(), json!(true)),
                ("unset".to_owned(), Value::Null),
                ("".to_owned(), Value::String("empty-field".into())),
            ]),
        );
        write_test_entry(
            vault.path(),
            &identity,
            "github.com",
            BTreeMap::from([("token".to_owned(), Value::String("dotted-secret".into()))]),
        );

        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "service.password").unwrap(),
            "synthetic-secret"
        );
        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "service.count").unwrap(),
            "42"
        );
        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "service.enabled").unwrap(),
            "true"
        );
        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "service.unset").unwrap(),
            "<nil>"
        );
        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "github.com.token").unwrap(),
            "dotted-secret"
        );
        // #1619: a reference that names no field is refused with the field
        // names, never rendered as the Go `map[...]` text.
        let error = resolve_secret_ref(vault.path(), &identity, "service")
            .expect_err("a multi-field entry has no implicit field");
        assert!(error.contains("names no field"), "{error}");
        assert!(
            error.contains("password") && error.contains("count"),
            "{error}"
        );
        assert!(!error.contains("synthetic-secret"), "{error}");
        assert!(!error.contains("map["), "{error}");
    }

    #[test]
    fn bare_reference_uses_the_only_field_of_a_single_field_entry() {
        let (vault, identity) = temporary_vault();
        write_test_entry(
            vault.path(),
            &identity,
            "notary-key",
            BTreeMap::from([(
                "password".to_owned(),
                Value::String("synthetic-secret".into()),
            )]),
        );

        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "notary-key").unwrap(),
            "synthetic-secret"
        );
        assert_eq!(
            resolve_secret_ref(vault.path(), &identity, "notary-key.password").unwrap(),
            "synthetic-secret"
        );
    }

    #[test]
    fn missing_reference_reports_path_without_secret_value() {
        let (vault, identity) = temporary_vault();
        write_test_entry(
            vault.path(),
            &identity,
            "service",
            BTreeMap::from([(
                "password".to_owned(),
                Value::String("synthetic-secret".into()),
            )]),
        );

        let error = resolve_secret_ref(vault.path(), &identity, "missing.password")
            .expect_err("missing reference");
        assert_eq!(error, "secret ref not found: missing.password");
        assert!(!error.contains("synthetic-secret"));
    }

    #[test]
    fn process_redaction_replaces_each_known_value() {
        let redactions = vec![b"plain-secret".to_vec(), b"encoded-secret".to_vec()];
        assert_eq!(
            redact_process_output(b"plain-secret and encoded-secret", &redactions, false),
            "*** and ***"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mcp_command_executor_injects_and_redacts_the_resolved_environment() {
        let executor = McpCommandExecutor::new();
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf '%s:%s' \"$TOKEN\" \"$PLAIN\"".to_owned(),
        ];
        let environment = BTreeMap::from([
            ("TOKEN".to_owned(), "synthetic-secret".to_owned()),
            ("PLAIN".to_owned(), "literal-value".to_owned()),
        ]);
        let known_secret = vec![b"synthetic-secret".to_vec()];
        let result = executor
            .run(
                &command,
                &environment,
                &BTreeMap::new(),
                &known_secret,
                None,
                // Setup bound, not the behavior under test: generous so load and coverage
                // instrumentation cannot win the race (#1564-#1567).
                Duration::from_secs(30),
            )
            .expect("fake child process");

        assert_eq!(result.exit_code, 0);
        assert!(!result.timed_out);
        assert_eq!(result.stdout, "***:literal-value");
        assert!(!result.stdout.contains("synthetic-secret"));
        assert!(result.stdout.contains("literal-value"));
    }

    #[test]
    fn materialized_secret_file_cleanup_closes_handles_before_unlink() {
        let files = BTreeMap::from([("PIN".to_owned(), b"synthetic-file-pin".to_vec())]);
        let materialized = materialize_secret_files(&files).expect("materialize secret file");
        let path = PathBuf::from(
            materialized
                .environment
                .iter()
                .find(|(name, _)| name == "SYMVAULT_FILE_PIN")
                .expect("file environment assignment")
                .1
                .clone(),
        );
        let directory = path.parent().expect("private file directory").to_path_buf();
        assert!(path.exists());
        assert!(directory.exists());

        drop(materialized);

        assert!(!path.exists(), "secret file remains after cleanup");
        assert!(
            !directory.exists(),
            "private directory remains after cleanup"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mcp_command_executor_materializes_private_files_and_cleans_them_after_success() {
        let marker = tempfile::tempdir().expect("marker directory");
        let environment = BTreeMap::from([(
            "MARKER".to_owned(),
            marker
                .path()
                .join("file-path")
                .to_string_lossy()
                .into_owned(),
        )]);
        let files = BTreeMap::from([("PIN".to_owned(), b"synthetic-file-pin".to_vec())]);
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            r#"printf '%s\n' "$(ls -ld "$(dirname "$SYMVAULT_FILE_PIN")" | cut -c1-10)" "$(ls -l "$SYMVAULT_FILE_PIN" | cut -c1-10)" "$(cat "$SYMVAULT_FILE_PIN")" "$SYMVAULT_FILE_PIN""#.to_owned(),
        ];
        let result = McpCommandExecutor::new()
            .run(
                &command,
                &environment,
                &files,
                &[b"synthetic-file-pin".to_vec()],
                None,
                Duration::from_secs(30),
            )
            .expect("child should read its temporary secret file");

        assert_eq!(result.exit_code, 0, "{}", result.stderr);
        let lines = result.stdout.lines().collect::<Vec<_>>();
        assert_eq!(lines[0], "drwx------");
        assert_eq!(lines[1], "-rw-------");
        assert_eq!(lines[2], "***");
        let path = PathBuf::from(lines[3]);
        assert!(!path.exists(), "secret file remains after child exit");
        assert!(
            !path.parent().expect("private temp directory").exists(),
            "private directory remains after child exit"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mcp_command_executor_cleans_materialized_files_after_timeout() {
        let marker = tempfile::tempdir().expect("marker directory");
        let marker_path = marker.path().join("file-path");
        let environment = BTreeMap::from([(
            "MARKER".to_owned(),
            marker_path.to_string_lossy().into_owned(),
        )]);
        let files = BTreeMap::from([("PIN".to_owned(), b"synthetic-file-pin".to_vec())]);
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf '%s' \"$SYMVAULT_FILE_PIN\" > \"$MARKER\"; sleep 10".to_owned(),
        ];
        let result = McpCommandExecutor::new()
            .run(
                &command,
                &environment,
                &files,
                &[b"synthetic-file-pin".to_vec()],
                None,
                Duration::from_millis(500),
            )
            .expect("timed out command returns its result");

        assert!(result.timed_out);
        let path = PathBuf::from(fs::read_to_string(marker_path).expect("child wrote path"));
        assert!(!path.exists(), "secret file remains after timeout");
        assert!(
            !path.parent().expect("private temp directory").exists(),
            "private directory remains after timeout"
        );
    }

    #[test]
    fn process_redaction_masks_overlapping_longer_value_first() {
        let redactions = vec![b"token".to_vec(), b"token-suffix".to_vec()];
        assert_eq!(
            redact_process_output(b"token-suffix", &redactions, false),
            "***"
        );
    }

    #[test]
    fn generic_process_redaction_merges_overlapping_known_values() {
        let redactions = vec![b"abcd".to_vec(), b"bcde".to_vec()];
        assert_eq!(redact_process_output(b"abcde", &redactions, true), "***");
    }

    #[test]
    fn run_redaction_applies_shared_pattern_scanner_after_known_values() {
        let pattern = ["AKIA", "ABCDEFGHIJKLMNOP"].concat();
        let input = format!("known-secret {pattern}");
        let redactions = vec![b"known-secret".to_vec()];
        assert_eq!(
            redact_process_output(input.as_bytes(), &redactions, true),
            "*** [REDACTED]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn process_timeout_kills_descendants_in_the_child_process_group() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let marker = directory.path().join("survivor");
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "(sleep 0.4; printf survivor > \"$1\") & wait".to_owned(),
            "sh".to_owned(),
            marker.to_string_lossy().into_owned(),
        ];
        let empty = BTreeMap::new();
        let result = run_process(ProcessOptions {
            command: &command,
            environment: &empty,
            files: &BTreeMap::new(),
            extra_environment: &[],
            passthrough: &[],
            working_directory: None,
            timeout: Some(Duration::from_millis(120)),
            redactions: &[],
            generic_redaction: false,
            whitelist: &[],
        })
        .expect("timed out child should return a result");

        assert!(result.timed_out);
        assert_eq!(result.exit_code, -1);
        thread::sleep(Duration::from_millis(500));
        assert!(!marker.exists(), "descendant survived command timeout");
    }

    #[cfg(unix)]
    fn child_process_group(timeout: Option<Duration>) -> (i32, i32) {
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "ps -o pgid= -p $$".to_owned(),
        ];
        let result = run_process(ProcessOptions {
            command: &command,
            environment: &BTreeMap::new(),
            files: &BTreeMap::new(),
            extra_environment: &[],
            passthrough: &[],
            working_directory: None,
            timeout,
            redactions: &[],
            generic_redaction: false,
            whitelist: &["PATH"],
        })
        .expect("child command should succeed");
        let child = result.stdout.trim().parse().expect("numeric process group");
        (rustix::process::getpgrp().as_raw_nonzero().get(), child)
    }

    /// #1720: a reader thread that is scheduled only after the grace expired.
    #[cfg(unix)]
    fn starved_reader(
        pipe: std::io::PipeReader,
        start: std::sync::mpsc::Receiver<()>,
    ) -> thread::JoinHandle<(Vec<u8>, bool)> {
        thread::spawn(move || {
            let _ = start.recv();
            let mut output = Vec::new();
            let _ = std::io::Read::read_to_end(&mut &pipe, &mut output);
            (output, false)
        })
    }

    #[cfg(unix)]
    #[test]
    fn a_starved_reader_still_forwards_the_last_lines_after_the_child_exits() {
        let (pipe, mut writer) = std::io::pipe().expect("pipe");
        std::io::Write::write_all(&mut writer, b"-la\n--\n").expect("write");
        drop(writer);
        let (empty, empty_writer) = std::io::pipe().expect("pipe");
        drop(empty_writer);
        let watches = [pipe_watch(&pipe), pipe_watch(&empty)];
        let (release, start) = std::sync::mpsc::channel();
        let (release_empty, start_empty) = std::sync::mpsc::channel();
        let stdout = starved_reader(pipe, start);
        let stderr = starved_reader(empty, start_empty);
        // Both readers stay unscheduled for four grace periods, then run.
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            let _ = release.send(());
            let _ = release_empty.send(());
        });
        let progress = AtomicU64::new(0);
        let ((stdout, _), (stderr, _)) = join_process_readers(
            stdout,
            stderr,
            [&watches[0], &watches[1]],
            &progress,
            Duration::from_millis(50),
        );
        releaser.join().expect("releaser");
        assert_eq!(stdout, b"-la\n--\n");
        assert!(stderr.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_a_live_descendant_holds_open_is_still_dropped_after_the_grace() {
        let (held, held_writer) = std::io::pipe().expect("pipe");
        let (done, done_writer) = std::io::pipe().expect("pipe");
        drop(done_writer);
        let watches = [pipe_watch(&held), pipe_watch(&done)];
        let progress = AtomicU64::new(0);
        let stdout = thread::spawn(move || {
            let mut output = Vec::new();
            let _ = std::io::Read::read_to_end(&mut &held, &mut output);
            (output, false)
        });
        let stderr = thread::spawn(move || {
            let mut output = Vec::new();
            let _ = std::io::Read::read_to_end(&mut &done, &mut output);
            (output, false)
        });
        let began = Instant::now();
        let ((stdout, _), _) = join_process_readers(
            stdout,
            stderr,
            [&watches[0], &watches[1]],
            &progress,
            Duration::from_millis(50),
        );
        assert!(stdout.is_empty());
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{:?}",
            began.elapsed()
        );
        drop(held_writer);
    }

    #[cfg(unix)]
    #[test]
    fn unbounded_run_keeps_the_child_in_the_callers_process_group_like_go() {
        // A terminal Ctrl-C signals the foreground group; Go's child receives it.
        let (parent, child) = child_process_group(None);
        assert_eq!(parent, child);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_run_isolates_the_child_so_a_timeout_can_kill_the_tree() {
        let (parent, child) = child_process_group(Some(Duration::from_secs(30)));
        assert_ne!(parent, child);
    }

    #[cfg(unix)]
    #[test]
    fn process_execution_redacts_injected_secret_from_real_child_output() {
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf 'secret=%s\\n' \"$TOKEN\"".to_owned(),
        ];
        let environment =
            BTreeMap::from([("TOKEN".to_owned(), "synthetic-secret-value".to_owned())]);
        let redactions = vec![b"synthetic-secret-value".to_vec()];
        let result = run_process(ProcessOptions {
            command: &command,
            environment: &environment,
            files: &BTreeMap::new(),
            extra_environment: &[],
            passthrough: &[],
            working_directory: None,
            timeout: Some(Duration::from_secs(30)),
            redactions: &redactions,
            generic_redaction: false,
            whitelist: &[],
        })
        .expect("child command should succeed");

        assert_eq!(result.stdout, "secret=***\n");
        assert_eq!(result.exit_code, 0);
    }

    /// #1623: a sink receives each line as its reader completes it, masked with
    /// the same boundary the capture uses, and the two streams stay separate.
    #[cfg(unix)]
    #[test]
    fn streaming_sink_receives_masked_lines_per_stream() {
        use std::sync::Mutex;

        struct RecordingSink(Mutex<Vec<(OutputStream, String)>>);

        impl OutputSink for RecordingSink {
            fn line(&self, stream: OutputStream, text: &str) {
                self.0
                    .lock()
                    .expect("recording sink lock")
                    .push((stream, text.to_owned()));
            }
        }

        let sink = Arc::new(RecordingSink(Mutex::new(Vec::new())));
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf 'out=%s\\n' \"$TOKEN\"; printf 'err=%s\\n' \"$TOKEN\" >&2".to_owned(),
        ];
        let environment =
            BTreeMap::from([("TOKEN".to_owned(), "synthetic-secret-value".to_owned())]);
        let redactions = vec![b"synthetic-secret-value".to_vec()];
        let result = run_process_streaming(
            ProcessOptions {
                command: &command,
                environment: &environment,
                files: &BTreeMap::new(),
                extra_environment: &[],
                passthrough: &[],
                working_directory: None,
                timeout: Some(Duration::from_secs(30)),
                redactions: &redactions,
                generic_redaction: false,
                whitelist: &[],
            },
            sink.clone(),
        )
        .expect("child command should succeed");

        assert_eq!(result.exit_code, 0);
        let lines = sink.0.lock().expect("recording sink lock");
        // The two streams are read by their own threads, so only each stream's
        // own content and separation are guaranteed here.
        assert!(lines.contains(&(OutputStream::Stdout, "out=***\n".to_owned())));
        assert!(lines.contains(&(OutputStream::Stderr, "err=***\n".to_owned())));
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    /// #1623 keeps the #634 bound as a per-line length limit: one overlong
    /// line is forwarded as its capped prefix, the excess is dropped, and the
    /// reader keeps draining.
    #[cfg(unix)]
    #[test]
    fn streaming_sink_caps_one_line_and_flags_truncation() {
        use std::sync::Mutex;

        struct CountingSink(Mutex<Vec<usize>>);

        impl OutputSink for CountingSink {
            fn line(&self, _stream: OutputStream, text: &str) {
                self.0.lock().expect("counting sink lock").push(text.len());
            }
        }

        let sink = Arc::new(CountingSink(Mutex::new(Vec::new())));
        let command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "i=0; while [ $i -lt 20 ]; do printf '%010000d' 0; i=$((i+1)); done; printf '\\n'"
                .to_owned(),
        ];
        let result = run_process_streaming(
            ProcessOptions {
                command: &command,
                environment: &BTreeMap::new(),
                files: &BTreeMap::new(),
                extra_environment: &[],
                passthrough: &[],
                working_directory: None,
                timeout: Some(Duration::from_secs(30)),
                redactions: &[],
                generic_redaction: false,
                whitelist: &["PATH"],
            },
            sink.clone(),
        )
        .expect("child command should succeed");

        assert_eq!(result.exit_code, 0);
        assert!(
            result.stdout_truncated,
            "the capture and line cap both apply"
        );
        let lines = sink.0.lock().expect("counting sink lock");
        assert_eq!(lines.len(), 2, "prefix, then the terminating newline");
        assert_eq!(lines[0], MAX_PROCESS_OUTPUT);
        assert_eq!(lines[1], 1);
    }

    #[test]
    fn process_passthrough_rejects_sensitive_names_without_disclosing_values() {
        assert!(is_sensitive_env_name("VAULT_PASS_PHRASE"));
        assert!(is_sensitive_env_name("api-key"));
        assert!(!is_sensitive_env_name("TERM_MODE"));
    }

    #[test]
    fn timeout_format_preserves_go_fractional_units() {
        assert_eq!(format_timeout(Duration::ZERO), "0s");
        assert_eq!(format_timeout(Duration::from_nanos(1)), "1ns");
        assert_eq!(format_timeout(Duration::from_micros(1_500)), "1.5ms");
        assert_eq!(format_timeout(Duration::from_millis(1_500)), "1.5s");
        assert_eq!(
            format_timeout(Duration::from_secs(60) + Duration::from_millis(1)),
            "1m0.001s"
        );
        assert_eq!(
            format_timeout(Duration::from_secs(3_661) + Duration::from_nanos(2)),
            "1h1m1.000000002s"
        );
    }

    #[test]
    fn spawn_failures_read_like_go_os_exec() {
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(
            go_exec_error("x", true, &missing),
            "exec: \"x\": executable file not found in $PATH"
        );
        assert_eq!(
            go_exec_error("./x", true, &missing),
            "fork/exec ./x: no such file or directory"
        );
        // A missing working directory is not a missing program.
        assert_eq!(go_exec_error("x", false, &missing), missing.to_string());
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert_eq!(go_exec_error("x", true, &denied), denied.to_string());
    }
}
