//! The `--start-server` half of `symvault device approval-pair`.
//!
//! The pairing code is always minted by a running server, so a Mac that never
//! started one answers "is 'symvault serve' running?". `--start-server` turns
//! that dead end into the one command the iPhone shows: reuse the server when
//! one runs, otherwise start `symvault serve --bind <host>` in the background,
//! wait for it to publish its runtime port, and pair against it.
//!
//! Trust is unchanged. `serve` generates its own TLS certificate when it binds
//! off loopback, the code is still minted over the server's loopback listener
//! against proof of vault ownership, and the app still pins the fingerprint that
//! came with the scanned payload — this module only decides who runs the server.
//!
//! A server the caller started is never restarted, replaced or stopped: a
//! reachable record is reused as is (including a loopback-only one, which keeps
//! its existing refusal), and only a missing or stale record starts a new one.

use std::{
    ffi::OsString,
    fs::OpenOptions,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};

/// How long the started server may take to publish its runtime port.
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// Poll interval while waiting for that record.
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How long one TCP connect may take before a recorded server counts as gone.
const PROBE_TIMEOUT: Duration = Duration::from_millis(300);
/// Log directory inside the vault (already on the credential deny-list, so a
/// git-synced vault never publishes it).
const LOG_DIR: &str = "logs";
const LOG_FILE: &str = "serve.log";

/// The server a pairing command can mint a code from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ServerRecord {
    pub(super) port: u16,
    pub(super) bind: String,
}

/// What `pair_with` should do about the server before minting a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ServerChoice {
    /// Use this running server.
    Running(ServerRecord),
    /// No reachable server and `--start-server` was passed: start one.
    Start,
    /// No running server and no `--start-server`: today's refusal.
    Missing,
}

/// The server record `symvault serve` writes before it prints "listening":
/// `{"port":…,"bind":…}`, or a bare port in a pre-JSON vault.
pub(super) fn read_runtime_server(vault: &Path) -> Result<Option<ServerRecord>, String> {
    let path = vault.join(super::RUNTIME_PORT);
    let data = symvault_sync::safeio::read_bounded(&path, 4096)
        .map_err(|error| format!("read running server metadata: {error}"))?;
    let Some(data) = data else {
        return Ok(None);
    };
    if let Ok(record) = serde_json::from_slice::<super::RuntimePort>(&data)
        && record.port > 0
    {
        return Ok(Some(ServerRecord {
            port: record.port,
            bind: record.bind,
        }));
    }
    Ok(std::str::from_utf8(&data)
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port > 0)
        .map(|port| ServerRecord {
            port,
            bind: String::new(),
        }))
}

/// The decision `--start-server` makes. `probe` is only consulted when a record
/// exists, `--start-server` was passed and the server is not loopback-only, so
/// the default path never opens a socket.
pub(super) fn choose_server(
    record: Option<ServerRecord>,
    start_server: bool,
    probe: impl FnOnce(&ServerRecord) -> bool,
) -> ServerChoice {
    match record {
        // Without the flag nothing is probed and nothing is started.
        Some(record) if !start_server => ServerChoice::Running(record),
        // A loopback-only server is a deliberate choice: keep today's refusal
        // instead of starting a second server next to it.
        Some(record) if super::is_loopback_bind(&record.bind) => ServerChoice::Running(record),
        Some(record) if probe(&record) => ServerChoice::Running(record),
        // A stale record: serve removes it on a clean exit, so a port nobody
        // listens on means the process is gone.
        Some(_) => ServerChoice::Start,
        None if start_server => ServerChoice::Start,
        None => ServerChoice::Missing,
    }
}

/// Whether something accepts a TCP connection at the recorded address. The
/// connect is a liveness probe only; it carries no pairing material.
pub(super) fn server_reachable(record: &ServerRecord) -> bool {
    let address = SocketAddr::new(probe_address(&record.bind), record.port);
    TcpStream::connect_timeout(&address, PROBE_TIMEOUT).is_ok()
}

/// Where to probe a recorded server: the address it published, or loopback for
/// a record without one (a pre-JSON record came from a loopback server).
fn probe_address(bind: &str) -> IpAddr {
    match bind.trim().parse::<IpAddr>() {
        Ok(address) if !address.is_unspecified() => address,
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// What one poll of the started server saw.
enum PollState {
    /// The runtime record the new process published.
    Ready(ServerRecord),
    /// Nothing published yet; keep waiting.
    Pending,
    /// The server will not publish; the reason ends the wait.
    Gone(String),
}

/// Starts `symvault serve --bind <host>` for this vault, detached from this
/// process, and waits (bounded) until it publishes the port it listens on.
pub(super) fn start_background_server(
    vault: &Path,
    host: &str,
    quiet: bool,
) -> Result<ServerRecord, String> {
    let log = prepare_log(vault)?;
    let port_record = vault.join(super::RUNTIME_PORT);
    // A stale record must not be mistaken for the new server's, and a record
    // that was absent must appear. Both cases are covered by comparing the
    // record's modification time with the one seen before the spawn.
    let published_before = modified(&port_record);
    let executable = std::env::current_exe()
        .map_err(|error| format!("locate the symvault executable: {error}"))?;
    let mut child = spawn_serve(&executable, vault, host, &log)?;
    if !quiet {
        // stderr, so `--json` still prints exactly one document per line.
        eprintln!(
            "Started 'symvault serve --bind {host}' in the background (pid {}); log: {}. Stop it with 'kill {}'; to keep it running after logout, set 'mcp.bind: {host}' in the vault's config.yaml and run 'symvault mcp install'.",
            child.id(),
            log.display(),
            child.id()
        );
    }
    let attempts = (START_TIMEOUT.as_millis() / POLL_INTERVAL.as_millis()).max(1) as usize;
    let record = await_server_record(
        attempts,
        || match child.try_wait() {
            Ok(Some(status)) => PollState::Gone(format!(
                "'symvault serve' exited ({status}) before it published a port"
            )),
            Ok(None) => match read_runtime_server(vault) {
                Ok(Some(record)) if published_after(&port_record, published_before) => {
                    PollState::Ready(record)
                }
                Ok(_) => PollState::Pending,
                Err(error) => PollState::Gone(error),
            },
            Err(error) => PollState::Gone(format!("inspect the started 'symvault serve': {error}")),
        },
        || std::thread::sleep(POLL_INTERVAL),
    );
    match record {
        Ok(record) => Ok(record),
        Err(error) => {
            // A server that never published its port is of no use to the
            // pairing and must not outlive this command.
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("{error} — see {}", log.display()))
        }
    }
}

/// Polls until the record appears, the server is gone, or the attempts run out.
fn await_server_record(
    mut attempts: usize,
    mut poll: impl FnMut() -> PollState,
    mut wait: impl FnMut(),
) -> Result<ServerRecord, String> {
    loop {
        match poll() {
            PollState::Ready(record) => return Ok(record),
            PollState::Gone(reason) => return Err(reason),
            PollState::Pending => {}
        }
        attempts = attempts.saturating_sub(1);
        if attempts == 0 {
            return Err(format!(
                "'symvault serve' did not publish a port within {} seconds",
                START_TIMEOUT.as_secs()
            ));
        }
        wait();
    }
}

/// `symvault serve` for the same vault, bound to the address the phone dials.
/// The port stays at serve's own default; the started server publishes whatever
/// it actually bound in its runtime record, which is what pairing reads.
fn serve_args(vault: &Path, host: &str) -> Vec<OsString> {
    vec![
        OsString::from("serve"),
        OsString::from("--bind"),
        OsString::from(host),
        OsString::from("--vault"),
        vault.as_os_str().to_owned(),
    ]
}

fn spawn_serve(
    executable: &Path,
    vault: &Path,
    host: &str,
    log_path: &Path,
) -> Result<std::process::Child, String> {
    let open = |path: &Path| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| format!("open {}: {error}", path.display()))
    };
    let stdout = open(log_path)?;
    let stderr = open(log_path)?;
    let mut command = Command::new(executable);
    command.args(serve_args(vault, host));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Own process group: Ctrl-C in the terminal, or closing it, reaches the
        // pairing command only and never the server it just started.
        command.process_group(0);
    }
    command
        .spawn()
        .map_err(|error| format!("start 'symvault serve': {error}"))
}

fn prepare_log(vault: &Path) -> Result<PathBuf, String> {
    let directory = vault.join(LOG_DIR);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("create {}: {error}", directory.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700));
    }
    Ok(directory.join(LOG_FILE))
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
}

fn published_after(path: &Path, before: Option<SystemTime>) -> bool {
    match before {
        None => true,
        Some(before) => modified(path).is_some_and(|now| now > before),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        PollState, ServerChoice, ServerRecord, await_server_record, choose_server, probe_address,
        serve_args,
    };

    fn record(port: u16, bind: &str) -> ServerRecord {
        ServerRecord {
            port,
            bind: bind.to_owned(),
        }
    }

    /// A Mac with no server running: one command has to start one.
    #[test]
    fn no_server_starts_one_when_the_flag_is_passed() {
        let probe = |_: &ServerRecord| panic!("nothing to probe without a record");
        assert_eq!(
            choose_server(None, true, probe),
            ServerChoice::Start,
            "--start-server starts the server when none runs"
        );
        assert_eq!(
            choose_server(None, false, |_| panic!("nothing to probe")),
            ServerChoice::Missing,
            "without the flag the refusal is unchanged"
        );
    }

    /// A reachable server is reused: --start-server never starts a second one.
    #[test]
    fn a_reachable_server_is_reused_and_never_restarted() {
        let running = record(8443, "192.168.1.42");
        assert_eq!(
            choose_server(Some(running.clone()), true, |_| true),
            ServerChoice::Running(running)
        );
    }

    /// A record left behind by a process that no longer listens is stale, so the
    /// flag starts the server it describes.
    #[test]
    fn a_stale_record_starts_a_server() {
        assert_eq!(
            choose_server(Some(record(8443, "192.168.1.42")), true, |_| false),
            ServerChoice::Start
        );
    }

    /// A loopback-only server keeps today's refusal: it is never replaced.
    #[test]
    fn a_loopback_only_server_is_never_started_over() {
        for bind in ["127.0.0.1", "localhost", "::1"] {
            let loopback = record(8443, bind);
            assert_eq!(
                choose_server(Some(loopback.clone()), true, |_| {
                    panic!("a loopback-only server is not probed")
                }),
                ServerChoice::Running(loopback),
                "{bind}"
            );
        }
    }

    /// Without the flag the record is used exactly as before: no probe.
    #[test]
    fn without_the_flag_nothing_is_probed() {
        let running = record(8443, "192.168.1.42");
        assert_eq!(
            choose_server(Some(running.clone()), false, |_| {
                panic!("no probe without --start-server")
            }),
            ServerChoice::Running(running)
        );
    }

    #[test]
    fn the_probe_falls_back_to_loopback() {
        assert_eq!(probe_address("127.0.0.1").to_string(), "127.0.0.1");
        assert_eq!(probe_address(" 192.168.1.42 ").to_string(), "192.168.1.42");
        // A record without an address, or with a wildcard one, came from a
        // loopback listener; the wildcard is not a dial target.
        assert_eq!(probe_address("").to_string(), "127.0.0.1");
        assert_eq!(probe_address("0.0.0.0").to_string(), "127.0.0.1");
    }

    /// `serve` gets the same vault and the address the phone will dial; the port
    /// is serve's own default, so the started server publishes the real one.
    #[test]
    fn the_started_server_gets_the_same_vault_and_the_pairing_host() {
        let args: Vec<String> = serve_args(&PathBuf::from("/vaults/main"), "192.168.1.42")
            .into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            ["serve", "--bind", "192.168.1.42", "--vault", "/vaults/main"]
        );
        assert!(!args.iter().any(|arg| arg == "--port"), "serve default");
    }

    #[test]
    fn waiting_for_the_record_is_bounded_and_ends_when_the_server_dies() {
        let started = record(8080, "192.168.1.42");
        let ready = started.clone();
        let mut polls = 0;
        let found = await_server_record(
            3,
            || {
                polls += 1;
                if polls < 3 {
                    PollState::Pending
                } else {
                    PollState::Ready(ready.clone())
                }
            },
            || {},
        )
        .expect("record appears");
        assert_eq!(found, started);

        let mut polls = 0;
        let error = await_server_record(
            5,
            || {
                polls += 1;
                match polls {
                    1 => PollState::Pending,
                    2 => PollState::Gone("'symvault serve' exited (exit status: 1)".to_owned()),
                    _ => panic!("the wait ends at the first failure"),
                }
            },
            || {},
        )
        .expect_err("a dead server ends the wait");
        assert!(error.contains("exited"), "{error}");

        let error = await_server_record(2, || PollState::Pending, || {})
            .expect_err("a server that never publishes is a timeout");
        assert!(
            error.contains("did not publish a port within 15 seconds"),
            "{error}"
        );
    }
}
