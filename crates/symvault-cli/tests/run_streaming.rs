#![cfg(unix)]

//! `symvault run` forwards the child's output while it runs and keeps it across
//! a signal (#1623).
//!
//! The two reproductions from the report: a long-running child must produce
//! visible output before it exits, and a SIGTERM to `symvault run` must reach
//! the child without discarding the output already received.

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use std::os::unix::process::ExitStatusExt;

const PASSPHRASE: &str = "synthetic-streaming-passphrase";

struct Vault {
    _root: tempfile::TempDir,
    vault: PathBuf,
    home: PathBuf,
}

impl Vault {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("temporary root");
        let home = root.path().join("home");
        fs::create_dir_all(&home).expect("home");
        let vault = root.path().join("vault");
        let instance = Self {
            _root: root,
            vault,
            home,
        };
        let init = instance
            .command()
            .args(["init", "--auth", "passphrase"])
            .output()
            .expect("run init");
        assert!(init.status.success(), "init: {:?}", init.stderr);
        instance
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
        command
            .args(["--vault", self.vault.to_str().expect("vault path")])
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
            .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .env("CI", "1");
        command
    }

    fn spawn(&self, script: &str) -> Child {
        self.command()
            .args(["run", "--", "sh", "-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn symvault run")
    }
}

fn terminate(child: &Child) {
    let pid = i32::try_from(child.id()).expect("child pid");
    // SAFETY: a plain signal to a pid this test owns.
    let result = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(result, 0, "send SIGTERM");
}

/// Reads one line at a time into a channel so the test can observe output
/// before the child stream closes.
fn line_channel(mut reader: impl Read + Send + 'static) -> mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(&mut reader);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if sender.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    receiver
}

#[test]
fn output_is_forwarded_while_the_child_still_runs() {
    let vault = Vault::new();
    let mut child =
        vault.spawn("printf 'line-a\\n'; printf 'fehler-a\\n' >&2; sleep 6; printf 'line-b\\n'");
    let stdout = line_channel(child.stdout.take().expect("stdout"));
    let stderr = line_channel(child.stderr.take().expect("stderr"));

    // Both streams arrive while the child sleeps, each on its own stream.
    assert_eq!(
        stdout
            .recv_timeout(Duration::from_secs(4))
            .expect("stdout line"),
        "line-a\n"
    );
    // The CLI warns about the environment passphrase before it spawns; the
    // child's own line must still follow on the same stream, before it exits.
    let mut first_child_line = String::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let line = stderr
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("stderr line");
        if !line.starts_with("SYMVAULT_PASSPHRASE is active") {
            first_child_line = line;
            break;
        }
    }
    assert_eq!(first_child_line, "fehler-a\n");
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "the first line must arrive before the child exits"
    );

    terminate(&child);
    let _ = child.wait();
}

#[test]
fn output_received_before_sigterm_is_kept() {
    let vault = Vault::new();
    let output_path = vault.home.join("out.txt");
    let file = fs::File::create(&output_path).expect("output file");
    let mut child = vault
        .command()
        .args(["run", "--", "sh", "-c", "printf 'zeile-a\\n'; sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn symvault run");

    // The line must be visible in the redirected file while the child runs.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = String::new();
    while Instant::now() < deadline {
        seen = fs::read_to_string(&output_path).unwrap_or_default();
        if seen.contains("zeile-a\n") {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        seen.contains("zeile-a\n"),
        "output before SIGTERM: {seen:?}"
    );

    terminate(&child);
    let status = child.wait().expect("symvault run exits");
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "a plain run still dies by the signal, as Go does: {status:?}"
    );

    let kept = fs::read_to_string(&output_path).unwrap_or_default();
    assert!(
        kept.contains("zeile-a\n"),
        "output kept after SIGTERM: {kept:?}"
    );
}

#[test]
fn sigint_reaches_the_child_and_its_output_survives() {
    let vault = Vault::new();
    let output_path = vault.home.join("out-int.txt");
    let file = fs::File::create(&output_path).expect("output file");
    let mut child = vault
        .command()
        .args(["run", "--", "sh", "-c", "printf 'zeile-int\\n'; sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn symvault run");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = String::new();
    while Instant::now() < deadline {
        seen = fs::read_to_string(&output_path).unwrap_or_default();
        if seen.contains("zeile-int\n") {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        seen.contains("zeile-int\n"),
        "output before SIGINT: {seen:?}"
    );

    let pid = i32::try_from(child.id()).expect("child pid");
    // SAFETY: a plain signal to a pid this test owns.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0, "send SIGINT");
    let status: ExitStatus = child.wait().expect("symvault run exits");
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?}");

    let kept = fs::read_to_string(&output_path).unwrap_or_default();
    assert!(
        kept.contains("zeile-int\n"),
        "output kept after SIGINT: {kept:?}"
    );
}
