#![cfg(unix)]
#![allow(unsafe_code)]
//! Issue #1648 (review point B): a hardened rotation must still refuse a new
//! passphrase that equals the current one.
//!
//! A `migrated` slot no longer types the current passphrase — R0 reads the
//! presence slot — and the helper never returns a slot secret (§4.2.3). The
//! equality is therefore proved by decrypting the current `identity.age` with
//! the *new* passphrase, before the confirmation prompt, before any file write
//! and before the postcheck's presence prompt.
//!
//! The check needs a terminal (the rotation refuses without one), so this test
//! drives the real binary through a pseudo-terminal with the debug session
//! seam. The only `unsafe` is the libc plumbing that creates the pty pair.

use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

const PASSPHRASE: &str = "synthetic-rotate-1648-passphrase";

struct Pty {
    child: Child,
    master: File,
    output: Receiver<Vec<u8>>,
    seen: Vec<u8>,
}

impl Pty {
    fn spawn(vault: &Path, root: &Path, home: &Path, args: &[&str]) -> Self {
        let mut master_fd = -1;
        let mut slave_fd = -1;
        let mut size = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: every pointer is valid for the call (`size` and the two
        // descriptors are locals); a null name and termios are allowed.
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut size,
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        // SAFETY: openpty returned two fresh descriptors we now own.
        let (master, slave) = unsafe {
            (
                OwnedFd::from_raw_fd(master_fd),
                OwnedFd::from_raw_fd(slave_fd),
            )
        };

        let mut command = base_command(root, home);
        command
            .arg("--vault")
            .arg(vault)
            .args(args)
            // The debug build only takes the hardened branch with the fixture
            // backend; neither variable exists in a release build.
            .env("SYMVAULT_HK2B_ROTATION", "memory")
            .env("SYMVAULT_HK2B_SESSION", "memory")
            .env("SYMVAULT_HK2B_SESSION_PASSPHRASE", PASSPHRASE)
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        // SAFETY: runs between fork and exec in the child; only async-signal-safe
        // libc calls (setsid, ioctl) and no allocation.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("spawn");
        drop(slave);
        drop(command);

        let master = File::from(master);
        let mut reader = master.try_clone().unwrap();
        let (sender, output) = mpsc::channel();
        thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buffer) {
                if n == 0 || sender.send(buffer[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            master,
            output,
            seen: Vec::new(),
        }
    }

    fn drain(&mut self, wait: Duration) {
        if let Ok(chunk) = self.output.recv_timeout(wait) {
            self.seen.extend(chunk);
            while let Ok(chunk) = self.output.try_recv() {
                self.seen.extend(chunk);
            }
        }
    }

    fn text(&self) -> String {
        strip_ansi(&self.seen)
    }

    fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.text().contains(needle) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {needle:?}; saw {:?}",
                self.text()
            );
            self.drain(Duration::from_millis(50));
        }
    }

    fn send(&mut self, keys: &str) {
        self.master.write_all(keys.as_bytes()).unwrap();
        self.master.flush().unwrap();
        thread::sleep(Duration::from_millis(120));
    }

    fn finish(mut self) -> (i32, String) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            self.drain(Duration::from_millis(20));
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("child did not exit; saw {:?}", self.text());
            }
        };
        self.drain(Duration::from_millis(100));
        (
            status
                .code()
                .unwrap_or_else(|| -status.signal().unwrap_or(0)),
            self.text(),
        )
    }
}

fn base_command(root: &Path, home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_symvault"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("TMPDIR", home.join("tmp"))
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1")
        .env("LC_ALL", "C")
        .env("CI", "1")
        .env("SYMVAULT_TEST_KEYRING", "memory")
        .current_dir(root);
    command
}

fn strip_ansi(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.next() {
                Some('[') => {
                    for n in chars.by_ref() {
                        if ('@'..='~').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    while let Some(n) = chars.next() {
                        if n == '\x07' || (n == '\x1b' && chars.next() == Some('\\')) {
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

struct Fixture {
    _guard: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    vault: PathBuf,
}

/// A real vault from the shipped `init`, marked as a hardened main vault with a
/// `migrated` presence slot (so R0 takes the presence path, not a typed
/// current passphrase).
fn fixture() -> Fixture {
    let guard = tempfile::Builder::new()
        .prefix("symvault-rotate-1648-")
        .tempdir()
        .expect("sandbox");
    let root = guard.path().to_path_buf();
    let home = root.join("home");
    std::fs::create_dir_all(home.join("tmp")).expect("home");
    let vault = root.join("vault");
    let output = base_command(&root, &home)
        .arg("--vault")
        .arg(&vault)
        .args(["init", "--auth", "passphrase"])
        .env("SYMVAULT_PASSPHRASE", PASSPHRASE)
        .env("SYMVAULT_ALLOW_ENV_PASSPHRASE", "1")
        .output()
        .expect("init");
    assert!(
        output.status.success(),
        "init: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(
        vault.join(".hk-migration.json"),
        r#"{"schema_version":3,"vault_kind":"main","state":"complete","passphrase_presence":"migrated","presence_slots":1,"active_slot":1}"#,
    )
    .expect("state record");
    Fixture {
        _guard: guard,
        root,
        home,
        vault,
    }
}

/// Review point B: the same passphrase twice is refused with the existing
/// message, before the confirmation and before any file changes.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "hardened (HK) vaults are macOS-only"
)]
fn a_hardened_rotation_refuses_a_new_passphrase_equal_to_the_current_one() {
    let fixture = fixture();
    let mut pty = Pty::spawn(
        &fixture.vault,
        &fixture.root,
        &fixture.home,
        &["auth", "rotate-passphrase"],
    );
    pty.wait_for("New passphrase");
    pty.send(&format!("{PASSPHRASE}\r"));
    pty.wait_for("Confirm new passphrase");
    pty.send(&format!("{PASSPHRASE}\r"));
    // A correct build answers immediately. A build without the check asks for
    // the confirmation instead; answer "n" so the process exits either way.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline
        && !pty
            .text()
            .contains("must be different from the current passphrase")
        && !pty.text().contains("Change vault passphrase?")
    {
        pty.drain(Duration::from_millis(50));
    }
    if pty.text().contains("Change vault passphrase?") {
        pty.send("n\r");
    }
    let (code, text) = pty.finish();
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("new passphrase must be different from the current passphrase"),
        "{text}"
    );
    // Nothing was written: the envelope still decrypts with the old passphrase
    // and no rotation marker exists.
    let state = symvault_hk::read_state(&fixture.vault)
        .expect("state")
        .expect("record");
    assert_eq!(state.rotation.state, symvault_hk::RotationState::None);
    assert_eq!(state.generation, 0);
}

/// The ordinary rotation input (a different passphrase) still reaches the
/// confirmation prompt, so the new check does not block a real rotation.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "hardened (HK) vaults are macOS-only"
)]
fn a_hardened_rotation_accepts_a_different_passphrase() {
    let fixture = fixture();
    let mut pty = Pty::spawn(
        &fixture.vault,
        &fixture.root,
        &fixture.home,
        &["auth", "rotate-passphrase"],
    );
    pty.wait_for("New passphrase");
    pty.send("Different-rotate-1648-passphrase\r");
    pty.wait_for("Confirm new passphrase");
    pty.send("Different-rotate-1648-passphrase\r");
    pty.wait_for("Change vault passphrase?");
    pty.send("n\r");
    let (_, text) = pty.finish();
    assert!(
        !text.contains("must be different from the current passphrase"),
        "{text}"
    );
}
