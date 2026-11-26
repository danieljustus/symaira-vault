//! Real Linux controlling-terminal regression; no user terminal or desktop API.
use std::fs::{self, File};
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};
use symvault_core::gate::{ApprovalMethod, GateError, GateOperation, LimiterState};
use symvault_store::{Entry, Store, audit::LogEntry, data_safety::test_support_pre_marked};

use super::super::{
    ApprovalRequest, LIMITER_FILE, PASSPHRASE_PROMPT, PassphraseTtyApprover, PromptChannel,
    TtyTarget, ValueApproval, VaultApproval, assemble_gate,
};
use super::{TTY_FIXTURE_PASSPHRASE, test_vault, write_tty_fixture_identity};

const CHILD_CASE: &str = "SYMVAULT_ACCESS_PTY_CHILD";
const ENTRY: &str = "s11c-pty-entry";
const VALUE: &str = "s11c-pty-fixture-value";

// Reap just the child we started, even if poll or a prompt assertion fails.
struct TestChild(Child);
impl Drop for TestChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[test]
fn tty_passphrase_approval_verifies_on_an_isolated_linux_pty() {
    if let Ok(case) = std::env::var(CHILD_CASE) {
        run_child(&case);
        return;
    }

    for (case, answer) in [
        ("correct", TTY_FIXTURE_PASSPHRASE),
        ("wrong", "s11c-wrong-fixture-passphrase"),
        ("empty", ""),
        ("identity-mismatch", TTY_FIXTURE_PASSPHRASE),
        ("symlink-envelope", TTY_FIXTURE_PASSPHRASE),
    ] {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
            .expect("open PTY master");
        grantpt(&master).expect("grant PTY");
        unlockpt(&master).expect("unlock PTY");
        let slave = File::from(
            ioctl_tiocgptpeer(
                &master,
                OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
            )
            .expect("open PTY slave"),
        );
        let mut master = File::from(master);
        let mut child = TestChild(Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "value_gate::tests::tty_pty_tests::tty_passphrase_approval_verifies_on_an_isolated_linux_pty"])
            .env(CHILD_CASE, case)
            .env("CI", "1")
            .env("SYMVAULT_TEST_KEYRING", "memory")
            .stdin(slave.try_clone().expect("child PTY slave"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn().expect("spawn PTY test child"));

        let deadline = Instant::now() + Duration::from_secs(30);
        let mut prose = Vec::new();
        let mut buffer = [0; 512];
        while !prose.ends_with(PASSPHRASE_PROMPT.as_bytes()) {
            let mut fds = [PollFd::new(&master, PollFlags::IN)];
            let wait = Timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            if poll(&mut fds, Some(&wait)).expect("poll PTY") != 0 {
                let n = master.read(&mut buffer).expect("read PTY prompt");
                prose.extend_from_slice(&buffer[..n]);
            }
            assert!(Instant::now() < deadline, "PTY prompt timed out ({case})");
        }
        let prose = String::from_utf8(prose).expect("UTF-8 prompt");
        assert!(prose.contains("Symaira Vault") && prose.contains(ENTRY));
        // rpassword prints before switching modes. Don't send the fixture
        // answer until the terminal itself confirms echo/canonical mode are off.
        while tcgetattr(&slave)
            .expect("PTY mode")
            .local_modes
            .intersects(LocalModes::ECHO | LocalModes::ICANON)
        {
            assert!(
                Instant::now() < deadline,
                "PTY input mode timed out ({case})"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        writeln!(master, "{answer}").expect("write fixture answer to PTY");
        let status = loop {
            if let Some(status) = child.0.try_wait().expect("wait for test child") {
                break status;
            }
            assert!(Instant::now() < deadline, "PTY child timed out ({case})");
            std::thread::sleep(Duration::from_millis(5));
        };
        let mut stderr = String::new();
        child
            .0
            .stderr
            .take()
            .expect("child stderr")
            .read_to_string(&mut stderr)
            .expect("read stderr");
        let mut stdout = String::new();
        child
            .0
            .stdout
            .take()
            .expect("child stdout")
            .read_to_string(&mut stdout)
            .expect("read stdout");
        assert!(status.success(), "PTY case {case}: {stdout}\n{stderr}");
        assert!(
            stdout.contains("1 passed"),
            "PTY child did not execute its test"
        );
        assert!(stderr.is_empty(), "access prompt leaked to stderr ({case})");
        assert!(
            !stdout.contains(VALUE),
            "fixture value reached the test output"
        );
    }
}

fn run_child(case: &str) {
    assert_eq!(std::env::var("CI").as_deref(), Ok("1"));
    assert_eq!(
        std::env::var("SYMVAULT_TEST_KEYRING").as_deref(),
        Ok("memory")
    );
    rustix::process::setsid().expect("create test session");
    rustix::process::ioctl_tiocsctty(std::io::stdin())
        .expect("make PTY slave controlling terminal");
    let (_dir, vault) = test_vault();
    let identity = write_tty_fixture_identity(&vault);
    fs::write(
        vault.join("config.yaml"),
        "security:\n  value_approval: required\n",
    )
    .expect("fixture config");
    let store =
        Store::open(test_support_pre_marked(&vault), &identity).expect("open fixture store");
    let mut entry = Entry::default();
    entry
        .data
        .insert("password".into(), serde_json::Value::String(VALUE.into()));
    store
        .write_new_entry(ENTRY, &entry, &identity)
        .expect("encrypt fixture entry");
    if case == "identity-mismatch" {
        // Keep the session and its ciphertext, but replace the on-disk
        // identity with a different one encrypted under the answer we type.
        let replacement = write_tty_fixture_identity(&vault);
        assert_ne!(
            symvault_crypto::recipient_string(&replacement),
            symvault_crypto::recipient_string(&identity)
        );
    } else if case == "symlink-envelope" {
        let envelope = vault.join("identity.age");
        let target = vault.join("identity-copy.age");
        fs::rename(&envelope, &target).expect("move the genuine envelope");
        std::os::unix::fs::symlink(&target, &envelope).expect("symlink to the genuine envelope");
    }
    // Inject only the direct TTY approver. Production selection still refuses
    // real approvals when CI is set; real file audit/limiter use the fake keyring.
    let gate = assemble_gate(
        &vault,
        Arc::new(PassphraseTtyApprover::new(
            TtyTarget::Store(&store, &identity),
            PromptChannel::Tty,
        )),
    );
    let approval = VaultApproval::with_gate(&vault, &store, &identity, gate);
    let result = approval.authorize(
        &ApprovalRequest::single(GateOperation::Reveal, ENTRY)
            .path(ENTRY)
            .field("password"),
    );
    let correct = case == "correct";
    let stages = if correct {
        let grant = result.expect("correct passphrase grants");
        assert_eq!(grant.method(), ApprovalMethod::PassphraseTty);
        let entry = store
            .release(&grant, ENTRY, &identity)
            .expect("decrypt approved entry");
        approval.released(&grant).expect("release audit");
        assert!(
            entry
                .data
                .get("password")
                .is_some_and(|v| v.expose_secret() == VALUE)
        );
        vec![
            "approval.reveal.requested",
            "approval.reveal.granted",
            "reveal.released",
        ]
    } else {
        let error = result.expect_err("this answer must not grant a release capability");
        assert_eq!(error, GateError::ApprovalDenied);
        assert_eq!(error.reason(), "approval_denied");
        assert_eq!(error.exit_status(), 5);
        vec!["approval.reveal.requested", "approval.reveal.denied"]
    };
    let limiter = fs::read(vault.join(LIMITER_FILE)).expect("limiter state");
    let (limiter, _) = LimiterState::load(&limiter, SystemTime::now());
    assert_eq!(limiter.consecutive_non_approvals(), u32::from(!correct));
    let audit = fs::read_to_string(vault.join("audit-symvault.log")).expect("audit log");
    let rows: Vec<LogEntry> = audit
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit row"))
        .collect();
    assert_eq!(
        rows.iter()
            .map(|row| row.action.as_str())
            .collect::<Vec<_>>(),
        stages
    );
    assert!(
        rows.iter()
            .all(|row| !row.request_id.is_empty() && row.request_id == rows[0].request_id)
    );
    if !correct {
        assert_eq!(rows[1].reason, "approval_denied");
    }
    assert!(!audit.contains(TTY_FIXTURE_PASSPHRASE) && !audit.contains(VALUE));
}
