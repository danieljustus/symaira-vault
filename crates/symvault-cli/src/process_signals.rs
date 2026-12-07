//! Go-compatible signal handling for the long-running non-MCP commands
//! (`broker`, `run --broker`, `intake watch`, and the `ui` terminal UI),
//! CLI-007 / #1242.
//!
//! Go subscribes exactly SIGINT and SIGTERM in these commands (`signal.Notify`
//! / `signal.NotifyContext`) and treats them as a clean stop that returns
//! success. Every other signal keeps the Go runtime default: SIGHUP kills the
//! process by that signal, SIGQUIT dumps goroutines and exits with status 2.
//! `run --broker` subscribes nothing, so SIGINT/SIGTERM also kill the process
//! by the signal and leave the child it started running.
//!
//! Inherited `SIG_IGN` dispositions (Go 1.26 `runtime/signal_unix.go`):
//! `sigInstallGoHandler` keeps an inherited-ignored disposition for SIGHUP and
//! SIGINT only, so those two stay ignored unless the program calls
//! `signal.Notify` for them (which installs a handler and overrides the
//! ignore). SIGQUIT and SIGTERM always get the Go handler, so an inherited
//! ignore does not protect them. Mirrored per signal:
//!
//! | signal  | inherited `SIG_IGN`, no stop callback | inherited `SIG_IGN`, stop callback |
//! |---------|---------------------------------------|-------------------------------------|
//! | SIGHUP  | stays ignored (not registered)        | stays ignored (never `Notify`d)     |
//! | SIGINT  | stays ignored (not registered)        | registered (`Notify` overrides)     |
//! | SIGTERM | registered (dies by SIGTERM)          | registered (`Notify`)               |
//! | SIGQUIT | registered (status 2)                 | registered (status 2)               |
//!
//! The previous implementation used `ctrlc` with its `termination` feature on
//! every platform, which additionally turned SIGHUP into a clean exit 0. On
//! Unix this module registers the four signals itself so that:
//!
//! - SIGINT/SIGTERM invoke the command's stop callback (clean exit);
//! - SIGHUP/SIGQUIT first remove the command's private temporary state, then
//!   end the process exactly like Go (death by SIGHUP, exit status 2).
//!
//! The cleanup matters because Rust, unlike Go, keeps the broker's public CA
//! certificate in a per-instance temporary directory instead of overwriting
//! `<vault>/broker-ca.pem`; a process ended by a signal must not leave it
//! behind. SIGKILL cannot be intercepted and still leaves it, as documented
//! in the broker contract.
//!
//! A bounded `run --timeout` child lives in its own process group so a timeout
//! can kill the whole tree (#1199), which means a terminal Ctrl-C (SIGINT to
//! the foreground group) reaches only this process. Go's child shares the
//! caller's group and receives the signal too, so before the process dies
//! from a signal `run_commands::child_group::forward` delivers the same signal to the
//! registered child group: the child never outlives the parent holding the
//! injected secrets (ADR 0034 item 12, CLI-007).
//!
//! An unbounded `run` child stays in this process's group, but a signal sent to
//! `symvault run` alone (for example `kill <pid>`) reaches only this process in
//! Go, which leaves the child running and its output unread. Rust forwards
//! every signal that ends the CLI (SIGINT, SIGTERM, SIGHUP, SIGQUIT) to that
//! child's pid as well (`child_group::forward_registered`, #1623). This is a declared Rust-safer deviation in
//! `docs/rust-port/cli-gap-inventory.md`: the child cannot outlive the process
//! that holds its secrets. Output is unaffected because `run` already wrote
//! every line it received before the signal arrived.
//!
//! `ui` (bubbletea in Go) uses the same set with a signal-aware stop: SIGTERM
//! quits cleanly (exit 0, terminal restored), an external SIGINT also restores
//! the terminal but fails with `ui failed: program was killed: program was
//! interrupted` (exit 1); SIGHUP and SIGQUIT end the process like Go's runtime
//! and leave the terminal as it is (real-process PTY observation in
//! `signal_process_contract.py`, cases `ui-*`), except with an armed clipboard
//! copy (see `SecretGuard` below: `ui-clipboard-armed-*`).
//!
//! Armed clipboard auto-clear in `ui` (Go `clipboard.StartAutoClear`): every copy
//! with a positive auto-clear duration runs a subscription that `signal.Notify`s
//! SIGINT, SIGTERM and SIGHUP (not SIGQUIT) until the timer fires or a signal
//! arrives. The effects of a `SecretGuard` mirror that:
//!
//! - SIGHUP while a copy is armed: the subscription receives it, clears the
//!   clipboard, and the program keeps running (the `Notify` replaced the default
//!   action, even over an inherited `SIG_IGN`). With nothing armed the signal
//!   keeps its `SIGHUP` row above: death by SIGHUP, or ignored when inherited
//!   ignored. A second SIGHUP after the clear is such an unarmed one.
//! - SIGINT/SIGTERM: the stop callback runs and the signal thread clears right
//!   away (Go clears at receipt too), so a main thread blocked in `$EDITOR`
//!   cannot keep the secret on the clipboard; the exit path finds nothing left.
//! - SIGQUIT (declared Rust-safer difference): Go's subscription does not include
//!   SIGQUIT and the goroutine dump leaves the secret on the clipboard. Rust
//!   clears any still-held copy before exiting 2. The same clear runs before a
//!   SIGHUP death when a copy without a timer (duration 0) is still held.
//!
//! Windows keeps `ctrlc` (Ctrl-C and Ctrl-Break in a console) unchanged;
//! its native evidence lives in `egress_contract.py` and
//! `intake_watch_contract.py`.

use std::path::PathBuf;

/// Stop callback run for a graceful stop request (SIGINT/SIGTERM, or Ctrl-C /
/// Ctrl-Break on Windows).
pub(crate) type StopCallback = Box<dyn Fn() + Send + 'static>;

/// Like [`StopCallback`] for commands whose Go counterpart tells SIGINT from
/// SIGTERM (`ui`: bubbletea fails an interrupt with `program was interrupted`
/// and quits cleanly on SIGTERM). Receives the signal number.
pub(crate) type SignalStopCallback = Box<dyn Fn(i32) + Send + 'static>;

/// The clipboard side of a command that holds a copied secret (`ui`).
pub(crate) struct SecretGuard {
    /// Clears the clipboard when a copy waits on its auto-clear timer; true if it did.
    pub(crate) clear_if_armed: Box<dyn Fn() -> bool + Send + 'static>,
    /// Clears any still-held copy and refuses later copies; for signals that end
    /// the process or stop `ui` (everything except the armed-SIGHUP keep-running clear).
    pub(crate) clear_before_exit: Box<dyn Fn() + Send + 'static>,
}

#[cfg(unix)]
mod unix {
    use super::{PathBuf, SecretGuard, SignalStopCallback};
    use signal_hook::{
        consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM},
        iterator::Signals,
    };

    /// Go's runtime exits with status 2 after printing the goroutine dump.
    const GO_SIGQUIT_STATUS: i32 = 2;

    /// True when the process inherited `SIG_IGN` for `signal` (for example from
    /// `nohup` or a parent that ignores it) and nothing has replaced it yet.
    #[allow(unsafe_code)] // One read-only sigaction(2) query with a null new action.
    fn ignored_at_startup(signal: i32) -> bool {
        // SAFETY: `current` is a zeroed, properly sized out-parameter, and a
        // null `act` makes sigaction(2) report the disposition without
        // changing it.
        unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            libc::sigaction(signal, std::ptr::null(), &mut current) == 0
                && current.sa_sigaction == libc::SIG_IGN
        }
    }

    /// The signals to register, mirroring Go's runtime (see the module docs):
    /// only SIGHUP and SIGINT respect an inherited `SIG_IGN`, and SIGINT is
    /// taken over again when the command subscribes it (`has_stop`).
    pub(super) fn registered_signals(
        has_stop: bool,
        has_secret: bool,
        ignored: impl Fn(i32) -> bool,
    ) -> Vec<i32> {
        [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
            .into_iter()
            .filter(|&signal| match signal {
                // An armed copy's `Notify(SIGHUP)` overrides an inherited ignore;
                // the loop below puts the ignore back while nothing is armed.
                SIGHUP => has_secret || !ignored(signal),
                SIGINT => has_stop || !ignored(signal),
                _ => true,
            })
            .collect()
    }

    #[cfg(test)]
    pub(super) fn ignored_at_startup_for_tests(signal: i32) -> bool {
        ignored_at_startup(signal)
    }

    pub(crate) fn install(
        cleanup_dir: Option<PathBuf>,
        on_stop: Option<SignalStopCallback>,
        secret: Option<SecretGuard>,
    ) -> Result<(), String> {
        let hup_ignored = ignored_at_startup(SIGHUP);
        let mut signals = Signals::new(registered_signals(
            on_stop.is_some(),
            secret.is_some(),
            ignored_at_startup,
        ))
        .map_err(|error| format!("register process signal listener: {error}"))?;
        std::thread::Builder::new()
            .name("symvault-command-signals".to_owned())
            .spawn(move || {
                for signal in signals.forever() {
                    if matches!(signal, SIGINT | SIGTERM)
                        && let Some(stop) = &on_stop
                    {
                        stop(signal);
                        // Go's `StartAutoClear` clears at signal receipt, not
                        // when the program unwinds: the main thread may be
                        // blocked in `$EDITOR` and the secret must not wait for it.
                        if let Some(secret) = &secret {
                            (secret.clear_before_exit)();
                        }
                        continue;
                    }
                    if let Some(secret) = &secret {
                        if signal == SIGHUP {
                            if (secret.clear_if_armed)() {
                                continue;
                            }
                            if hup_ignored {
                                continue;
                            }
                        }
                        (secret.clear_before_exit)();
                    }
                    // Go's child shares the caller's group and gets the same
                    // signal; a bounded run's child has its own group, and an
                    // unbounded `run` child (#1623) is signalled by pid so the
                    // secrets die with this process. Mark the termination
                    // first: the main thread then waits for this thread to end
                    // the process by the signal instead of exiting 1 for the
                    // child that just died.
                    crate::run_commands::child_group::begin_termination();
                    crate::run_commands::child_group::forward(signal);
                    crate::run_commands::child_group::forward_registered(signal);
                    if let Some(directory) = &cleanup_dir {
                        // A missing directory means the owner already cleaned
                        // up; neither case may keep the process alive.
                        let _ = std::fs::remove_dir_all(directory);
                    }
                    if signal == SIGQUIT {
                        std::process::exit(GO_SIGQUIT_STATUS);
                    }
                    // Restore the default action and re-raise: the parent sees
                    // death by this signal, exactly like Go.
                    let _ = signal_hook::low_level::emulate_default_handler(signal);
                    std::process::exit(128 + signal);
                }
            })
            .map(drop)
            .map_err(|error| format!("start process signal listener: {error}"))
    }
}

/// Subscribes the Go signal set. `cleanup_dir` is removed before the process
/// dies from a signal that Go does not treat as a clean stop. `on_stop` is the
/// clean-stop request; without it SIGINT/SIGTERM also end the process (as in
/// Go's `run --broker`).
#[cfg(unix)]
pub(crate) fn install(
    cleanup_dir: Option<PathBuf>,
    on_stop: Option<StopCallback>,
) -> Result<(), String> {
    unix::install(
        cleanup_dir,
        on_stop.map(|stop| Box::new(move |_| stop()) as SignalStopCallback),
        None,
    )
}

/// [`install`] for a stop callback that needs the signal number and a clipboard
/// guard (the `ui` command).
#[cfg(unix)]
pub(crate) fn install_with_signal(
    on_stop: SignalStopCallback,
    secret: SecretGuard,
) -> Result<(), String> {
    unix::install(None, Some(on_stop), Some(secret))
}

#[cfg(not(unix))]
pub(crate) fn install(
    _cleanup_dir: Option<PathBuf>,
    on_stop: Option<StopCallback>,
) -> Result<(), String> {
    match on_stop {
        Some(stop) => ctrlc::set_handler(stop).map_err(|error| error.to_string()),
        None => Ok(()),
    }
}

/// Windows has one console interrupt; report it as SIGINT (2).
#[cfg(not(unix))]
pub(crate) fn install_with_signal(
    on_stop: SignalStopCallback,
    _secret: SecretGuard,
) -> Result<(), String> {
    ctrlc::set_handler(move || on_stop(2)).map_err(|error| error.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::unix::registered_signals;
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};

    fn registered(has_stop: bool, ignored: &[i32]) -> Vec<i32> {
        registered_signals(has_stop, false, |signal| ignored.contains(&signal))
    }

    #[test]
    fn armed_clipboard_guard_takes_over_an_inherited_sighup_ignore() {
        // Go: the auto-clear subscription's Notify(SIGHUP) overrides SIG_IGN.
        assert!(registered_signals(true, true, |s| s == SIGHUP).contains(&SIGHUP));
        assert!(!registered_signals(true, false, |s| s == SIGHUP).contains(&SIGHUP));
    }

    #[test]
    fn nothing_ignored_registers_every_signal() {
        for has_stop in [false, true] {
            assert_eq!(
                registered(has_stop, &[]),
                vec![SIGINT, SIGTERM, SIGHUP, SIGQUIT]
            );
        }
    }

    #[test]
    fn inherited_sighup_ignore_is_always_kept() {
        for has_stop in [false, true] {
            assert!(!registered(has_stop, &[SIGHUP]).contains(&SIGHUP));
        }
    }

    #[test]
    fn inherited_sigint_ignore_is_kept_unless_the_command_subscribes() {
        assert!(!registered(false, &[SIGINT]).contains(&SIGINT));
        assert!(registered(true, &[SIGINT]).contains(&SIGINT));
    }

    #[test]
    fn sigterm_and_sigquit_ignore_never_protects_like_go() {
        for has_stop in [false, true] {
            let signals = registered(has_stop, &[SIGTERM, SIGQUIT]);
            assert!(signals.contains(&SIGTERM) && signals.contains(&SIGQUIT));
        }
    }

    #[test]
    fn everything_ignored_without_stop_keeps_only_sigterm_and_sigquit() {
        assert_eq!(
            registered(false, &[SIGINT, SIGTERM, SIGHUP, SIGQUIT]),
            vec![SIGTERM, SIGQUIT]
        );
        assert_eq!(
            registered(true, &[SIGINT, SIGTERM, SIGHUP, SIGQUIT]),
            vec![SIGINT, SIGTERM, SIGQUIT]
        );
    }

    #[test]
    fn query_sees_the_real_disposition() {
        // The test harness does not ignore SIGUSR2 at startup.
        assert!(!super::unix::ignored_at_startup_for_tests(libc::SIGUSR2));
    }
}
