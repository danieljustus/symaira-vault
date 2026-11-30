//! Hidden `helper` command group: `symvault helper status|register|unregister`.
//!
//! Registration is explicit. No `init`, migration or status read registers a
//! LaunchAgent: `SMAppService.registerAndReturnError:` is reached only from
//! `helper register`, in a release macOS build running from the signed cask.
//! The group is intercepted before clap so the frozen Go help, completion and
//! manual surfaces stay byte-identical; `--json` and `--output` are honoured.
//!
//! Core Foundation builds `Bundle.main` from the raw process path without
//! realpath. When the CLI is invoked through the cask's `bin/symvault` link,
//! the release path re-execs through the canonical bundle executable so the
//! plist name resolves in the app's main bundle.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use serde_json::json;
use symvault_hk::{Code, HelperRegistration, HelperStatus, SYSTEM_SETTINGS_HELPER_PATH};

/// Clear, value-free refusal for debug and non-macOS builds (exit 5).
const UNSUPPORTED_MESSAGE: &str =
    "helper registration needs the signed macOS release CLI; this build cannot call SMAppService";

const FLAG_VALUES: [&str; 6] = ["vault", "profile", "output", "color", "theme", "item"];
const FLAG_SWITCHES: [&str; 6] = ["json", "quiet", "no-pipe-warning", "help", "v", "confirm"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verb {
    Status,
    Register,
    Unregister,
}

impl Verb {
    fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Register => "register",
            Self::Unregister => "unregister",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        match word {
            "status" => Some(Self::Status),
            "register" => Some(Self::Register),
            "unregister" => Some(Self::Unregister),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Invocation {
    verb: Verb,
    json: bool,
    output: String,
    /// Explicit acknowledgement for the state-changing verbs. `--confirm` is
    /// now enforced; an accepted-but-ignored flag is not a human gate.
    confirm: bool,
}

#[derive(Debug)]
struct ClapError(&'static str);

fn failure(code: &str, message: &str, json: bool, exit: u8) -> ExitCode {
    if json {
        let value = json!({
            "schema_version": 1,
            "ok": false,
            "code": code,
            "message": message,
            "exit_code": exit,
        });
        let _ = writeln!(io::stdout().lock(), "{value}");
    } else {
        let _ = writeln!(io::stderr().lock(), "Error: {code}: {message}");
    }
    ExitCode::from(exit)
}

/// Index of the command word after root flags. A token named `helper` in a
/// flag value is never treated as the command word.
fn command_index(tail: &[&str]) -> Option<usize> {
    let mut index = 0;
    while let Some(token) = tail.get(index) {
        if *token == "--" {
            return None;
        }
        if let Some(body) = token.strip_prefix("--") {
            let (name, inline) = body.split_once('=').unwrap_or((body, ""));
            if FLAG_VALUES.contains(&name) {
                index += if inline.is_empty() { 2 } else { 1 };
                continue;
            }
            if FLAG_SWITCHES.contains(&name) {
                index += 1;
                continue;
            }
            return None;
        }
        if token.starts_with('-') && *token != "-" {
            return None;
        }
        return Some(index);
    }
    None
}

fn parse(words: &[&str]) -> Result<Invocation, ClapError> {
    let verb = words
        .first()
        .and_then(|word| Verb::parse(word))
        .ok_or(ClapError("unknown helper command"))?;
    let mut json = false;
    let mut output = "text".to_owned();
    let mut confirm = false;
    let mut index = 1;
    while let Some(word) = words.get(index) {
        match *word {
            "--json" => {
                json = true;
                index += 1;
            }
            "--quiet" | "--no-pipe-warning" => index += 1,
            "--confirm" => {
                confirm = true;
                index += 1;
            }
            word if word.starts_with("--confirm=") => {
                confirm = word["--confirm=".len()..].eq("true");
                index += 1;
            }
            "--output" => {
                output = words
                    .get(index + 1)
                    .ok_or(ClapError("flag needs a value"))?
                    .to_string();
                index += 2;
            }
            word if word.starts_with("--output=") => {
                output = word["--output=".len()..].to_owned();
                index += 1;
            }
            word if word.starts_with("--json=") => {
                json = word["--json=".len()..].eq("true");
                index += 1;
            }
            _ if word.starts_with('-') => return Err(ClapError("unknown flag")),
            _ => return Err(ClapError("unexpected argument")),
        }
    }
    Ok(Invocation {
        verb,
        json,
        output,
        confirm,
    })
}

fn usage() {
    let _ = writeln!(
        io::stderr().lock(),
        "Usage: symvault helper status|register|unregister [--json] [--output text|json] [--confirm]"
    );
}

/// Release macOS: Core Foundation caches the main bundle from the raw process
/// path. A cask link gives it no bundle, so re-exec via the realpath before
/// any SMAppService call. The marker prevents a re-exec loop in the child.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn ensure_bundle_main(args: &[OsString]) -> Option<ExitCode> {
    if std::env::var_os("SYMVAULT_HELPER_BUNDLE_EXEC").is_some() {
        return None;
    }
    let raw = symvault_platform::bundle_path::executable_path().ok()?;
    let real = symvault_platform::bundle_path::bundle_reexec_path(&raw).ok()??;
    let child = std::process::Command::new(real)
        .args(args.iter().skip(1))
        .env("SYMVAULT_HELPER_BUNDLE_EXEC", "1")
        .status();
    Some(match child {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        Err(_) => ExitCode::from(1),
    })
}

/// Returns `None` for every argv that is not a `helper` invocation.
pub(crate) fn intercept(args: &[OsString]) -> Option<ExitCode> {
    let tail = args.get(1..)?;
    let words: Vec<&str> = tail.iter().map_while(|word| word.to_str()).collect();
    let index = command_index(&words)?;
    if words.get(index) != Some(&"helper") {
        return None;
    }
    let mut reordered: Vec<&str> = words[index + 1..].to_vec();
    reordered.extend_from_slice(&words[..index]);
    if reordered
        .first()
        .is_some_and(|word| matches!(*word, "--help" | "-h" | "help"))
    {
        usage();
        return Some(ExitCode::SUCCESS);
    }
    let invocation = match parse(&reordered) {
        Ok(invocation) => invocation,
        Err(error) => {
            return Some(failure("invalid_value", error.0, false, 9));
        }
    };
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    if let Some(code) = ensure_bundle_main(args) {
        return Some(code);
    }
    Some(dispatch(invocation))
}

#[cfg(not(all(target_os = "macos", not(debug_assertions))))]
struct UnsupportedHelper;

#[cfg(not(all(target_os = "macos", not(debug_assertions))))]
impl HelperRegistration for UnsupportedHelper {
    fn status(&self) -> HelperStatus {
        HelperStatus::NotFound
    }

    fn try_status(&self) -> symvault_hk::HkResult<HelperStatus> {
        Err(symvault_hk::HkError::new(Code::HelperUnsupported))
    }

    fn register(&self) -> symvault_hk::HkResult<HelperStatus> {
        self.try_status()
    }

    fn unregister(&self) -> symvault_hk::HkResult<HelperStatus> {
        self.try_status()
    }
}

fn dispatch(invocation: Invocation) -> ExitCode {
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    let probe = symvault_hk::SystemHelperRegistration;
    #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
    let probe = UnsupportedHelper;
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    if !matches!(
        symvault_platform::bundle_path::current_wrapper_bundle(),
        Ok(Some(_))
    ) {
        return dispatch_with(
            &probe,
            Invocation {
                verb: Verb::Status,
                json: invocation.json || invocation.output == "json",
                output: invocation.output,
                confirm: false,
            },
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        );
    }
    dispatch_with(
        &probe,
        invocation,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

fn format(invocation: &Invocation) -> Result<bool, ExitCode> {
    if invocation.json || invocation.output == "json" {
        Ok(true)
    } else if invocation.output.is_empty() || invocation.output == "text" {
        Ok(false)
    } else {
        Err(failure(
            "invalid_value",
            "helper supports --output text or json only",
            false,
            9,
        ))
    }
}

fn dispatch_with(
    probe: &dyn HelperRegistration,
    invocation: Invocation,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let json = match format(&invocation) {
        Ok(json) => json,
        Err(code) => return code,
    };
    if matches!(invocation.verb, Verb::Register | Verb::Unregister) && !invocation.confirm {
        return failure(
            "invalid_value",
            &format!(
                "helper {} requires --confirm; the flag must be passed explicitly",
                invocation.verb.as_str()
            ),
            json,
            9,
        );
    }
    let result = match invocation.verb {
        Verb::Status => probe.try_status(),
        Verb::Register => probe.register(),
        Verb::Unregister => probe.unregister(),
    };
    let status = match result {
        Ok(status) => status,
        Err(error) => {
            let (code, message) = match error.code() {
                Code::HelperUnsupported => ("helper_unsupported", UNSUPPORTED_MESSAGE),
                Code::KeychainHardeningUnavailable => (
                    "helper_unavailable",
                    "helper needs the signed cask; SMAppService refused the operation or no bundle was found",
                ),
                _ => (error.reason(), error.reason()),
            };
            if json {
                let value = json!({
                    "schema_version": 1,
                    "ok": false,
                    "code": code,
                    "message": message,
                    "exit_code": error.exit_code(),
                });
                let _ = writeln!(stdout, "{value}");
            } else {
                let _ = writeln!(stderr, "Error: {code}: {message}");
            }
            return ExitCode::from(error.exit_code());
        }
    };
    emit(invocation.verb, status, json, stdout)
}

fn emit(verb: Verb, status: HelperStatus, json: bool, stdout: &mut dyn Write) -> ExitCode {
    let guidance = if status == HelperStatus::RequiresApproval {
        SYSTEM_SETTINGS_HELPER_PATH
    } else {
        ""
    };
    if json {
        let value = json!({
            "schema_version": 1,
            "ok": status == HelperStatus::Enabled || verb != Verb::Status,
            "command": format!("helper {}", verb.as_str()),
            "status": status.as_str(),
            "raw": status.raw(),
            "message": guidance,
        });
        let _ = writeln!(stdout, "{value}");
    } else {
        let _ = writeln!(
            stdout,
            "helper {}: {} (raw={})",
            verb.as_str(),
            status.as_str(),
            status.raw()
        );
        if !guidance.is_empty() {
            let _ = writeln!(stdout, "Approve in {guidance}.");
        }
    }
    ExitCode::SUCCESS
}

// The registration fakes are debug-only (symvault-hk lib.rs), like every
// other HK test seam; release builds never compile them.
#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use symvault_hk::FakeHelperRegistration;

    fn invoke(verb: Verb, json: bool, output: &str) -> Invocation {
        Invocation {
            verb,
            json,
            output: output.to_owned(),
            confirm: true,
        }
    }

    fn unconfirmed(verb: Verb, json: bool) -> Invocation {
        Invocation {
            verb,
            json,
            output: "text".to_owned(),
            confirm: false,
        }
    }

    #[test]
    fn a_status_read_does_not_register_the_helper() {
        let probe = FakeHelperRegistration::new(HelperStatus::RequiresApproval);
        let mut out = Vec::new();
        let code = dispatch_with(
            &probe,
            invoke(Verb::Status, false, "text"),
            &mut out,
            &mut Vec::new(),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(probe.calls().is_empty());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("helper status: requires_approval (raw=2)"));
        assert!(text.contains(SYSTEM_SETTINGS_HELPER_PATH));
    }

    #[test]
    fn register_and_unregister_are_explicit_and_json_honours_global_json() {
        let probe = FakeHelperRegistration::with_results(
            HelperStatus::NotRegistered,
            HelperStatus::RequiresApproval,
            HelperStatus::NotRegistered,
        );
        let mut out = Vec::new();
        let code = dispatch_with(
            &probe,
            invoke(Verb::Register, true, "text"),
            &mut out,
            &mut Vec::new(),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["status"], "requires_approval");
        assert_eq!(value["raw"], 2);
        assert_eq!(value["command"], "helper register");
        assert_eq!(probe.calls(), vec!["register"]);

        let mut out = Vec::new();
        let code = dispatch_with(
            &probe,
            invoke(Verb::Unregister, false, "json"),
            &mut out,
            &mut Vec::new(),
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["status"], "not_registered");
        assert_eq!(probe.calls(), vec!["register", "unregister"]);
    }

    #[test]
    fn an_unsupported_output_format_is_rejected_with_exit_9() {
        let probe = FakeHelperRegistration::new(HelperStatus::Enabled);
        let code = dispatch_with(
            &probe,
            invoke(Verb::Status, false, "yaml"),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code, ExitCode::from(9));
        assert!(probe.calls().is_empty());
    }

    #[test]
    fn command_index_skips_global_flags_before_the_noun() {
        let words = ["--json", "--output", "json", "helper", "status"];
        assert_eq!(command_index(&words), Some(3));
        let words = ["--output=json", "--quiet", "helper", "register"];
        assert_eq!(command_index(&words), Some(2));
        let words = ["get", "helper"];
        assert_eq!(command_index(&words), Some(0));
    }

    #[test]
    fn mutating_verbs_refuse_without_an_explicit_confirm_flag() {
        let probe = FakeHelperRegistration::with_results(
            HelperStatus::NotRegistered,
            HelperStatus::Enabled,
            HelperStatus::NotRegistered,
        );
        for verb in [Verb::Register, Verb::Unregister] {
            // `failure` writes to the process streams (the binary contract test
            // asserts the message); here we assert the decision and no probe.
            let code = dispatch_with(
                &probe,
                unconfirmed(verb, true),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            assert_eq!(code, ExitCode::from(9));
        }
        assert!(
            probe.calls().is_empty(),
            "no SMAppService call without --confirm"
        );

        // JSON mode uses the same typed refusal; the binary contract test
        // asserts the value-free envelope and its message.
        let code = dispatch_with(
            &probe,
            unconfirmed(Verb::Register, true),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code, ExitCode::from(9));
        assert!(probe.calls().is_empty());

        // `status` never needs the acknowledgement.
        let mut out = Vec::new();
        assert_eq!(
            dispatch_with(
                &probe,
                unconfirmed(Verb::Status, false),
                &mut out,
                &mut Vec::new()
            ),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn parsing_honours_json_and_output_flags_after_the_verb() {
        let parsed = parse(&["status", "--json", "--output", "text"]).unwrap();
        assert!(parsed.json);
        assert_eq!(parsed.verb, Verb::Status);
        assert!(!parsed.confirm);
        let parsed = parse(&["register", "--output=json", "--confirm"]).unwrap();
        assert!(!parsed.json);
        assert_eq!(parsed.output, "json");
        assert!(parsed.confirm);
        assert!(!parse(&["register"]).unwrap().confirm);
        assert!(!parse(&["register", "--confirm=false"]).unwrap().confirm);
        assert!(parse(&["register", "--confirm=true"]).unwrap().confirm);
        assert!(parse(&["status", "--bogus"]).is_err());
        assert!(parse(&["status", "extra"]).is_err());
    }

    #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
    #[test]
    fn debug_and_non_macos_builds_refuse_with_exit_5_and_a_clear_message() {
        let code = dispatch(invoke(Verb::Register, false, "text"));
        assert_eq!(code, ExitCode::from(5));
        let code = dispatch(invoke(Verb::Status, true, "text"));
        assert_eq!(code, ExitCode::from(5));

        let mut err = Vec::new();
        let code = dispatch_with(
            &UnsupportedHelper,
            invoke(Verb::Register, false, "text"),
            &mut Vec::new(),
            &mut err,
        );
        assert_eq!(code, ExitCode::from(5));
        let text = String::from_utf8(err).unwrap();
        assert!(text.contains("helper_unsupported"));
        assert!(text.contains(UNSUPPORTED_MESSAGE));

        let mut out = Vec::new();
        let code = dispatch_with(
            &UnsupportedHelper,
            invoke(Verb::Status, true, "text"),
            &mut out,
            &mut Vec::new(),
        );
        assert_eq!(code, ExitCode::from(5));
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["code"], "helper_unsupported");
        assert_eq!(value["exit_code"], 5);
    }

    #[test]
    fn a_signed_bundle_refusal_is_helper_unavailable_not_locked() {
        struct RefusingBundle;
        impl HelperRegistration for RefusingBundle {
            fn status(&self) -> HelperStatus {
                HelperStatus::NotFound
            }
            fn try_status(&self) -> symvault_hk::HkResult<HelperStatus> {
                Err(symvault_hk::HkError::new(
                    Code::KeychainHardeningUnavailable,
                ))
            }
        }

        let mut err = Vec::new();
        let code = dispatch_with(
            &RefusingBundle,
            invoke(Verb::Register, false, "text"),
            &mut Vec::new(),
            &mut err,
        );
        assert_eq!(code, ExitCode::from(5));
        let text = String::from_utf8(err).unwrap();
        assert!(text.contains("helper_unavailable"), "{text}");
        assert!(!text.contains("helper_unsupported"), "{text}");
    }
}
