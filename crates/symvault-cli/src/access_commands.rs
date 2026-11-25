//! The hidden `access` command group (design §6, §10.1 row S8).
//!
//! `symvault access status|fields|reveal|totp` is the machine-facing value
//! surface: one process per operation, one approval per released value, a
//! compare-and-set version token and a JSON document (`schema_version: 1`) for
//! every answer, including the refusals.
//!
//! The group is **not** part of the clap tree and has no page in the frozen Go
//! artifacts: `run_cli` hands an `access` argv here before cobra emulation or
//! clap sees it, so the frozen help, completion and manual surfaces stay
//! byte-identical and name no `access` command (design §10.1 S8 "hidden group").
//! That is also why the group parses its own arguments: a clap parse error would
//! print to stderr with exit 2, while the contract here is a JSON envelope on
//! stdout, exit 9, and an empty stderr (§6.6 "parser-level JSON for `access`").
//!
//! Value operations reuse the S5/S7 order exactly (§6.2): validate, availability
//! (§5.3), session (`locked`, exit 4), version token compared before any prompt
//! (`entry_changed`), rate limit and lock, audit `requested`, prompt, re-hash,
//! decrypt **from the approved bytes** ([`Store::release`]), field checks, audit
//! `released`, stdout, wipe. Metadata (`status`, `fields`) never prompts:
//! names, kinds and `field_count` are structural (D10), while every value —
//! `username` and `url` included — needs the approval a `reveal` asks for.
//!
//! `status` also answers the Desktop handshake (design §7.4 D1) with a
//! `capabilities` object derived from this module's command table
//! ([`ACCESS_COMMANDS`]), so the document can only advertise verbs this binary
//! dispatches.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use symvault_core::gate::{
    ApprovalAvailability, ApprovedCall, CapabilitiesJson, Capability, ErrorJson, FieldAccess,
    FieldProjectionJson, FieldsJson, GateError, GateOperation, HardeningStatus, KeychainStatusJson,
    PassphrasePresence, RotationState, VersionToken, field,
};
use symvault_core::metadata::TotpStructure;
use symvault_store::{Store, StoreError};
use zeroize::Zeroizing;

use crate::value_gate;
use crate::value_gate::ValueApproval as _;

/// The one field `access totp` generates a code for.
///
/// It is the canonical field name `add --totp-secret` writes and `get --totp`
/// reads (`vault_commands::entry_totp`); a differently named field is not
/// guessed at, because a TOTP code is a released value and the entry must not
/// be searched for one after the approval (§6.2 fixes the target before the
/// prompt).
const TOTP_FIELD: &str = "totp";

/// Root flags that take a value. Used to find the command word without
/// consuming a flag value as if it were the command.
const VALUE_GLOBALS: [&str; 5] = ["vault", "profile", "output", "color", "theme"];

/// Root flags that take no value.
const FLAG_GLOBALS: [&str; 3] = ["quiet", "json", "no-pipe-warning"];

/// One registered verb of the hidden group and what it provides.
///
/// The `capabilities` are the design §7.4 D1 vocabulary, and they are claimed
/// only here: a verb is reported available to the Desktop app because this
/// table names it and the parser dispatches it, never because a separate list
/// says so.
struct AccessCommand {
    /// The verb as typed.
    verb: &'static str,
    /// The capabilities its implementation provides **end to end** in this
    /// build; empty only for a verb that reports state and releases nothing.
    capabilities: &'static [Capability],
}

/// **The command table** — every verb this binary dispatches, with what it can
/// do (design §6.1, §7.4 D1).
///
/// `parse` refuses a verb that is not listed here, and [`capabilities`] derives
/// the `access status` capability object from this one table. A slice that
/// implements a verb adds its row; nothing else has to change, and a row that
/// forgets its capability is a test failure rather than a silent `false`.
/// `copy`, `set` and `create` are absent until slice S9/S10 register them, so
/// this build reports them `false` and Desktop keeps those controls hidden.
const ACCESS_COMMANDS: &[AccessCommand] = &[
    AccessCommand {
        verb: "status",
        capabilities: &[],
    },
    AccessCommand {
        verb: "fields",
        capabilities: &[Capability::Fields],
    },
    AccessCommand {
        verb: "reveal",
        capabilities: &[Capability::Reveal],
    },
    AccessCommand {
        verb: "totp",
        capabilities: &[Capability::Totp],
    },
];

/// The verbs that report state and release nothing: a table row without a
/// capability is legitimate only for these ([`validate_commands`]).
const STATE_ONLY_VERBS: &[&str] = &["status"];

/// The registered command for one verb, if this build has it.
fn command_for(verb: &str) -> Option<&'static AccessCommand> {
    ACCESS_COMMANDS.iter().find(|command| command.verb == verb)
}

/// The table's own invariant: every verb either provides a capability or is a
/// declared state-only verb.
///
/// A verb whose value implementation landed without its capability row would
/// otherwise be reported `false` forever — the Desktop app would hide a control
/// the binary actually supports. The status path asserts this and the unit test
/// `a_registered_command_without_a_capability_entry_fails` proves it bites.
fn validate_commands(commands: &[AccessCommand]) -> Result<(), String> {
    for command in commands {
        if command.capabilities.is_empty() && !STATE_ONLY_VERBS.contains(&command.verb) {
            return Err(format!(
                "access command {:?} declares no capability",
                command.verb
            ));
        }
    }
    Ok(())
}

/// The D1 `capabilities` object: the union of what the registered commands do.
fn capabilities() -> CapabilitiesJson {
    debug_assert!(
        validate_commands(ACCESS_COMMANDS).is_ok(),
        "every value command in the table must declare its capability"
    );
    CapabilitiesJson::from_capabilities(
        ACCESS_COMMANDS
            .iter()
            .flat_map(|command| command.capabilities.iter().copied()),
    )
}

/// The `access` usage block, printed only when it is asked for explicitly.
const USAGE: &str = "\
Symaira Vault value access (hidden; see docs/access-approval.md)

Usage:
  symvault access status [--json]
  symvault access fields <path> [--json]
  symvault access reveal <path> --field <name> --expect-version <tok> [--timeout DUR] [--json]
  symvault access totp   <path> --expect-version <tok> [--timeout DUR] [--json]

Every released value needs one approval at this Mac and one process per
operation. --expect-version is the `version` token `access fields` prints.

A refusal is one JSON document on stdout (schema_version 1) with an empty
stderr; with --json a success is a document too. Exit codes: 0 ok,
1 drift or audit, 2 no such entry or field, 3 uninitialized vault, 4 locked,
5 approval, 6 configuration, 9 invalid input.
";

/// A refusal of the `access` group, carrying the §6.6 exit class.
#[derive(Debug, Eq, PartialEq)]
struct AccessError {
    code: &'static str,
    exit: u8,
    message: String,
}

impl AccessError {
    fn new(code: &'static str, exit: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            exit,
            message: message.into(),
        }
    }

    /// An argument or shape problem: exit 9, `invalid_value` (§6.6).
    fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_value", 9, message)
    }

    /// A gate refusal, with the §5.3 sentence for `approval_unavailable`.
    fn from_gate(vault: &Path, error: GateError) -> Self {
        Self::new(
            error.reason(),
            error.exit_status(),
            value_gate::refusal_message(error, vault),
        )
    }

    /// A gate refusal that names no vault (`entry_changed`, an invalid token):
    /// the same code and exit class without the `approval_unavailable`
    /// sentence, which cannot apply.
    fn gate(error: GateError) -> Self {
        Self::new(error.reason(), error.exit_status(), error.to_string())
    }

    /// A config-secret migration refusal, in this group's envelope.
    ///
    /// A conflict keeps the documented `config_migration_conflict` code and exit
    /// `9`; an unreadable document is `config_invalid` (exit `6`); anything else
    /// is `migration_failed`. The exit class is the migration's own, so the
    /// shell sees the same status the ordinary commands return.
    fn migration(error: &crate::config_secret_migration::MigrationError) -> Self {
        let code = match error.code {
            9 => symvault_core::config_secrets::MIGRATION_CONFLICT,
            6 => "config_invalid",
            _ => "migration_failed",
        };
        Self::new(code, error.code, error.message.clone())
    }

    /// A store failure after the approval: only a drifted ciphertext is the
    /// gate's `entry_changed`; everything else is a read failure.
    fn from_store(error: StoreError) -> Self {
        match error {
            StoreError::EntryNotFound(path) => {
                Self::new("entry_not_found", 2, format!("entry not found: {path}"))
            }
            StoreError::ApprovedEntryChanged(_) => Self::gate(GateError::EntryChanged),
            StoreError::InvalidEntryPath(path) => {
                Self::invalid(format!("entry path {path:?} is not valid"))
            }
            other => Self::new("read_failed", 1, other.to_string()),
        }
    }

    /// Writes the envelope to stdout; a refusal never writes to stderr (§6.6).
    fn emit(&self) {
        let envelope = ErrorJson::new(self.code, self.exit, self.message.clone());
        println!("{}", envelope.to_json());
    }
}

/// The root flags this group honours, in any position.
#[derive(Debug, Default, Eq, PartialEq)]
struct Globals {
    vault: Option<PathBuf>,
    profile: Option<String>,
    json: bool,
}

/// What one `access` argv asks for.
#[derive(Debug, Eq, PartialEq)]
enum Invocation {
    /// `access --help`, `access -h` or a bare `access`.
    Help,
    Status,
    Fields {
        path: String,
    },
    Reveal {
        path: String,
        field: String,
        expect_version: VersionToken,
        timeout: Option<Duration>,
    },
    Totp {
        path: String,
        expect_version: VersionToken,
        timeout: Option<Duration>,
    },
}

impl Invocation {
    /// The table verb this invocation belongs to.
    ///
    /// Only the cross-check in this module's tests needs the name, so it is
    /// compiled for tests alone; it lives on the enum so a new variant cannot
    /// omit its verb (`every_registered_command_is_dispatched_and_declares_its_capability`).
    #[cfg(test)]
    fn verb(&self) -> &'static str {
        match self {
            Self::Help => "help",
            Self::Status => "status",
            Self::Fields { .. } => "fields",
            Self::Reveal { .. } => "reveal",
            Self::Totp { .. } => "totp",
        }
    }
}

/// Intercepts an `access` argv before cobra emulation and clap parse.
///
/// Returns `None` for every other command line, so the normal dispatcher keeps
/// its behaviour byte for byte.
///
/// **The S18 first-command rule applies here too** (ADR 0045 row 9, review
/// INT5-F1). Interception happens before the ordinary hook in `run_cli`, so the
/// group runs [`crate::config_secret_migration::startup`] itself after parsing
/// and before `status`/`fields`/`reveal`/`totp`: a value command must never run
/// against a vault with a pending or conflicting migration journal. A migration
/// refusal becomes this group's own envelope — one JSON document on stdout, an
/// empty stderr, exit `9` for a conflict — because a refusal written to stderr
/// would break the §6.6 contract. `access --help` reads no vault and stays
/// exempt.
pub(crate) fn intercept(args: &[OsString]) -> Option<ExitCode> {
    let (globals, invocation) = match parse_access(args)? {
        Ok(parsed) => parsed,
        Err(error) => {
            error.emit();
            return Some(ExitCode::from(error.exit));
        }
    };
    if invocation != Invocation::Help
        && let Err(error) = crate::config_secret_migration::startup(
            globals.vault.as_deref(),
            globals.profile.as_deref(),
        )
    {
        // The migration names keys and phases, never values, so its sentence is
        // the envelope's message unchanged.
        let refusal = AccessError::migration(&error);
        refusal.emit();
        return Some(ExitCode::from(refusal.exit));
    }
    let result = match invocation {
        Invocation::Help => {
            print_usage();
            Ok(())
        }
        Invocation::Status => run_status(&globals),
        Invocation::Fields { path } => run_fields(&globals, &path),
        Invocation::Reveal {
            path,
            field,
            expect_version,
            timeout,
        } => run_reveal(&globals, &path, &field, expect_version, timeout),
        Invocation::Totp {
            path,
            expect_version,
            timeout,
        } => run_totp(&globals, &path, expect_version, timeout),
    };
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error.emit();
            ExitCode::from(error.exit)
        }
    })
}

/// The one decision `intercept` makes: is this argv an `access` invocation, and
/// what does it ask for? Split out so the decision is testable without running
/// a command (a unit test that called [`intercept`] on `access status` would
/// resolve a real vault and read its configuration).
///
/// The root flags that precede the command word are part of the request: they
/// select the vault and the output format, so dropping them would silently run
/// the operation against the default vault.
fn parse_access(args: &[OsString]) -> Option<Result<(Globals, Invocation), AccessError>> {
    let words: Vec<&str> = args
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<Vec<_>>>()?;
    // `words[0]` is the program name.
    let tail = words.get(1..)?;
    let index = command_index(tail)?;
    if *tail.get(index)? != "access" {
        return None;
    }
    let mut words = Vec::with_capacity(tail.len().saturating_sub(1));
    words.extend_from_slice(&tail[..index]);
    words.extend_from_slice(&tail[index + 1..]);
    Some(parse(&words))
}

/// The index of the command word, skipping the root flags that precede it.
fn command_index(tail: &[&str]) -> Option<usize> {
    let mut index = 0;
    while let Some(token) = tail.get(index) {
        if *token == "--" {
            return None;
        }
        if let Some(body) = token.strip_prefix("--") {
            let (name, inline) = split_flag(body);
            // `--vault /v` consumes the next word; `--vault=/v` does not.
            if VALUE_GLOBALS.contains(&name) {
                index += if inline.is_some() { 1 } else { 2 };
                continue;
            }
            if FLAG_GLOBALS.contains(&name) {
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

fn split_flag(body: &str) -> (&str, Option<&str>) {
    match body.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (body, None),
    }
}

fn parse(tail: &[&str]) -> Result<(Globals, Invocation), AccessError> {
    let mut globals = Globals::default();
    let mut verb: Option<&str> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut field: Option<&str> = None;
    let mut expect_version: Option<&str> = None;
    let mut timeout: Option<&str> = None;
    let mut help = false;

    let mut index = 0;
    while let Some(token) = tail.get(index) {
        index += 1;
        if let Some(body) = token.strip_prefix("--") {
            let (name, inline) = split_flag(body);
            match name {
                "help" => help = true,
                "json" => globals.json = bool_value(inline, "--json")?,
                "quiet" | "no-pipe-warning" => {
                    let _ = bool_value(inline, name)?;
                }
                "vault" => {
                    globals.vault =
                        Some(PathBuf::from(take_value(tail, &mut index, inline, name)?));
                }
                "profile" => {
                    globals.profile = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "output" => {
                    let value = take_value(tail, &mut index, inline, name)?;
                    globals.json = match value {
                        "json" => true,
                        "text" => false,
                        other => {
                            return Err(AccessError::invalid(format!(
                                "output format {other:?} is not supported by 'access' (supported: text, json)"
                            )));
                        }
                    };
                }
                "color" | "theme" => {
                    let _ = take_value(tail, &mut index, inline, name)?;
                }
                "field" => field = Some(take_value(tail, &mut index, inline, name)?),
                "expect-version" => {
                    expect_version = Some(take_value(tail, &mut index, inline, name)?);
                }
                "timeout" => timeout = Some(take_value(tail, &mut index, inline, name)?),
                other => {
                    return Err(AccessError::invalid(format!("unknown flag: --{other}")));
                }
            }
            continue;
        }
        if *token == "-h" {
            help = true;
            continue;
        }
        if token.starts_with('-') && *token != "-" {
            return Err(AccessError::invalid(format!("unknown flag: {token}")));
        }
        if verb.is_some() {
            positionals.push(token);
        } else {
            verb = Some(token);
        }
    }

    if help {
        return Ok((globals, Invocation::Help));
    }
    let Some(verb) = verb else {
        return Ok((globals, Invocation::Help));
    };

    // The command table is the register of what this build implements: a verb
    // that is not in it is refused before any arm runs, so `access status`
    // cannot advertise a command the parser does not dispatch, and a verb
    // registered without a capability row fails
    // `a_registered_command_without_a_capability_entry_fails`.
    if command_for(verb).is_none() {
        return Err(AccessError::invalid(format!(
            "unknown command \"{verb}\" for \"symvault access\""
        )));
    }

    match verb {
        "status" => {
            reject_unexpected(positionals.len(), 0, "status")?;
            reject_flags(field, expect_version, timeout, "status")?;
            Ok((globals, Invocation::Status))
        }
        "fields" => {
            reject_unexpected(positionals.len(), 1, "fields")?;
            reject_flags(field, expect_version, timeout, "fields")?;
            Ok((
                globals,
                Invocation::Fields {
                    path: checked_path(positionals[0])?,
                },
            ))
        }
        "reveal" => {
            reject_unexpected(positionals.len(), 1, "reveal")?;
            let field = required(field, "--field")?;
            if field.is_empty() {
                return Err(AccessError::invalid("--field must not be empty"));
            }
            let expect_version = version_token(required(expect_version, "--expect-version")?)?;
            Ok((
                globals,
                Invocation::Reveal {
                    path: checked_path(positionals[0])?,
                    field: field.to_owned(),
                    expect_version,
                    timeout: timeout_value(timeout)?,
                },
            ))
        }
        "totp" => {
            reject_unexpected(positionals.len(), 1, "totp")?;
            if field.is_some() {
                return Err(AccessError::invalid(
                    "unknown flag for 'access totp': --field (the code comes from the entry's 'totp' field)",
                ));
            }
            let expect_version = version_token(required(expect_version, "--expect-version")?)?;
            Ok((
                globals,
                Invocation::Totp {
                    path: checked_path(positionals[0])?,
                    expect_version,
                    timeout: timeout_value(timeout)?,
                },
            ))
        }
        other => Err(AccessError::invalid(format!(
            "unknown command \"{other}\" for \"symvault access\""
        ))),
    }
}

fn bool_value(inline: Option<&str>, name: &str) -> Result<bool, AccessError> {
    match inline {
        Some(value) => crate::intake_commands::parse_bool(value)
            .map_err(|_| AccessError::invalid(format!("invalid value {value:?} for {name}"))),
        None => Ok(true),
    }
}

fn take_value<'a>(
    tail: &[&'a str],
    index: &mut usize,
    inline: Option<&'a str>,
    name: &str,
) -> Result<&'a str, AccessError> {
    if let Some(value) = inline {
        return Ok(value);
    }
    let value = tail
        .get(*index)
        .ok_or_else(|| AccessError::invalid(format!("--{name} requires a value")))?;
    *index += 1;
    Ok(value)
}

fn required<'a>(value: Option<&'a str>, flag: &str) -> Result<&'a str, AccessError> {
    value.ok_or_else(|| AccessError::invalid(format!("{flag} is required")))
}

fn reject_unexpected(received: usize, expected: usize, verb: &str) -> Result<(), AccessError> {
    if received == expected {
        return Ok(());
    }
    Err(AccessError::invalid(format!(
        "accepts {expected} argument(s) (the entry path), received {received} for 'access {verb}'"
    )))
}

fn reject_flags(
    field: Option<&str>,
    expect_version: Option<&str>,
    timeout: Option<&str>,
    verb: &str,
) -> Result<(), AccessError> {
    for (flag, given) in [
        ("--field", field.is_some()),
        ("--expect-version", expect_version.is_some()),
        ("--timeout", timeout.is_some()),
    ] {
        if given {
            return Err(AccessError::invalid(format!(
                "unknown flag for 'access {verb}': {flag}"
            )));
        }
    }
    Ok(())
}

fn version_token(value: &str) -> Result<VersionToken, AccessError> {
    VersionToken::parse(value).map_err(AccessError::gate)
}

fn timeout_value(value: Option<&str>) -> Result<Option<Duration>, AccessError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let timeout = crate::session_commands::parse_duration(value)
        .map_err(|_| AccessError::invalid(format!("invalid --timeout {value:?}")))?;
    Ok(Some(timeout))
}

fn checked_path(value: &str) -> Result<String, AccessError> {
    if value.is_empty() {
        return Err(AccessError::invalid("the entry path must not be empty"));
    }
    if value.contains('\0') {
        return Err(AccessError::invalid(
            "the entry path must not contain a NUL byte",
        ));
    }
    Ok(value.to_owned())
}

fn print_usage() {
    let _ = io::stdout().lock().write_all(USAGE.as_bytes());
}

fn print_json(document: &str) {
    println!("{document}");
}

/// The vault this argv selects (`--vault`, `--profile`, the environment).
fn resolve(globals: &Globals) -> Result<PathBuf, AccessError> {
    crate::resolve_vault(globals.vault.as_deref(), globals.profile.as_deref())
        .map_err(|error| AccessError::new("config_invalid", 6, error))
}

fn require_initialized(vault: &Path) -> Result<(), AccessError> {
    crate::require_initialized(vault).map_err(|error| AccessError::new("not_initialized", 3, error))
}

/// The §5.3 availability refusal **before** the vault is unlocked (§6.2): an
/// operation that cannot ask must not open the vault first.
fn check_availability(vault: &Path) -> Result<(), AccessError> {
    let gate = value_gate::effective_gate(vault);
    if !gate.requires_approval() {
        return Ok(());
    }
    let (availability, _reason) = value_gate::availability();
    let usable = match availability {
        ApprovalAvailability::TouchId | ApprovalAvailability::PassphraseTty => true,
        ApprovalAvailability::DevicePassword => gate.allows_device_password(),
        ApprovalAvailability::None | ApprovalAvailability::Unavailable => false,
    };
    if usable {
        Ok(())
    } else {
        Err(AccessError::from_gate(
            vault,
            GateError::ApprovalUnavailable,
        ))
    }
}

fn unlock(vault: &Path) -> Result<symvault_crypto::Identity, AccessError> {
    crate::device::unlock_vault(vault).map_err(|error| {
        if error.starts_with("vault locked:") {
            AccessError::new("locked", 4, error)
        } else {
            AccessError::new("unlock_failed", 1, error)
        }
    })
}

/// The value-free `access status` document (§6.6, §7.4 D1).
///
/// `capabilities` is derived from [`ACCESS_COMMANDS`], so the document names the
/// value verbs this binary actually dispatches: `fields`, `reveal` and `totp`
/// on this build, `copy`/`set`/`create` only once slice S9/S10 registers them.
/// The Desktop handshake (design §7.4 D1) keeps value controls hidden until all
/// six are true, so a wrong `true` here would advertise a control that cannot
/// work, and a wrong `false` would hide one that can.
fn run_status(globals: &Globals) -> Result<(), AccessError> {
    let vault = resolve(globals)?;
    let gate = value_gate::effective_gate(&vault);
    let (availability, _reason) = value_gate::availability();
    // Slice HK3 replaces this block with the state record's values (§4.4.2);
    // until then the only honest report is "no hardening state exists": the
    // block names that, rather than claiming a fresh or a migrated vault.
    let keychain = KeychainStatusJson {
        hardening: HardeningStatus::Unavailable,
        origin: "unknown".to_owned(),
        passphrase_presence: PassphrasePresence::Absent,
        presence_slots: 0,
        generation: 0,
        rotation: RotationState::None,
        legacy_pending: 0,
    };
    let document = symvault_core::gate::status::status_document(
        gate,
        availability,
        "unavailable",
        capabilities(),
        keychain,
    );
    if globals.json {
        print_json(&document.to_json());
        return Ok(());
    }
    let mut out = io::stdout().lock();
    let mut lines: Vec<(String, String)> = vec![
        (
            "value_gate".to_owned(),
            document.value_gate.as_str().to_owned(),
        ),
        (
            "value_gate_label".to_owned(),
            symvault_core::gate::status::value_gate_label(gate),
        ),
        ("approval".to_owned(), document.approval.as_str().to_owned()),
        ("idle_lock".to_owned(), document.idle_lock.clone()),
        (
            "hardening_state".to_owned(),
            document.hardening_state.clone(),
        ),
    ];
    // The same object `--json` prints, one row per capability.
    for capability in Capability::ALL {
        lines.push((
            format!("capabilities.{}", capability.as_str()),
            document.capabilities.provides(capability).to_string(),
        ));
    }
    lines.extend([
        (
            "keychain.hardening".to_owned(),
            document.keychain.hardening.as_str().to_owned(),
        ),
        (
            "keychain.origin".to_owned(),
            document.keychain.origin.clone(),
        ),
        (
            "keychain.passphrase_presence".to_owned(),
            document.keychain.passphrase_presence.as_str().to_owned(),
        ),
        (
            "keychain.presence_slots".to_owned(),
            document.keychain.presence_slots.to_string(),
        ),
        (
            "keychain.generation".to_owned(),
            document.keychain.generation.to_string(),
        ),
        (
            "keychain.rotation".to_owned(),
            document.keychain.rotation.as_str().to_owned(),
        ),
        (
            "keychain.legacy_pending".to_owned(),
            document.keychain.legacy_pending.to_string(),
        ),
    ]);
    for (key, value) in lines {
        writeln!(out, "{key}\t{value}").map_err(write_error)?;
    }
    Ok(())
}

/// `access fields`: names, kinds, revealability, version and `field_count`
/// from one ciphertext snapshot; no value, no length, no digest, no prompt
/// (D10, §5.10, §6.8).
fn run_fields(globals: &Globals, path: &str) -> Result<(), AccessError> {
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    let identity = unlock(&vault)?;
    let store = open_store(&vault, &identity)?;
    let (version, view) = store
        .metadata_snapshot(path, &identity)
        .map_err(AccessError::from_store)?;
    let fields = view
        .fields()
        .iter()
        .map(|field| FieldProjectionJson::new(field.name(), Some(field.kind())))
        .collect::<Vec<_>>();
    let document = FieldsJson::new(path, version, fields);
    if globals.json {
        print_json(&document.to_json());
        return Ok(());
    }
    let mut out = io::stdout().lock();
    writeln!(out, "path\t{}", document.path).map_err(write_error)?;
    writeln!(out, "version\t{}", document.version.as_hex()).map_err(write_error)?;
    writeln!(out, "field_count\t{}", document.field_count).map_err(write_error)?;
    for field in &document.fields {
        writeln!(
            out,
            "field\t{}\t{}\t{}",
            field.name,
            field.kind.as_str(),
            field.revealable
        )
        .map_err(write_error)?;
    }
    Ok(())
}

/// `access reveal`: one field, one approval, one process (§6.2).
fn run_reveal(
    globals: &Globals,
    path: &str,
    field_name: &str,
    expect_version: VersionToken,
    timeout: Option<Duration>,
) -> Result<(), AccessError> {
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    check_availability(&vault)?;
    let identity = unlock(&vault)?;
    let store = open_store(&vault, &identity)?;
    // The version protocol: compared against the bytes read now, before any
    // prompt. A missing entry is not a drift but a miss (§6.6, exit 2).
    compare_expect_version(&store, &identity, path, expect_version)?;

    let request = value_gate::ApprovalRequest::single(GateOperation::Reveal, path)
        .path(path)
        .field(field_name);
    // The `access` prompt channel: on Linux `passphrase_tty` asks on
    // `/dev/tty` instead of stderr, because this group answers with one JSON
    // document on stdout and an empty stderr even when the approval is denied
    // (ADR 0045 row 2, review-s7fix-s8 B).
    let approval = value_gate::VaultApproval::for_access(&vault, &store, &identity, timeout);
    let call = approval
        .authorize(&request)
        .map_err(|error| AccessError::from_gate(&vault, error))?;
    bind_expect_version(&call, path, expect_version)?;

    // Decrypt exactly the bytes the approval bound (S7 `Store::release`): a
    // change after the grant is `entry_changed` with no plaintext.
    let entry = store
        .release(&call, path, &identity)
        .map_err(AccessError::from_store)?;
    let attachment = entry.secret_metadata.attachments.contains_key(field_name);
    let stored = entry
        .data
        .get(field_name)
        .map(|value| value.expose_secret());
    let kind = stored.map(|value| symvault_core::metadata::field_kind(value, attachment));
    match field::check(kind, FieldAccess::RevealScalar) {
        Ok(_) => {}
        Err(error) => return Err(AccessError::from_gate(&vault, error)),
    }
    let Some(serde_json::Value::String(text)) = stored else {
        // `field::check` admitted only a string; anything else would be a
        // classification bug, and releasing it is never the answer.
        return Err(AccessError::from_gate(
            &vault,
            GateError::FieldNotRevealable,
        ));
    };
    let text = Zeroizing::new(text.clone());

    // Fail closed before a byte leaves (design §6.5): a `released` row that
    // cannot be appended stops the command. The gate's own row goes in here
    // rather than through the CLI helper, which writes Go's `Error:` shape to
    // stderr; this group answers in JSON only.
    approval
        .released(&call)
        .map_err(|error| AccessError::from_gate(&vault, error))?;

    let version = call.version_of(path).unwrap_or(expect_version).as_hex();
    if globals.json {
        let document = json!({
            "schema_version": 1,
            "path": path,
            "field": field_name,
            "version": version,
            "value": text.as_str(),
            "req_id": call.request().as_str(),
        });
        print_json(&document.to_string());
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "{}", text.as_str()).map_err(write_error)?;
    }
    Ok(())
}

/// `access totp`: one approval per generated code (§6.1).
fn run_totp(
    globals: &Globals,
    path: &str,
    expect_version: VersionToken,
    timeout: Option<Duration>,
) -> Result<(), AccessError> {
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    check_availability(&vault)?;
    let identity = unlock(&vault)?;
    let store = open_store(&vault, &identity)?;
    compare_expect_version(&store, &identity, path, expect_version)?;

    // The prompt names the field the approval covers (§6.2), so the code is
    // generated from the field the person saw.
    let request = value_gate::ApprovalRequest::single(GateOperation::Totp, path)
        .path(path)
        .field(TOTP_FIELD);
    // The `access` prompt channel: on Linux `passphrase_tty` asks on
    // `/dev/tty` instead of stderr, because this group answers with one JSON
    // document on stdout and an empty stderr even when the approval is denied
    // (ADR 0045 row 2, review-s7fix-s8 B).
    let approval = value_gate::VaultApproval::for_access(&vault, &store, &identity, timeout);
    let call = approval
        .authorize(&request)
        .map_err(|error| AccessError::from_gate(&vault, error))?;
    bind_expect_version(&call, path, expect_version)?;

    let entry = store
        .release(&call, path, &identity)
        .map_err(AccessError::from_store)?;
    let attachment = entry.secret_metadata.attachments.contains_key(TOTP_FIELD);
    let stored = entry
        .data
        .get(TOTP_FIELD)
        .map(|value| value.expose_secret());
    let kind = stored.map(|value| symvault_core::metadata::field_kind(value, attachment));
    match field::check(kind, FieldAccess::TotpCode) {
        Ok(_) => {}
        Err(error) => return Err(AccessError::from_gate(&vault, error)),
    }
    // A field named `totp` that carries no seed object (a bare string, an
    // object without `secret`) is not a TOTP field: there is nothing a code
    // could be generated from, and saying `field_not_found` is the honest
    // answer to "this entry has no TOTP field" (exit 2, §6.6/D2).
    let Some(stored) = stored else {
        return Err(AccessError::from_gate(&vault, GateError::FieldNotFound));
    };
    let Some(structure) = TotpStructure::from_value(stored) else {
        return Err(AccessError::new(
            "field_not_found",
            2,
            "the entry's 'totp' field holds no TOTP seed".to_owned(),
        ));
    };
    let seed = Zeroizing::new(
        stored
            .get("secret")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    );
    let now = unix_seconds();
    let code = Zeroizing::new(
        symvault_core::totp::generate_totp_at(
            seed.as_str(),
            &structure.algorithm,
            i32::try_from(structure.digits).unwrap_or(6),
            i32::try_from(structure.period).unwrap_or(30),
            now,
        )
        .map_err(|error| AccessError::new("invalid_value", 9, error.to_string()))?
        .code,
    );

    approval
        .released(&call)
        .map_err(|error| AccessError::from_gate(&vault, error))?;

    let version = call.version_of(path).unwrap_or(expect_version).as_hex();
    if globals.json {
        let period = structure.period.max(1);
        let remaining = period - now.rem_euclid(period);
        let document = json!({
            "schema_version": 1,
            "path": path,
            "field": TOTP_FIELD,
            "version": version,
            "code": code.as_str(),
            "period": period,
            "remaining": remaining,
            "req_id": call.request().as_str(),
        });
        print_json(&document.to_string());
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "{}", code.as_str()).map_err(write_error)?;
    }
    Ok(())
}

fn open_store(vault: &Path, identity: &symvault_crypto::Identity) -> Result<Store, AccessError> {
    Store::open_with_legacy_migration(vault, identity)
        .map_err(|error| AccessError::new("open_failed", 1, error.to_string()))
}

/// Compares `--expect-version` with the entry's ciphertext **before any prompt**
/// (§6.2). The bytes compared are the bytes the gate's manifest will hash.
fn compare_expect_version(
    store: &Store,
    identity: &symvault_crypto::Identity,
    path: &str,
    expected: VersionToken,
) -> Result<(), AccessError> {
    let current = store
        .ciphertext(path, identity)
        .map_err(AccessError::from_store)?;
    let Some(bytes) = current else {
        return Err(AccessError::new(
            "entry_not_found",
            2,
            format!("entry not found: {path}"),
        ));
    };
    if VersionToken::from_ciphertext(&bytes) == expected {
        return Ok(());
    }
    Err(AccessError::gate(GateError::EntryChanged))
}

/// Requires the approval to have bound exactly the version the caller named.
///
/// The pre-prompt comparison leaves one window: a writer between it and the
/// gate's manifest read would let the prompt approve a snapshot the caller
/// never saw, and the release would hand out that newer value. The manifest
/// carries the version token it hashed (`ApprovedCall::version_of`), so the two
/// are compared here — after the grant, before any decrypt — and a drift is
/// `entry_changed` with nothing released.
fn bind_expect_version(
    call: &ApprovedCall,
    path: &str,
    expected: VersionToken,
) -> Result<(), AccessError> {
    if call.version_of(path) == Some(expected) {
        return Ok(());
    }
    Err(AccessError::gate(GateError::EntryChanged))
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

fn write_error(error: io::Error) -> AccessError {
    AccessError::new("write_failed", 1, format!("write stdout: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{
        ACCESS_COMMANDS, AccessCommand, AccessError, Globals, Invocation, TOTP_FIELD, USAGE,
        capabilities, command_for, command_index, parse_access, validate_commands,
    };
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::time::Duration;
    use symvault_core::gate::{Capability, VersionToken};

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// A valid argv for one registered verb; a table row without one is a test
    /// failure, because the table is what `access status` advertises.
    fn sample_argv(verb: &str) -> Vec<&'static str> {
        let token = "0123456789abcdef";
        match verb {
            "status" => vec!["symvault", "access", "status"],
            "fields" => vec!["symvault", "access", "fields", "entries/github.token"],
            "reveal" => vec![
                "symvault",
                "access",
                "reveal",
                "entries/github.token",
                "--field",
                "password",
                "--expect-version",
                token,
            ],
            "totp" => vec![
                "symvault",
                "access",
                "totp",
                "entries/github.token",
                "--expect-version",
                token,
            ],
            other => panic!("the command table names {other:?} without a sample argv"),
        }
    }

    fn parsed(words: &[&str]) -> (Globals, Invocation) {
        parse_access(&args(words))
            .expect("an access invocation")
            .expect("parse")
    }

    fn error(words: &[&str]) -> AccessError {
        parse_access(&args(words))
            .expect("an access invocation")
            .expect_err("refused")
    }

    #[test]
    fn the_group_is_only_intercepted_when_the_command_word_is_access() {
        for invocation in [
            &["symvault", "access", "status"][..],
            &["symvault", "--vault", "/v", "access", "status"],
            &["symvault", "--vault=/v", "access", "status"],
            &["symvault", "--output", "json", "access", "fields", "a"],
            &["symvault", "--output=json", "access", "fields", "a"],
        ] {
            assert!(
                parse_access(&args(invocation)).is_some(),
                "{invocation:?} must reach the hidden group"
            );
        }
        for other in [
            vec!["symvault", "get", "github"],
            vec!["symvault", "--vault", "access", "list"],
            vec!["symvault", "help", "access"],
            vec!["symvault"],
        ] {
            assert!(
                parse_access(&args(&other)).is_none(),
                "{other:?} must keep the normal dispatcher"
            );
        }
        // `access` alone is the group's help, not a dispatch to another command.
        assert_eq!(
            parse_access(&args(&["symvault", "access"]))
                .expect("group")
                .expect("parse")
                .1,
            Invocation::Help
        );
    }

    #[test]
    fn a_flag_value_is_never_mistaken_for_the_command_word() {
        // `--vault access` selects a vault called `access`; the command is `list`.
        assert_eq!(command_index(&["--vault", "access", "list"]), Some(2));
        assert_eq!(command_index(&["--profile", "p", "access"]), Some(2));
        assert_eq!(command_index(&["--json", "access"]), Some(1));
        assert_eq!(command_index(&["-q"]), None);
        // The inline spelling takes no following word, so the next token is the
        // command: `--vault=/v access status` must not skip `access`.
        assert_eq!(command_index(&["--vault=/v", "access", "status"]), Some(1));
        assert_eq!(command_index(&["--output=json", "access"]), Some(1));
    }

    #[test]
    fn status_and_fields_take_no_prompt_flags() {
        assert_eq!(
            parsed(&["symvault", "access", "status"]).1,
            Invocation::Status
        );
        assert_eq!(
            parsed(&["symvault", "access", "fields", "github"]).1,
            Invocation::Fields {
                path: "github".to_owned()
            }
        );
        assert_eq!(
            error(&[
                "symvault", "access", "fields", "github", "--field", "password"
            ])
            .code,
            "invalid_value"
        );
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "status",
                "--expect-version",
                "0123456789abcdef"
            ])
            .code,
            "invalid_value"
        );
        assert_eq!(
            error(&["symvault", "access", "fields"]).code,
            "invalid_value",
            "a missing path is a parse error"
        );
        assert_eq!(
            error(&["symvault", "access", "fields", "a", "b"]).code,
            "invalid_value"
        );
    }

    #[test]
    fn reveal_requires_the_field_and_the_version_token() {
        let (globals, invocation) = parsed(&[
            "symvault",
            "access",
            "reveal",
            "github",
            "--field",
            "password",
            "--expect-version",
            "0123456789abcdef",
            "--timeout",
            "5s",
        ]);
        assert!(!globals.json);
        match invocation {
            Invocation::Reveal {
                path,
                field,
                expect_version,
                timeout,
            } => {
                assert_eq!(path, "github");
                assert_eq!(field, "password");
                assert_eq!(
                    expect_version,
                    VersionToken::parse("0123456789abcdef").expect("token")
                );
                assert_eq!(timeout, Some(Duration::from_secs(5)));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "reveal",
                "github",
                "--expect-version",
                "0123456789abcdef"
            ])
            .message,
            "--field is required"
        );
        assert_eq!(
            error(&[
                "symvault", "access", "reveal", "github", "--field", "password"
            ])
            .message,
            "--expect-version is required"
        );
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "reveal",
                "github",
                "--field",
                "password",
                "--expect-version",
                "nothex",
            ])
            .code,
            "invalid_version"
        );
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "reveal",
                "github",
                "--field",
                "password",
                "--expect-version",
                "0123456789abcdef",
                "--timeout",
                "0s",
            ])
            .code,
            "invalid_value"
        );
    }

    #[test]
    fn totp_binds_the_canonical_field_and_refuses_a_field_flag() {
        match parsed(&[
            "symvault",
            "access",
            "totp",
            "github",
            "--expect-version",
            "0123456789ABCDEF",
            "--json",
        ])
        .1
        {
            Invocation::Totp {
                path,
                expect_version,
                timeout,
            } => {
                assert_eq!(path, "github");
                assert_eq!(expect_version.as_hex(), "0123456789abcdef");
                assert_eq!(timeout, None);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(TOTP_FIELD, "totp");
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "totp",
                "github",
                "--field",
                "totp",
                "--expect-version",
                "0123456789abcdef",
            ])
            .code,
            "invalid_value"
        );
    }

    #[test]
    fn the_root_flags_are_honoured_in_any_position_and_output_json_maps_to_json() {
        let (globals, _) = parsed(&[
            "symvault",
            "--vault",
            "/v",
            "access",
            "--profile",
            "work",
            "status",
            "--output",
            "json",
        ]);
        assert_eq!(globals.vault, Some(PathBuf::from("/v")));
        assert_eq!(globals.profile.as_deref(), Some("work"));
        assert!(globals.json);

        let (globals, _) = parsed(&["symvault", "access", "status", "--json=false"]);
        assert!(!globals.json);
        assert_eq!(
            error(&["symvault", "access", "status", "--output", "yaml"]).code,
            "invalid_value"
        );
        // Rendering-only root flags are accepted and change nothing.
        let (globals, _) = parsed(&[
            "symvault", "access", "status", "--color", "never", "--quiet",
        ]);
        assert!(!globals.json);
        assert!(globals.vault.is_none());
    }

    #[test]
    fn an_unknown_command_or_flag_is_an_invalid_value_on_stdout() {
        assert_eq!(
            error(&["symvault", "access", "reveal-all", "github"]).code,
            "invalid_value"
        );
        assert_eq!(
            error(&["symvault", "access", "status", "--all"]).message,
            "unknown flag: --all"
        );
        assert_eq!(
            error(&["symvault", "access", "fields", "github", "-x"]).message,
            "unknown flag: -x"
        );
    }

    #[test]
    fn status_advertises_exactly_the_registered_value_commands() {
        // The object the Desktop handshake reads (design §7.4 D1) is derived
        // from the command table: the three value verbs this slice implements,
        // and `false` for the verbs slice S9/S10 has not registered yet. Both
        // directions are checked against the table, so a value cannot be right
        // by accident.
        let document = capabilities();
        assert_eq!(
            document.to_json(),
            r#"{"fields":true,"reveal":true,"copy":false,"totp":true,"set":false,"create":false}"#
        );
        for (verb, capability) in [
            ("fields", Capability::Fields),
            ("reveal", Capability::Reveal),
            ("totp", Capability::Totp),
        ] {
            assert!(command_for(verb).is_some(), "{verb} is registered");
            assert!(document.provides(capability), "{verb}");
        }
        for (verb, capability) in [
            ("copy", Capability::Copy),
            ("set", Capability::Set),
            ("create", Capability::Create),
        ] {
            assert!(command_for(verb).is_none(), "{verb} is slice S9/S10");
            assert!(!document.provides(capability), "{verb}");
            // A capability this build does not advertise is also a verb it
            // refuses: the document never promises what the parser rejects.
            assert_eq!(
                error(&["symvault", "access", verb]).code,
                "invalid_value",
                "{verb}"
            );
        }
    }

    #[test]
    fn every_registered_command_is_dispatched_and_declares_its_capability() {
        assert_eq!(validate_commands(ACCESS_COMMANDS), Ok(()));
        let mut verbs: Vec<&str> = ACCESS_COMMANDS.iter().map(|command| command.verb).collect();
        let registered = verbs.len();
        verbs.sort_unstable();
        verbs.dedup();
        assert_eq!(verbs.len(), registered, "a verb is registered twice");

        // A table row without a dispatch arm, or an arm without a row, fails
        // here: the sample argv for each verb must parse to that same verb.
        for command in ACCESS_COMMANDS {
            let (_, invocation) = parsed(&sample_argv(command.verb));
            assert_eq!(invocation.verb(), command.verb, "{:?}", command.verb);
        }

        // The invariant has teeth: a value verb registered without its
        // capability is a failure, not a silent `false` in the document.
        let incomplete = [AccessCommand {
            verb: "copy",
            capabilities: &[],
        }];
        assert!(
            validate_commands(&incomplete).is_err(),
            "a registered value command without a capability entry must fail"
        );
        // ... while a state-only verb is allowed to provide nothing.
        let state_only = [AccessCommand {
            verb: "status",
            capabilities: &[],
        }];
        assert_eq!(validate_commands(&state_only), Ok(()));
    }

    #[test]
    fn help_and_a_bare_group_ask_for_the_usage_block() {
        assert_eq!(parsed(&["symvault", "access"]).1, Invocation::Help);
        assert_eq!(
            parsed(&["symvault", "access", "--help"]).1,
            Invocation::Help
        );
        assert_eq!(
            parsed(&["symvault", "access", "fields", "--help"]).1,
            Invocation::Help
        );
        assert!(USAGE.contains("access reveal <path> --field <name> --expect-version <tok>"));
        assert!(USAGE.contains("access totp"));
        assert!(!USAGE.contains("access copy"), "copy is slice S9");
        assert!(!USAGE.contains("access set"), "set is slice S10");
    }

    #[test]
    fn the_hidden_group_is_absent_from_the_frozen_help_completion_and_man_pages() {
        let artifacts = &crate::cli_artifacts::DATA;
        // No command, no help page, no completion entry and no manual page names
        // the group (design §10.1 S8, re-asserted by S11b).
        for command in &artifacts.commands {
            assert!(
                command.path != "access" && !command.path.starts_with("access "),
                "the frozen command tree names {}",
                command.path
            );
        }
        for topic in artifacts.help.keys() {
            assert_ne!(topic, "symvault access");
            assert!(!topic.starts_with("symvault access "), "{topic}");
        }
        for (shell, page) in &artifacts.completions {
            assert!(
                !page.contains(" access\n") && !page.contains("access\t"),
                "{shell} completes the hidden group"
            );
        }
        for (name, page) in &artifacts.manpages {
            assert!(!name.contains("access"), "{name}");
            assert!(!page.contains("symvault access"), "{name}");
        }
    }
}
