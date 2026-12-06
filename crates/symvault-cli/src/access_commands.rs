//! The hidden `access` command group (design §6, §10.1 rows S8, S9 and S10).
//!
//! `symvault access status|fields|reveal|totp|copy|set|create|migrate|clipboard-clear`
//! is the machine-facing value surface: one process per operation, one approval
//! per released value, a compare-and-set version token and a JSON document
//! (`schema_version: 1`) for every answer, including the refusals.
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
//! `released`, stdout or pasteboard, wipe. Metadata (`status`, `fields`) never
//! prompts: names, kinds and `field_count` are structural (D10), while every
//! value — `username` and `url` included — needs the approval a `reveal` asks
//! for.
//!
//! `status` also answers the Desktop handshake (design §7.4 D1) with a
//! `capabilities` object derived from this module's command table
//! ([`ACCESS_COMMANDS`]), so the document can only advertise verbs this binary
//! dispatches.
//!
//! S9 adds the clipboard destinations: `copy` (one approval, the
//! value written by this process to the concealed pasteboard and never printed),
//! `totp --copy` (one approval per code, the code never printed) and the guarded
//! clear with its detached clearer ([`crate::access_clipboard`], §6.4). S10 adds
//! the write side — `set`, `set --clear`, `create` — with compare-and-set on the
//! ciphertext token, verification by re-read and the §6.7 receipt that replaces
//! the Desktop's `***` comparison (§7.2).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use symvault_core::gate::{
    ApprovalAvailability, ApprovedCall, CapabilitiesJson, Capability, ErrorJson, FieldAccess,
    FieldProjectionJson, FieldsJson, GateError, GateOperation, HardeningStatus, KeychainStatusJson,
    PassphrasePresence, RequestId, RotationState, VersionToken, WriteReceiptJson, field,
};
use symvault_core::metadata::TotpStructure;
use symvault_platform::ConcealedPasteboard;
use symvault_store::{Entry, SecretMetadata, SecretType, Store, StoreError, WriteRecord};
use symvault_sync::GoTime;
use zeroize::Zeroizing;

use crate::access_clipboard::{
    ClearerSpawner, CopyClock, CopyIdSource, CopyLedger, CopyRecord, CopySleeper, DEFAULT_TTL,
    FileLedger, LedgerLock, LedgerStore, MAX_TTL, OsCopyIds, ProcessClearerSpawner,
    RecoveryTokenHash, SystemCopyClock, SystemSleeper,
};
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

/// Status handshake for the two `--recovery-token` flags, not a value verb.
const CLIPBOARD_RECOVERY_FEATURE: &str = "clipboard_recovery_token";

/// The longest value `set` accepts for one field: the same 4096-byte limit the
/// ordinary writer enforces (`write_commands::validate_field_lengths`).
const MAX_FIELD_BYTES: usize = 4096;

/// The bytes read from stdin for `set`: the field limit plus one line
/// terminator. Anything longer is refused without draining the stream, so a
/// caller cannot make this process buffer an unbounded document (review S9/S10
/// I7).
const MAX_SET_STDIN_BYTES: usize = MAX_FIELD_BYTES + 2;

/// The total stdin document `create` accepts: 64 KiB of JSON.
///
/// The per-field limit stays [`MAX_FIELD_BYTES`]; this is the bound on the whole
/// document, so a `create` cannot turn the reader into an unbounded allocation
/// before the vault is opened (review S9/S10 I7).
const MAX_CREATE_STDIN_BYTES: usize = 64 * 1024;

/// The stored type names `create --type` accepts, in the listing order of
/// `SecretType::as_str` (the enum's own vocabulary, repeated because it has no
/// iteration order of its own).
const SECRET_TYPES: [&str; 10] = [
    "api_key",
    "bearer_token",
    "basic_auth",
    "ssh_key",
    "password",
    "certificate",
    "database_url",
    "totp_seed",
    "payment",
    "custom",
];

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
    /// build; empty only for a state-only verb that releases nothing.
    capabilities: &'static [Capability],
}

/// **The command table** — every verb this binary dispatches, with what it can
/// do (design §6.1, §7.4 D1).
///
/// `parse` refuses a verb that is not listed here, and [`capabilities`] derives
/// the `access status` capability object from this one table. A row that
/// forgets its capability is a test failure rather than a silent `false`.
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
        verb: "copy",
        capabilities: &[Capability::Copy],
    },
    AccessCommand {
        verb: "totp",
        capabilities: &[Capability::Totp],
    },
    AccessCommand {
        verb: "clipboard-clear",
        capabilities: &[],
    },
    AccessCommand {
        verb: "set",
        capabilities: &[Capability::Set],
    },
    AccessCommand {
        verb: "create",
        capabilities: &[Capability::Create],
    },
    AccessCommand {
        verb: "migrate",
        capabilities: &[],
    },
];

/// Verbs that inspect or clear state without releasing a value, plus `migrate`:
/// a one-shot copy into a separate vault that no Desktop capability control
/// advertises. Only these may have a table row without a capability
/// ([`validate_commands`]).
const STATE_ONLY_VERBS: &[&str] = &["status", "clipboard-clear", "migrate"];

#[cfg(test)]
pub(crate) fn registered_verbs() -> impl Iterator<Item = &'static str> {
    ACCESS_COMMANDS.iter().map(|command| command.verb)
}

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
  symvault access copy   <path> --field <name> --expect-version <tok> [--ttl 30s] [--timeout DUR] [--recovery-token TOKEN] [--json]
  symvault access totp   <path> --expect-version <tok> [--copy] [--ttl 30s] [--timeout DUR] [--json]
  symvault access clipboard-clear [--copy-id <id> | --recovery-token TOKEN] [--json]
  symvault access set    <path> --field <name> --expect-version <tok> [--json]
  symvault access set    <path> --field <name> --clear --expect-version <tok> [--json]
  symvault access create <path> [--type <name>] [--tags <a,b>] [--expires-at <ts>] [--json]
  symvault --vault <main> access migrate <path> --field <name> --expect-version <tok> --to <agent-dir> --to-path <path> [--json]

Every released value needs one approval at this Mac and one process per
operation. --expect-version is the `version` token `access fields` prints.
`set` and `create` read the value from stdin and need no approval; `copy` and
`totp --copy` write to the clipboard through this process and never print it.

A refusal is one JSON document on stdout (schema_version 1) with an empty
stderr; with --json a success is a document too. Exit codes: 0 ok,
1 drift, audit or an unverified write, 2 no such entry, field, copy id or
configuration (also malformed or unknown recovery token), 3 uninitialized
vault, 4 locked, 5 approval, 6 configuration, 9 invalid input.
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

    /// The reserved `_config/` prefix (design §6.7, S18 migration entries).
    fn reserved(path: &str) -> Self {
        Self::new(
            "invalid_value",
            9,
            format!(
                "cannot write entry {path:?}: the \"_config/\" prefix is reserved for config secrets"
            ),
        )
    }

    /// A copy id the ledger does not know.
    fn copy_not_found(id: &str) -> Self {
        Self::new(
            "copy_not_found",
            2,
            format!("no copy {id:?} of this vault is waiting to be cleared"),
        )
    }

    fn invalid_recovery_token() -> Self {
        Self::new(
            "invalid_value",
            2,
            "--recovery-token requires exactly 32 lowercase hex characters",
        )
    }

    fn reused_recovery_token() -> Self {
        Self::new(
            "recovery_token_reused",
            9,
            "--recovery-token is already registered for a copy of this vault",
        )
    }

    /// A pasteboard the platform refused to reach (§6.4).
    fn pasteboard(message: impl Into<String>) -> Self {
        Self::new("pasteboard_unavailable", 1, message)
    }

    /// A potentially published copy could not be checked or cleared. Its
    /// pending record remains available for manual recovery or an expiry sweep.
    fn clipboard_clear_failed(message: impl Into<String>) -> Self {
        Self::new("clipboard_clear_failed", 1, message)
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

    /// A shared preflight refusal: the stable reason and exit class in the
    /// group's own §6.6 envelope, never on stderr (C-1).
    fn hk(error: symvault_hk::HkError) -> Self {
        let message = if error.code() == symvault_hk::Code::KeychainHardeningUnavailable {
            symvault_hk::KEYCHAIN_HARDENING_MESSAGE.to_owned()
        } else {
            error.reason().to_owned()
        };
        Self::new(error.reason(), error.exit_code(), message)
    }

    /// A config-secret migration refusal, preserving its typed JSON reason and
    /// the shell status the ordinary commands return.
    fn migration(error: &crate::config_secret_migration::MigrationError) -> Self {
        Self::new(
            error.json_code(),
            error.exit_status(),
            error.message.clone(),
        )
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
        /// `--copy`: the code goes to the pasteboard instead of stdout.
        copy: bool,
        ttl: Duration,
    },
    Copy {
        path: String,
        field: String,
        expect_version: VersionToken,
        ttl: Duration,
        timeout: Option<Duration>,
        recovery_token: Option<RecoveryTokenHash>,
    },
    ClipboardClear {
        copy_id: Option<String>,
        recovery_token: Option<RecoveryTokenHash>,
        /// `--clearer`: this process *is* the detached clearer and waits for the
        /// recorded deadline before it clears.
        clearer: bool,
    },
    Set {
        path: String,
        field: String,
        /// `--clear`: remove the field instead of writing a value from stdin.
        clear: bool,
        expect_version: VersionToken,
    },
    Create {
        path: String,
        secret_type: Option<String>,
        tags: Vec<String>,
        expires_at: Option<String>,
    },
    Migrate {
        path: String,
        field: String,
        expect_version: VersionToken,
        to: PathBuf,
        to_path: String,
    },
}

/// What a verb reports once it has written its answer.
///
/// Most verbs answer with `0`. A write whose re-read does not match the input
/// prints its receipt (`verified: false`) and exits `1` (design §6.7): the
/// receipt is the answer, so no second document may follow it on stdout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Done(u8);

impl Done {
    /// The documented success status.
    const OK: Self = Self(0);
}

impl Invocation {
    /// The table verb this invocation belongs to. Also names the operation in
    /// the shared preflight (C-1), so a new variant cannot skip it.
    fn verb(&self) -> &'static str {
        match self {
            Self::Help => "help",
            Self::Status => "status",
            Self::Fields { .. } => "fields",
            Self::Reveal { .. } => "reveal",
            Self::Copy { .. } => "copy",
            Self::Totp { .. } => "totp",
            Self::ClipboardClear { .. } => "clipboard-clear",
            Self::Set { .. } => "set",
            Self::Create { .. } => "create",
            Self::Migrate { .. } => "migrate",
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
    // The intercept owns the rest of this CLI process (run_cli returns its
    // status). Silence session diagnostics for both migration and dispatch;
    // access reserves stderr even when an allow-listed env passphrase is used.
    crate::session_input::set_quiet(true);
    // C-1: this group is the primary value-release surface but dispatches its
    // own argv before the ordinary command preflight. Run the same shared
    // recovery-first preflight here, before the S18 hook, a session or any
    // store read. `--help` reads no vault and stays exempt; a refusal uses this
    // group's one-document JSON envelope with an empty stderr (§6.6).
    if invocation != Invocation::Help && !matches!(invocation, Invocation::ClipboardClear { .. }) {
        // N-M4: an unresolvable vault is a refusal here too, not a silent
        // skip. The detached clipboard clearer is exempt below because it
        // reads no vault; `clipboard-clear` likewise needs no preflight.
        match crate::resolve_vault_quiet(globals.vault.as_deref(), globals.profile.as_deref()) {
            Ok(vault) => {
                if let Err(error) =
                    symvault_hk::product_preflight(&vault, &format!("access {}", invocation.verb()))
                {
                    let refusal = AccessError::hk(error);
                    refusal.emit();
                    return Some(ExitCode::from(refusal.exit));
                }
            }
            Err(_) if cfg!(all(target_os = "macos", not(debug_assertions))) => {
                let refusal = AccessError::hk(symvault_hk::HkError::new(
                    symvault_hk::Code::KeychainHardeningUnavailable,
                ));
                refusal.emit();
                return Some(ExitCode::from(refusal.exit));
            }
            Err(_) => {}
        }
    }
    // The detached clearer is a timer process spawned by an earlier `access
    // copy`, not a user command: re-running the first-command migration hook
    // would make a conflict abort the clear after the copy already started it
    // (int7 M-5). Every other access verb, including an interactive
    // clipboard-clear, keeps the hook.
    let detached_clearer = matches!(
        &invocation,
        Invocation::ClipboardClear { clearer: true, .. }
    );
    if invocation != Invocation::Help
        && !detached_clearer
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
            Ok(Done::OK)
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
            copy,
            ttl,
        } => run_totp(&globals, &path, expect_version, timeout, copy, ttl),
        Invocation::Copy {
            path,
            field,
            expect_version,
            ttl,
            timeout,
            recovery_token,
        } => run_copy(
            &globals,
            CopyTarget {
                path: &path,
                field: &field,
                version: expect_version,
                ttl,
                recovery_token,
            },
            timeout,
        ),
        Invocation::ClipboardClear {
            copy_id,
            recovery_token,
            clearer,
        } => {
            let selector = match (copy_id.as_deref(), recovery_token) {
                (_, Some(hash)) => ClearSelector::Recovery(hash),
                (Some(id), None) => ClearSelector::Id(id),
                (None, None) => ClearSelector::Latest,
            };
            run_clipboard_clear(&globals, selector, clearer)
        }
        Invocation::Set {
            path,
            field,
            clear,
            expect_version,
        } => run_set(&globals, &path, &field, clear, expect_version),
        Invocation::Create {
            path,
            secret_type,
            tags,
            expires_at,
        } => run_create(
            &globals,
            &path,
            secret_type.as_deref(),
            &tags,
            expires_at.as_deref(),
        ),
        Invocation::Migrate {
            path,
            field,
            expect_version,
            to,
            to_path,
        } => run_migrate(&globals, &path, &field, expect_version, &to, &to_path),
    };
    Some(match result {
        Ok(done) => ExitCode::from(done.0),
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
    // `args[0]` is the program name. Recognize the command even if a later
    // argument is not UTF-8, so malformed recovery tokens never reach another
    // dispatcher or a diagnostic that prints their bytes.
    let tail = args.get(1..)?;
    let words: Vec<&str> = tail.iter().map_while(|word| word.to_str()).collect();
    let index = command_index(&words)?;
    if *words.get(index)? != "access" {
        return None;
    }
    if let Some(invalid) = tail.get(words.len()) {
        return Some(Err(
            if words.last() == Some(&"--recovery-token")
                || invalid.as_encoded_bytes().starts_with(b"--recovery-token=")
            {
                AccessError::invalid_recovery_token()
            } else {
                AccessError::invalid("access arguments must be valid UTF-8")
            },
        ));
    }
    let mut parsed_words = Vec::with_capacity(words.len().saturating_sub(1));
    parsed_words.extend_from_slice(&words[..index]);
    parsed_words.extend_from_slice(&words[index + 1..]);
    Some(parse(&parsed_words))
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

/// The flags one `access` argv carries, before a verb decides which of them it
/// accepts.
#[derive(Debug, Default, Eq, PartialEq)]
struct Flags {
    field: Option<String>,
    expect_version: Option<String>,
    timeout: Option<String>,
    ttl: Option<String>,
    copy: bool,
    clear: bool,
    copy_id: Option<String>,
    recovery_token: Option<RecoveryTokenHash>,
    clearer: bool,
    secret_type: Option<String>,
    tags: Option<String>,
    expires_at: Option<String>,
    to: Option<String>,
    to_path: Option<String>,
    /// Canonical names of the flags that appeared, so a verb can refuse the ones
    /// it does not take and name the first offender (`--field`, …).
    given: Vec<&'static str>,
}

impl Flags {
    fn note(&mut self, name: &'static str) {
        self.given.push(name);
    }

    /// Refuses the first given flag that `allowed` does not name.
    fn only(&self, verb: &str, allowed: &[&str]) -> Result<(), AccessError> {
        match self.given.iter().find(|flag| !allowed.contains(*flag)) {
            Some(flag) => Err(AccessError::invalid(format!(
                "unknown flag for 'access {verb}': {flag}"
            ))),
            None => Ok(()),
        }
    }
}

fn parse(tail: &[&str]) -> Result<(Globals, Invocation), AccessError> {
    let mut globals = Globals::default();
    let mut flags = Flags::default();
    let mut verb: Option<&str> = None;
    let mut positionals: Vec<&str> = Vec::new();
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
                "field" => {
                    flags.note("--field");
                    flags.field = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "expect-version" => {
                    flags.note("--expect-version");
                    flags.expect_version =
                        Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "timeout" => {
                    flags.note("--timeout");
                    flags.timeout = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "ttl" => {
                    flags.note("--ttl");
                    flags.ttl = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "copy" => {
                    flags.note("--copy");
                    flags.copy = bool_value(inline, "--copy")?;
                }
                "clear" => {
                    flags.note("--clear");
                    flags.clear = bool_value(inline, "--clear")?;
                }
                "copy-id" => {
                    flags.note("--copy-id");
                    flags.copy_id = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "recovery-token" => {
                    if flags.recovery_token.is_some() {
                        return Err(AccessError::invalid(
                            "--recovery-token may only be given once",
                        ));
                    }
                    flags.note("--recovery-token");
                    let value = take_value(tail, &mut index, inline, name)
                        .map_err(|_| AccessError::invalid_recovery_token())?;
                    flags.recovery_token = Some(
                        RecoveryTokenHash::parse(value)
                            .ok_or_else(AccessError::invalid_recovery_token)?,
                    );
                }
                "clearer" => {
                    flags.note("--clearer");
                    flags.clearer = bool_value(inline, "--clearer")?;
                }
                "type" => {
                    flags.note("--type");
                    flags.secret_type =
                        Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "tags" => {
                    flags.note("--tags");
                    flags.tags = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "expires-at" => {
                    flags.note("--expires-at");
                    flags.expires_at = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "to" => {
                    flags.note("--to");
                    flags.to = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
                "to-path" => {
                    flags.note("--to-path");
                    flags.to_path = Some(take_value(tail, &mut index, inline, name)?.to_owned());
                }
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
            flags.only("status", &[])?;
            Ok((globals, Invocation::Status))
        }
        "fields" => {
            reject_unexpected(positionals.len(), 1, "fields")?;
            flags.only("fields", &[])?;
            Ok((
                globals,
                Invocation::Fields {
                    path: checked_path(positionals[0])?,
                },
            ))
        }
        "reveal" => {
            reject_unexpected(positionals.len(), 1, "reveal")?;
            flags.only("reveal", &["--field", "--expect-version", "--timeout"])?;
            Ok((
                globals,
                Invocation::Reveal {
                    path: checked_path(positionals[0])?,
                    field: required_field(flags.field.as_deref())?,
                    expect_version: required_version(flags.expect_version.as_deref())?,
                    timeout: timeout_value(flags.timeout.as_deref())?,
                },
            ))
        }
        "totp" => {
            reject_unexpected(positionals.len(), 1, "totp")?;
            flags.only(
                "totp",
                &["--expect-version", "--timeout", "--copy", "--ttl"],
            )?;
            Ok((
                globals,
                Invocation::Totp {
                    path: checked_path(positionals[0])?,
                    expect_version: required_version(flags.expect_version.as_deref())?,
                    timeout: timeout_value(flags.timeout.as_deref())?,
                    copy: flags.copy,
                    ttl: ttl_value(flags.ttl.as_deref())?,
                },
            ))
        }
        "copy" => {
            reject_unexpected(positionals.len(), 1, "copy")?;
            flags.only(
                "copy",
                &[
                    "--field",
                    "--expect-version",
                    "--timeout",
                    "--ttl",
                    "--recovery-token",
                ],
            )?;
            Ok((
                globals,
                Invocation::Copy {
                    path: checked_path(positionals[0])?,
                    field: required_field(flags.field.as_deref())?,
                    expect_version: required_version(flags.expect_version.as_deref())?,
                    ttl: ttl_value(flags.ttl.as_deref())?,
                    timeout: timeout_value(flags.timeout.as_deref())?,
                    recovery_token: flags.recovery_token,
                },
            ))
        }
        "clipboard-clear" => {
            reject_unexpected(positionals.len(), 0, "clipboard-clear")?;
            flags.only(
                "clipboard-clear",
                &["--copy-id", "--clearer", "--recovery-token"],
            )?;
            if flags.recovery_token.is_some()
                && (flags.copy_id.is_some() || flags.given.contains(&"--clearer"))
            {
                return Err(AccessError::invalid(
                    "--recovery-token cannot be combined with --copy-id or --clearer",
                ));
            }
            let copy_id = flags.copy_id.as_deref().map(checked_copy_id).transpose()?;
            Ok((
                globals,
                Invocation::ClipboardClear {
                    copy_id,
                    recovery_token: flags.recovery_token,
                    clearer: flags.clearer,
                },
            ))
        }
        "set" => {
            reject_unexpected(positionals.len(), 1, "set")?;
            flags.only("set", &["--field", "--expect-version", "--clear"])?;
            Ok((
                globals,
                Invocation::Set {
                    path: checked_path(positionals[0])?,
                    field: required_field(flags.field.as_deref())?,
                    clear: flags.clear,
                    expect_version: required_version(flags.expect_version.as_deref())?,
                },
            ))
        }
        "create" => {
            reject_unexpected(positionals.len(), 1, "create")?;
            flags.only("create", &["--type", "--tags", "--expires-at"])?;
            let secret_type = match flags.secret_type.as_deref() {
                Some(name) => Some(checked_secret_type(name)?),
                None => None,
            };
            Ok((
                globals,
                Invocation::Create {
                    path: checked_path(positionals[0])?,
                    secret_type,
                    tags: checked_tags(flags.tags.as_deref())?,
                    expires_at: flags
                        .expires_at
                        .as_deref()
                        .map(checked_expiry)
                        .transpose()?,
                },
            ))
        }
        "migrate" => {
            reject_unexpected(positionals.len(), 1, "migrate")?;
            flags.only(
                "migrate",
                &["--field", "--expect-version", "--to", "--to-path"],
            )?;
            Ok((
                globals,
                Invocation::Migrate {
                    path: checked_path(positionals[0])?,
                    field: required_field(flags.field.as_deref())?,
                    expect_version: required_version(flags.expect_version.as_deref())?,
                    to: PathBuf::from(required(flags.to.as_deref(), "--to")?),
                    to_path: checked_path(required(flags.to_path.as_deref(), "--to-path")?)?,
                },
            ))
        }
        other => Err(AccessError::invalid(format!(
            "unknown command \"{other}\" for \"symvault access\""
        ))),
    }
}

fn required_field(value: Option<&str>) -> Result<String, AccessError> {
    let field = required(value, "--field")?;
    if field.is_empty() {
        return Err(AccessError::invalid("--field must not be empty"));
    }
    if field.contains('\0') {
        return Err(AccessError::invalid("--field must not contain a NUL byte"));
    }
    Ok(field.to_owned())
}

fn required_version(value: Option<&str>) -> Result<VersionToken, AccessError> {
    version_token(required(value, "--expect-version")?)
}

fn checked_copy_id(value: &str) -> Result<String, AccessError> {
    if value.len() != crate::access_clipboard::COPY_ID_HEX_LEN
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(AccessError::invalid(format!(
            "invalid --copy-id {value:?}: expected {} hex characters",
            crate::access_clipboard::COPY_ID_HEX_LEN
        )));
    }
    Ok(value.to_ascii_lowercase())
}

fn checked_secret_type(value: &str) -> Result<String, AccessError> {
    match SecretType::from_name(value) {
        Some(secret_type) => Ok(secret_type.as_str().to_owned()),
        None => Err(AccessError::invalid(format!(
            "unknown --type {value:?}: expected one of {}",
            SECRET_TYPES.join(", ")
        ))),
    }
}

fn checked_tags(value: Option<&str>) -> Result<Vec<String>, AccessError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let tags: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_owned)
        .collect();
    for tag in &tags {
        if tag.contains('\0') {
            return Err(AccessError::invalid("--tags must not contain a NUL byte"));
        }
    }
    Ok(tags)
}

fn checked_expiry(value: &str) -> Result<String, AccessError> {
    if value.is_empty() {
        return Err(AccessError::invalid("--expires-at must not be empty"));
    }
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).map_err(
        |_| AccessError::invalid(format!("invalid --expires-at {value:?}: expected RFC 3339")),
    )?;
    Ok(value.to_owned())
}

/// The copy lifetime: [`DEFAULT_TTL`] unless `--ttl` names one, and never
/// longer than [`MAX_TTL`] (design §6.1).
fn ttl_value(value: Option<&str>) -> Result<Duration, AccessError> {
    let Some(value) = value else {
        return Ok(DEFAULT_TTL);
    };
    let ttl = crate::session_commands::parse_duration(value)
        .map_err(|_| AccessError::invalid(format!("invalid --ttl {value:?}")))?;
    if ttl > MAX_TTL {
        return Err(AccessError::invalid(format!(
            "the clipboard lifetime must not exceed {} seconds",
            MAX_TTL.as_secs()
        )));
    }
    Ok(ttl)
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
    if gate.effective_approval_availability(|| value_gate::availability().0)
        == ApprovalAvailability::Unavailable
    {
        return Err(AccessError::from_gate(
            vault,
            GateError::ApprovalUnavailable,
        ));
    }
    Ok(())
}

fn unlock(vault: &Path) -> Result<symvault_crypto::Identity, AccessError> {
    crate::device::unlock_vault(vault).map_err(unlock_refusal)
}

/// The one unlock refusal mapping of this group (issue #1648: a hardened
/// vault's helper session carries its own class — `locked` 4,
/// `keychain_hardening_unavailable` 5).
fn unlock_refusal(error: String) -> AccessError {
    if let Some((code, message)) = crate::hardened_session::split_refusal(&error) {
        let reason = if code == 4 { "locked" } else { "unlock_failed" };
        return AccessError::new(reason, code, message.to_owned());
    }
    if error.starts_with("vault locked:") {
        AccessError::new("locked", 4, error)
    } else {
        AccessError::new("unlock_failed", 1, error)
    }
}

/// The unlock of the two commands that carry their payload on **stdin**
/// (`access set`, `access create`, issue #1638).
///
/// The value is read from the pipe before the vault opens, so the interactive
/// passphrase prompt would read the already-consumed stream and answer EOF. A
/// passphrase is therefore never taken from that pipe: these verbs use the
/// non-interactive policy (a session, Touch ID, or an opt-in environment
/// passphrase), and a vault without one is `locked` (exit 4) with an empty
/// stderr rather than a refusal that looked like a passphrase answer.
fn unlock_stdin_command(vault: &Path) -> Result<symvault_crypto::Identity, AccessError> {
    crate::device::unlock_vault_for_transport(vault, false).map_err(unlock_refusal)
}

/// The target of `access migrate` (issue #1678): a different — usually agent —
/// vault whose session is obtained out of band with
/// `symvault --vault <dir> unlock`. The preflight runs **before** the source
/// approval, so a locked target refuses with no prompt, no
/// `approval.migrate.requested` row and no value release, and never falls back
/// to a passphrase prompt: an unattended migration has no terminal to answer
/// one.
fn open_migration_target(to: &Path) -> Result<symvault_crypto::Identity, AccessError> {
    crate::device::unlock_vault_for_transport(to, false).map_err(|error| {
        let refusal = unlock_refusal(error);
        if refusal.code == "locked" {
            AccessError::new(
                "locked",
                4,
                format!(
                    "{}; unlock the target vault first: symvault --vault {} unlock",
                    refusal.message,
                    to.display()
                ),
            )
        } else {
            refusal
        }
    })
}

/// HK3: the hardening block of `access status`, derived from the state record.
/// A vault without a record stays `unavailable` with an unknown origin; it must
/// never claim a fresh or migrated state (§4.4.2).
fn status_hardening(vault: &Path) -> (HardeningStatus, String, KeychainStatusJson) {
    match symvault_hk::read_state(vault).ok().flatten() {
        Some(record) => {
            let hardening = match record.state {
                symvault_hk::MigrationState::Complete => HardeningStatus::Ok,
                symvault_hk::MigrationState::NeedsAttention => HardeningStatus::NeedsAttention,
                symvault_hk::MigrationState::None => HardeningStatus::Unavailable,
                symvault_hk::MigrationState::Prepared
                | symvault_hk::MigrationState::Written
                | symvault_hk::MigrationState::Verified
                | symvault_hk::MigrationState::Cutover => HardeningStatus::Migrating,
            };
            let presence = match record.passphrase_presence {
                symvault_hk::PassphrasePresence::Migrated => PassphrasePresence::Migrated,
                symvault_hk::PassphrasePresence::Absent => PassphrasePresence::Absent,
                symvault_hk::PassphrasePresence::Declined => PassphrasePresence::Declined,
            };
            let rotation = match record.rotation.state {
                symvault_hk::RotationState::None => RotationState::None,
                symvault_hk::RotationState::InProgress => RotationState::InProgress,
                symvault_hk::RotationState::Incomplete => RotationState::Incomplete,
                symvault_hk::RotationState::PostcheckFailed => RotationState::PostcheckFailed,
            };
            (
                hardening,
                record.state.as_str().to_owned(),
                KeychainStatusJson {
                    hardening,
                    origin: record.origin,
                    passphrase_presence: presence,
                    presence_slots: record.presence_slots,
                    generation: record.generation,
                    rotation,
                    legacy_pending: record.legacy_pending.len(),
                },
            )
        }
        None => (
            HardeningStatus::Unavailable,
            "none".to_owned(),
            KeychainStatusJson {
                hardening: HardeningStatus::Unavailable,
                origin: "unknown".to_owned(),
                passphrase_presence: PassphrasePresence::Absent,
                presence_slots: 0,
                generation: 0,
                rotation: RotationState::None,
                legacy_pending: 0,
            },
        ),
    }
}

/// The value-free `access status` document (§6.6, design §7.4 D1).
/// Its capabilities are derived from [`ACCESS_COMMANDS`], the same table
/// that controls which verbs the parser accepts.
fn run_status(globals: &Globals) -> Result<Done, AccessError> {
    let vault = resolve(globals)?;
    let gate = value_gate::effective_gate(&vault);
    let (_hardening, hardening_state, keychain) = status_hardening(&vault);
    let mut document = symvault_core::gate::status::status_document(
        gate,
        || value_gate::availability().0,
        hardening_state,
        capabilities(),
        keychain,
    );
    document.features.push(CLIPBOARD_RECOVERY_FEATURE);
    if globals.json {
        print_json(&document.to_json());
        return Ok(Done::OK);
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
    for feature in &document.features {
        lines.push((format!("features.{feature}"), "true".to_owned()));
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
    Ok(Done::OK)
}

/// `access fields`: names, kinds, revealability, version and `field_count`
/// from one ciphertext snapshot; no value, no length, no digest, no prompt
/// (D10, §5.10, §6.8).
fn run_fields(globals: &Globals, path: &str) -> Result<Done, AccessError> {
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
        return Ok(Done::OK);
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
    Ok(Done::OK)
}

/// `access reveal`: one field, one approval, one process (§6.2).
#[allow(
    clippy::disallowed_methods,
    reason = "reveal one scalar after a verified approval"
)]
fn run_reveal(
    globals: &Globals,
    path: &str,
    field_name: &str,
    expect_version: VersionToken,
    timeout: Option<Duration>,
) -> Result<Done, AccessError> {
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
    Ok(Done::OK)
}

/// `access totp`: one approval per generated code (§6.1).
#[allow(
    clippy::disallowed_methods,
    reason = "generate one code after a verified approval; never print the seed"
)]
fn run_totp(
    globals: &Globals,
    path: &str,
    expect_version: VersionToken,
    timeout: Option<Duration>,
    copy: bool,
    ttl: Duration,
) -> Result<Done, AccessError> {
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

    let period = structure.period.max(1);
    let remaining = period - now.rem_euclid(period);
    let version = call.version_of(path).unwrap_or(expect_version).as_hex();

    // `--copy`: the code takes the same route as `access copy` — one approval
    // per code, the value written by this process, never printed (design §6.1,
    // §6.4, D3).
    if copy {
        let receipt = copy_to_pasteboard(
            &approval,
            &call,
            &CopySeams::production(),
            &vault,
            CopyTarget {
                path,
                field: TOTP_FIELD,
                version: expect_version,
                ttl,
                recovery_token: None,
            },
            &code,
        )?;
        return emit_copy_receipt(globals, &receipt);
    }

    approval
        .released(&call)
        .map_err(|error| AccessError::from_gate(&vault, error))?;

    if globals.json {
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
    Ok(Done::OK)
}

/// The seams one copy uses: the pasteboard, the clearer launcher, the clock, the
/// id source and the ledger.
///
/// They are fields rather than global calls so an automated test can drive the
/// whole copy tail — the audit gate, the id, the write, the ledger, the clearer
/// — with a scripted pasteboard and without a real clipboard (design §6.4; the
/// real pasteboard stays with the `#[ignore]`d attended test). The id source and
/// the ledger are seams for the two failure branches that must not leave a
/// secret behind: RNG failure and a ledger that cannot be saved (review S9/S10
/// I1).
struct CopySeams {
    pasteboard: Arc<dyn ConcealedPasteboard>,
    spawner: Arc<dyn ClearerSpawner>,
    clock: Arc<dyn CopyClock>,
    sleeper: Arc<dyn CopySleeper>,
    ids: Arc<dyn CopyIdSource>,
    ledger: Arc<dyn LedgerStore>,
}

impl CopySeams {
    /// The native concealed pasteboard, the detached clearer, the system
    /// clock, the OS random source and the ledger file.
    fn production() -> Self {
        Self {
            pasteboard: symvault_platform::native_concealed_pasteboard(),
            spawner: Arc::new(ProcessClearerSpawner),
            clock: Arc::new(SystemCopyClock),
            sleeper: Arc::new(SystemSleeper),
            ids: Arc::new(OsCopyIds),
            ledger: Arc::new(FileLedger),
        }
    }
}

/// What one copy writes and what the ledger must record.
#[derive(Clone, Copy, Debug)]
struct CopyTarget<'a> {
    path: &'a str,
    field: &'a str,
    /// The token the approval bound; the receipt reports it.
    version: VersionToken,
    ttl: Duration,
    recovery_token: Option<RecoveryTokenHash>,
}

/// The value-free receipt of one copy (§6.4, §6.6).
#[derive(Clone, Debug, Eq, PartialEq)]
struct CopyReceipt {
    path: String,
    field: String,
    version: VersionToken,
    copy_id: String,
    ttl: Duration,
    expires_at: i64,
    /// Whether the detached clearer was started. `false` is not a failed copy:
    /// the ledger still names the write, so `clipboard-clear --copy-id` and the
    /// next copy clear it.
    clearer: bool,
    req_id: String,
}

/// `access copy`: one field, one approval, one write to the pasteboard, no value
/// on stdout (§6.2, §6.4).
fn run_copy(
    globals: &Globals,
    target: CopyTarget<'_>,
    timeout: Option<Duration>,
) -> Result<Done, AccessError> {
    let CopyTarget {
        path,
        field: field_name,
        version: expect_version,
        ..
    } = target;
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    check_availability(&vault)?;
    let identity = unlock(&vault)?;
    let store = open_store(&vault, &identity)?;
    compare_expect_version(&store, &identity, path, expect_version)?;

    let request = value_gate::ApprovalRequest::single(GateOperation::Copy, path)
        .path(path)
        .field(field_name);
    // The `access` prompt channel (§6.3, ADR 0045 row 2a).
    let approval = value_gate::VaultApproval::for_access(&vault, &store, &identity, timeout);
    let call = approval
        .authorize(&request)
        .map_err(|error| AccessError::from_gate(&vault, error))?;
    bind_expect_version(&call, path, expect_version)?;

    // Decrypt exactly the bytes the approval bound; a change after the grant is
    // `entry_changed` with no plaintext.
    let entry = store
        .release(&call, path, &identity)
        .map_err(AccessError::from_store)?;
    let text = copied_scalar(&vault, &entry, field_name)?;
    let receipt = copy_to_pasteboard(
        &approval,
        &call,
        &CopySeams::production(),
        &vault,
        target,
        &text,
    )?;
    emit_copy_receipt(globals, &receipt)
}

/// The one value `copy` may release: a scalar string of the approved field.
#[allow(
    clippy::disallowed_methods,
    reason = "materialize only the scalar selected by the approved concealed copy"
)]
fn copied_scalar(
    vault: &Path,
    entry: &Entry,
    field_name: &str,
) -> Result<Zeroizing<String>, AccessError> {
    let attachment = entry.secret_metadata.attachments.contains_key(field_name);
    let stored = entry
        .data
        .get(field_name)
        .map(|value| value.expose_secret());
    let kind = stored.map(|value| symvault_core::metadata::field_kind(value, attachment));
    field::check(kind, FieldAccess::CopyScalar)
        .map_err(|error| AccessError::from_gate(vault, error))?;
    match stored {
        Some(serde_json::Value::String(text)) => Ok(Zeroizing::new(text.clone())),
        // `field::check` admitted only a string; anything else is a
        // classification bug and releasing it is never the answer.
        _ => Err(AccessError::from_gate(vault, GateError::FieldNotRevealable)),
    }
}

/// The audit-before-write tail every copy shares (`copy` and `totp --copy`).
///
/// Order, and why (design §6.5, §6.4; review S9/S10 I1, I2):
///
/// 1. the `released` row is appended first and a failure stops the command with
///    nothing on the pasteboard;
/// 2. the `copy_id` and proof key are generated next, so OS random failure is a refusal
///    before any byte reaches the pasteboard — a copy without an id could not be
///    re-checked, and reporting that after the write would strand the value;
/// 3. under the ledger lock, a reused recovery token is refused, expired records
///    are swept and a **pending** record (including the optional token hash) is
///    saved, so a ledger that cannot be written refuses before the
///    write instead of after it;
/// 4. the single pasteboard write happens through this process only, and it
///    stores both markers before the value;
/// 5. the record's change count is saved. A failed confirmation or possibly
///    published write attempts guarded rollback. A mismatch or I/O failure
///    returns a refusal and keeps the addressable record for recovery;
/// 6. the clearer is started after the lock is released, so a ledger that cannot
///    be written never leaves a started timer; a clearer that cannot start is
///    reported as `clearer: false` because the record still names the write.
#[allow(clippy::too_many_arguments)]
fn copy_to_pasteboard(
    approval: &dyn value_gate::ValueApproval,
    call: &ApprovedCall,
    seams: &CopySeams,
    vault: &Path,
    target: CopyTarget<'_>,
    text: &Zeroizing<String>,
) -> Result<CopyReceipt, AccessError> {
    approval
        .released(call)
        .map_err(|error| AccessError::from_gate(vault, error))?;

    // Before the ledger, before the sweep and before the pasteboard: an id that
    // cannot be generated is a refusal with nothing written.
    let copy_id = seams
        .ids
        .new_id()
        .map_err(|message| AccessError::new("random_unavailable", 1, message))?;

    let mut proof_key = [0; 32];
    getrandom::fill(&mut proof_key).map_err(|_| {
        AccessError::new(
            "random_unavailable",
            1,
            "generate clipboard verification key",
        )
    })?;
    let marker = crate::access_clipboard::copy_marker(&proof_key, &copy_id, text.as_str());
    let now = seams.clock.now_unix();
    let expires_at = now.saturating_add(i64::try_from(target.ttl.as_secs()).unwrap_or(i64::MAX));

    let lock = LedgerLock::acquire(vault)
        .map_err(|message| AccessError::new("write_failed", 1, message))?;
    let mut ledger = if let Some(hash) = target.recovery_token {
        let ledger = seams
            .ledger
            .load_for_recovery(vault)
            .map_err(|message| AccessError::new("write_failed", 1, message))?;
        if ledger.find_recovery(hash).is_some() {
            return Err(AccessError::reused_recovery_token());
        }
        ledger
    } else {
        seams.ledger.load(vault)
    };
    if ledger.find(&copy_id).is_some() {
        return Err(AccessError::new(
            "random_unavailable",
            1,
            "generated clipboard copy id is already in use",
        ));
    }
    sweep_expired(&mut ledger, seams.pasteboard.as_ref(), now);

    // The record exists before the value does: a ledger that cannot be saved is
    // a refusal with no new value published (review S9/S10 I1).
    let mut pending = CopyRecord::pending(
        copy_id.clone(),
        expires_at,
        target.ttl,
        target.path,
        target.field,
    );
    pending.proof_key = Some(proof_key);
    pending.recovery_token_hash = target.recovery_token;
    ledger.insert(pending);
    ledger.prune(now);
    if let Err(error) = seams.ledger.save(vault, &ledger) {
        return Err(AccessError::new(
            "write_failed",
            1,
            format!("record the copy: {error}"),
        ));
    }

    let write = match seams.pasteboard.write(text.as_str(), &marker) {
        Ok(write) => write,
        // The platform proved nothing of ours is on the pasteboard, so the
        // tokenless pending record can be removed. Keep a settled record for
        // a registered token so that another attempt cannot reuse it.
        Err(failure) if !failure.may_have_published => {
            settle_failed_copy(&mut ledger, &copy_id, false);
            let _ = seams.ledger.save(vault, &ledger);
            return Err(AccessError::pasteboard(format!(
                "write the concealed pasteboard: {}",
                failure.error.message
            )));
        }
        // The value may be on the pasteboard. The record must survive: it names
        // the copy id the pasteboard carries, so a clearer can verify ownership
        // and take the value back (review fix-2 N1). Deleting the record here
        // would leave plaintext that no command of this vault can find.
        Err(failure) => {
            let message = failure.error.message;
            return Err(roll_back_copy(
                seams,
                &mut ledger,
                vault,
                &copy_id,
                &format!("write the concealed pasteboard: {message}"),
            ));
        }
    };

    ledger.confirm(&copy_id, write.change_count);
    ledger.prune(now);
    if let Err(error) = seams.ledger.save(vault, &ledger) {
        // The in-memory record has the count even if the confirming save did
        // not persist it. Rollback still requires the complete ownership proof.
        return Err(roll_back_copy(
            seams,
            &mut ledger,
            vault,
            &copy_id,
            &format!("record the copy: {error}"),
        ));
    }
    drop(lock);

    let clearer = match seams.spawner.spawn(vault, &copy_id) {
        Ok(()) => true,
        // The honest receipt: the timer is not running, the record is.
        Err(_) => false,
    };
    Ok(CopyReceipt {
        path: target.path.to_owned(),
        field: target.field.to_owned(),
        version: call.version_of(target.path).unwrap_or(target.version),
        copy_id,
        ttl: target.ttl,
        expires_at,
        clearer,
        req_id: call.request().as_str().to_owned(),
    })
}

/// Try the same guarded clear used by manual recovery and expiry. Keep the
/// addressable record on a mismatch or I/O failure, so a refusal never claims
/// that a possibly published value was cleared or never reached the pasteboard.
fn roll_back_copy(
    seams: &CopySeams,
    ledger: &mut CopyLedger,
    vault: &Path,
    copy_id: &str,
    record_error: &str,
) -> AccessError {
    let record = ledger
        .find(copy_id)
        .expect("pending copy saved under the ledger lock");
    match crate::access_clipboard::guarded_clear_record(seams.pasteboard.as_ref(), record) {
        Ok(result) if result.cleared => {
            settle_failed_copy(ledger, copy_id, true);
            // A failed cleanup save leaves an addressable record; the next
            // recheck settles it without clearing a different payload.
            let _ = seams.ledger.save(vault, ledger);
            AccessError::new(
                "write_failed",
                1,
                format!("{record_error} (the pasteboard was cleared again)"),
            )
        }
        Ok(_) => AccessError::new(
            "clipboard_not_ours",
            1,
            format!(
                "{record_error}; the pasteboard did not match this copy — the copy record was kept; \
             inspect the clipboard and clear it by hand if needed"
            ),
        ),
        Err(message) => AccessError::clipboard_clear_failed(format!(
            "{record_error}; the value may still be on the pasteboard and it could not be \
             cleared ({message}) — the copy record was kept: clear the clipboard by hand or run \
             `symvault access clipboard-clear --copy-id {copy_id}`"
        )),
    }
}

/// A failed tokenized write still reserves its registered token while retained.
fn settle_failed_copy(ledger: &mut CopyLedger, id: &str, cleared: bool) {
    if ledger
        .find(id)
        .is_some_and(|record| record.recovery_token_hash.is_some())
    {
        ledger.mark(id, cleared);
    } else {
        ledger.remove(id);
    }
}

/// Re-check expired records before a new copy takes the pasteboard. A proof
/// mismatch settles the record as not ours; an I/O error leaves it for retry.
fn sweep_expired(ledger: &mut CopyLedger, pasteboard: &dyn ConcealedPasteboard, now: i64) -> usize {
    let mut cleared = 0;
    for record in &mut ledger.records {
        if record.cleared.is_some() || !record.is_expired(now) {
            continue;
        }
        if let Ok(outcome) = crate::access_clipboard::guarded_clear_record(pasteboard, record) {
            record.cleared = Some(outcome.cleared);
            cleared += usize::from(outcome.cleared);
        }
    }
    cleared
}

/// Writes the copy receipt: a document with `--json`, tab-separated rows
/// otherwise. Never a value.
fn emit_copy_receipt(globals: &Globals, receipt: &CopyReceipt) -> Result<Done, AccessError> {
    if globals.json {
        let document = json!({
            "schema_version": 1,
            "path": receipt.path,
            "field": receipt.field,
            "version": receipt.version.as_hex(),
            "copy_id": receipt.copy_id,
            "ttl": receipt.ttl.as_secs(),
            "expires_at": receipt.expires_at,
            "clearer": receipt.clearer,
            "req_id": receipt.req_id,
        });
        print_json(&document.to_string());
        return Ok(Done::OK);
    }
    let mut out = io::stdout().lock();
    for (key, value) in [
        ("path", receipt.path.clone()),
        ("field", receipt.field.clone()),
        ("copy_id", receipt.copy_id.clone()),
        ("ttl", receipt.ttl.as_secs().to_string()),
        ("expires_at", receipt.expires_at.to_string()),
        ("clearer", receipt.clearer.to_string()),
    ] {
        writeln!(out, "{key}\t{value}").map_err(write_error)?;
    }
    Ok(Done::OK)
}

/// The answer of one guarded clear.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ClearOutcome {
    copy_id: String,
    cleared: bool,
}

#[derive(Clone, Copy)]
enum ClearSelector<'a> {
    Latest,
    Id(&'a str),
    Recovery(RecoveryTokenHash),
}

/// `access clipboard-clear`: the guarded clear of one recorded copy, and the
/// entry point the detached clearer runs (§6.4).
///
/// No approval is needed: a clear releases nothing. No unlock either — the
/// record is in the vault directory, and a closer must be able to finish after
/// the session, the Desktop or the application that copied has gone.
fn run_clipboard_clear(
    globals: &Globals,
    selector: ClearSelector<'_>,
    clearer: bool,
) -> Result<Done, AccessError> {
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    let outcome = clear_record(&vault, selector, clearer, &CopySeams::production())?;
    emit_clear_outcome(globals, &outcome)
}

fn emit_clear_outcome(globals: &Globals, outcome: &ClearOutcome) -> Result<Done, AccessError> {
    const NOT_OURS: &str = "clipboard_not_ours";
    if globals.json {
        let mut document = json!({
            "schema_version": 1,
            "copy_id": outcome.copy_id,
            "cleared": outcome.cleared,
        });
        if !outcome.cleared {
            document["code"] = json!(NOT_OURS);
        }
        print_json(&document.to_string());
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "copy_id\t{}", outcome.copy_id).map_err(write_error)?;
        writeln!(out, "cleared\t{}", outcome.cleared).map_err(write_error)?;
        if !outcome.cleared {
            writeln!(out, "code\t{NOT_OURS}").map_err(write_error)?;
        }
    }
    Ok(Done(u8::from(!outcome.cleared)))
}

/// The guarded clear body, over injectable seams.
///
/// The ledger is a shared document with independent read-modify-write actors, so
/// every phase runs under [`LedgerLock`] (review S9/S10 I2):
///
/// * a settled record is answered from a locked read, which is what makes a
///   re-query idempotent;
/// * the detached clearer sleeps **without** the lock and then re-acquires it,
///   reloads the record, re-checks `cleared` and only then clears — so a copy or
///   another clearer that finished during the wait is never overwritten with a
///   stale record list, and a newer copy's record is never deleted by this one;
/// * two clearers of the same id clear once: the second sees `cleared` set.
fn clear_record(
    vault: &Path,
    selector: ClearSelector<'_>,
    clearer: bool,
    seams: &CopySeams,
) -> Result<ClearOutcome, AccessError> {
    let mut waited = false;
    loop {
        let lock = LedgerLock::acquire(vault)
            .map_err(|message| AccessError::new("write_failed", 1, message))?;
        let exact_recovery = matches!(selector, ClearSelector::Recovery(_));
        let mut ledger = if exact_recovery {
            seams
                .ledger
                .load_for_recovery(vault)
                .map_err(|message| AccessError::new("write_failed", 1, message))?
        } else {
            seams.ledger.load(vault)
        };
        let record = match selector {
            ClearSelector::Latest => ledger
                .newest()
                .ok_or_else(|| AccessError::copy_not_found("latest"))?,
            ClearSelector::Id(id) => ledger
                .find(id)
                .ok_or_else(|| AccessError::copy_not_found(id))?,
            ClearSelector::Recovery(hash) => ledger.find_recovery(hash).ok_or_else(|| {
                AccessError::new(
                    "copy_not_found",
                    2,
                    "no copy of this vault matches the recovery token",
                )
            })?,
        };
        let id = record.copy_id.clone();
        if let Some(previous) = record.cleared {
            // A second query reports what the first one recorded. Clearing again
            // would answer `cleared:false` about a pasteboard this vault did
            // clear, because our own clear moved the change count on.
            if !exact_recovery {
                ledger.prune(seams.clock.now_unix());
                save_clear(vault, seams, &ledger)?;
            }
            return Ok(ClearOutcome {
                copy_id: id,
                cleared: previous,
            });
        }
        if clearer && !waited {
            // The parent records the deadline; the child sleeps until it and not
            // a second longer (design §6.4 "clears after the TTL"). The wait is
            // bounded by the requested TTL, so a backward clock change cannot
            // stretch it (review S9/S10 M2). The lock is released for the sleep.
            let wait = record.remaining_wait(seams.clock.now_unix());
            drop(lock);
            if !wait.is_zero() {
                seams.sleeper.sleep(wait);
            }
            waited = true;
            continue;
        }
        let cleared =
            crate::access_clipboard::guarded_clear_record(seams.pasteboard.as_ref(), record)
                .map_err(|message| {
                    AccessError::pasteboard(format!("clear the clipboard: {message}"))
                })?
                .cleared;
        ledger.mark(&id, cleared);
        // Exact recovery only settles the matched copy; do not prune or sweep
        // unrelated records, including any newer copy in the same vault.
        if !exact_recovery {
            ledger.prune(seams.clock.now_unix());
        }
        save_clear(vault, seams, &ledger)?;
        return Ok(ClearOutcome {
            copy_id: id,
            cleared,
        });
    }
}

/// Persists the ledger at the end of one clear transaction.
fn save_clear(vault: &Path, seams: &CopySeams, ledger: &CopyLedger) -> Result<(), AccessError> {
    seams.ledger.save(vault, ledger).map_err(|error| {
        AccessError::new(
            "write_failed",
            1,
            format!("record the clipboard clear: {error}"),
        )
    })
}

/// The result of one write: the new token, the field count and whether the
/// re-read matched the input (design §6.7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WriteOutcome {
    version: VersionToken,
    field_count: usize,
    verified: bool,
}

/// `access set` and `access set --clear` (design §6.7).
///
/// No approval: nothing is released, the value travels *into* the vault. The
/// write is compare-and-set on the ciphertext token and runs inside
/// `Store::with_write_lock`, so the token that was compared is the snapshot that
/// is edited.
fn run_set(
    globals: &Globals,
    path: &str,
    field_name: &str,
    clear: bool,
    expect_version: VersionToken,
) -> Result<Done, AccessError> {
    run_set_with(
        globals,
        path,
        field_name,
        clear,
        expect_version,
        &OsRequestIds,
    )
}

/// [`run_set`] over an injectable entropy seam.
///
/// The request id is the **first** fallible step. Generating it after the store
/// mutation made an RNG failure a refusal after a write that had happened (and,
/// with an auto-commit warning on stderr, a refusal with a non-empty stderr after
/// a successful write) — review S9/S10 I6. Nothing has been read, unlocked or
/// written when it fails.
fn run_set_with(
    globals: &Globals,
    path: &str,
    field_name: &str,
    clear: bool,
    expect_version: VersionToken,
    ids: &dyn RequestIdSource,
) -> Result<Done, AccessError> {
    let req_id = ids
        .request_id()
        .map_err(|message| AccessError::new("random_unavailable", 1, message))?;
    if symvault_core::config_secrets::is_reserved_entry_path(path) {
        return Err(AccessError::reserved(path));
    }
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    // The value is read before the unlock, so a malformed request never asks for
    // a passphrase (the order `symvault set` uses). The unlock itself is
    // non-interactive: the pipe already carried the value (#1638).
    let value = if clear {
        None
    } else {
        Some(read_stdin_value()?)
    };
    let identity = unlock_stdin_command(&vault)?;
    let store = open_store(&vault, &identity)?;
    let outcome = store
        .with_write_lock(|store| {
            apply_set_locked(
                store,
                &identity,
                path,
                field_name,
                value.as_ref(),
                expect_version,
            )
        })
        .map_err(|error| AccessError::new("write_failed", 1, error.to_string()))??;
    crate::write_commands::auto_commit(&store, &identity, path, "Update");
    emit_write_receipt(
        globals,
        WriteReceiptJson {
            ok: true,
            path: path.to_owned(),
            field: Some(field_name.to_owned()),
            version: outcome.version,
            verified: outcome.verified,
            field_count: outcome.field_count,
            req_id,
        },
    )
}

/// `access create` (design §6.7): a new entry from a JSON object on stdin.
fn run_create(
    globals: &Globals,
    path: &str,
    secret_type: Option<&str>,
    tags: &[String],
    expires_at: Option<&str>,
) -> Result<Done, AccessError> {
    run_create_with(globals, path, secret_type, tags, expires_at, &OsRequestIds)
}

/// [`run_create`] over an injectable entropy seam and the bounded field reader
/// (review S9/S10 I6, I7).
fn run_create_with(
    globals: &Globals,
    path: &str,
    secret_type: Option<&str>,
    tags: &[String],
    expires_at: Option<&str>,
    ids: &dyn RequestIdSource,
) -> Result<Done, AccessError> {
    // First fallible step, before any read, unlock or write (review I6).
    let req_id = ids
        .request_id()
        .map_err(|message| AccessError::new("random_unavailable", 1, message))?;
    if symvault_core::config_secrets::is_reserved_entry_path(path) {
        return Err(AccessError::reserved(path));
    }
    // An untyped `create` is `custom`: the seven typed entries name their type,
    // and guessing one from the value would store a claim nobody made.
    let secret_type = secret_type.unwrap_or(SecretType::Custom.as_str());
    // The type is a closed set and a typed entry must carry its own primary
    // field, so a malformed request never asks for a passphrase and never stores
    // an entry its own `--clear`/`totp` contracts call invalid (review M3).
    let kind = SecretType::from_name(secret_type).ok_or_else(|| {
        AccessError::invalid(format!(
            "unknown --type {secret_type:?}: expected one of {}",
            SECRET_TYPES.join(", ")
        ))
    })?;
    if kind == SecretType::TotpSeed {
        return Err(AccessError::invalid(
            "'access create' writes scalars; a TOTP seed is enrolled by \
             'symvault add --totp-secret', which stores the structured seed object \
             'access totp' needs",
        ));
    }
    let vault = resolve(globals)?;
    require_initialized(&vault)?;
    let data = read_stdin_fields()?;
    if let Some(required) = crate::add_commands::required_field(kind)
        && !data.contains_key(required)
    {
        return Err(AccessError::new(
            "required_field",
            9,
            format!("a {secret_type:?} entry needs the field {required:?}"),
        ));
    }
    let identity = unlock_stdin_command(&vault)?;
    let store = open_store(&vault, &identity)?;
    let outcome = store
        .with_write_lock(|store| {
            apply_create_locked(store, &identity, path, &data, secret_type, tags, expires_at)
        })
        .map_err(|error| AccessError::new("write_failed", 1, error.to_string()))??;
    crate::write_commands::auto_commit(&store, &identity, path, "Add");
    emit_write_receipt(
        globals,
        WriteReceiptJson {
            ok: true,
            path: path.to_owned(),
            field: None,
            version: outcome.version,
            verified: outcome.verified,
            field_count: outcome.field_count,
            req_id,
        },
    )
}

/// The `migrate` approval request (§6.9 step 2): source (path, field) plus the
/// target vault and entry. The destination is both bound into the manifest
/// digest and shown on the sheet, so a Touch ID approval cannot be silent about
/// where the value goes.
fn migrate_approval_request(
    path: &str,
    field_name: &str,
    to: &Path,
    to_path: &str,
) -> value_gate::ApprovalRequest {
    value_gate::ApprovalRequest::single(GateOperation::Migrate, path)
        .path(path)
        .field(field_name)
        .statement(
            "migrate_target_vault",
            to.as_os_str().as_encoded_bytes().to_vec(),
        )
        .statement("migrate_target_path", to_path.as_bytes().to_vec())
        .note(format!(
            "target vault: {}; target entry: {to_path}",
            to.display()
        ))
}

/// `access migrate` (design §6.1, §6.9, §10.1 row S14).
///
/// One scalar travels in memory from the approved source snapshot to a
/// compare-and-set write in a second vault. No value appears in argv, the
/// environment, stdin or stdout; the receipt names paths and fields only.
#[allow(
    clippy::disallowed_methods,
    reason = "release one approved scalar into a second vault without printing it"
)]
fn run_migrate(
    globals: &Globals,
    path: &str,
    field_name: &str,
    expect_version: VersionToken,
    to: &Path,
    to_path: &str,
) -> Result<Done, AccessError> {
    // First fallible step: an RNG failure must not follow a source release.
    let req_id = RequestId::generate()
        .map_err(|error| AccessError::new("random_unavailable", 1, error.to_string()))?;
    if symvault_core::config_secrets::is_reserved_entry_path(to_path) {
        return Err(AccessError::reserved(to_path));
    }
    let source_vault = resolve(globals)?;
    require_initialized(&source_vault)?;
    check_availability(&source_vault)?;
    let identity = unlock(&source_vault)?;
    let source_store = open_store(&source_vault, &identity)?;

    // Structural check and source version comparison happen before the prompt
    // (§6.9 steps 1–2). One snapshot supplies both, so a concurrent writer
    // cannot move the token between them.
    let (token, snapshot) = source_store
        .entry_snapshot(path, &identity)
        .map_err(AccessError::from_store)?;
    if token != expect_version {
        return Err(AccessError::gate(GateError::EntryChanged));
    }
    let attachment = snapshot
        .secret_metadata
        .attachments
        .contains_key(field_name);
    let Some(value) = snapshot.data.get(field_name).map(|v| v.expose_secret()) else {
        return Err(AccessError::new(
            "field_not_found",
            2,
            format!("entry {path} has no field {field_name:?}"),
        ));
    };
    let kind = symvault_core::metadata::field_kind(value, attachment);
    if field::check(Some(kind), FieldAccess::RevealScalar).is_err() {
        return Err(AccessError::new(
            "migration_unsupported",
            9,
            format!("field {field_name:?} has kind {kind:?}; only scalar strings migrate"),
        ));
    }
    let serde_json::Value::String(text) = value else {
        return Err(AccessError::new(
            "migration_unsupported",
            9,
            format!("field {field_name:?} is not a scalar string"),
        ));
    };
    let planned = Zeroizing::new(text.clone());
    if planned.contains('\0') {
        return Err(AccessError::invalid(
            "the migrated field contains a NUL byte",
        ));
    }

    // Issue #1678: the target vault is opened **before** the source approval
    // is requested. Its session comes from `symvault --vault <dir> unlock`, so
    // a locked target is refused with that hint and no prompt, no
    // `approval.migrate.requested`/`granted` row and no value release — the
    // approval is never spent on a migration that cannot complete.
    require_initialized(to)?;
    let target_identity = open_migration_target(to)?;

    // One approval of the source field, then a re-read of the approved bytes.
    // Design §6.9 step 2: the sheet must name the destination as well as the
    // source. Both values are paths/entry names, never secret material; they
    // enter the manifest digest and the human-facing note.
    let request = migrate_approval_request(path, field_name, to, to_path);
    let approval =
        value_gate::VaultApproval::for_access(&source_vault, &source_store, &identity, None);
    let call = approval
        .authorize(&request)
        .map_err(|error| AccessError::from_gate(&source_vault, error))?;
    bind_expect_version(&call, path, expect_version)?;
    let released = source_store
        .release(&call, path, &identity)
        .map_err(AccessError::from_store)?;
    let scalar = copied_scalar(&source_vault, &released, field_name)?;
    if scalar.as_str() != planned.as_str() {
        return Err(AccessError::gate(GateError::EntryChanged));
    }
    approval
        .released(&call)
        .map_err(|error| AccessError::from_gate(&source_vault, error))?;
    let approval_id = call.request().as_str().to_owned();

    // The target is a different vault: its own identity and its own write
    // lock. An existing target field is compare-and-set against the token
    // observed before the write; an absent target entry is created with the
    // one scalar field (§6.9 steps 4–6).
    let target_store = open_store(to, &target_identity)?;
    let target_version = target_store
        .ciphertext(to_path, &target_identity)
        .map_err(AccessError::from_store)?
        .map(|bytes| VersionToken::from_ciphertext(&bytes));
    let outcome = target_store
        .with_write_lock(|store| {
            write_migration_scalar(
                store,
                &target_identity,
                to_path,
                field_name,
                &scalar,
                target_version,
            )
        })
        .map_err(|error| AccessError::new("write_failed", 1, error.to_string()))??;
    emit_migrate_receipt(
        globals,
        path,
        to_path,
        field_name,
        &outcome,
        &req_id,
        &approval_id,
    )
}

/// The compare-and-set target write of one migration, under the target's lock.
/// `None` means the target path does not exist and is created with one field.
fn write_migration_scalar(
    store: &Store,
    identity: &symvault_crypto::Identity,
    to_path: &str,
    field_name: &str,
    scalar: &Zeroizing<String>,
    target_version: Option<VersionToken>,
) -> Result<Result<WriteOutcome, AccessError>, StoreError> {
    match target_version {
        Some(version) => {
            apply_set_locked(store, identity, to_path, field_name, Some(scalar), version)
        }
        None => {
            let data = BTreeMap::from([(field_name.to_owned(), scalar.clone())]);
            apply_create_locked(store, identity, to_path, &data, "custom", &[], None)
        }
    }
}

/// The value-free receipt of one migration (§6.9 step 5).
fn emit_migrate_receipt(
    globals: &Globals,
    source_path: &str,
    target_path: &str,
    field_name: &str,
    outcome: &WriteOutcome,
    req_id: &RequestId,
    approval_id: &str,
) -> Result<Done, AccessError> {
    let exit = u8::from(!outcome.verified);
    if globals.json {
        let document = json!({
            "schema_version": 1,
            "path": source_path,
            "to_path": target_path,
            "field": field_name,
            "version": outcome.version.as_hex(),
            "verified": outcome.verified,
            "field_count": outcome.field_count,
            "req_id": req_id.as_str(),
            "approval_req_id": approval_id,
        });
        print_json(&document.to_string());
        return Ok(Done(exit));
    }
    let mut out = io::stdout().lock();
    for (key, value) in [
        ("path", source_path),
        ("to_path", target_path),
        ("field", field_name),
        ("version", outcome.version.as_hex().as_str()),
        ("verified", if outcome.verified { "true" } else { "false" }),
        ("field_count", &outcome.field_count.to_string()),
        ("req_id", req_id.as_str()),
        ("approval_req_id", approval_id),
    ] {
        writeln!(out, "{key}\t{value}").map_err(write_error)?;
    }
    Ok(Done(exit))
}

/// The receipt of one write. `verified: false` still prints the receipt and
/// exits `1` (design §6.7): the receipt *is* the answer, so no second document
/// may follow it.
fn emit_write_receipt(globals: &Globals, receipt: WriteReceiptJson) -> Result<Done, AccessError> {
    let exit = if receipt.verified { 0 } else { 1 };
    if globals.json {
        // `schema_version` is part of every `access` document (§6.6); the S2
        // receipt type predates the group, so the envelope field is added here
        // rather than by changing the shared shape.
        let mut document = serde_json::to_value(&receipt).unwrap_or_else(|_| json!({}));
        if let Some(object) = document.as_object_mut() {
            object.insert("schema_version".to_owned(), json!(1));
        }
        print_json(&document.to_string());
        return Ok(Done(exit));
    }
    let mut out = io::stdout().lock();
    let rows = [
        ("path", receipt.path.clone()),
        ("field", receipt.field.clone().unwrap_or_default()),
        ("version", receipt.version.as_hex()),
        ("ok", receipt.ok.to_string()),
        ("verified", receipt.verified.to_string()),
        ("field_count", receipt.field_count.to_string()),
        ("req_id", receipt.req_id.as_str().to_owned()),
    ];
    for (key, value) in rows {
        writeln!(out, "{key}\t{value}").map_err(write_error)?;
    }
    Ok(Done(exit))
}

/// Where a write's request id comes from.
///
/// A seam, so the failure branch of the *first* fallible step is testable
/// without an OS that refuses random bytes (review S9/S10 I6).
trait RequestIdSource: Send + Sync {
    /// A fresh 32-hex-character request id.
    ///
    /// # Errors
    /// A sentence when the OS refuses random bytes.
    fn request_id(&self) -> Result<RequestId, String>;
}

/// The OS random source.
struct OsRequestIds;

impl RequestIdSource for OsRequestIds {
    fn request_id(&self) -> Result<RequestId, String> {
        RequestId::generate().map_err(|error| error.to_string())
    }
}

/// The compare-and-set body of `set` / `set --clear`, run under the vault write
/// lock (design §6.7).
///
/// The outer `Result` is the store's (lock, I/O); the inner one is a refusal
/// that must reach the caller as the §6.6 envelope.
#[allow(
    clippy::disallowed_methods,
    reason = "verify the locked write using encrypted read-back, without output"
)]
fn apply_set_locked(
    store: &Store,
    identity: &symvault_crypto::Identity,
    path: &str,
    field_name: &str,
    value: Option<&Zeroizing<String>>,
    expect_version: VersionToken,
) -> Result<Result<WriteOutcome, AccessError>, StoreError> {
    // One read gives the token and the entry: the snapshot that is compared is
    // the snapshot that is edited. Hashing one read and editing another let a
    // writer between them move the token out from under the compare (review
    // S9/S10 I3); the vault write lock then keeps every other writer out until
    // the publication below.
    let (token, mut entry) = match store.entry_snapshot(path, identity) {
        Ok(snapshot) => snapshot,
        Err(StoreError::EntryNotFound(_)) => {
            return Ok(Err(AccessError::new(
                "entry_not_found",
                2,
                format!("entry not found: {path}"),
            )));
        }
        Err(error) => return Err(error),
    };
    if token != expect_version {
        return Ok(Err(AccessError::gate(GateError::EntryChanged)));
    }
    match value {
        Some(value) => {
            if field_name == "password" {
                entry.metadata.tags.retain(|tag| tag != "weak-password");
                if !value.is_empty()
                    && symvault_core::password::assess_password_strength(value).weak
                {
                    entry.metadata.tags.push("weak-password".to_owned());
                }
            }
            entry.data.insert(
                field_name.to_owned(),
                serde_json::Value::String(value.as_str().to_owned()),
            );
        }
        None => {
            // Existence first (ADR 0048 decision 11): an absent field is
            // `field_not_found` whether or not the type would have required it,
            // so a caller learns that the entry they named is not the entry they
            // think it is (review M1).
            if !entry.data.contains_key(field_name) {
                return Ok(Err(AccessError::new(
                    "field_not_found",
                    2,
                    format!("entry {path} has no field {field_name:?}"),
                )));
            }
            // Then the type's own primary field, which is not removable: an
            // entry of type `password` without a password is not a smaller
            // entry, it is a broken one (design §6.7 `required_field`, exit 9).
            // `custom` declares none (review M1).
            if primary_field(&entry) == Some(field_name) {
                return Ok(Err(AccessError::new(
                    "required_field",
                    9,
                    format!(
                        "field {field_name:?} is required by the entry's type {:?}",
                        entry.secret_metadata.secret_type
                    ),
                )));
            }
            entry.data.remove(field_name);
            if field_name == "password" {
                entry.metadata.tags.retain(|tag| tag != "weak-password");
            }
        }
    }
    store.write_entry_with_recipients_locked(
        path,
        &entry,
        identity,
        &GoTime::now().to_rfc3339_nano(),
        None,
    )?;

    // Verification re-reads under the same lock and compares the stored bytes
    // with the input (design §6.7). It never repairs: a mismatch is reported.
    let stored = store.get(path, identity)?;
    let verified = match value {
        Some(value) => matches!(
            stored.data.get(field_name).map(|field| field.expose_secret()),
            Some(serde_json::Value::String(stored)) if stored == value.as_str()
        ),
        None => !stored.data.contains_key(field_name),
    };
    let field_count = stored.data.len();
    let version = store
        .ciphertext(path, identity)?
        .map_or(expect_version, |bytes| {
            VersionToken::from_ciphertext(&bytes)
        });
    Ok(Ok(WriteOutcome {
        version,
        field_count,
        verified,
    }))
}

/// The compare-and-set body of `create`, run under the vault write lock
/// (design §6.7).
#[allow(
    clippy::disallowed_methods,
    reason = "verify the new entry using encrypted read-back, without output"
)]
fn apply_create_locked(
    store: &Store,
    identity: &symvault_crypto::Identity,
    path: &str,
    data: &BTreeMap<String, Zeroizing<String>>,
    secret_type: &str,
    tags: &[String],
    expires_at: Option<&str>,
) -> Result<Result<WriteOutcome, AccessError>, StoreError> {
    // The same candidate resolution the reads use, so a **legacy-layout** entry
    // (`<path>.age` at the vault root, before the `entries/` layout) also counts
    // as existing: `entry_exists` only looks at the configured fresh path, and
    // creating over a legacy-only path would shadow the old entry instead of
    // answering `entry_exists` (review S9/S10 I8).
    if store.ciphertext(path, identity)?.is_some() {
        return Ok(Err(AccessError::new(
            "entry_exists",
            9,
            format!("entry already exists: {path} (use 'access set' to change it)"),
        )));
    }
    let mut entry = Entry::default();
    for (field, value) in data {
        entry.data.insert(
            field.clone(),
            serde_json::Value::String(value.as_str().to_owned()),
        );
    }
    entry.metadata.tags = tags.to_vec();
    entry.secret_metadata = SecretMetadata {
        secret_type: secret_type.to_owned(),
        usage_hint: SecretType::from_name(secret_type)
            .map_or_else(String::new, |kind| kind.usage_hint().to_owned()),
        expires_at: expires_at.map(str::to_owned),
        ..SecretMetadata::default()
    };
    // The pending write record is what `symvault set` stamps on a new entry; an
    // existing entry rereads instead (write_commands::write_fields).
    let record = WriteRecord {
        action: "create".to_owned(),
        ..WriteRecord::default()
    };
    store.write_entry_with_recipients_locked(
        path,
        &entry,
        identity,
        &GoTime::now().to_rfc3339_nano(),
        Some(&record),
    )?;

    let stored = store.get(path, identity)?;
    let verified = data.iter().all(|(field, value)| {
        matches!(
            stored.data.get(field).map(|field| field.expose_secret()),
            Some(serde_json::Value::String(stored)) if stored == value.as_str()
        )
    });
    let field_count = stored.data.len();
    // A write that just happened has bytes; naming `entry_not_found` here would
    // blame the caller for an I/O inconsistency.
    let Some(bytes) = store.ciphertext(path, identity)? else {
        return Err(StoreError::EntryNotFound(path.to_owned()));
    };
    Ok(Ok(WriteOutcome {
        version: VersionToken::from_ciphertext(&bytes),
        field_count,
        verified,
    }))
}

/// The primary field the entry's stored type declares, if the type is one of the
/// ten this build knows (`add_commands::required_field`). `custom` declares none.
fn primary_field(entry: &Entry) -> Option<&'static str> {
    SecretType::from_name(&entry.secret_metadata.secret_type)
        .and_then(crate::add_commands::required_field)
}

/// Reads one value from stdin (design §6.7 "value on stdin").
fn read_stdin_value() -> Result<Zeroizing<String>, AccessError> {
    let bytes = read_stdin_bytes(MAX_SET_STDIN_BYTES)?;
    if bytes.is_empty() {
        return Err(AccessError::invalid(
            "empty stdin: a value is required, and an empty stdin is never a clear (use --clear)",
        ));
    }
    if bytes.contains(&0) {
        return Err(AccessError::invalid(
            "the value must not contain a NUL byte",
        ));
    }
    if bytes.len() > MAX_FIELD_BYTES {
        return Err(AccessError::invalid(format!(
            "the value exceeds the {MAX_FIELD_BYTES}-byte field limit"
        )));
    }
    String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| AccessError::invalid("the value on stdin is not UTF-8"))
}

/// A field value that wipes its own bytes when it is dropped.
///
/// `create` reads secret values and hands them to the store; every copy on the
/// input side is a `Zeroizing` buffer, so a refusal, a failed write or a
/// successful one all wipe the plaintext this process allocated (design §6.7
/// "wipes", review S9/S10 I7). The JSON parser intermediates are the parser's
/// own `String`s, moved into this type rather than copied, and the store's
/// encrypted write wipes its plaintext buffer.
#[derive(Debug, Eq, PartialEq)]
struct SecretField(Zeroizing<String>);

impl SecretField {
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl<'de> serde::Deserialize<'de> for SecretField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // `String::deserialize` allocates once; the `Zeroizing` wrapper takes
        // ownership of that same allocation, so there is no un-wiped copy.
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

/// The field document of `create`: a JSON object of field name → scalar string,
/// parsed straight into wiping values (no `serde_json::Value` tree, so no second
/// unwiped copy of each secret).
#[derive(Debug, Eq, PartialEq)]
struct SecretFields(BTreeMap<String, SecretField>);

impl<'de> serde::Deserialize<'de> for SecretFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{Error as _, MapAccess, Unexpected, Visitor};

        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = SecretFields;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object of field names to string values")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields = BTreeMap::new();
                while let Some(name) = map.next_key::<String>()? {
                    let value: SecretField = map.next_value().map_err(|_| {
                        // Named, value-free: the message must not echo the value.
                        A::Error::custom(format!(
                            "field {name:?} must be a string: 'access create' writes scalars"
                        ))
                    })?;
                    fields.insert(name, value);
                }
                Ok(SecretFields(fields))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let _ = seq.next_element::<serde::de::IgnoredAny>()?;
                Err(A::Error::invalid_type(
                    Unexpected::Seq,
                    &"a JSON object of field names to string values",
                ))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

/// Reads a JSON object of field names to string values from stdin (`create`).
///
/// The read is bounded by [`MAX_CREATE_STDIN_BYTES`] **before** parsing, and the
/// values are [`SecretField`]s, wiped on drop (review S9/S10 I7).
fn read_stdin_fields() -> Result<BTreeMap<String, Zeroizing<String>>, AccessError> {
    let bytes = read_stdin_bytes(MAX_CREATE_STDIN_BYTES)?;
    if bytes.is_empty() {
        return Err(AccessError::invalid(
            "empty stdin: a JSON object of field names to string values is required",
        ));
    }
    let SecretFields(fields): SecretFields = serde_json::from_slice(&bytes)
        .map_err(|error| AccessError::invalid(format!("stdin is not JSON: {error}")))?;
    if fields.is_empty() {
        return Err(AccessError::invalid("the JSON object names no field"));
    }
    let mut data = BTreeMap::new();
    for (field, value) in fields {
        if field.is_empty() || field.contains('\0') {
            return Err(AccessError::invalid(format!(
                "invalid field name {field:?}"
            )));
        }
        if value.as_str().contains('\0') {
            return Err(AccessError::invalid(format!(
                "field {field:?} must not contain a NUL byte"
            )));
        }
        if value.as_str().len() > MAX_FIELD_BYTES {
            return Err(AccessError::invalid(format!(
                "field {field:?} exceeds the {MAX_FIELD_BYTES}-byte field limit"
            )));
        }
        data.insert(field, value.0);
    }
    Ok(data)
}

/// All of stdin, minus one trailing line terminator, read through a ceiling.
///
/// The terminator is the caller's shell, not the value: `printf secret |`,
/// `echo secret |` and a here-document must all store the same bytes.
///
/// The reader takes at most `limit + 1` bytes and refuses `limit + 1` without
/// draining the stream, so an unbounded document cannot exhaust this process's
/// memory before the vault is opened (review S9/S10 I7). `set` passes the field
/// limit plus one terminator, `create` its whole-document ceiling.
fn read_stdin_bytes(limit: usize) -> Result<Zeroizing<Vec<u8>>, AccessError> {
    let mut bytes = Zeroizing::new(Vec::new());
    let ceiling = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    io::stdin()
        .lock()
        .take(ceiling)
        .read_to_end(&mut bytes)
        .map_err(|error| AccessError::new("read_failed", 1, format!("read stdin: {error}")))?;
    if bytes.len() > limit {
        return Err(AccessError::invalid(format!(
            "stdin exceeds the {limit}-byte input limit"
        )));
    }
    let len = bytes.len();
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(len - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(len - 1);
    }
    Ok(bytes)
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
        ACCESS_COMMANDS, AccessCommand, AccessError, ClearSelector, CopySeams, CopyTarget, Done,
        Globals, Invocation, TOTP_FIELD, USAGE, apply_set_locked, capabilities, clear_record,
        command_for, command_index, copied_scalar, copy_to_pasteboard, emit_write_receipt,
        migrate_approval_request, parse_access, status_hardening, validate_commands,
        write_migration_scalar,
    };
    use crate::access_clipboard::{
        ClearerSpawner, CopyClock, CopyIdSource, CopyLedger, CopyRecord, CopySleeper, FileLedger,
        LedgerStore, OsCopyIds, RecoveryTokenHash,
    };
    use crate::value_gate::ValueApproval as _;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use symvault_core::gate::{
        ApprovalAvailability, ApprovalDecision, ApprovalMethod, Capability, EffectiveGate,
        GateApprover, GateAudit, GateAuditRow, GateError, GateOperation, GatePlatform,
        MemoryApprovalState, PromptText, RefusalClass, SealCheck, ValueGate, VersionToken,
        WriteReceiptJson,
    };
    use symvault_core::platform::{PlatformError, PlatformErrorKind};
    use symvault_crypto::{SecretBytes, encrypt_identity_scrypt, generate_identity};
    use symvault_platform::ConcealedPasteboard;
    use symvault_platform::concealed_clipboard::{
        PasteboardClear, PasteboardWrite, PasteboardWriteFailure,
    };
    use symvault_store::{Entry, Store};
    use zeroize::Zeroizing;

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[cfg(unix)]
    #[test]
    fn recovery_token_non_utf8_argv_is_refused_without_fallthrough() {
        use std::os::unix::ffi::OsStringExt;

        for inline in [false, true] {
            let mut argv = args(&["symvault", "access", "clipboard-clear"]);
            let invalid = if inline {
                b"--recovery-token=\xff".to_vec()
            } else {
                argv.push("--recovery-token".into());
                vec![0xff]
            };
            argv.push(OsString::from_vec(invalid));
            let error = parse_access(&argv)
                .expect("recognized access argv")
                .expect_err("invalid token");
            assert_eq!((error.code, error.exit), ("invalid_value", 2));
        }
    }

    /// A valid argv for one registered verb; a table row without one is a test
    /// failure, because the table is what `access status` advertises.
    fn sample_argv(verb: &'static str) -> Vec<&'static str> {
        let token = "0123456789abcdef";
        match verb {
            "status" => vec!["symvault", "access", "status"],
            "fields" => vec!["symvault", "access", "fields", "entries/github.token"],
            "reveal" | "copy" | "set" => vec![
                "symvault",
                "access",
                verb,
                "entries/github.token",
                "--field",
                "password",
                "--expect-version",
                token,
            ],
            "clipboard-clear" => vec!["symvault", "access", "clipboard-clear"],
            "migrate" => vec![
                "symvault",
                "--vault=/main",
                "access",
                "migrate",
                "entries/github.token",
                "--field",
                "password",
                "--expect-version",
                token,
                "--to",
                "/agent",
                "--to-path",
                "entries/github.token",
            ],
            "create" => vec!["symvault", "access", "create", "entries/github.token"],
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

    #[test]
    fn status_hardening_comes_from_the_state_record() {
        let dir = tempfile::tempdir().expect("vault dir");
        let empty = status_hardening(dir.path());
        assert_eq!(empty.0, symvault_core::gate::HardeningStatus::Unavailable);
        assert_eq!(empty.1, "none");
        assert_eq!(empty.2.origin, "unknown");

        symvault_hk::write_state(
            dir.path(),
            &symvault_hk::StateRecord {
                vault_kind: symvault_hk::VaultKind::Agent,
                state: symvault_hk::MigrationState::Complete,
                origin: "fresh".to_owned(),
                presence_slots: 0,
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("agent state record");
        let (hardening, state, keychain) = status_hardening(dir.path());
        assert_eq!(hardening, symvault_core::gate::HardeningStatus::Ok);
        assert_eq!(state, "complete");
        assert_eq!(keychain.hardening, hardening);
        assert_eq!(keychain.origin, "fresh");
    }

    #[test]
    fn migrate_approval_manifest_names_the_target_vault_and_entry() {
        let to = Path::new("/vaults/agent-vault");
        let request = migrate_approval_request("github/login", "password", to, "team/token");
        let statements = request.test_statements();
        assert!(
            statements
                .iter()
                .any(|(label, bytes)| label == "migrate_target_vault"
                    && bytes == b"/vaults/agent-vault"),
            "{statements:?}"
        );
        assert!(
            statements
                .iter()
                .any(|(label, bytes)| label == "migrate_target_path" && bytes == b"team/token"),
            "{statements:?}"
        );
        let notes = request.test_notes();
        assert!(
            notes
                .iter()
                .any(|note| note.contains("/vaults/agent-vault") && note.contains("team/token")),
            "{notes:?}"
        );
    }

    #[test]
    fn migrate_parses_source_target_and_version() {
        let (globals, invocation) = parsed(&sample_argv("migrate"));
        assert_eq!(globals.vault.as_deref(), Some(Path::new("/main")));
        assert_eq!(
            invocation,
            Invocation::Migrate {
                path: "entries/github.token".to_owned(),
                field: "password".to_owned(),
                expect_version: VersionToken::parse("0123456789abcdef").expect("token"),
                to: PathBuf::from("/agent"),
                to_path: "entries/github.token".to_owned(),
            }
        );
        assert!(USAGE.contains("access migrate"));
    }

    #[test]
    fn migration_writes_one_field_byte_exactly_and_refuses_a_stale_target_token() {
        let source = tempfile::tempdir().expect("source dir");
        let target = tempfile::tempdir().expect("target dir");
        let identity = generate_identity();
        let text = "first\r\nZweite Zeile ✓   ";
        for dir in [source.path(), target.path()] {
            std::fs::write(dir.join("config.yaml"), "vault:\n  format_version: 2\n")
                .expect("minimal config");
            let encrypted =
                encrypt_identity_scrypt(&identity, &SecretBytes::new(b"unit-test-passphrase"), 10)
                    .expect("identity envelope");
            std::fs::write(dir.join("identity.age"), encrypted).expect("identity.age");
            std::fs::create_dir_all(dir.join("entries")).expect("entries dir");
        }
        let source_store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(source.path()),
            &identity,
        )
        .expect("source store");
        source_store
            .write_new_entry(
                "migration/source",
                &Entry {
                    data: std::collections::BTreeMap::from([(
                        "password".to_owned(),
                        serde_json::json!(text),
                    )])
                    .into(),
                    ..Entry::default()
                },
                &identity,
            )
            .expect("source entry");
        let (_, source_entry) = source_store
            .entry_snapshot("migration/source", &identity)
            .expect("snapshot");
        let scalar = copied_scalar(source.path(), &source_entry, "password").expect("scalar");

        let target_store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(target.path()),
            &identity,
        )
        .expect("target store");
        let outcome = target_store
            .with_write_lock(|store| {
                write_migration_scalar(
                    store,
                    &identity,
                    "migration/target",
                    "password",
                    &scalar,
                    None,
                )
            })
            .expect("write lock")
            .expect("create target");
        assert!(outcome.verified, "the write verifies by re-read");
        let stored = target_store
            .get("migration/target", &identity)
            .expect("read target");
        assert_eq!(
            stored.data["password"].expose_secret(),
            &serde_json::json!(text),
            "LF, CRLF, trailing whitespace and Unicode survive byte for byte"
        );
        let stale = outcome.version;

        let current = VersionToken::from_ciphertext(
            &target_store
                .ciphertext("migration/target", &identity)
                .expect("ciphertext")
                .expect("present"),
        );
        target_store
            .with_write_lock(|store| {
                apply_set_locked(
                    store,
                    &identity,
                    "migration/target",
                    "password",
                    Some(&Zeroizing::new("changed".to_owned())),
                    current,
                )
            })
            .expect("write lock")
            .expect("change target");
        let refused = target_store
            .with_write_lock(|store| {
                write_migration_scalar(
                    store,
                    &identity,
                    "migration/target",
                    "password",
                    &scalar,
                    Some(stale),
                )
            })
            .expect("write lock")
            .expect_err("a stale target token must refuse");
        assert_eq!(refused.code, "entry_changed");
        let after = target_store
            .get("migration/target", &identity)
            .expect("read target after refusal");
        assert_eq!(
            after.data["password"].expose_secret(),
            &serde_json::json!("changed"),
            "a refusal before the target write leaves the target unchanged"
        );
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
                ..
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
        // Check the stable JSON shape and each verb's exact capability mapping.
        let document = capabilities();
        assert_eq!(
            document.to_json(),
            r#"{"fields":true,"reveal":true,"copy":true,"totp":true,"set":true,"create":true}"#
        );
        for (verb, capability) in [
            ("fields", Capability::Fields),
            ("reveal", Capability::Reveal),
            ("copy", Capability::Copy),
            ("totp", Capability::Totp),
            ("set", Capability::Set),
            ("create", Capability::Create),
        ] {
            assert_eq!(command_for(verb).unwrap().capabilities, &[capability]);
            assert!(document.provides(capability), "{verb}");
        }
        for verb in ["status", "clipboard-clear"] {
            assert!(command_for(verb).unwrap().capabilities.is_empty(), "{verb}");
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
        // S9 and S10 extend the same block; the hidden-group property is a
        // property of the frozen artifacts, not of this text.
        assert!(USAGE.contains("access copy"));
        assert!(USAGE.contains("access set"));
        assert!(USAGE.contains("access create"));
        assert!(USAGE.contains("access clipboard-clear"));
    }

    // ---------------------------------------------------------------- S9 ----

    /// A pasteboard double: records every write, moves the change count the way
    /// the real one does, and shares an event log with the audit double so the
    /// order of the copy tail is asserted, not inferred.
    ///
    /// Its state sits behind an `Arc`, so a `CopySeams` can own a clone of the
    /// double and the test keeps another (design §6.4: automated tests use
    /// fakes; the real pasteboard stays with the `#[ignore]`d attended test).
    #[derive(Clone)]
    struct FakePasteboard(Arc<PasteboardState>);

    struct PasteboardState {
        count: AtomicI64,
        writes: Mutex<Vec<String>>,
        clears: AtomicUsize,
        events: Arc<Mutex<Vec<String>>>,
        unavailable: bool,
        /// Makes the guarded clear fail after a successful write: the one state
        /// in which a copy can be left on the pasteboard with no record.
        clear_unavailable: AtomicBool,
        /// The copy id the write stored, like `COPY_OWNER_TYPE` does.
        owner: Mutex<Option<String>>,
        /// `0` writes normally, `1` fails as "nothing was stored", `2` fails as
        /// "the value may still be on the pasteboard".
        write_failure: AtomicUsize,
        custom_type: AtomicBool,
    }

    impl FakePasteboard {
        fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
            Self(Arc::new(PasteboardState {
                count: AtomicI64::new(0),
                writes: Mutex::new(Vec::new()),
                clears: AtomicUsize::new(0),
                events,
                unavailable: false,
                clear_unavailable: AtomicBool::new(false),
                owner: Mutex::new(None),
                write_failure: AtomicUsize::new(0),
                custom_type: AtomicBool::new(false),
            }))
        }

        fn unavailable(events: Arc<Mutex<Vec<String>>>) -> Self {
            let pasteboard = Self::new(events);
            // Rebuild with `unavailable` set; the state is shared, so the seam
            // clone sees the same flag.
            Self(Arc::new(PasteboardState {
                count: AtomicI64::new(0),
                writes: Mutex::new(Vec::new()),
                clears: AtomicUsize::new(0),
                events: Arc::clone(&pasteboard.0.events),
                unavailable: true,
                clear_unavailable: AtomicBool::new(false),
                owner: Mutex::new(None),
                write_failure: AtomicUsize::new(0),
                custom_type: AtomicBool::new(false),
            }))
        }

        fn values(&self) -> Vec<String> {
            self.0.writes.lock().expect("writes").clone()
        }

        fn clears(&self) -> usize {
            self.0.clears.load(Ordering::SeqCst)
        }

        /// Simulates another application taking the pasteboard.
        fn foreign_copy(&self) {
            self.0.count.fetch_add(1, Ordering::SeqCst);
        }

        /// Makes every later guarded clear fail, as an unreachable pasteboard
        /// would after a successful write.
        fn refuse_clears(&self) {
            self.0.clear_unavailable.store(true, Ordering::SeqCst);
        }

        /// Makes the next write fail **after** the platform stored the value —
        /// the marker-refused, rollback-failed state (review fix-2 N1).
        fn fail_write_with_value_stored(&self) {
            self.0.write_failure.store(2, Ordering::SeqCst);
        }

        /// Makes the next write fail without storing anything.
        fn fail_write_without_value(&self) {
            self.0.write_failure.store(1, Ordering::SeqCst);
        }

        /// Lets guarded clears run again after [`Self::refuse_clears`].
        fn allow_clears(&self) {
            self.0.clear_unavailable.store(false, Ordering::SeqCst);
        }

        /// The copy id the pasteboard currently carries.
        fn owner(&self) -> Option<String> {
            self.0.owner.lock().expect("owner").clone()
        }
    }

    impl ConcealedPasteboard for FakePasteboard {
        fn write(
            &self,
            text: &str,
            copy_id: &str,
        ) -> Result<PasteboardWrite, PasteboardWriteFailure> {
            self.0
                .events
                .lock()
                .expect("events")
                .push("pasteboard.write".into());
            if self.0.unavailable {
                return Err(PasteboardWriteFailure::not_published(PlatformError {
                    kind: PlatformErrorKind::Unavailable,
                    message: "pasteboard backend unavailable".into(),
                }));
            }
            // Bare ids are shorthand only for fixtures with TEST_PROOF_KEY.
            let marker = if copy_id.contains(':') {
                copy_id.to_owned()
            } else {
                crate::access_clipboard::copy_marker(
                    &crate::access_clipboard::TEST_PROOF_KEY,
                    copy_id,
                    text,
                )
            };
            match self.0.write_failure.load(Ordering::SeqCst) {
                // A refusal that provably stored nothing.
                1 => {
                    return Err(PasteboardWriteFailure::not_published(PlatformError {
                        kind: PlatformErrorKind::Unavailable,
                        message: "the pasteboard refused the value".into(),
                    }));
                }
                // The value and its owner are on the pasteboard and the
                // platform cannot take them back: the review fix-2 N1 state.
                2 => {
                    self.0.writes.lock().expect("writes").push(text.to_owned());
                    *self.0.owner.lock().expect("owner") = Some(marker);
                    self.0.count.fetch_add(1, Ordering::SeqCst);
                    return Err(PasteboardWriteFailure::published(PlatformError {
                        kind: PlatformErrorKind::Unavailable,
                        message: "the pasteboard stopped responding after publication".into(),
                    }));
                }
                _ => {}
            }
            self.0.writes.lock().expect("writes").push(text.to_owned());
            *self.0.owner.lock().expect("owner") = Some(marker);
            Ok(PasteboardWrite {
                change_count: self.0.count.fetch_add(1, Ordering::SeqCst) + 1,
            })
        }

        fn clear_if_unchanged(
            &self,
            write: PasteboardWrite,
        ) -> Result<PasteboardClear, PlatformError> {
            if self.0.clear_unavailable.load(Ordering::SeqCst) {
                return Err(PlatformError {
                    kind: PlatformErrorKind::Unavailable,
                    message: "pasteboard backend unavailable".into(),
                });
            }
            let current = self.0.count.load(Ordering::SeqCst);
            if current != write.change_count {
                return Ok(PasteboardClear {
                    cleared: false,
                    change_count: current,
                });
            }
            self.0.clears.fetch_add(1, Ordering::SeqCst);
            *self.0.owner.lock().expect("owner") = None;
            Ok(PasteboardClear {
                cleared: true,
                change_count: self.0.count.fetch_add(1, Ordering::SeqCst) + 1,
            })
        }

        fn copy_payload(
            &self,
        ) -> Result<Option<symvault_platform::concealed_clipboard::CopyPayload>, PlatformError>
        {
            if self.0.unavailable {
                return Err(PlatformError {
                    kind: PlatformErrorKind::Unavailable,
                    message: "pasteboard backend unavailable".into(),
                });
            }
            if self.0.custom_type.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let Some(marker) = self.owner() else {
                return Ok(None);
            };
            Ok(self.0.writes.lock().expect("writes").last().map(|text| {
                symvault_platform::concealed_clipboard::CopyPayload {
                    marker,
                    text: zeroize::Zeroizing::new(text.clone()),
                }
            }))
        }

        fn change_count(&self) -> Result<i64, PlatformError> {
            Ok(self.0.count.load(Ordering::SeqCst))
        }
    }

    #[derive(Clone, Default)]
    struct FakeSpawner(Arc<Mutex<Vec<String>>>);

    impl ClearerSpawner for FakeSpawner {
        fn spawn(&self, _: &Path, copy_id: &str) -> Result<(), String> {
            self.0.lock().expect("spawned").push(copy_id.to_owned());
            Ok(())
        }
    }

    #[derive(Clone)]
    struct FakeClock(Arc<AtomicI64>);

    impl FakeClock {
        fn at(now: i64) -> Self {
            Self(Arc::new(AtomicI64::new(now)))
        }
    }

    impl CopyClock for FakeClock {
        fn now_unix(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Clone, Default)]
    struct FakeSleeper(Arc<Mutex<Vec<Duration>>>);

    impl CopySleeper for FakeSleeper {
        fn sleep(&self, duration: Duration) {
            self.0.lock().expect("slept").push(duration);
        }
    }

    struct RecordingAudit {
        events: Arc<Mutex<Vec<String>>>,
        fail: bool,
    }

    impl GateAudit for RecordingAudit {
        fn append(&self, row: GateAuditRow<'_>) -> Result<(), GateError> {
            if self.fail {
                return Err(GateError::AuditUnavailable);
            }
            self.events
                .lock()
                .expect("events")
                .push(format!("audit.{}", row.stage.as_str()));
            Ok(())
        }
    }

    struct GrantingApprover;
    impl GateApprover for GrantingApprover {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }
        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            ApprovalDecision::Granted(ApprovalMethod::TouchId)
        }
    }

    struct DenyingApprover;
    impl GateApprover for DenyingApprover {
        fn availability(&self) -> ApprovalAvailability {
            ApprovalAvailability::TouchId
        }
        fn approve(&self, _: &PromptText, _: Duration, _: bool) -> ApprovalDecision {
            ApprovalDecision::Refused(RefusalClass::Denied)
        }
    }

    fn gate(
        approver: Arc<dyn GateApprover>,
        events: Arc<Mutex<Vec<String>>>,
        fail: bool,
    ) -> ValueGate {
        ValueGate::new(
            EffectiveGate::resolve(
                Some(symvault_core::config::ValueApproval::Required),
                None,
                GatePlatform::MacOs,
                SealCheck::Verified,
            ),
            approver,
            Arc::new(RecordingAudit { events, fail }),
            Arc::new(MemoryApprovalState::new()),
        )
    }

    /// A throw-away vault with one entry, the fixture `value_gate`'s own tests
    /// use.
    fn entry_vault() -> (tempfile::TempDir, Store, symvault_crypto::Identity) {
        let dir = tempfile::tempdir().expect("temp vault");
        std::fs::create_dir_all(dir.path().join("entries")).expect("entries");
        let identity = symvault_crypto::generate_identity();
        let store = Store::open_lenient(
            symvault_store::data_safety::test_support_pre_marked(dir.path()),
            &identity,
        )
        .expect("open vault");
        let mut entry = Entry {
            path: "github/login".to_owned(),
            ..Entry::default()
        };
        entry.data.insert(
            "password".to_owned(),
            serde_json::Value::String("copy-canary".to_owned()),
        );
        store
            .write_entry("github/login", &entry, &identity)
            .expect("write entry");
        (dir, store, identity)
    }

    /// The copy tail's seams, over the doubles the test keeps.
    fn seams(
        pasteboard: &FakePasteboard,
        spawner: &FakeSpawner,
        clock: &FakeClock,
        sleeper: &FakeSleeper,
    ) -> CopySeams {
        seams_with(
            pasteboard,
            spawner,
            clock,
            sleeper,
            Arc::new(OsCopyIds),
            Arc::new(FileLedger),
        )
    }

    /// [`seams`] with an injected id source and ledger, for the two failure
    /// branches that must not leave a secret behind.
    fn seams_with(
        pasteboard: &FakePasteboard,
        spawner: &FakeSpawner,
        clock: &FakeClock,
        sleeper: &FakeSleeper,
        ids: Arc<dyn CopyIdSource>,
        ledger: Arc<dyn LedgerStore>,
    ) -> CopySeams {
        CopySeams {
            pasteboard: Arc::new(pasteboard.clone()),
            spawner: Arc::new(spawner.clone()),
            clock: Arc::new(clock.clone()),
            sleeper: Arc::new(sleeper.clone()),
            ids,
            ledger,
        }
    }

    /// An id source the OS never refuses: the tests that are not about RNG
    /// failure still get a well-formed, distinct id.
    struct FixedIds;

    impl CopyIdSource for FixedIds {
        fn new_id(&self) -> Result<String, String> {
            Ok("0011223344556677".to_owned())
        }
    }

    /// An id source that fails, as a broken OS random source would.
    struct BrokenIds;

    impl CopyIdSource for BrokenIds {
        fn new_id(&self) -> Result<String, String> {
            Err("generate a copy id: the OS refused random bytes".to_owned())
        }
    }

    /// A ledger whose save fails at the chosen call numbers (1-based).
    #[derive(Default)]
    struct FlakyLedger {
        inner: FileLedger,
        fail_on: Vec<usize>,
        saves: AtomicUsize,
    }

    impl FlakyLedger {
        fn failing_on(calls: &[usize]) -> Self {
            Self {
                inner: FileLedger,
                fail_on: calls.to_vec(),
                saves: AtomicUsize::new(0),
            }
        }

        fn saves(&self) -> usize {
            self.saves.load(Ordering::SeqCst)
        }
    }

    impl LedgerStore for FlakyLedger {
        fn load(&self, vault: &Path) -> CopyLedger {
            self.inner.load(vault)
        }

        fn load_for_recovery(&self, vault: &Path) -> Result<CopyLedger, String> {
            self.inner.load_for_recovery(vault)
        }

        fn save(&self, vault: &Path, ledger: &CopyLedger) -> Result<(), String> {
            let call = self.saves.fetch_add(1, Ordering::SeqCst) + 1;
            if self.fail_on.contains(&call) {
                return Err("injected ledger failure".to_owned());
            }
            self.inner.save(vault, ledger)
        }
    }

    const RECOVERY_TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn recovery_target(
        call: &symvault_core::gate::ApprovedCall,
        token: &str,
    ) -> CopyTarget<'static> {
        CopyTarget {
            path: "github/login",
            field: "password",
            version: call.version_of("github/login").expect("version"),
            ttl: Duration::from_secs(30),
            recovery_token: Some(RecoveryTokenHash::parse(token).expect("test token")),
        }
    }

    #[test]
    fn recovery_token_clears_a_published_pending_write_and_retries_guard_io() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let seams = seams_with(
            &pasteboard,
            &spawner,
            &clock,
            &sleeper,
            Arc::new(FixedIds),
            Arc::new(FlakyLedger::failing_on(&[2])),
        );
        let target = recovery_target(&call, RECOVERY_TOKEN);
        let hash = target.recovery_token.expect("hash");
        let selector = ClearSelector::Recovery(hash);
        let text = zeroize::Zeroizing::new("copy-canary".to_owned());

        // Publish, then fail the confirming save and rollback. This leaves the
        // exact durable state of a process interrupted in the publication window.
        pasteboard.refuse_clears();
        let refused = copy_to_pasteboard(&approval, &call, &seams, vault, target, &text)
            .expect_err("no receipt or clearer after the failure");
        assert_eq!(refused.code, "clipboard_clear_failed");
        assert!(spawner.0.lock().expect("spawned").is_empty());
        let ledger_path = vault.join(crate::access_clipboard::LEDGER_FILE);
        let persisted = std::fs::read_to_string(&ledger_path).expect("pending ledger");
        assert!(!persisted.contains(RECOVERY_TOKEN));
        assert!(!persisted.contains(&*text));
        let ledger = FileLedger.load(vault);
        let pending = ledger
            .find_recovery(hash)
            .expect("token was stored before publication");
        assert_eq!((pending.change_count, pending.cleared), (None, None));

        let blocked = clear_record(vault, selector, false, &seams).expect_err("guard I/O");
        assert_eq!((blocked.code, blocked.exit), ("pasteboard_unavailable", 1));
        assert_eq!(
            std::fs::read_to_string(ledger_path).expect("ledger"),
            persisted
        );

        pasteboard.allow_clears();
        let cleared = clear_record(vault, selector, false, &seams).expect("pending recovery");
        assert!(cleared.cleared);
        assert_eq!(cleared.copy_id, pending.copy_id);
        assert_eq!(pasteboard.clears(), 1);
        assert_eq!(pasteboard.owner(), None);
    }

    #[test]
    fn recovery_token_never_settles_a_newer_same_vault_copy_or_foreign_text() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(events);
        let seams = seams(
            &pasteboard,
            &FakeSpawner::default(),
            &FakeClock::at(1_000),
            &FakeSleeper::default(),
        );
        // Even the same text on a subsequent legitimate copy has a different proof.
        let text = zeroize::Zeroizing::new("copy-canary".to_owned());
        let first = recovery_target(&call, RECOVERY_TOKEN);
        let second = recovery_target(&call, "fedcba9876543210fedcba9876543210");
        let older =
            copy_to_pasteboard(&approval, &call, &seams, vault, first, &text).expect("older copy");
        let newer =
            copy_to_pasteboard(&approval, &call, &seams, vault, second, &text).expect("newer copy");
        let owner = pasteboard.owner();
        let mut before = FileLedger.load(vault);
        // A crash may leave no recorded count for the older attempt. The
        // selector must still prove that the newer item's marker is not ours.
        before.records[0].change_count = None;
        FileLedger.save(vault, &before).expect("pending older copy");
        let outcome = clear_record(
            vault,
            ClearSelector::Recovery(first.recovery_token.unwrap()),
            false,
            &seams,
        )
        .expect("older copy matched by token");
        assert_eq!((outcome.copy_id, outcome.cleared), (older.copy_id, false));
        assert_eq!(pasteboard.owner(), owner);
        assert_eq!(
            before.find(&newer.copy_id),
            FileLedger.load(vault).find(&newer.copy_id)
        );

        // Model a plain text item (no concealment or proof markers).
        pasteboard.foreign_copy();
        *pasteboard.0.owner.lock().expect("owner") = None;
        pasteboard
            .0
            .writes
            .lock()
            .expect("text")
            .push("foreign".to_owned());
        let outcome = clear_record(
            vault,
            ClearSelector::Recovery(second.recovery_token.unwrap()),
            false,
            &seams,
        )
        .expect("newer copy matched by token");
        assert_eq!((outcome.copy_id, outcome.cleared), (newer.copy_id, false));
        assert_eq!(pasteboard.clears(), 0);
        assert_eq!(
            pasteboard.values().last().map(String::as_str),
            Some("foreign")
        );
    }

    #[test]
    fn recovery_token_handles_both_detached_clearer_outcomes_and_refuses_reuse() {
        struct FailingSpawner;
        impl ClearerSpawner for FailingSpawner {
            fn spawn(&self, _: &Path, _: &str) -> Result<(), String> {
                Err("injected spawn failure".to_owned())
            }
        }

        for starts in [false, true] {
            let (dir, store, identity) = entry_vault();
            let vault = dir.path();
            let events = Arc::new(Mutex::new(Vec::new()));
            let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
            let pasteboard = FakePasteboard::new(events);
            let sleeper = FakeSleeper::default();
            let mut seams = seams(
                &pasteboard,
                &FakeSpawner::default(),
                &FakeClock::at(1_000),
                &sleeper,
            );
            if !starts {
                seams.spawner = Arc::new(FailingSpawner);
            }
            let target = recovery_target(&call, RECOVERY_TOKEN);
            let selector = ClearSelector::Recovery(target.recovery_token.unwrap());
            let text = zeroize::Zeroizing::new("copy-canary".to_owned());
            let receipt =
                copy_to_pasteboard(&approval, &call, &seams, vault, target, &text).expect("copy");
            assert_eq!(receipt.clearer, starts);
            let before = FileLedger.load(vault);
            let reused = copy_to_pasteboard(&approval, &call, &seams, vault, target, &text)
                .expect_err("registered token");
            assert_eq!((reused.code, reused.exit), ("recovery_token_reused", 9));
            assert!(!reused.message.contains(RECOVERY_TOKEN));
            assert_eq!(FileLedger.load(vault), before);
            assert_eq!(pasteboard.values().len(), 1);
            if starts {
                let detached =
                    clear_record(vault, ClearSelector::Id(&receipt.copy_id), true, &seams)
                        .expect("detached clear");
                assert!(detached.cleared);
                assert_eq!(
                    *sleeper.0.lock().expect("TTL sleep"),
                    [Duration::from_secs(30)]
                );
            }
            // Treat the receipt as lost on the client side; only its token is used.
            let recovered =
                clear_record(vault, selector, false, &seams).expect("recovery without receipt");
            assert_eq!(
                (recovered.copy_id, recovered.cleared),
                (receipt.copy_id, true)
            );
            assert_eq!(pasteboard.clears(), 1);
            let reused = copy_to_pasteboard(&approval, &call, &seams, vault, target, &text)
                .expect_err("settled token");
            assert_eq!(reused.code, "recovery_token_reused");
            assert_eq!(pasteboard.values().len(), 1);
        }
    }

    #[test]
    fn a_copy_appends_the_release_row_before_the_single_pasteboard_write() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let approval = crate::value_gate::VaultApproval::with_gate(
            vault,
            &store,
            &identity,
            gate(Arc::new(GrantingApprover), Arc::clone(&events), false),
        );
        let request =
            crate::value_gate::ApprovalRequest::single(GateOperation::Copy, "github/login")
                .path("github/login")
                .field("password");
        let call = approval.authorize(&request).expect("approved");

        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        let text = zeroize::Zeroizing::new("copy-canary".to_owned());
        let receipt = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &text,
        )
        .expect("copied");

        // Exactly one write, of exactly the released value, and it is the last
        // thing that happens: the `released` row is appended first (design §6.5),
        // the pasteboard write follows it.
        assert_eq!(pasteboard.values(), ["copy-canary"]);
        let order = events.lock().expect("events").clone();
        assert_eq!(
            order[order.len() - 2..],
            ["audit.released", "pasteboard.write"],
            "{order:?}"
        );
        assert_eq!(
            order
                .iter()
                .filter(|event| *event == "pasteboard.write")
                .count(),
            1
        );
        assert_eq!(receipt.ttl, Duration::from_secs(30));
        assert_eq!(receipt.expires_at, 1_700_000_030);
        assert_eq!(receipt.field, "password");
        assert!(receipt.clearer, "the clearer was started");
        assert_eq!(
            spawner.0.lock().expect("spawned").as_slice(),
            [receipt.copy_id.as_str()]
        );
        // The ledger names the write and holds no value.
        let ledger = FileLedger.load(vault);
        assert_eq!(ledger.records.len(), 1);
        assert_eq!(ledger.records[0].copy_id, receipt.copy_id);
        assert_eq!(ledger.records[0].change_count, Some(1));
        assert_eq!(ledger.records[0].cleared, None);
        let raw = std::fs::read_to_string(vault.join(crate::access_clipboard::LEDGER_FILE))
            .expect("ledger file");
        assert!(!raw.contains("copy-canary"), "{raw}");
    }

    #[test]
    fn an_audit_failure_leaves_the_pasteboard_and_the_ledger_untouched() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        // The approval itself succeeds; the `released` row cannot be appended.
        let approval = crate::value_gate::VaultApproval::with_gate(
            vault,
            &store,
            &identity,
            gate(Arc::new(GrantingApprover), Arc::clone(&events), false),
        );
        let request =
            crate::value_gate::ApprovalRequest::single(GateOperation::Copy, "github/login")
                .path("github/login")
                .field("password");
        let call = approval.authorize(&request).expect("approved");
        let failing = crate::value_gate::VaultApproval::with_gate(
            vault,
            &store,
            &identity,
            gate(Arc::new(GrantingApprover), Arc::clone(&events), true),
        );

        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);
        let text = zeroize::Zeroizing::new("copy-canary".to_owned());

        let error = copy_to_pasteboard(
            &failing,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &text,
        )
        .expect_err("the release row cannot be appended");

        assert_eq!(error.code, "audit_unavailable");
        assert_eq!(error.exit, 1);
        assert!(
            pasteboard.values().is_empty(),
            "no byte reached the pasteboard"
        );
        assert!(
            spawner.0.lock().expect("spawned").is_empty(),
            "no clearer was started"
        );
        assert!(
            !vault.join(crate::access_clipboard::LEDGER_FILE).exists(),
            "no record of a copy that did not happen"
        );
        let _ = approval;
    }

    #[test]
    fn a_denied_approval_never_touches_the_pasteboard() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let approval = crate::value_gate::VaultApproval::with_gate(
            vault,
            &store,
            &identity,
            gate(Arc::new(DenyingApprover), Arc::clone(&events), false),
        );
        let request =
            crate::value_gate::ApprovalRequest::single(GateOperation::Copy, "github/login")
                .path("github/login")
                .field("password");
        let error = approval.authorize(&request).expect_err("denied");
        assert_eq!(error, GateError::ApprovalDenied);
        assert_eq!(error.exit_status(), 5);

        // The refusal happens before the copy tail exists, so there is nothing
        // to write and nothing to record.
        let pasteboard = FakePasteboard::new(events);
        assert!(pasteboard.values().is_empty());
        assert!(FileLedger.load(vault).records.is_empty());
    }

    #[test]
    fn an_unreachable_pasteboard_is_a_refusal_and_leaves_no_record() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let approval = crate::value_gate::VaultApproval::with_gate(
            vault,
            &store,
            &identity,
            gate(Arc::new(GrantingApprover), Arc::clone(&events), false),
        );
        let request =
            crate::value_gate::ApprovalRequest::single(GateOperation::Copy, "github/login")
                .path("github/login")
                .field("password");
        let call = approval.authorize(&request).expect("approved");

        let pasteboard = FakePasteboard::unavailable(Arc::clone(&events));
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("no pasteboard");
        assert_eq!(error.code, "pasteboard_unavailable");
        assert_eq!(error.exit, 1);
        assert!(FileLedger.load(vault).records.is_empty());
        assert!(spawner.0.lock().expect("spawned").is_empty());
    }

    #[test]
    fn a_recorded_copy_is_cleared_once_and_a_newer_clipboard_is_left_alone() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        // Our own write at change count 1, recorded as expired already.
        let write = pasteboard.write("ours", "0011223344556677").expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            Some(write.change_count),
            999,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        let outcome =
            clear_record(vault, ClearSelector::Latest, false, &borrowed).expect("cleared");
        assert!(outcome.cleared);
        assert_eq!(outcome.copy_id, "0011223344556677");
        assert_eq!(pasteboard.clears(), 1);

        // A second query reports the recorded result instead of clearing again
        // (our own clear moved the count, so a second attempt would say false).
        let again = clear_record(
            vault,
            ClearSelector::Id("0011223344556677"),
            false,
            &borrowed,
        )
        .expect("again");
        assert!(again.cleared);
        assert_eq!(pasteboard.clears(), 1);

        // A foreign write after our copy is never destroyed.
        let mut ledger = CopyLedger::default();
        let write = pasteboard
            .write("ours-again", "0011223344556688")
            .expect("write");
        ledger.insert(CopyRecord::new(
            "0011223344556688".to_owned(),
            Some(write.change_count),
            999,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");
        pasteboard.foreign_copy();
        let outcome = clear_record(
            vault,
            ClearSelector::Id("0011223344556688"),
            false,
            &borrowed,
        )
        .expect("guarded clear");
        assert!(!outcome.cleared);
        assert_eq!(pasteboard.clears(), 1, "nothing was destroyed");
    }

    #[test]
    fn an_unknown_copy_id_is_a_not_found_refusal() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        let error = clear_record(vault, ClearSelector::Latest, false, &borrowed)
            .expect_err("no copy at all");
        assert_eq!(error.code, "copy_not_found");
        assert_eq!(error.exit, 2);
        let error = clear_record(
            vault,
            ClearSelector::Id("0011223344556677"),
            false,
            &borrowed,
        )
        .expect_err("unknown id");
        assert_eq!(error.code, "copy_not_found");
        assert_eq!(pasteboard.clears(), 0);
    }

    #[test]
    fn the_clearer_waits_for_the_recorded_deadline_only() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        let write = pasteboard.write("ours", "0011223344556677").expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            Some(write.change_count),
            1_030,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        let outcome = clear_record(vault, ClearSelector::Latest, true, &borrowed).expect("cleared");
        assert!(outcome.cleared);
        assert_eq!(
            sleeper.0.lock().expect("slept").clone(),
            [Duration::from_secs(30)],
            "the clearer waits exactly the remaining ttl"
        );

        // An expired record is cleared without any wait.
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556688".to_owned(),
            Some(
                pasteboard
                    .write("second", "0011223344556688")
                    .expect("write")
                    .change_count,
            ),
            900,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");
        let _ = clear_record(
            vault,
            ClearSelector::Id("0011223344556688"),
            true,
            &borrowed,
        )
        .expect("cleared");
        assert_eq!(
            sleeper.0.lock().expect("slept").len(),
            1,
            "an expired deadline is not slept on"
        );
    }

    #[test]
    fn the_next_copy_rechecks_an_expired_record_before_it_writes() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(5_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        // A killed clearer leaves an expired, uncleared record behind.
        let write = pasteboard
            .write("abandoned", "0011223344556677")
            .expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            Some(write.change_count),
            1_000,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        let cleared = super::sweep_expired(&mut ledger, &*borrowed.pasteboard, 5_000);
        assert_eq!(cleared, 1);
        assert_eq!(pasteboard.clears(), 1, "the abandoned value was taken back");
        assert_eq!(ledger.records[0].cleared, Some(true));
    }

    /// The approval and the call one copy test needs, over a grant.
    fn approved_copy<'a>(
        vault: &Path,
        store: &'a Store,
        identity: &'a symvault_crypto::Identity,
        events: Arc<Mutex<Vec<String>>>,
    ) -> (
        crate::value_gate::VaultApproval<'a>,
        symvault_core::gate::ApprovedCall,
    ) {
        let approval = crate::value_gate::VaultApproval::with_gate(
            vault,
            store,
            identity,
            gate(Arc::new(GrantingApprover), events, false),
        );
        let request =
            crate::value_gate::ApprovalRequest::single(GateOperation::Copy, "github/login")
                .path("github/login")
                .field("password");
        let call = approval.authorize(&request).expect("approved");
        (approval, call)
    }

    /// Review S9/S10 I1: the id used to be generated **after** the pasteboard
    /// write, so an OS random failure answered "no copy" while the secret sat on
    /// the clipboard with no record addressing it. Now the id is the first step.
    #[test]
    fn an_id_generation_failure_never_reaches_the_pasteboard_or_the_ledger() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams_with(
            &pasteboard,
            &spawner,
            &clock,
            &sleeper,
            Arc::new(BrokenIds),
            Arc::new(FileLedger),
        );

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("no id, no copy");

        assert_eq!(error.code, "random_unavailable");
        assert_eq!(error.exit, 1);
        assert!(
            pasteboard.values().is_empty(),
            "no byte reached the pasteboard"
        );
        assert!(pasteboard.clears() == 0, "nothing was cleared");
        assert!(
            spawner.0.lock().expect("spawned").is_empty(),
            "no clearer was started"
        );
        assert!(
            !vault.join(crate::access_clipboard::LEDGER_FILE).exists(),
            "no record of a copy that never happened"
        );
    }

    /// Review S9/S10 I1: the record is saved **before** the pasteboard write, so
    /// a ledger that cannot be written refuses with an untouched clipboard.
    #[test]
    fn a_ledger_that_cannot_be_saved_refuses_before_the_pasteboard_write() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let ledger = Arc::new(FlakyLedger::failing_on(&[1]));
        let borrowed = seams_with(
            &pasteboard,
            &spawner,
            &clock,
            &sleeper,
            Arc::new(FixedIds),
            ledger.clone(),
        );

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("an unaddressable copy is refused");

        assert_eq!(error.code, "write_failed");
        assert_eq!(ledger.saves(), 1, "the pre-write save is the only one");
        assert!(
            pasteboard.values().is_empty(),
            "the refusal happened before the write"
        );
        assert!(spawner.0.lock().expect("spawned").is_empty());
    }

    /// Review S9/S10 I1: when the record cannot carry the change count, the
    /// value is taken back with the count this process knows, and the refusal
    /// says so. Nothing is stranded.
    #[test]
    fn a_ledger_that_cannot_record_the_count_takes_the_value_back() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        // Save 1 (pending) succeeds, save 2 (the count) fails, save 3 (the
        // cleanup after the rollback) succeeds.
        let ledger = Arc::new(FlakyLedger::failing_on(&[2]));
        let borrowed = seams_with(
            &pasteboard,
            &spawner,
            &clock,
            &sleeper,
            Arc::new(FixedIds),
            ledger.clone(),
        );

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("the record could not carry the count");

        assert_eq!(error.code, "write_failed");
        assert!(
            error.message.contains("cleared again"),
            "the refusal is honest about the rollback: {}",
            error.message
        );
        assert_eq!(pasteboard.clears(), 1, "the guarded rollback ran");
        assert!(
            FileLedger.load(vault).records.is_empty(),
            "the rolled-back record was removed"
        );
        assert!(spawner.0.lock().expect("spawned").is_empty());
    }

    /// Review S9/S10 I1: the rollback can fail too. Then the value may still be
    /// on the pasteboard, so the refusal is `clipboard_clear_failed` — never a
    /// success and never a plain "the copy failed".
    #[test]
    fn a_ledger_that_cannot_record_the_count_and_a_clear_that_fails_is_reported() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        // The write succeeds and the clear afterwards cannot reach the
        // pasteboard: the one state in which a secret is orphaned.
        pasteboard.refuse_clears();
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let ledger = Arc::new(FlakyLedger::failing_on(&[2, 3]));
        let borrowed = seams_with(
            &pasteboard,
            &spawner,
            &clock,
            &sleeper,
            Arc::new(FixedIds),
            ledger.clone(),
        );

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("an unaddressable secret is not a success");

        assert_eq!(error.code, "clipboard_clear_failed");
        assert_eq!(error.exit, 1);
        assert!(
            error.message.contains("clear the clipboard by hand"),
            "{}",
            error.message
        );
        let records = FileLedger.load(vault).records;
        assert_eq!(records.len(), 1, "the pending record is the recovery aid");
        assert_eq!(records[0].change_count, None);
        assert!(spawner.0.lock().expect("spawned").is_empty());
    }

    /// Review fix-2 N1: a pasteboard write that may have published the value is
    /// not "the copy did not happen". The record survives, the command answers
    /// `clipboard_clear_failed`, and the record still lets a clearer take the
    /// value back by its ownership id.
    #[test]
    fn a_write_that_may_have_published_keeps_the_record_and_names_the_repair() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        // The marker was refused, the rollback could not clear the value, and a
        // clear now cannot be attempted at all.
        pasteboard.fail_write_with_value_stored();
        pasteboard.refuse_clears();
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("a value that may be on the pasteboard is not a plain refusal");

        assert_eq!(error.code, "clipboard_clear_failed");
        assert!(
            error.message.contains("clipboard-clear --copy-id"),
            "the refusal names the repair: {}",
            error.message
        );
        let records = FileLedger.load(vault).records;
        assert_eq!(records.len(), 1, "the record was kept, not deleted");
        assert_eq!(records[0].change_count, None);
        assert_eq!(records[0].cleared, None);
        assert_eq!(
            pasteboard
                .owner()
                .as_deref()
                .and_then(|marker| marker.split_once(':').map(|(id, _)| id)),
            Some(records[0].copy_id.as_str()),
            "the pasteboard still carries the id that owns the value"
        );
        assert!(
            spawner.0.lock().expect("spawned").is_empty(),
            "the clearer is not started from a command that reports a failure"
        );

        // The kept record is actionable: once the pasteboard can be reached
        // again, the ownership id clears it.
        pasteboard.allow_clears();
        let outcome =
            clear_record(vault, ClearSelector::Latest, false, &borrowed).expect("ownership clear");
        assert!(outcome.cleared);
        assert_eq!(pasteboard.clears(), 1);
        assert_eq!(FileLedger.load(vault).records.len(), 1);
    }

    /// Review fix-2 N1: a write the platform proves stored nothing still leaves
    /// no record, exactly as before.
    #[test]
    fn a_write_that_stored_nothing_leaves_no_record() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let pasteboard = FakePasteboard::new(Arc::clone(&events));
        pasteboard.fail_write_without_value();
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        let error = copy_to_pasteboard(
            &approval,
            &call,
            &borrowed,
            vault,
            CopyTarget {
                path: "github/login",
                field: "password",
                version: call.version_of("github/login").expect("token"),
                ttl: Duration::from_secs(30),
                recovery_token: None,
            },
            &zeroize::Zeroizing::new("copy-canary".to_owned()),
        )
        .expect_err("nothing was stored");

        assert_eq!(error.code, "pasteboard_unavailable");
        assert!(FileLedger.load(vault).records.is_empty());
        assert_eq!(pasteboard.clears(), 0);
    }

    /// Review fix-2 N2: a copy killed between the pasteboard write and the
    /// confirming save leaves a record with no change count. The pasteboard
    /// carries the copy id, so the clearer clears exactly that value — the crash
    /// window is no longer unactionable.
    #[test]
    fn a_crashed_copy_record_without_a_change_count_is_cleared_by_its_owner_id() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        // The publication happened and the process died before the count was
        // saved: the ledger has the pending record, the pasteboard the value.
        pasteboard
            .write("published", "0011223344556677")
            .expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            None,
            900,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        let outcome =
            clear_record(vault, ClearSelector::Latest, false, &borrowed).expect("ownership clear");
        assert!(outcome.cleared, "the value was recovered and cleared");
        assert_eq!(pasteboard.clears(), 1);

        // The next copy's sweep does the same for an expired record whose id is
        // on the pasteboard, and settles a record whose value is gone.
        pasteboard
            .write("published-again", "0000000000000005")
            .expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0000000000000005".to_owned(),
            None,
            900,
            "github/login",
            "password",
        ));
        assert_eq!(
            super::sweep_expired(&mut ledger, &pasteboard, 950),
            1,
            "the expired value was taken back by its ownership id"
        );
        assert_eq!(ledger.records[0].cleared, Some(true));
        assert_eq!(pasteboard.owner(), None);

        // A record still inside its deadline is not swept.
        pasteboard
            .write("fresh", "0000000000000006")
            .expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0000000000000006".to_owned(),
            None,
            2_000,
            "github/login",
            "password",
        ));
        assert_eq!(super::sweep_expired(&mut ledger, &pasteboard, 1_000), 0);
        assert_eq!(ledger.records[0].cleared, None);
        assert!(pasteboard.owner().is_some());
    }

    /// Review fix-2 N2: an unknown-count record never clears a pasteboard that
    /// carries a different copy.
    #[test]
    fn a_crashed_copy_record_never_clears_a_foreign_pasteboard() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let borrowed = seams(&pasteboard, &spawner, &clock, &sleeper);

        pasteboard
            .write("theirs", "ffeeddccbbaa9988")
            .expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            None,
            900,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        let outcome =
            clear_record(vault, ClearSelector::Latest, false, &borrowed).expect("ownership clear");
        assert!(!outcome.cleared, "another copy owns the pasteboard");
        assert_eq!(pasteboard.clears(), 0, "nothing was destroyed");
        let records = FileLedger.load(vault).records;
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].cleared,
            Some(false),
            "the record is settled: the value it named is gone"
        );
    }

    #[test]
    fn unknown_count_does_not_clear_replaced_text_or_added_types() {
        for replace_text in [true, false] {
            let dir = tempfile::tempdir().expect("isolated vault");
            let vault = dir.path();
            let pasteboard = FakePasteboard::new(Arc::default());
            let borrowed = seams(
                &pasteboard,
                &FakeSpawner::default(),
                &FakeClock::at(1_000),
                &FakeSleeper::default(),
            );
            let mut ledger = CopyLedger::default();
            let id = "0011223344556677";
            pasteboard.write("our value", id).expect("write");
            let original_marker = pasteboard.owner().expect("saved marker");
            ledger.insert(CopyRecord::new(
                id.to_owned(),
                None,
                900,
                "test",
                "password",
            ));
            FileLedger.save(vault, &ledger).expect("save");
            if replace_text {
                *pasteboard
                    .0
                    .writes
                    .lock()
                    .expect("writes")
                    .last_mut()
                    .expect("text") = "new text".to_owned();
            } else {
                pasteboard.0.custom_type.store(true, Ordering::SeqCst);
            }
            assert_eq!(
                pasteboard.owner().as_deref(),
                Some(original_marker.as_str())
            );
            let outcome = clear_record(vault, ClearSelector::Latest, false, &borrowed)
                .expect("clear response");
            assert!(
                !outcome.cleared,
                "must refuse (replaced text: {replace_text})"
            );
            assert_eq!(pasteboard.clears(), 0);
            assert_eq!(
                pasteboard.owner().as_deref(),
                Some(original_marker.as_str())
            );
            assert_eq!(
                pasteboard
                    .0
                    .writes
                    .lock()
                    .expect("writes")
                    .last()
                    .map(String::as_str),
                Some(if replace_text {
                    "new text"
                } else {
                    "our value"
                })
            );
            assert_eq!(
                pasteboard.0.custom_type.load(Ordering::SeqCst),
                !replace_text
            );
        }
    }

    /// A pasteboard whose next call blocks until the test releases it, so two
    /// ledger actors can be interleaved deterministically. The gate fires once.
    #[derive(Clone)]
    struct GatedPasteboard {
        inner: FakePasteboard,
        entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
        release: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    }

    impl GatedPasteboard {
        fn new(
            inner: FakePasteboard,
        ) -> (
            Self,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            (
                Self {
                    inner,
                    entered: Arc::new(Mutex::new(Some(entered_tx))),
                    release: Arc::new(Mutex::new(Some(release_rx))),
                },
                entered_rx,
                release_tx,
            )
        }

        fn wait_at_gate(&self) {
            let sender = self.entered.lock().expect("entered").take();
            if let Some(sender) = sender {
                let _ = sender.send(());
                let receiver = self.release.lock().expect("release").take();
                if let Some(receiver) = receiver {
                    let _ = receiver.recv_timeout(Duration::from_secs(10));
                }
            }
        }
    }

    impl ConcealedPasteboard for GatedPasteboard {
        fn write(
            &self,
            text: &str,
            copy_id: &str,
        ) -> Result<PasteboardWrite, PasteboardWriteFailure> {
            self.wait_at_gate();
            self.inner.write(text, copy_id)
        }

        fn clear_if_unchanged(
            &self,
            write: PasteboardWrite,
        ) -> Result<PasteboardClear, PlatformError> {
            self.wait_at_gate();
            self.inner.clear_if_unchanged(write)
        }

        fn copy_payload(
            &self,
        ) -> Result<Option<symvault_platform::concealed_clipboard::CopyPayload>, PlatformError>
        {
            self.inner.copy_payload()
        }

        fn change_count(&self) -> Result<i64, PlatformError> {
            self.inner.change_count()
        }
    }

    /// Review S9/S10 I2: the interleaving that used to delete a newer copy's
    /// record. A clearer holds the ledger transaction open; a copy that starts
    /// meanwhile must wait for it, load the ledger the clearer wrote, and only
    /// then add its own record — so both survive.
    #[test]
    fn a_clearer_never_deletes_a_record_a_newer_copy_added() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let (approval, call) = approved_copy(vault, &store, &identity, Arc::clone(&events));
        let inner = FakePasteboard::new(Arc::clone(&events));
        let write = inner
            .write("older-copy", "0000000000000001")
            .expect("write");
        let (pasteboard, entered, release) = GatedPasteboard::new(inner.clone());
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_700_000_000);
        let sleeper = FakeSleeper::default();
        let borrowed = CopySeams {
            pasteboard: Arc::new(pasteboard),
            spawner: Arc::new(spawner.clone()),
            clock: Arc::new(clock.clone()),
            sleeper: Arc::new(sleeper.clone()),
            ids: Arc::new(FixedIds),
            ledger: Arc::new(FileLedger),
        };

        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0000000000000001".to_owned(),
            Some(write.change_count),
            // Not expired: the copy's sweep leaves it alone, so the clearer is
            // the only actor that touches it.
            1_700_000_100,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        std::thread::scope(|scope| {
            let clearer =
                scope.spawn(|| clear_record(vault, ClearSelector::Latest, false, &borrowed));
            entered
                .recv_timeout(Duration::from_secs(10))
                .expect("the clearer entered its transaction");

            let copy = scope.spawn(|| {
                copy_to_pasteboard(
                    &approval,
                    &call,
                    &borrowed,
                    vault,
                    CopyTarget {
                        path: "github/login",
                        field: "password",
                        version: call.version_of("github/login").expect("token"),
                        ttl: Duration::from_secs(30),
                        recovery_token: None,
                    },
                    &zeroize::Zeroizing::new("copy-canary".to_owned()),
                )
            });

            // The copy cannot write while the clearer holds the ledger lock.
            std::thread::sleep(Duration::from_millis(150));
            assert_eq!(
                inner.values(),
                ["older-copy".to_owned()],
                "the copy must wait for the ledger transaction"
            );

            release.send(()).expect("release the clearer");
            let cleared = clearer.join().expect("clearer").expect("cleared");
            assert!(cleared.cleared);
            let receipt = copy.join().expect("copy").expect("copied");
            assert_eq!(receipt.copy_id, "0011223344556677");
        });

        // Both records survive: the clearer's save did not drop the newer copy.
        let ledger = FileLedger.load(vault);
        assert_eq!(ledger.records.len(), 2, "{ledger:?}");
        assert_eq!(
            ledger.find("0000000000000001").map(|record| record.cleared),
            Some(Some(true))
        );
        let newer = ledger
            .find("0011223344556677")
            .expect("the newer copy is still addressable");
        assert_eq!(newer.cleared, None);
        assert_eq!(
            newer.change_count,
            Some(3),
            "the newer record names the count its own write produced \
             (1 = older copy, 2 = the clearer's clear, 3 = this copy)"
        );
    }

    /// Review S9/S10 I2: two clearers of one copy clear it once. The second one
    /// reloads under the lock, sees the recorded result and answers it.
    #[test]
    fn two_clearers_of_one_copy_clear_it_once() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let inner = FakePasteboard::new(events);
        let write = inner.write("ours", "0011223344556677").expect("write");
        let (pasteboard, entered, release) = GatedPasteboard::new(inner.clone());
        let spawner = FakeSpawner::default();
        let clock = FakeClock::at(1_000);
        let sleeper = FakeSleeper::default();
        let borrowed = CopySeams {
            pasteboard: Arc::new(pasteboard),
            spawner: Arc::new(spawner),
            clock: Arc::new(clock),
            sleeper: Arc::new(sleeper),
            ids: Arc::new(FixedIds),
            ledger: Arc::new(FileLedger),
        };
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            Some(write.change_count),
            999,
            "github/login",
            "password",
        ));
        FileLedger.save(vault, &ledger).expect("save");

        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                clear_record(
                    vault,
                    ClearSelector::Id("0011223344556677"),
                    false,
                    &borrowed,
                )
            });
            entered
                .recv_timeout(Duration::from_secs(10))
                .expect("the first clearer entered the pasteboard call");
            let second = scope.spawn(|| {
                clear_record(
                    vault,
                    ClearSelector::Id("0011223344556677"),
                    false,
                    &borrowed,
                )
            });
            std::thread::sleep(Duration::from_millis(150));
            release.send(()).expect("release");
            let first = first.join().expect("first").expect("cleared");
            let second = second.join().expect("second").expect("cleared");
            assert!(first.cleared);
            assert!(second.cleared, "the second reports the recorded result");
        });
        assert_eq!(inner.clears(), 1, "the pasteboard was cleared once");
        assert_eq!(
            FileLedger.load(vault).records.len(),
            1,
            "both actors kept the one record"
        );
    }

    /// Review S9/S10 M2: the wait is bounded by the requested TTL, so a
    /// backward wall-clock change cannot keep the secret longer.
    #[test]
    fn a_backward_clock_never_stretches_the_clearer_wait() {
        let (dir, _store, _identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let pasteboard = FakePasteboard::new(events);
        let spawner = FakeSpawner::default();
        // The copy happened at wall-clock 1_000 with a 30 s TTL; the clearer
        // starts after the clock moved back to 0.
        let clock = FakeClock::at(0);
        let sleeper = FakeSleeper::default();
        let borrowed = CopySeams {
            pasteboard: Arc::new(pasteboard.clone()),
            spawner: Arc::new(spawner),
            clock: Arc::new(clock),
            sleeper: Arc::new(sleeper.clone()),
            ids: Arc::new(FixedIds),
            ledger: Arc::new(FileLedger),
        };
        let write = pasteboard.write("ours", "0011223344556677").expect("write");
        let mut ledger = CopyLedger::default();
        ledger.insert(CopyRecord::new(
            "0011223344556677".to_owned(),
            Some(write.change_count),
            1_030,
            "github/login",
            "password",
        ));
        // The record knows the TTL it was started for.
        ledger.records[0].ttl_seconds = 30;
        FileLedger.save(vault, &ledger).expect("save");

        let outcome = clear_record(vault, ClearSelector::Latest, true, &borrowed).expect("cleared");
        assert!(outcome.cleared);
        assert_eq!(
            sleeper.0.lock().expect("slept").clone(),
            [Duration::from_secs(30)],
            "the wait is the requested ttl, not expires_at - now"
        );
    }

    /// A request-id source that fails, as a broken OS random source would.
    struct BrokenRequestIds;

    impl super::RequestIdSource for BrokenRequestIds {
        fn request_id(&self) -> Result<symvault_core::gate::RequestId, String> {
            Err("generate a request id: the OS refused random bytes".to_owned())
        }
    }

    /// Review S9/S10 I8: `entry_exists` only looks at the configured fresh
    /// path, so a create over a legacy-layout entry used to succeed and shadow
    /// it. The existence check now uses the same candidate resolution the reads
    /// use.
    #[test]
    fn create_sees_a_legacy_layout_entry_and_refuses() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let mut legacy = Entry {
            path: "legacy".to_owned(),
            ..Entry::default()
        };
        legacy.data.insert(
            "password".to_owned(),
            serde_json::Value::String("legacy-canary".to_owned()),
        );
        let recipient =
            symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(&identity))
                .expect("recipient");
        let ciphertext = symvault_crypto::encrypt(
            &serde_json::to_vec(&legacy).expect("plaintext"),
            &[recipient],
        )
        .expect("encrypt");
        std::fs::write(vault.join("legacy.age"), &ciphertext).expect("legacy entry");

        // The fresh-path-only check says no; the read resolution says yes.
        assert!(
            !store.entry_exists("legacy", &identity).expect("exists"),
            "entry_exists only knows the fresh layout"
        );
        assert!(
            store
                .ciphertext("legacy", &identity)
                .expect("ciphertext")
                .is_some(),
            "the reads already see the legacy entry"
        );

        let data = std::collections::BTreeMap::from([(
            "password".to_owned(),
            zeroize::Zeroizing::new("must-not-land".to_owned()),
        )]);
        let refusal = store
            .with_write_lock(|store| {
                super::apply_create_locked(store, &identity, "legacy", &data, "custom", &[], None)
            })
            .expect("locked")
            .expect_err("an existing legacy entry is not a create target");
        assert_eq!(refusal.code, "entry_exists");
        assert!(
            !vault.join("entries/legacy.age").exists(),
            "no fresh entry shadowed the legacy one"
        );
        assert_eq!(
            std::fs::read(vault.join("legacy.age")).expect("legacy bytes"),
            ciphertext,
            "the legacy entry is untouched"
        );
    }

    /// Review S9/S10 M3: a typed create must carry the type's own primary
    /// field, and `totp_seed` is not a scalar create target.
    #[test]
    fn a_typed_create_refuses_a_missing_primary_field_and_a_totp_seed() {
        // The refusal happens before the vault is opened, so a path that does
        // not exist is enough to prove the order.
        let directory = tempfile::tempdir().expect("temporary root");
        let globals = Globals {
            vault: Some(directory.path().join("no-such-vault")),
            profile: None,
            json: true,
        };
        let totp = super::run_create_with(
            &globals,
            "a/b",
            Some("totp_seed"),
            &[],
            None,
            &super::OsRequestIds,
        )
        .expect_err("a totp seed is enrolled elsewhere");
        assert_eq!(totp.code, "invalid_value");
        assert_eq!(totp.exit, 9);
        assert!(
            totp.message.contains("add --totp-secret"),
            "{}",
            totp.message
        );
    }

    /// Review S9/S10 M1: `custom` declares no required field, so a custom
    /// entry's `password` is removable; a `password`-typed entry without the
    /// field answers `field_not_found` rather than `required_field`.
    #[test]
    fn an_absent_primary_field_is_a_miss_and_custom_requires_nothing() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        // A `password`-typed entry that has no `password` field: the existence
        // check must come before the type's requirement.
        let mut typed = Entry {
            path: "typed/no-password".to_owned(),
            ..Entry::default()
        };
        typed.data.insert(
            "notes".to_owned(),
            serde_json::Value::String("only".to_owned()),
        );
        typed.secret_metadata.secret_type = "password".to_owned();
        store
            .write_entry_with_recipients_at(
                "typed/no-password",
                &typed,
                &identity,
                "2026-01-02T03:04:05Z",
                None,
            )
            .expect("seed typed entry");
        let (token, _) = store
            .entry_snapshot("typed/no-password", &identity)
            .expect("snapshot");
        let refusal = store
            .with_write_lock(|store| {
                super::apply_set_locked(
                    store,
                    &identity,
                    "typed/no-password",
                    "password",
                    None,
                    token,
                )
            })
            .expect("locked")
            .expect_err("an absent field is a miss");
        assert_eq!(refusal.code, "field_not_found");
        assert_eq!(refusal.exit, 2);
        let _ = vault;

        // `custom` declares no required field: its `password` is clearable.
        let mut custom = Entry {
            path: "custom/entry".to_owned(),
            ..Entry::default()
        };
        custom.data.insert(
            "password".to_owned(),
            serde_json::Value::String("custom-canary".to_owned()),
        );
        custom.secret_metadata.secret_type = "custom".to_owned();
        store
            .write_entry_with_recipients_at(
                "custom/entry",
                &custom,
                &identity,
                "2026-01-02T03:04:05Z",
                None,
            )
            .expect("seed custom entry");
        let (token, _) = store
            .entry_snapshot("custom/entry", &identity)
            .expect("snapshot");
        let outcome = store
            .with_write_lock(|store| {
                super::apply_set_locked(store, &identity, "custom/entry", "password", None, token)
            })
            .expect("locked")
            .expect("custom requires nothing");
        assert!(outcome.verified);
        assert_eq!(outcome.field_count, 0);
    }

    /// Review S9/S10 I6: the request id is generated **before** the vault is
    /// opened, read, unlocked or written, so an RNG failure can never be a
    /// refusal after a mutation. The path does not exist, so a later position
    /// would answer an uninitialised-vault refusal instead.
    #[test]
    fn a_failing_request_id_is_a_refusal_before_the_vault_is_opened() {
        let directory = tempfile::tempdir().expect("temporary root");
        let globals = Globals {
            vault: Some(directory.path().join("no-such-vault")),
            profile: None,
            json: true,
        };
        let token = VersionToken::from_ciphertext(b"unused");
        let set = super::run_set_with(&globals, "a/b", "password", false, token, &BrokenRequestIds)
            .expect_err("no id, no write");
        assert_eq!(set.code, "random_unavailable");
        assert_eq!(set.exit, 1);

        let create = super::run_create_with(&globals, "a/b", None, &[], None, &BrokenRequestIds)
            .expect_err("no id, no create");
        assert_eq!(create.code, "random_unavailable");
        assert_eq!(create.exit, 1);
    }

    #[test]
    fn a_version_mismatch_after_the_grant_is_entry_changed() {
        let (dir, store, identity) = entry_vault();
        let vault = dir.path();
        let events = Arc::new(Mutex::new(Vec::new()));
        let approval = crate::value_gate::VaultApproval::with_gate(
            vault,
            &store,
            &identity,
            gate(Arc::new(GrantingApprover), events, false),
        );
        let request =
            crate::value_gate::ApprovalRequest::single(GateOperation::Copy, "github/login")
                .path("github/login")
                .field("password");
        let call = approval.authorize(&request).expect("approved");
        let bound = call.version_of("github/login").expect("token");
        assert_eq!(
            super::bind_expect_version(&call, "github/login", bound),
            Ok(())
        );

        // A well-formed token that cannot match: the first character flipped.
        let hex = bound.as_hex();
        let first = if hex.starts_with('0') { '1' } else { '0' };
        let drifted =
            VersionToken::parse(&format!("{first}{}", &hex[1..])).expect("well-formed token");
        assert_ne!(drifted, bound);
        let error = super::bind_expect_version(&call, "github/login", drifted)
            .expect_err("the manifest the prompt approved is not the caller's token");
        assert_eq!(error.code, "entry_changed");
        assert_eq!(error.exit, 1);
    }

    // --------------------------------------------------------------- S10 ----

    #[test]
    fn a_receipt_with_verified_false_still_answers_and_exits_one() {
        let globals = Globals::default();
        let receipt = WriteReceiptJson {
            ok: true,
            path: "a/b".into(),
            field: Some("password".into()),
            version: VersionToken::from_ciphertext(b"bytes"),
            verified: false,
            field_count: 2,
            req_id: symvault_core::gate::RequestId::generate().expect("id"),
        };
        let done = emit_write_receipt(&globals, receipt).expect("the receipt is the answer");
        assert_eq!(done, Done(1));
    }

    #[test]
    fn the_write_verbs_parse_with_their_own_flags_only() {
        // `set` takes the field, the token and `--clear`.
        match parsed(&[
            "symvault",
            "access",
            "set",
            "github/login",
            "--field",
            "password",
            "--expect-version",
            "0123456789abcdef",
        ])
        .1
        {
            Invocation::Set {
                path, field, clear, ..
            } => {
                assert_eq!(path, "github/login");
                assert_eq!(field, "password");
                assert!(!clear);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "set",
                "github/login",
                "--field",
                "password",
                "--expect-version",
                "0123456789abcdef",
                "--ttl",
                "10s",
            ])
            .message,
            "unknown flag for 'access set': --ttl"
        );

        // `create` takes metadata flags and no token.
        match parsed(&[
            "symvault",
            "access",
            "create",
            "new/entry",
            "--type",
            "api_key",
            "--tags",
            " work , ops ",
            "--expires-at",
            "2026-12-31T00:00:00Z",
        ])
        .1
        {
            Invocation::Create {
                path,
                secret_type,
                tags,
                expires_at,
            } => {
                assert_eq!(path, "new/entry");
                assert_eq!(secret_type.as_deref(), Some("api_key"));
                assert_eq!(tags, ["work", "ops"]);
                assert_eq!(expires_at.as_deref(), Some("2026-12-31T00:00:00Z"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            error(&["symvault", "access", "create", "a", "--type", "login"]).code,
            "invalid_value"
        );
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "create",
                "a",
                "--expires-at",
                "tomorrow"
            ])
            .code,
            "invalid_value"
        );
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "create",
                "a",
                "--expect-version",
                "0123456789abcdef"
            ])
            .message,
            "unknown flag for 'access create': --expect-version"
        );
    }

    #[test]
    fn copy_and_clipboard_clear_parse_their_documented_surface() {
        match parsed(&[
            "symvault",
            "access",
            "copy",
            "github",
            "--field",
            "password",
            "--expect-version",
            "0123456789abcdef",
            "--ttl",
            "45s",
        ])
        .1
        {
            Invocation::Copy { ttl, field, .. } => {
                assert_eq!(ttl, Duration::from_secs(45));
                assert_eq!(field, "password");
            }
            other => panic!("{other:?}"),
        }
        // The default is the documented 30 s.
        match parsed(&[
            "symvault",
            "access",
            "copy",
            "github",
            "--field",
            "password",
            "--expect-version",
            "0123456789abcdef",
        ])
        .1
        {
            Invocation::Copy { ttl, .. } => assert_eq!(ttl, Duration::from_secs(30)),
            other => panic!("{other:?}"),
        }
        // The ceiling and the zero case.
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "copy",
                "github",
                "--field",
                "password",
                "--expect-version",
                "0123456789abcdef",
                "--ttl",
                "301s",
            ])
            .code,
            "invalid_value"
        );
        assert_eq!(
            error(&[
                "symvault",
                "access",
                "copy",
                "github",
                "--field",
                "password",
                "--expect-version",
                "0123456789abcdef",
                "--ttl",
                "0s",
            ])
            .code,
            "invalid_value"
        );

        match parsed(&[
            "symvault",
            "access",
            "clipboard-clear",
            "--copy-id",
            "0011223344556677",
        ])
        .1
        {
            Invocation::ClipboardClear {
                copy_id, clearer, ..
            } => {
                assert_eq!(copy_id.as_deref(), Some("0011223344556677"));
                assert!(!clearer);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parsed(&["symvault", "access", "clipboard-clear"]).1,
            Invocation::ClipboardClear {
                copy_id: None,
                recovery_token: None,
                clearer: false
            }
        );
        assert_eq!(
            error(&["symvault", "access", "clipboard-clear", "--copy-id", "xyz"]).code,
            "invalid_value"
        );
        assert_eq!(
            error(&["symvault", "access", "clipboard-clear", "extra"]).code,
            "invalid_value"
        );
    }

    #[test]
    fn totp_copy_is_a_flag_and_not_a_second_verb() {
        match parsed(&[
            "symvault",
            "access",
            "totp",
            "github",
            "--expect-version",
            "0123456789abcdef",
            "--copy",
            "--ttl",
            "10s",
        ])
        .1
        {
            Invocation::Totp { copy, ttl, .. } => {
                assert!(copy);
                assert_eq!(ttl, Duration::from_secs(10));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_usage_block_names_every_verb_this_slice_adds() {
        for line in [
            "symvault access copy   <path> --field <name> --expect-version <tok>",
            "symvault access clipboard-clear [--copy-id <id> | --recovery-token TOKEN]",
            "symvault access set    <path> --field <name> --clear --expect-version <tok>",
            "symvault access create <path>",
        ] {
            assert!(USAGE.contains(line), "usage must name {line:?}");
        }
        assert!(USAGE.contains("Exit codes: 0 ok"));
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
