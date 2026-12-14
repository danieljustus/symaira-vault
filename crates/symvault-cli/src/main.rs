#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

// Design §8.2 item 1: `cargo build --release -p symvault-cli --bin symvault
// --features approver-test-double` must fail to compile. The feature forwards to
// the same guard in `symvault-platform`; this copy keeps the guard even for a
// future dependency graph in which the platform crate is not rebuilt in release.
#[cfg(all(feature = "approver-test-double", not(debug_assertions)))]
compile_error!(
    "feature `approver-test-double` is a test double and must never be enabled in a release build (design §8.2 item 1)"
);

// Review S19-C2: the same guard for the S19 test seam. `test-gate-key` forwards
// to `symvault-core`, which refuses to compile in release; this copy keeps the
// refusal even if a future dependency graph stops rebuilding core for a release
// CLI, so no shipped `symvault` can carry `SYMVAULT_TEST_GATE_KEY`.
#[cfg(all(feature = "test-gate-key", not(debug_assertions)))]
compile_error!(
    "feature `test-gate-key` is a test harness seam and must never be enabled in a release build (design §5.12.3; ADR 0049 row 21)"
);

mod access_clipboard;
mod access_commands;
mod add_commands;
mod agent_audit_commands;
mod agent_doctor_commands;
mod agent_gate;
mod agent_install_commands;
mod agent_list_commands;
mod agent_profile_commands;
mod agent_skill_commands;
mod agent_token_commands;
mod agent_uninstall_commands;
mod agent_upgrade_commands;
mod agent_whoami_commands;
mod approval_commands;
mod audit_commands;
mod audit_export_commands;
mod authguard;
mod backup_commands;
#[cfg(test)]
mod creation_lock_tests {
    use super::{backup_commands, vault_commands};
    use std::fs;
    use symvault_crypto::SecretBytes;

    #[test]
    fn creation_lock_init_vs_restore() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp.path().join("source");
        fs::create_dir_all(source.join("entries")).expect("source entries");
        fs::write(source.join("identity.age"), b"archived identity").expect("source identity");
        fs::write(source.join("entries/login.age"), b"archived entry").expect("source entry");
        let archive = tmp.path().join("backup.tar.gz");
        symvault_sync::archive::backup(&source, &archive, true).expect("archive");
        for initially_exists in [false, true] {
            let target = tmp.path().join(format!("target-{initially_exists}"));
            if initially_exists {
                fs::create_dir(&target).expect("empty root");
            }
            let initialized = std::cell::OnceCell::new();
            let result = backup_commands::restore_backup_with_hook(
                &target,
                &archive,
                backup_commands::RestoreOptions::default(),
                &|_| {
                    vault_commands::initialize(
                        &target,
                        &SecretBytes::new(b"synthetic init passphrase"),
                    )
                    .expect("init wins");
                    initialized
                        .set(fs::read(target.join("identity.age")).expect("identity"))
                        .expect("one hook invocation");
                },
            );
            assert!(
                result
                    .expect_err("restore must refuse when init wins")
                    .contains("destination was initialized")
            );
            assert_eq!(
                &fs::read(target.join("identity.age")).expect("identity"),
                initialized.get().expect("init completed")
            );
            assert!(!target.join("entries/login.age").exists());
        }
    }
}
mod broker_commands;
mod cli_artifacts;
mod cobra_usage;
mod completion_commands;
mod completion_protocol;
mod config;
#[cfg(test)]
mod config_override_tests;
mod config_secret_migration;
mod daemon_commands;
mod deprecated_stubs;
mod device;
mod device_approval;
mod doctor_commands;
mod dynamic_commands;
mod edit_commands;
mod export_commands;
mod file_commands;
mod grant_commands;
mod hardened_agent;
mod hardened_rotation;
mod hardened_session;
mod hardening_commands;
mod help_commands;
mod helper_commands;
mod history_commands;
#[cfg(target_os = "macos")]
mod hk_value_gate;
mod hk_xpc;
mod identity_error;
mod import_commands;
mod import_review_commands;
mod intake_commands;
mod manpage_commands;
mod masking;
mod mcp_commands;
mod migrate_kdf_commands;
mod migrate_pq_commands;
mod oauth_approval;
mod path_migration_commands;
mod policy_commands;
mod process_signals;
mod profile_commands;
mod recipients_commands;
#[cfg(test)]
mod release_fault_tests;
mod remote_commands;
mod run_commands;
mod search_commands;
mod session_commands;
#[path = "device_input.rs"]
mod session_input;
mod set_input;
mod setup_wizard;
mod share_commands;
mod startup_profile_commands;
mod stdin_input;
mod sync_commands;
mod template_commands;
mod tui;
mod update_commands;
mod utility_commands;
mod value_gate;
#[cfg(test)]
mod value_inventory;
mod vault_commands;
mod verify_commands;
mod write_commands;

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, CommandFactory, Parser, Subcommand};
use symaira_core_version::new as new_version;
#[cfg(target_os = "macos")]
use symvault_core::platform::TouchId;
#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
use symvault_core::session::MemoryKeyring;
use symvault_core::{
    TOOL_NAME,
    config::{AuthMethod, Config, PathResolver, VaultConfig},
    session::SessionManager,
};
use symvault_crypto::{SecretBytes, decrypt_identity, encrypt_identity_scrypt};
use symvault_platform::FallbackKeyring;
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
use symvault_platform::OsKeyring;
use symvault_sync::{CommitOptions, GitError, GitRepository, GoTime};
use zeroize::Zeroizing;

// The gate seam's trait: `authorize` is a trait method, so the commands below
// need it in scope (slice S5).
use value_gate::ValueApproval as _;

const VERSION: &str = match option_env!("SYMVAULT_VERSION") {
    Some(version) => version,
    None => "dev",
};

#[derive(Debug, Parser)]
#[command(
    name = "symvault",
    about = "Symaira Vault is a Go CLI password manager",
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct Cli {
    // Cobra accepts an explicitly empty string; filepath.Clean then yields '.'.
    #[arg(long, global = true, value_parser = parse_vault_flag)]
    vault: Option<std::path::PathBuf>,
    #[arg(long, global = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool,
        overrides_with = "quiet")]
    quiet: bool,
    #[arg(long, global = true)]
    _profile: Option<String>,
    #[arg(long, global = true)]
    output: Option<String>,
    #[arg(long, global = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool,
        overrides_with = "json")]
    json: bool,
    #[arg(long, global = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool,
        overrides_with = "_no_pipe_warning")]
    _no_pipe_warning: bool,
    #[arg(long, global = true, default_value = "auto")]
    _color: String,
    #[arg(long, global = true)]
    _theme: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Launch the interactive terminal UI.
    Ui {
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "print_keybindings")]
        print_keybindings: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "experimental")]
        experimental: bool,
    },
    /// Review-gated credential intake from loose files.
    Intake {
        #[command(flatten)]
        options: intake_commands::IntakeOptions,
        #[command(subcommand)]
        command: Option<IntakeCommand>,
    },
    /// Generate a shell completion script.
    Completion {
        #[arg(value_name = "SHELL", value_parser = ["bash", "zsh", "fish", "powershell"])]
        shell: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "no_descriptions")]
        no_descriptions: bool,
    },
    /// Run a command with secrets injected as environment variables.
    #[command(args_override_self = true)]
    Run {
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        #[arg(short = 'f', long)]
        env_file: Vec<PathBuf>,
        #[arg(long)]
        passthrough: Vec<String>,
        #[arg(short = 'C', long)]
        working_dir: Option<PathBuf>,
        #[arg(short = 't', long, allow_hyphen_values = true)]
        timeout: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "broker")]
        broker: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "broker_strict")]
        broker_strict: bool,
        #[arg(long, allow_hyphen_values = true)]
        broker_passthrough: Vec<String>,
        #[arg(long, allow_hyphen_values = true)]
        broker_templates: Vec<String>,
        #[arg(required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Run the egress credential broker (loopback MITM proxy).
    #[command(args_override_self = true)]
    Broker {
        #[arg(long, default_value = "127.0.0.1:0")]
        addr: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "strict")]
        strict: bool,
        #[arg(long, allow_hyphen_values = true)]
        passthrough: Vec<String>,
        #[arg(long, allow_hyphen_values = true)]
        templates: Vec<String>,
        #[arg(hide = true)]
        _args: Vec<String>,
    },
    /// Manage secret sharing between agents.
    Share {
        #[command(subcommand)]
        command: ShareCommand,
    },
    /// Inspect and decide requests in the running local approval queue.
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Inspect declarative policies.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Manage agent profiles.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Initialize a new password vault.
    Init {
        #[arg(value_name = "VAULT_DIR")]
        vault_dir: Option<PathBuf>,
        #[arg(long, default_value = "ask")]
        auth: String,
        /// §4.4.5a: hidden kind selector. `~/.symvault-agent` is detected
        /// automatically; this flag makes any other agent path explicit.
        #[arg(long, hide = true, value_parser = ["main", "agent"])]
        vault_kind: Option<String>,
        /// ADR 0005: hidden recipient-family selector. New vaults generate the
        /// hybrid ML-KEM-768 + X25519 identity; `x25519` keeps the classic
        /// family for frozen Go-oracle replays and tooling that cannot read
        /// `mlkem768x25519` stanzas yet (documented in docs/migration-pq.md).
        #[arg(long = "recipient-type", hide = true, value_parser = ["hybrid", "mlkem768x25519", "x25519"])]
        recipient_type: Option<String>,
    },
    /// Interactive setup wizard for Symaira Vault.
    Setup {
        /// Do not rollback vault init artifacts when subsequent steps fail.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "keep_on_error")]
        keep_on_error: bool,
        /// Disable setup resume after abort.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "no_resume")]
        no_resume: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Add a new password entry.
    #[command(alias = "new", alias = "create")]
    Add {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(long, value_name = "VALUE")]
        value: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "stdin_value")]
        stdin_value: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "stdin_totp_secret")]
        stdin_totp_secret: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "generate")]
        generate: bool,
        #[arg(long, default_value_t = 20, allow_hyphen_values = true,
            value_parser = cobra_usage::parse_go_int)]
        length: i64,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        totp_secret: Option<String>,
        #[arg(long)]
        totp_issuer: Option<String>,
        #[arg(long)]
        totp_account: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "force")]
        force: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "allow_empty")]
        allow_empty: bool,
        #[arg(long = "type")]
        secret_type: Option<String>,
        #[arg(long)]
        usage_hint: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "auto_rotate")]
        auto_rotate: bool,
        #[arg(long)]
        expires_at: Option<String>,
    },
    /// Edit an entry using an external editor.
    #[command(alias = "modify")]
    Edit {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(long)]
        editor: Option<String>,
    },
    /// List password entries.
    #[command(alias = "ls")]
    List {
        #[arg(value_name = "PREFIX")]
        prefix: Option<String>,
        #[arg(value_name = "EXTRA")]
        extra: Vec<String>,
    },
    /// Get a password entry or field.
    #[command(alias = "show", alias = "cat")]
    Get {
        #[arg(value_name = "PATH[.FIELD]")]
        query: String,
        #[arg(value_name = "EXTRA")]
        extra: Vec<String>,
        #[arg(short, long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "_print")]
        _print: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "length")]
        length: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "digest")]
        digest: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "metadata")]
        metadata: bool,
    },
    /// Search entry paths and contents.
    #[command(alias = "search")]
    Find {
        #[arg(value_name = "QUERY")]
        query: Option<String>,
        #[arg(long)]
        url: Option<String>,
        /// What to match: `paths` (path and field-name matches, no approval) or
        /// `values` (one `search_values` approval).
        #[arg(long, value_name = "SCOPE", default_value = "paths")]
        scope: String,
    },
    /// Generate a secure password.
    #[command(alias = "gen")]
    Generate {
        #[arg(short = 'l', long, default_value_t = 20, allow_hyphen_values = true,
            value_parser = cobra_usage::parse_go_int)]
        length: i64,
        #[arg(short = 's', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "symbols")]
        symbols: bool,
        #[arg(long)]
        store: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "reveal")]
        reveal: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "quiet")]
        quiet: bool,
        #[command(subcommand)]
        subcommand: Option<GenerateCommand>,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Check vault health and configuration
    Doctor {
        /// Skip checks that require network access
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "no_network")]
        no_network: bool,
        /// Return non-zero exit code for warnings (7) or failures (8)
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "strict")]
        strict: bool,
        /// Only run checks matching these glob patterns (comma-separated, e.g. vault.*)
        #[arg(long, allow_hyphen_values = true)]
        only: Vec<String>,
        /// Skip checks matching these glob patterns (comma-separated)
        #[arg(long, allow_hyphen_values = true)]
        exclude: Vec<String>,
        /// Auto-repair safe issues (permissions, gitignore, git init)
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "fix")]
        fix: bool,
        /// Log what --fix would do without modifying anything
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "fix_dry_run")]
        fix_dry_run: bool,
        /// Skip slow checks
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "quick")]
        quick: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Run a read-only Git history operation.
    Git {
        action: String,
        path: Option<String>,
    },
    /// Manage vault recipients.
    Recipients {
        #[command(subcommand)]
        command: RecipientsCommand,
    },
    /// Migrate vault storage formats.
    Migrate {
        #[command(subcommand)]
        command: MigrateCommand,
    },
    /// Generate dynamic secrets with time-limited leases.
    Dynamic {
        #[command(subcommand)]
        command: DynamicCommand,
    },
    /// Generate configuration files from built-in templates.
    Template {
        #[command(subcommand)]
        command: TemplateCommand,
    },
    /// Create a compressed vault backup archive.
    Backup {
        // OsString, not PathBuf: clap's PathBuf parser rejects an empty value,
        // but Go accepts `backup ""` and writes `.tar.gz`.
        #[arg(value_name = "ARCHIVE_PATH")]
        archive: OsString,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "exclude_git")]
        exclude_git: bool,
        /// Add `config.yaml` to the archive (design §5.9.1). Hidden: the Go
        /// command tree, the help output and the generated man pages are frozen
        /// oracle fixtures, so the V1 opt-in switches stay out of `--help` and
        /// are documented in `docs/troubleshooting.md`.
        #[arg(long = "include-config", hide = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "include_config")]
        include_config: bool,
        /// Add `config.yaml` and the `mcp-token*` stores, and admit plaintext
        /// secret values (design §5.9.1). Hidden for the same reason.
        #[arg(long = "include-secrets", hide = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "include_secrets")]
        include_secrets: bool,
    },
    /// Restore a vault from a backup archive.
    Restore {
        // OsString for the same reason as `backup`: Go reports `stat : no such
        // file or directory` for an empty archive argument.
        #[arg(value_name = "ARCHIVE_PATH")]
        archive: OsString,
        /// Write an archived `config.yaml` over the local one (design §5.9.1).
        /// Hidden for the same reason as `backup --include-config`.
        #[arg(long = "with-config", hide = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "with_config")]
        with_config: bool,
        /// Write the archived `config.yaml` and `mcp-token*` stores over the
        /// local ones (design §5.9.1). Hidden for the same reason.
        #[arg(long = "with-secrets", hide = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "with_secrets")]
        with_secrets: bool,
    },
    /// Add or export binary file attachments.
    File {
        #[command(subcommand)]
        command: FileCommand,
    },
    /// Verify or rebuild the vault entry manifest.
    Verify {
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "rebuild")]
        rebuild: bool,
        #[arg(long = "rebuild-only", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "rebuild_only")]
        rebuild_only: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Synchronize encrypted vault files with the Git remote.
    Sync {
        /// `sync migrate-config` (design §5.9.1; hidden: the V1 Git policy
        /// migration, not a Go command).
        #[command(subcommand)]
        command: Option<SyncCommand>,
        #[arg(long, short = 'p', action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "push")]
        push: bool,
        #[arg(long, short = 'f', action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "force")]
        force: bool,
    },
    /// Inspect the vault Git remote.
    Remote {
        #[command(subcommand)]
        command: RemoteCommand,
    },
    /// List configured vault profiles.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// View MCP audit log entries.
    Audit {
        #[command(subcommand)]
        command: Option<AuditCommand>,
        #[arg(short = 'n', long, default_value_t = 20, allow_hyphen_values = true,
            value_parser = cobra_usage::parse_go_int)]
        tail: i64,
        #[arg(short = 'j', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "audit_json")]
        audit_json: bool,
        #[arg(short = 'a', long, default_value = "default")]
        agent: String,
        #[arg(short = 's', long, default_value = "")]
        since: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "failed")]
        failed: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Export vault entries to CSV or JSON.
    Export {
        // pflag keeps the last occurrence of a repeated string flag.
        #[arg(
            long,
            value_name = "FORMAT",
            required = true,
            overrides_with = "format"
        )]
        format: String,
        #[arg(long, default_value = "", overrides_with = "mapping")]
        mapping: String,
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
    },
    /// Measure and report CLI startup time.
    StartupProfile {
        // allow_hyphen_values mirrors pflag, which accepts `--count -5`
        // (clamped to one iteration by the command itself).
        #[arg(short = 'n', long, default_value_t = 10, allow_hyphen_values = true,
            value_parser = cobra_usage::parse_go_int)]
        count: i64,
        #[arg(long, default_value_t = 5, allow_hyphen_values = true,
            value_parser = cobra_usage::parse_go_int)]
        top: i64,
        // OsString, not PathBuf: clap's PathBuf parser rejects an empty value,
        // but Go treats `--trace ""` as "no trace" and runs the benchmark.
        #[arg(long)]
        trace: Option<OsString>,
        // Go's cobra command accepts and ignores extra positionals.
        #[arg(value_name = "ARG", num_args = 0..)]
        _extra: Vec<OsString>,
    },
    /// Start the MCP server for agent access.
    #[command(args_override_self = true)]
    Mcp {
        #[command(subcommand)]
        action: Option<McpAction>,
        #[command(flatten)]
        flags: McpFlags,
        #[arg(value_name = "ARG", num_args = 0..)]
        _extra: Vec<OsString>,
    },
    /// Deprecated: use `symvault mcp`.
    #[command(hide = true, args_override_self = true)]
    Serve {
        #[command(subcommand)]
        action: Option<McpAction>,
        #[command(flatten)]
        flags: McpFlags,
        #[arg(value_name = "ARG", num_args = 0..)]
        _extra: Vec<OsString>,
    },
    /// Deprecated: use `symvault agent install <agent> --config-only`.
    ///
    /// Kept as a hidden compatibility command because `cmd/mcp/mcp_config.go`
    /// exposes it in the oracle; it only prints the deprecation notice.
    #[command(name = "mcp-config", hide = true)]
    McpConfig {
        #[arg(value_name = "AGENT", num_args = 0..)]
        _args: Vec<String>,
    },
    /// Deprecated: use `symvault agent token rotate <name>`.
    #[command(name = "mcp-token-rotate", hide = true)]
    McpTokenRotate {
        #[arg(num_args = 0..)]
        _args: Vec<String>,
    },
    /// Set a password entry or field.
    Set {
        #[arg(value_name = "PATH[.FIELD]")]
        query: String,
        #[arg(long, value_name = "VALUE")]
        value: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "stdin_value")]
        stdin_value: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "allow_empty")]
        allow_empty: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "force")]
        force: bool,
        #[arg(long)]
        totp_secret: Option<String>,
        #[arg(long)]
        totp_issuer: Option<String>,
        #[arg(long)]
        totp_account: Option<String>,
    },
    /// Delete a password entry.
    #[command(alias = "rm", alias = "remove")]
    Delete {
        #[arg(value_name = "PATH")]
        path: String,
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
    },
    /// Import entries from another password manager.
    Import {
        /// Catch-all: cobra validates exact-1-arg on the parent, and the
        /// first non-flag word may name the `review` group (Find semantics).
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<OsString>,
        // cobra string flags keep the last value of a repeated flag.
        #[arg(long, overrides_with = "format")]
        format: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        #[arg(long, default_value = "", overrides_with = "prefix")]
        prefix: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "skip_existing")]
        skip_existing: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "overwrite")]
        overwrite: bool,
        #[arg(long, default_value = "", overrides_with = "mapping")]
        mapping: String,
        #[arg(
            long,
            help = "Import entries into quarantine/<import-id>/ for human review before agent access", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "quarantine")]
        quarantine: bool,
    },
    /// Print the version of Symaira Vault.
    Version(VersionArgs),
    /// Help about any command.
    Help {
        #[arg(value_name = "COMMAND", num_args = 0..)]
        path: Vec<String>,
    },
    /// Manage paired devices for multi-device vault access.
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },
    /// Inspect the YAML configuration file.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Lock the vault by clearing its cached session.
    Lock {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Unlock the vault or check whether a cached session is active.
    Unlock {
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "check")]
        check: bool,
        /// Session duration override (for example, 30m or 1h).
        // pflag keeps the last of repeated duration flags (`--ttl 1m --ttl 2m`).
        #[arg(
            long,
            value_name = "DURATION",
            allow_hyphen_values = true,
            overrides_with = "ttl"
        )]
        ttl: Option<String>,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Check for Symaira Vault updates or show installation-method info.
    Update {
        /// Catch-all: cobra Find dispatches on the first non-flag word
        /// (`info`); check flags are validated by the runner.
        #[arg(value_name = "COMMAND", num_args = 0.., allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Manage vault authentication and session status.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
}

#[derive(Debug, Subcommand)]
enum IntakeCommand {
    /// Watch a folder for new credential files and stage quarantined batches.
    #[command(args_override_self = true)]
    Watch {
        #[arg(value_name = "DIRECTORY")]
        directory: Option<PathBuf>,
        #[arg(long, default_value = "10s", allow_hyphen_values = true)]
        interval: String,
        #[arg(long, default_value = "5s", allow_hyphen_values = true)]
        debounce: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "once")]
        once: bool,
        #[command(subcommand)]
        command: Option<IntakeWatchCommand>,
    },
}

#[derive(Debug, Subcommand)]
enum IntakeWatchCommand {
    /// Disable an intake watch LaunchAgent (macOS).
    Disable,
}

#[derive(Debug, Subcommand)]
enum GenerateCommand {
    /// Generate manual pages.
    Manpages {
        #[arg(value_name = "DIRECTORY")]
        directory: PathBuf,
        /// The persistent `--quiet` does not reach this nested command through
        /// `generate`'s own local flag; Go accepts it and prints the result anyway.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "quiet")]
        quiet: bool,
    },
}

/// The Go CLI exposes `mcp` as both a server and a service-installer command
/// group; `serve` is accepted there as an alias for the bare `mcp` form.
#[derive(Debug, Subcommand)]
enum McpAction {
    /// Run the MCP server over the selected transport.
    ///
    /// Hidden to match the oracle: Go's `serve` command is `Hidden: true` and
    /// its `mcp` group only lists `install`, `status` and `uninstall`, so
    /// `generate manpages` must not emit a `symvault-mcp-serve.1` page.
    #[command(hide = true, args_override_self = true)]
    Serve {
        #[command(flatten)]
        flags: McpFlags,
    },
    /// Install MCP server as a background service.
    Install {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Show MCP server service status.
    Status {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Remove the MCP server background service.
    Uninstall {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Deprecated: use `symvault agent token <action> <name>`.
    ///
    /// Deliberately a catch-all instead of clap subcommands: the oracle's
    /// `mcp token <unknown>` still runs the group handler (Cobra falls through
    /// to the parent `RunE`), so the words after `token` are dispatched here.
    #[command(hide = true)]
    Token {
        #[arg(value_name = "ARGS", num_args = 0..)]
        args: Vec<String>,
    },
    /// Approve one pending OAuth grant (design §5.12.3).
    ///
    /// This is the only route that can authorize an MCP client: it runs the
    /// Symaira Vault approval prompt in this process and hands the approved
    /// request to the running server.
    Oauth {
        #[command(subcommand)]
        action: Option<OauthAction>,
    },
}

/// `symvault mcp oauth <action>` (design §5.12.3).
#[derive(Debug, Subcommand)]
enum OauthAction {
    /// Approve the flow id the consent page named.
    Approve {
        /// The 64-hex flow id shown on the consent page.
        #[arg(long = "flow", value_name = "FLOW_ID")]
        flow: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool)]
        json: bool,
    },
}

/// Positionals that cobra accepts and ignores.
///
/// A cobra command whose `Args` validator is nil accepts any number of
/// positional words and its handler never reads them, so `symvault lock x`
/// locks the vault. clap rejects an unexpected positional unless the command
/// declares one; this hidden catch-all keeps `--help` and usage text unchanged.
/// Only commands the error-taxonomy corpus lists under `nil_args` flatten it;
/// a command with a validator (`ExactArgs`, `NoArgs`, ...) must not.
#[derive(Debug, Args, Default)]
struct IgnoredPositionals {
    #[arg(hide = true, value_name = "ARG", num_args = 0..)]
    _extra: Vec<OsString>,
}

/// One argument boundary for canonical and deprecated MCP launch commands.
#[derive(Debug, Args)]
struct McpFlags {
    #[arg(long)]
    agent: Option<String>,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = parse_mcp_bool, overrides_with = "stdio")]
    stdio: bool,
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    #[arg(long, default_value_t = 8080, allow_hyphen_values = true,
        value_parser = cobra_usage::parse_go_int)]
    port: i64,
    #[arg(long, default_value = "")]
    tls_cert: String,
    #[arg(long, default_value = "")]
    tls_key: String,
    #[arg(long, default_value = "")]
    tls_ca: String,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
        default_missing_value = "true", default_value = "false", value_parser = parse_mcp_bool, overrides_with = "allow_locked")]
    allow_locked: bool,
}

fn parse_mcp_bool(value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!("invalid boolean value {value:?}")),
    }
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    Validate {
        file: PathBuf,
    },
    Apply {
        file: PathBuf,
    },
    Remove {
        name: String,
    },
    List {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Subcommand)]
enum ShareCommand {
    /// Revoke a share grant.
    Revoke { grant_id: String },
    /// List share grants.
    List {
        #[arg(long, default_value = "")]
        status: String,
        #[arg(long, default_value = "")]
        from: String,
        #[arg(long, default_value = "")]
        to: String,
        #[arg(long, default_value = "")]
        path: String,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    /// List pending approval requests.
    List {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Approve or deny a pending request.
    Decide {
        request_id: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "approve")]
        approve: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "deny")]
        deny: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Deprecated: use `symvault agent install <name>`.
    ///
    /// Hidden like the oracle's `newAgentSetupCmd` in `cmd/mcp/agent.go`; the
    /// stub only prints the deprecation notice (see `deprecated_stubs`).
    /// The oracle declares `ArbitraryArgs`, so any number of positional words
    /// — including none — reaches the handler unchanged.
    #[command(hide = true)]
    Setup {
        #[arg(value_name = "NAME", num_args = 0..)]
        _args: Vec<String>,
    },
    List {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    Doctor {
        name: String,
    },
    Audit {
        name: String,
        #[arg(long, default_value_t = 50, allow_hyphen_values = true,
            value_parser = cobra_usage::parse_go_int)]
        limit: i64,
        #[arg(long, default_value = "")]
        since: String,
        #[arg(long, default_value = "table")]
        format: String,
    },
    Token {
        #[command(subcommand)]
        command: AgentTokenCommand,
    },
    Whoami {
        #[arg(short = 'o', long)]
        output: Option<String>,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    Profile {
        #[command(subcommand)]
        command: AgentProfileCommand,
    },
    Uninstall {
        name: String,
        /// Don't remove the skill file.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "keep_skill")]
        keep_skill: bool,
        /// Don't modify the agent config file.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "keep_config")]
        keep_config: bool,
        /// Skip confirmation prompt.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
    },
    /// Upgrade an agent's security tier with interactive confirmation.
    Upgrade {
        /// Validated by hand so the message matches Cobra's `ExactArgs(1)`.
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
        /// Target security tier (safe, standard, admin; 'read-only' accepted as alias for 'safe').
        #[arg(long, default_value = "")]
        tier: String,
        /// Show diff without applying changes.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        /// Non-interactive mode (requires --reason).
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        /// Audit reason for the upgrade (required with --yes).
        #[arg(long, default_value = "")]
        reason: String,
        /// Rotate the agent's MCP token on upgrade.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "rotate_token")]
        rotate_token: bool,
        /// Skip biometric verification (not recommended).
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "no_biometric")]
        no_biometric: bool,
    },
    /// Export or refresh embedded skill packages for AI agents.
    Skill {
        /// Omitted entirely: the oracle prints the command group's help and
        /// exits 0 (`AgentSkillCommand` is optional on purpose).
        #[command(subcommand)]
        command: Option<AgentSkillCommand>,
    },
    /// Install the MCP server entry, skill package and token for an AI agent.
    Install {
        /// Validated by hand so the messages match Cobra's arg validator
        /// (exact-1-arg or `--auto-detect` without a name).
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
        /// Install every supported agent that is detected on this machine.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "auto_detect")]
        auto_detect: bool,
        /// Permission tier: safe, standard or admin (default safe).
        #[arg(long, default_value = "safe")]
        tier: String,
        /// Use HTTP transport instead of stdio.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "http")]
        http: bool,
        /// Validate and render, but do not write anything.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        /// Skip the agent's MCP config file and only install the skill.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "skill_only")]
        skill_only: bool,
        /// Skip the skill file and only update the agent's MCP config.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "config_only")]
        config_only: bool,
        /// Overwrite an existing agent profile in the vault config.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "force")]
        force: bool,
        /// Suppress the success line.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "quiet")]
        quiet: bool,
        /// Output format: text, json or yaml (default text).
        #[arg(long, default_value = "text")]
        output: String,
    },
}

#[derive(Debug, Subcommand)]
enum AgentSkillCommand {
    /// Write the skill package as a tar.gz archive.
    Export {
        /// Output file (default symvault-<agent>-skill.tar.gz).
        #[arg(short = 'o', long)]
        output: Option<String>,
        /// Validated by hand so the message matches Cobra's `ExactArgs(1)`.
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
    /// Re-render an installed skill file in place.
    Refresh {
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentTokenCommand {
    List {
        name: String,
    },
    New {
        name: String,
        #[arg(long, allow_hyphen_values = true)]
        tools: Vec<String>,
        #[arg(long, default_value = "")]
        ttl: String,
        #[arg(long, default_value = "")]
        label: String,
    },
    Revoke {
        name: String,
        token_id: String,
    },
    Rotate {
        name: String,
        #[arg(long, allow_hyphen_values = true)]
        tools: Vec<String>,
        #[arg(long, default_value = "")]
        ttl: String,
        #[arg(long, default_value = "")]
        label: String,
    },
}

#[derive(Debug, Subcommand)]
enum AgentProfileCommand {
    Edit {
        name: String,
    },
    Export {
        name: String,
        #[arg(short = 'o', long)]
        output: Option<String>,
    },
    Show {
        name: String,
        #[arg(short = 'o', long)]
        output: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Rotate the audit log HMAC key.
    RotateKey {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Export local audit evidence.
    Export {
        #[arg(long, default_value = "")]
        agent: String,
        #[arg(long, default_value = "")]
        action: String,
        #[arg(long, default_value = "")]
        since: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "failed")]
        failed: bool,
        #[arg(short = 'o', long)]
        output: Option<String>,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "verify_hmac")]
        verify_hmac: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "redact_paths")]
        redact_paths: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Subcommand)]
enum RemoteCommand {
    Init {
        target: String,
        #[arg(short = 'n', long, default_value = "origin")]
        name: String,
        #[arg(short = 'p', long)]
        path: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "push")]
        push: bool,
    },
    Status {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    List,
    Add { name: String },
    Use { name: String },
}

/// The V1 Git-policy migrations below `symvault sync` (design §5.9.1;
/// addendum r9.1 A1). Hidden: the Go command tree has no such command, so it
/// must not change `sync --help`, the root help or the generated completions.
#[derive(Debug, Subcommand)]
enum SyncCommand {
    /// Untrack deny-list paths (config.yaml, token stores, runtime state) that a
    /// legacy vault committed; the working files stay on disk.
    #[command(name = "migrate-config", hide = true)]
    MigrateConfig,
}

#[derive(Debug, Subcommand)]
enum RecipientsCommand {
    /// List recipients configured for the vault.
    List {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Add a recipient public key.
    Add {
        recipient: String,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "reencrypt")]
        reencrypt: bool,
    },
    /// Remove a recipient public key.
    #[command(alias = "rm")]
    Remove {
        recipient: String,
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "no_reencrypt")]
        no_reencrypt: bool,
    },
}

#[derive(Debug, Subcommand)]
enum FileCommand {
    /// Attach a source file to an entry field.
    ///
    /// Go checks `--field` and `--from` in the command body and reads the source
    /// before it opens the vault, so neither is a clap-required argument; pflag takes
    /// the next word as a value even when it starts with `-` and keeps the last of
    /// repeated flags. `--max-size` is an `int64` (`ParseInt(s, 0, 64)`).
    #[command(args_override_self = true)]
    Add {
        #[arg(value_name = "PATH")]
        path: String,
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        field: String,
        #[arg(long = "from", default_value = "", allow_hyphen_values = true)]
        source: String,
        #[arg(
            long = "type",
            default_value = "certificate",
            allow_hyphen_values = true
        )]
        secret_type: String,
        #[arg(long, default_value_t = file_commands::DEFAULT_MAX_ATTACHMENT_SIZE,
            allow_hyphen_values = true, value_parser = cobra_usage::parse_go_int)]
        max_size: i64,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "shred")]
        shred: bool,
    },
    /// Export a stored file attachment.
    Get {
        #[arg(value_name = "PATH[#FIELD]")]
        query: String,
        #[arg(long)]
        field: Option<String>,
        /// Kept as text so `--out ""` reaches Go's "`--out` is required" check.
        #[arg(long)]
        out: Option<String>,
    },
    /// Run a command with an attachment materialized to a private temporary file.
    #[command(args_override_self = true)]
    Use {
        #[arg(value_name = "PATH[#FIELD]")]
        query: String,
        #[arg(long)]
        field: Option<String>,
        #[arg(long = "as")]
        as_name: Option<String>,
        #[arg(short, long, allow_hyphen_values = true)]
        timeout: Option<String>,
        #[arg(required = true, num_args = 1..)]
        command: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate the configuration file.
    Validate {
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "fix")]
        fix: bool,
    },
    /// Get a value using dotted path notation.
    Get {
        #[arg(value_name = "DOTTED.PATH")]
        key: String,
        #[arg(long)]
        file: Option<String>,
        // Hidden: the Go-recorded `config get --help`, manpage and completion
        // artefacts have no reveal flag, and a reference is not a secret —
        // printing it needs no approval. Resolving one is a value read and
        // needs the `config_reveal` approval this flag requests (design
        // §5.9.2).
        #[arg(long, hide = true, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true,
            default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool)]
        reveal: bool,
    },
    /// Set a value using dotted path notation.
    Set {
        #[arg(value_name = "DOTTED.PATH")]
        key: String,
        #[arg(value_name = "VALUE")]
        value: String,
        #[arg(long)]
        file: Option<String>,
    },
    /// Print the raw configuration file.
    List {
        #[arg(long)]
        file: Option<String>,
    },
    /// Move every secret-bearing `config.yaml` value into the vault (design
    /// §5.9.2). Hidden: the Go command tree has no such command, so the frozen
    /// help, manpage and completion artefacts stay byte-identical; the
    /// migration also runs automatically on the first command of any kind.
    #[command(name = "migrate-secrets", hide = true)]
    MigrateSecrets {
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Show authentication method and session-cache status.
    Status {
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Set the vault unlock authentication method.
    Set {
        #[arg(value_name = "passphrase|touchid")]
        method: String,
    },
    /// Change the vault master passphrase.
    RotatePassphrase {
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            require_equals = true,
            action = clap::ArgAction::Set,
            default_missing_value = "true",
            value_parser = intake_commands::parse_bool,
            overrides_with = "reencrypt"
        )]
        reencrypt: bool,
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceCommand {
    /// Generate a pairing token for a new device.
    Pair {
        #[arg(value_name = "ARG", num_args = 0..)]
        _extra: Vec<OsString>,
    },
    /// Join an existing vault as a new device.
    Join {
        /// Name for this device (defaults to hostname).
        #[arg(long)]
        name: Option<String>,
        /// Join without a git remote: path to the <token>.json invitation artifact.
        #[arg(long = "pairing-file")]
        pairing_file: Option<std::path::PathBuf>,
        /// Arguments: either `<remote-url> <token>` or `<token>` (with --pairing-file).
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
    /// Accept a join request and re-encrypt entries for the new device.
    Accept {
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
    /// List registered devices and unmanaged recipients.
    List {
        #[arg(value_name = "ARG", num_args = 0..)]
        _extra: Vec<OsString>,
    },
    /// Add this device to an existing multi-device vault.
    Add {
        /// Pair with an existing device using QR data.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "pair")]
        pair: bool,
        /// Name for this device (defaults to hostname).
        #[arg(long)]
        name: Option<String>,
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
    /// Revoke a device and re-encrypt all entries.
    Revoke {
        /// Skip confirmation prompt.
        #[arg(short = 'y', long = "yes", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
    /// List devices enrolled as approval devices.
    ApprovalList {
        #[arg(value_name = "ARG", num_args = 0..)]
        _extra: Vec<OsString>,
    },
    /// Pair a phone as an approval device for agent credential requests.
    ApprovalPair {
        /// LAN address the phone should connect to (auto-detected when omitted).
        #[arg(long)]
        host: Option<String>,
        /// Start 'symvault serve' in the background when none is running for
        /// this vault, then pair against it.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "start_server")]
        start_server: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Revoke an approval device's ability to approve/deny requests.
    ApprovalRevoke {
        /// Skip confirmation prompt.
        #[arg(short = 'y', long = "yes", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[arg(value_name = "ARG", num_args = 0..)]
        args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum MigrateCommand {
    /// Preview legacy-to-XDG paths without writing.
    #[command(alias = "xdg")]
    Paths,
    /// Migrate vault entries to pseudonymized storage paths.
    Pseudonymize {
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Re-encrypt the vault to post-quantum hybrid (mlkem768x25519) recipients.
    ///
    /// Writes a verified backup, keeps the previous X25519 identity in
    /// identity-legacy.age for reading older entries, and re-encrypts every
    /// entry plus the manifest. See docs/migration-pq.md.
    Pq {
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[arg(long = "dry-run", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Re-encrypt a legacy scrypt identity using Argon2id.
    Kdf {
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        /// Allow one exclusive historical-budget read for local policy migration.
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "allow_legacy_kdf")]
        allow_legacy_kdf: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Migrate agent profiles and config to the v4.0 tier format.
    V4 {
        #[arg(short = 'y', long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "yes")]
        yes: bool,
        #[arg(long = "dry-run", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
    /// Upgrade a cached session from the legacy plaintext format.
    Session {
        #[arg(long = "dry-run", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Subcommand)]
enum TemplateCommand {
    Generate {
        #[arg(long = "type")]
        kind: String,
        #[arg(long)]
        output: Option<String>,
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = intake_commands::parse_bool, overrides_with = "dry_run")]
        dry_run: bool,
        #[arg(long, default_value = "app")]
        name: String,
        #[arg(long, default_value = "")]
        prefix: String,
        refs: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DynamicCommand {
    /// Generate a dynamic secret.
    ///
    /// `cobra_usage` validates the flags first (required `--engine` and
    /// `--role`, Go duration `--ttl`); the body never reads them because the
    /// oracle registers no engine (`dynamic_commands`). pflag keeps the last
    /// value of a repeated flag, so repeats must not be a clap error.
    #[command(args_override_self = true)]
    Generate {
        #[arg(long = "engine", allow_hyphen_values = true)]
        _engine: Option<String>,
        #[arg(long = "role", allow_hyphen_values = true)]
        _role: Option<String>,
        #[arg(long = "ttl", allow_hyphen_values = true)]
        _ttl: Option<String>,
        #[command(flatten)]
        _ignored: IgnoredPositionals,
    },
}

#[derive(Debug, Args)]
struct VersionArgs {
    #[arg(value_name = "ARG", num_args = 0..)]
    _extra: Vec<OsString>,
}

/// Windows gives the main thread a 1 MiB stack. Building and parsing the generated
/// clap command tree (45+ subcommands) exceeds that in a debug build — reproduced
/// locally as `ulimit -s 1024` aborting even on `--help`. Run the CLI on a thread
/// with an explicit stack so every platform behaves the same; the Windows
/// device-list differential is the regression check for this.
const CLI_STACK_SIZE: usize = 16 * 1024 * 1024;

fn print_arg_count_error(accepted: &str, received: usize) -> ExitCode {
    let message = format!("accepts {accepted} arg(s), received {received}");
    eprintln!("Error: {message}\nError: {message}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    // §4.2.5: release builds of the CLI deny attach and disable core dumps
    // before any secret can be decrypted. Debug/test builds leave the process
    // attachable so fixtures can run under a debugger.
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    symvault_hk::macos::harden_process();
    // Earliest observable point for child-marker timing, mirroring Go's
    // SetStartTime call in main.
    startup_profile_commands::mark_process_start();
    match std::thread::Builder::new()
        .name("symvault".to_string())
        .stack_size(CLI_STACK_SIZE)
        .spawn(run_cli)
    {
        Ok(handle) => handle.join().unwrap_or_else(|_| ExitCode::from(101)),
        // Thread creation is not expected to fail; running inline keeps the CLI usable.
        Err(_) => run_cli(),
    }
}

fn run_cli() -> ExitCode {
    run_cli_with_args(std::env::args_os().collect())
}

fn run_cli_with_args(args: Vec<OsString>) -> ExitCode {
    // §4.2.6: on a signed macOS build, refuse a bare binary before any config,
    // store, session or legacy item is read. Debug fixtures keep the no-op.
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    {
        // R4-M8: a stable release-only string for `build_bundle.sh`. It is
        // referenced through black_box so the linker cannot drop it, and a
        // debug build cannot contain it. The packaging guard requires it and
        // refuses any CLI that presents only debug-only seams.
        std::hint::black_box("SYMVAULT_RELEASE_PROFILE_GUARD_V1");
        if let Err(error) =
            symvault_hk::assert_production_ready(&symvault_hk::macos::SecurityKeychain)
        {
            return hk_refusal(error);
        }
    }
    // Go's `init` in internal/cli: config deprecation warnings go to stderr.
    // Installed before anything can load a config, `__complete` included.
    symvault_core::config::set_warn_hook(config::warn_sink);
    // D1: the first mutation of a vault without a Rust marker is preceded by a
    // verified backup; the store refuses to proceed without this guard.
    symvault_sync::data_safety::install();
    // The hidden `access` group (§6, §10.1 S8) owns its argv and its JSON
    // refusals, including flag-shaped values. Intercept it before the frozen
    // Go handlers so a malformed value such as `--version` is not interpreted
    // as a root flag. The group remains absent from help/completion/man pages.
    if let Some(code) = access_commands::intercept(&args) {
        return code;
    }
    // The hidden HK3 hardening group owns its argv and its value-free JSON
    // envelopes; it is intercepted before clap for the same reason as
    // `access` (frozen help/completion surfaces stay byte-identical).
    if let Some(code) = hardening_commands::intercept(&args) {
        return code;
    }
    // The explicit `helper status|register|unregister` group owns its argv and
    // value-free JSON. It must work before any vault exists, so it is
    // intercepted before clap and before vault/config preflight.
    if let Some(code) = helper_commands::intercept(&args) {
        return code;
    }
    if let Some(index) = completion_protocol::request_index(&args) {
        // Go's hidden `__complete` command runs the root PersistentPreRunE too.
        if let Some(refusal) = agent_gate::complete_preflight() {
            eprintln!("Error: {0}\nError: {0}", refusal.message);
            return ExitCode::from(refusal.code);
        }
        // I-1: no legacy session read and no `Store::open` on a refused vault.
        if let Some(code) = completion_protocol::preflight(&args, index) {
            return code;
        }
        return completion_protocol::run(&args, index);
    }
    if let Some(code) = completion_commands::go_argument_shapes(&args) {
        return code;
    }
    if has_unescaped_version_flag(&args) {
        return write_unknown_version_flag();
    }

    if let Some(topic) = help_commands::flag_help_topic(&args) {
        return match help_commands::write_nested(topic, &mut io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Error: help: {error}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(code) = cobra_usage::check(&args, Cli::command()) {
        return code;
    }

    let cli = match Cli::try_parse_from(cobra_usage::clap_arguments(args, Cli::command())) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 1 } else { 0 };
            let _ = error.print();
            return ExitCode::from(code);
        }
    };

    session_input::set_quiet(cli.quiet);
    session_input::set_no_pipe_warning(cli._no_pipe_warning);

    // Decision A: every product command runs the shared recovery-first
    // preflight before the config-secret hook, a store or a session is opened.
    // The selection is a defined no-op on Linux and on frozen CLI fixtures;
    // a release macOS binary enforces it with the DP backend (§4.2.10b).
    if let Some(command) = cli.command.as_ref()
        && !preflight_exempt_without_vault(command)
    {
        match resolve_vault_quiet(cli.vault.as_deref(), cli._profile.as_deref()) {
            Ok(vault) if !preflight_exempt(command, &vault) => {
                let operation = product_operation(command);
                // M2: `init <dir>` owns a different target than `--vault`; the
                // refusal must be decided on the path it will actually write.
                let target = preflight_target(command, &vault);
                if let Err(error) = symvault_hk::product_preflight(&target, operation) {
                    return hk_refusal(error);
                }
            }
            // M-3: a release macOS build must not skip the refusal just
            // because the vault path cannot be resolved. Frozen fixtures and
            // non-macOS builds keep the historical no-op.
            Err(_) if cfg!(all(target_os = "macos", not(debug_assertions))) => {
                return hk_refusal(symvault_hk::HkError::new(
                    symvault_hk::Code::KeychainHardeningUnavailable,
                ));
            }
            _ => {}
        }
    }

    // Design §5.9.2: eligible commands check config-secret migration before
    // resolving command configuration or asking for value approval. A journal
    // evidence conflict (exit 9) stops without writes. A G2 target conflict
    // (also exit 9) never overwrites the target or config; earlier journaled
    // entries may remain. A locked vault defers until promptless unlock.
    //
    // Four commands are exempt because they own the same work themselves:
    // `doctor` inspects the migration state and reports a conflict as a FAIL row
    // (design §5.11; addendum A9 makes that row authoritative for its exit
    // code), `config migrate-secrets` is the explicit form of this rule,
    // `restore` replaces the vault's files wholesale (S17), and `backup` is the
    // read-only snapshot whose own policy reports a plaintext secret
    // (`config_has_secrets`, design §5.9.1).
    //
    // The last two are integration-level decisions (branch int5): a migration
    // writes entries and rewrites `config.yaml`, so running it first would (a)
    // make a refused restore's promise — "no file was written" — false, and
    // (b) mutate the very vault an operator is snapshotting and make the
    // `config_has_secrets` refusal unreachable, because the plaintext value it
    // names is migrated before `backup` ever reads the document. A restored or
    // snapshotted plaintext config is migrated by the next command instead.
    let owns_migration = matches!(
        cli.command,
        Some(Command::Doctor { .. })
            | Some(Command::Restore { .. })
            | Some(Command::Backup { .. })
            | Some(Command::Config {
                command: ConfigCommand::MigrateSecrets { .. }
            })
    );
    if !owns_migration
        && let Err(error) =
            config_secret_migration::startup(cli.vault.as_deref(), cli._profile.as_deref())
    {
        let _ = writeln!(io::stderr(), "Error: {}", error.message);
        return ExitCode::from(error.exit_status());
    }

    match cli.command {
        Some(Command::Ui {
            print_keybindings,
            experimental: _,
        }) => {
            let result = if print_keybindings {
                tui::print_keybindings(&mut io::stdout().lock()).map_err(|e| e.to_string())
            } else {
                (|| {
                    let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                    require_initialized(&root)?;
                    let identity = device::unlock_vault(&root)?;
                    let store = symvault_store::Store::open_with_legacy_migration(&root, &identity)
                        .map_err(|error| error.to_string())?;
                    // The details pane and the copy action need an approval
                    // (design §7.3); `VaultApproval` is that seam.
                    let approval = value_gate::VaultApproval::new(&root, &store, &identity);
                    // Go prints a failed `ui` twice (cobra, then `ExecuteRoot`).
                    tui::run(&root, &store, &identity, &approval).map_err(|error| {
                        if error == tui::INTERRUPTED_MESSAGE {
                            reported(1, &error, None)
                        } else {
                            error
                        }
                    })
                })()
            };
            finish_vault_result(result)
        }
        Some(Command::Intake { command, options }) => match command {
            Some(IntakeCommand::Watch {
                directory,
                interval,
                debounce,
                once,
                command,
            }) => {
                if matches!(command, Some(IntakeWatchCommand::Disable)) {
                    intake_commands::finish(intake_commands::disable(cli.quiet))
                } else {
                    let mut runtime = None;
                    intake_commands::watch(
                        directory.as_deref(),
                        &interval,
                        &debounce,
                        once,
                        cli.json,
                        cli.quiet,
                        || {
                            let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())
                                .map_err(|e| (6, e))?;
                            require_initialized(&root).map_err(|e| (3, e))?;
                            let runtime = runtime.get_or_insert_with(runtime_session_manager);
                            let identity = device::unlock_vault_with_runtime(&root, runtime)
                                .map_err(|e| (4, e))?;
                            Ok((root, identity))
                        },
                    )
                }
            }
            None => intake_commands::files(&options, cli.json, cli.quiet, || {
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())
                    .map_err(|e| (6, e))?;
                require_initialized(&root).map_err(|e| (3, e))?;
                let identity = device::unlock_vault(&root).map_err(|e| (4, e))?;
                Ok((root, identity))
            }),
        },
        Some(Command::Completion {
            shell,
            no_descriptions,
        }) => completion_commands::generate(shell.as_deref(), no_descriptions, Cli::command()),
        Some(Command::Setup {
            keep_on_error,
            no_resume,
            ..
        }) => run_setup(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            keep_on_error,
            no_resume,
        ),
        Some(Command::Init {
            vault_dir,
            auth,
            vault_kind,
            recipient_type,
        }) => run_init(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            vault_dir.as_deref(),
            &auth,
            vault_kind.as_deref(),
            recipient_type.as_deref(),
            cli.quiet,
        ),
        Some(Command::Add {
            name,
            value,
            stdin_value,
            stdin_totp_secret,
            generate,
            length,
            username,
            url,
            notes,
            totp_secret,
            totp_issuer,
            totp_account,
            force,
            allow_empty,
            secret_type,
            usage_hint,
            auto_rotate,
            expires_at,
        }) => run_add(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            add_commands::AddOptions {
                path: name,
                value,
                generate,
                length,
                username: username.unwrap_or_default(),
                url: url.unwrap_or_default(),
                notes: notes.unwrap_or_default(),
                totp_secret: totp_secret.unwrap_or_default(),
                totp_issuer: totp_issuer.unwrap_or_default(),
                totp_account: totp_account.unwrap_or_default(),
                force,
                allow_empty,
                secret_type: secret_type.unwrap_or_default(),
                usage_hint: usage_hint.unwrap_or_default(),
                auto_rotate,
                expires_at: expires_at.unwrap_or_default(),
            },
            stdin_value,
            stdin_totp_secret,
            cli.quiet,
        ),
        Some(Command::Edit { name, editor }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                require_initialized(&vault)?;
                let identity = device::unlock_vault(&vault)?;
                let store = symvault_store::Store::open_with_legacy_migration(&vault, &identity)
                    .map_err(|error| error.to_string())?;
                edit_commands::edit(
                    &vault,
                    &identity,
                    &value_gate::VaultApproval::new(&vault, &store, &identity),
                    &edit_commands::EditOptions {
                        path: name.clone(),
                        editor: editor.unwrap_or_default(),
                    },
                )
                .map_err(|error| {
                    if error.starts_with("entry not found: ") {
                        // Go: `errorspkg.NotFound("entry not found: %s", name)`.
                        reported(
                            2,
                            &format!("{error}: entry not found"),
                            Some(
                                "Try: symvault list to browse entries, or symvault find <term> to search by keyword.",
                            ),
                        )
                    } else {
                        error
                    }
                })?;
                if !cli.quiet {
                    println!("Entry updated: {name}");
                }
                // The editor held every value of the entry (F1 item e).
                emit_exposure_audit(&vault, &name, "");
                Ok::<(), String>(())
            })();
            finish_vault_result_doubled_exit3(result)
        }
        Some(Command::List { prefix, extra }) => {
            if extra.is_empty() {
                run_list(
                    cli.vault.as_deref(),
                    cli._profile.as_deref(),
                    prefix.as_deref().unwrap_or(""),
                    cli.output.as_deref().unwrap_or("text"),
                    cli.json,
                    cli.quiet,
                )
            } else {
                print_arg_count_error("at most 1", 1 + extra.len())
            }
        }
        Some(Command::Get {
            query,
            extra,
            _print,
            length,
            digest,
            metadata,
        }) => {
            if extra.is_empty() {
                run_get(
                    cli.vault.as_deref(),
                    cli._profile.as_deref(),
                    &query,
                    cli.output.as_deref().unwrap_or("text"),
                    cli.json,
                    _print,
                    length,
                    digest,
                    metadata,
                    cli.quiet,
                )
            } else {
                print_arg_count_error("1", 1 + extra.len())
            }
        }
        Some(Command::Find { query, url, scope }) => run_find(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            query.as_deref(),
            url.as_deref(),
            &scope,
            cli.output.as_deref().unwrap_or("text"),
            cli.json,
            cli.quiet,
        ),
        Some(Command::Generate {
            subcommand: Some(GenerateCommand::Manpages { directory, .. }),
            ..
        }) => run_generate_manpages(&directory),
        Some(Command::Generate {
            length,
            symbols,
            store,
            reveal,
            quiet,
            subcommand: None,
            ..
        }) => run_generate(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            length,
            symbols,
            store.as_deref(),
            reveal,
            quiet,
            cli.output.as_deref().unwrap_or("text"),
            cli.json,
            cli.quiet,
        ),
        Some(Command::Help { path }) => {
            let result = help_commands::write(Cli::command(), &path, &mut io::stdout().lock())
                .map_err(|error| format!("help: {error}"));
            finish_vault_result(result)
        }
        Some(Command::Doctor {
            no_network,
            strict,
            only,
            exclude,
            fix,
            fix_dry_run,
            quick,
            ..
        }) => run_doctor(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            no_network,
            strict,
            cobra_usage::string_slice_flag(&only, &[]),
            cobra_usage::string_slice_flag(&exclude, &[]),
            fix,
            fix_dry_run,
            quick,
            cli.output.as_deref(),
            cli.json,
            cli.quiet,
        ),
        Some(Command::Git { action, path }) => run_git(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            &action,
            path.as_deref(),
            cli.quiet,
        ),
        Some(Command::Recipients { command }) => run_recipients(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            command,
            cli.output.as_deref().unwrap_or("text"),
            cli.json,
            cli.quiet,
        ),
        Some(Command::Backup {
            archive,
            exclude_git,
            include_config,
            include_secrets,
        }) => run_backup(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            Path::new(&archive),
            exclude_git,
            backup_commands::BackupOptions {
                include_config,
                include_secrets,
            },
            cli.quiet,
        ),
        Some(Command::Restore {
            archive,
            with_config,
            with_secrets,
        }) => run_restore(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            Path::new(&archive),
            backup_commands::RestoreOptions {
                with_config,
                with_secrets,
            },
            cli.quiet,
        ),
        Some(Command::File { command }) => run_file(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            command,
            cli.quiet,
        ),
        Some(Command::Verify {
            rebuild,
            rebuild_only,
            ..
        }) => run_verify(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            rebuild,
            rebuild_only,
            cli.quiet,
        ),
        Some(Command::Sync {
            command,
            push,
            force,
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                require_initialized(&vault)?;
                if let Some(SyncCommand::MigrateConfig) = command {
                    return sync_commands::migrate_config(
                        &vault,
                        cli.quiet,
                        &mut io::stdout().lock(),
                        &mut io::stderr().lock(),
                    );
                }
                sync_commands::sync(
                    &vault,
                    push,
                    force,
                    cli.quiet,
                    &mut io::stdout().lock(),
                    &mut io::stderr().lock(),
                )
            })();
            finish_vault_result(result)
        }
        Some(Command::Remote {
            command:
                RemoteCommand::Init {
                    target,
                    name,
                    path,
                    push,
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let home = cli_home_directory()?;
                remote_commands::init(
                    &vault,
                    &home,
                    &target,
                    &name,
                    path.as_deref(),
                    push,
                    cli.quiet,
                    &mut io::stdout().lock(),
                    &mut io::stderr().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }

        Some(Command::Remote {
            command: RemoteCommand::Status { .. },
        }) => run_remote_status(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            if cli.json {
                "json"
            } else {
                cli.output.as_deref().unwrap_or("text")
            },
            cli.quiet,
        ),
        Some(Command::Profile { command }) => {
            run_profile(&command, cli.vault.as_deref(), cli.quiet)
        }
        Some(Command::Run {
            env,
            env_file,
            passthrough,
            working_dir,
            timeout,
            broker,
            broker_strict,
            broker_passthrough,
            broker_templates,
            command,
        }) => {
            let result = (|| {
                let broker_templates =
                    broker_commands::parse_templates("--broker-templates", &broker_templates)?;
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                require_initialized(&root)?;
                let identity = device::unlock_vault(&root)?;
                let store = symvault_store::Store::open_with_legacy_migration(&root, &identity)
                    .map_err(|error| error.to_string())?;
                let reader = store.read_session(&identity);
                // The gate runs before any reference is resolved (design §5.6:
                // "all resolved refs and argv hash"); one approval covers this
                // whole `run`.
                let mappings = run_commands::parse_reference_mappings(&env, &env_file)?;
                let environment = if mappings.is_empty() {
                    run_commands::SecretEnvironment::default()
                } else {
                    let mut targets = std::collections::BTreeSet::new();
                    for mapping in &mappings {
                        let mut present = false;
                        for candidate in run_commands::candidate_paths(&mapping.reference) {
                            present |= entry_bytes(&store, &identity, candidate)?.is_some();
                            targets.insert(candidate.to_owned());
                        }
                        if !present {
                            return Err(format!("secret ref not found: {}", mapping.reference));
                        }
                    }
                    let targets: Vec<_> = targets.into_iter().collect();
                    let mut request = value_gate::ApprovalRequest::candidates(
                        symvault_core::gate::GateOperation::Run,
                        targets.clone(),
                    )
                    .statement("argv", command.join("\u{0}").into_bytes())
                    .statement(
                        "env",
                        mappings
                            .iter()
                            .map(|mapping| mapping.name.as_str())
                            .collect::<Vec<_>>()
                            .join("\u{0}")
                            .into_bytes(),
                    );
                    if let Some(first) = targets.first() {
                        request = request.path(first).reason("run");
                    }
                    // Design §5.6, `run` row: the argv is shown sanitised and
                    // every resolved reference is named, so the person approves
                    // the command they can see over the entries it will read
                    // (review S5-I2). Each part is clamped on its own line by the
                    // prompt, so a long command cannot push the entries away.
                    request = request.note(format!(
                        "Command: {}",
                        command
                            .iter()
                            .map(|part| symvault_core::gate::sanitize_display(
                                part,
                                symvault_core::gate::MAX_PATH_CHARS
                            ))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ));
                    request = request.note(format!(
                        "Reads: {}",
                        targets
                            .iter()
                            .map(|target| symvault_core::gate::sanitize_display(
                                target,
                                symvault_core::gate::MAX_PATH_CHARS
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                    let approval = value_gate::VaultApproval::new(&root, &store, &identity);
                    let call = approval
                        .authorize(&request)
                        .map_err(|error| value_gate::gate_failure(&root, error))?;
                    #[cfg(test)]
                    crate::release_fault_tests::before_read();
                    let entries =
                        run_commands::read_reference_candidates(&store, &identity, &reader, &call)?;
                    let references: Vec<_> = mappings
                        .iter()
                        .map(|mapping| mapping.reference.clone())
                        .collect();
                    let environment = run_commands::resolve_environment(mappings, |reference| {
                        let value =
                            run_commands::resolve_secret_ref_from_entries(&entries, reference)?;
                        reader
                            .charge_projected_bytes(value.len())
                            .map_err(|error| error.to_string())?;
                        Ok(value)
                    })?;
                    value_gate::record_release(&root, &approval, &call)?;
                    for reference in references {
                        emit_exposure_audit(&root, &reference, "");
                    }
                    environment
                };
                let timeout = timeout
                    .as_deref()
                    .map(session_commands::parse_ttl_override)
                    .transpose()?
                    .flatten();
                let redactions: Vec<_> = environment
                    .values
                    .values()
                    .map(|value| value.as_bytes().to_vec())
                    .collect();
                let execute = |proxy_environment: BTreeMap<String, String>| {
                    let mut values = environment.values.clone();
                    values.extend(proxy_environment);
                    run_commands::run_process_streaming(
                        run_commands::ProcessOptions {
                            command: &command,
                            environment: &values,
                            files: &std::collections::BTreeMap::new(),
                            extra_environment: &[],
                            generic_redaction: true,
                            passthrough: &passthrough,
                            working_directory: working_dir
                                .as_deref()
                                .filter(|path| !path.as_os_str().is_empty()),
                            timeout,
                            redactions: &redactions,
                            whitelist: run_commands::RUN_ENV_WHITELIST,
                        },
                        // #1623: forward each masked line while the child runs.
                        Arc::new(run_commands::StdioSink),
                    )
                };
                let result = if broker {
                    broker_commands::with_broker(
                        &root,
                        &store,
                        &identity,
                        broker_strict,
                        &cobra_usage::string_slice_flag(&broker_passthrough, &[]),
                        broker_templates,
                        execute,
                    )?
                } else {
                    // Go registers nothing for plain `run`; signals keep the
                    // runtime defaults (death by signal, SIGQUIT exits 2) and
                    // the started child is left running.
                    process_signals::install(None, None)?;
                    execute(BTreeMap::new())?
                };
                if result.timed_out {
                    return Err(format!(
                        "command timed out after {}",
                        run_commands::format_timeout(timeout.unwrap_or_default())
                    ));
                }
                // The child's output already streamed through `StdioSink` as
                // each masked line arrived (#1623); `result.stdout` stays the
                // bounded capture for callers that need it.
                if result.exit_code != 0 {
                    return Err(format!("command exited with code {}", result.exit_code));
                }
                Ok(())
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                && !error.starts_with(READ_PASSPHRASE_PREFIX)
                // A gate refusal printed its own sentence (slice S5).
                && !error.starts_with(REPORTED_PREFIX)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_execution_result(result)
        }
        Some(Command::Broker {
            addr,
            strict,
            passthrough,
            templates,
            ..
        }) => {
            let result = (|| {
                let templates = broker_commands::parse_templates("--templates", &templates)?;
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                require_initialized(&root)?;
                let identity = device::unlock_vault(&root)?;
                let store = symvault_store::Store::open_with_legacy_migration(&root, &identity)
                    .map_err(|error| error.to_string())?;
                broker_commands::run(
                    &root,
                    &store,
                    &identity,
                    &addr,
                    strict,
                    &cobra_usage::string_slice_flag(&passthrough, &[]),
                    templates,
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                && !error.starts_with(READ_PASSPHRASE_PREFIX)
                // A gate refusal printed its own sentence (slice S5).
                && !error.starts_with(REPORTED_PREFIX)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_execution_result(result)
        }
        Some(Command::Share {
            command: ShareCommand::Revoke { grant_id },
        }) => {
            let result = (|| {
                use symvault_store::sharing::{SHARE_STORE_FILE, ShareStore};
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let mut shares = ShareStore::read(root.join(SHARE_STORE_FILE))
                    .map_err(|error| format!("load share store: {error}"))?;
                let now = time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(|error| error.to_string())?;
                shares.revoke_at(&root, &grant_id, &now).map_err(|error| {
                    let message = match error {
                        symvault_store::StoreError::Config(message) => message,
                        error => error.to_string(),
                    };
                    format!("revoke share grant: {message}")
                })?;
                if !cli.quiet {
                    println!("Share grant {grant_id} revoked successfully.");
                }
                Ok(())
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Share {
            command:
                ShareCommand::List {
                    status,
                    from,
                    to,
                    path,
                    ..
                },
        }) => {
            let result = (|| {
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let format = if cli.json {
                    "json"
                } else {
                    cli.output.as_deref().unwrap_or("text")
                };
                share_commands::list(
                    &root,
                    format,
                    cli.quiet,
                    &status,
                    &from,
                    &to,
                    &path,
                    &mut io::stdout().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Approval { command }) => {
            let result = (|| {
                // Go (`cmd/approval.go`, `newApprovalDecideCmd`) checks the flags before the vault.
                if let ApprovalCommand::Decide { approve, deny, .. } = &command
                    && approve == deny
                {
                    return Err("exactly one of --approve or --deny is required".to_owned());
                }
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                require_initialized(&root)?;
                let format = if cli.json {
                    "json"
                } else {
                    cli.output.as_deref().unwrap_or("text")
                };
                match command {
                    ApprovalCommand::List { .. } => {
                        approval_commands::list(&root, format, cli.json, cli.quiet)
                    }
                    ApprovalCommand::Decide {
                        request_id,
                        approve,
                        deny,
                    } => approval_commands::decide(
                        &root,
                        &request_id,
                        approve,
                        deny,
                        format,
                        cli.json,
                        cli.quiet,
                    ),
                }
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Policy { command }) => {
            let result = (|| {
                let mut output = io::stderr().lock();
                match command {
                    PolicyCommand::Validate { file } => {
                        policy_commands::validate(&expand_policy_path(&file)?, &mut output)
                    }
                    PolicyCommand::Apply { file } => {
                        let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                        policy_commands::apply(&root, &expand_policy_path(&file)?, &mut output)
                    }
                    PolicyCommand::Remove { name } => {
                        let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                        policy_commands::remove(&root, &name, &mut output)
                    }
                    PolicyCommand::List { .. } => {
                        let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                        policy_commands::list(&root, &mut output)
                    }
                }
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command: AgentCommand::Whoami { output, .. },
        }) => {
            let result = (|| {
                let root = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let agent = std::env::var("SYMVAULT_AGENT").unwrap_or_default();
                agent_whoami_commands::whoami(
                    &root,
                    &agent,
                    output.as_deref().unwrap_or("text"),
                    &mut io::stdout().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command: AgentCommand::List { .. },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let home = cli_home_directory()?;
                let format = if cli.json {
                    "json"
                } else {
                    cli.output.as_deref().unwrap_or("text")
                };
                if matches!(format, "json" | "yaml") {
                    agent_list_commands::list(
                        &vault,
                        &home,
                        format,
                        cli.quiet,
                        &mut io::stdout().lock(),
                    )
                } else {
                    agent_list_commands::list(
                        &vault,
                        &home,
                        format,
                        cli.quiet,
                        &mut io::stderr().lock(),
                    )
                }
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Token {
                    command: AgentTokenCommand::List { name },
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_token_commands::list(&vault, &name, cli.quiet, &mut io::stdout().lock())
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Token {
                    command:
                        AgentTokenCommand::New {
                            name,
                            tools,
                            ttl,
                            label,
                        },
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_token_commands::new(
                    &vault,
                    &name,
                    cobra_usage::string_slice_flag(&tools, &["*"]),
                    &ttl,
                    &label,
                    cli.quiet,
                    &mut io::stdout().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Token {
                    command: AgentTokenCommand::Revoke { name, token_id },
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_token_commands::revoke(
                    &vault,
                    &name,
                    &token_id,
                    cli.quiet,
                    &mut io::stdout().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Token {
                    command:
                        AgentTokenCommand::Rotate {
                            name,
                            tools,
                            ttl,
                            label,
                        },
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_token_commands::rotate(
                    &vault,
                    &name,
                    cobra_usage::string_slice_flag(&tools, &["*"]),
                    &ttl,
                    &label,
                    cli.quiet,
                    &mut io::stdout().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Audit {
                    name,
                    limit,
                    since,
                    format,
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_audit_commands::view(
                    &vault,
                    &name,
                    limit,
                    &since,
                    &format,
                    &mut io::stdout().lock(),
                    &mut io::stderr().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command: AgentCommand::Doctor { name },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_doctor_commands::doctor(
                    &vault,
                    &name,
                    option_env!("SYMVAULT_VERSION").unwrap_or("dev"),
                    &mut io::stdout().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command: AgentCommand::Skill { command },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                match command {
                    Some(AgentSkillCommand::Export { output, args }) => {
                        if args.len() != 1 {
                            Err(format!("accepts 1 arg(s), received {}", args.len()))
                        } else {
                            agent_skill_commands::export(&vault, &args[0], output.as_deref())
                        }
                    }
                    Some(AgentSkillCommand::Refresh { args }) => {
                        if args.len() != 1 {
                            Err(format!("accepts 1 arg(s), received {}", args.len()))
                        } else {
                            agent_skill_commands::refresh(&vault, &args[0])
                        }
                    }
                    // The oracle prints the Cobra help here and exits 0. Cobra's
                    // help rendering is a documented non-goal of this port (same
                    // class as `symvault help`), so the exit status is matched and
                    // the help text stays empty.
                    None => Ok(()),
                }
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Install {
                    args,
                    auto_detect,
                    tier,
                    http,
                    dry_run,
                    skill_only,
                    config_only,
                    force,
                    quiet,
                    output,
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let home = cli_home_directory()?;
                let mut output_stream = io::stdout().lock();
                agent_install_commands::run(
                    &vault,
                    &home,
                    &args,
                    &agent_install_commands::InstallFlags {
                        auto_detect,
                        tier,
                        http,
                        dry_run,
                        skill_only,
                        config_only,
                        force,
                        quiet,
                        // The persistent `--json` overrides the format.
                        output: if cli.json { "json".to_owned() } else { output },
                    },
                    &mut output_stream,
                    &mut io::stderr().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Upgrade {
                    args,
                    tier,
                    dry_run,
                    yes,
                    reason,
                    rotate_token,
                    no_biometric,
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let stdin = io::stdin();
                agent_upgrade_commands::run(
                    &vault,
                    &args,
                    &agent_upgrade_commands::UpgradeFlags {
                        tier,
                        dry_run,
                        yes,
                        reason,
                        rotate_token,
                        no_biometric,
                    },
                    &mut stdin.lock(),
                    &mut io::stderr().lock(),
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command:
                AgentCommand::Uninstall {
                    name,
                    keep_skill,
                    keep_config,
                    yes,
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                agent_uninstall_commands::uninstall(
                    &vault,
                    &name,
                    &agent_uninstall_commands::Options {
                        keep_config,
                        keep_skill,
                        yes,
                    },
                )
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command: AgentCommand::Profile { command },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                let mut output_stream = io::stdout().lock();
                match command {
                    AgentProfileCommand::Edit { name } => agent_profile_commands::edit(
                        &vault,
                        &name,
                        None,
                        &mut output_stream,
                        &mut io::stderr().lock(),
                    ),
                    AgentProfileCommand::Show { name, output } => agent_profile_commands::show(
                        &vault,
                        &name,
                        output.as_deref(),
                        &mut output_stream,
                    ),
                    AgentProfileCommand::Export { name, output } => agent_profile_commands::export(
                        &vault,
                        &name,
                        output.as_deref().map(Path::new),
                        &mut output_stream,
                    ),
                }
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Agent {
            command: AgentCommand::Setup { .. },
        }) => deprecated_stubs::agent_setup(),
        Some(Command::Audit {
            command: Some(AuditCommand::RotateKey { .. }),
            ..
        }) => run_audit_rotate_key(cli.vault.as_deref(), cli._profile.as_deref()),
        Some(Command::Audit {
            command:
                Some(AuditCommand::Export {
                    agent,
                    action,
                    since,
                    failed,
                    output,
                    format,
                    verify_hmac,
                    redact_paths,
                    ..
                }),
            ..
        }) => run_audit_export(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            &audit_export_commands::Options {
                agent: &agent,
                action: &action,
                since: &since,
                failed_only: failed,
                redact_paths,
                format: &format,
            },
            verify_hmac,
            output.as_deref(),
        ),
        Some(Command::Audit {
            command: None,
            tail,
            audit_json,
            agent,
            since,
            failed,
            ..
        }) => run_audit(
            &agent,
            tail,
            &since,
            failed,
            cli.json || audit_json,
            cli.output.as_deref(),
        ),
        Some(Command::Export {
            format,
            mapping,
            yes,
        }) => run_export(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            &format,
            &mapping,
            // `--output ""` is the stdout default (fsutil.CreateSensitiveOutput).
            cli.output
                .as_deref()
                .filter(|output| !output.is_empty())
                .map(Path::new),
            yes,
            cli.quiet,
        ),
        Some(Command::StartupProfile {
            count, top, trace, ..
        }) => {
            let format = if cli.json {
                Some("json")
            } else {
                cli.output.as_deref()
            };
            if let Some(format) = format.filter(|format| *format != "text") {
                // Go prints this twice (cobra, then ExecuteRoot) — see
                // print_error_like_go.
                print_error_like_go(&format!(
                    "output format {format:?} is not supported by 'symvault startup-profile' (supported commands: admin config get, delete, device list, find, generate, get, list, mcp agent install, mcp agent list, recipients, remote, share, template generate)"
                ));
                ExitCode::from(9)
            } else {
                let trace = trace.as_deref().map(Path::new);
                match startup_profile_commands::run(count, top, trace) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        print_error_like_go(&error);
                        ExitCode::from(1)
                    }
                }
            }
        }
        Some(Command::Mcp { action, flags, .. }) => run_mcp_action(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            action,
            flags,
            false,
            cli.quiet,
        ),
        Some(Command::Serve { action, flags, .. }) => run_mcp_action(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            action,
            flags,
            true,
            cli.quiet,
        ),
        Some(Command::McpConfig { .. }) => deprecated_stub_message(DEPRECATED_MCP_CONFIG),
        Some(Command::McpTokenRotate { .. }) => {
            deprecated_stub_message(DEPRECATED_MCP_TOKEN_ROTATE)
        }
        Some(Command::Set {
            query,
            value,
            stdin_value,
            allow_empty,
            force,
            totp_secret,
            totp_issuer,
            totp_account,
        }) => run_set(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            &query,
            value,
            stdin_value,
            allow_empty,
            force,
            totp_secret,
            totp_issuer,
            totp_account,
            cli.quiet,
        ),
        Some(Command::Delete { path, yes }) => run_delete(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            &path,
            yes,
            cli.output.as_deref().unwrap_or("text"),
            cli.json,
            cli.quiet,
        ),
        Some(Command::Import {
            args,
            format,
            dry_run,
            prefix,
            skip_existing,
            overwrite,
            mapping,
            quarantine,
        }) => {
            // cobra Find: only the FIRST non-flag word can name a
            // subcommand, so `import file.csv review` is a parent call
            // with two args — validated here before any vault access.
            if args
                .first()
                .is_some_and(|arg| arg.to_str() == Some("review"))
            {
                run_import_review(
                    &args[1..],
                    cli.vault.as_deref(),
                    cli._profile.as_deref(),
                    overwrite,
                    cli.quiet,
                )
            } else if args.len() != 1 {
                let error = format!("accepts 1 arg(s), received {}", args.len());
                let _ = writeln!(io::stderr(), "Error: {error}");
                let _ = writeln!(io::stderr(), "Error: {error}");
                ExitCode::from(1)
            } else {
                run_import(
                    cli.vault.as_deref(),
                    cli._profile.as_deref(),
                    Path::new(&args[0]),
                    format.as_deref(),
                    dry_run,
                    &prefix,
                    skip_existing,
                    overwrite,
                    &mapping,
                    quarantine,
                    cli.quiet,
                )
            }
        }
        Some(Command::Version(_)) => {
            write_version(cli.output.as_deref().unwrap_or("text"), cli.json)
        }
        Some(Command::Lock { .. }) => {
            run_lock(cli.vault.as_deref(), cli._profile.as_deref(), cli.quiet)
        }
        Some(Command::Unlock { check, ttl, .. }) => run_unlock(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            check,
            ttl.as_deref(),
            // `--json` and `--output json` reach `unlock` only together with
            // `--check`; the output-format gate refuses every other combination
            // (docs/scripting-contract.md).
            cli.json || cli.output.as_deref() == Some("json"),
        ),
        Some(Command::Auth { command }) => match command {
            AuthCommand::Status { .. } => run_auth_status(
                cli.vault.as_deref(),
                cli._profile.as_deref(),
                cli.output.as_deref().unwrap_or("text"),
                cli.json,
                cli.quiet,
            ),
            AuthCommand::Set { method } => run_auth_set(
                cli.vault.as_deref(),
                cli._profile.as_deref(),
                &method,
                cli.quiet,
            ),
            AuthCommand::RotatePassphrase { reencrypt, yes, .. } => run_auth_rotate_passphrase(
                cli.vault.as_deref(),
                cli._profile.as_deref(),
                reencrypt,
                yes,
                cli.quiet,
            ),
        },
        Some(Command::Migrate {
            command: MigrateCommand::Paths,
        }) => {
            let result = (|| {
                let Ok(home) = cli_home_directory() else {
                    if !cli.quiet {
                        println!("No legacy path migration is needed.");
                    }
                    return Ok(());
                };
                let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
                let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
                let cache = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
                path_migration_commands::preview(
                    &home,
                    config.as_deref(),
                    data.as_deref(),
                    cache.as_deref(),
                    cli.quiet,
                    &mut io::stdout().lock(),
                )
                .map_err(|error| format!("preview path migration: {error}"))
            })();
            if let Err(error) = &result
                && !is_not_initialized(error)
                && !is_config_invalid(error)
                // A gate refusal printed its own sentence (slice S5/S6).
                && !is_reported(error)
            {
                let _ = writeln!(io::stderr(), "Error: {error}");
            }
            finish_vault_result(result)
        }
        Some(Command::Migrate {
            command: MigrateCommand::Pseudonymize { yes, .. },
        }) => run_migrate_pseudonymize(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            yes,
            cli.quiet,
        ),
        Some(Command::Migrate {
            command:
                MigrateCommand::Kdf {
                    yes,
                    allow_legacy_kdf,
                    ..
                },
        }) => run_migrate_kdf(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            yes,
            allow_legacy_kdf,
        ),
        Some(Command::Migrate {
            command: MigrateCommand::Pq { yes, dry_run, .. },
        }) => run_migrate_pq(cli.vault.as_deref(), cli._profile.as_deref(), yes, dry_run),
        Some(Command::Migrate {
            command: MigrateCommand::V4 { yes, dry_run, .. },
        }) => run_migrate_v4(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            yes,
            dry_run,
            cli.quiet,
        ),
        Some(Command::Migrate {
            command: MigrateCommand::Session { dry_run, .. },
        }) => run_migrate_session(
            cli.vault.as_deref(),
            cli._profile.as_deref(),
            dry_run,
            cli.quiet,
        ),
        Some(Command::Update { args }) => update_commands::run(
            &args,
            cli.output.as_deref().unwrap_or("text"),
            cli.json,
            cli.quiet,
        ),
        Some(Command::Dynamic {
            command: DynamicCommand::Generate { .. },
        }) => dynamic_commands::generate(cli.vault.as_deref(), cli._profile.as_deref()),
        Some(Command::Template {
            command:
                TemplateCommand::Generate {
                    kind,
                    output,
                    dry_run,
                    name,
                    prefix,
                    refs,
                },
        }) => {
            let result = (|| {
                let vault = resolve_vault(cli.vault.as_deref(), cli._profile.as_deref())?;
                require_initialized(&vault)?;
                let identity = device::unlock_vault(&vault)?;
                // Go returns these from RunE, so cobra and ExecuteRoot each
                // print the identical `Error:` line.
                let rendered = template_commands::generate_bytes(
                    &vault, &identity, &kind, &name, &prefix, &refs, dry_run,
                )
                .map_err(|error| {
                    // A gate refusal is already reported with its own exit class
                    // (§5.3); every other failure is Go's plain exit 1.
                    if error.starts_with(REPORTED_PREFIX) {
                        error
                    } else {
                        reported(1, &error, None)
                    }
                })?;
                // The rendered template carries the referenced values (F1 item e).
                if !dry_run {
                    emit_exposure_audit(&vault, "", "");
                }
                if let Some(path) = output {
                    symvault_sync::safeio::write_atomic(Path::new(&path), &rendered).map_err(
                        |error| reported(1, &format!("write output file: {error}"), None),
                    )?;
                    // `--output` is this command's own file flag, so it never
                    // selects the JSON report; only the persistent `--json` does.
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({"output_path": path, "dry_run": dry_run})
                        );
                    } else {
                        println!("Template written to: {path}");
                    }
                } else {
                    // Bytes, not text: a template may emit invalid UTF-8.
                    let mut stdout = io::stdout().lock();
                    let _ = stdout.write_all(&rendered);
                    let _ = stdout.write_all(b"\n");
                }
                Ok::<(), String>(())
            })();
            finish_vault_result(result)
        }
        Some(Command::Device { command }) => {
            let vault = match resolve_vault(cli.vault.as_deref(), cli._profile.as_deref()) {
                Ok(vault) => vault,
                Err(error) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    return ExitCode::from(1);
                }
            };
            let vault = vault.as_path();
            // Every device command fails inside its RunE, so cobra and the root
            // executor each print the error (`output-modes.json` freezes this for
            // accept, add, approval-pair, approval-revoke and revoke).
            let doubled_errors = true;
            let result = match command {
                DeviceCommand::Pair { .. } => device::pair(vault, cli.quiet),
                DeviceCommand::Join {
                    name,
                    pairing_file,
                    args,
                } => device::join(vault, &args, name, pairing_file, cli.quiet),
                DeviceCommand::Accept { args } => {
                    if args.len() != 1 {
                        Err(format!("accepts 1 arg(s), received {}", args.len()))
                    } else {
                        device::accept(vault, &args[0], cli.quiet)
                    }
                }
                DeviceCommand::List { .. } => device::list(
                    vault,
                    cli.output.as_deref().unwrap_or("text"),
                    cli.json,
                    cli.quiet,
                ),
                DeviceCommand::Add { pair, name, args } => device::add(vault, pair, &args, name),
                DeviceCommand::Revoke { yes, args } => {
                    if args.len() != 1 {
                        Err(format!("accepts 1 arg(s), received {}", args.len()))
                    } else {
                        require_initialized(vault)
                            .and_then(|()| device::revoke(vault, &args[0], yes, cli.quiet))
                    }
                }
                DeviceCommand::ApprovalList { .. } => device_approval::list(vault, cli.quiet),
                DeviceCommand::ApprovalPair {
                    host, start_server, ..
                } => (|| {
                    require_initialized(vault)?;
                    approval_commands::pair(
                        vault,
                        host.as_deref(),
                        start_server,
                        cli.quiet,
                        cli.json,
                    )
                })(),
                DeviceCommand::ApprovalRevoke { yes, args } => {
                    if args.len() != 1 {
                        Err(format!("accepts 1 arg(s), received {}", args.len()))
                    } else {
                        device_approval::revoke(vault, &args[0], yes, cli.quiet)
                    }
                }
            };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) if is_not_initialized(&error) => {
                    write_not_initialized(&error);
                    ExitCode::from(3)
                }
                // A failed passphrase read is an ExitLocked error in Go.
                Err(error) if error.starts_with(READ_PASSPHRASE_PREFIX) => {
                    report_failed_passphrase_read(&error, false).unwrap_or(ExitCode::from(4))
                }
                // A configuration that does not load or validate is `ExitConfigError`.
                Err(error) if error.starts_with(CONFIG_INVALID_PREFIX) => {
                    report_failed_passphrase_read(&error, false).unwrap_or(ExitCode::from(6))
                }
                // A gate refusal already wrote its sentence and carries its own
                // exit class (§6.6); the Go-doubled printing below must not
                // swallow the class or print the marker a second time.
                Err(error) if error.starts_with(REPORTED_PREFIX) => ExitCode::from(
                    error
                        .strip_prefix(REPORTED_PREFIX)
                        .and_then(|code| code.parse().ok())
                        .unwrap_or(5),
                ),
                Err(error) if doubled_errors => {
                    print_error_like_go(&error);
                    ExitCode::from(1)
                }
                Err(error) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    ExitCode::from(1)
                }
            }
        }
        Some(Command::Config {
            command: ConfigCommand::Validate { path, fix },
        }) => {
            let vault = match selected_vault(cli.vault.as_deref(), cli._profile.as_deref()) {
                Ok(vault) => vault,
                Err(error) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    return ExitCode::from(1);
                }
            };
            let path = match config::resolve_path(path, vault.as_deref()) {
                Ok(path) => path,
                Err(error) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    return ExitCode::from(1);
                }
            };
            let output = if cli.json {
                "json"
            } else {
                cli.output.as_deref().unwrap_or("text")
            };
            match config::validate(&path, fix, output, cli.quiet) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    print_error_like_go(&error);
                    let _ = writeln!(
                        io::stderr(),
                        "Run 'symvault doctor' to diagnose and fix configuration issues."
                    );
                    ExitCode::from(6)
                }
            }
        }
        Some(Command::Config {
            command: ConfigCommand::MigrateSecrets { json },
        }) => {
            // Design §5.9.2: the explicit form of the first-command rule. Key
            // names and phases only; never a value.
            let vault = match resolve_vault(cli.vault.as_deref(), cli._profile.as_deref()) {
                Ok(vault) => vault,
                Err(error) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    return ExitCode::from(1);
                }
            };
            let json = json || cli.json || cli.output.as_deref() == Some("json");
            match config_secret_migration::command(&vault, json, cli.quiet) {
                Ok(()) => ExitCode::SUCCESS,
                Err((code, message)) => {
                    let _ = writeln!(io::stderr(), "Error: {message}");
                    ExitCode::from(code)
                }
            }
        }
        Some(Command::Config { command }) => {
            let vault = match selected_vault(cli.vault.as_deref(), cli._profile.as_deref()) {
                Ok(vault) => vault,
                Err(error) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    return ExitCode::from(1);
                }
            };
            let (path, operation) = match command {
                ConfigCommand::Get { key, file, reveal } => {
                    let path = match config::resolve_path(file.map(Into::into), vault.as_deref()) {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = writeln!(io::stderr(), "Error: {error}");
                            return ExitCode::from(1);
                        }
                    };
                    (path, ConfigOperation::Get { key, reveal })
                }
                ConfigCommand::List { file } => {
                    let path = match config::resolve_path(file.map(Into::into), vault.as_deref()) {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = writeln!(io::stderr(), "Error: {error}");
                            return ExitCode::from(1);
                        }
                    };
                    (path, ConfigOperation::List)
                }
                ConfigCommand::Set { key, value, file } => {
                    let path = match config::resolve_path(file.map(Into::into), vault.as_deref()) {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = writeln!(io::stderr(), "Error: {error}");
                            return ExitCode::from(1);
                        }
                    };
                    (path, ConfigOperation::Set { key, value })
                }
                ConfigCommand::Validate { .. } => unreachable!("handled by the arm above"),
                ConfigCommand::MigrateSecrets { .. } => unreachable!("handled by its own arm"),
            };
            let result = match operation {
                ConfigOperation::Get { key, reveal } => config::get(
                    &path,
                    &key,
                    if cli.json {
                        "json"
                    } else {
                        cli.output.as_deref().unwrap_or("text")
                    },
                    cli.quiet,
                    reveal,
                ),
                ConfigOperation::List => config::list(&path, cli.quiet),
                ConfigOperation::Set { key, value } => config::set(&path, &key, &value, cli.quiet),
            };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(config::ConfigFailure::Plain(error)) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    ExitCode::from(6)
                }
                Err(config::ConfigFailure::Reference(error)) => {
                    // Design §5.9.2: an unresolvable `symvault://` reference is
                    // exit 1, never an empty value.
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    ExitCode::from(1)
                }
                Err(config::ConfigFailure::Locked(error)) => {
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    ExitCode::from(4)
                }
                Err(config::ConfigFailure::AgentVaultRequired(error)) => {
                    // Release macOS: refusal happens before any value gate
                    // prompt or config write (V-I2).
                    let _ = writeln!(io::stderr(), "Error: {error}");
                    ExitCode::from(6)
                }
                Err(config::ConfigFailure::Gate(error)) => {
                    // The sentence and the exit class were already written.
                    let code = error
                        .strip_prefix(REPORTED_PREFIX)
                        .and_then(|code| code.parse().ok())
                        .unwrap_or(5);
                    ExitCode::from(code)
                }
                Err(config::ConfigFailure::GoConfigBytes(error)) => {
                    print_error_bytes_like_go(&error);
                    let _ = writeln!(
                        io::stderr(),
                        "Run 'symvault doctor' to diagnose and fix configuration issues."
                    );
                    ExitCode::from(6)
                }
                Err(config::ConfigFailure::GoConfigError(error)) => {
                    print_error_like_go(&error);
                    let _ = writeln!(
                        io::stderr(),
                        "Run 'symvault doctor' to diagnose and fix configuration issues."
                    );
                    ExitCode::from(6)
                }
            }
        }
        None => ExitCode::SUCCESS,
    }
}

fn run_lock(explicit_vault: Option<&Path>, profile: Option<&str>, quiet: bool) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let runtime = runtime_session_manager();
        // Issue #1690: a failed session end is reported instead of the command
        // claiming a locked vault. It is collected, not returned early, so the
        // other two session holders are still ended.
        let mut failed_ends: Vec<String> = Vec::new();
        // Issue #1648: a hardened vault's session lives in the helper, so `lock`
        // ends it there (design §4.2.2). A stale legacy cache is still revoked
        // below; an unreadable state record must not make `lock` unreachable.
        if crate::hardened_session::required(&vault).unwrap_or(false)
            && let Err(error) = crate::hk_xpc::lock_sessions(&vault)
        {
            failed_ends.push(format!("cannot end the helper session: {}", error.reason()));
        }
        // The agent vault ends its own presence-free window (§4.5, C-2). A
        // missing item is success, so `lock` stays idempotent.
        if crate::hardened_agent::required(&vault).unwrap_or(false) {
            crate::hardened_agent::lock(&vault)?;
        }
        let output = session_commands::lock(&runtime.manager, &vault, quiet)?;
        if failed_ends.is_empty() {
            if !output.is_empty() {
                eprint!("{output}");
            }
            Ok(())
        } else {
            // A cached identity can outlive `lock` only with this signal: the
            // command fails so a script cannot read success as "sessions gone",
            // and the "Vault locked" line stays off.
            Err(format!(
                "{} (run 'symvault lock' again once the helper is reachable)",
                failed_ends.join("; ")
            ))
        }
    })();
    finish_session_result(result, false, 3)
}

fn run_add(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    mut options: add_commands::AddOptions,
    stdin_value: bool,
    stdin_totp_secret: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        if stdin_value || stdin_totp_secret {
            let stdin = io::stdin();
            let mut input = io::BufReader::new(stdin.lock());
            let (value, totp_secret) =
                add_commands::read_stdin_values(&mut input, stdin_value, stdin_totp_secret)
                    .map_err(|error| reported(1, &error, None))?;
            if value.is_some() {
                options.value = value;
            }
            if let Some(totp_secret) = totp_secret {
                options.totp_secret = totp_secret;
            }
        }
        let path = options.path.clone();
        // Go returns every `add` failure from `RunE`, so cobra and
        // `ExecuteRoot` both print it (doubled `Error:` line). The exit status
        // is 1, except for the empty sensitive value, a CLIError with
        // ExitInvalidInput (9) in `cmd/crud/add.go`.
        add_commands::add(&vault, &identity, &options).map_err(|error| {
            let code = if error.starts_with("cannot set empty value for sensitive field") {
                9
            } else {
                1
            };
            reported(code, &error, None)
        })?;
        if !quiet {
            println!("Entry created: {path}");
        }
        Ok::<(), String>(())
    })();
    finish_vault_result_doubled_exit3(result)
}

fn run_verify(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    rebuild: bool,
    rebuild_only: bool,
    _quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        verify_commands::verify(&vault, &identity, rebuild, rebuild_only, &mut io::stderr())
    })();
    // Go returns every failure from `RunE`: cobra and `ExecuteRoot` each print it.
    finish_vault_result_doubled_exit3(result)
}

#[allow(clippy::too_many_arguments)]
fn run_doctor(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    no_network: bool,
    strict: bool,
    only: Vec<String>,
    exclude: Vec<String>,
    fix: bool,
    fix_dry_run: bool,
    quick: bool,
    output_format: Option<&str>,
    json: bool,
    quiet: bool,
) -> ExitCode {
    let vault_dir =
        resolve_vault(explicit_vault, profile).unwrap_or_else(|_| PathResolver::new().data_dir);
    let opts = doctor_commands::DoctorOptions {
        no_network,
        quick,
        quiet,
        only,
        exclude,
    };

    let mut results = doctor_commands::run_checks(&vault_dir, &opts);

    // §4.2.6 / P-B: a signed release binary also reports a symvault outside
    // the wrapper and any second copy in a Cellar or formula directory. These
    // rows are exposure-only; debug fixtures never see them.
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    for (id, message) in symvault_hk::doctor_findings() {
        results.push(doctor_commands::DoctorResult::new(
            id.clone(),
            id,
            doctor_commands::Status::Fail,
            message,
            false,
        ));
    }

    if let Some(format) = output_format
        && format != "text"
    {
        let _ = writeln!(
            io::stderr(),
            "Error: output format {format:?} is not supported by 'symvault doctor' (supported commands: admin config get, delete, device list, find, generate, get, list, mcp agent install, mcp agent list, recipients, remote, share, template generate)"
        );
        return ExitCode::from(9);
    }

    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    if let Err(err) = doctor_commands::apply_fixes(&mut results, fix, fix_dry_run, &mut stderr) {
        let _ = writeln!(io::stderr(), "Error: {err}");
        return ExitCode::from(1);
    }

    if json {
        if let Err(err) = doctor_commands::render_json(&vault_dir, &results, &mut stdout) {
            let _ = writeln!(io::stderr(), "Error: {err}");
            return ExitCode::from(1);
        }
    } else if let Err(err) = doctor_commands::render_text(&vault_dir, &results, &mut stderr) {
        let _ = writeln!(io::stderr(), "Error: {err}");
        return ExitCode::from(1);
    }

    if strict {
        let sc = doctor_commands::score(&results);
        if sc.fail > 0 {
            let _ = writeln!(io::stderr(), "Error: {} check(s) failed", sc.fail);
            return ExitCode::from(8);
        }
        if sc.warn > 0 {
            let _ = writeln!(io::stderr(), "Error: {} warning(s)", sc.warn);
            return ExitCode::from(7);
        }
    } else if doctor_commands::score(&results).fail > 0 {
        // Addendum r9.1 (A9): a failed check is a non-zero process status even
        // without `--strict`, and warnings alone stay 0. H1 step 7 greps the
        // `keychain_hardening: ok` row and treats the status as authoritative,
        // so an exit 0 with a `FAIL` row would be a false success.
        let sc = doctor_commands::score(&results);
        let _ = writeln!(io::stderr(), "Error: {} check(s) failed", sc.fail);
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

fn cli_home_directory() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "cannot determine home directory".to_owned())
}

fn run_remote_status(
    explicit: Option<&Path>,
    profile: Option<&str>,
    format: &str,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit, profile)?;
        require_initialized(&vault)?;
        let home = cli_home_directory()?;
        remote_commands::status(
            &vault,
            &home,
            format,
            quiet,
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        )
    })();
    finish_vault_result(result)
}

fn run_profile(command: &ProfileCommand, vault: Option<&Path>, quiet: bool) -> ExitCode {
    let result = (|| {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "cannot determine home directory".to_owned())?;
        let mut output = io::stdout().lock();
        match command {
            ProfileCommand::List => profile_commands::list(&home, quiet, &mut output),
            ProfileCommand::Add { name } => profile_commands::add(
                &home,
                name,
                &vault.map(|path| path.to_string_lossy()).unwrap_or_default(),
                quiet,
                &mut output,
            ),
            ProfileCommand::Use { name } => {
                profile_commands::use_profile(&home, name, quiet, &mut output)
            }
        }
    })();
    // Go reports profile command errors through both Cobra and main.
    if let Err(error) = &result
        && !is_not_initialized(error)
        && !is_config_invalid(error)
    {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_vault_result(result)
}

fn run_audit_export(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    options: &audit_export_commands::Options<'_>,
    verify_hmac: bool,
    output: Option<&str>,
) -> ExitCode {
    let result = (|| {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "cannot determine home directory".to_owned())?;
        let mut rendered = Vec::new();
        let result = if verify_hmac {
            let vault = resolve_vault(explicit_vault, profile)?;
            let runtime = runtime_session_manager();
            let keyring = runtime
                .keyring
                .as_deref()
                .ok_or_else(|| "audit keyring unavailable".to_owned())?;
            let key = symvault_store::audit::load_or_create_key_with_keyring(&vault, keyring)
                .map_err(|error| format!("load HMAC key: {error}"))?;
            let kid = key.fingerprint();
            let keys = BTreeMap::from([(kid.clone(), key)]);
            audit_export_commands::export_with_keys(
                &home,
                options,
                true,
                &keys,
                &kid,
                &mut rendered,
            )?
        } else {
            audit_export_commands::export(&home, options, &mut rendered)?
        };
        if let Some(output) = output.filter(|value| !value.is_empty()) {
            let path = Path::new(output);
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                symvault_sync::safeio::create_dir_all(parent)
                    .map_err(|error| format!("create output directory: {error}"))?;
            }
            symvault_sync::safeio::write_atomic(path, &rendered)
                .map_err(|error| format!("create output file: {error}"))?;
        } else {
            io::stdout()
                .lock()
                .write_all(&rendered)
                .map_err(|error| error.to_string())?;
        }
        let mut summary = io::stderr().lock();
        write!(summary, "Exported {} audit entries", result.total)
            .map_err(|error| error.to_string())?;
        if result.verified > 0 || result.tampered > 0 {
            write!(
                summary,
                " (verified: {}, legacy: {}, tampered: {})",
                result.verified, result.legacy, result.tampered
            )
            .map_err(|error| error.to_string())?;
        }
        writeln!(summary).map_err(|error| error.to_string())
    })();
    if let Err(error) = &result
        && !is_not_initialized(error)
        && !is_config_invalid(error)
    {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_vault_result(result)
}

fn run_audit(
    agent: &str,
    tail: i64,
    since: &str,
    failed: bool,
    audit_json: bool,
    output_format: Option<&str>,
) -> ExitCode {
    let result = (|| {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "cannot determine home directory".to_owned())?;
        let json = audit_json || output_format == Some("json");
        if json {
            let stdout = io::stdout();
            let mut output = stdout.lock();
            audit_commands::view(&home, agent, tail, since, failed, true, &mut output)?;
        } else {
            let stderr = io::stderr();
            let mut output = stderr.lock();
            audit_commands::view(&home, agent, tail, since, failed, false, &mut output)?;
        }
        Ok::<(), String>(())
    })();
    finish_vault_result(result)
}

fn run_audit_rotate_key(explicit_vault: Option<&Path>, profile: Option<&str>) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        let runtime = runtime_session_manager();
        let keyring = runtime
            .keyring
            .as_deref()
            .ok_or_else(|| "audit keyring unavailable".to_owned())?;
        let (new_key, archive_path) =
            symvault_store::audit::rotate_key_with_keyring(&vault, keyring)
                .map_err(|error| format!("rotate HMAC key: {error}"))?;
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "New key: {} (first 4 bytes)", new_key.preview_hex())
            .map_err(|error| error.to_string())?;
        match &archive_path {
            None => writeln!(
                stderr,
                "HMAC key bootstrapped — no previous key existed, so no archive file was written."
            ),
            Some(path) => writeln!(stderr, "HMAC key rotated successfully.")
                .and_then(|()| writeln!(stderr, "Old key archived to: {}", path.display())),
        }
        .map_err(|error| error.to_string())?;
        writeln!(
            stderr,
            "A new audit log will be started on the next audit write."
        )
        .map_err(|error| error.to_string())?;
        Ok::<(), String>(())
    })();
    if let Err(error) = &result
        && !is_not_initialized(error)
        && !is_config_invalid(error)
    {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_vault_result(result)
}

fn run_auth_set(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    method: &str,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        // Go validates the method argument before resolving the vault; match
        // that order so an invalid argument never depends on vault state.
        let method = AuthMethod::parse(method).map_err(|error| match error {
            symvault_core::config::ConfigError::Invalid(msg) => msg,
            other => other.to_string(),
        })?;
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let config_path = vault.join("config.yaml");
        let mut config =
            Config::load(&config_path).map_err(|error| format!("load config: {error}"))?;
        match method {
            AuthMethod::Passphrase => {
                config
                    .set_auth_method(method.as_str())
                    .map_err(|error| error.to_string())?;
                config
                    .save_to(&config_path)
                    .map_err(|error| format!("save config: {error}"))?;
                #[cfg(target_os = "macos")]
                {
                    let runtime = runtime_session_manager();
                    if let Err(error) = session_commands::clear_touch_id_passphrase(
                        &vault,
                        touch_id_items(&runtime).as_ref(),
                    ) {
                        eprintln!("Warning: {error}");
                    }
                }
                if !quiet {
                    println!("Auth method set to passphrase");
                }
            }
            AuthMethod::Touchid => {
                // Issue #1648 round 2: a hardened vault (main or agent) already
                // unlocks through Touch ID / DP. Saving the L4 item
                // `symvault-biometric:<vault>|passphrase` would recreate a
                // legacy login-keychain class before anything else is written.
                if crate::hardened_session::state_hardened(&vault)? {
                    return Err(
                        "auth set touchid does not apply to a hardened vault: its unlock already requires Touch ID, and the legacy symvault-biometric login-keychain item must not be recreated (#1648)"
                            .to_owned(),
                    );
                }
                if !touch_id_available() {
                    return Err(
                        "touch ID is not available in this Symaira Vault build or on this Mac"
                            .to_owned(),
                    );
                }
                #[cfg(target_os = "macos")]
                {
                    let runtime = runtime_session_manager();
                    let config_bytes =
                        fs::read(&config_path).map_err(|error| format!("read config: {error}"))?;
                    let identity_bytes = fs::read(vault.join("identity.age"))
                        .map_err(|error| format!("read identity: {error}"))?;
                    let _ = &config_bytes;
                    let passphrase = passphrase_for_biometric_setup(&vault, &runtime)?;
                    identity_error::open_identity(&vault, &identity_bytes, passphrase.as_bytes())
                        .map_err(|error| format!("open vault: {error}"))?;
                    session_commands::save_touch_id_passphrase(
                        &vault,
                        touch_id_items(&runtime).as_ref(),
                        passphrase.as_bytes(),
                    )
                    .map_err(|error| format!("save Touch ID unlock item: {error}"))?;
                    config
                        .set_auth_method(method.as_str())
                        .map_err(|error| error.to_string())?;
                    config
                        .save_to(&config_path)
                        .map_err(|error| format!("save config: {error}"))?;
                    if !quiet {
                        println!("Auth method set to touchid");
                    }
                }
                #[cfg(not(target_os = "macos"))]
                unreachable!("touch_id_available() is always false on this platform");
            }
        }
        Ok::<(), String>(())
    })();
    if let Err(error) = &result {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_vault_result_exit_1(result)
}

fn run_auth_rotate_passphrase(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    reencrypt: bool,
    yes: bool,
    quiet: bool,
) -> ExitCode {
    // Decision B: on a macOS build with a DP backend, a completed vault uses
    // the HK2 R0–R9 engine; a partially migrated vault refuses; every other
    // vault keeps the shipping Go-compatible path below unchanged.
    #[cfg(target_os = "macos")]
    {
        if let Ok(vault) = resolve_vault_quiet(explicit_vault, profile) {
            // M-1: an unreadable state record must refuse, not be treated as
            // a pre-cutover vault (which would read legacy material).
            let state = match symvault_hk::read_state(&vault) {
                Ok(state) => state,
                Err(error) => return hk_refusal(error),
            };
            match hardened_rotation::rotation_branch(
                state.as_ref(),
                cfg!(target_os = "macos"),
                hardened_rotation::hardening_platform(),
            ) {
                hardened_rotation::RotationBranch::Refuse => {
                    return hk_refusal(symvault_hk::HkError::new(
                        symvault_hk::Code::HardeningMigrationRequired,
                    ));
                }
                hardened_rotation::RotationBranch::Hardened => {
                    return hardened_rotation::run_cli(
                        &vault,
                        state.expect("hardened branch requires a state record"),
                        yes,
                        quiet,
                    );
                }
                hardened_rotation::RotationBranch::Legacy => {}
            }
        }
    }
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let config_path = vault.join("config.yaml");
        let mut config =
            Config::load(&config_path).map_err(|error| format!("load config: {error}"))?;
        let identity_path = vault.join("identity.age");
        let original = fs::read(&identity_path)
            .map_err(|error| format!("cannot read current passphrase: {error}"))?;

        let old_passphrase = session_input::read_passphrase("Current passphrase: ")
            .map_err(|error| format!("cannot read current passphrase: {error}"))?;
        let identity = identity_error::open_identity(&vault, &original, old_passphrase.as_bytes())
            .map_err(|error| format!("current passphrase is incorrect: {error}"))?;

        device::open_unlocked_vault(&vault, &identity)
            .map_err(|error| format!("current passphrase is incorrect: {error}"))?;

        let new_passphrase =
            session_input::read_passphrase("New passphrase (minimum 12 characters): ")
                .map_err(|error| format!("cannot read new passphrase: {error}"))?;
        if new_passphrase.len() < 12 {
            return Err("passphrase must be at least 12 characters".to_owned());
        }
        let confirmation = session_input::read_passphrase("Confirm new passphrase: ")
            .map_err(|error| format!("cannot read confirmation: {error}"))?;
        if *new_passphrase != *confirmation {
            return Err("passphrases do not match".to_owned());
        }
        if *old_passphrase == *new_passphrase {
            return Err("new passphrase must be different from the current passphrase".to_owned());
        }

        if !yes {
            eprint!("Change vault passphrase? (y/N): ");
            io::stderr().flush().map_err(|error| error.to_string())?;
            let mut answer = String::new();
            if io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("read confirmation: {error}"))?
                == 0
                && answer.is_empty()
            {
                return Err("read confirmation: EOF".to_owned());
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Canceled");
                return Ok::<(), String>(());
            }
        }

        // Go's rotate-passphrase always re-encrypts the identity with scrypt
        // (never argon2id), even when the identity was previously migrated.
        // That is the pinned oracle contract, not a Rust simplification.
        let replacement =
            encrypt_identity_scrypt(&identity, &SecretBytes::new(new_passphrase.as_bytes()), 0)
                .map_err(|error| format!("save identity with new passphrase: {error}"))?;
        symvault_sync::safeio::write_atomic(&identity_path, &replacement)
            .map_err(|error| format!("save identity with new passphrase: {error}"))?;

        if reencrypt {
            let recipients = device::get_all_recipients_for_encryption(&vault, &identity)
                .map_err(|error| format!("get recipients for re-encryption: {error}"))?;
            device::reencrypt_all_entries(&vault, &identity, &recipients)
                .map_err(|error| format!("re-encrypt entries: {error}"))?;
        }

        let runtime = runtime_session_manager();
        let vault_string = vault
            .to_str()
            .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
        // Issue #1647 / D8: the session this command refreshes has the same
        // eight-hour maximum and no idle lock as `unlock`.
        let (ttl, max_lifetime) = session_commands::session_lifetime();
        // Session-cache refresh is best-effort here, matching Go's warn-only
        // handling in rotate-passphrase (unlike `unlock`, where it is fatal).
        // Issue #1648 round 2: a hardened vault never writes these legacy
        // classes, also not from the Go-compatible body a debug build still
        // reaches when it has no DP store (the signed build uses the engine).
        let legacy_writes_allowed =
            !crate::hardened_session::state_hardened(&vault).unwrap_or(true);
        if legacy_writes_allowed {
            if let Err(error) = runtime.manager.save_passphrase(
                vault_string,
                new_passphrase.as_bytes(),
                ttl,
                max_lifetime,
            ) {
                eprintln!("Warning: could not update session cache: {error}");
            }
            let identity_string = symvault_crypto::identity_string(&identity);
            let _ = runtime.manager.save_identity(
                vault_string,
                identity_string.as_bytes(),
                ttl,
                max_lifetime,
            );
        }

        #[cfg(target_os = "macos")]
        if legacy_writes_allowed
            && config.effective_auth_method() == AuthMethod::Touchid
            && let Err(error) = session_commands::save_touch_id_passphrase(
                &vault,
                touch_id_items(&runtime).as_ref(),
                new_passphrase.as_bytes(),
            )
        {
            eprintln!("Warning: could not update Touch ID unlock: {error}");
        }

        let vault_config = config.vault.get_or_insert_with(VaultConfig::default);
        vault_config.last_rotated = Some(GoTime::now().to_rfc3339_nano());
        config
            .save_to(&config_path)
            .map_err(|error| format!("save config: {error}"))?;

        // Git auto-commit is best-effort in Go: absence of a repo is silent,
        // any other failure is a warning, never a rotation failure. Rotation
        // names no paths and relies on the S15 commit allow-list (design
        // §5.9.1; addendum r9.1 A2): identity.age, entries/**, manifest.age and
        // versions/** only — never config.yaml, a conflict copy or runtime
        // state, which is what S0-1d caught `git add --all -- .` staging.
        match GitRepository::open(&vault) {
            Ok(repo) => {
                if let Err(error) = repo.commit(CommitOptions {
                    message: "Rotate vault passphrase".to_owned(),
                    ..CommitOptions::default()
                }) {
                    eprintln!("Warning: git auto-commit failed: {error}");
                }
            }
            Err(GitError::InvalidPath(_)) => {}
            Err(error) => eprintln!("Warning: git auto-commit failed: {error}"),
        }

        if let Some(keyring) = runtime.keyring.as_deref()
            && let Ok(mut logger) = symvault_store::audit::open_with_keyring(
                "symvault",
                &vault,
                keyring,
                symvault_store::audit::RotationConfig::default(),
            )
        {
            let _ = logger.append(symvault_store::audit::LogEntry {
                timestamp: export_commands::go_timestamp_seconds(),
                // Go's audit.New("symvault", ...) names the file; the entry
                // itself never sets Agent, so the record's agent is empty.
                agent: String::new(),
                action: "rotate-passphrase".to_owned(),
                ok: true,
                ..symvault_store::audit::LogEntry::default()
            });
        }

        if !quiet {
            println!("Passphrase rotated successfully.");
        }
        Ok::<(), String>(())
    })();
    if let Err(error) = &result {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_vault_result_exit_1(result)
}

fn run_file(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    command: FileCommand,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        // Go validates and reads the source of `file add` before it resolves the vault.
        let source_file = match &command {
            FileCommand::Add {
                field,
                source,
                max_size,
                ..
            } => Some(
                file_commands::read_source(field, Path::new(source), *max_size)
                    .map_err(|(code, message)| reported(code, &message, None))?,
            ),
            _ => None,
        };
        // Go (`cmd/file/get.go`, `runFileGet`) demands a non-empty `--out` before the vault.
        if matches!(&command, FileCommand::Get { out, .. } if out.as_deref().is_none_or(str::is_empty))
        {
            return Err(reported(9, "--out is required", None));
        }
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        // `file get` and `file use` release an attachment: one approval per
        // command, before the entry is decrypted (design §5.1 `file_export` /
        // `file_use`). The manifest binds the entry named by the query; a field
        // the query does not name is resolved after the grant (§5.6).
        let attachment_gate = |query: &str,
                               field: &str,
                               operation: symvault_core::gate::GateOperation|
         -> Result<file_commands::AttachmentRead, String> {
            let (path, embedded_field) = file_commands::split_path_field(query);
            let field = if embedded_field.is_empty() {
                field.to_owned()
            } else {
                embedded_field
            };
            let store = symvault_store::Store::open_with_legacy_migration(&vault, &identity)
                .map_err(|error| error.to_string())?;
            // A path with no ciphertext is a read failure, not an approval
            // request: report it in the reader's own words so the arm's
            // existing mapping keeps Go's exit class (`not found`, 2).
            if store
                .ciphertext(&path, &identity)
                .map_err(|error| error.to_string())?
                .is_none()
            {
                return Err(format!("cannot read entry: entry not found: {path}"));
            }
            let mut request = value_gate::ApprovalRequest::single(operation, &path).path(&path);
            if !field.is_empty() {
                request = request.field(&field);
            }
            let approval = value_gate::VaultApproval::new(&vault, &store, &identity);
            let call = approval
                .authorize(&request)
                .map_err(|error| value_gate::gate_failure(&vault, error))?;
            #[cfg(test)]
            crate::release_fault_tests::before_read();
            let attachment =
                file_commands::read_attachment(&store, &identity, &call, &path, &field)?;
            // Audit only after the approved read and before file/child output.
            value_gate::record_release(&vault, &approval, &call)?;
            Ok(attachment)
        };
        match command {
            FileCommand::Add {
                path,
                field,
                source,
                secret_type,
                shred,
                ..
            } => {
                let source_file = source_file.ok_or("file add lost its source")?;
                let result = file_commands::add(
                    &vault,
                    &identity,
                    &file_commands::AddOptions {
                        path,
                        field,
                        source: PathBuf::from(source),
                        secret_type,
                        shred,
                    },
                    source_file,
                )?;
                if !quiet {
                    println!(
                        "Attached {} to {}#{} ({} bytes, sha256:{})",
                        result.filename, result.path, result.field, result.size, result.sha256
                    );
                    if result.shredded {
                        println!("Shredded source file: {}", result.source.display());
                    }
                }
            }
            FileCommand::Get { query, field, out } => {
                let output = PathBuf::from(out.ok_or_else(|| "--out is required".to_owned())?);
                let result = match attachment_gate(
                    &query,
                    field.as_deref().unwrap_or_default(),
                    symvault_core::gate::GateOperation::FileExport,
                ) {
                    Ok(attachment) => {
                        file_commands::get(attachment, &output).map_err(report_file_error)
                    }
                    Err(error) => Err(report_file_error(error)),
                }?;
                // The attachment left as a plaintext file (F1 item e).
                emit_exposure_audit(&vault, &result.path, &result.field);
                if !quiet {
                    println!(
                        "Exported {}#{} to {} ({} bytes)",
                        result.path,
                        result.field,
                        result.output.display(),
                        result.size
                    );
                }
            }
            FileCommand::Use {
                query,
                field,
                as_name,
                timeout,
                command,
            } => {
                let timeout = timeout
                    .as_deref()
                    .map(session_commands::parse_ttl_override)
                    .transpose()?
                    .flatten();
                // Kept for the exposure-audit row: `UseOptions` consumes them.
                let (audit_path, audit_field) = (query.clone(), field.clone().unwrap_or_default());
                let gate = attachment_gate(
                    &query,
                    field.as_deref().unwrap_or_default(),
                    symvault_core::gate::GateOperation::FileUse,
                );
                let result = match gate {
                    Err(error) => Err(error),
                    Ok(attachment) => file_commands::use_attachment(
                        attachment,
                        &file_commands::UseOptions {
                            as_name: as_name.unwrap_or_default(),
                            timeout,
                            command,
                        },
                    ),
                };
                let result = match result {
                    Err(error) if error.starts_with("cannot read entry: entry not found: ") => {
                        return Err(reported(
                            2,
                            &format!("{error}: entry not found"),
                            Some("Try: symvault find <search-term>"),
                        ));
                    }
                    other => other.map_err(report_file_error)?,
                };
                // The attachment was materialised for the child command (F1 item e).
                emit_exposure_audit(&vault, &audit_path, &audit_field);
                if !result.timed_out {
                    print!("{}", result.stdout);
                    eprint!("{}", result.stderr);
                }
                if result.exit_code != 0 {
                    return Err(reported(
                        1,
                        &format!("command exited with code {}", result.exit_code),
                        None,
                    ));
                }
            }
        }
        Ok::<(), String>(())
    })();
    finish_vault_result(result)
}

/// `symvault setup`: the Go command refuses to start without a terminal on
/// stdin, then hands the vault directory `cli.GetVaultDir()` resolves to
/// (the resolver's data directory when resolution fails) to the wizard.
fn run_setup(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    keep_on_error: bool,
    no_resume: bool,
) -> ExitCode {
    if !setup_wizard::stdin_is_terminal() {
        print_error_like_go(setup_wizard::NON_TTY_ERROR);
        return ExitCode::from(1);
    }
    let vault_dir = resolve_vault(explicit_vault, profile)
        .unwrap_or_else(|_| PathResolver::new().data_dir)
        .to_string_lossy()
        .into_owned();
    let environment = setup_wizard::Environment {
        // Go asks `session.BiometricAvailable()` with no CI gate. The only
        // exception is the explicit test hook `SYMVAULT_TEST_TOUCH_ID=unavailable`:
        // it lets the differential tests compare against a no-cgo Go oracle,
        // which can never see Touch ID, without reaching the host's biometrics.
        touch_id_available: std::env::var("SYMVAULT_TEST_TOUCH_ID").as_deref() != Ok("unavailable")
            && touch_id_available(),
        save_touch_id: Box::new(|vault, passphrase| {
            #[cfg(target_os = "macos")]
            {
                let runtime = runtime_session_manager();
                session_commands::save_touch_id_passphrase(
                    vault,
                    touch_id_items(&runtime).as_ref(),
                    passphrase,
                )
                .map_err(|error| error.to_string())
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (vault, passphrase);
                Err("touch ID is not available in this Symaira Vault build".to_owned())
            }
        }),
    };
    match setup_wizard::run(&vault_dir, keep_on_error, no_resume, environment) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            print_error_like_go(&message);
            ExitCode::from(1)
        }
    }
}

/// N-C1/N-M9: one init flow shared by production and the regression tests.
/// The creation lock ends before `bootstrap` runs, so the migration engine can
/// take the same `.lock`. A failed bootstrap removes the freshly created
/// artifacts instead of leaving a vault that a second `init` cannot repair.
pub fn init_create_and_bootstrap(
    vault: &Path,
    secret: &SecretBytes,
    bootstrap: impl FnOnce(&Path) -> symvault_hk::HkResult<()>,
) -> Result<symvault_crypto::Identity, String> {
    init_create_and_bootstrap_with(
        vault,
        secret,
        symvault_crypto::KeyFamily::MlKem768X25519,
        bootstrap,
    )
}

/// [`init_create_and_bootstrap`] for an explicit recipient family (ADR 0005).
pub fn init_create_and_bootstrap_with(
    vault: &Path,
    secret: &SecretBytes,
    family: symvault_crypto::KeyFamily,
    bootstrap: impl FnOnce(&Path) -> symvault_hk::HkResult<()>,
) -> Result<symvault_crypto::Identity, String> {
    symvault_hk::create_and_bootstrap(
        vault,
        || {
            let identity = {
                let lock = vault_commands::lock_for_init(vault)?;
                let identity =
                    vault_commands::initialize_locked_with(vault, &lock, secret, family)?;
                // No recipient file is written: Go `init` does not create one,
                // and the frozen process recordings reject extra files. Fresh
                // bootstrap uses `NewVaultCanary`, which only verifies that
                // identity.age is readable and non-empty, parses as an identity
                // and yields a non-empty recipient after
                // `identity_from_passphrase` decrypts it with this passphrase;
                // it is not an authentication of the envelope.
                identity
            };
            Ok(identity)
        },
        |path| bootstrap(path).map_err(|error| error.reason().to_owned()),
        |path| {
            // R4-M3: a failure after cutover can leave DP gate items while the
            // state record is removed by the shared file rollback. Clean them
            // in the same envelope. Debug builds have no real keychain here;
            // the keychain cleanup itself is covered by HK creation tests.
            #[cfg(all(target_os = "macos", not(debug_assertions)))]
            {
                symvault_hk::delete_gate_material(&symvault_hk::macos::SecurityKeychain, path)
                    .failed
            }
            #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
            let _ = path;
            #[cfg(not(all(target_os = "macos", not(debug_assertions))))]
            Vec::<String>::new()
        },
    )
}

/// §5.7 / §4.4.5a: `symvault init ~/.symvault-agent` creates an agent vault
/// without an extra flag. An explicit hidden flag wins for any other path, but
/// the two canonical vault paths cannot be relabelled: an agent kind on the
/// main vault would produce an unattended main vault (V-I3). All comparisons
/// use realpaths so symlinks and `..` cannot smuggle a canonical path through.
/// V-m2: `hardening migrate` reuses this same decision for the record-less
/// first write; no second path rule is kept there.
pub(crate) fn init_vault_kind_with(
    home: &Path,
    vault: &Path,
    explicit: Option<&str>,
) -> Result<symvault_hk::VaultKind, String> {
    let real = crate::config::canonicalized_path(vault);
    let main = crate::config::canonicalized_path(&home.join(".symvault"));
    let agent = crate::config::canonicalized_path(&home.join(".symvault-agent"));
    match explicit {
        Some("agent") if real == main => Err(
            "--vault-kind agent is refused on the canonical main vault (~/.symvault); \
             use a separate vault such as ~/.symvault-agent"
                .to_owned(),
        ),
        Some("main") if real == agent => Err(
            "--vault-kind main is refused on the canonical agent vault (~/.symvault-agent)"
                .to_owned(),
        ),
        Some("agent") => Ok(symvault_hk::VaultKind::Agent),
        Some("main") => Ok(symvault_hk::VaultKind::Main),
        _ if real == agent => Ok(symvault_hk::VaultKind::Agent),
        _ => Ok(symvault_hk::VaultKind::Main),
    }
}

fn init_vault_kind(vault: &Path, explicit: Option<&str>) -> Result<symvault_hk::VaultKind, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    init_vault_kind_with(&home, vault, explicit)
}

fn run_init(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    positional_vault: Option<&Path>,
    auth: &str,
    vault_kind: Option<&str>,
    recipient_type: Option<&str>,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        // ADR 0005: hybrid ML-KEM-768 + X25519 recipients are the default for
        // a new vault; `x25519` is the documented compatibility path.
        let family = match recipient_type {
            None | Some("hybrid" | "mlkem768x25519") => symvault_crypto::KeyFamily::MlKem768X25519,
            Some("x25519") => symvault_crypto::KeyFamily::X25519,
            Some(other) => return Err(format!("unknown recipient type: {other}")),
        };
        if !matches!(
            auth.trim().to_ascii_lowercase().as_str(),
            "ask" | "passphrase"
        ) {
            return Err("Touch ID unlock is not yet integrated in the Rust CLI".to_owned());
        }
        let vault = if let Some(path) = positional_vault.or(explicit_vault) {
            expand_vault_path(path)?
        } else {
            resolve_vault(None, profile)?
        };
        let kind = init_vault_kind(&vault, vault_kind)?;
        if vault.join("config.yaml").is_file() {
            return Err(format!("vault already initialized at {}", vault.display()));
        }
        // N-M9: the helper must be resolvable before any identity is written,
        // except for an agent vault (§4.4.5a B0: no helper dependency). The
        // decision is a pure function over a typed probe, so every answer
        // (enabled, awaiting approval, absent, lookup error) is tested without
        // launchd; the release call passes the real SMAppService probe.
        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        crate::hk_xpc::check_init_helper_registration(
            &symvault_hk::SystemHelperRegistration,
            kind,
        )?;
        let passphrase = init_passphrase()?;
        if passphrase.len() < 12 {
            return Err("passphrase must be at least 12 characters".to_owned());
        }
        let secret = SecretBytes::new(passphrase.as_bytes());
        // §4.4.5: end the creation lock before bootstrapping. `MigrationEngine`
        // takes the same `.lock` with a second open file description, which
        // self-deadlocks for 30 s if the creation guard is still held (N-C1).
        let identity = init_create_and_bootstrap_with(&vault, &secret, family, |path| {
            hardening_commands::bootstrap_after_init_kind(
                path,
                &Zeroizing::new(passphrase.as_bytes().to_vec()),
                kind,
            )
        })?;
        let repository = GitRepository::init(&vault)
            .map_err(|error| format!("cannot initialize git: {error}"))?;
        repository
            .create_gitignore()
            .map_err(|error| format!("cannot create .gitignore: {error}"))?;
        if !quiet {
            println!("Vault initialized at {}", vault.display());
            println!(
                "Public key: {}",
                symvault_crypto::recipient_string(&identity)
            );
        }
        Ok::<(), String>(())
    })();
    finish_vault_result(result)
}

fn init_passphrase() -> Result<Zeroizing<String>, String> {
    if let Ok(passphrase) = std::env::var("SYMVAULT_PASSPHRASE")
        && !passphrase.is_empty()
    {
        let opt_in = std::env::var("SYMVAULT_ALLOW_ENV_PASSPHRASE").unwrap_or_default();
        if !matches!(opt_in.as_str(), "1" | "true" | "yes") {
            return Err(
                "environment passphrase is disabled; opt in with SYMVAULT_ALLOW_ENV_PASSPHRASE=1"
                    .to_owned(),
            );
        }
        return Ok(Zeroizing::new(passphrase));
    }
    session_input::read_passphrase("Enter passphrase: ")
}

fn run_list(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    prefix: &str,
    output: &str,
    json: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        let entries = vault_commands::list(&vault, &identity, prefix)?;
        let format = if json { "json" } else { output };
        vault_commands::write_list(&mut io::stdout().lock(), &entries, format, quiet)
    })();
    finish_vault_result_doubled_exit3(result)
}

#[allow(clippy::too_many_arguments)]
fn run_get(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    query: &str,
    output: &str,
    json: bool,
    print: bool,
    length: bool,
    digest: bool,
    metadata: bool,
    quiet: bool,
) -> ExitCode {
    let flags_count =
        usize::from(print) + usize::from(length) + usize::from(digest) + usize::from(metadata);
    if flags_count > 1 {
        print_error_like_go("--print, --length, --digest, and --metadata are mutually exclusive");
        return ExitCode::from(9);
    }
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        // Go unlocks `get` without prompting (`WithVaultForScripting`) once
        // stdin is not a terminal.
        let identity =
            device::unlock_vault_for_transport(&vault, io::IsTerminal::is_terminal(&io::stdin()))?;
        let store = symvault_store::Store::open_with_legacy_migration(&vault, &identity)
            .map_err(|error| format!("cannot open vault: {error}"))?;
        let reader = store.read_session(&identity);
        // The gate runs before the first decrypt (§5.1, §6.2). `--quiet` and
        // masked structured output release nothing, so they need no approval;
        // every other shape (text, `--print`, the clipboard route, and the
        // length/digest/metadata projections, which are value-derived) does.
        let format = if json { "json" } else { output };
        let masked_output = matches!(format, "json" | "yaml") && !print;
        let projection = length || digest || metadata;
        // A projection is value-derived — its length, its digest — so it needs
        // the approval even when `--quiet` would suppress the output; the
        // decrypt behind it is the value read (§5.1). `--quiet` and masked
        // structured output are otherwise value-free and ask nothing
        // (review S5-M1).
        let releases = projection || (!quiet && !masked_output);
        // Resolution is path-only and needs no decrypt, so it runs for every
        // shape: even masked output must not learn which entries contain a
        // value (that is `find --scope values`, §6.8).
        let (path, field) =
            resolve_get_target(&store, &identity, query, length || digest || metadata)?;
        // Go checks the projection's field requirement before it looks anything
        // up, so a query without a resolvable `path.field` is exit 9 even when
        // neither the path nor the entry exists.
        if (length || digest || metadata) && field.is_none() {
            return Err(reported(
                9,
                "field is required for --length, --digest, or --metadata",
                None,
            ));
        }
        let approval = value_gate::VaultApproval::new(&vault, &store, &identity);
        let approved = if releases {
            let operation = if field.is_some() {
                symvault_core::gate::GateOperation::Reveal
            } else {
                symvault_core::gate::GateOperation::RevealEntry
            };
            let mut request = value_gate::ApprovalRequest::single(operation, &path).path(&path);
            if let Some(field) = field.as_deref() {
                request = request.field(field);
            }
            Some(
                approval
                    .authorize(&request)
                    .map_err(|error| value_gate::gate_failure(&vault, error))?,
            )
        } else {
            None
        };
        if length || digest || metadata {
            // Go demands an exact `path.field` before it searches anything.
            let (target_path, target_field) = match field.as_deref() {
                Some(field) => (path.as_str(), Some(field)),
                None => {
                    return Err(reported(
                        9,
                        "field is required for --length, --digest, or --metadata",
                        None,
                    ));
                }
            };
            let call = approved
                .as_ref()
                .expect("a value projection requires approval");
            #[cfg(test)]
            crate::release_fault_tests::before_read();
            let value = match vault_commands::read_target(&reader, call, target_path, target_field)
                .map_err(report_get_error)?
            {
                vault_commands::GetResult::Field { value, .. } => value,
                _ => {
                    return Err(reported(
                        9,
                        "field is required for --length, --digest, or --metadata",
                        None,
                    ));
                }
            };
            let str_value = run_commands::format_go_value(&value);
            if !quiet {
                // The fail-closed `released` row goes in once the projection
                // exists and before a byte of it is printed (design §6.5); a
                // refused row prints no projection at all.
                value_gate::record_release(&vault, &approval, call)?;
                if length {
                    println!("{}", str_value.len());
                } else if digest {
                    use sha2::{Digest, Sha256};
                    let mut hasher = Sha256::new();
                    hasher.update(str_value.as_bytes());
                    let hash = hasher.finalize();
                    let mut hex_hash = String::with_capacity(64);
                    for byte in &hash {
                        let _ =
                            std::fmt::Write::write_fmt(&mut hex_hash, format_args!("{byte:02x}"));
                    }
                    let short_hex = &hex_hash[..12];
                    println!("sha256:{short_hex}");
                } else if metadata {
                    use sha2::{Digest, Sha256};
                    let mut hasher = Sha256::new();
                    hasher.update(str_value.as_bytes());
                    let hash = hasher.finalize();
                    let mut hex_hash = String::with_capacity(64);
                    for byte in &hash {
                        let _ =
                            std::fmt::Write::write_fmt(&mut hex_hash, format_args!("{byte:02x}"));
                    }
                    let short_hex = &hex_hash[..12];
                    let meta = serde_json::json!({
                        "length": str_value.len(),
                        "sha256_12": short_hex,
                    });
                    println!("{meta}");
                }
            }
            return Ok(());
        }
        let report_target_error = |error| match error {
            // Go reports a miss through the original query, not the split path.
            vault_commands::GetError::NotFound(_) if path != query => {
                report_get_error(vault_commands::GetError::NotFound(query.to_owned()))
            }
            other => report_get_error(other),
        };
        let Some(call) = approved.as_ref() else {
            let result = vault_commands::read_masked_target(&reader, &path, field.as_deref())
                .map_err(report_target_error)?;
            // Already masked from MetadataView. Do not send it through the
            // plaintext clipboard/TOTP path, even on an interactive terminal.
            return vault_commands::write_get_at(
                &mut io::stdout().lock(),
                &mut io::stderr(),
                &result,
                format,
                quiet,
                0,
                false,
            );
        };
        #[cfg(test)]
        crate::release_fault_tests::before_read();
        let result = vault_commands::read_target(&reader, call, &path, field.as_deref())
            .map_err(report_target_error)?;
        // The value exists in memory and has not left yet: the fail-closed
        // `released` row goes in here, so a refused row emits nothing and a read
        // that failed never records a release that did not happen (design §6.5).
        value_gate::record_release(&vault, &approval, call)?;
        // Exposure audit (F1 item e): every branch that lets a plaintext value
        // out of the vault records it, not only `--print`. Masked structured
        // output and `--quiet` release nothing and record nothing.
        let (audit_path, audit_field) = match &result {
            vault_commands::GetResult::Entry { path, .. } => (path.clone(), String::new()),
            vault_commands::GetResult::Field { path, field, .. } => (path.clone(), field.clone()),
        };
        let clipboard = symvault_platform::get_clipboard::native_get_clipboard();
        let clock = symvault_platform::get_clipboard::RealClock::with_termination_signals();
        let environment = GetEnvironment {
            stdout_is_terminal: io::IsTerminal::is_terminal(&io::stdout()),
            clipboard: &clipboard,
            clock: &clock,
        };
        let exposed = emit_get_result(
            &vault,
            result,
            format,
            print,
            quiet,
            &environment,
            &mut io::stdout().lock(),
            // Not `.lock()`: the guard is not `Send`, and the clipboard flow
            // writes diagnostics from its own thread.
            &mut io::stderr(),
        )?;
        if exposed {
            emit_exposure_audit(&vault, &audit_path, &audit_field);
        }
        Ok(())
    })();
    finish_vault_result_doubled_exit3(result)
}

/// The entry one `get` query names, resolved **without decrypting** (design
/// §5.6: the manifest is built from ciphertext and a field's existence is
/// checked after the grant).
///
/// The rules are Go's: `path.field` wins when `path` exists, an exact path
/// comes next, and only when neither exists does the substring search run —
/// over entry *paths* only, because matching a value would be a value read
/// before the approval (§6.8 moves value search to `find --scope values`).
fn resolve_get_target(
    store: &symvault_store::Store,
    identity: &symvault_crypto::Identity,
    query: &str,
    projection: bool,
) -> Result<(String, Option<String>), String> {
    // An empty query is an invalid path in Go, not a search for everything.
    if query.trim().is_empty() {
        return Err(report_get_error(vault_commands::GetError::InvalidPath(
            query.to_owned(),
        )));
    }
    let exact_field = query.rfind('.').filter(|index| *index > 0);
    if let Some(index) = exact_field {
        let candidate = &query[..index];
        if entry_bytes(store, identity, candidate)?.is_some() {
            let field = &query[index + 1..];
            return Ok((
                candidate.to_owned(),
                (!field.is_empty()).then(|| field.to_owned()),
            ));
        }
    }
    // Go's value projections (`--length`, `--digest`, `--metadata`) demand an
    // exact `path.field` before any lookup: an unresolved query is reported as
    // "field is required" (9), never as a miss or an ambiguous search.
    if projection {
        return Ok((query.to_owned(), None));
    }
    if entry_bytes(store, identity, query)?.is_some() {
        return Ok((query.to_owned(), None));
    }
    let needle = symvault_core::go_to_lower(query);
    let matches: Vec<String> = store
        .list(identity)
        .map_err(|error| format!("search entry: {error}"))?
        .into_iter()
        .filter(|path| symvault_core::go_to_lower(path).contains(&needle))
        .collect();
    match matches.as_slice() {
        [] => Err(report_get_error(vault_commands::GetError::NotFound(
            query.to_owned(),
        ))),
        [single] => Ok((single.clone(), None)),
        _ => Err(report_get_error(vault_commands::GetError::Ambiguous {
            query: query.to_owned(),
            paths: matches,
        })),
    }
}

/// The ciphertext of one entry, `None` when it does not exist. A refused path
/// is `None` too: the caller then reports `not found`, as Go does.
fn entry_bytes(
    store: &symvault_store::Store,
    identity: &symvault_crypto::Identity,
    path: &str,
) -> Result<Option<Vec<u8>>, String> {
    match store.ciphertext(path, identity) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.is_resource_failure() => Err(error.to_string()),
        Err(_) => Ok(None),
    }
}

/// Go's failure shapes of `get`: a miss is a `not found` (2) with the `find`
/// hint, an ambiguous search lists its hits on stderr first (`cliout.Warnf`,
/// which `--quiet` does not silence here), and a path the store rejects is a
/// plain read failure (1) whose cause Go prints twice.
fn report_get_error(error: vault_commands::GetError) -> String {
    const FIND_HINT: &str = "Try: symvault find <search-term>";
    match error {
        vault_commands::GetError::NotFound(path) => reported(
            2,
            &format!("entry not found: {path}: entry not found"),
            Some(FIND_HINT),
        ),
        vault_commands::GetError::Ambiguous { query, paths } => {
            let mut stderr = io::stderr();
            let _ = writeln!(stderr, "Multiple matches:");
            for path in &paths {
                let _ = writeln!(stderr, "  {path}");
            }
            reported(
                2,
                &format!("ambiguous path: {query}: entry not found"),
                Some(FIND_HINT),
            )
        }
        vault_commands::GetError::InvalidPath(path) => {
            let detail = import_commands::go_invalid_path_text(path.as_bytes())
                .map(|text| String::from_utf8_lossy(&text).into_owned())
                .unwrap_or_else(|| format!("entry path {path:?} is not valid"));
            format!("cannot read entry: cannot read entry {path}: {detail}: {detail}")
        }
        vault_commands::GetError::Other(message) => message,
    }
}

/// Go's `emitExposureAudit`: `get --print` records that plaintext left the
/// vault. Best effort, like Go: a failing audit log only warns.
fn emit_exposure_audit(vault: &Path, path: &str, field: &str) {
    use sha2::{Digest, Sha256};
    let runtime = runtime_session_manager();
    let Some(keyring) = runtime.keyring.as_deref() else {
        eprintln!("Warning: audit log open failed: audit keyring unavailable");
        return;
    };
    let mut logger = match symvault_store::audit::open_with_keyring(
        "symvault",
        vault,
        keyring,
        symvault_store::audit::RotationConfig::default(),
    ) {
        Ok(logger) => logger,
        Err(error) => {
            eprintln!("Warning: audit log open failed: {error}");
            return;
        }
    };
    let argv = std::env::args().collect::<Vec<_>>().join(" ");
    let digest = Sha256::digest(argv.as_bytes());
    let argv_hash: String = digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if let Err(error) = logger.append(symvault_store::audit::LogEntry {
        timestamp: export_commands::go_timestamp_seconds(),
        // Go's audit.New("symvault", ...) names the file; emitExposureAudit
        // never sets LogEntry.Agent, so the record's agent is empty.
        agent: String::new(),
        action: "expose_plaintext".to_owned(),
        path: path.to_owned(),
        field: field.to_owned(),
        argv_hash,
        ok: true,
        ..symvault_store::audit::LogEntry::default()
    }) {
        eprintln!("Warning: audit log write failed: {error}");
    }
}

/// What `get` needs from the outside world to choose between printing and
/// copying. Production passes the TTY state, the native clipboard and the real
/// clock; tests pass fakes, so the config -> route -> seconds -> copy chain runs
/// without a terminal, a desktop clipboard or sleeping.
struct GetEnvironment<'a> {
    stdout_is_terminal: bool,
    clipboard: &'a std::sync::Arc<dyn symvault_platform::get_clipboard::TextClipboard>,
    clock: &'a dyn symvault_platform::get_clipboard::Clock,
}

/// The output half of `get`: copy a field to the clipboard when Go would,
/// otherwise print (masked for structured output without `--print`). Returns
/// whether a plaintext value left the vault on stdout, stderr or the clipboard.
#[allow(clippy::too_many_arguments)]
fn emit_get_result(
    vault: &Path,
    result: vault_commands::GetResult,
    format: &str,
    print: bool,
    quiet: bool,
    environment: &GetEnvironment<'_>,
    stdout: &mut dyn Write,
    stderr: &mut (dyn Write + Send),
) -> Result<bool, String> {
    if let vault_commands::GetResult::Field { value, .. } = &result
        && copy_get_field_to_clipboard(vault, format, print, value, environment, stderr)?
    {
        return Ok(true);
    }
    if let vault_commands::GetResult::Field { value, .. } = &result
        && matches!(format, "text" | "")
    {
        if !quiet {
            writeln!(stdout, "{}", run_commands::format_go_value(value))
                .map_err(|error| error.to_string())?;
            return Ok(true);
        }
        return Ok(false);
    }
    let masked = format != "text" && !format.is_empty() && !print;
    if masked && quiet {
        return Ok(false);
    }
    let result = if masked {
        masking::mask_get_result(result)
    } else {
        result
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs() as i64;
    // `&mut dyn Write` is `Sized` and implements `Write`, which the generic
    // writer parameters need.
    let (mut out, mut diagnostics) = (stdout, stderr);
    vault_commands::write_get_at(
        &mut out,
        &mut diagnostics,
        &result,
        format,
        quiet,
        now,
        // A generated TOTP code is a value: masked structured output carries no
        // code, `--print` and the text renderer do.
        !masked,
    )?;
    Ok(!masked && !quiet)
}

/// Go's default `get <path.field>` on a terminal: copy to the clipboard, count
/// down, clear and verify (`cmd/crud/get.go`, PLATFORM-001 slice 2). Returns
/// `false` when the value should be printed instead. Go prints the copy failure
/// through cobra and again through `ExecuteRoot`; both lines come from the
/// caller's `finish_vault_result_doubled_exit3`, so nothing is printed here.
fn copy_get_field_to_clipboard(
    vault: &Path,
    format: &str,
    print: bool,
    value: &serde_json::Value,
    environment: &GetEnvironment<'_>,
    stderr: &mut (dyn Write + Send),
) -> Result<bool, String> {
    use symvault_platform::get_clipboard as clip;

    // Go reads the vault config for `copyByDefault` and, separately, for the
    // auto-clear duration; a config that cannot be loaded falls back to the
    // 30 second default and to copying.
    let config = symvault_core::config::Config::load(vault.join("config.yaml")).ok();
    let section = config.as_ref().and_then(|config| config.clipboard.as_ref());
    let destination = clip::route_get_output(
        format,
        print,
        environment.stdout_is_terminal,
        section.map(|section| section.copy_by_default),
    );
    if destination == clip::GetDestination::Stdout {
        return Ok(false);
    }
    // The formatted text and `format_go_value`'s intermediates are wiped once the
    // flow ends; the decoded `serde_json::Value` the caller passed in is not.
    let text = Zeroizing::new(run_commands::format_go_value(value));
    let seconds = clip::auto_clear_seconds(section.map(|section| section.auto_clear_duration));
    clip::copy_and_auto_clear_shared(
        environment.clipboard,
        &text,
        seconds,
        environment.clock,
        stderr,
    )
    .map_err(|error| error.to_string())?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn run_find(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    query: Option<&str>,
    url_filter: Option<&str>,
    scope: &str,
    output: &str,
    json: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let query = query.unwrap_or("");
        if query.is_empty() && url_filter.unwrap_or("").is_empty() {
            return Err("accepts 1 arg(s), received 0".to_owned());
        }
        let scope = search_commands::SearchScope::parse(scope).ok_or_else(|| {
            format!("invalid --scope {scope:?}: expected \"paths\" or \"values\"")
        })?;
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        let matches = search_commands::find(&vault, &identity, query, url_filter, scope)?;
        if matches.is_empty() {
            eprintln!("No matches found");
            return Ok::<(), String>(());
        }
        if quiet {
            return Ok(());
        }
        if json || output == "json" {
            // Go marshals the struct: `path` before `fields`.
            #[derive(serde::Serialize)]
            struct FindMatch<'a> {
                path: &'a str,
                fields: &'a [String],
            }
            #[derive(serde::Serialize)]
            struct FindResult<'a> {
                matches: Vec<FindMatch<'a>>,
            }
            let value = FindResult {
                matches: matches
                    .iter()
                    .map(|item| FindMatch {
                        path: &item.path,
                        fields: &item.fields,
                    })
                    .collect(),
            };
            // `PrintResult` disables HTML escaping.
            let encoded = serde_json::to_string(&value).map_err(|error| error.to_string())?;
            println!("{encoded}");
            return Ok(());
        }
        if output == "yaml" {
            use symvault_gojson::yaml::{self, Node};
            let node = Node::Map(vec![(
                "matches".to_owned(),
                Node::Seq(
                    matches
                        .iter()
                        .map(|item| {
                            Node::Map(vec![
                                ("path".to_owned(), Node::Str(item.path.clone())),
                                (
                                    "fields".to_owned(),
                                    Node::Seq(item.fields.iter().cloned().map(Node::Str).collect()),
                                ),
                            ])
                        })
                        .collect(),
                ),
            )]);
            io::stdout()
                .lock()
                .write_all(yaml::to_string(&node).as_bytes())
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
        if output != "text" {
            return Err(format!(
                "unknown output format: {output:?} (valid: text, json, yaml)"
            ));
        }
        let mut stdout = io::stdout().lock();
        for item in matches {
            write!(stdout, "{}", item.path).map_err(|error| error.to_string())?;
            if !item.fields.is_empty() {
                write!(stdout, " (matches: {})", item.fields.join(", "))
                    .map_err(|error| error.to_string())?;
            }
            writeln!(stdout).map_err(|error| error.to_string())?;
        }
        Ok(())
    })();
    finish_vault_result_doubled_exit3(result)
}

/// Whether the error is a `reported` marker: its sentence is already on stderr
/// and only its exit class is left to apply (design §5.3, §6.6).
fn is_reported(error: &(impl std::fmt::Display + ?Sized)) -> bool {
    error.to_string().starts_with(REPORTED_PREFIX)
}

/// Go's root executor prints every error twice and, for exit 3, the init hint
/// (`ExecuteRoot`): the shape of every "vault not initialized" failure.
pub(crate) fn is_not_initialized(error: &(impl std::fmt::Display + ?Sized)) -> bool {
    error.to_string().starts_with("vault not initialized")
}

pub(crate) fn write_not_initialized(error: &str) {
    // Some handlers already carry the executor's duplicated line in the text.
    let error = error.lines().next().unwrap_or(error);
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "Error: {error}");
    let _ = writeln!(stderr, "Error: {error}");
    let _ = writeln!(
        stderr,
        "Run 'symvault init' for a quick start, or 'symvault setup' for the guided wizard."
    );
}

/// Go's `resolveUnlockPassphrase` wraps a failed passphrase read (an EOF at the
/// `Passphrase: ` prompt included) in an `ExitLocked` error: cobra and
/// `ExecuteRoot` each print it, then the locked hint follows and the exit status
/// is 4. `symvault unlock` swaps the hint (`invokedCommandIsUnlock`).
const READ_PASSPHRASE_PREFIX: &str = "read passphrase: ";

pub(crate) fn report_failed_passphrase_read(error: &str, unlock_command: bool) -> Option<ExitCode> {
    if error.starts_with(CONFIG_INVALID_PREFIX) {
        return Some(report_config_invalid(error));
    }
    // Issue #1648: a hardened vault refuses through the helper session and
    // carries its own exit class (`locked` 4, `keychain_hardening_unavailable`
    // 5). Nobody printed it yet, so this is the one place that does.
    if let Some((code, message)) = crate::hardened_session::split_refusal(error) {
        let _ = writeln!(io::stderr(), "Error: {message}");
        if code == 4 {
            let _ = writeln!(
                io::stderr(),
                "Run 'symvault unlock' to approve the unlock with Touch ID. The session has no idle lock and ends after 8 hours."
            );
        }
        return Some(ExitCode::from(code));
    }
    error
        .starts_with(READ_PASSPHRASE_PREFIX)
        .then(|| report_exit_locked(error, unlock_command))
}

/// Go's `unlockVault` wraps a configuration that does not load or validate in an
/// `ExitConfigError` (`configuration is invalid: <cause>`): cobra and `ExecuteRoot` each
/// print it, then the doctor hint follows and the exit status is 6.
pub(crate) const CONFIG_INVALID_PREFIX: &str = "configuration is invalid: ";

pub(crate) fn is_config_invalid(error: &(impl std::fmt::Display + ?Sized)) -> bool {
    error.to_string().starts_with(CONFIG_INVALID_PREFIX)
}

fn report_config_invalid(error: &str) -> ExitCode {
    print_error_like_go(error);
    let _ = writeln!(
        io::stderr(),
        "Run 'symvault doctor' to diagnose and fix configuration issues."
    );
    ExitCode::from(6)
}

/// An `ExitLocked` error: `Error:` twice, the locked hint, exit status 4.
fn report_exit_locked(error: &str, unlock_command: bool) -> ExitCode {
    print_error_like_go(error);
    let hint = if unlock_command {
        "Enable Touch ID with 'symvault auth set touchid', or for non-interactive use set SYMVAULT_PASSPHRASE together with SYMVAULT_ALLOW_ENV_PASSPHRASE=1 (or security.allow_env_passphrase: true in config.yaml) \u{2014} the passphrase variable alone is ignored."
    } else {
        "Unlock with 'symvault unlock'. For non-interactive use, set SYMVAULT_PASSPHRASE together with SYMVAULT_ALLOW_ENV_PASSPHRASE=1 (or security.allow_env_passphrase: true in config.yaml) \u{2014} the passphrase variable alone is ignored."
    };
    let _ = writeln!(io::stderr(), "{hint}");
    ExitCode::from(4)
}

fn finish_execution_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // A gate refusal carries its exit class (§6.6) and printed itself.
            if let Some(code) = error.strip_prefix(REPORTED_PREFIX) {
                return ExitCode::from(code.parse().unwrap_or(1));
            }
            if let Some(code) = report_failed_passphrase_read(&error, false) {
                return code;
            }
            if is_not_initialized(&error) {
                write_not_initialized(&error);
                return ExitCode::from(3);
            }
            let _ = writeln!(io::stderr(), "Error: {error}");
            if error.starts_with("vault locked:") {
                ExitCode::from(4)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

/// `finish_vault_result` without the exit-3 mapping: Go's `auth set`,
/// `auth rotate-passphrase` and `auth status` report an uninitialized vault as
/// a plain error (exit 1, no hint).
fn finish_vault_result_exit_1(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(code) = report_failed_passphrase_read(&error, false) {
                return code;
            }
            let _ = writeln!(io::stderr(), "Error: {error}");
            ExitCode::from(1)
        }
    }
}

/// A command whose failures Go returns from `RunE` unchanged: cobra and
/// `ExecuteRoot` each print `Error: <message>`, the exit status is 1.
fn finish_vault_result_doubled(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(code) = error.strip_prefix(REPORTED_PREFIX) {
                return ExitCode::from(code.parse().unwrap_or(1));
            }
            if let Some(code) = report_failed_passphrase_read(&error, false) {
                return code;
            }
            print_error_like_go(&error);
            ExitCode::from(1)
        }
    }
}

/// `finish_vault_result_doubled` that keeps the exit-3 "vault not initialized"
/// handling: Go's `set` returns every failure from `RunE`.
fn finish_vault_result_doubled_exit3(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(code) = error.strip_prefix(REPORTED_PREFIX) {
                return ExitCode::from(code.parse().unwrap_or(1));
            }
            if let Some(code) = report_failed_passphrase_read(&error, false) {
                return code;
            }
            if is_not_initialized(&error) {
                write_not_initialized(&error);
                return ExitCode::from(3);
            }
            if error.starts_with("vault locked:") {
                // Go's `ExitLocked` error: printed twice, then the locked hint.
                return report_exit_locked(&error, false);
            }
            print_error_like_go(&error);
            ExitCode::from(1)
        }
    }
}

fn finish_vault_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(code) = error.strip_prefix(REPORTED_PREFIX) {
                return ExitCode::from(code.parse().unwrap_or(1));
            }
            if let Some(code) = report_failed_passphrase_read(&error, false) {
                return code;
            }
            if is_not_initialized(&error) {
                write_not_initialized(&error);
                return ExitCode::from(3);
            }
            let _ = writeln!(io::stderr(), "Error: {error}");
            ExitCode::from(1)
        }
    }
}

fn run_git(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    action: &str,
    path: Option<&str>,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        match action {
            "log" => {
                // Go opens the vault (`cli.WithVaultRaw`) before it reads the history.
                device::unlock_vault(&vault)?;
                let commits = history_commands::log(&vault, path, 0)
                    .map_err(|error| format!("cannot get log: {error}"))?;
                history_commands::write_log(&mut io::stdout().lock(), &commits, quiet)
            }
            "push" | "pull" => {
                let message = history_commands::transfer(&vault, action)?;
                if !quiet {
                    writeln!(io::stdout().lock(), "{message}")
                        .map_err(|error| error.to_string())?;
                }
                Ok(())
            }
            _ => Err(format!("unknown action: {action} (use push, pull, or log)")),
        }
    })();
    finish_vault_result(result)
}

fn run_recipients(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    command: RecipientsCommand,
    output: &str,
    json: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        match command {
            RecipientsCommand::List { .. } => {
                let recipients = recipients_commands::list(&vault)?;
                recipients_commands::write_list(
                    &mut io::stdout().lock(),
                    &recipients,
                    if json { "json" } else { output },
                    quiet,
                )
            }
            RecipientsCommand::Add {
                recipient,
                reencrypt,
            } => {
                let identity = device::unlock_vault(&vault)?;
                // Argument and registry facts first: an invalid key (9), an
                // existing one (1) or a missing one on removal (2) is Go's
                // answer and needs no approval at all.
                recipients_commands::precheck(&vault, &recipient, "add", identity.family())
                    .map_err(recipient_failure)?;
                // One `access_grant` before the registry changes (design §5.6).
                let call = grant_commands::recipient_grant(
                    &vault,
                    &identity,
                    &recipient,
                    reencrypt,
                    "add a recipient to this vault",
                )?;
                recipients_commands::add(
                    &vault,
                    &identity,
                    &recipient,
                    reencrypt,
                    quiet,
                    &mut io::stdout().lock(),
                )
                .map_err(recipient_failure)?;
                drop(call);
                Ok(())
            }
            RecipientsCommand::Remove {
                recipient,
                yes,
                no_reencrypt,
            } => {
                let identity = device::unlock_vault(&vault)?;
                if !yes {
                    // Go: `confirmInteractive("Remove recipient %s", false)` prints
                    // "<prompt> (y/N): " and treats EOF with no answer as an error.
                    eprint!("Remove recipient {recipient} (y/N): ");
                    io::stderr()
                        .flush()
                        .map_err(|error| format!("recipient confirmation prompt: {error}"))?;
                    let mut answer = String::new();
                    let read = io::stdin()
                        .read_line(&mut answer)
                        .map_err(|error| format!("read confirmation: {error}"))?;
                    if read == 0 {
                        return Err(reported(1, "read confirmation: EOF", None));
                    }
                    if !answer.trim().eq_ignore_ascii_case("y") {
                        if !quiet {
                            eprintln!("Canceled");
                        }
                        return Ok::<(), String>(());
                    }
                }
                recipients_commands::precheck(&vault, &recipient, "remove", identity.family())
                    .map_err(recipient_failure)?;
                let call = grant_commands::recipient_grant(
                    &vault,
                    &identity,
                    &recipient,
                    !no_reencrypt,
                    "remove a recipient from this vault",
                )?;
                recipients_commands::remove(
                    &vault,
                    &identity,
                    &recipient,
                    no_reencrypt,
                    quiet,
                    &mut io::stdout().lock(),
                )
                .map_err(recipient_failure)?;
                drop(call);
                Ok(())
            }
        }
    })();
    finish_vault_result(result)
}

/// Go's exit classes for the recipient mutations: an invalid key is a usage
/// error (9), an unknown recipient is `ErrEntryNotFound` (2) with its hint.
fn recipient_failure(error: String) -> String {
    if error.starts_with("invalid recipient: must be a valid age public key") {
        return reported(9, &error, None);
    }
    if error.starts_with("recipient ") && error.ends_with(" not found") {
        return reported(
            2,
            &format!("{error}: entry not found"),
            Some(
                "Try: symvault list to browse entries, or symvault find <term> to search by keyword.",
            ),
        );
    }
    error
}

#[allow(clippy::too_many_arguments)]
fn run_generate(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    length: i64,
    symbols: bool,
    store_path: Option<&str>,
    reveal: bool,
    command_quiet: bool,
    output: &str,
    json: bool,
    global_quiet: bool,
) -> ExitCode {
    let result = (|| {
        let password = utility_commands::generate_password(length, symbols)?;
        let Some(store_path) = store_path.filter(|path| !path.is_empty()) else {
            return utility_commands::render_password(
                &mut io::stdout().lock(),
                password.as_str(),
                // `generate` declares its own `--quiet`, which shadows the global
                // flag: the global quiet mode is never set, so the password is
                // always printed unless it is being stored.
                utility_commands::OutputOptions {
                    format: output,
                    json,
                    quiet: false,
                },
            );
        };
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        // #1624: `--store path.field` names the field on `path`, exactly as
        // `set` and `run --env` read the same spelling. The entry name never
        // keeps the field suffix.
        let (entry_path, field) = write_commands::entry_path_and_field(store_path);
        write_commands::set_fields(
            &vault,
            &identity,
            entry_path,
            BTreeMap::from([(
                field.to_owned(),
                serde_json::Value::String(password.to_string()),
            )]),
        )?;
        let store = symvault_store::Store::open_with_legacy_migration(&vault, &identity)
            .map_err(|error| error.to_string())?;
        let file = store
            .configured_entry_path(entry_path, &identity)
            .map_err(|error| error.to_string())?;
        // Go prints entryStoragePath(v.Dir, ...) — the RAW vault dir as
        // requested. Store::open canonicalizes its root for the fd-based
        // hardening, so rebase the configured path onto the requested vault
        // for display only; all file operations keep the canonical root.
        let file = file
            .strip_prefix(store.root())
            .map(|relative| vault.join(relative))
            .unwrap_or(file);
        let file = file.to_string_lossy();
        utility_commands::render_stored(
            &mut io::stdout().lock(),
            entry_path,
            &file,
            password.as_str(),
            utility_commands::OutputOptions {
                format: output,
                json,
                quiet: command_quiet || global_quiet,
            },
            reveal,
        )
    })();
    finish_vault_result(result)
}

fn run_generate_manpages(directory: &Path) -> ExitCode {
    let result = (|| {
        let output_dir = manpage_commands::generate(Cli::command(), directory)?;
        writeln!(
            io::stdout().lock(),
            "Generated manpages in {}",
            output_dir.display()
        )
        .map_err(|error| format!("write manpage result: {error}"))
    })();
    finish_vault_result(result)
}

/// Go's executor for the `export`, `backup` and `restore` bodies: cobra prints
/// the returned error, `ExecuteRoot` prints it again, then the exit-class hint.
/// An uninitialized vault is exit 3 with its own hint; everything else these
/// commands return is a plain exit-1 error. (`--quiet` does not reach `cliout`
/// before flags are parsed, so neither line is ever suppressed.)
fn finish_go_command_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // A gate refusal already printed its §5.3 sentence and carries its
            // exit class (slice S5: `export` on a `required` gate exits 5).
            if let Some(code) = error.strip_prefix(REPORTED_PREFIX) {
                return ExitCode::from(code.parse().unwrap_or(1));
            }
            if let Some(code) = report_failed_passphrase_read(&error, false) {
                return code;
            }
            if is_not_initialized(&error) {
                write_not_initialized(&error);
                return ExitCode::from(3);
            }
            print_error_like_go(&error);
            ExitCode::from(1)
        }
    }
}

/// The value gate behind the ordered backup (design §5.9.1; S17).
///
/// The approval binds the planned member set — names, sizes and stat identity,
/// never content — so it can be asked before any secret-bearing file is read.
/// The grant is kept until [`BackupApproval::release`], which writes the
/// fail-closed row once the archive's bytes are fixed and before they are
/// written. A refusal or an audit failure writes no archive.
struct VaultBackupApproval<'a> {
    vault: &'a Path,
    approval: value_gate::FileSubjectApproval,
    call: std::cell::RefCell<Option<symvault_core::gate::ApprovedCall>>,
}

impl backup_commands::BackupApproval for VaultBackupApproval<'_> {
    fn approve(&self, plan: &backup_commands::BackupPlan) -> Result<(), String> {
        let mut request =
            value_gate::ApprovalRequest::new(symvault_core::gate::GateOperation::BackupSecrets)
                .reason("backup");
        for member in &plan.opt_in {
            // The sheet names each member and its size; the statement binds the
            // stat record into the manifest digest. Neither carries a value.
            request = request
                .statement(&member.label, member.binding())
                .note(format!("member: {} ({} bytes)", member.label, member.len()));
        }
        let call = self
            .approval
            .authorize(&request)
            .map_err(|error| value_gate::gate_failure(self.vault, error))?;
        *self.call.borrow_mut() = Some(call);
        Ok(())
    }

    fn release(&self, _plan: &backup_commands::BackupPlan) -> Result<(), String> {
        let call = self
            .call
            .borrow_mut()
            .take()
            .ok_or_else(|| "backup failed: the approval was not recorded".to_owned())?;
        value_gate::record_release(self.vault, &self.approval, &call)
    }
}

fn run_backup(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    archive: &Path,
    exclude_git: bool,
    options: backup_commands::BackupOptions,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        // Design §5.9.1 and reviews S17-I1/S17-I2: the plan reads no content, one
        // `backup_secrets` approval covers the extra members, the member set is
        // read exactly once after the grant, and the archive is written from that
        // snapshot. A default backup binds nothing and asks nothing; a gate-off
        // (unattended) vault answers the request without a sheet, as every gated
        // operation does.
        let approval = VaultBackupApproval {
            vault: &vault,
            approval: value_gate::FileSubjectApproval::new(&vault),
            call: std::cell::RefCell::new(None),
        };
        let report = backup_commands::run(&vault, archive, exclude_git, options, &approval)?;
        // The warning names keys and files, never a value, and `--quiet` does
        // not suppress it: the archive carries unencrypted local state.
        for line in report.warnings() {
            eprintln!("{line}");
        }
        if !quiet {
            println!("Backup created: {}", report.archive.path.display());
        }
        Ok::<(), String>(())
    })();
    finish_go_command_result(result)
}

fn run_restore(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    archive: &Path,
    options: backup_commands::RestoreOptions,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        // Restore overwrites vault files in place: an existing vault without a
        // Rust marker is backed up first (a missing archive keeps Go's error).
        if fs::metadata(archive).is_ok() {
            symvault_store::data_safety::ensure_marker(&vault)
                .map_err(|error| error.to_string())?;
        }
        let skipped = backup_commands::restore_backup(&vault, archive, options)?;
        // A member the policy kept out of the tree is reported, never silent.
        for line in backup_commands::restore_warnings(&skipped) {
            eprintln!("{line}");
        }
        require_initialized(&vault)?;
        if !quiet {
            println!("Vault restored to: {}", vault.display());
        }
        Ok::<(), String>(())
    })();
    finish_go_command_result(result)
}

fn run_export(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    format: &str,
    mapping: &str,
    output: Option<&Path>,
    yes: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        let format = export_commands::ExportFormat::parse(format)?;
        let mapping = export_commands::parse_mapping(mapping)
            .map_err(|error| format!("invalid mapping: {error}"))?;
        let options = export_commands::ExportOptions {
            format,
            mapping,
            output: output.map(Path::to_path_buf),
            yes,
        };
        let exported = export_commands::run_export(
            &vault,
            &options,
            confirm_export,
            || {
                require_initialized(&vault)?;
                device::unlock_vault(&vault)
            },
            |store, identity, _paths| {
                let request = value_gate::ApprovalRequest::all_entries(
                    symvault_core::gate::GateOperation::Export,
                )
                .reason("export");
                let result = value_gate::VaultApproval::new(&vault, store, identity)
                    .authorize(&request)
                    .map_err(|error| value_gate::gate_failure(&vault, error));
                #[cfg(test)]
                if result.is_ok() {
                    crate::release_fault_tests::before_read();
                }
                result
            },
            |store, identity, call| {
                // Every entry has been read and rendered but no byte has left:
                // the fail-closed `released` row goes in before the write
                // (design §6.5).
                let approval = value_gate::VaultApproval::new(&vault, store, identity);
                value_gate::record_release(&vault, &approval, call)
            },
            |root, _entries| {
                let runtime = runtime_session_manager();
                let keyring = runtime
                    .keyring
                    .as_deref()
                    .ok_or_else(|| "audit keyring unavailable".to_owned())?;
                export_commands::audit_export(root, keyring)
            },
        )?;
        if exported.canceled {
            return Ok::<(), String>(());
        }
        if !exported.wrote_output {
            if !quiet {
                println!("No entries found in vault.");
            }
        } else if !quiet {
            println!("Exported {} entries", exported.entries);
        }
        Ok::<(), String>(())
    })();
    finish_go_command_result(result)
}

fn run_migrate_session(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    dry_run: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        let runtime = runtime_session_manager();
        let vault_string = vault
            .to_str()
            .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;

        let legacy = runtime
            .manager
            .has_legacy_plaintext_session(vault_string)
            .map_err(|error| format!("inspect session: {error}"))?;
        if !legacy {
            println_quiet_aware(
                quiet,
                "No legacy plaintext session found. Nothing to migrate.",
            );
            return Ok(());
        }

        if dry_run {
            println_quiet_aware(
                quiet,
                "Dry-run: legacy plaintext session detected. Re-run without --dry-run to upgrade.",
            );
            return Ok(());
        }

        let upgraded = runtime
            .manager
            .migrate_session(vault_string)
            .map_err(|error| format!("migrate session: {error}"))?;
        if !upgraded {
            println_quiet_aware(
                quiet,
                "No legacy plaintext session found. Nothing to migrate.",
            );
            return Ok(());
        }

        println_quiet_aware(
            quiet,
            "Session upgraded. The cached passphrase is now stored encrypted in the OS keyring.",
        );
        Ok::<(), String>(())
    })();
    finish_vault_result(result)
}

fn run_migrate_v4(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    yes: bool,
    dry_run: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        let config_path = vault.join("config.yaml");
        let mut config = Config::load(&config_path)
            .map_err(|error| config::go_load_config_error(&config_path, &error))?;

        // Tier assignment mirrors the oracle: profiles that already carry a
        // non-empty tier are left alone, which makes the migration idempotent.
        let mut pending: Vec<(String, &'static str)> = Vec::new();
        for (name, agent) in &config.agents {
            if agent.tier.as_deref().is_some_and(|tier| !tier.is_empty()) {
                continue;
            }
            let tier = if agent.can_run_commands {
                "admin"
            } else if agent.can_write {
                "standard"
            } else {
                "safe"
            };
            pending.push((name.clone(), tier));
        }

        if pending.is_empty() {
            println_quiet_aware(quiet, "All profiles already have tier fields.");
            return Ok(());
        }

        println_quiet_aware(
            quiet,
            &format!(
                "Found {} agent profile(s) without tier fields:",
                pending.len()
            ),
        );
        for (name, tier) in &pending {
            println_quiet_aware(quiet, &format!("  {name} \u{2192} {tier}"));
        }

        if dry_run {
            println_quiet_aware(quiet, "Dry-run: no changes written.");
            return Ok(());
        }

        if !yes {
            eprint!("Migrate agent profiles to v4.0 format (y/N): ");
            io::stderr().flush().map_err(|error| error.to_string())?;
            let mut answer = String::new();
            if io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("read confirmation: {error}"))?
                == 0
            {
                return Err("read confirmation: EOF".to_owned());
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Canceled");
                return Ok(());
            }
        }

        // Back up the original bytes before touching the file. The oracle keeps
        // the pre-migration config verbatim under a timestamped name.
        let original = symvault_sync::safeio::read(&config_path)
            .map_err(|error| format!("read config for backup: {error}"))?
            .ok_or_else(|| "configuration is missing".to_owned())?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| format!("clock: {error}"))?
            .as_secs();
        let backup_path = vault.join(format!("config.yaml.v3-backup-{stamp}"));
        symvault_sync::safeio::write_atomic(&backup_path, &original)
            .map_err(|error| format!("write backup: {error}"))?;
        println_quiet_aware(quiet, &format!("Backup created: {}", backup_path.display()));

        for (name, tier) in &pending {
            if let Some(agent) = config.agents.get_mut(name) {
                agent.tier = Some((*tier).to_owned());
            }
        }

        config
            .save_to(&config_path)
            .map_err(|error| format!("save migrated config: {error}"))?;
        println_quiet_aware(
            quiet,
            &format!(
                "Migrated {} agent profile(s) to v4.0 format.",
                pending.len()
            ),
        );
        Ok::<(), String>(())
    })();
    finish_vault_result_doubled(result)
}

fn run_migrate_pseudonymize(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    yes: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        // Go unlocks the vault (environment-passphrase warning, passphrase
        // prompt) before it asks for the confirmation.
        let identity = device::unlock_vault_for_pseudonymize(&vault)?;
        if !yes {
            eprint!("Migrate all entries to pseudonymized paths. Make a backup first (y/N): ");
            io::stderr().flush().map_err(|error| error.to_string())?;
            let mut answer = String::new();
            if io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("read confirmation: {error}"))?
                == 0
            {
                // Cobra reports the failure, then `ExecuteRoot` does.
                return Err(reported(1, "read confirmation: EOF", None));
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Canceled");
                return Ok(());
            }
        }

        let summary = symvault_store::Store::migrate_pseudonymize(&vault, &identity)
            .map_err(|error| format!("migrate pseudonymize: {error}"))?;

        if summary.scanned == 0 {
            println_quiet_aware(
                quiet,
                "No entries to migrate. Enabling pseudonymize_paths in config.",
            );
        } else {
            println_quiet_aware(
                quiet,
                &format!(
                    "Migrating {} entries to pseudonymized paths...",
                    summary.scanned
                ),
            );
            println_quiet_aware(
                quiet,
                "Migration complete. All entries now use pseudonymized paths.",
            );
        }
        Ok::<(), String>(())
    })();
    finish_vault_result(result)
}

#[allow(
    clippy::disallowed_methods,
    reason = "unlock the on-disk identity for an explicit KDF migration"
)]
fn run_migrate_kdf(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    yes: bool,
    allow_legacy_kdf: bool,
) -> ExitCode {
    let result = (|| {
        use migrate_kdf_commands::MigrationResult;
        let vault = resolve_vault(explicit_vault, profile)?;
        let inspection = migrate_kdf_commands::inspect_identity(&vault)?;
        match inspection {
            MigrationResult::AlreadyArgon2id => {
                println!(
                    "✓ Your vault identity is already protected with argon2id.\nNo migration is needed."
                );
                return Ok(());
            }
            MigrationResult::Unsupported => {
                println!(
                    "Could not determine the vault identity's key derivation function.\nRun 'symvault doctor' for a full diagnosis."
                );
                return Ok(());
            }
            _ => {}
        }
        if inspection == MigrationResult::NeedsResourceMigration {
            if !allow_legacy_kdf {
                return Err("argon2id resource policy: use migrate kdf --allow-legacy-kdf for a historical identity".to_owned());
            }
            let passphrase = session_input::read_passphrase("Passphrase: ")?;
            let secret = SecretBytes::new(passphrase.as_bytes());
            if !yes {
                eprint!(
                    "Migrate historical Argon2 parameters to the current resource policy (encrypted identity and config backups are retained) (y/N): "
                );
                io::stderr().flush().map_err(|e| e.to_string())?;
                let mut answer = String::new();
                if io::stdin()
                    .read_line(&mut answer)
                    .map_err(|e| e.to_string())?
                    == 0
                {
                    return Err("read confirmation: EOF".to_owned());
                }
                if !answer.trim().eq_ignore_ascii_case("y") {
                    eprintln!("Canceled");
                    return Ok(());
                }
            }
            migrate_kdf_commands::migrate_resource_policy(&vault, &secret)?;
            println!("✓ Migrated vault identity to the current Argon2 resource policy.");
            println!("The original identity and config backups are retained as .bak files.");
            return Ok(());
        }
        println!("Your vault identity is currently protected with scrypt.");
        let passphrase = session_input::read_passphrase("Passphrase: ")?;
        let secret = SecretBytes::new(passphrase.as_bytes());
        let raw = symvault_sync::safeio::read(&vault.join("identity.age"))
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "identity.age is missing".to_owned())?;
        let identity =
            decrypt_identity(&raw, &secret).map_err(|error| format!("unlock vault: {error}"))?;
        let config = Config::load(vault.join("config.yaml"))
            .map_err(|error| format!("unlock vault: {error}"))?;
        let automatic = config
            .vault
            .as_ref()
            .is_some_and(|config| config.auto_migrate_kdf);
        if !automatic && !yes {
            eprint!(
                "Migrate the vault identity to argon2id now (identity.age is backed up to identity.age.bak first) (y/N): "
            );
            io::stderr().flush().map_err(|error| error.to_string())?;
            let mut answer = String::new();
            if io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("read confirmation: {error}"))?
                == 0
            {
                return Err("read confirmation: EOF".to_owned());
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Canceled");
                return Ok(());
            }
        }
        let state = migrate_kdf_commands::migrate_kdf(&vault, &identity, &secret)
            .map_err(|error| format!("migrate kdf: {error}"))?;
        if state != MigrationResult::Migrated && state != MigrationResult::AlreadyArgon2id {
            return Err(
                "migration did not complete; identity.age format changed during migration"
                    .to_owned(),
            );
        }
        if automatic {
            println!("✓ Migrated automatically on unlock (vault.auto_migrate_kdf is enabled).");
        } else {
            println!("✓ Migrated vault identity to argon2id.");
        }
        println!("The previous identity.age was backed up to identity.age.bak.");
        Ok::<(), String>(())
    })();
    finish_vault_result_doubled(result)
}

/// `symvault migrate pq` — ADR 0005's opt-in post-quantum transition (#1661).
fn run_migrate_pq(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    yes: bool,
    dry_run: bool,
) -> ExitCode {
    let result = (|| {
        use migrate_pq_commands::PqOutcome;
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let passphrase = session_input::read_passphrase("Passphrase: ")?;
        let secret = SecretBytes::new(passphrase.as_bytes());
        if !yes && !dry_run {
            eprint!(
                "Re-encrypt this vault from X25519 to hybrid mlkem768x25519 recipients \
                 (a verified backup is written first; the old key is kept in \
                 identity-legacy.age for reading older entries) (y/N): "
            );
            io::stderr().flush().map_err(|error| error.to_string())?;
            let mut answer = String::new();
            if io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("read confirmation: {error}"))?
                == 0
            {
                return Err("read confirmation: EOF".to_owned());
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Canceled");
                return Ok(());
            }
        }
        match migrate_pq_commands::migrate(&vault, &secret, dry_run)? {
            PqOutcome::AlreadyHybrid => {
                println!(
                    "✓ The vault already encrypts to hybrid mlkem768x25519 recipients.\nNo migration is needed."
                );
            }
            PqOutcome::DryRun(plan) => {
                print_pq_plan(&plan, "Would re-encrypt");
                println!("  Backup would be written to {}", plan.backup.display());
            }
            PqOutcome::Migrated { plan, members } => {
                print_pq_plan(&plan, "Re-encrypted");
                println!(
                    "  Verified backup: {} ({members} member(s))",
                    plan.backup.display()
                );
                println!(
                    "  Previous X25519 identity: identity-legacy.age (decrypt-only, same passphrase)"
                );
                println!(
                    "Old ciphertexts remain in git history and earlier backups — see docs/migration-pq.md."
                );
                // A cached session holds the pre-migration identity and cannot
                // read the new entries; end it so the next open uses the hybrid
                // key (and the helper re-learns it on the next unlock).
                let runtime = runtime_session_manager();
                if let Some(vault_string) = vault.to_str() {
                    // Issue #1690: a failed end is reported, never swallowed.
                    if let Err(error) = runtime.manager.revoke(vault_string) {
                        let _ = writeln!(
                            io::stderr(),
                            "{}",
                            crate::hk_xpc::session_end_warning(
                                "the cached CLI session",
                                &error.to_string()
                            )
                        );
                    }
                }
                if crate::hardened_session::required(&vault).unwrap_or(false)
                    && let Err(error) = crate::hk_xpc::lock_sessions(&vault)
                {
                    crate::hk_xpc::warn_session_end_failure("the helper session", error.reason());
                }
            }
        }
        Ok(())
    })();
    finish_vault_result(result)
}

fn print_pq_plan(plan: &migrate_pq_commands::PqPlan, verb: &str) {
    println!(
        "{verb} {entries} entr{plural} to {count} recipient(s):",
        entries = plan.entries,
        plural = if plan.entries == 1 { "y" } else { "ies" },
        count = plan.recipients.len()
    );
    for recipient in &plan.recipients {
        println!("  {recipient}");
    }
}

/// Which `mcp` service action to run.
#[derive(Clone, Copy)]
enum McpService {
    Install,
    Status,
    Uninstall,
}

/// Prints a line the way the Go CLI's quiet-aware printer does for the first
/// line of a service report.
fn println_quiet_aware(quiet: bool, line: &str) {
    if !quiet {
        println!("{line}");
    }
}

/// Loads the agent-facing global config for the service commands. A missing or
/// unreadable config is reported exactly like the oracle and the defaults apply.
fn service_config(warn: bool) -> Option<Config> {
    // The oracle reads `<home>/.symvault/config.yaml` (config.DefaultVaultSubdir),
    // not the XDG path, and only `install` reports a load failure.
    let home = daemon_commands::home_dir()?;
    let config_path = home.join(".symvault").join("config.yaml");
    if let Err(error) = fs::read(&config_path) {
        if warn {
            eprintln!(
                "Could not load config, using defaults: open {}: {}",
                config_path.display(),
                go_io_reason(&error)
            );
        }
        return None;
    }
    Config::load(&config_path).ok()
}

/// Renders an io error the way Go's `*os.PathError` does ("no such file or
/// directory", "permission denied", ...).
fn go_io_reason(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".to_owned(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        std::io::ErrorKind::AlreadyExists => "file exists".to_owned(),
        _ => error.to_string(),
    }
}

fn run_mcp_service(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    quiet: bool,
    action: McpService,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile).map_err(|error| {
            symvault_core::error::CliError::new(symvault_core::error::ExitCode::Config, error, None)
        })?;
        let config = service_config(matches!(action, McpService::Install));
        let (port, bind) = match config.as_ref().and_then(|cfg| cfg.mcp.as_ref()) {
            Some(mcp) => (Some(mcp.port), Some(mcp.bind.as_str())),
            None => (None, None),
        };
        let installer = daemon_commands::Installer::new(&vault, port, bind)?;
        match action {
            McpService::Install => {
                installer.install()?;
                println_quiet_aware(quiet, "Service installed successfully.");
                if let Ok(path) = installer.service_file_path() {
                    println!("  Service file: {}", path.display());
                }
                println!("  Port:         {}", installer.port());
                println!("  Bind:         {}", installer.bind());
                println!("  Vault:        {}", installer.vault_dir().display());
            }
            McpService::Uninstall => {
                installer.uninstall()?;
                println_quiet_aware(quiet, "Service uninstalled successfully.");
            }
            McpService::Status => {
                let status = installer.status()?;
                println!("Status: {status}");
                if let Ok(path) = installer.service_file_path() {
                    println!("  Service file: {}", path.display());
                }
                if let Some(legacy) = installer.legacy_service_file() {
                    println!(
                        "  Legacy file:  {} (leftover from an older install; re-run 'symvault mcp install' to migrate it)",
                        legacy.display()
                    );
                }
                println!("  Port:         {}", installer.port());
                println!("  Bind:         {}", installer.bind());
                println!("  Vault:        {}", installer.vault_dir().display());
            }
        }
        Ok::<(), symvault_core::error::CliError>(())
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            print_error_like_go(&error.formatted());
            ExitCode::from(error.code().value())
        }
    }
}

fn run_mcp_action(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    action: Option<McpAction>,
    flags: McpFlags,
    deprecated: bool,
    quiet: bool,
) -> ExitCode {
    let flags = match action {
        Some(McpAction::Install { .. }) => {
            return run_mcp_service(explicit_vault, profile, quiet, McpService::Install);
        }
        Some(McpAction::Status { .. }) => {
            return run_mcp_service(explicit_vault, profile, quiet, McpService::Status);
        }
        Some(McpAction::Uninstall { .. }) => {
            return run_mcp_service(explicit_vault, profile, quiet, McpService::Uninstall);
        }
        Some(McpAction::Token { args }) => return deprecated_stubs::serve_token(&args),
        Some(McpAction::Oauth { action }) => {
            return match action {
                Some(OauthAction::Approve { flow, json }) => {
                    let vault = match resolve_vault(explicit_vault, profile) {
                        Ok(vault) => vault,
                        Err(message) => {
                            eprintln!("Error: {message}");
                            return std::process::ExitCode::from(9);
                        }
                    };
                    crate::oauth_approval::run(&vault, &flow, json)
                }
                None => {
                    eprintln!("Error: `symvault mcp oauth` needs an action: approve --flow <id>");
                    std::process::ExitCode::from(9)
                }
            };
        }
        Some(McpAction::Serve { flags }) => flags,
        None => flags,
    };
    if deprecated {
        eprintln!("Warning: 'symvault serve' is deprecated, use 'symvault mcp' instead.");
    }
    run_mcp(
        explicit_vault,
        profile,
        flags.agent.as_deref(),
        flags.stdio,
        &flags.bind,
        flags.port,
        &flags.tls_cert,
        &flags.tls_key,
        &flags.tls_ca,
        flags.allow_locked,
        quiet,
    )
}

#[allow(clippy::too_many_arguments)] // Direct dispatch of CLI flags.
fn run_mcp(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    agent: Option<&str>,
    stdio: bool,
    bind: &str,
    port: i64,
    tls_cert: &str,
    tls_key: &str,
    tls_ca: &str,
    allow_locked: bool,
    _quiet: bool,
) -> ExitCode {
    let result = (|| {
        if allow_locked && !stdio {
            return Err("--allow-locked is only supported in --stdio mode".to_owned());
        }
        if bind.is_empty() {
            return Err("--bind must not be empty; use '127.0.0.1' for localhost-only".to_owned());
        }
        let agent = agent.filter(|name| !name.is_empty());
        if stdio && agent.is_none() {
            return Err("--agent is required in --stdio mode".to_owned());
        }
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        // Issue #1649: a hardened main vault keeps no identity in this
        // process. Every tool call that needs one asks the helper session,
        // drops the answer when the call returns, and answers `locked` while
        // no session is active — so the server starts and keeps serving where
        // 0.26.0 refused with exit 5. The open-time configuration check is the
        // same one the unlock path performs before it reads an identity.
        let identity = if crate::hardened_session::required(&vault)? {
            device::resolve_configuration(&vault, !stdio)?;
            crate::hardened_session::mcp_identity(&vault)
        } else {
            match device::unlock_vault_for_transport(&vault, !stdio) {
                Ok(identity) => symvault_mcp::VaultIdentity::Held(identity),
                // The read-only mode covers every typed `locked` answer: the
                // legacy text and the hardened refusal that carries exit class 4.
                Err(error)
                    if stdio
                        && allow_locked
                        && (error.starts_with("vault locked:")
                            || crate::hardened_session::split_refusal(&error)
                                .is_some_and(|(code, _)| code == 4)) =>
                {
                    eprintln!(
                        "Vault is locked; starting MCP server in read-only mode. Run 'symvault unlock' to enable vault tools."
                    );
                    return mcp_commands::run_locked_stdio(&vault);
                }
                Err(error) => return Err(error),
            }
        };
        let runtime = runtime_session_manager();
        let keyring = runtime
            .keyring
            .as_deref()
            .ok_or_else(|| "MCP audit keyring unavailable".to_owned())?;
        mcp_commands::install_auth_guard(authguard::mcp_seams(runtime.keyring.clone()));
        mcp_commands::run(
            &vault,
            agent,
            identity,
            keyring,
            stdio,
            bind,
            u16::try_from(port).unwrap_or(0),
            tls_cert,
            tls_key,
            tls_ca,
            || {
                let cache = runtime.cache_status();
                (
                    touch_id_available(),
                    cache.backend,
                    cache.persistent,
                    cache.message,
                )
            },
        )
        .map_err(|error| {
            if stdio {
                format!("stdio server: {error}")
            } else {
                error
            }
        })
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Issue #1648: a hardened-vault refusal carries its own exit class
        // (`locked` 4, `keychain_hardening_unavailable` 5) and prints once.
        Err(error) if crate::hardened_session::split_refusal(&error).is_some() => {
            report_failed_passphrase_read(&error, false).unwrap_or(ExitCode::from(1))
        }
        // Go's `wrapVaultError` passes an `ExitConfigError` through unchanged (its message
        // never contains `load config`, which would be rewrapped), so `ExecuteRoot` exits 6
        // with the doctor hint.
        Err(error) if is_config_invalid(&error) => report_config_invalid(&error),
        // `mcp serve` (HTTP) prompts for the passphrase; an EOF there is an `ExitLocked` error
        // (exit 4 and the locked hint), which `wrapVaultError` passes through.
        Err(error) if error.starts_with(READ_PASSPHRASE_PREFIX) => {
            report_failed_passphrase_read(&error, false).unwrap_or(ExitCode::from(4))
        }
        Err(error) => {
            print_error_like_go(&error);
            if error.starts_with("vault not initialized") {
                eprintln!(
                    "Run 'symvault init' for a quick start, or 'symvault setup' for the guided wizard."
                );
                ExitCode::from(3)
            } else if error.starts_with("vault locked:") {
                if error
                    .contains("SYMVAULT_PASSPHRASE is set but env passphrase unlock is disabled")
                {
                    eprintln!(
                        "Set SYMVAULT_ALLOW_ENV_PASSPHRASE=1 or security.allow_env_passphrase: true in config.yaml to allow SYMVAULT_PASSPHRASE for non-interactive use."
                    );
                } else {
                    eprintln!(
                        "Unlock with 'symvault unlock'. For non-interactive use, set SYMVAULT_PASSPHRASE together with SYMVAULT_ALLOW_ENV_PASSPHRASE=1 (or security.allow_env_passphrase: true in config.yaml) — the passphrase variable alone is ignored."
                    );
                }
                ExitCode::from(4)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)] // Direct dispatch of CLI flags.
fn run_set(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    query: &str,
    value: Option<String>,
    stdin_value: bool,
    allow_empty: bool,
    force: bool,
    totp_secret: Option<String>,
    totp_issuer: Option<String>,
    totp_account: Option<String>,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        // Go reads and validates the value before `WithVault` resolves and
        // unlocks the vault, so input errors never trigger an unlock. Every
        // failure is returned from `RunE` (cobra and `ExecuteRoot` each print
        // it), so the pre-unlock ones go through `reported`.
        let (path, field) = set_input::split_query(query);
        let target_field = if field.is_empty() { "password" } else { field };
        let mut value = value;
        if stdin_value {
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            io::stdin()
                .lock()
                .read_until(b'\n', &mut bytes)
                .map_err(|error| reported(1, &format!("read --stdin-value: {error}"), None))?;
            if bytes.is_empty() {
                return Err(reported(1, "read --stdin-value: EOF", None));
            }
            let line = stdin_input::go_string(&bytes);
            // Go overwrites `SetValue`, so a terminal stdin warns here too.
            value = Some(line.trim_end_matches(['\r', '\n']).to_owned());
        }
        add_commands::warn_argv_exposure_values(
            value.as_deref().unwrap_or_default(),
            totp_secret.as_deref().unwrap_or_default(),
            false,
        );

        let mut data = BTreeMap::new();
        if let Some(value) = value {
            if value.is_empty() && write_commands::sensitive_field(target_field) && !allow_empty {
                return Err(reported(
                    9,
                    &format!(
                        "cannot set empty value for sensitive field {target_field:?} (use --allow-empty to override)"
                    ),
                    None,
                ));
            }
            if !force && target_field == "password" && !value.is_empty() {
                symvault_core::password::validate_password_strength(&value)
                    .map_err(|error| reported(1, &error, None))?;
            }
            data.insert(target_field.to_owned(), serde_json::Value::String(value));
        } else if !field.is_empty() {
            let value =
                set_input::read_confirmed_field_value(field, allow_empty).map_err(|error| {
                    match error {
                        set_input::InputError::Invalid(message) => reported(9, &message, None),
                        set_input::InputError::General(message) => reported(1, &message, None),
                    }
                })?;
            data.insert(field.to_owned(), serde_json::Value::String(value));
        } else {
            data = set_input::collect_entry_data(totp_secret.as_deref().unwrap_or_default(), force)
                .map_err(|error| reported(1, &error, None))?;
        }
        let data = write_commands::apply_totp_flags(
            data,
            totp_secret.as_deref(),
            totp_issuer.as_deref(),
            totp_account.as_deref(),
        )
        .map_err(|error| reported(1, &error, None))?;
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        write_commands::set_fields(&vault, &identity, path, data)?;
        if !quiet {
            println!("Entry saved: {path}");
        }
        Ok::<(), String>(())
    })();
    finish_vault_result_doubled_exit3(result)
}

fn run_delete(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    path: &str,
    yes: bool,
    output: &str,
    json: bool,
    quiet: bool,
) -> ExitCode {
    let format = if json { "json" } else { output };
    let print_structured = |value: serde_json::Value| -> Result<(), String> {
        match format {
            "yaml" => io::stdout()
                .lock()
                .write_all(
                    symvault_gojson::yaml::to_string(&symvault_gojson::yaml::Node::from_json(
                        &value,
                    ))
                    .as_bytes(),
                )
                .map_err(|error| error.to_string()),
            _ => {
                println!("{value}");
                Ok(())
            }
        }
    };
    let result = (|| {
        // Go's `WithVault` unlocks (and warns about an environment passphrase)
        // before the confirmation prompt.
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        if !yes {
            eprint!("Delete {path}? (y/N): ");
            io::stderr()
                .flush()
                .map_err(|error| format!("delete confirmation prompt: {error}"))?;
            let mut answer = String::new();
            let read = io::stdin()
                .read_line(&mut answer)
                .map_err(|error| format!("delete confirmation: {error}"))?;
            if read == 0 {
                return Err(reported(1, "read confirmation: EOF", None));
            }
            if !answer.trim().eq_ignore_ascii_case("y") {
                if format == "text" {
                    eprintln!("Canceled");
                } else {
                    print_structured(
                        serde_json::json!({"deleted": false, "path": path, "canceled": true}),
                    )?;
                }
                return Ok::<(), String>(());
            }
        }
        match write_commands::delete(&vault, &identity, path) {
            Ok(()) => {}
            Err(error) if error.starts_with("entry not found: ") => {
                return Err(reported(
                    2,
                    &format!("cannot delete entry: {error}: entry not found"),
                    Some("Try: symvault find <search-term>"),
                ));
            }
            Err(error) => return Err(error),
        }
        if format == "text" {
            if !quiet {
                println!("Deleted: {path}");
            }
        } else {
            print_structured(serde_json::json!({"deleted": true, "path": path}))?;
        }
        Ok::<(), String>(())
    })();
    finish_vault_result_doubled_exit3(result)
}

/// `symvault import review <list|promote>` — the word dispatch mirrors
/// cobra's Find on the first non-flag argument. Arg validation runs before
/// any vault access, matching cobra's Args validators (the fixture's arg
/// errors carry no passphrase warning).
fn run_import_review(
    rest: &[OsString],
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    overwrite: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        match rest.first().map(|word| word.to_string_lossy()) {
            // Bare `review`: the oracle prints the cobra group help and
            // exits 0. Help rendering is a documented non-goal (same class
            // as `symvault help`); exit status and silence are matched.
            None => Ok(()),
            Some(word) if word == "list" => {
                if rest.len() > 1 {
                    return Err(format!(
                        "unknown command {:?} for \"symvault import review list\"",
                        rest[1].to_string_lossy()
                    ));
                }
                let vault = resolve_vault(explicit_vault, profile)?;
                require_initialized(&vault)?;
                let identity = device::unlock_vault(&vault)?;
                import_review_commands::list(&vault, &identity, quiet)
            }
            Some(word) if word == "promote" => {
                let promote_args = &rest[1..];
                if promote_args.len() != 1 {
                    return Err(format!("accepts 1 arg(s), received {}", promote_args.len()));
                }
                // ponytail: import ids are generated ASCII; a non-UTF-8 id
                // is rejected instead of lossy-mangled (Go keeps raw
                // os.Args bytes). Upgrade path: carry OsStr into the prefix.
                let import_id = promote_args[0]
                    .to_str()
                    .ok_or_else(|| "import id is not valid UTF-8".to_owned())?;
                let vault = resolve_vault(explicit_vault, profile)?;
                require_initialized(&vault)?;
                let identity = device::unlock_vault(&vault)?;
                import_review_commands::promote(&vault, &identity, import_id, overwrite, quiet)
            }
            Some(word) => Err(format!(
                "unknown command {word:?} for \"symvault import review\""
            )),
        }
    })();
    if let Err(error) = &result
        && !is_not_initialized(error)
        && !is_config_invalid(error)
        && !error.starts_with(READ_PASSPHRASE_PREFIX)
    {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_vault_result(result)
}

#[allow(clippy::too_many_arguments)] // Direct dispatch of CLI flags.
fn run_import(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    source: &Path,
    format: Option<&str>,
    dry_run: bool,
    prefix: &str,
    skip_existing: bool,
    overwrite: bool,
    mapping: &str,
    quarantine: bool,
    quiet: bool,
) -> ExitCode {
    let mut stdout = io::stdout();
    let mut reporter = import_commands::Reporter::new(&mut stdout, quiet);
    let result = (|| {
        // Go resolves the format, prints its reports, checks the flag
        // conflicts and parses the source before it opens the vault, so a bad
        // source never reaches the passphrase or the "not initialized" check.
        let options = import_commands::ImportOptions {
            source: source.to_owned(),
            format: format.map(str::to_owned),
            dry_run,
            prefix: prefix.to_owned(),
            skip_existing,
            overwrite,
            mapping: mapping.to_owned(),
            quarantine_id: if quarantine {
                Some(import_commands::generate_import_id()?)
            } else {
                None
            },
        };
        let prepared = import_commands::prepare(&options, &mut reporter)?;
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let identity = device::unlock_vault(&vault)?;
        let result = import_commands::apply(
            &vault,
            &identity,
            prepared,
            &options,
            &mut reporter,
            write_commands::import_fields,
            write_commands::replace_fields,
            |root, identity, path, secret_type| {
                write_commands::set_secret_type(root, identity, path, secret_type)
            },
        )?;
        reporter.line(&format!(
            "Import summary: {} imported, {} skipped",
            result.imported, result.skipped
        ));
        Ok::<(), import_commands::ApplyError>(())
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // `cli.WithVault` -> `unlockVault` wraps a configuration that does not
        // load or validate in an `ExitConfigError`: exit 6 and the doctor hint
        // (plain and `--dry-run` alike; the source was parsed first).
        Err(error) if is_config_invalid(&error) => report_config_invalid(&error.lossy()),
        // `unlockVault` wraps a failed passphrase read (EOF at the prompt, no cached
        // identity) in an `ExitLocked` error: exit 4 and the locked hint.
        Err(error) if error.to_string().starts_with(READ_PASSPHRASE_PREFIX) => {
            report_failed_passphrase_read(&error.lossy(), false).unwrap_or(ExitCode::from(4))
        }
        // Cobra and the root executor each print a failure of this command.
        // The message is the exact Go byte string: an entry path that is not
        // valid UTF-8 appears in it unchanged.
        Err(error) if !is_not_initialized(&error) => {
            print_error_bytes_like_go(&error.0);
            ExitCode::from(1)
        }
        Err(error) => finish_vault_result(Err(error.lossy())),
    }
}

/// Go's `cli.ConfirmInteractive` as `export` uses it: the prompt goes to stderr,
/// one line is read from stdin, and only `y` (any case, surrounding space
/// trimmed) confirms. End of input before any byte is an error, not a refusal.
fn confirm_export() -> Result<bool, String> {
    eprint!("Export all vault entries as plaintext? (y/N): ");
    io::stderr()
        .flush()
        .map_err(|error| format!("export confirmation failed: read confirmation: {error}"))?;
    let mut answer = Vec::new();
    std::io::BufRead::read_until(&mut io::stdin().lock(), b'\n', &mut answer)
        .map_err(|error| format!("export confirmation failed: read confirmation: {error}"))?;
    if answer.is_empty() {
        return Err("export confirmation failed: read confirmation: EOF".to_owned());
    }
    Ok(String::from_utf8_lossy(&answer).trim().to_lowercase() == "y")
}

fn run_unlock(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    check: bool,
    ttl_override: Option<&str>,
    json: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let runtime = runtime_session_manager();
        // Parse before --check so an invalid override is an input error even
        // when no session lookup is needed.
        let ttl_override = ttl_override
            .map(session_commands::parse_ttl_override)
            .transpose()?
            .flatten();
        if check {
            // Issue #1648: each vault kind answers from the session it owns —
            // the helper's typed `status` reply for a hardened main vault, the
            // presence-free `agent-session` item for an agent vault, the legacy
            // cache otherwise. None of them prompts and none changes state.
            let answer = unlock_check(&vault, &runtime)?;
            // `--json` prints exactly one document on stdout; text mode keeps
            // the frozen `Session active` stderr line and exit classes.
            if json {
                print!("{}", session_commands::render_unlock_check(&answer, json)?);
            }
            if answer.unlocked {
                // Go writes this with `fmt.Fprintln(os.Stderr, ...)`: `--quiet` does not
                // silence it (ADR 0037 R15 recording).
                eprintln!("Session active");
                return Ok::<(), String>(());
            }
            // The shipped locked answer of every vault kind: exit 4, the doubled
            // `no active session: vault locked` line and the unlock hint.
            return Err("no active session".to_owned());
        }
        // Issue #1648 point 1: a hardened vault unlocks through the helper
        // session (§4.2.2) — exactly one presence sheet, an 8-hour maximum, no
        // idle lock and no legacy `symvault:<vault>` session item (T-HK12).
        if crate::hardened_session::required(&vault)? {
            return unlock_hardened(&vault, ttl_override);
        }
        // §4.5/C-2: the agent vault is headless and presence-free; its window
        // lives in the `agent-session` DP item and never in the login keychain.
        if crate::hardened_agent::required(&vault)? {
            return unlock_agent(&vault, ttl_override);
        }
        // Issue #1648 round 2: a complete vault on a build that cannot serve it
        // refuses instead of writing the legacy session cache.
        if crate::hardened_session::state_hardened(&vault)? {
            return Err(crate::hardened_session::unsupported_platform_refusal());
        }
        // `UnlockVaultForSession` resolves the configuration first, like every open.
        device::resolve_configuration(&vault, true)?;
        // Issue #1647 / D8: the CLI session is eight hours from the start with
        // no idle lock, for every vault kind. `config.sessionTimeout` and
        // `sessionMaxLifetime` stay parsed for config compatibility but no
        // longer install an idle window here.
        let (ttl, max_lifetime) = session_commands::session_lifetime();
        session_commands::note_fixed_session(ttl_override);
        let config = Config::load(vault.join("config.yaml"))
            .map_err(|error| format!("load config: {error}"))?;
        let config_bytes =
            fs::read(vault.join("config.yaml")).map_err(|error| format!("read config: {error}"))?;
        let identity_bytes = fs::read(vault.join("identity.age"))
            .map_err(|error| format!("read identity: {error}"))?;
        let passphrase = unlock_passphrase(&config_bytes, &config, &vault, &runtime)?;
        let decrypted_identity =
            identity_error::open_identity(&vault, &identity_bytes, passphrase.as_bytes())
                .map_err(|error| format!("open vault: {error}"))?;
        device::open_unlocked_vault(&vault, &decrypted_identity)
            .map_err(|error| format!("open vault: {error}"))?;
        let vault_string = vault
            .to_str()
            .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
        runtime
            .manager
            .save_passphrase(vault_string, passphrase.as_bytes(), ttl, max_lifetime)
            .map_err(|error| format!("save session: {error}"))?;
        // Go treats identity-cache persistence as best effort after saving the
        // passphrase session. Keep the parsed identity alive and persist its
        // canonical zeroizing representation.
        let identity_string = symvault_crypto::identity_string(&decrypted_identity);
        let _ = runtime.manager.save_identity(
            vault_string,
            identity_string.as_bytes(),
            ttl,
            max_lifetime,
        );
        if !runtime.cache_status().persistent {
            return Err(
                "session cache is memory-only; 'symvault unlock' cannot unlock future serve processes. Start serve with SYMVAULT_PASSPHRASE or use a build with OS keyring support".to_owned(),
            );
        }
        // Go prints `time.Duration.String()` through `cliout.Hintf`, which the
        // `--quiet` flag does not reach: sub-second TTLs keep their fraction
        // (`1.5s`, `999ms`, `1ns`) and the line stays under `--quiet`.
        // Issue #1647 / D8: every `unlock` states the same session policy as
        // `doctor`'s `idle_lock` row.
        eprintln!("{}", session_commands::unlocked_session_line());
        Ok::<(), String>(())
    })();
    finish_session_result(result, true, 3)
}

/// Issue #1648 / design §4.2.2: `unlock --check` for a hardened vault. An
/// active helper session answers `identity` without a prompt; anything else is
/// the shipping `no active session` (exit 4) with its hint.
/// One stderr note when a caller passed `--ttl`: the maximum is fixed (8 h, no
/// idle lock), so the flag cannot change anything (D8, C-2, issue #1647).
fn note_fixed_session(ttl_override: Option<std::time::Duration>) {
    session_commands::note_fixed_session(ttl_override);
}

/// `8h0m0s`, the Go duration form `doctor` and `unlock` print.
fn session_ttl_text() -> String {
    session_commands::session_ttl_text()
}

/// `unlock --check`: the session window of `vault`, read from the source that
/// owns it for this vault kind.
///
/// * a hardened main vault asks the helper's typed `status` request — never
///   prompts, never changes state, and answers with the seconds left;
/// * a hardened agent vault reads its presence-free `agent-session` window;
/// * every other vault reads the legacy `symvault:<vault>` cache, which knows
///   presence but not a remaining lifetime (`expires_in_s: null`).
fn unlock_check(
    vault: &Path,
    runtime: &RuntimeSession,
) -> Result<session_commands::UnlockCheck, String> {
    use session_commands::{SESSION_AGENT, SESSION_HELPER, SESSION_LEGACY, UnlockCheck};

    if crate::hardened_session::required(vault)? {
        let session = crate::hardened_session::require_session()?;
        let status = match session.status(vault) {
            Ok(status) => status,
            // `status` reports a closed session instead of failing, but a typed
            // `locked` refusal (the state policy declining the request) is the
            // same locked answer the identity request produced before, not an
            // error with a different exit class.
            Err(error) => {
                let refusal = crate::hardened_session::refusal_for(error);
                if crate::hardened_session::split_refusal(&refusal)
                    .is_some_and(|(code, _)| code == 4)
                {
                    return Ok(UnlockCheck::locked(
                        SESSION_HELPER,
                        session_commands::IDLE_LOCK,
                    ));
                }
                return Err(refusal);
            }
        };
        return Ok(if status.unlocked {
            UnlockCheck::active(
                SESSION_HELPER,
                Some(status.expires_in_s),
                session_commands::IDLE_LOCK,
            )
        } else {
            UnlockCheck::locked(SESSION_HELPER, session_commands::IDLE_LOCK)
        });
    }
    if crate::hardened_agent::required(vault)? {
        return Ok(match crate::hardened_agent::status(vault)? {
            crate::hardened_agent::AgentSession::Active { expires_in_s } => UnlockCheck::active(
                SESSION_AGENT,
                Some(expires_in_s),
                session_commands::IDLE_LOCK,
            ),
            crate::hardened_agent::AgentSession::Locked => {
                UnlockCheck::locked(SESSION_AGENT, session_commands::IDLE_LOCK)
            }
        });
    }
    Ok(
        if session_commands::session_active(&runtime.manager, vault) {
            // The legacy cache stores two independently renewed windows and no
            // single remaining lifetime, so the countdown stays unknown rather than
            // guessed.
            UnlockCheck::active(SESSION_LEGACY, None, session_commands::IDLE_LOCK)
        } else {
            UnlockCheck::locked(SESSION_LEGACY, session_commands::IDLE_LOCK)
        },
    )
}

/// Issue #1648 round 2 / §4.5 + C-2: `unlock` for a hardened agent vault.
///
/// Presence-free by design: the identity comes from `agent-identity-cache`
/// decrypted with `agent-wrap-key`, and the window is written to
/// `agent-session`. No prompt, no helper, no login-keychain item.
fn unlock_agent(vault: &Path, ttl_override: Option<std::time::Duration>) -> Result<(), String> {
    note_fixed_session(ttl_override);
    device::resolve_configuration(vault, true)?;
    let outcome = crate::hardened_agent::unlock(vault)?;
    // Prove the identity opens this vault before reporting success.
    let identity = crate::hardened_session::identity_any(vault)?
        .ok_or_else(|| "open vault: the agent vault has no identity".to_owned())?;
    device::open_unlocked_vault(vault, &identity)
        .map_err(|error| format!("open vault: {error}"))?;
    if outcome.already_unlocked {
        eprintln!(
            "Session active (agent vault, {} left of the fixed maximum)",
            symvault_core::config::go_duration_string(
                i128::try_from(u128::from(outcome.expires_in_s) * 1_000_000_000)
                    .unwrap_or(i128::MAX)
            )
        );
    } else {
        eprintln!(
            "Vault unlocked (agent vault session TTL: {}, idle lock: {})",
            session_ttl_text(),
            crate::hardened_agent::IDLE_LOCK
        );
    }
    Ok(())
}

/// Issue #1648 / design §4.2.2 + D8: `unlock` for a hardened vault.
///
/// `begin_unlock` is the only operation that prompts (exactly one presence
/// sheet). The session then lasts at most eight hours, has no idle timeout and
/// is not extended, so `--ttl` cannot apply: the flag is accepted (design §10.3
/// step 6a runs `unlock --ttl 8h`) and one note explains the fixed maximum.
fn unlock_hardened(vault: &Path, ttl_override: Option<std::time::Duration>) -> Result<(), String> {
    note_fixed_session(ttl_override);
    // The configuration is resolved first, like every other open.
    device::resolve_configuration(vault, true)?;
    let config_bytes =
        fs::read(vault.join("config.yaml")).map_err(|error| format!("read config: {error}"))?;
    let session = crate::hardened_session::require_session()?;
    // The fallback exists only when the helper holds neither an identity cache
    // nor a presence slot; it is the shipping passphrase policy, never the
    // legacy session cache.
    let mut typed_passphrase = || {
        if hardened_rotation::tty_available() {
            session_input::unlock_passphrase_for_session(&config_bytes)
        } else {
            session_input::unlock_passphrase_noninteractive(&config_bytes, false)
        }
    };
    crate::hardened_session::unlock_with(session.as_ref(), vault, &mut typed_passphrase)?;
    // Prove the helper's identity opens this vault before reporting success.
    let identity = crate::hardened_session::identity_with(session.as_ref(), vault)?;
    device::open_unlocked_vault(vault, &identity)
        .map_err(|error| format!("open vault: {error}"))?;
    eprintln!("{}", session_commands::unlocked_session_line());
    Ok(())
}

/// Go `passphraseForBiometricSetup` (cmd/auth/auth.go): a cached session
/// passphrase, else a bare `ReadHiddenInput("Passphrase: ")`. It is not
/// `UnlockVault`: no passphrase policy, no Touch ID and a failed read is a plain
/// error (exit 1), not `ExitLocked`. Its `SYMVAULT_PASSPHRASE` branch is dead in
/// the shipped binary because `main` moves the variable out of the environment
/// (`SniffAndClearEnvPassphrase`) before any command runs.
#[cfg(target_os = "macos")]
fn passphrase_for_biometric_setup(
    vault: &Path,
    runtime: &RuntimeSession,
) -> Result<Zeroizing<String>, String> {
    let vault_string = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    if let Ok(bytes) = runtime.manager.load_passphrase(vault_string)
        && !bytes.is_empty()
    {
        return String::from_utf8(bytes)
            .map(Zeroizing::new)
            .map_err(|_| "cached session passphrase is not valid UTF-8".to_owned());
    }
    session_input::read_passphrase("Passphrase: ")
}

/// Go's `Touch ID skipped` warning (`internal/cli/unlock.go`).
const TOUCH_ID_SKIPPED: &str = "Touch ID skipped (no GUI session); use 'symvault unlock' in a graphical session or enable security.allow_env_passphrase / SYMVAULT_ALLOW_ENV_PASSPHRASE";

/// `touchid && !interactive && !SessionHasGUISession()`: the branch that follows
/// Go's `touchid && SessionHasGUISession()` attempt.
const fn touch_id_skip_warning(touch_id: bool, interactive: bool, gui_session: bool) -> bool {
    touch_id && !interactive && !gui_session
}

fn unlock_passphrase(
    config_bytes: &[u8],
    config: &Config,
    vault: &Path,
    runtime: &RuntimeSession,
) -> Result<Zeroizing<String>, String> {
    unlock_passphrase_with_mode(config_bytes, config, vault, runtime, true)
}

fn unlock_passphrase_with_mode(
    config_bytes: &[u8],
    config: &Config,
    vault: &Path,
    runtime: &RuntimeSession,
    interactive: bool,
) -> Result<Zeroizing<String>, String> {
    let vault_string = vault
        .to_str()
        .ok_or_else(|| "vault path is not valid UTF-8".to_owned())?;
    // An explicit unlock first reuses a valid cached passphrase. This mirrors
    // Go's session resolver and avoids prompting or invoking Touch ID when a
    // persistent session is already available.
    if let Ok(bytes) = runtime.manager.load_passphrase(vault_string)
        && !bytes.is_empty()
    {
        return String::from_utf8(bytes)
            .map(Zeroizing::new)
            .map_err(|_| "cached session passphrase is not valid UTF-8".to_owned());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (config, vault, runtime);
    #[cfg(target_os = "macos")]
    if config.effective_auth_method() == symvault_core::config::AuthMethod::Touchid
        && session_commands::gui_session_available()
        && !is_test_or_ci()
    {
        let touch_id = symvault_platform::MacOsTouchId;
        match session_commands::load_touch_id_passphrase(
            vault,
            touch_id_items(runtime).as_ref(),
            &touch_id,
        ) {
            Ok(bytes) => {
                let passphrase = String::from_utf8(bytes.to_vec())
                    .map_err(|_| "Touch ID passphrase is not valid UTF-8".to_owned())?;
                return Ok(Zeroizing::new(passphrase));
            }
            // Every other failure falls through to the passphrase prompt
            // silently, as in Go; this one would otherwise stay invisible and
            // the user could not tell why Touch ID never works.
            Err(error) if error == session_commands::LEGACY_TOUCH_ID_ITEM_ERROR => {
                eprintln!("Warning: {error}");
            }
            Err(_) => {}
        }
    }
    // `resolveUnlockPassphrase`: Touch ID is a GUI prompt, so a script without a
    // GUI session is told why it was skipped (`cliout.Warnf`, silenced by --quiet).
    if touch_id_skip_warning(
        config.effective_auth_method() == symvault_core::config::AuthMethod::Touchid,
        interactive,
        session_commands::gui_session_available(),
    ) && !session_input::is_quiet()
    {
        eprintln!("{TOUCH_ID_SKIPPED}");
    }
    if interactive {
        session_input::unlock_passphrase_for_session(config_bytes)
    } else {
        session_input::unlock_passphrase_noninteractive(
            config_bytes,
            runtime.cache_status().persistent,
        )
    }
}

fn run_auth_status(
    explicit_vault: Option<&Path>,
    profile: Option<&str>,
    output_format: &str,
    json: bool,
    quiet: bool,
) -> ExitCode {
    let result = (|| {
        let vault = resolve_vault(explicit_vault, profile)?;
        require_initialized(&vault)?;
        let config = Config::load(vault.join("config.yaml"))
            .map_err(|error| format!("load config: {error}"))?;
        let runtime = runtime_session_manager();
        let cache = runtime.cache_status();
        let status = session_commands::auth_status(
            &vault,
            config.effective_auth_method(),
            cache,
            touch_id_available(),
        )?;
        let rendered = session_commands::render_status(&status, output_format, json, quiet)?;
        if !rendered.is_empty() {
            print!("{rendered}");
        }
        Ok::<(), String>(())
    })();
    // Go prints a plain (non-CLIError) failure twice, "vault not initialized"
    // included: cobra reports it, then ExecuteRoot does.
    if let Err(error) = &result {
        let _ = writeln!(io::stderr(), "Error: {error}");
    }
    finish_session_result(result, false, 1)
}

const UNLOCK_LOCKED_HINT: &str = "Enable Touch ID with 'symvault auth set touchid', or for non-interactive use set SYMVAULT_PASSPHRASE together with SYMVAULT_ALLOW_ENV_PASSPHRASE=1 (or security.allow_env_passphrase: true in config.yaml) — the passphrase variable alone is ignored.";

fn finish_session_result(
    result: Result<(), String>,
    locked_error: bool,
    not_initialized_code: u8,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(code) = report_failed_passphrase_read(&error, locked_error) {
                return code;
            }
            if not_initialized_code == 3 && is_not_initialized(&error) {
                write_not_initialized(&error);
                return ExitCode::from(3);
            }
            if locked_error && error.starts_with("session cache is memory-only") {
                // Cobra reports the ExitLocked error, then `ExecuteRoot` does and
                // adds the `unlock` flavour of the locked hint.
                print_error_like_go(&error);
                let _ = writeln!(io::stderr(), "{UNLOCK_LOCKED_HINT}");
                return ExitCode::from(4);
            }
            if locked_error && error == "no active session" {
                // `unlock --check` without a session: the same ExitLocked CLIError,
                // wrapping `ErrVaultLocked` (ADR 0037 R15 recording).
                print_error_like_go("no active session: vault locked");
                let _ = writeln!(io::stderr(), "{UNLOCK_LOCKED_HINT}");
                return ExitCode::from(4);
            }
            if locked_error && error.starts_with("open vault: ") {
                // `UnlockVaultForSession` wraps the open failure in a CLIError,
                // which cobra and `ExecuteRoot` each print.
                print_error_like_go(&error);
                return ExitCode::from(1);
            }
            let _ = writeln!(io::stderr(), "Error: {error}");
            if error.contains("vault not initialized") {
                ExitCode::from(not_initialized_code)
            } else if locked_error && error == "no active session" {
                ExitCode::from(4)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

/// Deprecation notices of the hidden v4.0 compatibility commands.
///
/// Copied verbatim from `cmd/mcp/mcp_token.go` and `cmd/mcp/mcp_config.go` in
/// the pinned oracle (`3232e31f`, release `unreleased`) and re-verified against
/// the built oracle binary; see `tests/cli_alias_deprecated_stubs.rs` for the
/// byte-exact capture and the reproduction command.
const DEPRECATED_MCP_TOKEN_GROUP: &str =
    "This command is deprecated in v4.0. Use: symvault agent token <new|list|revoke|rotate> <name>";
const DEPRECATED_MCP_TOKEN_CREATE: &str =
    "This command is deprecated in v4.0. Use: symvault agent token new <name>";
const DEPRECATED_MCP_TOKEN_LIST: &str =
    "This command is deprecated in v4.0. Use: symvault agent token list <name>";
const DEPRECATED_MCP_TOKEN_REVOKE: &str =
    "This command is deprecated in v4.0. Use: symvault agent token revoke <name> <token-id>";
const DEPRECATED_MCP_CONFIG: &str =
    "This command is deprecated in v4.0. Use: symvault agent install <agent> --config-only";
const DEPRECATED_MCP_TOKEN_ROTATE: &str =
    "This command is deprecated in v4.0. Use: symvault agent token rotate <name>";

/// Maps the words after `mcp token` to the notice the oracle prints.
///
/// `serve token` maps through here as well: the oracle builds both parents
/// from one shared `newMcpTokenCmd()` (`cmd/mcp/serve.go`), so the notices
/// are the same bytes on both paths.
///
/// Cobra has no `Args` restriction on the group or its subcommands, so an
/// unknown word (`mcp token bogus`, `serve token bogus`) falls through to the
/// group handler and prints the group notice — verified against the pinned
/// oracle.
fn deprecated_token_message(first: Option<&str>) -> &'static str {
    match first {
        Some("create") => DEPRECATED_MCP_TOKEN_CREATE,
        Some("list") => DEPRECATED_MCP_TOKEN_LIST,
        Some("revoke") => DEPRECATED_MCP_TOKEN_REVOKE,
        _ => DEPRECATED_MCP_TOKEN_GROUP,
    }
}

/// Reproduces the oracle's output for a deprecated compatibility command.
///
/// Go's `cliout.Warnf` prints the deprecation notice first, the returned
/// `ExitNotFound` error is rendered by the command runner and again by the root
/// handler (hence the duplicated `Error: ` line, same as `print_error_like_go`),
/// and `HintForError` falls back to the generic not-found hint. All four lines
/// are printed, and `--quiet` does **not** silence them — verified against the
/// pinned oracle: empty stdout, exit status 2, identical stderr with and without
/// `--quiet`.
fn deprecated_stub_message(message: &str) -> ExitCode {
    let mut stderr = io::stderr();
    let _ = writeln!(stderr, "{message}");
    let _ = writeln!(stderr, "Error: {message}");
    let _ = writeln!(stderr, "Error: {message}");
    let _ = writeln!(stderr, "Try: symvault find <search-term>");
    ExitCode::from(2)
}

/// Prints one error line the way Go's CLI does.
///
/// Cobra writes the failure from the command's own `RunE` and again from
/// `ExecuteRoot`, so the identical `Error: …` line appears twice on stderr.
/// Verified against the pinned oracle for `config validate`, `auth set`,
/// `auth rotate-passphrase` and `get`'s mutually-exclusive flags. The duplicate
/// is contract parity, not a copy-paste bug.
fn print_error_like_go(message: &str) {
    print_error_bytes_like_go(message.as_bytes());
}

/// Marker of an error that was already written to stderr in Go's shape; the
/// remainder is the exit status. `finish_vault_result` only maps it to an exit
/// code, so handlers can reproduce Go's per-command exit classes (`not found`
/// = 2, usage = 9, ...) without a second error channel.
const REPORTED_PREFIX: &str = "\u{1}reported:";

/// Writes `Error: <message>` twice (cobra, then `ExecuteRoot`), then the
/// optional hint line, and returns the marker for `finish_vault_result`.
fn reported(code: u8, message: &str, hint: Option<&str>) -> String {
    print_error_like_go(message);
    if let Some(hint) = hint {
        let _ = writeln!(io::stderr(), "{hint}");
    }
    format!("{REPORTED_PREFIX}{code}")
}

/// Go's `file` commands fail with CLIErrors, each printed twice (cobra, then
/// `ExecuteRoot`) with its own exit class: a missing attachment field is
/// `not found` (2, with the `find` hint), and an entry without exactly one
/// recorded attachment needs `--field` (invalid input, 9). A child that outlives
/// `--timeout` is a plain error (1), printed the same way.
fn report_file_error(error: String) -> String {
    if error.starts_with("command timed out after ") || error.starts_with("failed to run command: ")
    {
        return reported(1, &error, None);
    }
    if error.starts_with("entry has no recorded attachment fields")
        || error.starts_with("entry has multiple attachment fields (")
    {
        return reported(9, &error, None);
    }
    if (error.starts_with("field ") || error.starts_with("chunk field "))
        && error.ends_with(" not found in entry")
    {
        return reported(2, &error, Some("Try: symvault find <search-term>"));
    }
    error
}

fn print_error_bytes_like_go(message: &[u8]) {
    let mut stderr = io::stderr();
    for _ in 0..2 {
        let _ = stderr.write_all(b"Error: ");
        let _ = stderr.write_all(message);
        let _ = stderr.write_all(b"\n");
    }
}

pub(crate) fn require_initialized(vault: &Path) -> Result<(), String> {
    if vault.join("identity.age").is_file() && vault.join("config.yaml").is_file() {
        Ok(())
    } else {
        Err("vault not initialized. Run 'symvault init' first".to_owned())
    }
}

/// Top-level command names for the HK decision table, derived from the typed
/// enum (I-3). Nested subcommands are generic product operations. No argument
/// is ever formatted or copied: the result is a static label.
macro_rules! command_operations {
    ($(($variant:ident, $name:literal)),* $(,)?) => {
        /// Every top-level operation name; also used by the coverage test so a
        /// newly added variant cannot silently skip the decision table.
        #[cfg_attr(not(test), allow(dead_code))]
        const COMMAND_OPERATIONS: &[&str] = &[$($name),*];

        fn product_operation(command: &Command) -> &'static str {
            match command {
                $(Command::$variant { .. } => $name),*
            }
        }
    };
}

command_operations! {
    (Ui, "ui"),
    (Intake, "intake"),
    (Completion, "completion"),
    (Run, "run"),
    (Broker, "broker"),
    (Share, "share"),
    (Approval, "approval"),
    (Policy, "policy"),
    (Agent, "agent"),
    (Init, "init"),
    (Setup, "setup"),
    (Add, "add"),
    (Edit, "edit"),
    (List, "list"),
    (Get, "get"),
    (Find, "find"),
    (Generate, "generate"),
    (Doctor, "doctor"),
    (Git, "git"),
    (Recipients, "recipients"),
    (Migrate, "migrate"),
    (Dynamic, "dynamic"),
    (Template, "template"),
    (Backup, "backup"),
    (Restore, "restore"),
    (File, "file"),
    (Verify, "verify"),
    (Sync, "sync"),
    (Remote, "remote"),
    (Profile, "profile"),
    (Audit, "audit"),
    (Export, "export"),
    (StartupProfile, "startup-profile"),
    (Mcp, "mcp"),
    (Serve, "serve"),
    (McpConfig, "mcp-config"),
    (McpTokenRotate, "mcp-token-rotate"),
    (Set, "set"),
    (Delete, "delete"),
    (Import, "import"),
    (Help, "help"),
    (Device, "device"),
    (Config, "config"),
    (Lock, "lock"),
    (Unlock, "unlock"),
    (Update, "update"),
    (Auth, "auth"),
    (Version, "version"),
}

/// R4-I1: only commands that cannot resolve a vault and never touch one stay
/// exempt before resolution. `init`, `setup` and `restore` must reach
/// [`preflight_exempt`], which allows them only for a genuinely fresh target;
/// the old outer exemption made its freshness check unreachable.
fn preflight_exempt_without_vault(command: &Command) -> bool {
    matches!(
        command,
        Command::Help { .. } | Command::Completion { .. } | Command::Version { .. }
    )
}

/// The target a command will actually touch: a positional `init <dir>` wins
/// over the resolved default vault in both the exemption and the preflight.
fn preflight_target<'a>(command: &'a Command, resolved_vault: &'a Path) -> PathBuf {
    match command {
        Command::Init { vault_dir, .. } => vault_dir
            .as_deref()
            .and_then(|path| expand_vault_path(path).ok())
            .unwrap_or_else(|| resolved_vault.to_path_buf()),
        _ => resolved_vault.to_path_buf(),
    }
}

/// I-3: bootstrap/diagnostic commands must be reachable before HK state exists.
/// `init` is exempt only for a target with no state record; a vault that has
/// already begun hardening still goes through the normal decision table.
fn preflight_exempt(command: &Command, resolved_vault: &Path) -> bool {
    match command {
        Command::Init { .. } => {
            symvault_hk::is_fresh_target(&preflight_target(command, resolved_vault))
        }
        // N-I2: setup/restore overwrite vault files; no blanket exemption.
        Command::Setup { .. } | Command::Restore { .. } => {
            symvault_hk::is_fresh_target(resolved_vault)
        }
        Command::Help { .. } | Command::Completion { .. } | Command::Version { .. } => true,
        _ => false,
    }
}

/// Value-free refusal for a preflight decision (§4.2.10b, §4.2.6).
///
/// Issue #1675: the stable code alone is not actionable, so a vault that has
/// not finished the hardening cutover gets the one next step on a second line.
/// The `Error: <code>` line and the exit class stay unchanged, so machine
/// readers and every recorded refusal keep working.
fn hk_refusal(error: symvault_hk::HkError) -> ExitCode {
    if error.code() == symvault_hk::Code::KeychainHardeningUnavailable {
        let _ = writeln!(
            io::stderr(),
            "Error: {}",
            symvault_hk::KEYCHAIN_HARDENING_MESSAGE
        );
    } else {
        let _ = writeln!(io::stderr(), "Error: {}", error.reason());
        if error.code() == symvault_hk::Code::HardeningMigrationRequired {
            let _ = writeln!(io::stderr(), "{}", hardening_commands::MIGRATION_NEXT_STEP);
        }
    }
    ExitCode::from(error.exit_code())
}

fn parse_vault_flag(value: &str) -> Result<PathBuf, std::convert::Infallible> {
    Ok(PathBuf::from(value))
}

pub(crate) fn resolve_vault(
    explicit: Option<&Path>,
    profile: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_vault_with(
        explicit,
        profile,
        |path| Config::load(path).map_err(|error| error.to_string()),
        false,
    )
}

/// [`resolve_vault`] that never emits a loader warning.
///
/// The S18 startup hook resolves the vault before the command does; Go prints a
/// loader warning once per load it performs *for the operator*, so this earlier
/// policy read must be silent or the recorded warning count doubles.
pub(crate) fn resolve_vault_quiet(
    explicit: Option<&Path>,
    profile: Option<&str>,
) -> Result<PathBuf, String> {
    resolve_vault_with(
        explicit,
        profile,
        |path| Config::load_quiet(path).map_err(|error| error.to_string()),
        false,
    )
}

/// The vault a command addresses when one is *explicitly* selected.
///
/// Precedence is §5.7's: `--vault` > `SYMVAULT_VAULT` > `--profile` /
/// `SYMVAULT_PROFILE`. `None` means "nothing selected": `config` keeps reading
/// `$HOME/.symvault/config.yaml` exactly as Go does. The first two sources are
/// expanded without touching the default config file, so `--vault` never reads
/// `$HOME/.symvault/config.yaml` (design addendum r9.1 A10, T-K14); only a
/// profile selection has to read it, because the profile table lives there.
pub(crate) fn selected_vault(
    explicit: Option<&Path>,
    profile: Option<&str>,
) -> Result<Option<PathBuf>, String> {
    if let Some(path) = explicit {
        return expand_vault_path(path).map(Some);
    }
    match std::env::var("SYMVAULT_VAULT") {
        Ok(value) if !value.trim().is_empty() => {
            return expand_vault_path(Path::new(value.trim())).map(Some);
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("vault path must be UTF-8".to_owned());
        }
    }
    let profile_requested = profile.is_some_and(|value| !value.trim().is_empty())
        || std::env::var("SYMVAULT_PROFILE").is_ok_and(|value| !value.trim().is_empty());
    if profile_requested {
        return resolve_vault(explicit, profile).map(Some);
    }
    Ok(None)
}

/// [`resolve_vault`] with the config loader (and so the wording of its error) chosen
/// by the caller; the agent-mode gate words it the way Go does. With
/// `strict_profile_env` a `SYMVAULT_PROFILE` that is not UTF-8 is a profile request
/// that matches no profile, as in Go (otherwise it is ignored).
fn resolve_vault_with(
    explicit: Option<&Path>,
    profile: Option<&str>,
    load_config: impl FnOnce(&Path) -> Result<Config, String>,
    strict_profile_env: bool,
) -> Result<PathBuf, String> {
    let vault_env = if explicit.is_some() {
        None
    } else {
        match std::env::var("SYMVAULT_VAULT") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("vault path must be UTF-8".to_owned());
            }
        }
    };
    let resolver = PathResolver::new();
    let profile_env_raw = std::env::var_os("SYMVAULT_PROFILE");
    let profile_env = profile_env_raw.as_deref().and_then(std::ffi::OsStr::to_str);
    if let Some(raw) = profile_env_raw
        .as_deref()
        .filter(|_| strict_profile_env && profile_env.is_none())
    {
        // A profile name that is not UTF-8 is a non-empty request that no profile
        // can match; Go's `VaultPath` fails on it unless a vault flag / variable
        // or a profile flag decides first.
        let decided = |value: Option<&str>| value.is_some_and(|value| !value.trim().is_empty());
        if explicit.is_none() && !decided(vault_env.as_deref()) && !decided(profile) {
            load_config(&resolver.config_path()).map_err(|e| format!("cannot load config: {e}"))?;
            return Err(format!(
                "profile {} not found",
                cli_artifacts::quote_go_bytes(raw.as_encoded_bytes().trim_ascii())
            ));
        }
    }
    symvault_core::config_overrides::VaultOverrides {
        vault_flag: explicit,
        profile_flag: profile,
        vault_env: vault_env.as_deref(),
        profile_env,
    }
    .resolve(
        &resolver,
        || load_config(&resolver.config_path()),
        expand_vault_path,
    )
}

fn touch_id_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        symvault_platform::MacOsTouchId.is_available()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Mirror cmd/policy.go: policy file arguments are taken verbatim; only a
/// leading `~` is expanded, via `filepath.Join(home, path[1:])` in Go (which
/// cleans the joined result). Unlike vault paths, plain policy arguments are
/// NOT passed through filepath.Clean, so `//` from a fixture root stays.
fn expand_policy_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "policy path must be UTF-8".to_owned())?;
    if let Some(rest) = raw.strip_prefix('~') {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "cannot determine home directory".to_owned())?;
        // Go's filepath.Join(home, path[1:]) keeps a separator-prefixed rest
        // under home; PathBuf::join would instead replace home. A backslash
        // is a literal filename byte on Unix.
        let rest = rest.trim_start_matches('/');
        return Ok(agent_list_commands::clean_path(
            &PathBuf::from(home).join(rest),
        ));
    }
    Ok(path.to_path_buf())
}

fn expand_vault_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "vault path must be UTF-8".to_owned())?;
    if raw == "~" || raw.starts_with("~/") {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "cannot determine home directory".to_owned())?;
        if raw == "~" {
            // Go returns os.UserHomeDir() untouched for a bare "~".
            return Ok(PathBuf::from(home));
        }
        // Go filepath.Join applies filepath.Clean to the joined result.
        return Ok(agent_list_commands::clean_path(
            &PathBuf::from(home).join(&raw[2..]),
        ));
    }
    // Go ExpandVaultDir ends in filepath.Clean (internal/cli/vaultpath.go);
    // without it a duplicated separator (macOS TMPDIR-style `//`) leaks into
    // rendered paths where Go normalizes it — github.com/danieljustus/symaira-vault/issues/1108.
    Ok(agent_list_commands::clean_path(&PathBuf::from(raw)))
}

struct RuntimeSession {
    manager: SessionManager,
    keyring: Option<Arc<FallbackKeyring>>,
    memory_only: bool,
}

impl RuntimeSession {
    fn cache_status(&self) -> session_commands::CacheStatus {
        if self.memory_only
            || self
                .keyring
                .as_ref()
                .is_some_and(|keyring| keyring.is_fallback_active())
        {
            session_commands::CacheStatus {
                backend: "memory".to_owned(),
                persistent: false,
                message: if self.memory_only {
                    "This build uses a memory-only session cache.".to_owned()
                } else {
                    "OS keyring unavailable. Sessions are stored in process memory only.".to_owned()
                },
            }
        } else {
            session_commands::CacheStatus {
                backend: "os-keyring".to_owned(),
                persistent: true,
                message: "OS keyring session cache is available.".to_owned(),
            }
        }
    }
}

fn runtime_session_manager() -> RuntimeSession {
    #[cfg(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let start_in_fallback =
            is_test_or_ci() || std::env::var("SYMVAULT_TEST_KEYRING").as_deref() == Ok("memory");
        let keyring = FallbackKeyring::new(Arc::new(OsKeyring), start_in_fallback);
        RuntimeSession {
            manager: SessionManager::with_system_clock(keyring.clone()),
            keyring: Some(keyring),
            memory_only: false,
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        RuntimeSession {
            manager: SessionManager::with_system_clock(Arc::new(MemoryKeyring::new())),
            keyring: None,
            memory_only: true,
        }
    }
}

/// Where the Touch ID passphrase item lives. Normally Go's native Keychain
/// item, read and written through Security.framework (no subprocess, no value
/// wrapper). When the session cache has already fallen back to memory (tests,
/// CI, an unusable keychain) the item follows it, so such runs never reach the
/// developer's keychain.
#[cfg(target_os = "macos")]
fn touch_id_items(
    runtime: &RuntimeSession,
) -> Box<dyn symvault_core::keychain_status::BiometricItemStore + '_> {
    match runtime.keyring.as_deref() {
        Some(keyring) if keyring.is_fallback_active() => Box::new(
            symvault_core::keychain_status::KeyringBiometricItems(keyring),
        ),
        _ => Box::new(symvault_platform::SecurityBiometricItems::system()),
    }
}

fn is_test_or_ci() -> bool {
    ["CI", "GITHUB_ACTIONS", "HEADLESS"]
        .into_iter()
        .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
        || std::env::var("SYMVAULT_TEST_KEYRING").as_deref() == Ok("memory")
}

enum ConfigOperation {
    Get { key: String, reveal: bool },
    List,
    Set { key: String, value: String },
}

fn has_unescaped_version_flag(args: &[OsString]) -> bool {
    for value in args.iter().skip(1) {
        if value == OsStr::new("--") {
            return false;
        }
        if value == OsStr::new("--version") {
            return true;
        }
    }
    false
}

fn write_version(output_format: &str, json: bool) -> ExitCode {
    let info = new_version(TOOL_NAME, VERSION, 1);
    let mut stdout = io::stdout().lock();
    let result = if json || output_format == "json" {
        info.write(&mut stdout).map_err(|_| ())
    } else {
        writeln!(stdout, "{info}").map_err(|_| ())
    };
    if result.is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn write_unknown_version_flag() -> ExitCode {
    let message = b"Error: unknown flag: --version\nError: unknown flag: --version\n";
    if io::stderr().write_all(message).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::from(1)
}

/// CLI-005: cobra accepts and ignores extra positionals on every command whose
/// `Args` validator is nil. The error-taxonomy corpus lists those commands
/// (`nil_args`, derived from the compiled Go command tree); clap must not reject
/// a positional on any of them. This covers the commands the byte-for-byte replay
/// leaves out (host- or timing-dependent output, long-running servers).
#[cfg(test)]
mod nil_args_positional_tests {
    use super::*;
    use clap::error::ErrorKind;

    fn nil_args_paths() -> Vec<(String, bool)> {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/port/cli/error-taxonomy.json"
        ))
        .expect("read error-taxonomy fixture");
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("parse fixture");
        fixture["nil_args"]
            .as_array()
            .expect("nil_args")
            .iter()
            .map(|entry| {
                (
                    entry["path"].as_str().expect("path").to_owned(),
                    entry["runnable"].as_bool().expect("runnable"),
                )
            })
            .collect()
    }

    #[test]
    fn clap_accepts_extra_positionals_on_every_runnable_nil_args_command() {
        let mut checked = 0;
        for (path, runnable) in nil_args_paths() {
            if !runnable {
                continue;
            }
            for extra in [&["x"][..], &["x", "y"][..], &["--", "x"][..]] {
                let args: Vec<&str> = path.split(' ').chain(extra.iter().copied()).collect();
                if let Err(error) = Cli::try_parse_from(&args) {
                    assert!(
                        !matches!(
                            error.kind(),
                            ErrorKind::UnknownArgument | ErrorKind::InvalidSubcommand
                        ),
                        "{args:?}: clap rejects the positionals: {error}"
                    );
                }
                checked += 1;
            }
        }
        // All 48 runnable nil-Args commands are native subcommands now.
        assert_eq!(checked, 48 * 3);
    }

    /// pflag keeps the last value of a repeated string/duration flag.
    #[test]
    fn dynamic_generate_accepts_repeated_flags_like_pflag() {
        for args in [
            &[
                "symvault", "dynamic", "generate", "--engine", "e", "--engine", "f", "--role", "r",
            ][..],
            &[
                "symvault",
                "dynamic",
                "generate",
                "--engine=e",
                "--engine=f",
                "--role=r",
            ][..],
            &[
                "symvault", "dynamic", "generate", "--engine", "e", "--role", "r", "--role", "s",
            ][..],
            &[
                "symvault", "dynamic", "generate", "--engine", "e", "--role", "r", "--ttl", "1m",
                "--ttl", "2m",
            ][..],
        ] {
            Cli::try_parse_from(args).unwrap_or_else(|error| panic!("{args:?}: {error}"));
        }
    }

    /// Negative control: commands with a validator keep rejecting extras at the
    /// clap layer (`get` is validated by the cobra emulation instead).
    #[test]
    fn clap_still_rejects_extra_positionals_where_cobra_has_a_validator() {
        for args in [
            &["symvault", "backup", "a", "b"][..],
            &["symvault", "delete", "a", "b"][..],
            &["symvault", "config", "get", "a", "b"][..],
        ] {
            let error = Cli::try_parse_from(args).expect_err("validator keeps rejecting");
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::UnknownArgument | ErrorKind::InvalidSubcommand
                ),
                "{args:?}: {error}"
            );
        }
    }
}

#[cfg(test)]
mod expand_vault_path_tests {
    use super::*;

    #[test]
    fn expand_vault_path_cleans_like_go_filepath_clean() {
        assert_eq!(
            expand_vault_path(Path::new("/tmp//vault/./")).unwrap(),
            PathBuf::from("/tmp/vault")
        );
        assert_eq!(
            expand_vault_path(Path::new("a/../b")).unwrap(),
            PathBuf::from("b")
        );
    }
}

/// `symvault get <path.field>` clipboard wiring: config -> route -> seconds ->
/// copy, with a fake clipboard, a virtual clock and no terminal.
#[cfg(test)]
mod get_clipboard_wiring_tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;
    use symvault_platform::get_clipboard::{CancelToken, Clock, TextClipboard, Wake};

    const SECRET: &str = "wiring-secret-VALUE-7";

    #[derive(Default)]
    struct FakeClipboard {
        state: Mutex<(String, Vec<String>)>,
        fail_copy: bool,
    }

    impl TextClipboard for FakeClipboard {
        fn copy(&self, text: &str) -> Result<(), String> {
            let mut state = self.state.lock().unwrap();
            state.1.push(format!("copy:{text}"));
            if self.fail_copy && !text.is_empty() {
                return Err("no clipboard tool".to_owned());
            }
            state.0 = text.to_owned();
            Ok(())
        }

        fn read(&self) -> Result<String, String> {
            let mut state = self.state.lock().unwrap();
            state.1.push("read".to_owned());
            Ok(state.0.clone())
        }
    }

    /// Never sleeps; records the instants it was asked to wait for.
    #[derive(Default)]
    struct VirtualClock {
        now: Mutex<Duration>,
        waits: Mutex<Vec<Duration>>,
        armed: Mutex<usize>,
    }

    impl Clock for VirtualClock {
        fn elapsed(&self) -> Duration {
            *self.now.lock().unwrap()
        }

        fn wait_until(&self, at: Duration, _cancel: &CancelToken, _watch: bool) -> Wake {
            self.waits.lock().unwrap().push(at);
            let mut now = self.now.lock().unwrap();
            *now = (*now).max(at);
            Wake::Elapsed
        }

        fn arm_termination_signals(&self) -> Result<(), String> {
            *self.armed.lock().unwrap() += 1;
            Ok(())
        }
    }

    struct Outcome {
        result: Result<(), String>,
        stdout: String,
        stderr: String,
        clipboard: std::sync::Arc<FakeClipboard>,
        clock: VirtualClock,
    }

    fn vault_with_config(config: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        if let Some(config) = config {
            std::fs::write(dir.path().join("config.yaml"), config).expect("write config");
        }
        dir
    }

    fn field(name: &str, value: serde_json::Value) -> vault_commands::GetResult {
        vault_commands::GetResult::Field {
            path: "work/github".to_owned(),
            field: name.to_owned(),
            value,
        }
    }

    fn run(
        vault: &Path,
        result: vault_commands::GetResult,
        format: &str,
        print: bool,
        terminal: bool,
        fail_copy: bool,
    ) -> Outcome {
        let clipboard = std::sync::Arc::new(FakeClipboard {
            fail_copy,
            ..FakeClipboard::default()
        });
        let shared: std::sync::Arc<dyn TextClipboard> = clipboard.clone();
        let clock = VirtualClock::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let environment = GetEnvironment {
            stdout_is_terminal: terminal,
            clipboard: &shared,
            clock: &clock,
        };
        let result = emit_get_result(
            vault,
            result,
            format,
            print,
            false,
            &environment,
            &mut stdout,
            &mut stderr,
        )
        .map(|_exposed| ());
        Outcome {
            result,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
            clipboard,
            clock,
        }
    }

    fn secret_field() -> vault_commands::GetResult {
        field("password", serde_json::json!(SECRET))
    }

    fn assert_printed_not_copied(outcome: &Outcome) {
        assert_eq!(outcome.result, Ok(()));
        assert!(
            outcome.clipboard.state.lock().unwrap().1.is_empty(),
            "the clipboard must not be touched"
        );
        assert_eq!(*outcome.clock.armed.lock().unwrap(), 0);
        assert!(outcome.stderr.is_empty(), "{:?}", outcome.stderr);
    }

    #[test]
    fn copy_by_default_false_prints_the_value() {
        let vault = vault_with_config(Some("clipboard:\n  copyByDefault: false\n"));
        let outcome = run(vault.path(), secret_field(), "text", false, true, false);
        assert_printed_not_copied(&outcome);
        assert_eq!(outcome.stdout, format!("{SECRET}\n"));
    }

    #[test]
    fn print_flag_prints_even_on_a_terminal() {
        let vault = vault_with_config(None);
        let outcome = run(vault.path(), secret_field(), "text", true, true, false);
        assert_printed_not_copied(&outcome);
        assert_eq!(outcome.stdout, format!("{SECRET}\n"));
    }

    #[test]
    fn non_terminal_stdout_prints_the_value() {
        let vault = vault_with_config(None);
        let outcome = run(vault.path(), secret_field(), "text", false, false, false);
        assert_printed_not_copied(&outcome);
        assert_eq!(outcome.stdout, format!("{SECRET}\n"));
    }

    #[test]
    fn json_output_prints_masked_and_never_copies() {
        let vault = vault_with_config(None);
        let outcome = run(vault.path(), secret_field(), "json", false, true, false);
        assert_printed_not_copied(&outcome);
        assert_eq!(outcome.stdout, "\"***\"\n");
        assert!(!outcome.stdout.contains(SECRET));
    }

    #[test]
    fn json_output_with_print_reveals_the_value() {
        let vault = vault_with_config(None);
        let outcome = run(vault.path(), secret_field(), "json", true, true, false);
        assert_printed_not_copied(&outcome);
        assert_eq!(outcome.stdout, format!("\"{SECRET}\"\n"));
    }

    #[test]
    fn configured_clear_seconds_drive_the_countdown() {
        let vault = vault_with_config(Some("clipboard:\n  auto_clear_duration: 3\n"));
        let outcome = run(vault.path(), secret_field(), "text", false, true, false);
        assert_eq!(outcome.result, Ok(()));
        assert_eq!(
            outcome.stderr,
            "[copied to clipboard]\n\r[clearing clipboard in 3s] \r[clearing clipboard in 2s] \r[clearing clipboard in 1s] \r[clearing clipboard in 0s] \r[clipboard cleared]        \n"
        );
        let waits = outcome.clock.waits.lock().unwrap().clone();
        assert_eq!(waits.last(), Some(&Duration::from_secs(3)), "{waits:?}");
        assert_eq!(*outcome.clock.armed.lock().unwrap(), 1);
        let state = outcome.clipboard.state.lock().unwrap();
        assert_eq!(
            state.1,
            [
                format!("copy:{SECRET}"),
                "copy:".to_owned(),
                "read".to_owned()
            ]
        );
        assert_eq!(state.0, "");
    }

    #[test]
    fn missing_config_copies_with_the_thirty_second_default() {
        let vault = vault_with_config(None);
        let outcome = run(vault.path(), secret_field(), "text", false, true, false);
        assert_eq!(outcome.result, Ok(()));
        assert!(
            outcome
                .stderr
                .starts_with("[copied to clipboard]\n\r[clearing clipboard in 30s] ")
        );
        assert!(outcome.stderr.contains("\r[clearing clipboard in 0s] "));
        assert!(outcome.stderr.ends_with("\r[clipboard cleared]        \n"));
        let waits = outcome.clock.waits.lock().unwrap().clone();
        assert_eq!(waits.last(), Some(&Duration::from_secs(30)));
        assert_eq!(outcome.clipboard.state.lock().unwrap().0, "");
    }

    #[test]
    fn zero_clear_seconds_copy_without_countdown_or_handler() {
        let vault = vault_with_config(Some("clipboard:\n  auto_clear_duration: 0\n"));
        let outcome = run(vault.path(), secret_field(), "text", false, true, false);
        assert_eq!(outcome.result, Ok(()));
        assert_eq!(outcome.stderr, "[copied to clipboard]\n");
        assert_eq!(*outcome.clock.armed.lock().unwrap(), 0);
        assert_eq!(outcome.clipboard.state.lock().unwrap().0, SECRET);
    }

    #[test]
    fn copy_mode_never_writes_the_secret_to_stdout_or_stderr() {
        let vault = vault_with_config(Some("clipboard:\n  auto_clear_duration: 2\n"));
        let outcome = run(vault.path(), secret_field(), "text", false, true, false);
        assert_eq!(outcome.result, Ok(()));
        assert_eq!(outcome.stdout, "");
        assert!(!outcome.stderr.contains(SECRET), "{:?}", outcome.stderr);
        assert!(!outcome.stdout.contains(SECRET));
    }

    #[test]
    fn a_failed_copy_is_left_to_the_caller_and_leaks_nothing() {
        let vault = vault_with_config(None);
        let outcome = run(vault.path(), secret_field(), "text", false, true, true);
        assert_eq!(
            outcome.result,
            Err("copy to clipboard: no clipboard tool".to_owned())
        );
        // `finish_vault_result_doubled_exit3` prints both Go lines.
        assert_eq!(outcome.stderr, "");
        assert_eq!(outcome.stdout, "");
    }

    #[test]
    fn go_recorded_value_formats() {
        use sha2::{Digest, Sha256};
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/port/platform/get_clipboard.json"
        ))
        .unwrap();
        let cases = fixture["value_scenarios"].as_array().unwrap();
        assert_eq!(cases.len(), 84);
        let vault = vault_with_config(Some("clipboard:\n  auto_clear_duration: 0\n"));
        let mut replayed = 0;
        let mut negative_zero = 0;
        for case in cases {
            let name = case["name"].as_str().unwrap();
            // The value reaches `get` the way a real one does: as a field of
            // decrypted entry JSON decoded by the store (which, like Go's
            // float64 decoding, keeps the sign of `-0`).
            let plaintext = format!(
                "{{\"data\":{{\"value\":{}}}}}",
                case["value_json"].as_str().unwrap()
            );
            let value = symvault_store::decode_entry_plaintext(plaintext.as_bytes(), "fixture")
                .unwrap()
                .data
                .remove("value")
                .unwrap();
            replayed += 1;
            negative_zero += usize::from(name.ends_with("_negative_zero"));
            let text = crate::run_commands::format_go_value(value.expose_secret());
            if name.starts_with("copy_") {
                let outcome = run(
                    vault.path(),
                    field("value", value.expose_secret().clone()),
                    "text",
                    false,
                    true,
                    false,
                );
                assert_eq!(outcome.result, Ok(()), "{name}");
                assert_eq!(
                    format!("copy:{}", outcome.clipboard.state.lock().unwrap().0),
                    case["clipboard_ops"][0].as_str().unwrap(),
                    "{name}"
                );
            } else if name.starts_with("print_") {
                let outcome = run(
                    vault.path(),
                    field("value", value.expose_secret().clone()),
                    "text",
                    false,
                    false,
                    false,
                );
                assert_eq!(outcome.stdout, case["stdout"].as_str().unwrap(), "{name}");
            } else if name.starts_with("length_") {
                assert_eq!(
                    format!("{}\n", text.len()),
                    case["stdout"].as_str().unwrap(),
                    "{name}"
                );
            } else {
                let digest = Sha256::digest(text.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                if name.starts_with("digest_") {
                    assert_eq!(
                        format!("sha256:{}\n", &digest[..12]),
                        case["stdout"].as_str().unwrap(),
                        "{name}"
                    );
                } else {
                    let expected: serde_json::Value =
                        serde_json::from_str(case["stdout"].as_str().unwrap()).unwrap();
                    assert_eq!(expected["length"], text.len(), "{name}");
                    assert_eq!(expected["sha256_12"], &digest[..12], "{name}");
                }
            }
        }
        assert_eq!(
            replayed, 84,
            "every recorded value case runs, none is skipped"
        );
        assert_eq!(negative_zero, 3, "copy, print and length of -0");
    }

    /// ADR 0034 item 22 (ratified: "Rust copies JSON text, null as empty
    /// text"). Measured at this revision the described difference does not
    /// exist: Rust copies exactly what Go's `fmt.Sprintf("%v", value)` puts on
    /// the clipboard, `<nil>` for null and `map[...]` for objects included
    /// (PLATFORM-001-FIDELITY, residual 10, landed after the ADR's baseline).
    /// This pins the ADR's named shapes (number, bool, null, object, array)
    /// byte for byte against the Go recording and proves that the three that
    /// the ADR said would differ (null, object, array) still tell Go's text
    /// from JSON text, so a regression to the ADR's description is detected.
    #[test]
    fn adr_0034_item_22_non_string_values_copy_as_go_prints_them() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/port/platform/get_clipboard.json"
        ))
        .unwrap();
        let cases = fixture["value_scenarios"].as_array().unwrap();
        let vault = vault_with_config(Some("clipboard:\n  auto_clear_duration: 0\n"));
        // (case, Go's clipboard text, whether JSON text would equal it)
        let named = [
            ("copy_integer", "42", true),
            ("copy_bool_true", "true", true),
            ("copy_bool_false", "false", true),
            ("copy_null", "<nil>", false),
            ("copy_empty_object", "map[]", false),
            (
                "copy_object_sorted_keys",
                "map[a:[1 2] b:1 c:map[y:s z:<nil>]]",
                false,
            ),
            ("copy_array_mixed", "[1 a <nil> true 2.5]", false),
        ];
        let mut differs_from_json_text = 0;
        for (name, go_text, json_equal) in named {
            let case = cases
                .iter()
                .find(|case| case["name"] == name)
                .unwrap_or_else(|| panic!("{name} is not in the Go recording"));
            assert_eq!(
                case["clipboard_ops"][0].as_str().unwrap(),
                format!("copy:{go_text}"),
                "{name}: Go's recorded clipboard text"
            );
            let plaintext = format!(
                "{{\"data\":{{\"value\":{}}}}}",
                case["value_json"].as_str().unwrap()
            );
            let value = symvault_store::decode_entry_plaintext(plaintext.as_bytes(), "fixture")
                .unwrap()
                .data
                .remove("value")
                .unwrap();
            let json_text = serde_json::to_string(value.expose_secret()).unwrap();
            assert_eq!(json_text == go_text, json_equal, "{name}: JSON text");
            differs_from_json_text += usize::from(json_text != go_text);
            let outcome = run(
                vault.path(),
                field("value", value.expose_secret().clone()),
                "text",
                false,
                true,
                false,
            );
            assert_eq!(outcome.result, Ok(()), "{name}");
            assert_eq!(
                outcome.clipboard.state.lock().unwrap().0,
                go_text,
                "{name}: Rust's clipboard text"
            );
        }
        // null, empty object, object and array: the shapes where JSON text and
        // Go's `%v` differ; none of them is copied as JSON text or as empty.
        assert_eq!(differs_from_json_text, 4);
    }

    /// Go rejects a negative `clipboard.auto_clear_duration` when the command
    /// opens the vault (exit 6), so `get` never reaches the clipboard with one;
    /// it does not clamp it. The Rust validator must produce the same message.
    /// (Rust's vault-open path does not yet run this validator for `get`; that
    /// gap is tracked in the PLATFORM-001 residuals, not hidden here.)
    #[test]
    fn go_rejects_negative_auto_clear_with_the_message_rust_validates() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../testdata/port/platform/get_clipboard.json"
        ))
        .unwrap();
        let rejected = fixture["config_rejected"].as_array().unwrap();
        assert_eq!(rejected.len(), 3);
        for case in rejected {
            let name = case["name"].as_str().unwrap();
            let seconds = case["auto_clear_seconds"].as_i64().unwrap();
            assert!(seconds < 0, "{name}");
            assert_eq!(case["exit_code"], 6, "{name}");
            assert_eq!(case["clipboard_ops"].as_array().unwrap().len(), 0, "{name}");
            let vault = vault_with_config(Some(&format!(
                "clipboard:\n  auto_clear_duration: {seconds}\n"
            )));
            let config =
                symvault_core::config::Config::load(vault.path().join("config.yaml")).unwrap();
            let errors = config.validate();
            assert_eq!(errors.len(), 1, "{name}: {errors:?}");
            assert!(
                case["stderr"].as_str().unwrap().contains(&errors[0]),
                "{name}: Go's stderr does not contain {:?}",
                errors[0]
            );
        }
    }

    #[test]
    fn negative_zero_needs_the_store_decoder() {
        // Control for the replay above: `get` must print `-0` exactly like Go,
        // so every decoder on the way to `format_go_value` has to carry the
        // sign. Since serde_json 1.0.152 a plain parse keeps it under the
        // workspace's `arbitrary_precision` feature (the token stays the string
        // `-0` instead of collapsing to the integer 0); the assertions below
        // pin that property, so a parser change cannot silently turn the case
        // into `0`. The store path additionally rewrites the token to `-0.0`
        // (`keep_negative_zero`), and its assertion keeps that path covered.
        let plain: serde_json::Value = serde_json::from_str("-0").unwrap();
        let plain_number = plain.as_f64().expect("a JSON number");
        assert_eq!(plain_number, 0.0);
        assert!(
            plain_number.is_sign_negative(),
            "serde_json dropped the sign of the number token -0: {plain}"
        );
        assert_eq!(crate::run_commands::format_go_value(&plain), "-0");
        let decoded = symvault_store::decode_entry_plaintext(br#"{"data":{"value":-0}}"#, "x")
            .unwrap()
            .data
            .remove("value")
            .unwrap();
        assert_eq!(
            crate::run_commands::format_go_value(decoded.expose_secret()),
            "-0"
        );
    }

    #[test]
    fn non_string_values_are_copied_as_go_text() {
        let vault = vault_with_config(Some("clipboard:\n  auto_clear_duration: 0\n"));
        let outcome = run(
            vault.path(),
            field("port", serde_json::json!(5432)),
            "text",
            false,
            true,
            false,
        );
        assert_eq!(outcome.clipboard.state.lock().unwrap().0, "5432");
    }
}

#[cfg(test)]
mod touch_id_skip_warning_tests {
    use super::{TOUCH_ID_SKIPPED, touch_id_skip_warning};

    /// Go: `touchid && SessionHasGUISession()` attempts Touch ID; only the
    /// `else if touchid && !interactive && !SessionHasGUISession()` warns.
    #[test]
    fn warns_only_for_touch_id_without_a_gui_session_when_not_interactive() {
        for touch_id in [false, true] {
            for interactive in [false, true] {
                for gui in [false, true] {
                    assert_eq!(
                        touch_id_skip_warning(touch_id, interactive, gui),
                        touch_id && !interactive && !gui,
                        "touch_id={touch_id} interactive={interactive} gui={gui}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_text_is_gos() {
        assert_eq!(
            TOUCH_ID_SKIPPED,
            "Touch ID skipped (no GUI session); use 'symvault unlock' in a graphical session or enable security.allow_env_passphrase / SYMVAULT_ALLOW_ENV_PASSPHRASE"
        );
    }
}

#[cfg(test)]
mod hk2b_r3_operation_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn operation_names_are_typed_and_never_copy_arguments() {
        let version = Cli::try_parse_from(["symvault", "version"]).expect("parse version");
        assert_eq!(
            product_operation(version.command.as_ref().expect("command")),
            "version"
        );
        let add = Cli::try_parse_from([
            "symvault",
            "add",
            "fixture/item",
            "--value",
            "do-not-copy-this-secret",
        ])
        .expect("parse add");
        let operation = product_operation(add.command.as_ref().expect("command"));
        assert_eq!(operation, "add");
        assert!(!operation.contains("do-not-copy-this-secret"));
        assert!(!operation.contains('('));
    }

    #[test]
    fn every_top_level_subcommand_has_a_decision_table_name() {
        let from_clap: BTreeSet<String> = Cli::command()
            .get_subcommands()
            .map(|command| command.get_name().to_owned())
            .collect();
        let from_table: BTreeSet<String> = COMMAND_OPERATIONS
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        assert_eq!(
            from_clap, from_table,
            "the typed table must cover clap exactly"
        );
        assert!(
            COMMAND_OPERATIONS
                .iter()
                .all(|name| !name.contains('(') && !name.contains(char::is_whitespace)),
            "operation labels must be plain static names"
        );
    }
}

#[cfg(test)]
mod hk2b_r4_init_tests {
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering};
    use std::thread;
    use std::time::Duration;

    use symvault_crypto::SecretBytes;
    use symvault_hk::{
        AgeCrypto, BootstrapBackend, DestructiveApproval, FakeLegacyKeychain, Hk2GateSeal,
        KeychainBackend, MigrationEngine, MigrationState, NewVaultCanary, PresencePrompt,
        SessionTerminator, install_gate_material, read_state, store::FakeKeychain,
    };
    use symvault_store::VaultWriteLock;
    use zeroize::Zeroizing;

    use clap::Parser;

    use super::{
        init_create_and_bootstrap, init_vault_kind, init_vault_kind_with, preflight_exempt,
        preflight_exempt_without_vault,
    };

    const PASSPHRASE: &[u8] = b"a-long-synthetic-init-passphrase";

    /// N-I2: init/setup/restore are exempt only for a genuinely fresh target;
    /// a pre-HK vault without a state record must still reach the decision.
    #[test]
    fn creation_commands_are_not_exempt_on_a_pre_hk_vault() {
        let dir = tempfile::tempdir().unwrap();
        assert!(symvault_hk::is_fresh_target(dir.path()));
        for args in [
            vec!["symvault", "init"],
            vec!["symvault", "setup"],
            vec!["symvault", "restore", "/tmp/hk2b-r4-fake.tar.gz"],
        ] {
            let command = super::Cli::try_parse_from(args.clone())
                .unwrap()
                .command
                .unwrap();
            assert!(preflight_exempt(&command, dir.path()));
            assert!(
                !preflight_exempt_without_vault(&command),
                "{args:?} was exempt before a vault could be resolved"
            );
        }
        std::fs::write(dir.path().join("identity.age"), b"a pre-HK identity").unwrap();
        for args in [
            vec!["symvault", "init"],
            vec!["symvault", "setup"],
            vec!["symvault", "restore", "/tmp/hk2b-r4-fake.tar.gz"],
        ] {
            let command = super::Cli::try_parse_from(args.clone())
                .unwrap()
                .command
                .unwrap();
            assert!(
                !preflight_exempt(&command, dir.path()),
                "{args:?} was exempt on a pre-HK vault"
            );
        }
    }

    struct Grant;
    impl PresencePrompt for Grant {
        fn grant(&self, _reason: &str) -> bool {
            true
        }
    }
    struct Approve;
    impl DestructiveApproval for Approve {
        fn approve(&self, _: &str, _: &str) -> bool {
            true
        }
    }
    struct Sessions(AtomicUsize);
    impl SessionTerminator for Sessions {
        fn end_open_sessions(&self, _: &std::path::Path) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The regression that fails on the round-3 code: `init` used to call the
    /// bootstrap while still holding `VaultWriteLock`, so a second acquisition
    /// of the same `.lock` blocked for 30 s. Two seconds is enough to detect
    /// the self-deadlock without slowing the suite.
    #[test]
    fn bootstrap_runs_after_the_creation_lock_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = mpsc::channel();
        let result = init_create_and_bootstrap(dir.path(), &SecretBytes::new(PASSPHRASE), |path| {
            let target = path.to_path_buf();
            thread::spawn(move || {
                let _held = VaultWriteLock::acquire(&target);
                let _ = tx.send(());
            });
            let observed = rx.recv_timeout(Duration::from_secs(2));
            assert!(observed.is_ok(), "bootstrap ran under the creation .lock");
            Ok(())
        });
        assert!(result.is_ok(), "{}", result.unwrap_err());
        assert!(dir.path().join("identity.age").is_file());
    }

    #[test]
    fn failed_bootstrap_removes_the_half_created_vault() {
        let dir = tempfile::tempdir().unwrap();
        let failed = init_create_and_bootstrap(dir.path(), &SecretBytes::new(PASSPHRASE), |_| {
            Err(symvault_hk::HkError::new(symvault_hk::Code::Io))
        });
        assert!(failed.is_err());
        for name in ["identity.age", "config.yaml", symvault_hk::STATE_FILE] {
            assert!(!dir.path().join(name).exists(), "leftover {name}");
        }
        let retried =
            init_create_and_bootstrap(dir.path(), &SecretBytes::new(PASSPHRASE), |_| Ok(()));
        assert!(retried.is_ok(), "{}", retried.unwrap_err());
    }

    /// The release path itself: the same `bootstrap_after_init_with` function
    /// production calls, executed with injected fakes and a real identity.
    #[test]
    fn release_bootstrap_function_completes_end_to_end_with_fakes() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        install_gate_material(&backend, dir.path(), &[9u8; 32], 0).unwrap();
        let sessions = Arc::new(Sessions(AtomicUsize::new(0)));
        let sessions_for_engine = sessions.clone();
        let backend_for_engine = backend.clone();
        let result = init_create_and_bootstrap(dir.path(), &SecretBytes::new(PASSPHRASE), |path| {
            let engine = MigrationEngine::new(backend_for_engine.clone())
                .with_crypto(Arc::new(AgeCrypto::shipping()))
                .with_canary(Arc::new(NewVaultCanary))
                .with_legacy_keychain(Arc::new(FakeLegacyKeychain::mirroring(
                    backend_for_engine.clone(),
                )))
                .with_prompt(Arc::new(Grant))
                .with_gate(Arc::new(Hk2GateSeal::new(backend_for_engine.clone())))
                .with_approval(Arc::new(Approve))
                .with_sessions(sessions_for_engine.clone());
            symvault_hk::bootstrap_after_init_with(
                path,
                &Zeroizing::new(PASSPHRASE.to_vec()),
                BootstrapBackend::Engine(engine),
                true,
            )
        });
        assert!(result.is_ok(), "{}", result.unwrap_err());
        let record = read_state(dir.path()).unwrap().unwrap();
        assert_eq!(record.state, MigrationState::Complete);
        assert_eq!(record.origin, "fresh");
        assert!(sessions.0.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn init_kind_detects_the_documented_agent_path_and_rejects_relabelling() {
        let home = tempfile::tempdir().unwrap();
        let agent = home.path().join(".symvault-agent");
        let main = home.path().join(".symvault");
        std::fs::create_dir(&agent).unwrap();
        std::fs::create_dir(&main).unwrap();
        assert_eq!(
            init_vault_kind_with(home.path(), &agent, None).unwrap(),
            symvault_hk::VaultKind::Agent
        );
        assert_eq!(
            init_vault_kind_with(home.path(), &main, None).unwrap(),
            symvault_hk::VaultKind::Main
        );
        assert_eq!(
            init_vault_kind_with(home.path(), &agent, Some("main")).unwrap_err(),
            "--vault-kind main is refused on the canonical agent vault (~/.symvault-agent)"
        );
        assert!(
            init_vault_kind_with(home.path(), &main, Some("agent"))
                .unwrap_err()
                .contains("canonical main vault")
        );
        // A symlink or a `..` spelling of the main path cannot opt into agent.
        let link = home.path().join("link-to-main");
        std::os::unix::fs::symlink(&main, &link).unwrap();
        assert!(
            init_vault_kind_with(home.path(), &link, Some("agent"))
                .unwrap_err()
                .contains("canonical main vault")
        );
        let through_dotdot = agent.join("..").join(".symvault");
        assert!(
            init_vault_kind_with(home.path(), &through_dotdot, Some("agent"))
                .unwrap_err()
                .contains("canonical main vault")
        );
        // An arbitrary path may still be initialised as either kind.
        let other = home.path().join("other-vault");
        assert_eq!(
            init_vault_kind_with(home.path(), &other, Some("agent")).unwrap(),
            symvault_hk::VaultKind::Agent
        );
        assert_eq!(
            init_vault_kind_with(home.path(), &other, Some("main")).unwrap(),
            symvault_hk::VaultKind::Main
        );

        // The production wrapper still auto-detects the real HOME path.
        let real_home = PathBuf::from(std::env::var_os("HOME").expect("HOME is set"));
        assert_eq!(
            init_vault_kind(&real_home.join(".symvault-agent"), None).unwrap(),
            symvault_hk::VaultKind::Agent
        );
        assert_eq!(
            init_vault_kind(&real_home.join(".symvault"), None).unwrap(),
            symvault_hk::VaultKind::Main
        );
    }

    #[test]
    fn agent_bootstrap_via_init_function_creates_only_agent_items() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        symvault_hk::install_agent_gate_material(&backend, dir.path(), &[9u8; 32], 0).unwrap();
        let backend_for_engine = backend.clone();
        let result = init_create_and_bootstrap(dir.path(), &SecretBytes::new(PASSPHRASE), |path| {
            let engine = MigrationEngine::new(backend_for_engine.clone())
                .with_crypto(Arc::new(AgeCrypto::shipping()))
                .with_canary(Arc::new(NewVaultCanary))
                .with_legacy_keychain(Arc::new(FakeLegacyKeychain::mirroring(
                    backend_for_engine.clone(),
                )))
                .with_prompt(Arc::new(Grant))
                .with_gate(Arc::new(Hk2GateSeal::new(backend_for_engine.clone())))
                .with_approval(Arc::new(Approve));
            symvault_hk::bootstrap_after_init_kind_with(
                path,
                &Zeroizing::new(PASSPHRASE.to_vec()),
                BootstrapBackend::Engine(engine),
                false,
                symvault_hk::VaultKind::Agent,
            )
        });
        assert!(result.is_ok(), "{}", result.unwrap_err());
        let record = read_state(dir.path()).unwrap().unwrap();
        assert_eq!(record.state, MigrationState::Complete);
        assert_eq!(record.vault_kind, symvault_hk::VaultKind::Agent);
        for class in symvault_hk::agent_targets() {
            assert!(
                backend
                    .exists(&symvault_hk::store::ItemRef::new(dir.path(), class))
                    .unwrap(),
                "missing agent item {class:?}"
            );
        }
        for class in [
            symvault_hk::store::ItemClass::WrapKey,
            symvault_hk::store::ItemClass::IdentityCache,
            symvault_hk::store::ItemClass::GateKey,
            symvault_hk::store::ItemClass::GateCounter,
            symvault_hk::store::ItemClass::PassphraseSlot(1),
        ] {
            assert!(
                !backend
                    .exists(&symvault_hk::store::ItemRef::new(dir.path(), class))
                    .unwrap(),
                "main item created for an agent vault: {class:?}"
            );
        }
        assert_eq!(backend.prompts(), 0, "an agent bootstrap never prompts");
        let allowed = [
            "agent-wrap-key",
            "agent-identity-cache",
            "agent-session",
            "agent-gate-key",
            "agent-gate-counter",
        ];
        for name in backend.writes() {
            assert!(
                name == "probe" || allowed.iter().any(|suffix| name.ends_with(suffix)),
                "unexpected item written by agent bootstrap: {name}"
            );
        }
        for suffix in allowed {
            assert!(
                backend.writes().iter().any(|name| name.ends_with(suffix)),
                "agent bootstrap did not write {suffix}"
            );
        }
    }
}

/// Issue #1647 / D8: the CLI stores one session lifetime for every vault kind.
///
/// Go applied a 15-minute idle TTL from `config.sessionTimeout` while `doctor`
/// promised `idle_lock: none (session maximum 8 h)`. The policy now lives in
/// `session_commands`; these tests drive it through the real `SessionManager`
/// with an injected clock, and check that `unlock` and `doctor` state the same
/// policy.
#[cfg(test)]
mod session_policy_d8_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use symvault_core::session::{Clock, MemoryKeyring, SessionError, SessionManager};

    const HOUR: Duration = Duration::from_secs(60 * 60);

    struct FakeClock(Mutex<SystemTime>);

    impl Clock for FakeClock {
        fn now(&self) -> SystemTime {
            *self.0.lock().expect("clock")
        }
    }

    fn advance(clock: &FakeClock, by: Duration) {
        *clock.0.lock().expect("clock") += by;
    }

    #[test]
    fn a_cli_session_survives_idle_time_and_ends_at_the_eight_hour_maximum() {
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let clock = Arc::new(FakeClock(Mutex::new(start)));
        let manager = SessionManager::new(Arc::new(MemoryKeyring::new()), clock.clone());
        let (ttl, max) = session_commands::session_lifetime();
        manager
            .save_passphrase("v", b"synthetic session", ttl, max)
            .expect("save");

        // More than Go's 15-minute idle TTL: the session must still answer.
        advance(&clock, Duration::from_secs(16 * 60));
        assert_eq!(
            manager.load_passphrase("v").expect("16 idle minutes"),
            b"synthetic session",
            "D8: no idle expiry"
        );

        // Activity at 16 minutes is not an extension either: the clock from the
        // start governs. One second before the maximum it is still live.
        let remaining = max - Duration::from_secs(16 * 60) - Duration::from_secs(1);
        advance(&clock, remaining);
        assert_eq!(
            manager
                .load_passphrase("v")
                .expect("one second before the max"),
            b"synthetic session"
        );

        // One second past the eight-hour maximum the session is gone.
        advance(&clock, Duration::from_secs(2));
        assert!(
            matches!(manager.load_passphrase("v"), Err(SessionError::Expired(_))),
            "D8: the maximum is absolute"
        );
    }

    #[test]
    fn unlock_and_doctor_state_the_same_d8_policy() {
        let (ttl, max) = session_commands::session_lifetime();
        assert_eq!(ttl, 8 * HOUR);
        assert_eq!(max, 8 * HOUR);
        assert_eq!(ttl, max, "the idle window is the maximum: no idle lock");

        let line = session_commands::unlocked_session_line();
        assert_eq!(
            line, "Vault unlocked (session TTL: 8h0m0s, idle lock: none)",
            "the one line every unlock prints"
        );

        let row = crate::doctor_commands::check_session_idle_lock(
            Path::new("."),
            &crate::doctor_commands::DoctorOptions::default(),
        );
        assert_eq!(row.message, "none (session maximum 8 h)");
        // Both statements name the same maximum and the same absence of an
        // idle lock, derived from one constant pair.
        assert!(line.contains(&format!("{}h", ttl.as_secs() / 3600)));
        assert!(
            row.message
                .contains(&format!("maximum {} h", ttl.as_secs() / 3600))
        );
        assert!(line.contains(session_commands::IDLE_LOCK));
        assert!(row.message.starts_with(session_commands::IDLE_LOCK));
    }
}
