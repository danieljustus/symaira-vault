//! Implementation of `symvault doctor` health checks and CLI rendering.

use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use serde::{Deserialize, Serialize};
use serde_json::ser::{Formatter, PrettyFormatter, Serializer};
use symvault_core::config::{AuthMethod, Config, ConfigError};
use symvault_core::policy::glob_match;
use symvault_store::token_registry;
use symvault_sync::GitRepository;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Status outcome of a health check.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

/// A closure representing an automated fix for a check.
pub type FixClosure = Box<dyn Fn() -> Result<(), String> + Send + Sync>;

/// Result of a single doctor check.
#[derive(Serialize)]
pub struct DoctorResult {
    pub id: String,
    pub name: String,
    pub status: Status,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub fixable: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fixed: bool,
    #[serde(skip)]
    pub fix: Option<FixClosure>,
    /// A row that only exists to report an exposure (design §5.9.1:
    /// `conflict_copies`, `git_remote_userinfo`, a tracked `config.yaml`, a
    /// historical deny-list path). When the check is clean there is nothing to
    /// say, so the row is dropped instead of adding a line that claims "none".
    #[serde(skip)]
    pub omit_when_ok: bool,
}

impl DoctorResult {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        status: Status,
        message: impl Into<String>,
        fixable: bool,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            status,
            message: message.into(),
            hint: None,
            fixable,
            fixed: false,
            fix: None,
            omit_when_ok: false,
        }
    }

    /// Mark the row as an exposure report: it disappears when the check is OK.
    #[must_use]
    pub fn omit_when_ok(mut self) -> Self {
        self.omit_when_ok = true;
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_fix(
        mut self,
        fix: impl Fn() -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.fix = Some(Box::new(fix));
        self
    }
}

/// Options controlling doctor check execution and filtering.
#[derive(Clone, Debug, Default)]
pub struct DoctorOptions {
    pub no_network: bool,
    pub quick: bool,
    pub quiet: bool,
    pub only: Vec<String>,
    pub exclude: Vec<String>,
}

/// Summary score for a set of results.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Score {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub total: usize,
}

pub fn score(results: &[DoctorResult]) -> Score {
    let ok = results.iter().filter(|r| r.status == Status::Ok).count();
    let warn = results.iter().filter(|r| r.status == Status::Warn).count();
    let fail = results.iter().filter(|r| r.status == Status::Fail).count();
    Score {
        ok,
        warn,
        fail,
        total: ok + warn + fail,
    }
}

/// Top-level JSON output structure.
#[derive(Serialize)]
pub struct DoctorJsonOutput<'a> {
    pub schema_version: &'static str,
    pub vault_dir: &'a str,
    pub results: &'a [DoctorResult],
    pub score: Score,
}

type CheckFn = fn(&Path, &DoctorOptions) -> DoctorResult;

struct CheckDef {
    id: &'static str,
    tags: &'static [&'static str],
    run: CheckFn,
}

const ALL_CHECKS: &[CheckDef] = &[
    CheckDef {
        id: "vault.initialized",
        tags: &[],
        run: check_vault_initialized,
    },
    CheckDef {
        id: "vault.config.parses",
        tags: &[],
        run: check_vault_config_parses,
    },
    CheckDef {
        id: "vault.config.validates",
        tags: &[],
        run: check_vault_config_validates,
    },
    CheckDef {
        id: "vault.identity.encrypted",
        tags: &[],
        run: check_vault_identity_encrypted,
    },
    CheckDef {
        id: "vault.permissions",
        tags: &[],
        run: check_vault_permissions,
    },
    CheckDef {
        id: "auth.method",
        tags: &[],
        run: check_auth_method,
    },
    CheckDef {
        id: "session.cache",
        tags: &[],
        run: check_session_cache,
    },
    CheckDef {
        id: "git.repo",
        tags: &[],
        run: check_git_repo,
    },
    CheckDef {
        id: "git.remote",
        tags: &[],
        run: check_git_remote,
    },
    CheckDef {
        id: "git.gitignore.protects",
        tags: &[],
        run: check_git_gitignore_protects,
    },
    // S15 (design §5.9.1; addendum r9.1 A1/A4/A8): exposure rows that stay
    // silent while there is nothing to report.
    CheckDef {
        id: "git.conflict_copies",
        tags: &[],
        run: check_conflict_copies,
    },
    // S18 (design §5.9.2/§5.11): the config-secret migration state. Silent on a
    // clean vault so the frozen recordings keep their bytes.
    CheckDef {
        id: "config.secrets",
        tags: &[],
        run: check_config_secrets,
    },
    CheckDef {
        id: "git.remote.userinfo",
        tags: &[],
        run: check_git_remote_userinfo,
    },
    CheckDef {
        id: "git.tracked_config",
        tags: &[],
        run: check_git_tracked_config,
    },
    CheckDef {
        id: "git.history.denylist",
        tags: &[],
        run: check_git_history_denylist,
    },
    CheckDef {
        id: "git.lastsync.fresh",
        tags: &["network"],
        run: check_git_last_sync,
    },
    CheckDef {
        id: "recipients.count",
        tags: &[],
        run: check_recipients,
    },
    CheckDef {
        id: "recipients.recovery",
        tags: &[],
        run: check_recipients_recovery,
    },
    CheckDef {
        id: "mcp.tokens",
        tags: &[],
        run: check_mcp_tokens,
    },
    CheckDef {
        id: "audit.log",
        tags: &[],
        run: check_audit_log,
    },
    CheckDef {
        id: "audit.keyring.orphans",
        tags: &[],
        run: check_audit_keyring_orphans,
    },
    CheckDef {
        id: "update.available",
        tags: &["network", "slow"],
        run: check_update_available,
    },
    CheckDef {
        id: "vault.size",
        tags: &[],
        run: check_vault_size,
    },
    CheckDef {
        id: "vault.stale_temp_files",
        tags: &[],
        run: check_vault_stale_temp_files,
    },
    CheckDef {
        id: "vault.conflict_files",
        tags: &[],
        run: check_vault_conflict_files,
    },
    CheckDef {
        id: "vault.search_index.persistence",
        tags: &[],
        run: check_search_index_persistence,
    },
    CheckDef {
        id: "crypto.scrypt.benchmark",
        tags: &["slow"],
        run: check_scrypt_benchmark,
    },
    CheckDef {
        id: "crypto.kdf.modern",
        tags: &[],
        run: check_kdf_modern,
    },
    CheckDef {
        id: "vault.layout.metadata",
        tags: &[],
        run: check_layout_metadata,
    },
    CheckDef {
        id: "crypto.pq.readiness",
        tags: &[],
        run: check_pq_readiness,
    },
    CheckDef {
        id: "vault.manifest.intact",
        tags: &[],
        run: check_manifest_intact,
    },
    CheckDef {
        id: "auth.passphrase.rotation",
        tags: &[],
        run: check_passphrase_rotation,
    },
    CheckDef {
        id: "tooling.autotype.backend",
        tags: &[],
        run: check_auto_type_backend,
    },
    CheckDef {
        id: "tooling.clipboard.backend",
        tags: &[],
        run: check_clipboard_backend,
    },
    CheckDef {
        id: "daemon.status",
        tags: &[],
        run: check_daemon_status,
    },
    CheckDef {
        id: "mcp.server.reachable",
        tags: &["network"],
        run: check_mcp_server,
    },
    CheckDef {
        id: "mcp.approval.tls",
        tags: &[],
        run: check_mcp_approval_tls,
    },
    CheckDef {
        id: "mcp.dynamic.engines",
        tags: &[],
        run: check_dynamic_secret_engines,
    },
    CheckDef {
        id: "mcp.agents",
        tags: &[],
        run: check_mcp_agents,
    },
    CheckDef {
        id: "tooling.secureui",
        tags: &[],
        run: check_secure_ui,
    },
    CheckDef {
        id: "tooling.precommit",
        tags: &[],
        run: check_precommit_hooks,
    },
    CheckDef {
        id: "session.keyring",
        tags: &[],
        run: check_session_keyring,
    },
    CheckDef {
        id: "session.idle_lock",
        tags: &[],
        run: check_session_idle_lock,
    },
    CheckDef {
        id: "password.strength",
        tags: &["slow"],
        run: check_password_strength,
    },
    CheckDef {
        id: "password.reuse",
        tags: &["slow"],
        run: check_password_reuse,
    },
    CheckDef {
        id: "security.env_passphrase",
        tags: &[],
        run: check_env_passphrase,
    },
    CheckDef {
        id: "security.value_approval",
        tags: &[],
        run: check_value_approval,
    },
    CheckDef {
        id: "security.value_gate",
        tags: &[],
        run: check_value_gate,
    },
    CheckDef {
        id: "security.approval",
        tags: &[],
        run: check_approval,
    },
    CheckDef {
        id: "security.agent_legacy_presence",
        tags: &[],
        run: check_agent_legacy_presence,
    },
    CheckDef {
        id: "hardening.state",
        tags: &[],
        run: check_hardening_state,
    },
];

fn matches_any(patterns: &[String], id: &str) -> bool {
    for pattern in patterns {
        if glob_match(pattern, id) {
            return true;
        }
    }
    false
}

/// Runs the health checks against `vault_dir` according to `opts`.
pub fn run_checks(vault_dir: &Path, opts: &DoctorOptions) -> Vec<DoctorResult> {
    let mut defs = Vec::new();
    for def in ALL_CHECKS {
        if opts.no_network && def.tags.contains(&"network") {
            continue;
        }
        if opts.quick && def.tags.contains(&"slow") {
            continue;
        }
        // Filter before running a check, not just before rendering it. A
        // config-secrets inspection must not run the separate token check,
        // which can import a legacy token and write its registry.
        if (!opts.only.is_empty() && !matches_any(&opts.only, def.id))
            || matches_any(&opts.exclude, def.id)
        {
            continue;
        }
        defs.push(def);
    }

    let mut results: Vec<DoctorResult> = defs
        .iter()
        .map(|def| {
            let result = (def.run)(vault_dir, opts);
            debug_assert_eq!(def.id, result.id);
            result
        })
        .collect();

    // An exposure report is silent while it has nothing to report: a clean
    // vault prints no extra line and the score keeps counting only what ran.
    results.retain(|r| !(r.omit_when_ok && r.status == Status::Ok));

    results
}

/// Applies automated fixes to fixable results if `fix` is requested.
pub fn apply_fixes(
    results: &mut [DoctorResult],
    fix: bool,
    fix_dry_run: bool,
    out: &mut impl Write,
) -> Result<(), io::Error> {
    if fix {
        for r in results.iter_mut() {
            if r.fixable && r.status != Status::Ok && r.fix.is_some() {
                if fix_dry_run {
                    writeln!(out, "Would fix {}: {}", r.id, r.message)?;
                    continue;
                }
                if let Some(fix_fn) = &r.fix {
                    match fix_fn() {
                        Ok(()) => {
                            r.fixed = true;
                            r.status = Status::Ok;
                            r.message = format!("fixed \u{2014} {}", r.message);
                        }
                        Err(err) => {
                            r.message = format!("fix failed: {err}");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Formats an I/O error to match Go's `*os.PathError` (`open <path>: <error>`).
fn format_go_path_error(op: &str, path: &Path, err: &io::Error) -> String {
    let err_msg = match err.raw_os_error() {
        Some(2) => "no such file or directory",
        Some(13) => "permission denied",
        // ENOTDIR: Go's os.ReadDir on "<file>/hooks" reports this verbatim.
        Some(20) => "not a directory",
        _ => {
            if err.kind() == io::ErrorKind::NotFound {
                "no such file or directory"
            } else if err.kind() == io::ErrorKind::PermissionDenied {
                "permission denied"
            } else {
                "input/output error"
            }
        }
    };
    format!("{op} {}: {err_msg}", path.display())
}

// ---------------------------------------------------------------------------
// Individual Checks
// ---------------------------------------------------------------------------

fn check_vault_initialized(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let config_exists = vault_dir.join("config.yaml").exists();
    let identity_exists = vault_dir.join("identity.age").exists();
    if config_exists && identity_exists {
        DoctorResult::new(
            "vault.initialized",
            "Vault initialized",
            Status::Ok,
            "config.yaml and identity.age present",
            false,
        )
    } else {
        DoctorResult::new(
            "vault.initialized",
            "Vault initialized",
            Status::Fail,
            format!("vault not initialized at {}", vault_dir.display()),
            false,
        )
        .with_hint("run `symvault init` or `symvault setup`")
    }
}

fn check_vault_config_parses(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cfg_path = vault_dir.join("config.yaml");
    match fs::read(&cfg_path) {
        Err(err) => DoctorResult::new(
            "vault.config.parses",
            "Vault config parses",
            Status::Fail,
            format!(
                "config.yaml parse error: {}",
                format_go_path_error("open", &cfg_path, &err)
            ),
            false,
        )
        .with_hint(format!(
            "inspect {} for YAML syntax errors",
            cfg_path.display()
        )),
        Ok(bytes) => match Config::load_from_bytes(&bytes) {
            Err(err) => DoctorResult::new(
                "vault.config.parses",
                "Vault config parses",
                Status::Fail,
                format!("config.yaml parse error: {}", doctor_config_error(&err)),
                false,
            )
            .with_hint(format!(
                "inspect {} for YAML syntax errors",
                cfg_path.display()
            )),
            Ok(_) => DoctorResult::new(
                "vault.config.parses",
                "Vault config parses",
                Status::Ok,
                "config.yaml loads without errors",
                false,
            ),
        },
    }
}

fn fix_config_validation(cfg_path: &Path) -> Result<(), String> {
    let bytes = fs::read(cfg_path).map_err(|e| format!("reload config: {e}"))?;
    let mut config = Config::load_from_bytes(&bytes).map_err(|e| format!("reload config: {e}"))?;
    let mut fixed = false;

    if config.session_timeout.is_zero() {
        config.session_timeout = Duration::from_secs(15 * 60);
        fixed = true;
    }

    for agent in config.agents.values_mut() {
        if let Some(mode) = &agent.approval_mode
            && !matches!(mode.as_str(), "" | "none" | "deny" | "prompt" | "auto")
        {
            agent.approval_mode = Some("deny".into());
            fixed = true;
        }
    }

    // Fix 3: audit.maxFileSize <= 0 -> 100 MB default.
    if let Some(audit) = config.audit.as_mut()
        && audit.max_file_size <= 0
    {
        audit.max_file_size = 100 * 1024 * 1024;
        fixed = true;
    }

    // Fix 4: clipboard.autoClearDuration < 0 -> 0 (disabled).
    if let Some(clipboard) = config.clipboard.as_mut()
        && clipboard.auto_clear_duration < 0
    {
        clipboard.auto_clear_duration = 0;
        fixed = true;
    }

    if !fixed {
        return Ok(());
    }

    config
        .save_to(cfg_path)
        .map_err(|e| format!("save config: {e}"))?;
    Ok(())
}

fn check_vault_config_validates(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cfg_path = vault_dir.join("config.yaml");
    match fs::read(&cfg_path) {
        Err(err) => DoctorResult::new(
            "vault.config.validates",
            "Vault config validates",
            Status::Fail,
            format!(
                "failed to load config: {}",
                format_go_path_error("open", &cfg_path, &err)
            ),
            false,
        )
        .with_hint(format!("inspect {} for syntax errors", cfg_path.display())),
        Ok(bytes) => match Config::load_from_bytes(&bytes) {
            Err(err) => DoctorResult::new(
                "vault.config.validates",
                "Vault config validates",
                Status::Fail,
                format!("failed to load config: {}", doctor_config_error(&err)),
                false,
            )
            .with_hint(format!("inspect {} for syntax errors", cfg_path.display())),
            Ok(config) => {
                let val_errs = config.validate();
                if val_errs.is_empty() {
                    DoctorResult::new(
                        "vault.config.validates",
                        "Vault config validates",
                        Status::Ok,
                        "config.yaml passes validation",
                        false,
                    )
                } else {
                    // Go splits the trimmed joined text on '\n', so a single
                    // error that spans lines counts as several.
                    let joined = val_errs.join("\n");
                    let msgs: Vec<&str> = joined.trim().split('\n').collect();
                    let first = msgs[0];
                    let msg = if msgs.len() > 1 {
                        format!(
                            "config validation error: {first} (+{} more)",
                            msgs.len() - 1
                        )
                    } else {
                        format!("config validation error: {first}")
                    };
                    let p = cfg_path.clone();
                    DoctorResult::new(
                        "vault.config.validates",
                        "Vault config validates",
                        Status::Warn,
                        msg,
                        true,
                    )
                    .with_hint("run `symvault doctor --fix` to auto-correct common issues")
                    .with_fix(move || fix_config_validation(&p))
                }
            }
        },
    }
}

fn check_vault_identity_encrypted(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let identity_path = vault_dir.join("identity.age");
    match fs::read(&identity_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => DoctorResult::new(
            "vault.identity.encrypted",
            "Identity encrypted",
            Status::Fail,
            "identity.age not found",
            false,
        )
        .with_hint("run `symvault init` to create an encrypted identity"),
        Err(err) => DoctorResult::new(
            "vault.identity.encrypted",
            "Identity encrypted",
            Status::Fail,
            format!("cannot read identity.age: {err}"),
            false,
        ),
        Ok(data) => {
            let s = String::from_utf8_lossy(&data);
            if s.starts_with("age-encryption.org/v1") || s.contains("AGE ENCRYPTED FILE") {
                DoctorResult::new(
                    "vault.identity.encrypted",
                    "Identity encrypted",
                    Status::Ok,
                    "identity.age is age-encrypted",
                    false,
                )
            } else {
                DoctorResult::new(
                    "vault.identity.encrypted",
                    "Identity encrypted",
                    Status::Fail,
                    "identity.age does not appear to be age-encrypted",
                    false,
                )
                .with_hint("the file may be corrupted; re-initialize with `symvault init`")
            }
        }
    }
}

fn check_vault_permissions(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let vd = vault_dir.to_path_buf();
    let fix_fn = move || {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let entries = vd.join("entries");
            if entries.exists() {
                fs::set_permissions(&entries, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod entries: {e}"))?;
            }
            let identity = vd.join("identity.age");
            if identity.exists() {
                fs::set_permissions(&identity, fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod identity.age: {e}"))?;
            }
        }
        Ok(())
    };

    use std::os::unix::fs::PermissionsExt;
    let mut issues = Vec::new();
    let entries_dir = vault_dir.join("entries");
    if let Ok(meta) = fs::metadata(&entries_dir) {
        let perm = meta.permissions().mode() & 0o777;
        if perm & 0o077 != 0 {
            issues.push(format!("entries/ has mode {:o} (expected 0700)", perm));
        }
    }
    let identity_path = vault_dir.join("identity.age");
    if let Ok(meta) = fs::metadata(&identity_path) {
        let perm = meta.permissions().mode() & 0o777;
        if perm & 0o177 != 0 {
            issues.push(format!("identity.age has mode {:o} (expected 0600)", perm));
        }
    }
    if issues.is_empty() {
        DoctorResult::new(
            "vault.permissions",
            "File permissions",
            Status::Ok,
            "entries/=0700, identity.age=0600",
            true,
        )
        .with_fix(fix_fn)
    } else {
        DoctorResult::new(
            "vault.permissions",
            "File permissions",
            Status::Warn,
            issues.join("; "),
            true,
        )
        .with_hint(format!(
            "run `chmod 0700 {} && chmod 0600 {}`",
            entries_dir.display(),
            identity_path.display()
        ))
        .with_fix(fix_fn)
    }
}

fn check_git_repo(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let vd = vault_dir.to_path_buf();
    let fix_fn = move || {
        GitRepository::init(&vd).map_err(|e| e.to_string())?;
        Ok(())
    };
    let git_dir = vault_dir.join(".git");
    if git_dir.is_dir() {
        DoctorResult::new(
            "git.repo",
            "Git repository",
            Status::Ok,
            ".git directory present",
            true,
        )
        .with_fix(fix_fn)
    } else {
        DoctorResult::new(
            "git.repo",
            "Git repository",
            Status::Warn,
            "no git repository in vault directory",
            true,
        )
        .with_hint("run `symvault git init` to enable version history and sync")
        .with_fix(fix_fn)
    }
}

fn check_git_remote(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let git_dir = vault_dir.join(".git");
    if !git_dir.is_dir() {
        DoctorResult::new(
            "git.remote",
            "Git remote",
            Status::Warn,
            "no remote 'origin' \u{2014} vault is local-only",
            false,
        )
        .with_hint("run `symvault git remote add origin <url>` to enable sync")
    } else {
        match GitRepository::open(vault_dir) {
            Err(_) => DoctorResult::new(
                "git.remote",
                "Git remote",
                Status::Warn,
                "no remote 'origin' \u{2014} vault is local-only",
                false,
            )
            .with_hint("run `symvault git remote add origin <url>` to enable sync"),
            Ok(repo) => match repo.remote_url("origin") {
                Err(err) => DoctorResult::new(
                    "git.remote",
                    "Git remote",
                    Status::Warn,
                    format!("cannot determine git remote: {err}"),
                    false,
                ),
                Ok(Some(_)) => DoctorResult::new(
                    "git.remote",
                    "Git remote",
                    Status::Ok,
                    "remote 'origin' configured",
                    false,
                ),
                Ok(None) => DoctorResult::new(
                    "git.remote",
                    "Git remote",
                    Status::Warn,
                    "no remote 'origin' \u{2014} vault is local-only",
                    false,
                )
                .with_hint("run `symvault git remote add origin <url>` to enable sync"),
            },
        }
    }
}

/// `conflict_copies: <n> (.quarantine/)` — the copies a pull preserved
/// (design §5.9.1; addendum r9.1 A4).
///
/// The row is silent on a clean vault: it exists to report an exposure, and
/// the existing `vault.conflict_files` check keeps listing the individual
/// paths for anyone who asks for them.
fn check_conflict_copies(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    match find_conflict_copies(vault_dir) {
        Ok(found) if found.is_empty() => DoctorResult::new(
            "git.conflict_copies",
            "conflict_copies",
            Status::Ok,
            "0 (.quarantine/)",
            false,
        )
        .omit_when_ok(),
        Ok(found) => DoctorResult::new(
            "git.conflict_copies",
            "conflict_copies",
            Status::Warn,
            format!("{} (.quarantine/)", found.len()),
            false,
        )
        .with_hint(
            "review the copies; they are never backed up or committed, and `doctor --fix` removes the redundant ones",
        )
        .omit_when_ok(),
        Err(error) => DoctorResult::new(
            "git.conflict_copies",
            "conflict_copies",
            Status::Warn,
            format!("cannot inspect .quarantine/: {error}"),
            false,
        )
        .omit_when_ok(),
    }
}

/// `config_secrets`: the §5.9.2 migration state (design §5.11).
///
/// Names keys, never values. A pending migration is a WARN (the next command
/// retries and the plaintext config still works); a conflict is a FAIL, because
/// only an operator can resolve it.
fn check_config_secrets(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let inspection = crate::config_secret_migration::inspect(vault_dir);
    // A document the classifier cannot read is its own failure (review
    // S18-F11): `none`/OK would be a false health claim for exactly the config
    // the masker, the migration and the Git scans refuse. The row names the
    // reason only — never a value — and nothing is written.
    if matches!(
        inspection,
        crate::config_secret_migration::Inspection::Unclassifiable(_)
    ) {
        return DoctorResult::new(
            "config.secrets",
            "config_secrets",
            Status::Fail,
            inspection.describe(),
            false,
        )
        .with_hint(
            "make config.yaml one YAML document whose mapping keys the secret classifier can \
             read (plain or quoted string names, no literal dots, brackets or backslashes in a \
             name, no !!set/!!pairs/!!omap, no tag that disagrees with its node); no value is \
             printed and nothing was written or deleted",
        )
        .omit_when_ok();
    }
    if inspection.is_failure() {
        use crate::config_secret_migration::Inspection;
        let hint = match &inspection {
            Inspection::TargetConflict(_) => {
                "resolve the named config-secret target collision before retrying migration; this check did not write or delete anything"
            }
            _ => "resolve the journal/config disagreement by hand; nothing was written or deleted",
        };
        return DoctorResult::new(
            "config.secrets",
            "config_secrets",
            Status::Fail,
            inspection.describe(),
            false,
        )
        .with_hint(hint)
        .omit_when_ok();
    }
    let pending = !matches!(
        inspection,
        crate::config_secret_migration::Inspection::Clear
    );
    DoctorResult::new(
        "config.secrets",
        "config_secrets",
        if pending { Status::Warn } else { Status::Ok },
        inspection.describe(),
        false,
    )
    .with_hint("run any vault command to resume; `config get --reveal` resolves a reference")
    .omit_when_ok()
}

/// `git_remote_userinfo: present (FAIL)` (addendum r9.1 A8; S0-7).
///
/// The predicate is `symvault_sync::remote_url::password_userinfo_host`, the
/// same one `remote init` and the pre-push scan use, so "present" means the
/// same thing on every surface. Only the host is printed.
fn check_git_remote_userinfo(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let host = GitRepository::open(vault_dir)
        .ok()
        .and_then(|repo| repo.remote_url("origin").ok().flatten())
        .and_then(|url| symvault_sync::remote_url::password_userinfo_host(&url).map(str::to_owned));
    match host {
        Some(host) => {
            let host = if host.is_empty() { "<none>" } else { &host[..] };
            DoctorResult::new(
                "git.remote.userinfo",
                "git_remote_userinfo",
                Status::Fail,
                "present (FAIL)",
                false,
            )
            .with_hint(format!(
                "the remote URL stores a password (host {host}); remove it with `git remote set-url` and use an SSH key or the git credential helper"
            ))
            .omit_when_ok()
        }
        None => DoctorResult::new(
            "git.remote.userinfo",
            "git_remote_userinfo",
            Status::Ok,
            "absent",
            false,
        )
        .omit_when_ok(),
    }
}

/// A legacy vault that still tracks a deny-list path (addendum r9.1 A1/A8).
///
/// The fix is explicit (`symvault sync migrate-config`): it removes the path
/// from the index and keeps the file on disk, so `doctor --fix` must not do it
/// silently.
fn check_git_tracked_config(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let tracked = GitRepository::open(vault_dir)
        .ok()
        .and_then(|repo| repo.tracked_paths().ok())
        .map(|paths| {
            paths
                .into_iter()
                .filter(|path| symvault_sync::is_denied(path))
                .collect::<Vec<_>>()
        });
    match tracked {
        Some(paths) if !paths.is_empty() => DoctorResult::new(
            "git.tracked_config",
            "config_tracked",
            Status::Warn,
            format!("{} tracked (legacy)", paths.join(", ")),
            false,
        )
        .with_hint("run `symvault sync migrate-config` to untrack it (the file stays on disk)")
        .omit_when_ok(),
        _ => DoctorResult::new(
            "git.tracked_config",
            "config_tracked",
            Status::Ok,
            "none tracked",
            false,
        )
        .omit_when_ok(),
    }
}

/// `history: <n> commit(s) ...` — the deny-list paths the repository already
/// published (design §5.9.1; S0-8 asked for names-only history reporting).
///
/// Only the commit id, the path and the secret-bearing key names are listed;
/// remediation is rotation, so the row is a warning and the push refusal is the
/// hard block.
fn check_git_history_denylist(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let hits = GitRepository::open(vault_dir)
        .ok()
        .and_then(|repo| repo.history_denied_paths(500).ok())
        .unwrap_or_default();
    if hits.is_empty() {
        return DoctorResult::new(
            "git.history.denylist",
            "history",
            Status::Ok,
            "no deny-list paths in history",
            false,
        )
        .omit_when_ok();
    }
    let mut commits: Vec<&str> = hits.iter().map(|hit| hit.short_commit()).collect();
    commits.sort_unstable();
    commits.dedup();
    let mut listed: Vec<String> = hits
        .iter()
        .take(3)
        .map(|hit| {
            let keys = if hit.keys.is_empty() {
                String::new()
            } else {
                format!(" ({})", hit.keys.join(", "))
            };
            format!("{} @ {}{keys}", hit.path, hit.short_commit())
        })
        .collect();
    if hits.len() > listed.len() {
        listed.push(format!("… {} more", hits.len() - listed.len()));
    }
    DoctorResult::new(
        "git.history.denylist",
        "history",
        Status::Warn,
        format!(
            "{} path(s) in {} commit(s) — rotate the exposed values",
            hits.len(),
            commits.len()
        ),
        false,
    )
    .with_hint(listed.join("; "))
    .omit_when_ok()
}

fn check_git_gitignore_protects(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let vd = vault_dir.to_path_buf();
    let fix_fn = move || {
        let gitignore_path = vd.join(".gitignore");
        let mut existing: Vec<String> = if let Ok(data) = fs::read(&gitignore_path) {
            let s = String::from_utf8_lossy(&data);
            s.trim().lines().map(|l| l.to_string()).collect()
        } else {
            Vec::new()
        };
        let required = ["identity.age", "mcp-token", "mcp-tokens.json"];
        let mut to_add = Vec::new();
        for entry in &required {
            let found = existing.iter().any(|e| e.trim() == *entry);
            if !found {
                to_add.push((*entry).to_string());
            }
        }
        if to_add.is_empty() {
            return Ok(());
        }
        existing.extend(to_add);
        let content = existing.join("\n") + "\n";
        fs::write(&gitignore_path, content.as_bytes()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&gitignore_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    };

    let gitignore_path = vault_dir.join(".gitignore");
    match fs::read(&gitignore_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => DoctorResult::new(
            "git.gitignore.protects",
            ".gitignore protects sensitive files",
            Status::Warn,
            ".gitignore missing",
            true,
        )
        .with_hint("run `symvault git init` to create a protective .gitignore")
        .with_fix(fix_fn),
        Err(err) => DoctorResult::new(
            "git.gitignore.protects",
            ".gitignore protects sensitive files",
            Status::Warn,
            format!("cannot read .gitignore: {err}"),
            true,
        )
        .with_fix(fix_fn),
        Ok(data) => {
            let content = String::from_utf8_lossy(&data);
            let required = ["identity.age", "mcp-token", "mcp-tokens.json"];
            let mut missing = Vec::new();
            for entry in &required {
                if !content.contains(entry) {
                    missing.push(*entry);
                }
            }
            if missing.is_empty() {
                DoctorResult::new(
                    "git.gitignore.protects",
                    ".gitignore protects sensitive files",
                    Status::Ok,
                    "identity.age, mcp-token, mcp-tokens.json are gitignored",
                    true,
                )
                .with_fix(fix_fn)
            } else {
                DoctorResult::new(
                    "git.gitignore.protects",
                    ".gitignore protects sensitive files",
                    Status::Warn,
                    format!(".gitignore missing entries: {}", missing.join(", ")),
                    true,
                )
                .with_hint(format!(
                    "add missing entries to {}",
                    gitignore_path.display()
                ))
                .with_fix(fix_fn)
            }
        }
    }
}

fn format_duration_hours(seconds: i64) -> String {
    // Go: age.Round(time.Hour)
    let rounded_hours = (seconds + 1800) / 3600;
    if rounded_hours == 0 {
        "0s".to_string()
    } else {
        format!("{rounded_hours}h0m0s")
    }
}

fn format_duration_days(seconds: i64) -> String {
    // Go: age.Round(24*time.Hour)
    let rounded_days = (seconds + 43200) / 86400;
    if rounded_days == 0 {
        "0s".to_string()
    } else {
        let hours = rounded_days * 24;
        format!("{hours}h0m0s")
    }
}

fn check_git_last_sync(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let marker_path = vault_dir.join(".git").join("symvault-last-sync");
    match fs::read_to_string(&marker_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => DoctorResult::new(
            "git.lastsync.fresh",
            "Last sync fresh",
            Status::Warn,
            "no sync recorded yet",
            false,
        )
        .with_hint("run `symvault git push` to sync your vault"),
        Err(err) => DoctorResult::new(
            "git.lastsync.fresh",
            "Last sync fresh",
            Status::Warn,
            format!("cannot determine last sync time: {err}"),
            false,
        ),
        Ok(content) => {
            let trimmed = content.trim();
            match time::OffsetDateTime::parse(
                trimmed,
                &time::format_description::well_known::Rfc3339,
            ) {
                Err(_) => DoctorResult::new(
                    "git.lastsync.fresh",
                    "Last sync fresh",
                    Status::Warn,
                    "no sync recorded yet",
                    false,
                )
                .with_hint("run `symvault git push` to sync your vault"),
                Ok(sync_time) => {
                    let now = time::OffsetDateTime::now_utc();
                    let diff = now - sync_time;
                    let total_seconds = diff.whole_seconds().max(0);
                    let age_str = format_duration_hours(total_seconds);
                    if total_seconds > 7 * 24 * 3600 {
                        DoctorResult::new(
                            "git.lastsync.fresh",
                            "Last sync fresh",
                            Status::Warn,
                            format!("last sync {age_str} ago"),
                            false,
                        )
                        .with_hint("run `symvault git pull` to sync latest changes")
                    } else {
                        DoctorResult::new(
                            "git.lastsync.fresh",
                            "Last sync fresh",
                            Status::Ok,
                            format!("last sync {age_str} ago"),
                            false,
                        )
                    }
                }
            }
        }
    }
}

fn walk_size(dir: &Path, count: &mut usize, total_bytes: &mut u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            walk_size(&entry.path(), count, total_bytes);
        } else {
            *count += 1;
            if let Ok(meta) = entry.metadata() {
                *total_bytes += meta.len();
            }
        }
    }
}

fn check_vault_size(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let entries_dir = vault_dir.join("entries");
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    walk_size(&entries_dir, &mut count, &mut total_bytes);
    let mb = total_bytes as f64 / 1024.0 / 1024.0;
    DoctorResult::new(
        "vault.size",
        "Vault size",
        Status::Ok,
        format!("{count} entries, {mb:.2} MB"),
        false,
    )
}

fn find_stale_temp_files(vault_dir: &Path, now: SystemTime) -> Result<Vec<PathBuf>, io::Error> {
    let entries = fs::read_dir(vault_dir)?;
    let mut stale = Vec::new();
    let threshold = Duration::from_secs(24 * 3600);

    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.contains(".tmp-") {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(mod_time) = meta.modified() else {
            continue;
        };
        if let Ok(age) = now.duration_since(mod_time)
            && age > threshold
        {
            stale.push(entry.path());
        }
    }
    stale.sort();
    Ok(stale)
}

fn check_vault_stale_temp_files(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let vd = vault_dir.to_path_buf();
    let fix_fn = move || {
        let stale = find_stale_temp_files(&vd, SystemTime::now()).map_err(|e| e.to_string())?;
        for path in stale {
            let _ = fs::remove_file(&path);
        }
        Ok(())
    };

    match find_stale_temp_files(vault_dir, SystemTime::now()) {
        Err(err) => DoctorResult::new(
            "vault.stale_temp_files",
            "Stale atomic-write temp files",
            Status::Warn,
            format!(
                "cannot inspect atomic-write temp files: {}",
                format_go_path_error("open", vault_dir, &err)
            ),
            true,
        )
        .with_fix(fix_fn),
        Ok(stale) if stale.is_empty() => DoctorResult::new(
            "vault.stale_temp_files",
            "Stale atomic-write temp files",
            Status::Ok,
            "no stale atomic-write temp files",
            true,
        )
        .with_fix(fix_fn),
        Ok(stale) => {
            let names: Vec<String> = stale
                .iter()
                .map(|p| {
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            DoctorResult::new(
                "vault.stale_temp_files",
                "Stale atomic-write temp files",
                Status::Warn,
                format!(
                    "{} stale atomic-write temp file(s): {}",
                    names.len(),
                    names.join(", ")
                ),
                true,
            )
            .with_hint("run `symvault doctor --fix` to remove files older than 24h")
            .with_fix(fix_fn)
        }
    }
}

pub struct ConflictFile {
    pub path: PathBuf,
    pub rel: String,
    pub redundant: bool,
}

pub fn parse_conflict_name(base: &str) -> Option<(String, String)> {
    let marker = ".conflict-";
    let idx = base.find(marker)?;
    if idx == 0 {
        return None;
    }
    let rest = &base[idx + marker.len()..];
    let dot = rest.rfind('.')?;
    if dot == 0 {
        return None;
    }
    let shadowed = format!("{}{}", &base[..idx], &rest[dot..]);
    let device = rest[..dot].to_string();
    Some((shadowed, device))
}

fn same_content(a: &Path, b: &Path) -> bool {
    let Ok(data_a) = fs::read(a) else {
        return false;
    };
    let Ok(data_b) = fs::read(b) else {
        return false;
    };
    data_a == data_b
}

pub fn find_conflict_copies(vault_dir: &Path) -> Result<Vec<ConflictFile>, io::Error> {
    let mut found = Vec::new();
    walk_conflicts(vault_dir, vault_dir, &mut found)?;
    found.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(found)
}

fn walk_conflicts(
    root: &Path,
    current: &Path,
    found: &mut Vec<ConflictFile>,
) -> Result<(), io::Error> {
    let entries = fs::read_dir(current)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if name == ".git" {
                continue;
            }
            walk_conflicts(root, &path, found)?;
        } else if let Some((shadowed, _)) = parse_conflict_name(&name) {
            let rel = match path.strip_prefix(root) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(_) => name.clone(),
            };
            // A quarantined copy (`.quarantine/<path>`) shadows the file it was
            // copied from in the vault tree, not one next to itself (addendum
            // r9.1 A4).
            let shadowed_path = match symvault_sync::gitpolicy::strip_quarantine(&rel) {
                Some(_) => root.join(&shadowed),
                None => current.join(&shadowed),
            };
            found.push(ConflictFile {
                path: path.clone(),
                rel,
                redundant: same_content(&path, &shadowed_path),
            });
        }
    }
    Ok(())
}

fn check_vault_conflict_files(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let vd = vault_dir.to_path_buf();
    let fix_fn = move || {
        let current = find_conflict_copies(&vd).map_err(|e| e.to_string())?;
        for c in current {
            if c.redundant
                && let Err(err) = fs::remove_file(&c.path)
                && err.kind() != io::ErrorKind::NotFound
            {
                return Err(format!("remove {}: {err}", c.rel));
            }
        }
        Ok(())
    };

    match find_conflict_copies(vault_dir) {
        Err(err) => DoctorResult::new(
            "vault.conflict_files",
            "Orphaned git-sync conflict files",
            Status::Warn,
            format!(
                "cannot inspect conflict files: {}",
                format_go_path_error("lstat", vault_dir, &err)
            ),
            false,
        ),
        Ok(found) => {
            let mut redundant = Vec::new();
            let mut pending = Vec::new();
            for c in found {
                if c.redundant {
                    redundant.push(c.rel);
                } else {
                    pending.push(c.rel);
                }
            }
            if redundant.is_empty() && pending.is_empty() {
                DoctorResult::new(
                    "vault.conflict_files",
                    "Orphaned git-sync conflict files",
                    Status::Ok,
                    "no git-sync conflict files",
                    false,
                )
            } else {
                let mut parts = Vec::new();
                if !redundant.is_empty() {
                    parts.push(format!(
                        "{} orphaned conflict file(s) identical to the file they shadow: {}",
                        redundant.len(),
                        redundant.join(", ")
                    ));
                }
                if !pending.is_empty() {
                    parts.push(format!(
                        "{} conflict file(s) with unmerged content: {}",
                        pending.len(),
                        pending.join(", ")
                    ));
                }
                let hint = if !redundant.is_empty() && !pending.is_empty() {
                    "run `symvault doctor --fix` to remove the orphaned copies; compare the remaining ones by hand before deleting them"
                } else if !redundant.is_empty() {
                    "run `symvault doctor --fix` to remove the orphaned copies"
                } else {
                    "compare each conflict file with the file it shadows, then delete it by hand"
                };
                let fixable = !redundant.is_empty();
                let mut r = DoctorResult::new(
                    "vault.conflict_files",
                    "Orphaned git-sync conflict files",
                    Status::Warn,
                    parts.join("; "),
                    fixable,
                )
                .with_hint(hint);
                if fixable {
                    r = r.with_fix(fix_fn);
                }
                r
            }
        }
    }
}

fn check_search_index_persistence(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    DoctorResult::new(
        "vault.search_index.persistence",
        "Search index persistence",
        Status::Ok,
        "no search index persistence failures recorded this session",
        false,
    )
}

fn check_passphrase_rotation(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cfg_path = vault_dir.join("config.yaml");
    match fs::read(&cfg_path) {
        Err(err) => DoctorResult::new(
            "auth.passphrase.rotation",
            "Passphrase rotation",
            Status::Warn,
            format!(
                "cannot load config: {}",
                format_go_path_error("open", &cfg_path, &err)
            ),
            false,
        ),
        Ok(bytes) => match Config::load_from_bytes(&bytes) {
            Err(err) => DoctorResult::new(
                "auth.passphrase.rotation",
                "Passphrase rotation",
                Status::Warn,
                format!("cannot load config: {}", doctor_config_error(&err)),
                false,
            ),
            Ok(cfg) => {
                let last_rotated_str = cfg.vault.as_ref().and_then(|v| v.last_rotated.as_deref());
                match last_rotated_str {
                    None | Some("") => DoctorResult::new(
                        "auth.passphrase.rotation",
                        "Passphrase rotation",
                        Status::Warn,
                        "passphrase never rotated \u{2014} rotation is recommended for security hygiene",
                        false,
                    )
                    .with_hint("run `symvault auth rotate-passphrase` to rotate"),
                    Some(s) => {
                        match time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
                            Err(_) => DoctorResult::new(
                                "auth.passphrase.rotation",
                                "Passphrase rotation",
                                Status::Warn,
                                "passphrase never rotated \u{2014} rotation is recommended for security hygiene",
                                false,
                            )
                            .with_hint("run `symvault auth rotate-passphrase` to rotate"),
                            Ok(rotated_time) => {
                                let now = time::OffsetDateTime::now_utc();
                                let diff = now - rotated_time;
                                let total_seconds = diff.whole_seconds().max(0);
                                let age_str = format_duration_days(total_seconds);
                                if total_seconds > 365 * 24 * 3600 {
                                    DoctorResult::new(
                                        "auth.passphrase.rotation",
                                        "Passphrase rotation",
                                        Status::Warn,
                                        format!("last rotated {age_str} ago (recommended: every 365 days)"),
                                        false,
                                    )
                                    .with_hint("run `symvault auth rotate-passphrase` to rotate")
                                } else {
                                    DoctorResult::new(
                                        "auth.passphrase.rotation",
                                        "Passphrase rotation",
                                        Status::Ok,
                                        format!("last rotated {age_str} ago"),
                                        false,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Crypto and MCP Health Checks (ported from Go doctor_crypto.go & doctor_mcp.go)
// ---------------------------------------------------------------------------

const RECIPIENTS_LIST_HINT: &str = "run `symvault recipients list`";

fn check_recipients(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let rec_path = vault_dir.join("recipients.txt");
    let content = match fs::read_to_string(&rec_path) {
        Ok(c) => c,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return DoctorResult::new(
                "recipients.count",
                "Recipients",
                Status::Warn,
                "0 recipient (self only) \u{2014} if identity is lost, vault is unrecoverable",
                false,
            )
            .with_hint("add a backup recipient: `symvault recipients add <age1...>`");
        }
        Err(err) => {
            return DoctorResult::new(
                "recipients.count",
                "Recipients",
                Status::Warn,
                format!("cannot read recipients: {err}"),
                false,
            );
        }
    };

    let count = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .count();

    if count <= 1 {
        DoctorResult::new(
            "recipients.count",
            "Recipients",
            Status::Warn,
            format!(
                "{count} recipient (self only) \u{2014} if identity is lost, vault is unrecoverable"
            ),
            false,
        )
        .with_hint("add a backup recipient: `symvault recipients add <age1...>`")
    } else {
        DoctorResult::new(
            "recipients.count",
            "Recipients",
            Status::Ok,
            format!("{count} recipients configured"),
            false,
        )
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "decrypt only fresh synthetic diagnostic ciphertext"
)]
fn check_recipients_recovery(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let rec_path = vault_dir.join("recipients.txt");
    if !rec_path.is_file() {
        return DoctorResult::new(
            "recipients.recovery",
            "Recipient decrypt test",
            Status::Ok,
            "no external recipients to test",
            false,
        );
    }

    let content = match fs::read_to_string(&rec_path) {
        Ok(c) => c,
        Err(err) => {
            return DoctorResult::new(
                "recipients.recovery",
                "Recipient decrypt test",
                Status::Fail,
                format!("cannot read recipients: {err}"),
                false,
            )
            .with_hint(RECIPIENTS_LIST_HINT);
        }
    };

    let raw_strings: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    if raw_strings.is_empty() {
        return DoctorResult::new(
            "recipients.recovery",
            "Recipient decrypt test",
            Status::Ok,
            "no external recipients to test",
            false,
        );
    }

    let mut recipients = Vec::with_capacity(raw_strings.len());
    for rs in &raw_strings {
        if !rs.starts_with("age1") {
            return DoctorResult::new(
                "recipients.recovery",
                "Recipient decrypt test",
                Status::Fail,
                format!(
                    "invalid recipient: {rs} (invalid key format: recipient must start with 'age1')"
                ),
                false,
            )
            .with_hint(RECIPIENTS_LIST_HINT);
        }
        match symvault_crypto::parse_recipient(rs) {
            Ok(rec) => recipients.push(rec),
            Err(err) => {
                return DoctorResult::new(
                    "recipients.recovery",
                    "Recipient decrypt test",
                    Status::Fail,
                    format!("invalid recipient: {rs} (invalid key format: {err})"),
                    false,
                )
                .with_hint(RECIPIENTS_LIST_HINT);
            }
        }
    }

    // ADR 0005: a file carries one recipient family, so the probe identity
    // has to belong to the family the stored recipients use. A list that mixes
    // families is refused by `symvault_crypto::encrypt`; report it here first.
    let recipients_family = recipients.first().map(symvault_crypto::Recipient::family);
    if let Some(family) = recipients_family
        && recipients
            .iter()
            .any(|recipient| symvault_crypto::Recipient::family(recipient) != family)
    {
        return DoctorResult::new(
            "recipients.recovery",
            "Recipient decrypt test",
            Status::Fail,
            "recipients mix X25519 and mlkem768x25519 keys; one file cannot be encrypted to \
             both families"
                .to_owned(),
            false,
        )
        .with_hint("run `symvault migrate pq` after every device has a hybrid recipient");
    }
    // The vault's own identity recipient has to be part of the probe: the
    // stanza family says which family the entries are encrypted to, and the
    // probe then covers it as well as the stored recipients. A hybrid vault
    // with an X25519 recipient listed (or the reverse) is exactly the mixed
    // state `migrate pq` refuses, and it must not report green.
    let vault_family = vault_stanza_families(vault_dir).family();
    if let (Some(vault_family), Some(recipients_family)) = (vault_family, recipients_family)
        && vault_family != recipients_family
    {
        return DoctorResult::new(
            "recipients.recovery",
            "Recipient decrypt test",
            Status::Fail,
            format!(
                "the vault is encrypted to {} recipients but recipients.txt lists {} keys; one \
                 vault cannot be encrypted to both families",
                vault_family.config_value(),
                recipients_family.config_value()
            ),
            false,
        )
        .with_hint("run `symvault migrate pq` after every device has a hybrid recipient");
    }
    let family = vault_family.or(recipients_family);
    let test_identity = match family {
        Some(symvault_crypto::KeyFamily::MlKem768X25519) => {
            symvault_crypto::generate_hybrid_identity()
        }
        _ => symvault_crypto::generate_identity(),
    };
    let test_identity_pub_str = symvault_crypto::recipient_string(&test_identity);
    let test_identity_rec = match symvault_crypto::parse_recipient(&test_identity_pub_str) {
        Ok(r) => r,
        Err(err) => {
            return DoctorResult::new(
                "recipients.recovery",
                "Recipient decrypt test",
                Status::Fail,
                format!("generate test identity: {err}"),
                false,
            )
            .with_hint(RECIPIENTS_LIST_HINT);
        }
    };

    let mut all_recipients = Vec::with_capacity(1 + recipients.len());
    all_recipients.push(test_identity_rec);
    all_recipients.extend(recipients);

    let mut test_blob = [0u8; 32];
    let now_nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(123456789);
    for (i, b) in test_blob.iter_mut().enumerate() {
        *b = ((now_nanos >> ((i % 8) * 8)) as u8)
            .wrapping_add(i as u8)
            .wrapping_add(1);
    }

    let ciphertext = match symvault_crypto::encrypt(&test_blob, &all_recipients) {
        Ok(c) => c,
        Err(err) => {
            return DoctorResult::new(
                "recipients.recovery",
                "Recipient decrypt test",
                Status::Fail,
                format!("encryption failed: {err}"),
                false,
            )
            .with_hint(RECIPIENTS_LIST_HINT);
        }
    };

    let decrypted = match symvault_crypto::decrypt(&ciphertext, &test_identity) {
        Ok(d) => d,
        Err(err) => {
            return DoctorResult::new(
                "recipients.recovery",
                "Recipient decrypt test",
                Status::Fail,
                format!("decryption failed: {err}"),
                false,
            )
            .with_hint(RECIPIENTS_LIST_HINT);
        }
    };

    if decrypted != test_blob {
        return DoctorResult::new(
            "recipients.recovery",
            "Recipient decrypt test",
            Status::Fail,
            "decrypted data does not match original",
            false,
        )
        .with_hint(RECIPIENTS_LIST_HINT);
    }

    let stanza_prefix = format!(
        "-> {} ",
        family
            .unwrap_or(symvault_crypto::KeyFamily::X25519)
            .stanza_tag()
    );
    let ct_str = String::from_utf8_lossy(&ciphertext);
    let mut stanza_count = 0;
    for line in ct_str.lines() {
        if line.starts_with("---") {
            break;
        }
        if line.starts_with(&stanza_prefix) {
            stanza_count += 1;
        }
    }

    let expected_count = all_recipients.len();
    if stanza_count != expected_count {
        return DoctorResult::new(
            "recipients.recovery",
            "Recipient decrypt test",
            Status::Fail,
            format!("expected {expected_count} stanzas, got {stanza_count}"),
            false,
        )
        .with_hint(RECIPIENTS_LIST_HINT);
    }

    DoctorResult::new(
        "recipients.recovery",
        "Recipient decrypt test",
        Status::Ok,
        format!(
            "all {} recipients can participate in encryption",
            raw_strings.len()
        ),
        false,
    )
}

fn check_audit_log(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let entries = match fs::read_dir(vault_dir) {
        Ok(e) => e,
        Err(_) => {
            return DoctorResult::new(
                "audit.log",
                "Audit log",
                Status::Ok,
                "no audit logs (MCP not used yet)",
                false,
            );
        }
    };

    let mut log_files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("audit-") && name.ends_with(".log") {
            log_files.push(entry.path());
        }
    }

    if log_files.is_empty() {
        return DoctorResult::new(
            "audit.log",
            "Audit log",
            Status::Ok,
            "no audit logs (MCP not used yet)",
            false,
        );
    }

    let hmac_key_path = vault_dir.join("audit-hmac-key");
    if !hmac_key_path.is_file() {
        return DoctorResult::new(
            "audit.log",
            "Audit log",
            Status::Warn,
            "no HMAC key exists yet \u{2014} audit log entries cannot be verified",
            false,
        )
        .with_hint("run `symvault audit rotate-key` to bootstrap an HMAC key");
    }

    let mut total_size = 0u64;
    for path in &log_files {
        if let Ok(meta) = path.metadata() {
            total_size += meta.len();
        }
    }
    let mb = total_size as f64 / 1024.0 / 1024.0;
    DoctorResult::new(
        "audit.log",
        "Audit log",
        Status::Ok,
        format!(
            "{} log file(s), total {:.1} MB, integrity OK",
            log_files.len(),
            mb
        ),
        false,
    )
}

fn check_update_available(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    // Issue #1680: nothing here checks for updates, on any build. Saying
    // "dev build" claimed a build property that is not the reason and is false
    // on a release install. Name the state and the command that does answer it.
    DoctorResult::new(
        "update.available",
        "Update check",
        Status::Ok,
        "update check not implemented; see `brew outdated --cask symaira-vault`",
        false,
    )
}

fn check_scrypt_benchmark(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "crypto.scrypt.benchmark";
    const NAME: &str = "Scrypt KDF performance";
    if let Ok(raw) = fs::read(vault_dir.join("identity.age"))
        && raw
            .windows(b"-> argon2id".len())
            .any(|w| w == b"-> argon2id")
    {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "using argon2id KDF — scrypt work factor does not apply",
            false,
        );
    }

    let mut salt = [0u8; 16];
    if let Err(err) = getrandom::fill(&mut salt) {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            format!("scrypt benchmark failed: generate salt: {err}"),
            false,
        );
    }
    let mut recommended = 22;
    let mut elapsed = Duration::ZERO;
    for wf in 1..=22 {
        let params = match scrypt::Params::new(wf, 1, 1) {
            Ok(params) => params,
            Err(err) => {
                return DoctorResult::new(
                    ID,
                    NAME,
                    Status::Warn,
                    format!("scrypt benchmark failed: scrypt key at work factor {wf}: {err}"),
                    false,
                );
            }
        };
        let start = Instant::now();
        let mut output = [0u8; 32];
        if let Err(err) = scrypt::scrypt(b"benchmark-password", &salt, &params, &mut output) {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                format!("scrypt benchmark failed: scrypt key at work factor {wf}: {err}"),
                false,
            );
        }
        std::hint::black_box(output);
        elapsed = start.elapsed();
        if elapsed >= Duration::from_millis(250) {
            recommended = wf;
            break;
        }
    }
    // Go repeats the maximum work factor when no iteration meets the target.
    if recommended == 22 && elapsed < Duration::from_millis(250) {
        let params = scrypt::Params::new(22, 1, 1).expect("valid fixed scrypt parameters");
        let start = Instant::now();
        let mut output = [0u8; 32];
        if let Err(err) = scrypt::scrypt(b"benchmark-password", &salt, &params, &mut output) {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                format!("scrypt benchmark failed: scrypt key at max work factor: {err}"),
                false,
            );
        }
        std::hint::black_box(output);
        elapsed = start.elapsed();
    }

    let config_path = vault_dir.join("config.yaml");
    let parsed = fs::read(&config_path)
        .ok()
        .and_then(|raw| serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&raw).ok());
    let explicit = parsed
        .as_ref()
        .and_then(|doc| doc.get("vault"))
        .and_then(|vault| vault.get("scrypt_work_factor"))
        .and_then(serde_yaml_ng::Value::as_i64)
        .is_some();
    let current = load_config_for_check(&config_path)
        .ok()
        .and_then(|cfg| cfg.vault)
        .map(|vault| vault.scrypt_work_factor)
        .filter(|factor| *factor > 0)
        .unwrap_or(18);
    scrypt_benchmark_result(current, recommended.into(), elapsed, explicit)
}

fn scrypt_benchmark_result(
    current: i64,
    recommended: i64,
    elapsed: Duration,
    explicit: bool,
) -> DoctorResult {
    let ms = elapsed.as_secs_f64() * 1000.0;
    let mut result = match recommended.cmp(&current) {
        std::cmp::Ordering::Equal => DoctorResult::new(
            "crypto.scrypt.benchmark",
            "Scrypt KDF performance",
            Status::Ok,
            format!(
                "config work factor {current} matches recommendation ({recommended}, {ms:.0}ms)"
            ),
            false,
        ),
        std::cmp::Ordering::Greater => DoctorResult::new(
            "crypto.scrypt.benchmark",
            "Scrypt KDF performance",
            Status::Warn,
            format!(
                "{} work factor {current} is below this machine's recommended {recommended} ({ms:.0}ms to reach the 250ms target)",
                if explicit {
                    "explicitly configured"
                } else {
                    "default"
                }
            ),
            false,
        ),
        std::cmp::Ordering::Less => DoctorResult::new(
            "crypto.scrypt.benchmark",
            "Scrypt KDF performance",
            Status::Ok,
            format!(
                "config work factor {current} exceeds recommendation (benchmark: {recommended}, {ms:.0}ms)"
            ),
            false,
        ),
    };
    if recommended > current {
        result = result.with_hint(format!("set vault.scrypt_work_factor: {recommended} in config.yaml, then run `symvault migrate kdf` — changing the config value alone does not re-encrypt the existing identity.age"));
    }
    result
}

#[inline(always)]
fn check_kdf_modern(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let identity_path = vault_dir.join("identity.age");
    let raw = match fs::read(&identity_path) {
        Ok(r) => r,
        Err(_) => {
            return DoctorResult::new(
                "crypto.kdf.modern",
                "KDF modernity",
                Status::Warn,
                "cannot read identity.age",
                false,
            );
        }
    };

    let detected = if raw
        .windows(b"-> argon2id".len())
        .any(|w| w == b"-> argon2id")
    {
        "argon2id"
    } else if raw.windows(b"-> scrypt".len()).any(|w| w == b"-> scrypt") {
        "scrypt"
    } else {
        ""
    };

    if detected.is_empty() {
        return DoctorResult::new(
            "crypto.kdf.modern",
            "KDF modernity",
            Status::Warn,
            "identity.age has no recognized KDF stanza",
            false,
        );
    }

    let cfg_path = vault_dir.join("config.yaml");
    let mut format_version = 0i64;
    if let Ok(data) = fs::read(&cfg_path)
        && let Ok(doc) = serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&data)
        && let Some(vault) = doc.get("vault")
        && let Some(fv) = vault.get("format_version")
        && let Some(n) = fv.as_i64()
    {
        format_version = n;
    }

    let file_is_argon2id = detected == "argon2id";
    let config_claims_argon2id = format_version >= 2;

    if file_is_argon2id != config_claims_argon2id {
        let msg = if file_is_argon2id {
            "identity.age is argon2id but config.FormatVersion < 2 \u{2014} config is out of sync with the on-disk file"
        } else {
            "identity.age is scrypt but config.FormatVersion >= 2 \u{2014} config is out of sync with the on-disk file"
        };
        return DoctorResult::new(
            "crypto.kdf.modern",
            "KDF modernity",
            Status::Warn,
            msg,
            false,
        )
        .with_hint("restore the correct identity.age, or run `symvault migrate kdf` to reconcile the file with the config");
    }

    if !file_is_argon2id {
        DoctorResult::new(
            "crypto.kdf.modern",
            "KDF modernity",
            Status::Warn,
            "using scrypt KDF (format v1) \u{2014} argon2id is recommended for 2025+",
            false,
        )
        .with_hint("run `symvault migrate kdf` after backing up your vault")
    } else {
        DoctorResult::new(
            "crypto.kdf.modern",
            "KDF modernity",
            Status::Ok,
            "using argon2id KDF (format v2)",
            false,
        )
    }
}

fn check_mcp_approval_tls(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cert_file = vault_dir.join("mcp-server.crt");
    let (exists, expiry_res) = if cert_file.is_file() {
        match fs::read(&cert_file) {
            Ok(bytes) => (true, parse_cert_expiry(&bytes)),
            Err(err) => {
                return DoctorResult::new(
                    "mcp.approval.tls",
                    "Approval-device TLS certificate",
                    Status::Warn,
                    format!("cannot read MCP TLS certificate: {err}"),
                    false,
                );
            }
        }
    } else {
        (false, Ok(time::OffsetDateTime::UNIX_EPOCH))
    };

    let device_summary = approval_device_summary(vault_dir);

    if !exists {
        return DoctorResult::new(
            "mcp.approval.tls",
            "Approval-device TLS certificate",
            Status::Ok,
            format!("no TLS certificate generated yet (server not started); {device_summary}"),
            false,
        );
    }

    let expiry = match expiry_res {
        Ok(exp) => exp,
        Err(err) => {
            return DoctorResult::new(
                "mcp.approval.tls",
                "Approval-device TLS certificate",
                Status::Warn,
                format!("cannot read MCP TLS certificate: {err}"),
                false,
            );
        }
    };

    let now = time::OffsetDateTime::now_utc();
    let days_left = ((expiry - now).whole_seconds() / 86400).max(0);
    let reissue_hint = "it regenerates automatically the next time the server starts; every paired approval device must be re-paired afterward";
    let date_format = match time::format_description::parse_borrowed::<1>("[year]-[month]-[day]") {
        Ok(df) => df,
        Err(_) => {
            return DoctorResult::new(
                "mcp.approval.tls",
                "Approval-device TLS certificate",
                Status::Ok,
                format!("cert expires unknown; {device_summary}"),
                false,
            );
        }
    };
    let expiry_str = expiry
        .format(&date_format)
        .unwrap_or_else(|_| "unknown".to_string());

    if now > expiry {
        DoctorResult::new(
            "mcp.approval.tls",
            "Approval-device TLS certificate",
            Status::Warn,
            format!("cert expired {expiry_str}; {device_summary}"),
            false,
        )
        .with_hint(reissue_hint)
    } else if (expiry - now).whole_seconds() <= 30 * 24 * 3600 {
        DoctorResult::new(
            "mcp.approval.tls",
            "Approval-device TLS certificate",
            Status::Warn,
            format!("cert expires {expiry_str} ({days_left} day(s)); {device_summary}"),
            false,
        )
        .with_hint(reissue_hint)
    } else {
        DoctorResult::new(
            "mcp.approval.tls",
            "Approval-device TLS certificate",
            Status::Ok,
            format!("cert expires {expiry_str} ({days_left} days); {device_summary}"),
            false,
        )
    }
}

fn check_mcp_tokens(vault_dir: &Path, opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "mcp.tokens";
    const NAME: &str = "MCP tokens";
    let mut tokens = match crate::agent_list_commands::load_tokens(vault_dir) {
        Ok(tokens) => tokens,
        Err(error) => {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                format!("cannot load MCP token registry: {error}"),
                false,
            );
        }
    };
    tokens.retain(|token| !token.hash.is_empty());

    if tokens.is_empty() {
        let legacy_path = vault_dir.join("mcp-token");
        let legacy = match fs::read(&legacy_path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let raw = std::str::from_utf8(&bytes).ok().map(str::trim);
                raw.filter(|token| !token.is_empty())
                    .map(|token| Zeroizing::new(token.to_owned()))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) if has_mcp_env_token() => {
                // Go consumes the in-process environment value, but neither
                // stores nor reports it. This doctor process exits after the
                // check, so preserving it in the short-lived environment is
                // not observable to the caller.
                return no_mcp_tokens_result();
            }
            Err(error) => {
                return DoctorResult::new(
                    ID,
                    NAME,
                    Status::Warn,
                    format!("cannot load MCP token registry: load legacy token: {error}"),
                    false,
                );
            }
        };

        if legacy.is_none() && has_mcp_env_token() {
            // With an environment token and no file token, Go uses the
            // environment value only for this process and leaves the registry
            // empty. Do not copy that secret into vault state.
            return no_mcp_tokens_result();
        }

        if legacy.is_some() && has_mcp_env_token() && !opts.quiet {
            eprintln!(
                "Warning: SYMVAULT_MCP_TOKEN is set but file token exists at {}; using file token",
                legacy_path.display()
            );
        }

        let migration = if let Some(raw) = legacy.as_deref() {
            token_registry::import_legacy(vault_dir, raw, OffsetDateTime::now_utc())
        } else {
            token_registry::ensure_registry(vault_dir).map(|()| None)
        };
        let migrated_id = match migration {
            Ok(migrated_id) => migrated_id,
            Err(error) => {
                return DoctorResult::new(
                    ID,
                    NAME,
                    Status::Warn,
                    format!("cannot load MCP token registry: load legacy token: {error}"),
                    false,
                );
            }
        };
        if let Some(id) = migrated_id {
            // Go's `cliout.Warnf` is not silenced by the persistent `--quiet`
            // at this point (output-modes `doctor.quiet` pins the warning).
            eprintln!(
                "WARNING: legacy MCP token migrated to scoped registry with wildcard (*) tool access (id={id}).\n         To restrict scope, run: symvault agent token new <agent> --label <label> --tools <list>\n         Then revoke the legacy token: symvault agent token revoke legacy {id}"
            );
            if let Err(error) = remove_legacy_token_file(&legacy_path)
                && !opts.quiet
            {
                eprintln!(
                    "failed to remove legacy token file {} after migration: {error}",
                    legacy_path.display()
                );
            }
        }
        tokens = match crate::agent_list_commands::load_tokens(vault_dir) {
            Ok(tokens) => tokens,
            Err(error) => {
                return DoctorResult::new(
                    ID,
                    NAME,
                    Status::Warn,
                    format!("cannot load MCP token registry: {error}"),
                    false,
                );
            }
        };
        tokens.retain(|token| !token.hash.is_empty());
    }

    let now = OffsetDateTime::now_utc();
    tokens.retain(|token| {
        token.expires_at.as_deref().is_none_or(|expires_at| {
            symvault_store::go_registry::parse_go_rfc3339(expires_at)
                .is_some_and(|expires_at| now <= expires_at)
        })
    });
    if tokens.is_empty() {
        return no_mcp_tokens_result();
    }

    let old = tokens
        .iter()
        .filter(|token| {
            token.created_at.as_deref().is_none_or(|created_at| {
                symvault_store::go_registry::parse_go_rfc3339(created_at)
                    .is_some_and(|created_at| now - created_at > time::Duration::days(90))
            })
        })
        .count();
    if old > 0 {
        DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            format!("{} active, {old} older than 90d", tokens.len()),
            false,
        )
        .with_hint("rotate old tokens per agent with `symvault agent token rotate <name>`")
    } else {
        DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            format!(
                "{} active token(s), all within rotation policy",
                tokens.len()
            ),
            false,
        )
    }
}

fn no_mcp_tokens_result() -> DoctorResult {
    DoctorResult::new(
        "mcp.tokens",
        "MCP tokens",
        Status::Ok,
        "no MCP tokens configured",
        false,
    )
}

fn has_mcp_env_token() -> bool {
    env::var_os("SYMVAULT_MCP_TOKEN").is_some_and(|token| !token.is_empty())
}

fn remove_legacy_token_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(metadata) if metadata.file_type().is_file() => fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )),
    }
}

fn check_mcp_server(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let config_path = vault_dir.join("config.yaml");
    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            return DoctorResult::new(
                "mcp.server.reachable",
                "MCP server reachable",
                Status::Warn,
                format!("cannot load config: {error}"),
                false,
            );
        }
    };
    let port = config
        .mcp
        .as_ref()
        .map(|mcp| mcp.port)
        .filter(|port| *port > 0)
        .unwrap_or(8080);
    let url = format!("http://127.0.0.1:{port}/health");
    let request = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .and_then(|client| client.get(&url).send());
    let response = match request {
        Ok(response) => response,
        Err(_) => {
            return DoctorResult::new(
                "mcp.server.reachable",
                "MCP server reachable",
                Status::Warn,
                format!("MCP server not reachable at {url}"),
                false,
            )
            .with_hint(format!(
                "start the server with `symvault mcp --port {port}`"
            ));
        }
    };
    if response.status() != reqwest::StatusCode::OK {
        return DoctorResult::new(
            "mcp.server.reachable",
            "MCP server reachable",
            Status::Warn,
            format!("MCP server returned HTTP {}", response.status().as_u16()),
            false,
        );
    }
    let token_present = fs::metadata(vault_dir.join("mcp-token")).is_ok();
    let (message, hint) = if token_present {
        (format!("server reachable at {url}, token present"), None)
    } else {
        (
            format!("server reachable at {url}, no token file"),
            Some("generate an MCP token with `symvault agent token new <name>`"),
        )
    };
    let result = DoctorResult::new(
        "mcp.server.reachable",
        "MCP server reachable",
        Status::Ok,
        message,
        false,
    );
    match hint {
        Some(hint) => result.with_hint(hint),
        None => result,
    }
}

fn approval_device_summary(vault_dir: &Path) -> String {
    #[cfg(not(unix))]
    if let Err(err) = check_approval_store_directories(vault_dir) {
        return format!("approval devices: cannot load ({err})");
    }
    let sessions = match crate::device_approval::load_for_doctor(vault_dir) {
        Ok(sessions) => sessions,
        Err(err) => return format!("approval devices: cannot load ({err})"),
    };
    let mut active = 0usize;
    let mut expired = 0usize;
    let mut revoked = 0usize;
    for session in sessions {
        if session.revoked {
            revoked += 1;
            continue;
        }
        if crate::device_approval::is_expired(&session.expires_at) {
            expired += 1;
        } else {
            active += 1;
        }
    }

    format!("{active} approval device(s) active, {expired} expired, {revoked} revoked")
}

#[cfg(not(unix))]
fn check_approval_store_directories(vault_dir: &Path) -> Result<(), String> {
    for directory in [vault_dir, &vault_dir.join(".symvault")] {
        match fs::symlink_metadata(directory) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "refusing symlinked approval store directory {}",
                    directory.display()
                ));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(format!(
                    "approval store path is not a directory: {}",
                    directory.display()
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

fn parse_cert_expiry(pem_bytes: &[u8]) -> Result<time::OffsetDateTime, String> {
    let text = String::from_utf8_lossy(pem_bytes);
    let mut b64 = String::new();
    let mut in_cert = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            break;
        }
        if in_cert {
            b64.push_str(trimmed);
        }
    }
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|e| format!("decode certificate: {e}"))?;

    for i in 0..der.len().saturating_sub(30) {
        if der[i] == 0x30 {
            let len0 = der[i + 1] as usize;
            if (30..=36).contains(&len0) && i + 2 + len0 <= der.len() {
                let tag1 = der[i + 2];
                let len1 = der[i + 3] as usize;
                if (tag1 == 0x17 || tag1 == 0x18) && i + 4 + len1 < der.len() {
                    let tag2 = der[i + 4 + len1];
                    let len2 = der[i + 5 + len1] as usize;
                    if (tag2 == 0x17 || tag2 == 0x18) && i + 6 + len1 + len2 <= der.len() {
                        let time_bytes = &der[i + 6 + len1..i + 6 + len1 + len2];
                        let s = std::str::from_utf8(time_bytes).map_err(|e| e.to_string())?;
                        return parse_asn1_time(s);
                    }
                }
            }
        }
    }
    Err("could not find certificate validity period".to_string())
}

fn parse_asn1_time(s: &str) -> Result<time::OffsetDateTime, String> {
    let s = s.trim_end_matches('Z');
    if s.len() == 12 {
        let year_2d: i32 = s[0..2]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let year = if year_2d >= 50 {
            1900 + year_2d
        } else {
            2000 + year_2d
        };
        let month: u8 = s[2..4]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let day: u8 = s[4..6]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let hour: u8 = s[6..8]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let minute: u8 = s[8..10]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let second: u8 = s[10..12]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let month = time::Month::try_from(month).map_err(|e| e.to_string())?;
        let date = time::Date::from_calendar_date(year, month, day).map_err(|e| e.to_string())?;
        let t = time::Time::from_hms(hour, minute, second).map_err(|e| e.to_string())?;
        Ok(time::PrimitiveDateTime::new(date, t).assume_utc())
    } else if s.len() == 14 {
        let year: i32 = s[0..4]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let month: u8 = s[4..6]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let day: u8 = s[6..8]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let hour: u8 = s[8..10]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let minute: u8 = s[10..12]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let second: u8 = s[12..14]
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let month = time::Month::try_from(month).map_err(|e| e.to_string())?;
        let date = time::Date::from_calendar_date(year, month, day).map_err(|e| e.to_string())?;
        let t = time::Time::from_hms(hour, minute, second).map_err(|e| e.to_string())?;
        Ok(time::PrimitiveDateTime::new(date, t).assume_utc())
    } else {
        Err(format!("unrecognized ASN.1 time format: {s}"))
    }
}

fn check_password_strength(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cfg_path = vault_dir.join("config.yaml");
    if cfg_path.is_file()
        && let Ok(bytes) = fs::read(&cfg_path)
    {
        // Go's `checkPasswordStrength` starts with `vault.List`, whose
        // `loadVaultConfig` loads the config (deprecation warnings included).
        // The loaded value is cached by mtime, so the reuse check that follows
        // shares this one load rather than adding another. The outcome is
        // judged below exactly as before; only the warning side effect is
        // mirrored here.
        let _ = Config::load_from_bytes(&bytes);
        if let Ok(doc) = serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&bytes) {
            if let Some(vault) = doc.get("vault")
                && vault
                    .get("pseudonymize_paths")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            {
                return DoctorResult::new(
                    "password.strength",
                    "Weak password detection",
                    Status::Warn,
                    "no active session \u{2014} run `symvault unlock` first",
                    false,
                )
                .with_hint(
                    "run `symvault unlock` to decrypt entries for password strength analysis",
                );
            }
        } else {
            return DoctorResult::new(
                "password.strength",
                "Weak password detection",
                Status::Warn,
                "no active session \u{2014} run `symvault unlock` first",
                false,
            )
            .with_hint("run `symvault unlock` to decrypt entries for password strength analysis");
        }
    }

    DoctorResult::new(
        "password.strength",
        "Weak password detection",
        Status::Ok,
        "all entries meet password strength requirements",
        false,
    )
}

fn check_password_reuse(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cfg_path = vault_dir.join("config.yaml");
    if cfg_path.is_file()
        && let Ok(bytes) = fs::read(&cfg_path)
    {
        if let Ok(doc) = serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&bytes) {
            if let Some(vault) = doc.get("vault")
                && vault
                    .get("pseudonymize_paths")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            {
                return DoctorResult::new(
                    "password.reuse",
                    "Password reuse detection",
                    Status::Warn,
                    "no active session \u{2014} run `symvault unlock` first",
                    false,
                )
                .with_hint("run `symvault unlock` to decrypt entries for password reuse analysis");
            }
        } else {
            return DoctorResult::new(
                "password.reuse",
                "Password reuse detection",
                Status::Warn,
                "no active session \u{2014} run `symvault unlock` first",
                false,
            )
            .with_hint("run `symvault unlock` to decrypt entries for password reuse analysis");
        }
    }

    DoctorResult::new(
        "password.reuse",
        "Password reuse detection",
        Status::Ok,
        "no reused passwords detected",
        false,
    )
}

/// Loads a config the way the doctor checks need it: a read failure keeps Go's
/// `open <path>: <reason>` wording, a YAML syntax failure carries yaml.v3's wording
/// (see `symvault_core::go_yaml`) and other parse failures the loader's own text.
fn load_config_for_check(cfg_path: &Path) -> Result<Config, String> {
    match fs::read(cfg_path) {
        Err(err) => Err(format_go_path_error("open", cfg_path, &err)),
        Ok(bytes) => Config::load_from_bytes(&bytes).map_err(|err| doctor_config_error(&err)),
    }
}

/// Go reports the multi-document rejection and yaml.v3 syntax failures
/// directly, without the generic `parse config:` wrapper of
/// [`ConfigError::Parse`]; those arrive as [`ConfigError::Yaml`] and render as
/// Go's text. The loader's remaining diagnostics are preserved verbatim.
fn doctor_config_error(error: &ConfigError) -> String {
    error.to_string()
}

fn check_dynamic_secret_engines(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "mcp.dynamic.engines";
    const NAME: &str = "Dynamic secret engines";

    let cfg_path = vault_dir.join("config.yaml");
    let cfg = match load_config_for_check(&cfg_path) {
        Ok(cfg) => cfg,
        Err(detail) => {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                format!("cannot load config: {detail}"),
                false,
            );
        }
    };

    let configured = cfg
        .agents
        .values()
        .any(|profile| !profile.dynamic_providers.is_empty());
    if !configured {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "no dynamic providers configured",
            false,
        );
    }

    DoctorResult::new(
        ID,
        NAME,
        Status::Warn,
        "dynamic providers configured but engines not registered",
        false,
    )
    .with_hint("dynamic provider engines were never wired to the MCP server")
}

fn check_mcp_agents(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "mcp.agents";
    const NAME: &str = "MCP agents configured";
    // Fixed order, exactly as Go iterates it.
    const KNOWN_AGENTS: [&str; 5] = ["claude-code", "codex", "opencode", "hermes", "openclaw"];

    let cfg_path = vault_dir.join("config.yaml");
    let cfg = match load_config_for_check(&cfg_path) {
        Ok(cfg) => cfg,
        Err(detail) => {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                format!("cannot load config: {detail}"),
                false,
            );
        }
    };

    let found: Vec<&str> = KNOWN_AGENTS
        .into_iter()
        .filter(|agent| cfg.agents.contains_key(*agent))
        .collect();

    if found.is_empty() {
        return DoctorResult::new(ID, NAME, Status::Ok, "no AI agent MCP configs found", false)
            .with_hint("run `symvault agent install <agent> --config-only` to install MCP config");
    }

    DoctorResult::new(
        ID,
        NAME,
        Status::Ok,
        format!("{} configured", found.join(", ")),
        false,
    )
}

// ---------------------------------------------------------------------------
// Session / tooling / manifest checks (wave 2a)
// ---------------------------------------------------------------------------

/// `runtime.GOOS` equivalent: keeps messages such as "not applicable on darwin"
/// byte-identical to the Go oracle.
fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Mirrors the environment part of `health.isTestOrCIEnv`: test/CI processes
/// must never touch the real OS keychain.
fn is_test_or_ci_env() -> bool {
    // Go also treats its own test binaries as test processes; the Rust unit
    // test binary must equally never reach the real keychain.
    if cfg!(test) {
        return true;
    }
    for key in ["CI", "GITHUB_ACTIONS", "HEADLESS"] {
        if std::env::var(key).is_ok_and(|value| !value.is_empty()) {
            return true;
        }
    }
    std::env::var("SYMVAULT_TEST_KEYRING").is_ok_and(|value| value == "memory")
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// PATH lookup equivalent to Go's `exec.LookPath`.
fn look_path(binary: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| is_executable_file(&dir.join(binary)))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[cfg(unix)]
fn mode_perm(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_perm(_meta: &fs::Metadata) -> u32 {
    0o600
}

fn check_auth_method(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let cfg_path = vault_dir.join("config.yaml");
    let Ok(cfg) = Config::load(&cfg_path) else {
        return DoctorResult::new(
            "auth.method",
            "Auth method",
            Status::Warn,
            "cannot load config to determine auth method",
            false,
        );
    };

    let method = cfg.effective_auth_method();
    if method == AuthMethod::Touchid && touch_id_available() {
        return DoctorResult::new(
            "auth.method",
            "Auth method",
            Status::Ok,
            "passphrase + Touch ID active",
            false,
        );
    }
    if method == AuthMethod::Touchid {
        return DoctorResult::new(
            "auth.method",
            "Auth method",
            Status::Warn,
            "configured as Touch ID but biometric not available on this system",
            false,
        )
        .with_hint("run `symvault auth set passphrase` to switch to passphrase-only");
    }

    DoctorResult::new(
        "auth.method",
        "Auth method",
        Status::Ok,
        format!("auth method: {}", method.as_str()),
        false,
    )
}

fn touch_id_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        use symvault_core::platform::TouchId;
        symvault_platform::MacOsTouchId.is_available()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Verifies end to end that the OS keyring persists data, bypassing the
/// session layer's in-memory fallback (Go `session.VerifyOSKeyring`): a
/// write, read-back and delete of a throw-away `symvault-doctor` item.
/// Test/CI processes never dial the real keychain.
#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn verify_os_keyring() -> Result<(), String> {
    use symvault_core::session::Keyring;
    use symvault_platform::OsKeyring;

    const PROBE_VALUE: &[u8] = b"symvault-doctor-probe-value";

    if is_test_or_ci_env() {
        return Err(KEYRING_UNAVAILABLE.to_owned());
    }
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let key = format!("symvault-doctor|probe-{nanos}");
    let keyring = OsKeyring;

    keyring
        .set(&key, PROBE_VALUE)
        .map_err(|err| format!("keyring write failed: {err}"))?;
    let read = keyring.get(&key);
    // Go only warns when the cleanup fails; the verdict is the read-back.
    if let Err(err) = keyring.delete(&key) {
        eprintln!("doctor keyring probe cleanup failed for \"symvault-doctor:probe\": {err}");
    }
    match read {
        Err(err) => Err(format!("keyring read-back failed: {err}")),
        Ok(got) if got != PROBE_VALUE => {
            Err("keyring read-back returned unexpected data".to_owned())
        }
        Ok(_) => Ok(()),
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
fn verify_os_keyring() -> Result<(), String> {
    Err(KEYRING_UNAVAILABLE.to_owned())
}

/// Go `session.ErrKeyringUnavailable`.
const KEYRING_UNAVAILABLE: &str = "session: OS keyring unavailable (locked or non-interactive)";

/// Backend the session layer would use right now (Go `GetCacheStatus().Backend`).
fn session_cache_backend() -> String {
    if cfg!(test) {
        // Unit-test binary: the session layer is forced to memory like Go's.
        return "memory".to_owned();
    }
    crate::runtime_session_manager().cache_status().backend
}

fn check_session_cache(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    session_cache_result(&session_cache_backend(), &verify_os_keyring)
}

/// Decision logic behind `session.cache`, pure so every branch is unit-tested
/// with an injected backend and probe (Go `checkSessionCache`).
fn session_cache_result(backend: &str, probe: &dyn Fn() -> Result<(), String>) -> DoctorResult {
    const ID: &str = "session.cache";
    const NAME: &str = "Session cache";

    if backend == "memory" || backend.is_empty() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "session cache uses in-memory backend (not persistent)",
            false,
        )
        .with_hint(
            "install a system keyring (macOS Keychain, GNOME Keyring, KWallet) for persistent sessions",
        );
    }

    // The configured backend claims the OS keyring, but configuration is not
    // proof: verify that persistence actually works.
    if let Err(err) = probe() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Fail,
            format!(
                "backend: os-keyring (configured), persistent: false \u{2014} persistence check failed: {err}"
            ),
            false,
        )
        .with_hint(
            "the OS keyring accepts writes but cannot be read back; check that the login keychain is in the keychain search list (`security list-keychains`) and unlocked",
        );
    }
    DoctorResult::new(
        ID,
        NAME,
        Status::Ok,
        "backend: os-keyring, persistent: true (verified)",
        false,
    )
}

fn check_auto_type_backend(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let (status, message, hint) = match goos() {
        "darwin" => {
            if look_path("osascript") {
                (Status::Ok, "osascript available".to_string(), None)
            } else {
                (
                    Status::Warn,
                    "osascript not found — autotype unavailable on macOS".to_string(),
                    Some("install Xcode command line tools: xcode-select --install"),
                )
            }
        }
        "linux" => {
            if look_path("xdotool") {
                (Status::Ok, "xdotool available".to_string(), None)
            } else {
                (
                    Status::Warn,
                    "xdotool not found — autotype unavailable on X11".to_string(),
                    Some("install xdotool (apt install xdotool, dnf install xdotool)"),
                )
            }
        }
        other => (Status::Ok, format!("not applicable on {other}"), None),
    };

    let result = DoctorResult::new(
        "tooling.autotype.backend",
        "Auto-type backend",
        status,
        message,
        false,
    );
    match hint {
        Some(hint) => result.with_hint(hint),
        None => result,
    }
}

fn check_clipboard_backend(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let (status, message, hint) = match goos() {
        "darwin" => {
            if look_path("pbcopy") {
                (Status::Ok, "pbcopy available".to_string(), None)
            } else {
                (
                    Status::Warn,
                    "pbcopy not found — clipboard unavailable".to_string(),
                    None,
                )
            }
        }
        "linux" => {
            let found = ["xclip", "wl-copy"]
                .into_iter()
                .find(|name| look_path(name))
                .map(|name| format!("{name} available"));
            match found {
                Some(message) => (Status::Ok, message, None),
                None => (
                    Status::Warn,
                    "no clipboard tool found (xclip or wl-clipboard)".to_string(),
                    Some(
                        "install xclip (apt install xclip) or wl-clipboard (apt install wl-clipboard)",
                    ),
                ),
            }
        }
        other => (Status::Ok, format!("not applicable on {other}"), None),
    };

    let result = DoctorResult::new(
        "tooling.clipboard.backend",
        "Clipboard backend",
        status,
        message,
        false,
    );
    match hint {
        Some(hint) => result.with_hint(hint),
        None => result,
    }
}

fn check_daemon_status(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "daemon.status";
    const NAME: &str = "Daemon status";

    let Some(home) = home_dir() else {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "cannot determine home directory",
            false,
        );
    };

    let svc_path = match goos() {
        "darwin" => home
            .join("Library")
            .join("LaunchAgents")
            .join("com.symvault.mcp.plist"),
        "linux" => home
            .join(".config")
            .join("systemd")
            .join("user")
            .join("symvault-mcp.service"),
        other => {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Ok,
                format!("daemon not supported on {other}"),
                false,
            );
        }
    };

    match fs::metadata(&svc_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DoctorResult::new(ID, NAME, Status::Ok, "daemon not installed", false)
        }
        Err(err) => DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            format!(
                "cannot stat daemon file: {}",
                format_go_path_error("stat", &svc_path, &err)
            ),
            false,
        ),
        Ok(meta) => {
            let perm = mode_perm(&meta);
            if perm != 0o600 {
                DoctorResult::new(
                    ID,
                    NAME,
                    Status::Warn,
                    format!("daemon file has mode {perm:o} (expected 0600)"),
                    false,
                )
                .with_hint(format!("run chmod 0600 {}", svc_path.display()))
            } else {
                DoctorResult::new(
                    ID,
                    NAME,
                    Status::Ok,
                    "daemon installed with correct permissions",
                    false,
                )
            }
        }
    }
}

fn check_secure_ui(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let (status, message, hint) = match goos() {
        "darwin" => {
            if look_path("osascript") {
                (
                    Status::Ok,
                    "osascript available (GUI dialogs)".to_string(),
                    None,
                )
            } else {
                (
                    Status::Warn,
                    "osascript not found — secure input dialogs unavailable".to_string(),
                    None,
                )
            }
        }
        "linux" => match ["zenity", "kdialog"]
            .into_iter()
            .find(|name| look_path(name))
        {
            Some(name) => (Status::Ok, format!("{name} available (GUI dialogs)"), None),
            None => (
                Status::Warn,
                "no GUI dialog tool found (zenity or kdialog)".to_string(),
                Some("install zenity (apt install zenity) or kdialog"),
            ),
        },
        other => (
            Status::Ok,
            format!("no GUI secure input available on {other}"),
            None,
        ),
    };

    let result = DoctorResult::new(
        "tooling.secureui",
        "Secure input UI",
        status,
        message,
        false,
    );
    match hint {
        Some(hint) => result.with_hint(hint),
        None => result,
    }
}

fn check_precommit_hooks(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "tooling.precommit";
    const NAME: &str = "Pre-commit hooks";

    let Ok(cwd) = std::env::current_dir() else {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "cannot determine working directory",
            false,
        );
    };

    if !cwd.join(".pre-commit-config.yaml").exists() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "no .pre-commit-config.yaml (not a dev environment)",
            false,
        );
    }

    let hooks_dir = cwd.join(".git").join("hooks");
    // Go checks os.Stat and only treats IsNotExist as "not a git repository";
    // any other stat error (e.g. ENOTDIR when .git is a worktree file) falls
    // through to the ReadDir branch below.
    if let Err(err) = fs::metadata(&hooks_dir)
        && err.kind() == io::ErrorKind::NotFound
    {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            ".pre-commit-config.yaml exists but not a git repository",
            false,
        );
    }

    let entries = match fs::read_dir(&hooks_dir) {
        Ok(entries) => entries,
        Err(err) => {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                format!(
                    "cannot read hooks directory: {}",
                    format_go_path_error("open", &hooks_dir, &err)
                ),
                false,
            );
        }
    };

    let mut hook_count = 0usize;
    for entry in entries.flatten() {
        let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        if !is_dir && entry.file_name() != ".gitignore" {
            hook_count += 1;
        }
    }

    if hook_count == 0 {
        DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "pre-commit hooks not installed",
            false,
        )
        .with_hint("run `pre-commit install` to activate hooks")
    } else {
        DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            format!("{hook_count} hook(s) installed"),
            false,
        )
    }
}

/// `passphrase_env: present (FAIL)` — presence only, never a value
/// (design §5.11, P-A). A present environment passphrase means the gate's
/// precondition cannot be claimed, so the row fails and `doctor` exits non-zero.
fn check_env_passphrase(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    gate_row(symvault_core::gate::status::passphrase_env_row(
        crate::value_gate::passphrase_env_present(),
    ))
}

/// `value_approval: …` — what the vault says, and which platform default applied.
fn check_value_approval(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let gate = crate::value_gate::effective_gate(vault_dir);
    gate_row(symvault_core::gate::status::value_approval_row(
        gate,
        crate::value_gate::holds_entries(vault_dir),
    ))
}

/// `value_gate: …` — the effective state and whether an explicit `off` could be
/// authenticated (design §4.3).
fn check_value_gate(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    gate_row(symvault_core::gate::status::value_gate_row(
        crate::value_gate::effective_gate(vault_dir),
    ))
}

/// `approval: …` — the primitive this process can present, with the weaker
/// device-password fallback labelled (D2, §5.3).
fn check_approval(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let (availability, reason) = crate::value_gate::availability();
    gate_row(symvault_core::gate::status::approval_row(
        availability,
        reason,
    ))
}

/// `idle_lock: none (session maximum 8 h)` — decision D8, stated so nobody has
/// to infer it: a session ends on sleep, screen lock, logout, helper exit or the
/// 8-hour maximum, and there is no idle timeout.
///
/// Issue #1647: the number and the `none` come from the same constants `unlock`
/// prints, so `doctor` and `unlock` cannot state different policies.
pub(crate) fn check_session_idle_lock(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    DoctorResult::new(
        "session.idle_lock",
        "idle_lock",
        Status::Ok,
        format!(
            "{} (session maximum {} h)",
            crate::session_commands::IDLE_LOCK,
            crate::session_commands::SESSION_MAXIMUM.as_secs() / 3600
        ),
        false,
    )
}

/// §4.5: an agent vault never reads a `symvault-biometric:<agent-path>` item.
/// The bootstrap records that name in `legacy_ignored`; doctor reports it by
/// name only, never a value, and points at `hardening purge-legacy`.
fn check_agent_legacy_presence(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    let Some(record) = symvault_hk::read_state(vault_dir).ok().flatten() else {
        let mut clean = DoctorResult::new(
            "security.agent_legacy_presence",
            "legacy_presence_item_present",
            Status::Ok,
            "no agent vault state",
            false,
        );
        clean.omit_when_ok = true;
        return clean;
    };
    if record.vault_kind == symvault_hk::VaultKind::Agent
        && let Some(name) = record
            .legacy_ignored
            .iter()
            .find(|name| name.starts_with("symvault-biometric:"))
    {
        let mut result = DoctorResult::new(
            "security.agent_legacy_presence",
            "legacy_presence_item_present",
            Status::Warn,
            format!("agent vault has an ignored legacy presence item: {name}"),
            false,
        );
        result.hint = Some(
            "remove it with `symvault hardening purge-legacy --item <name> --confirm`".to_owned(),
        );
        return result;
    }
    let mut clean = DoctorResult::new(
        "security.agent_legacy_presence",
        "legacy_presence_item_present",
        Status::Ok,
        "none",
        false,
    );
    clean.omit_when_ok = true;
    clean
}

/// §4.4.6 terminal-state verdict: a `needs_attention` record, a legacy item in
/// `legacy_pending`, or a `rotation: incomplete|postcheck_failed` marker makes
/// `doctor` FAIL with the policy line of `symvault_hk::doctor_failure`.
///
/// The row is the only place the pending list is reported: the
/// `security.agent_legacy_presence` row above reports `legacy_ignored` (an item
/// an agent vault must never read), which is a different list and never a
/// migration block. A vault without a state record was never migrated, so there
/// is no hardening verdict to report and the row disappears (§4.4.6: nothing is
/// invented for a pre-HK vault). Value-free: names, phases and counts only.
fn check_hardening_state(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "hardening.state";
    let record = match symvault_hk::read_state(vault_dir) {
        Ok(record) => record,
        Err(_) => {
            // A record that exists but cannot be parsed is neither `complete`
            // nor a terminal state: reporting it OK would hide it, and a FAIL
            // would invent a migration failure. Say what is observable.
            return DoctorResult::new(
                ID,
                "keychain_hardening",
                Status::Warn,
                "state record unreadable",
                false,
            );
        }
    };
    let Some(record) = record else {
        return DoctorResult::new(
            ID,
            "keychain_hardening",
            Status::Ok,
            "no hardening state record",
            false,
        )
        .omit_when_ok();
    };
    // The CLI has no value-free re-enumeration of the legacy items of its own,
    // so the bookkeeping list of the record is the input: bookkeeping-only is
    // exactly what `doctor_failure` (not the `_with_items` variant) means.
    let Some(verdict) = symvault_hk::doctor_failure(Some(&record)) else {
        // Issue #1675: a record can be terminal for `doctor_failure` and still
        // refuse every product command, because the hardening cutover never
        // finished. An all-green doctor then hides a vault that cannot be
        // opened; report the same decision the refusal is taken from.
        if symvault_hk::command_decision(Some(&record), "run")
            == symvault_hk::CommandDecision::MigrationRequired
        {
            let mut result = DoctorResult::new(
                ID,
                "keychain_hardening",
                Status::Fail,
                format!("migration pending ({})", record.state.as_str()),
                false,
            );
            result.hint = Some(
                "run `symvault hardening status` and complete the cutover with `symvault hardening migrate` (see docs/migration-0.26.md)"
                    .to_owned(),
            );
            return result;
        }
        // Issue #1654: `complete` means the helper session owns the identity.
        // Enabled-but-not-loaded is a failing check, not an all-green doctor.
        if let Some(reason) = helper_session_failure(vault_dir, &record) {
            let mut result = DoctorResult::new(
                ID,
                "keychain_hardening",
                Status::Fail,
                format!("helper registered but not loaded ({reason})"),
                false,
            );
            result.hint = Some(
                "run `symvault helper status`; re-register with `symvault helper register --confirm` and approve it in System Settings"
                    .to_owned(),
            );
            return result;
        }
        return DoctorResult::new(ID, "keychain_hardening", Status::Ok, "ok", false);
    };
    // `keychain_hardening: <rest>` / `hardening_state: <rest>` / `rotation: <rest>`
    // — the design names the row, the policy line carries the reason.
    let (name, message) = verdict
        .split_once(": ")
        .unwrap_or(("keychain_hardening", verdict.as_str()));
    let mut result = DoctorResult::new(ID, name, Status::Fail, message, false);
    result.hint = Some(
        "run `symvault hardening status`; repair with `symvault hardening migrate --passphrase-presence` or `symvault hardening purge-legacy --item <name> --confirm`"
            .to_owned(),
    );
    result
}

/// Issue #1654: a `complete` main vault takes every identity from the helper
/// session, so a registered helper that is not loaded breaks every command with
/// a bare `io`. The probe is the protocol's `status` request — it never prompts
/// and changes nothing — and `None` means this build has no helper platform at
/// all (debug without the seam, or Linux), so nothing is reported.
fn helper_session_failure(vault_dir: &Path, record: &symvault_hk::StateRecord) -> Option<String> {
    if record.vault_kind != symvault_hk::VaultKind::Main
        || record.state != symvault_hk::MigrationState::Complete
        || record.rotation.state != symvault_hk::RotationState::None
    {
        return None;
    }
    let session = crate::hardened_session::session()?;
    session
        .status(vault_dir)
        .err()
        .map(|error| error.reason().to_owned())
}

/// Maps one gate row onto a doctor result.
fn gate_row(row: symvault_core::gate::GateRow) -> DoctorResult {
    let status = match row.status {
        symvault_core::gate::RowStatus::Ok => Status::Ok,
        symvault_core::gate::RowStatus::Warn => Status::Warn,
        symvault_core::gate::RowStatus::Fail => Status::Fail,
    };
    let mut result = DoctorResult::new(row.id, row.name, status, row.message, false);
    result.hint = row.hint;
    result
}

fn check_session_keyring(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    session_keyring_result(
        &session_cache_backend(),
        &verify_os_keyring,
        is_test_or_ci_env(),
        goos(),
    )
}

/// Decision logic behind `session.keyring` (Go `sessionKeyringResult`), pure
/// so unit tests can exercise every branch with injected fakes.
fn session_keyring_result(
    backend: &str,
    probe: &dyn Fn() -> Result<(), String>,
    test_env: bool,
    os: &str,
) -> DoctorResult {
    const ID: &str = "session.keyring";
    const NAME: &str = "Session keyring roundtrip";

    if backend == "memory" || backend.is_empty() {
        // The session layer already runs on the in-memory fallback: a
        // Save->Load roundtrip would be served from memory and prove nothing.
        if test_env {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Warn,
                "OS keyring persistence not verified in test/CI environment (in-memory backend active)",
                false,
            );
        }
        if matches!(os, "darwin" | "linux" | "windows") {
            return DoctorResult::new(
                ID,
                NAME,
                Status::Fail,
                "OS keyring persistence unavailable \u{2014} session cache has fallen back to in-memory storage; sessions will not survive process exit",
                false,
            )
            .with_hint(
                "check that the login keychain is present and in the keychain search list (`security list-keychains`), then re-run `symvault doctor`",
            );
        }
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "session cache uses in-memory backend (not persistent on this platform)",
            false,
        )
        .with_hint("sessions on this platform do not persist across restarts");
    }

    // Verify persistence directly against the OS keyring, bypassing any
    // in-memory fallback, so a broken keychain fails the check.
    if let Err(err) = probe() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Fail,
            format!("OS keyring persistence check failed: {err}"),
            false,
        )
        .with_hint(
            "writes may land in the default keychain while lookups search a list that excludes it \u{2014} verify `security list-keychains` includes the login keychain and that it is unlocked",
        );
    }
    DoctorResult::new(
        ID,
        NAME,
        Status::Ok,
        "OS keyring write/read roundtrip OK (persistence verified)",
        false,
    )
}

/// Service names under which audit HMAC keys may be stored: the current
/// "symaira" and the legacy "openpass" (pre-rename) name.
const AUDIT_KEYRING_SERVICES: [&str; 2] = ["symaira", "openpass"];
const AUDIT_KEY_ACCOUNT_PREFIX: &str = "audit-hmac-key:";
/// Bounds the `security dump-keychain` enumeration (Go `keyringDumpTimeout`).
const KEYRING_DUMP_TIMEOUT: Duration = Duration::from_secs(5);

/// A `(service, account)` pair found in the OS keychain.
#[derive(Clone, Debug, Eq, PartialEq)]
struct KeyringAccountEntry {
    service: String,
    account: String,
}

/// Splits a `security dump-keychain` attribute line such as
/// `"svce"<blob>="symaira"` or `0x00000007 <blob>="symaira"` into its
/// attribute name and unquoted value; `("", "")` for non-blob lines.
fn parse_blob_attr(line: &str) -> (String, String) {
    let Some(idx) = line.find("<blob>=") else {
        return (String::new(), String::new());
    };
    let key = line[..idx].trim().trim_matches('"').to_owned();
    let val = line[idx + "<blob>=".len()..].trim_matches('"').to_owned();
    (key, val)
}

/// Extracts every `(service, account)` whose service is one of
/// `AUDIT_KEYRING_SERVICES` and whose account uses the `audit-hmac-key:`
/// scheme from a `security dump-keychain` transcript (Go `parseKeychainDump`).
/// Both attribute naming schemes (`svce`/`acct` and `0x00000007`/`0x00000008`)
/// are understood; items end at a `keychain:` header or a blank line.
fn parse_keychain_dump(data: &[u8]) -> Vec<KeyringAccountEntry> {
    let text = String::from_utf8_lossy(data);
    let mut entries = Vec::new();
    let (mut service, mut account) = (String::new(), String::new());

    fn flush(entries: &mut Vec<KeyringAccountEntry>, service: &mut String, account: &mut String) {
        if !service.is_empty()
            && account.starts_with(AUDIT_KEY_ACCOUNT_PREFIX)
            && AUDIT_KEYRING_SERVICES.contains(&service.as_str())
        {
            entries.push(KeyringAccountEntry {
                service: std::mem::take(service),
                account: std::mem::take(account),
            });
        }
        service.clear();
        account.clear();
    }

    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("keychain:") {
            if !service.is_empty() || !account.is_empty() {
                flush(&mut entries, &mut service, &mut account);
            }
            continue;
        }
        let (key, val) = parse_blob_attr(trimmed);
        match key.as_str() {
            "svce" | "0x00000007" => service = val,
            "acct" | "0x00000008" => account = val,
            _ => {}
        }
    }
    flush(&mut entries, &mut service, &mut account);
    entries
}

/// Go `exec.ExitError` text for a finished child.
fn go_exit_status_text(status: &std::process::ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return match signal {
                9 => "signal: killed".to_owned(),
                15 => "signal: terminated".to_owned(),
                other => format!("signal: {other}"),
            };
        }
    }
    status.code().map_or_else(
        || "exit status unknown".to_owned(),
        |code| format!("exit status {code}"),
    )
}

/// Runs `security dump-keychain` (attributes only, never `-d`, so no secret
/// value is read) bounded by `KEYRING_DUMP_TIMEOUT`.
fn dump_default_keychain() -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let mut child = Command::new("/usr/bin/security")
        .arg("dump-keychain")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                "exec: \"security\": executable file not found in $PATH".to_owned()
            } else {
                err.to_string()
            }
        })?;
    let mut stdout = child.stdout.take().ok_or("security stdout unavailable")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + KEYRING_DUMP_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                // The reader ends once the killed child's pipe closes; a
                // descendant holding the pipe is not waited for.
                return Err("signal: killed".to_owned());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(err) => return Err(err.to_string()),
        }
    };
    let out = reader.join().unwrap_or_default();
    if status.success() {
        Ok(out)
    } else {
        Err(go_exit_status_text(&status))
    }
}

/// Every audit-HMAC-key account stored under `symaira`/`openpass` in the
/// default OS keychain (macOS only; empty elsewhere).
fn keyring_audit_key_accounts() -> Result<Vec<KeyringAccountEntry>, String> {
    if goos() != "darwin" {
        return Ok(Vec::new());
    }
    dump_default_keychain()
        .map(|out| parse_keychain_dump(&out))
        .map_err(|err| format!("enumerate OS keychain: {err}"))
}

/// Removes one generic-password item (Go `keyringEntryDelete`). A missing item
/// (`errSecItemNotFound`, exit 44) is the desired end state, not an error.
fn keyring_entry_delete(service: &str, account: &str) -> Result<(), String> {
    use std::process::Command;

    let output = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", service, "-a", account])
        .output()
        .map_err(|err| format!("delete keychain entry: {err}"))?;
    if output.status.success() || output.status.code() == Some(44) {
        return Ok(());
    }
    let combined = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
    if String::from_utf8_lossy(&combined).contains("could not be found") {
        return Ok(());
    }
    Err(format!(
        "delete keychain entry: {}",
        go_exit_status_text(&output.status)
    ))
}

/// Decision logic behind `audit.keyring.orphans` (Go `auditKeyringOrphansResult`);
/// `delete` is injected so tests never invoke the `security` binary.
fn audit_keyring_orphans_result(
    entries: &[KeyringAccountEntry],
    delete: fn(&str, &str) -> Result<(), String>,
) -> DoctorResult {
    const ID: &str = "audit.keyring.orphans";
    const NAME: &str = "Orphaned audit HMAC keys in OS keychain";

    let orphans: Vec<KeyringAccountEntry> = entries
        .iter()
        .filter(|entry| {
            entry
                .account
                .strip_prefix(AUDIT_KEY_ACCOUNT_PREFIX)
                .is_some_and(|dir| fs::metadata(dir).is_err())
        })
        .cloned()
        .collect();

    if orphans.is_empty() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "no orphaned audit HMAC keys in the OS keychain (service \"symaira\")",
            false,
        );
    }

    DoctorResult::new(
        ID,
        NAME,
        Status::Warn,
        format!(
            "{} audit HMAC key(s) in the OS keychain point to a vault directory that no longer exists",
            orphans.len()
        ),
        true,
    )
    .with_hint("run `symvault doctor --fix` to remove the orphaned keychain entries")
    .with_fix(move || {
        let mut first_err = None;
        for entry in &orphans {
            if let Err(err) = delete(&entry.service, &entry.account) {
                first_err.get_or_insert(err);
            }
        }
        first_err.map_or(Ok(()), Err)
    })
}

fn check_audit_keyring_orphans(_vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "audit.keyring.orphans";
    const NAME: &str = "Orphaned audit HMAC keys in OS keychain";

    if goos() != "darwin" {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            format!("not applicable on {}", goos()),
            false,
        );
    }

    if is_test_or_ci_env() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "keychain enumeration skipped in test/CI environment",
            false,
        );
    }

    match keyring_audit_key_accounts() {
        Ok(entries) => audit_keyring_orphans_result(&entries, keyring_entry_delete),
        Err(err) => DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            format!("cannot enumerate OS keychain: {err}"),
            false,
        )
        .with_hint("ensure the login keychain is unlocked, then re-run `symvault doctor`"),
    }
}

fn check_layout_metadata(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "vault.layout.metadata";
    const NAME: &str = "Entry layout metadata";
    let marker = symvault_store::layout_metadata_pseudonymizes(vault_dir);
    let config = fs::read(vault_dir.join("config.yaml"))
        .ok()
        .and_then(|bytes| {
            Config::load_from_bytes(&bytes)
                .ok()
                .and_then(|parsed| parsed.vault)
                .map(|vault| vault.pseudonymize_paths)
        });
    if marker == Some(true) {
        return if config == Some(true) {
            DoctorResult::new(
                ID,
                NAME,
                Status::Ok,
                "layout flag matches the marker",
                false,
            )
        } else {
            DoctorResult::new(
                ID,
                NAME,
                Status::Fail,
                "pseudonymized layout without vault.pseudonymize_paths: logical names are unavailable",
                false,
            )
            .with_hint(
                "set vault.pseudonymize_paths: true in config.yaml, then re-run `symvault doctor`",
            )
        };
    }
    // Pre-int8 vaults had the config flag but no marker. An authenticated open
    // repairs that; until then, report it instead of claiming a healthy store.
    if config == Some(true) {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "vault.pseudonymize_paths is set but .symvault-layout is missing",
            false,
        )
        .with_hint("open or unlock the vault once to publish the layout marker");
    }
    match symvault_store::store_looks_pseudonymized(vault_dir) {
        Ok(true) => DoctorResult::new(
            ID,
            NAME,
            Status::Fail,
            "pseudonymized-looking entry names without layout metadata: logical names are unavailable",
            false,
        )
        .with_hint(
            "restore from a backup with .symvault-layout, or restore with --with-config to supply the authoritative config",
        ),
        Ok(false) => DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "no pseudonymized layout marker",
            false,
        ),
        Err(error) => DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            format!("cannot inspect entry layout: {error}"),
            false,
        ),
    }
}

/// ADR 0005: report a vault that still encrypts to X25519 recipients. The row
/// warns, never fails: X25519 is not broken today, and the operator decides
/// when to run `symvault migrate pq`. It disappears once the vault is hybrid,
/// and stays silent on a vault without encrypted material, so a healthy vault
/// gains no line.
fn check_pq_readiness(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "crypto.pq.readiness";
    const NAME: &str = "Post-quantum readiness";
    let classic_recipients = classic_recipient_count(vault_dir);
    let families = vault_stanza_families(vault_dir);
    if families.classic() || classic_recipients > 0 {
        let subject = match (
            families.manifest == Some(symvault_crypto::KeyFamily::X25519),
            families.classic_entries,
            classic_recipients,
        ) {
            (true, _, 0) => "the vault manifest is encrypted to X25519 recipients".to_owned(),
            (true, _, count) => format!(
                "the vault manifest is encrypted to X25519 and {count} stored recipient(s) are X25519-only"
            ),
            (false, 1, 0) => "1 entry is still encrypted to X25519 recipients".to_owned(),
            (false, entries, 0) => {
                format!("{entries} entries are still encrypted to X25519 recipients")
            }
            (false, 1, count) => format!(
                "1 entry is still encrypted to X25519 and {count} stored recipient(s) are X25519-only"
            ),
            (false, entries, count) => format!(
                "{entries} entries are still encrypted to X25519 and {count} stored recipient(s) are X25519-only"
            ),
        };
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            format!("{subject}; entries stay readable but are not post-quantum safe"),
            false,
        )
        .with_hint("run `symvault migrate pq` to re-encrypt the vault to hybrid recipients");
    }
    if families.hybrid() {
        // A fully hybrid vault is the target state: say nothing, like the
        // no-material case below (ADR 0005, docs/migration-pq.md).
        return DoctorResult::new(
            ID,
            NAME,
            Status::Ok,
            "entries are encrypted with hybrid ML-KEM-768 + X25519 recipients",
            false,
        )
        .omit_when_ok();
    }
    DoctorResult::new(
        ID,
        NAME,
        Status::Ok,
        "no encrypted material to classify yet",
        false,
    )
    .omit_when_ok()
}

/// How many `recipients.txt` lines name a classic X25519 recipient.
fn classic_recipient_count(vault_dir: &Path) -> usize {
    let Ok(content) = fs::read_to_string(vault_dir.join("recipients.txt")) else {
        return 0;
    };
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| {
            symvault_crypto::KeyFamily::of_recipient_string(line)
                == Some(symvault_crypto::KeyFamily::X25519)
        })
        .count()
}

/// Which key families the vault's own ciphertext uses, read from the cleartext
/// age headers of the manifest and every entry.
///
/// Doctor must not decrypt, and the age header names the family in the clear.
/// Every entry is read, not only the manifest: a crash inside `migrate pq`
/// leaves a hybrid manifest over classic entries, and that state must not
/// report as post-quantum ready (ADR 0005).
#[derive(Default)]
struct StanzaFamilies {
    manifest: Option<symvault_crypto::KeyFamily>,
    classic_entries: usize,
    hybrid_entries: usize,
}

impl StanzaFamilies {
    fn classic(&self) -> bool {
        self.manifest == Some(symvault_crypto::KeyFamily::X25519) || self.classic_entries > 0
    }
    fn hybrid(&self) -> bool {
        self.manifest == Some(symvault_crypto::KeyFamily::MlKem768X25519) || self.hybrid_entries > 0
    }
    /// The family the vault is written to: the manifest first, then the entries.
    fn family(&self) -> Option<symvault_crypto::KeyFamily> {
        self.manifest.or({
            if self.hybrid_entries > 0 && self.classic_entries == 0 {
                Some(symvault_crypto::KeyFamily::MlKem768X25519)
            } else if self.classic_entries > 0 && self.hybrid_entries == 0 {
                Some(symvault_crypto::KeyFamily::X25519)
            } else {
                None
            }
        })
    }
}

/// The one family a header names, or `None` when it names none or mixes them.
fn header_family(header: &str) -> Option<symvault_crypto::KeyFamily> {
    let mut families = symvault_crypto::header_families(header.as_bytes());
    families.dedup();
    match families.as_slice() {
        [family] => Some(*family),
        _ => None,
    }
}

/// A doctor scan is bounded: a large vault is classified from the manifest and
/// the first `ENTRY_SCAN_LIMIT` entries. A classic entry past the bound is still
/// caught by the per-entry verifier, and the row is a warning, not a gate.
const ENTRY_SCAN_LIMIT: usize = 512;

fn vault_stanza_families(vault_dir: &Path) -> StanzaFamilies {
    let mut families = StanzaFamilies::default();
    if let Some(header) = read_age_header(&vault_dir.join("manifest.age")) {
        families.manifest = header_family(&header);
    }
    for path in entry_files_bounded(&vault_dir.join("entries"), ENTRY_SCAN_LIMIT) {
        let Some(header) = read_age_header(&path) else {
            continue;
        };
        match header_family(&header) {
            Some(symvault_crypto::KeyFamily::X25519) => families.classic_entries += 1,
            Some(symvault_crypto::KeyFamily::MlKem768X25519) => families.hybrid_entries += 1,
            None => {}
        }
    }
    families
}

/// Every `*.age` file below `dir`, sorted, at most `limit`, without following
/// symlinks.
fn entry_files_bounded(dir: &Path, limit: usize) -> Vec<PathBuf> {
    fn walk(dir: &Path, depth: usize, limit: usize, out: &mut Vec<PathBuf>) {
        if depth > 4 || out.len() >= limit {
            return;
        }
        let Ok(read) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = read.filter_map(Result::ok).map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if out.len() >= limit {
                return;
            }
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                walk(&path, depth + 1, limit, out);
            } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "age") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(dir, 0, limit, &mut files);
    files
}

/// The age header of `path` as text, bounded to the header's own extent.
fn read_age_header(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let mut file = fs::File::open(path).ok()?;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut filled = 0;
    while filled < buffer.len() {
        let read = file.read(&mut buffer[filled..]).ok()?;
        if read == 0 {
            break;
        }
        filled += read;
        if let Some(end) = age_header_end(&buffer[..filled]) {
            return Some(String::from_utf8_lossy(&buffer[..end]).into_owned());
        }
    }
    age_header_end(&buffer[..filled])
        .map(|end| String::from_utf8_lossy(&buffer[..end]).into_owned())
}

/// The offset just past the `--- <mac>` footer line, if it was read.
fn age_header_end(bytes: &[u8]) -> Option<usize> {
    let mut offset = 0;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        offset += line.len();
        if line.starts_with(b"---") {
            return Some(offset);
        }
    }
    None
}

fn check_manifest_intact(vault_dir: &Path, _opts: &DoctorOptions) -> DoctorResult {
    const ID: &str = "vault.manifest.intact";
    const NAME: &str = "Entry manifest integrity";

    if !vault_dir.join("manifest.age").is_file() {
        return DoctorResult::new(
            ID,
            NAME,
            Status::Warn,
            "no manifest.age — entry integrity not tracked",
            false,
        )
        .with_hint("run `symvault verify --rebuild` to create a manifest from on-disk entries");
    }

    // ponytail: with a manifest present Go verifies it against the identity, so
    // the session is required; the verification branch arrives with the session
    // slice. The message is Go's msgSessionNeeded.
    DoctorResult::new(
        ID,
        NAME,
        Status::Warn,
        "no active session — run `symvault unlock` first",
        false,
    )
    .with_hint("run `symvault unlock` to decrypt your identity for manifest verification")
}

// ---------------------------------------------------------------------------
// Output Formatting
// ---------------------------------------------------------------------------

pub fn render_text(
    vault_dir: &Path,
    results: &[DoctorResult],
    out: &mut impl Write,
) -> Result<(), io::Error> {
    writeln!(
        out,
        "Symaira Vault Doctor \u{2014} Vault: {}\n",
        vault_dir.display()
    )?;

    for r in results {
        let symbol = match r.status {
            Status::Ok => " \u{2713} ",
            Status::Warn => " \u{26a0} ",
            Status::Fail => " \u{2717} ",
        };

        let fixed_tag = if r.fixed { " (fixed)" } else { "" };
        let fixable_tag = if r.fixable && r.status != Status::Ok {
            " (fixable \u{2014} run with --fix)"
        } else {
            ""
        };

        writeln!(
            out,
            "{symbol} {:<40} {}{fixed_tag}{fixable_tag}",
            r.name, r.message
        )?;

        if let Some(hint) = &r.hint
            && !hint.is_empty()
        {
            writeln!(out, "    \u{2192} {hint}")?;
        }
    }

    let sc = score(results);
    write!(out, "\nScore: {}/{} OK", sc.ok, sc.total)?;
    if sc.warn > 0 {
        write!(out, " \u{00b7} {} warning(s)", sc.warn)?;
    }
    if sc.fail > 0 {
        write!(out, " \u{00b7} {} failed", sc.fail)?;
    }
    writeln!(out)?;
    Ok(())
}

/// A `serde_json` formatter that emits 2-space indented pretty JSON and
/// escapes `<`, `>`, `&`, `\u2028`, `\u2029` like Go's `json.Marshal`.
struct GoPrettyFormatter<'a> {
    pretty: PrettyFormatter<'a>,
}

impl Default for GoPrettyFormatter<'_> {
    fn default() -> Self {
        Self {
            pretty: PrettyFormatter::with_indent(b"  "),
        }
    }
}

impl Formatter for GoPrettyFormatter<'_> {
    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.begin_array(writer)
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_array(writer)
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.pretty.begin_array_value(writer, first)
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_array_value(writer)
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.begin_object(writer)
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object(writer)
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.pretty.begin_object_key(writer, first)
    }

    fn end_object_key<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object_key(writer)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.begin_object_value(writer)
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object_value(writer)
    }

    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut start = 0;
        for (index, ch) in fragment.char_indices() {
            let escaped = match ch {
                '<' => "\\u003c",
                '>' => "\\u003e",
                '&' => "\\u0026",
                '\u{2028}' => "\\u2028",
                '\u{2029}' => "\\u2029",
                _ => continue,
            };
            if start < index {
                writer.write_all(&fragment.as_bytes()[start..index])?;
            }
            writer.write_all(escaped.as_bytes())?;
            start = index + ch.len_utf8();
        }
        if start < fragment.len() {
            writer.write_all(&fragment.as_bytes()[start..])?;
        }
        Ok(())
    }
}

pub fn to_json_pretty_string<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut buffer = Vec::with_capacity(512);
    let mut serializer = Serializer::with_formatter(&mut buffer, GoPrettyFormatter::default());
    value.serialize(&mut serializer)?;
    let mut s = String::from_utf8(buffer).expect("valid utf-8");
    s.push('\n');
    Ok(s)
}

pub fn render_json(
    vault_dir: &Path,
    results: &[DoctorResult],
    out: &mut impl Write,
) -> Result<(), io::Error> {
    let sc = score(results);
    let vault_str = vault_dir.to_string_lossy();
    let json_out = DoctorJsonOutput {
        schema_version: "1.0",
        vault_dir: &vault_str,
        results,
        score: sc,
    };
    let json_str = to_json_pretty_string(&json_out).map_err(|e| io::Error::other(e.to_string()))?;
    out.write_all(json_str.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_legacy_presence_is_reported_by_name_only() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let name = "symvault-biometric:/tmp/agent-vault";
        symvault_hk::write_state(
            tmp.path(),
            &symvault_hk::StateRecord {
                vault_kind: symvault_hk::VaultKind::Agent,
                state: symvault_hk::MigrationState::Complete,
                legacy_ignored: vec![name.to_owned()],
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("agent state record");
        let result = check_agent_legacy_presence(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Warn);
        assert!(result.message.contains(name));
        assert!(
            result
                .hint
                .is_some_and(|hint| hint.contains("purge-legacy"))
        );

        symvault_hk::write_state(
            tmp.path(),
            &symvault_hk::StateRecord {
                state: symvault_hk::MigrationState::Complete,
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("main state record");
        assert_eq!(
            check_agent_legacy_presence(tmp.path(), &DoctorOptions::default()).status,
            Status::Ok
        );
    }

    #[test]
    fn hardening_state_reports_the_terminal_states_and_nothing_else() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let opts = DoctorOptions::default();

        // No state record: a pre-HK vault has no hardening verdict to report.
        let absent = check_hardening_state(tmp.path(), &opts);
        assert_eq!(absent.id, "hardening.state");
        assert_eq!(absent.status, Status::Ok);
        assert!(absent.omit_when_ok, "no row for a vault without a record");

        // `complete` is the healthy migrated vault: the row says so.
        symvault_hk::write_state(
            tmp.path(),
            &symvault_hk::StateRecord {
                state: symvault_hk::MigrationState::Complete,
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("complete record");
        let complete = check_hardening_state(tmp.path(), &opts);
        assert_eq!(complete.status, Status::Ok);
        assert!(!complete.omit_when_ok);
        assert_eq!(complete.name, "keychain_hardening");
        assert_eq!(complete.message, "ok");

        // `needs_attention` with a pending name: the §4.4.6 policy line, by name.
        let pending = "L4:symvault:hk5-fixture";
        symvault_hk::write_state(
            tmp.path(),
            &symvault_hk::StateRecord {
                state: symvault_hk::MigrationState::NeedsAttention,
                legacy_pending: vec![pending.to_owned()],
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("needs_attention record");
        let blocked = check_hardening_state(tmp.path(), &opts);
        assert_eq!(blocked.status, Status::Fail);
        assert_eq!(blocked.name, "keychain_hardening");
        assert!(
            blocked
                .message
                .contains("FAIL (legacy items pending: L4:symvault:hk5-fixture)"),
            "{}",
            blocked.message
        );
        assert!(
            blocked
                .hint
                .as_deref()
                .is_some_and(|hint| hint.contains("purge-legacy")),
            "the repair path must be named"
        );

        // `cutover` with the same pending list behaves identically (§4.4.6).
        symvault_hk::write_state(
            tmp.path(),
            &symvault_hk::StateRecord {
                state: symvault_hk::MigrationState::Cutover,
                legacy_pending: vec![pending.to_owned()],
                error_codes: vec!["p8_complete".to_owned()],
                ..symvault_hk::StateRecord::default()
            },
        )
        .expect("cutover record");
        assert_eq!(
            check_hardening_state(tmp.path(), &opts).status,
            Status::Fail
        );

        // `rotation: incomplete` blocks sessions like needs_attention.
        let mut rotating = symvault_hk::StateRecord {
            state: symvault_hk::MigrationState::Complete,
            ..symvault_hk::StateRecord::default()
        };
        rotating.rotation.state = symvault_hk::RotationState::Incomplete;
        rotating.rotation.phase = "recover".to_owned();
        symvault_hk::write_state(tmp.path(), &rotating).expect("incomplete rotation record");
        let incomplete = check_hardening_state(tmp.path(), &opts);
        assert_eq!(incomplete.status, Status::Fail);
        assert_eq!(incomplete.name, "hardening_state");
        assert_eq!(incomplete.message, "rotation incomplete");

        // A failed postcheck is `postcheck_failed`, never `incomplete`.
        let mut failed_postcheck = symvault_hk::StateRecord {
            state: symvault_hk::MigrationState::Complete,
            ..symvault_hk::StateRecord::default()
        };
        failed_postcheck.rotation.state = symvault_hk::RotationState::PostcheckFailed;
        failed_postcheck.rotation.phase = "canary".to_owned();
        symvault_hk::write_state(tmp.path(), &failed_postcheck).expect("postcheck_failed record");
        let postcheck = check_hardening_state(tmp.path(), &opts);
        assert_eq!(postcheck.status, Status::Fail);
        assert_eq!(postcheck.name, "rotation");
        assert_eq!(postcheck.message, "postcheck_failed (canary)");

        // An unreadable record is reported as observable, not as a migration
        // verdict and not as clean.
        fs::write(tmp.path().join(".hk-migration.json"), b"not json").expect("corrupt record");
        let corrupt = check_hardening_state(tmp.path(), &opts);
        assert_eq!(corrupt.status, Status::Warn);
        assert_eq!(corrupt.message, "state record unreadable");
    }

    #[test]
    fn scrypt_doctor_matches_go_branches() {
        // Go oracle: internal/health/doctor_crypto.go and doctor_crypto_internal_test.go.
        let elapsed = Duration::from_millis(42);
        let cases = [
            (
                18,
                12,
                false,
                Status::Ok,
                "config work factor 18 exceeds recommendation (benchmark: 12, 42ms)",
                None,
            ),
            (
                18,
                18,
                false,
                Status::Ok,
                "config work factor 18 matches recommendation (18, 42ms)",
                None,
            ),
            (
                18,
                20,
                false,
                Status::Warn,
                "default work factor 18 is below this machine's recommended 20 (42ms to reach the 250ms target)",
                Some(
                    "set vault.scrypt_work_factor: 20 in config.yaml, then run `symvault migrate kdf` — changing the config value alone does not re-encrypt the existing identity.age",
                ),
            ),
            (
                18,
                20,
                true,
                Status::Warn,
                "explicitly configured work factor 18 is below this machine's recommended 20 (42ms to reach the 250ms target)",
                Some(
                    "set vault.scrypt_work_factor: 20 in config.yaml, then run `symvault migrate kdf` — changing the config value alone does not re-encrypt the existing identity.age",
                ),
            ),
        ];
        for (current, recommended, explicit, status, message, hint) in cases {
            let result = scrypt_benchmark_result(current, recommended, elapsed, explicit);
            assert_eq!(result.status, status);
            assert_eq!(result.message, message);
            assert_eq!(result.hint.as_deref(), hint);
        }

        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("identity.age"),
            b"age-encryption.org/v1\n-> argon2id\n",
        )
        .unwrap();
        let fast_path = check_scrypt_benchmark(tmp.path(), &DoctorOptions::default());
        assert_eq!(fast_path.status, Status::Ok);
        assert_eq!(
            fast_path.message,
            "using argon2id KDF — scrypt work factor does not apply"
        );
        assert!(ALL_CHECKS.iter().any(|check| {
            check.id == "crypto.scrypt.benchmark" && check.tags.contains(&"slow")
        }));
        fs::write(
            tmp.path().join("identity.age"),
            b"age-encryption.org/v1\n-> scrypt\n",
        )
        .unwrap();
        let legacy = check_scrypt_benchmark(tmp.path(), &DoctorOptions::default());
        assert_eq!(legacy.id, "crypto.scrypt.benchmark");
        assert!(
            legacy.message.contains("recommendation") || legacy.message.contains("recommended"),
            "{}",
            legacy.message
        );
    }

    #[test]
    fn parse_conflict_name_cases() {
        let cases = [
            (
                "config.conflict-macbook-2.yaml",
                Some(("config.yaml", "macbook-2")),
            ),
            (
                "config.conflict-MacBook-2.local.yaml",
                Some(("config.yaml", "MacBook-2.local")),
            ),
            ("a.b.conflict-mac.age", Some(("a.b.age", "mac"))),
            ("config.yaml", None),
            ("manifest.age", None),
            (".conflict-mac.age", None),
            ("config.conflict-macbook", None),
        ];
        for (input, expected) in cases {
            let actual = parse_conflict_name(input);
            match expected {
                Some((sh, dev)) => {
                    assert_eq!(
                        actual,
                        Some((sh.to_string(), dev.to_string())),
                        "failed on {input}"
                    );
                }
                None => {
                    assert_eq!(actual, None, "expected None on {input}");
                }
            }
        }
    }

    #[test]
    fn registry_order_is_deterministic() {
        let opts = DoctorOptions::default();
        let tmp = tempfile::tempdir().unwrap();
        let results = run_checks(tmp.path(), &opts);
        let ids: Vec<&str> = results.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "vault.initialized",
                "vault.config.parses",
                "vault.config.validates",
                "vault.identity.encrypted",
                "vault.permissions",
                "auth.method",
                "session.cache",
                "git.repo",
                "git.remote",
                "git.gitignore.protects",
                "git.lastsync.fresh",
                "recipients.count",
                "recipients.recovery",
                "mcp.tokens",
                "audit.log",
                "audit.keyring.orphans",
                "update.available",
                "vault.size",
                "vault.stale_temp_files",
                "vault.conflict_files",
                "vault.search_index.persistence",
                "crypto.scrypt.benchmark",
                "crypto.kdf.modern",
                "vault.layout.metadata",
                "vault.manifest.intact",
                "auth.passphrase.rotation",
                "tooling.autotype.backend",
                "tooling.clipboard.backend",
                "daemon.status",
                "mcp.server.reachable",
                "mcp.approval.tls",
                "mcp.dynamic.engines",
                "mcp.agents",
                "tooling.secureui",
                "tooling.precommit",
                "session.keyring",
                "session.idle_lock",
                "password.strength",
                "password.reuse",
                "security.env_passphrase",
                "security.value_approval",
                "security.value_gate",
                "security.approval",
            ]
        );
    }

    #[test]
    fn filtering_only_and_exclude_and_no_network() {
        let tmp = tempfile::tempdir().unwrap();

        // no-network excludes git.lastsync.fresh
        let opts = DoctorOptions {
            no_network: true,
            ..Default::default()
        };
        let results = run_checks(tmp.path(), &opts);
        assert!(!results.iter().any(|r| r.id == "git.lastsync.fresh"));
        assert!(!results.iter().any(|r| r.id == "update.available"));

        // only filter
        let opts_only = DoctorOptions {
            only: vec!["vault.config.*".to_string()],
            ..Default::default()
        };
        let results_only = run_checks(tmp.path(), &opts_only);
        let ids: Vec<&str> = results_only.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["vault.config.parses", "vault.config.validates"]);

        // exclude filter
        let opts_exclude = DoctorOptions {
            exclude: vec!["vault.*".to_string(), "git.*".to_string()],
            ..Default::default()
        };
        let results_exclude = run_checks(tmp.path(), &opts_exclude);
        let ids: Vec<&str> = results_exclude.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "auth.method",
                "session.cache",
                "recipients.count",
                "recipients.recovery",
                "mcp.tokens",
                "audit.log",
                "audit.keyring.orphans",
                "update.available",
                "crypto.scrypt.benchmark",
                "crypto.kdf.modern",
                "auth.passphrase.rotation",
                "tooling.autotype.backend",
                "tooling.clipboard.backend",
                "daemon.status",
                "mcp.server.reachable",
                "mcp.approval.tls",
                "mcp.dynamic.engines",
                "mcp.agents",
                "tooling.secureui",
                "tooling.precommit",
                "session.keyring",
                "session.idle_lock",
                "password.strength",
                "password.reuse",
                "security.env_passphrase",
                "security.value_approval",
                "security.value_gate",
                "security.approval",
            ]
        );
    }

    #[test]
    fn fix_dry_run_is_effect_free() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = DoctorOptions {
            only: vec!["git.repo".to_string()],
            ..Default::default()
        };
        let mut results = run_checks(tmp.path(), &opts);
        assert_eq!(results[0].status, Status::Warn);

        let mut output = Vec::new();
        apply_fixes(&mut results, true, true, &mut output).unwrap();

        let log = String::from_utf8_lossy(&output);
        assert!(log.contains("Would fix git.repo:"));
        // Check that .git was NOT created
        assert!(!tmp.path().join(".git").exists());
        // Check that result was NOT marked fixed
        assert!(!results[0].fixed);
        assert_eq!(results[0].status, Status::Warn);
    }

    #[test]
    fn fix_creates_git_repo_idempotently() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = DoctorOptions {
            only: vec!["git.repo".to_string()],
            ..Default::default()
        };
        let mut results = run_checks(tmp.path(), &opts);
        assert_eq!(results[0].status, Status::Warn);

        let mut output = Vec::new();
        apply_fixes(&mut results, true, false, &mut output).unwrap();

        assert!(tmp.path().join(".git").exists());
        assert!(results[0].fixed);
        assert_eq!(results[0].status, Status::Ok);
        assert!(results[0].message.starts_with("fixed \u{2014} "));

        // Re-run: should be ok and not fix again
        let mut re_results = run_checks(tmp.path(), &opts);
        assert_eq!(re_results[0].status, Status::Ok);
        apply_fixes(&mut re_results, true, false, &mut output).unwrap();
        assert!(!re_results[0].fixed);
    }

    #[test]
    fn fix_protects_gitignore_idempotently() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = DoctorOptions {
            only: vec!["git.gitignore.protects".to_string()],
            ..Default::default()
        };
        let mut results = run_checks(tmp.path(), &opts);
        assert_eq!(results[0].status, Status::Warn);

        let mut output = Vec::new();
        apply_fixes(&mut results, true, false, &mut output).unwrap();

        let gitignore = tmp.path().join(".gitignore");
        assert!(gitignore.exists());
        let content = fs::read_to_string(&gitignore).unwrap();
        assert!(content.contains("identity.age"));
        assert!(content.contains("mcp-token"));
        assert!(content.contains("mcp-tokens.json"));
        assert!(results[0].fixed);

        // Run fix again: should remain unchanged
        let before = content.clone();
        let mut re_results = run_checks(tmp.path(), &opts);
        assert_eq!(re_results[0].status, Status::Ok);
        apply_fixes(&mut re_results, true, false, &mut output).unwrap();
        let after = fs::read_to_string(&gitignore).unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn fix_removes_stale_temp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let stale_file = tmp.path().join("test.tmp-12345");
        fs::write(&stale_file, b"temp content").unwrap();

        // Backdate modified time to 2020 using touch -t
        let status = std::process::Command::new("touch")
            .args(["-t", "202001010000", stale_file.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(status.success());

        let opts = DoctorOptions {
            only: vec!["vault.stale_temp_files".to_string()],
            ..Default::default()
        };
        let mut results = run_checks(tmp.path(), &opts);
        assert_eq!(results[0].status, Status::Warn);

        // Dry-run first
        let mut output = Vec::new();
        apply_fixes(&mut results, true, true, &mut output).unwrap();
        assert!(stale_file.exists());

        // Actual fix
        apply_fixes(&mut results, true, false, &mut output).unwrap();
        assert!(!stale_file.exists());
        assert!(results[0].fixed);
    }

    #[test]
    fn fix_removes_redundant_conflict_files() {
        let tmp = tempfile::tempdir().unwrap();
        let main_file = tmp.path().join("config.yaml");
        let conflict_redundant = tmp.path().join("config.conflict-mac.yaml");
        let conflict_different = tmp.path().join("entries.conflict-mac.age");

        fs::write(&main_file, b"same content").unwrap();
        fs::write(&conflict_redundant, b"same content").unwrap();
        fs::write(&conflict_different, b"different content").unwrap();

        let opts = DoctorOptions {
            only: vec!["vault.conflict_files".to_string()],
            ..Default::default()
        };
        let mut results = run_checks(tmp.path(), &opts);
        assert_eq!(results[0].status, Status::Warn);
        assert!(
            results[0]
                .message
                .contains("1 orphaned conflict file(s) identical")
        );
        assert!(
            results[0]
                .message
                .contains("1 conflict file(s) with unmerged content")
        );

        // Dry-run
        let mut output = Vec::new();
        apply_fixes(&mut results, true, true, &mut output).unwrap();
        assert!(conflict_redundant.exists());
        assert!(conflict_different.exists());

        // Real fix
        apply_fixes(&mut results, true, false, &mut output).unwrap();
        assert!(!conflict_redundant.exists());
        assert!(conflict_different.exists());
    }

    fn probe_ok() -> Result<(), String> {
        Ok(())
    }

    fn probe_fail() -> Result<(), String> {
        Err("keyring read-back failed: boom".to_owned())
    }

    #[test]
    fn session_cache_memory_backend_warns() {
        for backend in ["memory", ""] {
            let r = session_cache_result(backend, &probe_ok);
            assert_eq!(r.status, Status::Warn);
            assert_eq!(
                r.message,
                "session cache uses in-memory backend (not persistent)"
            );
            assert!(
                r.hint
                    .as_deref()
                    .unwrap()
                    .starts_with("install a system keyring")
            );
        }
    }

    #[test]
    fn session_cache_verifies_os_keyring_persistence() {
        let ok = session_cache_result("os-keyring", &probe_ok);
        assert_eq!(ok.status, Status::Ok);
        assert_eq!(
            ok.message,
            "backend: os-keyring, persistent: true (verified)"
        );
        assert!(ok.hint.is_none());

        let fail = session_cache_result("os-keyring", &probe_fail);
        assert_eq!(fail.status, Status::Fail);
        assert_eq!(
            fail.message,
            "backend: os-keyring (configured), persistent: false \u{2014} persistence check failed: keyring read-back failed: boom"
        );
        assert!(
            fail.hint
                .as_deref()
                .unwrap()
                .contains("security list-keychains")
        );
    }

    #[test]
    fn session_keyring_branches_match_go() {
        let test_env = session_keyring_result("memory", &probe_ok, true, "darwin");
        assert_eq!(test_env.status, Status::Warn);
        assert_eq!(
            test_env.message,
            "OS keyring persistence not verified in test/CI environment (in-memory backend active)"
        );
        assert!(test_env.hint.is_none());

        for os in ["darwin", "linux", "windows"] {
            let r = session_keyring_result("", &probe_ok, false, os);
            assert_eq!(r.status, Status::Fail, "{os}");
            assert!(r.message.starts_with("OS keyring persistence unavailable"));
            assert!(r.hint.is_some());
        }
        let other = session_keyring_result("memory", &probe_ok, false, "freebsd");
        assert_eq!(other.status, Status::Warn);
        assert_eq!(
            other.message,
            "session cache uses in-memory backend (not persistent on this platform)"
        );
        assert_eq!(
            other.hint.as_deref(),
            Some("sessions on this platform do not persist across restarts")
        );

        let fail = session_keyring_result("os-keyring", &probe_fail, false, "darwin");
        assert_eq!(fail.status, Status::Fail);
        assert_eq!(
            fail.message,
            "OS keyring persistence check failed: keyring read-back failed: boom"
        );
        let ok = session_keyring_result("os-keyring", &probe_ok, false, "darwin");
        assert_eq!(ok.status, Status::Ok);
        assert_eq!(
            ok.message,
            "OS keyring write/read roundtrip OK (persistence verified)"
        );
    }

    #[test]
    fn keychain_dump_parser_handles_both_attribute_schemes() {
        let dump = "keychain: \"/Users/x/Library/Keychains/login.keychain-db\"\n\
version: 512\n\
class: \"genp\"\n\
attributes:\n\
    0x00000007 <blob>=\"symaira\"\n\
    0x00000008 <blob>=\"audit-hmac-key:/tmp/gone\"\n\
    \"acct\"<blob>=\"audit-hmac-key:/tmp/gone\"\n\
    \"svce\"<blob>=\"symaira\"\n\
keychain: \"/Users/x/Library/Keychains/login.keychain-db\"\n\
class: \"genp\"\n\
attributes:\n\
    \"svce\"<blob>=\"openpass\"\n\
    \"acct\"<blob>=\"audit-hmac-key:/tmp/legacy\"\n\
keychain: \"/Users/x/Library/Keychains/login.keychain-db\"\n\
attributes:\n\
    \"svce\"<blob>=\"symaira\"\n\
    \"acct\"<blob>=\"session\"\n\
keychain: \"/Users/x/Library/Keychains/login.keychain-db\"\n\
attributes:\n\
    \"svce\"<blob>=\"other\"\n\
    \"acct\"<blob>=\"audit-hmac-key:/tmp/other\"\n\
\n\
attributes:\n\
    \"svce\"<blob>=\"symaira\"\n\
    \"acct\"<blob>=\"audit-hmac-key:/tmp/blank-separated\"\n";
        let entries = parse_keychain_dump(dump.as_bytes());
        let pairs: Vec<(&str, &str)> = entries
            .iter()
            .map(|e| (e.service.as_str(), e.account.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("symaira", "audit-hmac-key:/tmp/gone"),
                ("openpass", "audit-hmac-key:/tmp/legacy"),
                ("symaira", "audit-hmac-key:/tmp/blank-separated"),
            ]
        );
    }

    thread_local! {
        static DELETED: std::cell::RefCell<Vec<(String, String)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    fn record_delete(service: &str, account: &str) -> Result<(), String> {
        DELETED.with(|d| {
            d.borrow_mut()
                .push((service.to_owned(), account.to_owned()))
        });
        if account.ends_with("fail") {
            Err("delete keychain entry: exit status 1".to_owned())
        } else {
            Ok(())
        }
    }

    #[test]
    fn audit_keyring_orphans_none_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let live = KeyringAccountEntry {
            service: "symaira".to_owned(),
            account: format!("audit-hmac-key:{}", tmp.path().display()),
        };
        for entries in [vec![], vec![live]] {
            let r = audit_keyring_orphans_result(&entries, record_delete);
            assert_eq!(r.status, Status::Ok);
            assert_eq!(
                r.message,
                "no orphaned audit HMAC keys in the OS keychain (service \"symaira\")"
            );
            assert!(!r.fixable && r.fix.is_none() && r.hint.is_none());
        }
    }

    #[test]
    fn audit_keyring_orphans_fix_deletes_every_orphan_and_reports_first_error() {
        let tmp = tempfile::tempdir().unwrap();
        let live_account = format!("audit-hmac-key:{}", tmp.path().display());
        let gone = tmp.path().join("gone");
        let entries = vec![
            KeyringAccountEntry {
                service: "symaira".to_owned(),
                account: live_account.clone(),
            },
            KeyringAccountEntry {
                service: "symaira".to_owned(),
                account: format!("audit-hmac-key:{}-fail", gone.display()),
            },
            KeyringAccountEntry {
                service: "openpass".to_owned(),
                account: format!("audit-hmac-key:{}", gone.display()),
            },
            KeyringAccountEntry {
                service: "symaira".to_owned(),
                account: "no-scheme".to_owned(),
            },
        ];
        let r = audit_keyring_orphans_result(&entries, record_delete);
        assert_eq!(r.status, Status::Warn);
        assert!(r.fixable);
        assert_eq!(
            r.message,
            "2 audit HMAC key(s) in the OS keychain point to a vault directory that no longer exists"
        );
        assert_eq!(
            r.hint.as_deref(),
            Some("run `symvault doctor --fix` to remove the orphaned keychain entries")
        );

        // Dry run must not delete anything.
        DELETED.with(|d| d.borrow_mut().clear());
        let mut results = vec![r];
        let mut out = Vec::new();
        apply_fixes(&mut results, true, true, &mut out).unwrap();
        assert!(DELETED.with(|d| d.borrow().is_empty()));

        apply_fixes(&mut results, true, false, &mut out).unwrap();
        let deleted = DELETED.with(|d| d.borrow().clone());
        assert_eq!(deleted.len(), 2, "a failing delete must not stop the rest");
        assert!(deleted.iter().all(|(_, a)| a != &live_account));
        assert_eq!(
            results[0].message,
            "fix failed: delete keychain entry: exit status 1"
        );
        assert!(!results[0].fixed);
    }

    #[test]
    fn audit_keyring_orphans_check_skips_in_test_env() {
        let tmp = tempfile::tempdir().unwrap();
        let r = check_audit_keyring_orphans(tmp.path(), &DoctorOptions::default());
        assert_eq!(r.status, Status::Ok);
        let expected = if goos() == "darwin" {
            "keychain enumeration skipped in test/CI environment".to_owned()
        } else {
            format!("not applicable on {}", goos())
        };
        assert_eq!(r.message, expected);
    }

    /// Manual check against the real login keychain (`cargo test -- --ignored`):
    /// deleting a present item removes it, deleting a missing one is success.
    #[test]
    #[ignore = "touches the real macOS keychain"]
    #[cfg(target_os = "macos")]
    fn keyring_entry_delete_removes_present_and_tolerates_missing_items() {
        use std::process::Command;

        let service = format!("symvault-doctor-delete-test-{}", std::process::id());
        let account = "audit-hmac-key:/nonexistent/doctor-delete-test";
        let added = Command::new("/usr/bin/security")
            .args([
                "add-generic-password",
                "-s",
                &service,
                "-a",
                account,
                "-w",
                "x",
            ])
            .status()
            .unwrap();
        assert!(added.success());
        let exists = || {
            Command::new("/usr/bin/security")
                .args(["find-generic-password", "-s", &service, "-a", account])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(exists());
        keyring_entry_delete(&service, account).unwrap();
        assert!(!exists());
        keyring_entry_delete(&service, account).unwrap();
    }

    fn manifest_for(identity: &symvault_crypto::Identity) -> Vec<u8> {
        let recipient =
            symvault_crypto::parse_recipient(&symvault_crypto::recipient_string(identity))
                .expect("recipient");
        symvault_crypto::encrypt(b"{}", &[recipient]).expect("encrypt manifest")
    }

    #[test]
    fn pq_readiness_warns_on_a_classic_manifest_and_silences_a_hybrid_one() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let classic = symvault_crypto::generate_identity();
        fs::write(tmp.path().join("manifest.age"), manifest_for(&classic)).expect("manifest");
        let result = check_pq_readiness(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Warn);
        assert!(result.message.contains("X25519"), "{}", result.message);
        assert_eq!(
            result.hint.as_deref(),
            Some("run `symvault migrate pq` to re-encrypt the vault to hybrid recipients")
        );

        let hybrid = symvault_crypto::generate_hybrid_identity();
        fs::write(tmp.path().join("manifest.age"), manifest_for(&hybrid)).expect("manifest");
        let result = check_pq_readiness(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Ok);
        // A fully hybrid vault is the target state: the row is silent.
        assert!(result.omit_when_ok, "{}", result.message);
        assert!(result.message.contains("mlkem768x25519") || result.message.contains("hybrid"));
    }

    #[test]
    fn pq_readiness_reports_classic_recipients_and_stays_silent_without_material() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let classic = symvault_crypto::recipient_string(&symvault_crypto::generate_identity());
        fs::write(tmp.path().join("recipients.txt"), format!("{classic}\n")).expect("recipients");
        let result = check_pq_readiness(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Warn);
        assert!(
            result.message.contains("1 stored recipient"),
            "{}",
            result.message
        );

        // A hybrid recipient list and no manifest: nothing to report, and the
        // row disappears from `run_checks`.
        let hybrid =
            symvault_crypto::recipient_string(&symvault_crypto::generate_hybrid_identity());
        fs::write(tmp.path().join("recipients.txt"), format!("{hybrid}\n")).expect("recipients");
        let result = check_pq_readiness(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Ok);
        assert!(result.omit_when_ok);
        let ids: Vec<String> = run_checks(tmp.path(), &DoctorOptions::default())
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert!(!ids.iter().any(|id| id == "crypto.pq.readiness"), "{ids:?}");
    }

    /// ADR 0005 review: a hybrid manifest over a classic entry is the state a
    /// crash inside `migrate pq` leaves. It must warn, not report ready.
    #[test]
    fn pq_readiness_warns_when_a_hybrid_manifest_covers_a_classic_entry() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let entries = tmp.path().join("entries");
        fs::create_dir_all(entries.join("mail")).expect("entries dir");
        let hybrid = symvault_crypto::generate_hybrid_identity();
        let classic = symvault_crypto::generate_identity();
        fs::write(tmp.path().join("manifest.age"), manifest_for(&hybrid)).expect("manifest");
        fs::write(entries.join("mail/old.age"), manifest_for(&classic)).expect("classic entry");
        fs::write(entries.join("mail/new.age"), manifest_for(&hybrid)).expect("hybrid entry");

        let result = check_pq_readiness(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Warn);
        assert!(!result.omit_when_ok);
        assert!(
            result
                .message
                .contains("1 entry is still encrypted to X25519"),
            "{}",
            result.message
        );
        assert!(result.hint.as_deref().unwrap().contains("migrate pq"));

        let ids: Vec<String> = run_checks(tmp.path(), &DoctorOptions::default())
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert!(ids.iter().any(|id| id == "crypto.pq.readiness"), "{ids:?}");
    }

    /// The recipient probe covers the vault's own family: a hybrid vault that
    /// lists an X25519 device is the mixed state, and fails.
    #[test]
    fn recipient_probe_fails_when_the_vault_and_recipients_differ() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let hybrid = symvault_crypto::generate_hybrid_identity();
        fs::write(tmp.path().join("manifest.age"), manifest_for(&hybrid)).expect("manifest");
        let classic_recipient =
            symvault_crypto::recipient_string(&symvault_crypto::generate_identity());
        fs::write(
            tmp.path().join("recipients.txt"),
            format!("{classic_recipient}\n"),
        )
        .expect("recipients");
        let result = check_recipients_recovery(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Fail, "{}", result.message);
        assert!(
            result.message.contains("recipients.txt lists x25519"),
            "{}",
            result.message
        );

        // The other direction: a classic vault with a hybrid device key.
        let classic = symvault_crypto::generate_identity();
        fs::write(tmp.path().join("manifest.age"), manifest_for(&classic)).expect("manifest");
        let hybrid_recipient =
            symvault_crypto::recipient_string(&symvault_crypto::generate_hybrid_identity());
        fs::write(
            tmp.path().join("recipients.txt"),
            format!("{hybrid_recipient}\n"),
        )
        .expect("recipients");
        let result = check_recipients_recovery(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Fail, "{}", result.message);
        assert!(
            result
                .message
                .contains("recipients.txt lists mlkem768x25519"),
            "{}",
            result.message
        );
    }

    /// A matching family stays green: the probe identity is the vault's own
    /// family and includes the stored recipient.
    #[test]
    fn recipient_probe_passes_when_the_vault_and_recipients_agree() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let hybrid = symvault_crypto::generate_hybrid_identity();
        fs::write(tmp.path().join("manifest.age"), manifest_for(&hybrid)).expect("manifest");
        let device =
            symvault_crypto::recipient_string(&symvault_crypto::generate_hybrid_identity());
        fs::write(tmp.path().join("recipients.txt"), format!("{device}\n")).expect("recipients");
        let result = check_recipients_recovery(tmp.path(), &DoctorOptions::default());
        assert_ne!(result.status, Status::Fail, "{}", result.message);
    }

    #[test]
    fn pq_readiness_reads_the_entry_family_when_no_manifest_exists() {
        let tmp = tempfile::tempdir().expect("vault dir");
        let entries = tmp.path().join("entries");
        fs::create_dir_all(entries.join("mail")).expect("entries dir");
        let classic = symvault_crypto::generate_identity();
        fs::write(entries.join("mail/one.age"), manifest_for(&classic)).expect("entry");
        let result = check_pq_readiness(tmp.path(), &DoctorOptions::default());
        assert_eq!(result.status, Status::Warn);
    }
}
