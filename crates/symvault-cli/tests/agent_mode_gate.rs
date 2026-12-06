//! The `SYMVAULT_AGENT` preflight of Go's root `PersistentPreRunE`
//! (`internal/cli/cli.go`): for every command that requires a vault, a
//! non-empty `SYMVAULT_AGENT` must load as a profile of `<vault>/config.yaml`
//! or the process ends with exit 5 and `agent mode: <error>: <error>`.
//!
//! Each case runs the recorded Go answer and the Rust CLI on twin vaults and
//! compares exit status, stdout, stderr (each side's own temp roots masked) and
//! the file set left in the vault (the load opens `audit-<agent>.log`). The Go
//! answers are replayed from `testdata/port/cli-transcripts/agent_mode_gate.json`.
#[path = "common/go_oracle.rs"]
mod go_oracle;

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// The pinned Go revision the transcript was recorded from.
const ORACLE: &str = "ccaf3bdc1b267536cc3e895db9e6b0f0973a5261";

const PROFILES: &str = r#"agents:
  alpha:
    tier: standard
    allowedPaths: ["work/*"]
  ro:
    tier: read-only
  weird:
    tier: bogus
"#;

struct Side {
    binary: PathBuf,
    root: tempfile::TempDir,
    home: tempfile::TempDir,
}

/// Per-call environment beyond the common one.
#[derive(Clone, Copy, Default)]
struct Opts<'a> {
    /// Leave `SYMVAULT_VAULT` unset (the vault then comes from flags/profiles).
    no_vault_env: bool,
    /// `{ROOT}` in the values is replaced by the side's vault directory and every
    /// `{FF}` by the byte 0xFF (not UTF-8), also in the agent name.
    extra: &'a [(&'a str, &'a str)],
}

enum Config<'a> {
    Text(&'a str),
    Missing,
    /// `config.yaml` is a directory.
    Directory,
    /// `config.yaml` exists but cannot be read.
    Unreadable(&'a str),
}

impl Side {
    fn new(oracle: &go_oracle::GoOracle, binary: PathBuf) -> Self {
        let root = tempfile::tempdir().expect("vault root");
        let home = tempfile::tempdir().expect("home");
        oracle.track(root.path());
        oracle.track(home.path());
        for directory in ["config", "data", "cache"] {
            fs::create_dir_all(home.path().join(directory)).expect("home directory");
        }
        Self { binary, root, home }
    }

    fn config_path(&self) -> PathBuf {
        self.root.path().join("config.yaml")
    }

    fn set_config(&self, config: &Config<'_>) {
        let path = self.config_path();
        #[cfg(unix)]
        if path.is_file() {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        if path.is_dir() {
            fs::remove_dir(&path).expect("remove config dir");
        } else if path.exists() {
            fs::remove_file(&path).expect("remove config");
        }
        match config {
            Config::Text(text) => fs::write(&path, text).expect("config"),
            Config::Missing => {}
            Config::Directory => fs::create_dir(&path).expect("config dir"),
            Config::Unreadable(text) => {
                fs::write(&path, text).expect("config");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o000))
                        .expect("chmod config");
                }
            }
        }
    }

    fn substitute(&self, text: &str) -> String {
        text.replace("{ROOT}", &self.root.path().to_string_lossy())
    }

    /// The per-user `config.yaml` (profiles), `{ROOT}` replaced by the vault.
    fn set_global_config(&self, text: &str) {
        let directory = self.home.path().join("config").join("symaira-vault");
        fs::create_dir_all(&directory).expect("global config directory");
        fs::write(directory.join("config.yaml"), self.substitute(text)).expect("global config");
    }

    /// An argument with `{ROOT}` replaced and every `{FF}` turned into the
    /// byte 0xFF (not UTF-8).
    fn argument(&self, text: &str) -> OsString {
        let text = self.substitute(text);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = Vec::new();
            let mut rest = text.as_str();
            while let Some(at) = rest.find("{FF}") {
                bytes.extend_from_slice(&rest.as_bytes()[..at]);
                bytes.push(0xFF);
                rest = &rest[at + 4..];
            }
            bytes.extend_from_slice(rest.as_bytes());
            OsString::from_vec(bytes)
        }
        #[cfg(not(unix))]
        {
            OsString::from(text.replace("{FF}", "\u{FFFD}"))
        }
    }

    fn run(&self, args: &[&str], agent: Option<&str>, opts: Opts<'_>) -> Output {
        let home = self.home.path();
        let mut command = Command::new(&self.binary);
        command
            .args(args.iter().map(|arg| self.argument(arg)))
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("CI", "1")
            .env("NO_COLOR", "1")
            .env_remove("SYMVAULT_PROFILE")
            .env_remove("SYMVAULT_PASSPHRASE");
        if opts.no_vault_env {
            command.env_remove("SYMVAULT_VAULT");
        } else {
            command.env("SYMVAULT_VAULT", self.root.path());
        }
        match agent {
            Some(agent) => command.env("SYMVAULT_AGENT", self.argument(agent)),
            None => command.env_remove("SYMVAULT_AGENT"),
        };
        for (key, value) in opts.extra {
            command.env(key, self.argument(value));
        }
        go_oracle::output(&mut command).expect("run symvault")
    }

    /// Relative path -> (kind, mode, size) of everything below the vault,
    /// except the data-safety marker only the Rust CLI writes.
    fn listing(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        walk(self.root.path(), self.root.path(), &mut map);
        map
    }

    /// Masks this side's temp roots so both sides print the same text.
    fn mask(&self, bytes: &[u8]) -> String {
        let mut text = String::from_utf8_lossy(bytes).into_owned();
        for (path, name) in [(self.root.path(), "<VAULT>"), (self.home.path(), "<HOME>")] {
            let raw = path.to_string_lossy().into_owned();
            text = text.replace(&raw, name);
            if let Ok(real) = fs::canonicalize(path) {
                text = text.replace(real.to_string_lossy().as_ref(), name);
            }
        }
        text
    }
}

fn walk(root: &Path, dir: &Path, map: &mut BTreeMap<String, String>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .expect("under root")
            .to_string_lossy()
            .into_owned();
        if relative == ".symvault-rust" {
            continue;
        }
        let meta = fs::symlink_metadata(&path).expect("metadata");
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let mode = 0;
        if meta.is_dir() {
            map.insert(relative, format!("dir {mode:o}"));
            walk(root, &path, map);
        } else {
            map.insert(relative, format!("file {mode:o} {}", meta.len()));
        }
    }
}

struct Pair {
    go: Side,
    rust: Side,
}

impl Pair {
    fn new(test: &str) -> (go_oracle::GoOracle, Self) {
        let oracle = go_oracle::GoOracle::begin("agent_mode_gate", test, Some(ORACLE));
        let go = Side::new(&oracle, oracle.binary());
        let rust = Side::new(&oracle, PathBuf::from(env!("CARGO_BIN_EXE_symvault")));
        (oracle, Self { go, rust })
    }

    fn set_config(&self, config: &Config<'_>) {
        self.go.set_config(config);
        self.rust.set_config(config);
    }

    fn set_global_config(&self, text: &str) {
        self.go.set_global_config(text);
        self.rust.set_global_config(text);
    }

    /// Runs one command on both sides and requires the same exit status, stdout and
    /// vault files; stderr is not compared (an argument that is not UTF-8 is echoed
    /// with U+FFFD where Go prints `\xff`). Returns the Go side's exit code.
    fn check_exit(
        &self,
        label: &str,
        args: &[&str],
        agent: Option<&str>,
        opts: Opts<'_>,
    ) -> Option<i32> {
        let go = self.go.run(args, agent, opts);
        let rust = self.rust.run(args, agent, opts);
        assert_eq!(
            rust.status.code(),
            go.status.code(),
            "{label}: exit status differs\ngo stderr: {:?}\nrust stderr: {:?}",
            self.go.mask(&go.stderr),
            self.rust.mask(&rust.stderr)
        );
        assert_eq!(
            without_migrate_hardening_addendum(args, self.rust.mask(&rust.stdout)),
            self.go.mask(&go.stdout),
            "{label}: stdout differs"
        );
        assert_eq!(
            self.rust.listing(),
            self.go.listing(),
            "{label}: vault file set differs"
        );
        go.status.code()
    }

    /// Runs one command on both sides and requires identical behaviour.
    /// Returns the Go side's (exit code, masked stderr).
    fn check(
        &self,
        label: &str,
        args: &[&str],
        agent: Option<&str>,
        opts: Opts<'_>,
    ) -> (Option<i32>, String) {
        let go = self.go.run(args, agent, opts);
        let rust = self.rust.run(args, agent, opts);
        let go_stdout = self.go.mask(&go.stdout);
        let go_stderr = self.go.mask(&go.stderr);
        assert_eq!(
            rust.status.code(),
            go.status.code(),
            "{label}: exit status differs\ngo stderr: {go_stderr:?}\nrust stderr: {:?}",
            self.rust.mask(&rust.stderr)
        );
        assert_eq!(
            without_migrate_hardening_addendum(args, self.rust.mask(&rust.stdout)),
            go_stdout,
            "{label}: stdout differs"
        );
        assert_eq!(
            self.rust.mask(&rust.stderr),
            go_stderr,
            "{label}: stderr differs"
        );
        assert_eq!(
            self.rust.listing(),
            self.go.listing(),
            "{label}: vault file set differs"
        );
        (go.status.code(), go_stderr)
    }
}

const DENIED_UNKNOWN: &str = "Error: agent mode: agent \"ghost\" not found in config: agent \"ghost\" not found in config\nError: agent mode: agent \"ghost\" not found in config: agent \"ghost\" not found in config\n";

/// cobra prints the error, then `ExecuteRoot` prints it again; the `CLIError`
/// renders `<message>: <cause>` with the load error as both.
fn denied(message: &str) -> String {
    let line = format!("Error: agent mode: {message}: {message}\n");
    format!("{line}{line}")
}

/// Commands that require a vault are gated by every kind of agent value;
/// annotated ones and the cobra built-ins that do not run a command are not.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_value_against_commands_that_do_and_do_not_require_a_vault() {
    let (_oracle, pair) =
        Pair::new("agent_value_against_commands_that_do_and_do_not_require_a_vault");
    pair.set_config(&Config::Text(PROFILES));

    let requiring: &[&[&str]] = &[
        &["list"],
        &["ls"],
        &["get", "x"],
        &["add", "x"],
        &["find", "x"],
        &["lock"],
        &["unlock"],
        &["init"],
        &["verify"],
        &["completion", "bash"],
        &["help", "list"],
        &["mcp"],
        &["serve"],
    ];
    let exempt: &[&[&str]] = &[
        &["version"],
        &["agent", "whoami"],
        &["agent", "list"],
        &["setup"],
        &["audit"],
        &["audit", "export"],
        &["config", "list"],
        &["policy", "list"],
        &["profile", "list"],
        &["remote", "status"],
        &["completion"],
        &["agent"],
    ];

    // S18 ratifies one divergence (design §5.9.2, addendum A10): `config` honours
    // the vault selection, so `config list` reads the selected vault's document
    // instead of `$HOME/.symvault/config.yaml`. Go's recording still holds its
    // exit 6 (no default config) and is not re-recorded, so the two outcomes are
    // asserted explicitly and the vault's file set stays put. Every call replays
    // its recorded Go entry in sequence: the transcript replay is ordered.
    fn config_list_divergence(pair: &Pair, agent: Option<&str>) {
        let go = pair.go.run(&["config", "list"], agent, Opts::default());
        let rust = pair.rust.run(&["config", "list"], agent, Opts::default());
        assert_eq!(go.status.code(), Some(6), "go config list: {go:?}");
        assert_eq!(
            rust.status.code(),
            Some(0),
            "{agent:?}: rust config list (A10): {:?}",
            pair.rust.mask(&rust.stderr)
        );
        let stdout = pair.rust.mask(&rust.stdout);
        assert!(
            stdout.contains("alpha:") && stdout.contains("tier: read-only"),
            "{agent:?}: config list must print the selected vault's document: {stdout}"
        );
        assert_eq!(
            pair.rust.listing(),
            pair.go.listing(),
            "{agent:?}: config list must not write to the vault"
        );
    }

    // Unset and empty are no agent mode at all.
    for agent in [None, Some("")] {
        for args in requiring.iter().chain(exempt) {
            // These start servers, prompt, or print the (large) completion script.
            if ["mcp", "serve", "unlock", "init", "completion"].contains(&args[0]) && args.len() > 1
                || ["mcp", "serve", "unlock", "init"].contains(&args[0])
            {
                continue;
            }
            if *args == ["config", "list"] {
                config_list_divergence(&pair, agent);
                continue;
            }
            pair.check(&format!("{agent:?} {args:?}"), args, agent, Opts::default());
        }
    }

    // An unknown agent stops every command that requires a vault with exit 5.
    for args in requiring {
        let (code, stderr) = pair.check(
            &format!("ghost {args:?}"),
            args,
            Some("ghost"),
            Opts::default(),
        );
        assert_eq!(code, Some(5), "ghost {args:?}");
        assert_eq!(stderr, DENIED_UNKNOWN, "ghost {args:?}");
    }
    // `audit rotate-key` is annotated "true" below the exempt `audit`; it is
    // only run where the gate stops it (a real run draws a random key).
    let (code, stderr) = pair.check(
        "ghost rotate-key",
        &["audit", "rotate-key"],
        Some("ghost"),
        Opts::default(),
    );
    assert_eq!((code, stderr.as_str()), (Some(5), DENIED_UNKNOWN));
    for args in exempt {
        if *args == ["config", "list"] {
            config_list_divergence(&pair, Some("ghost"));
            continue;
        }
        let (code, _) = pair.check(
            &format!("ghost {args:?}"),
            args,
            Some("ghost"),
            Opts::default(),
        );
        assert_ne!(code, Some(5), "ghost {args:?} is not gated");
    }

    // A valid profile passes the gate (the command then fails on the missing
    // vault identity, as it does without an agent) and opens its audit log.
    for agent in ["alpha", "ro", "weird", "codex", "default"] {
        for args in [
            &["list"][..],
            &["get", "x"],
            &["find", "x"],
            &["add", "x"],
            &["lock"],
        ] {
            let (code, _) = pair.check(
                &format!("{agent} {args:?}"),
                args,
                Some(agent),
                Opts::default(),
            );
            assert_ne!(code, Some(5), "{agent} {args:?} must pass the gate");
        }
        assert!(
            pair.rust
                .listing()
                .contains_key(&format!("audit-{agent}.log")),
            "audit-{agent}.log is opened by the load"
        );
    }
    for args in exempt {
        if *args == ["config", "list"] {
            config_list_divergence(&pair, Some("alpha"));
            continue;
        }
        pair.check(
            &format!("alpha {args:?}"),
            args,
            Some("alpha"),
            Opts::default(),
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_load_error_branches() {
    let (_oracle, pair) = Pair::new("agent_load_error_branches");
    let list = ["list"];
    let cases: &[(&str, Config<'_>, &str)] = &[
        ("config missing", Config::Missing, "alpha"),
        ("config is a directory", Config::Directory, "alpha"),
        ("yaml syntax error", Config::Text("agents: [\n"), "alpha"),
        ("empty config", Config::Text(""), "alpha"),
        ("empty config, builtin profile", Config::Text(""), "default"),
        (
            "wrong field type",
            Config::Text("agents:\n  bad:\n    tier: standard\n    allowedPaths: 5\n"),
            "bad",
        ),
        (
            "invalid approvalMode",
            Config::Text("agents:\n  bad:\n    approvalMode: nonsense\n"),
            "bad",
        ),
        (
            "invalid promptInjectionMode",
            Config::Text("agents:\n  bad:\n    promptInjectionMode: loud\n"),
            "bad",
        ),
        (
            "second yaml document",
            Config::Text("---\nagents: {}\n---\nagents: {}\n"),
            "bad",
        ),
        ("empty mcp.bind", Config::Text("mcp:\n  bind: ''\n"), "bad"),
        (
            "non-positive sessionTimeout",
            Config::Text("sessionTimeout: 0s\nagents:\n  bad: {}\n"),
            "bad",
        ),
        (
            "deprecated key warns and loads",
            Config::Text("envWhitelist: [HOME]\nagents:\n  bad: {}\n"),
            "bad",
        ),
        (
            "agent present with explicit empty body",
            Config::Text("agents:\n  bad: {}\n"),
            "bad",
        ),
        (
            "profile present only as a builtin of the same name",
            Config::Text("agents:\n  other: {}\n"),
            "codex",
        ),
        (
            "agent name that is not a valid audit name",
            Config::Text("agents:\n  \"a/b\": {}\n"),
            "a/b",
        ),
        (
            "agent name with traversal",
            Config::Text("agents:\n  \"..\": {}\n"),
            "..",
        ),
        (
            "agent name needing quoting",
            Config::Text("agents:\n  other: {}\n"),
            "gh\"ost\u{e9}\n",
        ),
    ];
    for (label, config, agent) in cases {
        pair.set_config(config);
        pair.check(label, &list, Some(agent), Opts::default());
    }
    #[cfg(unix)]
    {
        pair.set_config(&Config::Unreadable(PROFILES));
        // Running as root reads anything: only the Go answer decides.
        pair.check("unreadable config", &list, Some("alpha"), Opts::default());
        pair.set_config(&Config::Text(PROFILES));
    }

    // The two messages: lookup failure and load failure.
    pair.set_config(&Config::Missing);
    let (code, stderr) = pair.check("shape", &list, Some("alpha"), Opts::default());
    assert_eq!(code, Some(5));
    assert_eq!(
        stderr,
        denied(
            "load config from <VAULT>/config.yaml: open <VAULT>/config.yaml: no such file or directory"
        )
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_ordering_flags_and_output_modes() {
    let (_oracle, pair) = Pair::new("agent_gate_ordering_flags_and_output_modes");
    pair.set_config(&Config::Text(PROFILES));
    let ghost = Some("ghost");
    let none = Opts::default();

    // Before the gate: argument validation, unknown commands, help, the
    // output-format gate. After it: required flags.
    for args in [
        &["get"][..],
        &["agent", "token", "list"],
        &["nosuch"],
        &["list", "--help"],
        &["--help"],
        &["help"],
        &["agent"],
        &["agent", "token"],
        &["completion"],
        &["--version"],
        &["add", "--json", "x"],
        &["add", "--output", "yaml", "x"],
        &["add", "--output", "text", "x"],
        &["export"],
        &["export", "--format", "csv"],
        &["export", "--json"],
    ] {
        pair.check(&format!("ghost {args:?}"), args, ghost, none);
    }

    // JSON output modes of commands that support them.
    for args in [
        &["list", "--json"][..],
        &["list", "--output", "json"],
        &["list", "--output", "yaml"],
        &["list", "--output", "text"],
        &["list", "--json", "--output", "text"],
        &["get", "--json", "x"],
        &["find", "--output", "json", "x"],
        &["--json", "list"],
    ] {
        pair.check(&format!("ghost {args:?}"), args, ghost, none);
        pair.check(&format!("alpha {args:?}"), args, Some("alpha"), none);
    }

    // The hidden completion commands run the same pre-run.
    for args in [
        &["__complete", "list", ""][..],
        &["__completeNoDesc", "list", ""],
        &["--vault", "{ROOT}", "__complete", "list", ""],
    ] {
        pair.check(&format!("ghost {args:?}"), args, ghost, none);
    }
    pair.check(
        "alpha __complete",
        &["__complete", "list", ""],
        Some("alpha"),
        none,
    );

    // --vault / SYMVAULT_VAULT / --profile / SYMVAULT_PROFILE decide which
    // config the agent is looked up in. (A vault path that does not resolve,
    // e.g. an unknown profile, is Go's `VaultPath` error and is reported by
    // the command itself; it is not part of the agent gate.)
    pair.check(
        "vault flag",
        &["--vault", "{ROOT}", "list"],
        Some("alpha"),
        none,
    );
    pair.check(
        "vault flag =",
        &["--vault={ROOT}", "list"],
        Some("alpha"),
        none,
    );
    pair.check(
        "vault flag wins over env",
        &["list", "--vault", "{ROOT}/elsewhere"],
        Some("alpha"),
        none,
    );
    pair.check("vault flag empty", &["list", "--vault", ""], ghost, none);
    pair.check(
        "vault flag unknown dir",
        &["--vault", "{ROOT}/missing", "list"],
        Some("alpha"),
        none,
    );
    pair.check(
        "vault flag on exempt command",
        &["--vault", "{ROOT}/missing", "version"],
        Some("alpha"),
        none,
    );
    let no_env = Opts {
        no_vault_env: true,
        extra: &[],
    };
    pair.check("default vault, no config", &["list"], Some("alpha"), no_env);
    pair.check("default vault, ghost", &["list"], ghost, no_env);
    for side in [&pair.go, &pair.rust] {
        let result = side.run(&["profile", "add", "p1", "--vault", "{ROOT}"], None, no_env);
        assert!(result.status.success(), "profile add: {result:?}");
    }
    pair.check(
        "profile flag",
        &["--profile", "p1", "list"],
        Some("alpha"),
        no_env,
    );
    pair.check(
        "profile flag, ghost",
        &["--profile", "p1", "list"],
        ghost,
        no_env,
    );
    pair.check(
        "profile flag, empty name",
        &["--profile", "", "list"],
        Some("alpha"),
        no_env,
    );
    let env_profile = Opts {
        no_vault_env: true,
        extra: &[("SYMVAULT_PROFILE", "p1")],
    };
    pair.check("profile env", &["list"], Some("alpha"), env_profile);
    pair.check("profile env, ghost", &["list"], ghost, env_profile);
    pair.check(
        "vault env wins over profile env",
        &["list"],
        Some("alpha"),
        Opts {
            no_vault_env: false,
            extra: &[("SYMVAULT_PROFILE", "p2")],
        },
    );
}

/// cobra consumes `--help` / `-h` as a flag's value when the flag takes one, and
/// checks the help flag right after parsing, before the pre-run: a value is no
/// help request (the gate runs), a real help flag is (it does not), the last
/// occurrence of a bool flag decides, and `--` ends the flags.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_resolves_help_tokens_like_pflag() {
    let (_oracle, pair) = Pair::new("agent_gate_resolves_help_tokens_like_pflag");
    pair.set_config(&Config::Text(PROFILES));
    let ghost = Some("ghost");
    let none = Opts::default();

    // `--help` / `-h` is the value of a flag: the command is gated (and never
    // runs, so no token store appears in the vault).
    for args in [
        &["agent", "token", "new", "x", "--tools", "--help"][..],
        &["agent", "token", "new", "--tools", "-h", "x"],
        &["agent", "token", "new", "x", "--tools=--help"],
        &["agent", "token", "new", "x", "--tools", "--help=true"],
        &["run", "--broker-passthrough", "--help", "true"],
        &["broker", "--passthrough", "--help"],
        &["list", "--vault", "-h"],
        &["list", "--vault", "--help", "--", "x"],
        &["--vault", "--help", "list"],
        &["list", "--output", "-h"],
        &["--output", "--help", "list"],
        &["export", "--format", "--help"],
        &["help", "--vault", "--help"],
        &["help", "--vault", "--help", "list"],
        &["list", "--", "--help"],
        &["list", "--help=false"],
        &["list", "-h=false"],
        &["list", "--help", "--help=false"],
    ] {
        let (code, _) = pair.check(&format!("ghost {args:?}"), args, ghost, none);
        assert_eq!(code, Some(5), "ghost {args:?} is gated");
    }
    let (code, _) = pair.check(
        "profile flag value --help",
        &["--profile", "--help", "list"],
        ghost,
        none,
    );
    assert_eq!(code, Some(5));
    assert!(
        !pair.rust.listing().contains_key("mcp-tokens.json"),
        "a gated `agent token new` must not create the token store"
    );

    // A real help flag precedes the pre-run: no gate, no audit log. A parse
    // error ends the run first, wherever the help flag stands.
    for args in [
        &["list", "--help"][..],
        &["list", "-h"],
        &["list", "--help=true"],
        &["add", "x", "--help"],
        &["get", "--help"],
        &["agent", "token", "new", "x", "--tools", "a", "--help"],
        &["agent", "token", "new", "x", "--help", "--tools", "a"],
        &["help", "--help"],
        &["help", "list", "-h"],
        &["--help"],
        &["-h"],
        &["export", "-h"],
    ] {
        for agent in ["ghost", "alpha"] {
            let (code, _) = pair.check(&format!("{agent} {args:?}"), args, Some(agent), none);
            assert_eq!(code, Some(0), "{agent} {args:?} prints help");
        }
    }
    assert!(
        !pair.rust.listing().contains_key("audit-alpha.log"),
        "help never loads the agent"
    );
    for args in [
        &["list", "--help=foo"][..],
        &["list", "-h=foo"],
        &["list", "--help", "--bogus"],
        &["list", "--bogus", "--help"],
        &["agent", "token", "new", "x", "-t", "-h"],
    ] {
        let (code, _) = pair.check(&format!("ghost {args:?}"), args, ghost, none);
        assert_eq!(code, Some(1), "ghost {args:?} is a usage error");
    }
}

/// An argument that is not UTF-8 must not skip the gate.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_covers_non_utf8_arguments() {
    let (_oracle, pair) = Pair::new("agent_gate_covers_non_utf8_arguments");
    pair.set_config(&Config::Text(PROFILES));
    let ghost = Some("ghost");
    let none = Opts::default();

    for args in [
        &["backup", "/tmp/{FF}.tar"][..],
        &["get", "{FF}"],
        &["list", "{FF}"],
        &["list", "--output", "{FF}"],
        &["add", "x", "--vault", "{FF}"],
        &["list", "--vault", "/tmp/{FF}nov"],
    ] {
        let (code, _) = pair.check(&format!("ghost {args:?}"), args, ghost, none);
        assert_eq!(code, Some(5), "ghost {args:?} is gated");
    }
    // Go's earlier stages still come first.
    for (args, want) in [
        (&["backup", "{FF}", "--json"][..], 9),
        (&["add", "{FF}", "extra", "more"][..], 1),
        (&["nosuch", "{FF}"][..], 1),
    ] {
        let (code, _) = pair.check(&format!("ghost {args:?}"), args, ghost, none);
        assert_eq!(code, Some(want), "ghost {args:?}");
    }
    // Commands that need no vault are not gated.
    for args in [&["version", "{FF}"][..], &["agent", "whoami", "{FF}"]] {
        let (code, _) = pair.check(&format!("ghost {args:?}"), args, ghost, none);
        assert_ne!(code, Some(5), "ghost {args:?} is not gated");
    }
    // A known agent passes the gate (and opens its log); with none set the
    // command runs as before.
    for agent in [Some("alpha"), None, Some("")] {
        pair.check(
            &format!("{agent:?} backup"),
            &["backup", "/tmp/{FF}.tar"],
            agent,
            none,
        );
    }
    assert!(pair.rust.listing().contains_key("audit-alpha.log"));
}

/// Go's `__complete` commands disable flag parsing: `--vault` / `--profile` on
/// the command line never decide the vault the agent is looked up in.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_complete_ignores_root_flags() {
    let (_oracle, pair) = Pair::new("agent_gate_complete_ignores_root_flags");
    pair.set_config(&Config::Text(PROFILES));
    let alpha = Some("alpha");
    let no_env = Opts {
        no_vault_env: true,
        extra: &[],
    };
    for side in [&pair.go, &pair.rust] {
        let result = side.run(&["profile", "add", "p1", "--vault", "{ROOT}"], None, no_env);
        assert!(result.status.success(), "profile add: {result:?}");
    }

    // Without SYMVAULT_VAULT the default vault (no config there) decides.
    for args in [
        &["--vault", "{ROOT}", "__complete", "list", ""][..],
        &["--vault={ROOT}", "__complete", "list", ""],
        &["--vault", "{ROOT}", "__completeNoDesc", "list", ""],
        &["--profile", "p1", "__complete", "list", ""],
        &["--profile", "nosuch", "__complete", "list", ""],
        &["__complete", "--vault", "{ROOT}", "list", ""],
        &["__complete", "list", ""],
    ] {
        for agent in [alpha, Some("ghost")] {
            let (code, _) = pair.check(&format!("{agent:?} {args:?}"), args, agent, no_env);
            assert_eq!(code, Some(5), "{agent:?} {args:?}");
        }
    }
    assert!(
        !pair.rust.listing().contains_key("audit-alpha.log"),
        "the flag vault is never opened"
    );
    // With SYMVAULT_VAULT set, that vault decides, flags or not.
    for args in [
        &["--vault", "{ROOT}/elsewhere", "__complete", "list", ""][..],
        &["--profile", "nosuch", "__complete", "list", ""],
        &["__complete", "list", ""],
    ] {
        pair.check(&format!("alpha env {args:?}"), args, alpha, Opts::default());
        pair.check(
            &format!("ghost env {args:?}"),
            args,
            Some("ghost"),
            Opts::default(),
        );
    }
}

/// With an agent set, a vault path that does not resolve is Go's `VaultPath`
/// error (exit 1), reported before the agent check.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_reports_unresolvable_vault_paths() {
    let (_oracle, pair) = Pair::new("agent_gate_reports_unresolvable_vault_paths");
    pair.set_config(&Config::Text(PROFILES));
    let alpha = Some("alpha");
    let no_env = Opts {
        no_vault_env: true,
        extra: &[],
    };
    let env_profile = Opts {
        no_vault_env: true,
        extra: &[("SYMVAULT_PROFILE", "nosuch")],
    };

    // No per-user config at all.
    let (code, stderr) = pair.check(
        "profile flag, no global config",
        &["list", "--profile", "nosuch"],
        alpha,
        no_env,
    );
    assert_eq!(code, Some(1));
    assert!(stderr.starts_with("Error: resolve profile: cannot load config: open <HOME>/config/"));
    pair.check(
        "profile env, no global config",
        &["list"],
        alpha,
        env_profile,
    );
    // Flag values are consumed, not interpreted: `--help` here is a profile name.
    let (code, stderr) = pair.check(
        "profile flag value --help, no vault env",
        &["--profile", "--help", "list"],
        Some("ghost"),
        no_env,
    );
    assert_eq!(code, Some(1));
    assert!(stderr.starts_with("Error: resolve profile: "));
    // The environment profile is a vault path error for `__complete` too, and
    // `--vault` before it is not looked at.
    let (code, stderr) = pair.check(
        "complete, env profile",
        &["--vault", "{ROOT}", "__complete", "list", ""],
        alpha,
        env_profile,
    );
    assert_eq!(code, Some(1));
    assert!(stderr.contains("Error: resolve profile: cannot load config: open <HOME>/config/"));
    pair.check(
        "ghost, profile flag, no global config",
        &["get", "x", "--profile", "nosuch"],
        Some("ghost"),
        no_env,
    );

    for (label, global) in [
        ("unknown profile", "profiles:\n  p1:\n    vault: '{ROOT}'\n"),
        (
            "profile without vault path",
            "profiles:\n  nosuch:\n    description: x\n",
        ),
        ("broken per-user config", "profiles: [\n"),
        (
            "default profile that does not resolve",
            "defaultProfile: nosuch\n",
        ),
    ] {
        pair.set_global_config(global);
        for args in [
            &["list", "--profile", "nosuch"][..],
            &["list", "--profile", "p\u{e9}\"x"],
            &["list"],
        ] {
            for (name, opts) in [("flag", no_env), ("env", env_profile)] {
                if name == "env" && args.len() > 1 {
                    continue;
                }
                pair.check(&format!("{label} {name} {args:?}"), args, alpha, opts);
            }
        }
    }
    // A profile that resolves reaches the agent check inside its vault.
    pair.set_global_config("profiles:\n  p1:\n    vault: '{ROOT}'\n");
    let (code, _) = pair.check(
        "profile resolves",
        &["list", "--profile", "p1"],
        alpha,
        no_env,
    );
    assert_ne!(code, Some(1));
    pair.check(
        "profile resolves, ghost",
        &["list", "--profile", "p1"],
        Some("ghost"),
        no_env,
    );
    // Commands that need no vault never resolve it.
    pair.check(
        "exempt command",
        &["--profile", "nosuch", "version"],
        alpha,
        no_env,
    );
    // An explicit vault or SYMVAULT_VAULT is only expanded, never missing.
    pair.check(
        "unknown ~user",
        &["list"],
        alpha,
        Opts {
            no_vault_env: false,
            extra: &[("SYMVAULT_VAULT", "~nosuchuser/x")],
        },
    );
    pair.check(
        "blank SYMVAULT_VAULT",
        &["list"],
        alpha,
        Opts {
            no_vault_env: false,
            extra: &[("SYMVAULT_VAULT", "  ")],
        },
    );
}

/// cobra's generated `completion <shell>` commands support no output format;
/// the format gate runs before the agent check.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_completion_shells_refuse_output_formats_first() {
    let (_oracle, pair) = Pair::new("agent_gate_completion_shells_refuse_output_formats_first");
    pair.set_config(&Config::Text(PROFILES));
    let none = Opts::default();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        for format in [
            &["--json"][..],
            &["--output", "json"],
            &["--output", "yaml"],
        ] {
            let mut args = vec!["completion", shell];
            args.extend_from_slice(format);
            for agent in [Some("ghost"), Some("alpha"), None] {
                let (code, stderr) = pair.check(&format!("{agent:?} {args:?}"), &args, agent, none);
                assert_eq!(code, Some(9), "{agent:?} {args:?}");
                assert!(stderr.contains(&format!("'symvault completion {shell}'")));
            }
        }
        // `--output text` is the default: the agent gate decides.
        let (code, _) = pair.check(
            &format!("ghost {shell} text"),
            &["completion", shell, "--output", "text"],
            Some("ghost"),
            none,
        );
        assert_eq!(code, Some(5));
    }
    // Without a shell the group only prints help, gate and agent alike.
    for args in [
        &["completion", "--json"][..],
        &["completion", "nosuch"],
        &["completion", "bash", "extra"],
    ] {
        pair.check(&format!("ghost {args:?}"), args, Some("ghost"), none);
    }
}

/// cobra's `NoArgs` on the generated `completion <shell>` commands rejects an
/// extra argument (exit 1) before the output-format gate and the agent check.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_completion_shell_rejects_extra_arguments_first() {
    let (_oracle, pair) = Pair::new("agent_gate_completion_shell_rejects_extra_arguments_first");
    pair.set_config(&Config::Text(PROFILES));
    let none = Opts::default();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        for tail in [
            &["extra"][..],
            &["extra", "--json"],
            &["--json", "extra"],
            &["extra", "--output", "yaml"],
            &["extra", "more", "--json"],
            &["{FF}"],
            &["--json", "{FF}"],
            &["extra", "{FF}"],
        ] {
            let mut args = vec!["completion", shell];
            args.extend_from_slice(tail);
            for agent in [Some("ghost"), Some("alpha"), None] {
                let label = format!("{agent:?} {args:?}");
                if tail.iter().any(|arg| arg.contains("{FF}")) {
                    let code = pair.check_exit(&label, &args, agent, none);
                    assert_eq!(code, Some(1), "{label}");
                    continue;
                }
                let (code, stderr) = pair.check(&label, &args, agent, none);
                assert_eq!(code, Some(1), "{label}");
                assert!(
                    stderr.contains(&format!("for \"symvault completion {shell}\"")),
                    "{label}: {stderr}"
                );
            }
        }
    }
}

/// A group handles the help flag itself, also for an unknown subcommand
/// (`agent x -h=true`): help, exit 0, no agent check.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_group_help_survives_an_unknown_subcommand() {
    let (_oracle, pair) = Pair::new("agent_gate_group_help_survives_an_unknown_subcommand");
    pair.set_config(&Config::Text(PROFILES));
    let none = Opts::default();
    for group in [
        "agent",
        "agent profile",
        "agent skill",
        "agent token",
        "approval",
        "auth",
        "config",
        "device",
        "migrate",
        "policy",
        "profile",
        "recipients",
        "remote",
        "share",
        "template",
    ] {
        let words: Vec<&str> = group.split(' ').collect();
        for tail in [
            &["x", "-h=true"][..],
            &["x", "--help=true"],
            &["x", "-h"],
            &["x", "y", "--help"],
            &["-h=true"],
            &["x", "-h=false"],
        ] {
            let mut args = words.clone();
            args.extend_from_slice(tail);
            for agent in [Some("ghost"), None] {
                pair.check(&format!("{agent:?} {args:?}"), &args, agent, none);
            }
        }
        // A true help flag is exit 0 with the agent gate out of the way.
        let mut args = words.clone();
        args.extend_from_slice(&["x", "-h=true"]);
        let (code, _) = pair.check("ghost help", &args, Some("ghost"), none);
        assert_eq!(code, Some(0), "{args:?}");
    }
}

/// An unknown first word is cobra's `unknown command` error (exit 1) even with a
/// help flag behind it; the root help only wins when the flag comes first (cobra's
/// `Find` still takes the word as that flag's value).
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_unknown_command_beats_the_root_help() {
    let (_oracle, pair) = Pair::new("agent_gate_unknown_command_beats_the_root_help");
    pair.set_config(&Config::Text(PROFILES));
    let none = Opts::default();
    for args in [
        &["nosuch", "--help"][..],
        &["nosuch", "-h"],
        &["nosuch", "--help=true"],
        &["nosuch", "sub", "-h"],
        &["--json", "nosuch", "--help"],
        &["-h", "nosuch"],
        &["--help", "nosuch"],
        &["--help"],
        &["-h"],
        &["help", "--help"],
    ] {
        for agent in [Some("ghost"), None] {
            pair.check(&format!("{agent:?} {args:?}"), args, agent, none);
        }
    }
    let (code, _) = pair.check("unknown", &["nosuch", "--help"], None, none);
    assert_eq!(code, Some(1));
}

/// cobra's `stripFlags` skips the empty string, so it never names a command: the
/// help flag still wins (root help or the help of the command named after it).
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_empty_words_are_no_command() {
    let (_oracle, pair) = Pair::new("agent_gate_empty_words_are_no_command");
    pair.set_config(&Config::Text(PROFILES));
    let none = Opts::default();
    for args in [
        &["", "--help"][..],
        &["", "-h"],
        &["", "--help=true"],
        &[""],
        &["", ""],
        &["", "--help=false"],
        &["", "", "--help"],
        &["--json", "", "--help"],
        &["", "get", "-h"],
        &["", "agent", "--help"],
        &["", "agent", "nosuch", "-h"],
        &["--help", "", "nosuch"],
        &["", "nosuch", "--help"],
        &["", "nosuch"],
    ] {
        for agent in [Some("ghost"), None] {
            pair.check(&format!("{agent:?} {args:?}"), args, agent, none);
        }
    }
    let (code, _) = pair.check("empty help", &["", "--help"], Some("ghost"), none);
    assert_eq!(code, Some(0));
    let (code, _) = pair.check("empty then unknown", &["", "nosuch", "--help"], None, none);
    assert_eq!(code, Some(1));
}

/// A bare `-h` / `--help` is unknown to `Find` and takes only the next word as its
/// value (as any flag that wants one does), so a second word after it is still the
/// command; the earlier fixed shapes keep their answers.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_bare_help_swallows_only_the_next_word() {
    let (_oracle, pair) = Pair::new("agent_gate_bare_help_swallows_only_the_next_word");
    pair.set_config(&Config::Text(PROFILES));
    let none = Opts::default();
    let unknown: &[&[&str]] = &[
        &["--help", "--help", "nosuch"],
        &["-h", "--help", "nosuch"],
        &["--help", "-h", "nosuch"],
        &["-h", "-h", "nosuch"],
        &["--help", "--help", "--help", "--help", "nosuch"],
        &["--help", "--json", "nosuch"],
        &["--help", "--", "nosuch"],
        &["--help", "", "nosuch"],
        &["--help", "--help=true", "nosuch"],
        &["--json", "--help", "--help", "nosuch"],
    ];
    let help: &[&[&str]] = &[
        &["--help"],
        &["-h"],
        &["--help", "nosuch"],
        &["-h", "nosuch"],
        &["--help", "--help"],
        &["--help", "-h"],
        &["--help", "--help", "--help", "nosuch"],
        &["--help", "--help", "get"],
        &["--help", "get"],
        &["--help", "get", "-h"],
        &["--help", "--"],
        &["--help", "", ""],
        &["--json", "--help", "nosuch"],
        &["-h", "--json", "--help", "nosuch"],
        &["--help=true", "--help", "nosuch"],
        &["agent", "--help", "nosuch"],
        &["agent", "nosuch", "-h=true"],
        &["completion", "bash", "extra", "--help"],
        &["nosuch", "--help"],
    ];
    for (args, want) in unknown
        .iter()
        .map(|args| (*args, Some(1)))
        .chain(help.iter().map(|args| (*args, None)))
    {
        for agent in [Some("ghost"), None] {
            let (code, _) = pair.check(&format!("{agent:?} {args:?}"), args, agent, none);
            if let Some(want) = want {
                assert_eq!(code, Some(want), "{agent:?} {args:?}");
            }
        }
    }
}

/// `SYMVAULT_AGENT` and `SYMVAULT_PROFILE` are raw bytes for Go: a name that is not
/// UTF-8 matches no agent (`alpha\xff` is not the agent `alpha\u{FFFD}`) and no
/// profile (exit 1, `resolve profile`) -- before the agent check when it is the
/// profile that decides the vault.
#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "SKIP (darwin recording): replays on macOS only"
)]
fn agent_gate_non_utf8_agent_and_profile_names_match_nothing() {
    let (_oracle, pair) = Pair::new("agent_gate_non_utf8_agent_and_profile_names_match_nothing");
    pair.set_config(&Config::Text(
        "agents:\n  alpha:\n    tier: standard\n  \"alpha\\uFFFD\":\n    tier: standard\n",
    ));
    let none = Opts::default();

    // The replacement character is a valid name; the invalid byte is not.
    let (code, stderr) = pair.check("alpha FF", &["list"], Some("alpha{FF}"), none);
    assert_eq!(code, Some(5));
    assert!(
        stderr.contains("agent \"alpha\\xff\" not found in config"),
        "{stderr}"
    );
    let (code, _) = pair.check("alpha FFFD", &["get", "x"], Some("alpha\u{FFFD}"), none);
    assert_eq!(code, Some(3));
    pair.check("only FF", &["list"], Some("{FF}"), none);
    pair.check("FF mid", &["find", "x"], Some("al{FF}pha"), none);
    pair.check("FF, exempt command", &["version"], Some("alpha{FF}"), none);
    pair.check("FF, help", &["list", "--help"], Some("alpha{FF}"), none);
    pair.check(
        "FF, no config",
        &["list", "--vault", "{ROOT}/missing"],
        Some("alpha{FF}"),
        none,
    );

    // A profile name that is not UTF-8 resolves to no profile, whatever the agent.
    let no_env = |extra| Opts {
        no_vault_env: true,
        extra,
    };
    let bad_profile: &[(&str, &str)] = &[("SYMVAULT_PROFILE", "p{FF}")];
    let spaced_profile: &[(&str, &str)] = &[("SYMVAULT_PROFILE", " p{FF} ")];
    for agent in [Some("alpha"), Some("alpha{FF}"), Some("ghost")] {
        let (code, _) = pair.check(
            &format!("{agent:?} profile env FF, no global config"),
            &["list"],
            agent,
            no_env(bad_profile),
        );
        assert_eq!(code, Some(1), "{agent:?}");
    }
    pair.set_global_config(
        "profiles:\n  p:\n    vault: '{ROOT}'\n  \"p\\uFFFD\":\n    vault: '{ROOT}'\n",
    );
    for agent in [Some("alpha"), Some("ghost")] {
        for extra in [bad_profile, spaced_profile] {
            let (code, stderr) = pair.check(
                &format!("{agent:?} profile env FF {extra:?}"),
                &["list"],
                agent,
                no_env(extra),
            );
            assert_eq!(code, Some(1), "{agent:?}");
            assert!(stderr.starts_with("Error: resolve profile: profile \"p\\xff\" not found"));
        }
    }
    pair.check(
        "exempt command",
        &["version"],
        Some("alpha"),
        no_env(bad_profile),
    );
    // A vault flag / variable or a profile flag decides before the profile variable.
    pair.check(
        "vault env wins",
        &["list"],
        Some("alpha"),
        Opts {
            no_vault_env: false,
            extra: bad_profile,
        },
    );
    pair.check(
        "vault flag wins",
        &["list", "--vault", "{ROOT}"],
        Some("alpha"),
        no_env(bad_profile),
    );
    pair.check(
        "profile flag wins",
        &["list", "--profile", "p"],
        Some("alpha"),
        no_env(bad_profile),
    );
}

/// The paragraph Rust appends to the frozen `migrate` help page before the
/// hardening one (#1661, help_commands.rs `migrate_help`): the Go recording
/// predates `migrate pq`. It is cut, like the hardening paragraph, before the
/// comparison so every Go byte still compares.
const MIGRATE_PQ_ADDENDUM: &str = "\nPost-quantum transition:\n\
    'symvault migrate pq' re-encrypts every entry of a vault from X25519 to\n\
    hybrid mlkem768x25519 recipients. It writes a verified backup first,\n\
    keeps the old key in identity-legacy.age for reading older entries, and\n\
    supports '--dry-run' to preview. See docs/migration-pq.md.\n";

/// The closing paragraph Rust appends to the frozen `migrate` help page
/// (#1675, help_commands.rs `migrate_help`): the Go recording predates the
/// hidden hardening group. A `migrate` help page must carry it exactly once at
/// the end; it is cut before the comparison so every Go byte still compares.
const MIGRATE_HARDENING_ADDENDUM: &str = "\nHardening cutover:\n\
    A vault that has not finished the keychain hardening cutover refuses\n\
    product commands with 'hardening_migration_required' (exit 5). Inspect it\n\
    with 'symvault hardening status' and complete it with\n\
    'symvault hardening migrate' (see docs/migration-0.26.md).\n";

fn without_migrate_hardening_addendum<S: AsRef<str>>(args: &[&str], stdout: S) -> String {
    let stdout = stdout.as_ref();
    if args.first() == Some(&"migrate") && stdout.starts_with("Vault migration commands\n") {
        return stdout
            .strip_suffix(MIGRATE_HARDENING_ADDENDUM)
            .unwrap_or_else(|| panic!("migrate help lacks the #1675 addendum: {stdout:?}"))
            .strip_suffix(MIGRATE_PQ_ADDENDUM)
            .unwrap_or_else(|| panic!("migrate help lacks the #1661 addendum: {stdout:?}"))
            .to_owned();
    }
    stdout.to_owned()
}
