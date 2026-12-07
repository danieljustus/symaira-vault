//! The one Git policy for a vault repository: the explicit commit allow-list,
//! the credential-path deny-list, the quarantine directory and the
//! secret-bearing-config classifier (design §5.9.1; addendum r9.1 A1/A2/A4/A8;
//! V1 slice S15).
//!
//! Four surfaces must agree, so they read this module instead of re-spelling a
//! pattern list:
//!
//! - staging (`GitRepository::commit`) is **by allow-list**; `git add --all`
//!   without pathspecs is gone, so a rotation or device auto-commit can no
//!   longer sweep `config.yaml`, a conflict copy or runtime state into history
//!   (addendum A2, S0-1d);
//! - `DEFAULT_GITIGNORE` carries the same deny-list names as defence in depth
//!   (addendum A1/A3);
//! - the pre-push scan and `doctor` block a staged or outgoing deny-list path,
//!   a secret-bearing `config.yaml` and a remote URL with userinfo (S0-1c,
//!   S0-7);
//! - `sync migrate-config` untracks a deny-list path a legacy vault committed
//!   and keeps the working file (addendum A1).
//!
//! Only path names and key names ever leave this module. No function here
//! returns a value, a length, a digest or a prefix of one.

use std::fmt;

/// The vault-relative directory that holds conflict copies preserved by a pull
/// or a force pull (addendum r9.1 A4: quarantine instead of the tree root).
pub const QUARANTINE_DIR: &str = ".quarantine";

/// Why a path is not allowed into the repository, the index, an archive or a
/// push. The variants name the *class*, never the content.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DenyClass {
    /// `config.yaml`: configuration that the vault does not encrypt. A legacy
    /// vault may track it; `sync migrate-config` untracks it.
    Config,
    /// `config.yaml.pre-migration`: the plaintext copy the config-secret
    /// migration keeps until G6 deletes it (§5.9.2).
    ConfigPreMigration,
    /// A hand-made backup of a config document (`*.bak`).
    ConfigBackup,
    /// An MCP token or token store.
    Token,
    /// The value-gate limiter state (`.runtime-access.*`).
    RuntimeAccess,
    /// A migration journal (`.config-secret-migration.json`,
    /// `.hk-migration.json`), or any copy of one
    /// (`*.config-secret-migration*`).
    MigrationJournal,
    /// The re-encryption journal (`.reencrypt.journal`): a crash record that
    /// steers a recovery.
    ReencryptJournal,
    /// The presence-slot rotation journal and its lock (`.rotation.*`).
    Rotation,
    /// The persisted OAuth flow directory (`.oauth-pending/`).
    OAuthPending,
    /// Runtime state below `.symvault/` (device sessions, pairing artefacts)
    /// and the migration marker `.symvault-migrated`.
    SymvaultState,
    /// A previous or pending identity (`identity.age.prev`, `identity.age.new`,
    /// any `*.new`), and the decrypt-only key a post-quantum migration keeps
    /// (`identity-legacy.age`).
    IdentityVariant,
    /// A conflict copy (`config.conflict-<device>.yaml`, `item.conflict-x.age`).
    ConflictCopy,
    /// The quarantine directory itself.
    Quarantine,
    /// A lock file.
    Lock,
    /// The Git directory.
    GitDirectory,
    /// A log file.
    Log,
}

impl DenyClass {
    /// A stable, value-free label for messages and audit rows.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::ConfigPreMigration => "config-pre-migration",
            Self::ConfigBackup => "config-backup",
            Self::Token => "token",
            Self::RuntimeAccess => "runtime-access",
            Self::MigrationJournal => "migration-journal",
            Self::ReencryptJournal => "reencrypt-journal",
            Self::Rotation => "rotation",
            Self::OAuthPending => "oauth-pending",
            Self::SymvaultState => "symvault-state",
            Self::IdentityVariant => "identity-variant",
            Self::ConflictCopy => "conflict-copy",
            Self::Quarantine => "quarantine",
            Self::Lock => "lock",
            Self::GitDirectory => "git-directory",
            Self::Log => "log",
        }
    }
}

impl fmt::Display for DenyClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Normalises a vault-relative path for the policy: forward slashes, no
/// leading `./`, no leading `/`. Returns the path and its base name.
fn normalise(relative: &str) -> (String, String) {
    let forward = relative.replace('\\', "/");
    let trimmed = forward.trim_start_matches("./").trim_start_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed).to_owned();
    (trimmed.to_owned(), base)
}

/// The deny-list rule of design §5.9.1 plus the addendum r9.1 names.
///
/// The rule is structural: root artifacts are matched by their exact name, a
/// dotted prefix (`.rotation.`, `.runtime-access.`) by base name as well, and
/// everything else by its base name, so a copy of `config.yaml` in a
/// subdirectory is still a config document rather than an allow-listed entry,
/// and `sub/.runtime-access.json` is runtime state.
#[must_use]
pub fn deny_class(relative: &str) -> Option<DenyClass> {
    let (path, base) = normalise(relative);
    let (path, base) = (path.as_str(), base.as_str());
    if path.is_empty() {
        return None;
    }
    // Whole-directory members first: a file *inside* them is runtime state.
    // The same names are denied at any depth, because a nested copy of the
    // directory is the same state and must not be walked, archived or restored
    // (review S17-C2).
    for component in path.split('/') {
        for (prefix, class) in [
            (".git", DenyClass::GitDirectory),
            (QUARANTINE_DIR, DenyClass::Quarantine),
            (".symvault", DenyClass::SymvaultState),
            (".oauth-pending", DenyClass::OAuthPending),
            ("mcp-tokens", DenyClass::Token),
        ] {
            if component == prefix {
                return Some(class);
            }
        }
    }
    // Root artifacts by exact name. `config.yaml` is denied by its base name as
    // well; every other name here is a vault-root convention.
    match base {
        "config.yaml" | "config.yml" | "config.json" => return Some(DenyClass::Config),
        "config.yaml.pre-migration" => return Some(DenyClass::ConfigPreMigration),
        ".rotation.json" | ".rotation.lock" => return Some(DenyClass::Rotation),
        ".hk-migration.json" | ".config-secret-migration.json" => {
            return Some(DenyClass::MigrationJournal);
        }
        ".reencrypt.journal" => return Some(DenyClass::ReencryptJournal),
        ".symvault-migrated" | ".migrated" => return Some(DenyClass::SymvaultState),
        ".lock" => return Some(DenyClass::Lock),
        ".runtime-port" | ".quotas.json" => return Some(DenyClass::RuntimeAccess),
        "identity.age.prev" | "identity.age.new" | "identity-legacy.age" => {
            return Some(DenyClass::IdentityVariant);
        }
        _ => {}
    }
    // Any copy of the config-secret migration journal, including a rollback or
    // hand-made sibling (`.config-secret-migration.json.rollback`), and any copy
    // of the plaintext pre-migration config (`config.yaml.pre-migration.rollback`).
    if base.contains("config-secret-migration") {
        return Some(DenyClass::MigrationJournal);
    }
    if base.starts_with("config.yaml.pre-migration") {
        return Some(DenyClass::ConfigPreMigration);
    }
    if path.starts_with(".rotation.") || base.starts_with(".rotation.") {
        return Some(DenyClass::Rotation);
    }
    if path.starts_with(".runtime-access.") || base.starts_with(".runtime-access.") {
        return Some(DenyClass::RuntimeAccess);
    }
    // `mcp-token*` (design §5.9.1): the bearer token, a per-use copy beside it
    // and the JSON token store are one class. A name that only shares the prefix
    // is denied too — an archive or a push is not the place to discover that a
    // once-legacy variant was not covered.
    if base.starts_with("mcp-token") {
        return Some(DenyClass::Token);
    }
    if base.ends_with(".token") {
        return Some(DenyClass::Token);
    }
    if base.ends_with(".bak") || base.ends_with(".orig") || base.ends_with(".rej") {
        return Some(DenyClass::ConfigBackup);
    }
    if base.ends_with(".new") {
        return Some(DenyClass::IdentityVariant);
    }
    if is_conflict_copy_name(base) {
        return Some(DenyClass::ConflictCopy);
    }
    if base.ends_with(".lock") {
        return Some(DenyClass::Lock);
    }
    if base.ends_with(".log") {
        return Some(DenyClass::Log);
    }
    None
}

/// Whether a vault-relative path is on the credential-path deny-list.
#[must_use]
pub fn is_denied(relative: &str) -> bool {
    deny_class(relative).is_some()
}

/// The deny class of `relative` or of any of its parent components.
///
/// [`deny_class`] classifies a path as a whole; a backup walk and a restore also
/// have to refuse a *descendant* of a denied directory (`entries/.symvault/x`)
/// and prune the directory itself, which is why every component prefix is
/// classified too (review S17-C1/C2).
#[must_use]
pub fn deny_class_any_component(relative: &str) -> Option<DenyClass> {
    let (path, _) = normalise(relative);
    if path.is_empty() {
        return None;
    }
    let mut prefix = String::new();
    for component in path.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(component);
        if let Some(class) = deny_class(&prefix) {
            return Some(class);
        }
    }
    deny_class(&path)
}

/// Whether a vault-relative path is the vault's own config document.
///
/// The **root** document only: `backup --include-config` admits it and
/// `restore --with-config` writes it (design §5.9.1, slice S17), so both read
/// this function instead of spelling the name again. A `config.yaml` in a
/// subdirectory is not the vault's configuration; the deny-list still classifies
/// it as [`DenyClass::Config`], so it can never be staged, pushed or backed up.
#[must_use]
pub fn is_config_document(relative: &str) -> bool {
    let (path, _) = normalise(relative);
    path == "config.yaml"
}

/// Whether a vault-relative path is an agent token store: `mcp-token*` at the
/// vault root — the bearer token, a copy beside it and the JSON store —
/// including the `mcp-tokens/` subtree.
///
/// These are the members an opt-in backup adds and `restore --with-secrets`
/// writes (design §5.9.1, slice S17). A `*.token` file stays out of the class:
/// the design admits `mcp-token*`, not every token-shaped name.
#[must_use]
pub fn is_agent_token_store(relative: &str) -> bool {
    normalise(relative).0.starts_with("mcp-token")
}

/// Whether a base name is a conflict copy (`*.conflict` or `*.conflict-<device>`).
///
/// The marker is the extension of the shadowed file, exactly as
/// `conflict_copy_path` builds it: `item.conflict-laptop.age` shadows
/// `item.age`, and `config.conflict-unknown.yaml` shadows `config.yaml`.
#[must_use]
pub fn is_conflict_copy_name(base: &str) -> bool {
    base.contains(".conflict") && base.find(".conflict").is_some_and(|index| index > 0)
}

/// The root members a vault commit may carry (design §5.9.1: staging is by
/// allow-list).
///
/// Directory members name a whole subtree; the deny-list still wins inside it,
/// so `entries/x.age` is allowed while `entries/x.conflict-dev.age` is not.
/// `.gitignore` is a member because the ignore rules are the defence-in-depth
/// control that has to travel with the repository, and it carries no value.
const COMMIT_ALLOW_ROOTS: [&str; 3] = ["entries", "versions", "templates"];

/// Whether a vault-relative path may be staged into a commit.
///
/// The members are the encrypted content plus the control files that have to
/// travel with the repository, and the rule also admits a bare `*.age` file
/// outside `entries/`, **at any depth**: a pre-v4 vault stores an entry at its
/// ascii path plus `.age` (`Store::entry_candidates` reads both layouts), so a
/// nested entry path `legacy/banking` is `legacy/banking.age` in that layout.
/// Narrowing the rule to the vault root would silently stop committing a nested
/// legacy entry; the file is still ciphertext and the deny-list still wins, so
/// `identity.age.prev`, a conflict copy, a token store and runtime state are
/// refused in either layout. The deny-list also runs first, so a plaintext
/// `legacy/notes.txt` stays refused.
#[must_use]
pub fn is_commit_allowed(relative: &str) -> bool {
    let (path, _) = normalise(relative);
    let (path, base) = (path.as_str(), path.rsplit('/').next().unwrap_or(""));
    if path.is_empty() || is_denied(path) {
        return false;
    }
    // A staged path is always inside the vault: a `..` component or an empty
    // one is refused before any other rule can admit it.
    if path
        .split('/')
        .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return false;
    }
    if matches!(path, "identity.age" | "manifest.age" | ".gitignore") {
        return true;
    }
    if base.ends_with(".age") {
        return true;
    }
    match path.split('/').next() {
        Some(first) => {
            COMMIT_ALLOW_ROOTS.contains(&first)
                && path.len() > first.len()
                && path.as_bytes()[first.len()] == b'/'
        }
        None => false,
    }
}

/// The ignore lines that carry the deny-list into `.gitignore` (addendum A1).
///
/// Keep in sync with [`deny_class`]: the contract test asserts every snippet
/// this list names is classified as denied.
pub const DENY_GITIGNORE_LINES: &[&str] = &[
    "config.yaml",
    "config.yaml.pre-migration",
    "mcp-token",
    "mcp-token.*",
    "mcp-tokens.json",
    "mcp-tokens/",
    "*.token",
    ".runtime-access.*",
    ".runtime-port",
    ".hk-migration.json",
    ".config-secret-migration.json",
    "*.config-secret-migration*",
    ".reencrypt.journal",
    ".migrated",
    ".quotas.json",
    ".rotation.*",
    ".oauth-pending/",
    "identity.age.prev",
    "identity.age.new",
    "*.new",
    "*.conflict-*",
    ".quarantine/",
    ".symvault/",
    ".symvault-migrated",
    "*.bak",
    ".lock",
];

/// The quarantine path a preserved local copy is written to: the same relative
/// shape below `.quarantine/`, so two identically named entries in different
/// directories cannot collide (addendum A4).
#[must_use]
pub fn quarantine_relative(relative: &str) -> String {
    let (path, _) = normalise(relative);
    format!("{QUARANTINE_DIR}/{path}")
}

/// The vault-relative path a quarantine member shadows, when it is one.
#[must_use]
pub fn strip_quarantine(relative: &str) -> Option<&str> {
    let rest = relative.strip_prefix(QUARANTINE_DIR)?;
    let rest = rest.strip_prefix('/')?;
    (!rest.is_empty()).then_some(rest)
}

/// Whether an incoming change of this path must be refused instead of written
/// into the worktree (§5.9.1: "pulls of secret-bearing or token changes").
///
/// A deny-list path without a value (`config.yaml` with references only, a
/// journal, a lock) is not refused: it is ignored, not dangerous.
#[must_use]
pub fn refuses_incoming_change(relative: &str, config_secret_bearing: bool) -> bool {
    match deny_class(relative) {
        Some(DenyClass::Config) => config_secret_bearing,
        Some(
            DenyClass::ConfigPreMigration
            | DenyClass::Token
            | DenyClass::IdentityVariant
            | DenyClass::ConflictCopy,
        ) => true,
        _ => false,
    }
}

/// The secret-bearing leaf keys of a `config.yaml` that hold a plaintext value.
///
/// A thin projection of the one whole-document traversal every other consumer
/// uses (`symvault_core::config_secrets::plaintext_keys`; review S18-C3/S18-F1):
/// the same leaves `config list` masks and the migration moves — sequences of
/// provider objects and secret-valued lists included. The Git history,
/// outgoing, pre-push and incoming scans therefore cannot call a document clean
/// that the other surfaces call secret-bearing.
///
/// A `symvault://` reference is not a secret (§5.9.2), and an empty scalar is
/// not a value. Returns dotted key paths only — never a value, never a length —
/// sorted and deduplicated. A document that cannot be read or parsed **or that
/// holds a construct outside the classifier's allow-list** (a complex, tagged
/// or typed mapping key, `!!set`/`!!pairs`/`!!omap`, a tag that does not match
/// its node; review S18-F6/F7/F8) returns `None`, which callers treat as
/// "cannot prove it is clean" and therefore as secret-bearing (fail closed).
#[must_use]
pub fn secret_bearing_config_keys(bytes: &[u8]) -> Option<Vec<String>> {
    let mut keys = symvault_core::config_secrets::plaintext_keys(bytes).ok()?;
    keys.sort();
    keys.dedup();
    Some(keys)
}

#[cfg(test)]
mod tests {
    use super::{
        DENY_GITIGNORE_LINES, DenyClass, deny_class, deny_class_any_component,
        is_agent_token_store, is_commit_allowed, is_config_document, is_conflict_copy_name,
        is_denied, quarantine_relative, refuses_incoming_change, secret_bearing_config_keys,
        strip_quarantine,
    };

    /// The two classes a backup can add opt-in (slice S17) must be the deny-list
    /// classes, or the archive and the push refusal would disagree about what a
    /// config document or a token store is.
    #[test]
    fn the_opt_in_classes_agree_with_the_deny_list() {
        for path in ["config.yaml", "./config.yaml", ".\\config.yaml"] {
            assert!(is_config_document(path), "{path}");
            assert_eq!(deny_class(path), Some(DenyClass::Config), "{path}");
        }
        // A nested config is not the vault's document but is still denied.
        assert!(!is_config_document("nested/config.yaml"));
        assert_eq!(deny_class("nested/config.yaml"), Some(DenyClass::Config));
        // The pre-migration copy holds plaintext for as long as it exists and is
        // never an opt-in member.
        assert!(!is_config_document("config.yaml.pre-migration"));
        assert_eq!(
            deny_class("config.yaml.pre-migration"),
            Some(DenyClass::ConfigPreMigration)
        );

        for path in [
            "mcp-token",
            "mcp-token.work",
            "mcp-token-work",
            "mcp-tokens.json",
            "mcp-tokens",
            "mcp-tokens/secondary.json",
        ] {
            assert!(is_agent_token_store(path), "{path}");
            assert_eq!(deny_class(path), Some(DenyClass::Token), "{path}");
        }
        // Root-only: a token copy in a subdirectory is not an opt-in member but
        // is still denied, so it can never be staged, pushed or archived.
        assert!(!is_agent_token_store("sub/mcp-token.work"));
        assert_eq!(deny_class("sub/mcp-token.work"), Some(DenyClass::Token));
        for path in ["api.token", "entries/a.age", "identity.age", "tokens.json"] {
            assert!(!is_agent_token_store(path), "{path}");
        }
    }

    #[test]
    fn every_gitignore_deny_line_is_classified_as_denied() {
        // The ignore rules are defence in depth: each one must also be denied by
        // the code, otherwise the two lists can drift apart silently.
        for line in DENY_GITIGNORE_LINES {
            let sample = line
                .trim_end_matches('/')
                .replace('*', "sample")
                .replace(".*", ".sample");
            let sample = if sample == "mcp-token.sample" {
                "mcp-token.abc".to_owned()
            } else {
                sample
            };
            assert!(
                is_denied(&sample),
                "ignore line {line:?} is not denied by the policy (sample {sample:?})"
            );
        }
    }

    #[test]
    fn the_deny_list_covers_every_documented_name() {
        for (path, expected) in [
            ("config.yaml", DenyClass::Config),
            ("config.yaml.pre-migration", DenyClass::ConfigPreMigration),
            ("mcp-token", DenyClass::Token),
            ("mcp-token.mac", DenyClass::Token),
            ("mcp-tokens.json", DenyClass::Token),
            ("mcp-tokens/abc.json", DenyClass::Token),
            ("github.token", DenyClass::Token),
            (".runtime-access.json", DenyClass::RuntimeAccess),
            (".runtime-port", DenyClass::RuntimeAccess),
            // Review S15-M4: the dotted prefixes are base-name scoped like
            // `config.yaml` and `*.token`, so a nested copy is denied too.
            ("sub/.runtime-access.json", DenyClass::RuntimeAccess),
            ("sub/.runtime-access.lock", DenyClass::RuntimeAccess),
            ("sub/.rotation.json", DenyClass::Rotation),
            ("sub/.rotation.lock", DenyClass::Rotation),
            (".hk-migration.json", DenyClass::MigrationJournal),
            (".config-secret-migration.json", DenyClass::MigrationJournal),
            (".rotation.json", DenyClass::Rotation),
            (".rotation.lock", DenyClass::Rotation),
            (".oauth-pending/flow.json", DenyClass::OAuthPending),
            (".symvault/device-sessions.json", DenyClass::SymvaultState),
            (".symvault-migrated", DenyClass::SymvaultState),
            ("identity.age.prev", DenyClass::IdentityVariant),
            ("identity.age.new", DenyClass::IdentityVariant),
            // ADR 0005 (#1661): the decrypt-only key a migrated vault keeps.
            ("identity-legacy.age", DenyClass::IdentityVariant),
            ("config.conflict-unknown.yaml", DenyClass::ConflictCopy),
            ("entries/login.conflict-laptop.age", DenyClass::ConflictCopy),
            (".quarantine/config.yaml", DenyClass::Quarantine),
            (".lock", DenyClass::Lock),
            ("config.yaml.bak", DenyClass::ConfigBackup),
            (".git/config", DenyClass::GitDirectory),
        ] {
            assert_eq!(deny_class(path), Some(expected), "{path}");
        }
    }

    #[test]
    fn the_allow_list_admits_only_vault_content() {
        for allowed in [
            "identity.age",
            "manifest.age",
            ".gitignore",
            "entries/github.age",
            "entries/team/aws.age",
            "versions/0001.age",
            "templates/meeting.age",
        ] {
            assert!(is_commit_allowed(allowed), "{allowed}");
        }
        // A legacy (pre-v4) vault keeps its entries at their ascii path in the
        // vault root; those are content, not control files.
        assert!(is_commit_allowed("legacy/banking.age"));
        for denied in [
            "config.yaml",
            "entries/login.conflict-laptop.age",
            "entries/../config.yaml",
            "../outside.age",
            "desktop/notes.txt",
            ".quarantine/config.conflict-unknown.yaml",
            "identity.age.prev",
            "identity.age.new",
            "identity-legacy.age",
            "entries",
        ] {
            assert!(!is_commit_allowed(denied), "{denied}");
        }
    }

    #[test]
    fn the_config_classifier_follows_the_one_leaf_rule() {
        let document = b"security:\n  value_approval: off\nmcp:\n  perplexity:\n    api_key: 'p-123'\n    base_url: https://example.test\n  openai:\n    api_key: symvault://_config/openai/api_key#credential\n  tokens_ttl: 10m\nvault:\n  last_rotated: 2026-01-01T00:00:00Z\n";
        assert_eq!(
            secret_bearing_config_keys(document),
            Some(vec!["mcp.perplexity.api_key".to_owned()])
        );
        // A reference and an empty scalar are not secrets.
        assert_eq!(
            secret_bearing_config_keys(b"mcp:\n  openai:\n    api_key: symvault://x/y#z\n"),
            Some(Vec::new())
        );
        assert_eq!(
            secret_bearing_config_keys(b"mcp:\n  openai:\n    api_key: ''\n"),
            Some(Vec::new())
        );
        // An unparsable document cannot be proven clean.
        assert_eq!(secret_bearing_config_keys(b"agents: [\n"), None);
        assert_eq!(secret_bearing_config_keys(&[0xff, 0xfe]), None);
        // Review S18-F6/F7/F8: a shape outside the classifier's allow-list is
        // not a leaf set the scan may call clean. A complex, tagged or typed
        // mapping key, `!!set`/`!!pairs`/`!!omap`, `!!binary` and a standard
        // tag that does not match its node are all "cannot prove clean".
        for document in [
            b"mcp:\n  ? [provider, primary]\n  : {token: p-1}\n".as_slice(),
            b"mcp: {? [provider, primary]: {token: p-1}}\n".as_slice(),
            b"mcp:\n  !custom token: p-1\n".as_slice(),
            b"mcp:\n  !!int 1: p-1\n".as_slice(),
            b"mcp:\n  7: p-1\n".as_slice(),
            b"anchor: &k shared\nmcp:\n  ? *k\n  : p-1\n".as_slice(),
            b"api_keys: !!set\n  p-1:\n".as_slice(),
            b"api_keys: !!pairs\n  - p-1: null\n".as_slice(),
            b"api_keys: !!omap\n  - p-1: null\n".as_slice(),
            b"api_keys: !!binary cC0x\n".as_slice(),
            b"api_key: !!str {nested: p-1}\n".as_slice(),
            b"api_key: !!str\n  nested: p-1\n".as_slice(),
            b"api_key: !!seq {nested: p-1}\n".as_slice(),
            b"api_key: !!map [p-1]\n".as_slice(),
            b"mcp:\n  <<: {token: p-1}\n".as_slice(),
        ] {
            assert_eq!(
                secret_bearing_config_keys(document),
                None,
                "{}",
                String::from_utf8_lossy(document)
            );
        }
        // Review S18-F1: the projection is the one sequence-aware traversal, so a
        // sequence of provider objects and a secret-valued list are named.
        assert_eq!(
            secret_bearing_config_keys(
                b"mcp:\n  providers:\n    - api_key: p-one\n  rotation:\n    secret:\n      - p-two\n"
            ),
            Some(vec![
                "mcp.providers.0.api_key".to_owned(),
                "mcp.rotation.secret.0".to_owned(),
            ])
        );
        // A list of references stays clean: structure is not a value.
        assert_eq!(
            secret_bearing_config_keys(
                b"mcp:\n  rotation:\n    secret:\n      - symvault://x/y#z\n"
            ),
            Some(Vec::new())
        );
        // Review S18-F2: a plural secret name classifies its leaves exactly as
        // the singular does, and a plural of a non-secret name does not.
        assert_eq!(
            secret_bearing_config_keys(
                b"mcp:\n  api_keys:\n    - p-two\n  perplexity:\n    credentials: p-three\nhosts:\n  - one.example.invalid\n"
            ),
            Some(vec![
                "mcp.api_keys.0".to_owned(),
                "mcp.perplexity.credentials".to_owned(),
            ])
        );
    }

    #[test]
    fn a_quarantine_path_round_trips() {
        assert_eq!(
            quarantine_relative("config.yaml"),
            ".quarantine/config.yaml"
        );
        assert_eq!(
            quarantine_relative("entries/login.age"),
            ".quarantine/entries/login.age"
        );
        assert_eq!(
            strip_quarantine(".quarantine/entries/login.age"),
            Some("entries/login.age")
        );
        assert_eq!(strip_quarantine(".quarantine"), None);
        assert_eq!(strip_quarantine("entries/login.age"), None);
    }

    #[test]
    fn conflict_copy_names_need_a_shadowed_base() {
        assert!(is_conflict_copy_name("config.conflict-unknown.yaml"));
        assert!(is_conflict_copy_name("item.conflict-dev.age"));
        assert!(!is_conflict_copy_name(".conflict-dev"));
        assert!(!is_conflict_copy_name("config.yaml"));
    }

    #[test]
    fn an_incoming_change_is_refused_only_when_it_carries_a_secret() {
        assert!(refuses_incoming_change("mcp-tokens.json", false));
        assert!(refuses_incoming_change("identity.age.prev", false));
        assert!(refuses_incoming_change("config.yaml", true));
        assert!(!refuses_incoming_change("config.yaml", false));
        assert!(!refuses_incoming_change(".rotation.json", true));
        assert!(!refuses_incoming_change("entries/login.age", false));
    }

    #[test]
    fn windows_separators_are_normalised() {
        assert_eq!(
            deny_class(".symvault\\device-sessions.json"),
            Some(DenyClass::SymvaultState)
        );
        assert!(is_denied("config.yaml"));
        assert_eq!(deny_class(""), None);
    }

    /// Review S17-C1/C2: the state and steering files a restore must never
    /// plant and a backup must never carry are one class each, at any depth.
    #[test]
    fn every_state_and_steering_file_is_denied_at_any_depth() {
        for (path, expected) in [
            (".config-secret-migration.json", DenyClass::MigrationJournal),
            (
                ".config-secret-migration.json.rollback",
                DenyClass::MigrationJournal,
            ),
            (
                "config.yaml.pre-migration.rollback",
                DenyClass::ConfigPreMigration,
            ),
            (
                "versions/.config-secret-migration.json",
                DenyClass::MigrationJournal,
            ),
            ("config.yaml.pre-migration", DenyClass::ConfigPreMigration),
            (".hk-migration.json", DenyClass::MigrationJournal),
            (".reencrypt.journal", DenyClass::ReencryptJournal),
            ("entries/.reencrypt.journal", DenyClass::ReencryptJournal),
            (".runtime-access.json", DenyClass::RuntimeAccess),
            (".runtime-access.lock", DenyClass::RuntimeAccess),
            (".quotas.json", DenyClass::RuntimeAccess),
            (".symvault-migrated", DenyClass::SymvaultState),
            (".migrated", DenyClass::SymvaultState),
            (".rotation.json", DenyClass::Rotation),
            (".rotation.lock", DenyClass::Rotation),
            (".oauth-pending/flow.json", DenyClass::OAuthPending),
            (".quarantine/config.yaml", DenyClass::Quarantine),
            (".git/config", DenyClass::GitDirectory),
            (
                "entries/.symvault/device-sessions.json",
                DenyClass::SymvaultState,
            ),
            ("templates/.quarantine/item.age", DenyClass::Quarantine),
        ] {
            assert_eq!(deny_class(path), Some(expected), "{path}");
            assert_eq!(deny_class_any_component(path), Some(expected), "{path}");
        }
        // Vault content stays unclassified.
        for allowed in ["entries/login.age", "versions/0001.age", "identity.age"] {
            assert_eq!(deny_class(allowed), None, "{allowed}");
            assert_eq!(deny_class_any_component(allowed), None, "{allowed}");
        }
        // A denied directory prunes its subtree even when the leaf is ordinary.
        assert_eq!(
            deny_class_any_component("entries/.quarantine/notes.txt"),
            Some(DenyClass::Quarantine)
        );
    }
}
