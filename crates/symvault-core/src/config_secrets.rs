#![deny(unsafe_code)]

//! Config-secret migration contracts (design §5.9.2, §5.9.2a; slice S18).
//!
//! A `symvault://` reference is what `config.yaml` keeps after the automatic
//! migration; the value itself lives in a vault entry under the reserved
//! `_config/` prefix. This module holds the parts of that contract that must be
//! identical on every surface and testable without a vault:
//!
//! - the reference form `symvault://_config/<provider>/<leaf>#credential` and
//!   the reserved entry prefix the user-facing writers refuse;
//! - the key classifier's application to a whole document
//!   ([`plaintext_candidates`]), which names the keys but never returns them
//!   unless the caller asked for the value-bearing [`Candidate`];
//! - the journal document ([`Journal`]) and the pure resume decision
//!   ([`decide`]) of §5.9.2a, so the state machine is pinned by table tests
//!   rather than by filesystem probes;
//! - the atomic-rewrite helper that turns each migrated value into its
//!   reference.
//!
//! Nothing here reads a vault, prompts, decrypts or prints a value. The
//! execution of G0–G7 lives in the CLI (`config_secret_migration`), which owns
//! the store, the write lock and the identity.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// The scheme of a config reference value.
pub const REFERENCE_PREFIX: &str = "symvault://";
/// The reserved entry prefix: user writers (`set`, `create`) refuse it.
pub const RESERVED_ENTRY_PREFIX: &str = "_config/";
/// The field a migrated config value is stored in (design §5.9.2).
pub const CREDENTIAL_FIELD: &str = "credential";
/// The journal file name inside the vault.
pub const JOURNAL_FILE: &str = ".config-secret-migration.json";
/// The plaintext copy kept next to the rewritten config until G6.
pub const PRE_MIGRATION_FILE: &str = "config.yaml.pre-migration";
/// The config file name inside the vault directory.
pub const CONFIG_FILE: &str = "config.yaml";
/// Schema of the journal document.
pub const JOURNAL_SCHEMA: u32 = 1;
/// Deepest provider path the entry form addresses (`_config/a/b/c/<leaf>`).
const MAX_PROVIDER_SEGMENTS: usize = 3;
/// Longest entry-path segment the generator writes.
const MAX_SEGMENT_LEN: usize = 64;

/// The reason code for a config reference that resolves to nothing.
pub const REFERENCE_UNRESOLVED: &str = "config_reference_unresolved";
/// The reason code for an entry that already holds a different value.
pub const SECRET_CONFLICT: &str = "config_secret_conflict";
/// The reason code for a config that is neither the old nor the new document.
pub const MIGRATION_CONFLICT: &str = "config_migration_conflict";
/// The reason code for a `config_rewritten` journal without a rollback copy.
pub const ROLLBACK_UNAVAILABLE: &str = "config_secret_rollback_unavailable";

/// A parsed `symvault://_config/<provider>/<leaf>#<field>` reference.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConfigSecretRef {
    /// Entry path below `_config/` (for example `_config/perplexity/api_key`).
    pub path: String,
    /// Field inside that entry (`credential`).
    pub field: String,
}

/// Why a value is not a usable reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigSecretRefError {
    /// The value does not carry the `symvault://` scheme.
    NotAReference,
    /// The path is empty, has an empty component or leaves `_config/`.
    InvalidPath(String),
    /// The `#field` part is missing or empty.
    MissingField,
}

impl fmt::Display for ConfigSecretRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAReference => write!(f, "not a symvault:// reference"),
            Self::InvalidPath(path) => write!(f, "invalid config reference path: {path}"),
            Self::MissingField => write!(f, "config reference has no #field component"),
        }
    }
}

impl std::error::Error for ConfigSecretRefError {}

impl ConfigSecretRef {
    /// Parses a reference value.
    ///
    /// # Errors
    ///
    /// [`ConfigSecretRefError`] for a value without the scheme, an empty or
    /// escaping path, or a missing field.
    pub fn parse(value: &str) -> Result<Self, ConfigSecretRefError> {
        let rest = value
            .strip_prefix(REFERENCE_PREFIX)
            .ok_or(ConfigSecretRefError::NotAReference)?;
        let (path, field) = rest
            .split_once('#')
            .ok_or(ConfigSecretRefError::MissingField)?;
        if field.is_empty() || field.contains(['#', '/']) {
            return Err(ConfigSecretRefError::MissingField);
        }
        if !path.starts_with(RESERVED_ENTRY_PREFIX)
            || path
                .split('/')
                .any(|component| component.is_empty() || component == "." || component == "..")
            || path.chars().any(|character| u32::from(character) < 0x20)
        {
            return Err(ConfigSecretRefError::InvalidPath(path.to_owned()));
        }
        Ok(Self {
            path: path.to_owned(),
            field: field.to_owned(),
        })
    }

    /// Renders the reference in its canonical form.
    #[must_use]
    pub fn to_reference(&self) -> String {
        format!("{REFERENCE_PREFIX}{}#{}", self.path, self.field)
    }
}

impl fmt::Display for ConfigSecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_reference())
    }
}

/// Whether a config value is a `symvault://` reference.
///
/// Only the scheme is checked here: a malformed reference must still be
/// recognised as "not a plaintext secret" so the migration never overwrites it
/// with a new value, and the resolver refuses it as `config_reference_unresolved`.
#[must_use]
pub fn is_reference(value: &str) -> bool {
    value.starts_with(REFERENCE_PREFIX)
}

/// Whether an entry path belongs to the reserved `_config/` namespace.
#[must_use]
pub fn is_reserved_entry_path(path: &str) -> bool {
    path.replace('\\', "/").starts_with(RESERVED_ENTRY_PREFIX)
}

/// One config leaf that must move into the vault.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Dotted config key (`mcp.perplexity.api_key`).
    pub key: String,
    /// Target entry path (`_config/perplexity/api_key`).
    pub path: String,
    /// Target field (`credential`).
    pub field: &'static str,
    /// The plaintext value, wiped on drop.
    pub value: Zeroizing<String>,
}

impl Candidate {
    /// The reference that replaces the plaintext value.
    #[must_use]
    pub fn reference(&self) -> String {
        ConfigSecretRef {
            path: self.path.clone(),
            field: self.field.to_owned(),
        }
        .to_reference()
    }
}

/// Sanitises one path segment: entry paths may carry any byte above 0x1f, but a
/// generated name must stay stable, readable and free of `/`, `.` and `#`.
fn segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SEGMENT_LEN));
    for character in raw.chars() {
        let safe = character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.');
        out.push(if safe { character } else { '_' });
        if out.len() >= MAX_SEGMENT_LEN {
            break;
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        out.push('_');
    }
    out
}

/// The entry path of one config key: `_config/<provider>/<leaf>`.
///
/// The provider is the dotted path without the leaf and without a leading
/// `mcp.`, so `mcp.perplexity.api_key` becomes `_config/perplexity/api_key` and
/// a top-level `token` becomes `_config/token`. A deeper provider keeps its last
/// three segments.
#[must_use]
pub fn entry_path_for(key: &str) -> String {
    let mut parts: Vec<&str> = key.split('.').filter(|part| !part.is_empty()).collect();
    let leaf = parts.pop().unwrap_or_default();
    if parts.first() == Some(&"mcp") {
        parts.remove(0);
    }
    let mut path = String::from(RESERVED_ENTRY_PREFIX);
    let keep = parts.len().saturating_sub(MAX_PROVIDER_SEGMENTS);
    for part in parts.iter().skip(keep) {
        path.push_str(&segment(part));
        path.push('/');
    }
    path.push_str(&segment(leaf));
    path
}

/// One scalar leaf the classifier found under a secret-bearing name.
#[derive(Clone, Debug)]
pub struct SecretLeaf {
    /// Dotted path of the leaf. A sequence element carries its index
    /// (`mcp.providers.0.api_key`), which `yaml_edit` (and therefore every
    /// rewriter) addresses the same way.
    pub key: String,
    /// The entry path the migration would use for this leaf.
    pub path: String,
    /// What the leaf holds.
    pub kind: LeafKind,
    /// The scalar text, wiped on drop; `None` for a non-string scalar.
    pub value: Option<Zeroizing<String>>,
}

/// What a secret-bearing leaf holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafKind {
    /// A non-empty plaintext string that is not a `symvault://` reference: the
    /// one kind the migration moves into the vault.
    Plaintext,
    /// Any other scalar (number, bool, timestamp) under a secret-bearing name.
    /// The migration does not move it — only a string can hold a reference —
    /// but `config list` must still not print it.
    OtherScalar,
    /// A `symvault://` reference: structure, not a value.
    Reference,
    /// An empty string or a null.
    Blank,
}

impl LeafKind {
    /// Whether printing this leaf would disclose a value.
    #[must_use]
    pub const fn discloses_a_value(self) -> bool {
        matches!(self, Self::Plaintext | Self::OtherScalar)
    }
}

fn leaf_of(key: &str, value: Option<String>, kind: LeafKind) -> SecretLeaf {
    SecretLeaf {
        path: entry_path_for(key),
        key: key.to_owned(),
        kind,
        value: value.map(Zeroizing::new),
    }
}

fn scalar_leaf(key: &str, value: &serde_yaml_ng::Value) -> SecretLeaf {
    match untag(value) {
        serde_yaml_ng::Value::String(text) if is_reference(text) => {
            leaf_of(key, None, LeafKind::Reference)
        }
        serde_yaml_ng::Value::String(text) if text.is_empty() => {
            leaf_of(key, None, LeafKind::Blank)
        }
        serde_yaml_ng::Value::String(text) => leaf_of(key, Some(text.clone()), LeafKind::Plaintext),
        serde_yaml_ng::Value::Null => leaf_of(key, None, LeafKind::Blank),
        // No text is kept for a non-string scalar: nothing consumes it, and
        // the masker only needs to know that the leaf discloses a value.
        _ => leaf_of(key, None, LeafKind::OtherScalar),
    }
}

/// The value a tag wraps (review S18-F5).
///
/// `serde_yaml_ng` resolves the standard tags (`!!seq`, `!!map`, `!!str`, …)
/// into the plain node and keeps only an application tag (`!custom`) as a
/// [`serde_yaml_ng::Value::Tagged`] wrapper. A tag describes the node, it does
/// not change what the node holds, so every consumer treats the wrapped value as
/// the leaf: `!custom [k]` is the same list of values `[k]` is, and
/// `!custom p-canary` is the same plaintext `p-canary` is. Nested tags are
/// unwrapped one at a time.
fn untag(mut value: &serde_yaml_ng::Value) -> &serde_yaml_ng::Value {
    while let serde_yaml_ng::Value::Tagged(tagged) = value {
        value = &tagged.value;
    }
    value
}

/// Every secret-bearing leaf of a config document, in document order.
///
/// One traversal for every consumer (review S18-C3): the migration's candidate
/// set, `config list`'s mask and the backup classifier all walk the same tree,
/// so a value cannot be visible to one and invisible to another. It descends
/// mappings and sequences alike:
///
/// - a scalar under a secret-bearing name is a leaf;
/// - a sequence under a secret-bearing name is a list of *values*, so each
///   scalar element is a leaf (`api_keys: [a, b]` ⇒ `api_keys.0`, `api_keys.1`);
/// - a mapping is descended and its own names decide
///   (`mcp.perplexity.api_key`, and `providers: [{api_key: …}]` ⇒
///   `providers.0.api_key`).
///
/// A tag is not a shape (review S18-F5): `!!seq`/`!!map` and an application tag
/// are unwrapped with [`untag`], so `api_keys: !custom [k]` is the same list of
/// leaves `api_keys: [k]` is and a tagged scalar is the scalar it holds. An
/// alias is read as the anchored value it names, which is what this traversal
/// and `serde_yaml_ng` both see (the alias itself is never printed by
/// `config get`, which shows the alias name).
///
/// # Errors
///
/// A document that is not UTF-8 or does not parse yields the cause; the caller
/// refuses rather than acting on a document it cannot read completely.
pub fn secret_leaves(bytes: &[u8]) -> Result<Vec<SecretLeaf>, String> {
    use serde_yaml_ng::Value;

    fn walk_mapping(mapping: &serde_yaml_ng::Mapping, prefix: &str, out: &mut Vec<SecretLeaf>) {
        for (key, child) in mapping {
            let Some(name) = key.as_str() else {
                continue;
            };
            let dotted = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}.{name}")
            };
            let secret = crate::config::leaf_is_secret_bearing(name);
            match untag(child) {
                Value::Mapping(mapping) => walk_mapping(mapping, &dotted, out),
                Value::Sequence(sequence) => walk_sequence(sequence, &dotted, secret, out),
                scalar => {
                    if secret {
                        out.push(scalar_leaf(&dotted, scalar));
                    }
                }
            }
        }
    }

    fn walk_sequence(sequence: &[Value], prefix: &str, secret: bool, out: &mut Vec<SecretLeaf>) {
        for (index, item) in sequence.iter().enumerate() {
            let dotted = format!("{prefix}.{index}");
            match untag(item) {
                Value::Mapping(mapping) => walk_mapping(mapping, &dotted, out),
                Value::Sequence(nested) => walk_sequence(nested, &dotted, secret, out),
                scalar => {
                    // Only a sequence the *key* made secret is a list of
                    // values; a list of base URLs stays printable.
                    if secret {
                        out.push(scalar_leaf(&dotted, scalar));
                    }
                }
            }
        }
    }

    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let document: Value = serde_yaml_ng::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    let mut out = Vec::new();
    if let Value::Mapping(mapping) = &document {
        walk_mapping(mapping, "", &mut out);
    }
    Ok(out)
}

/// Every plaintext secret-bearing leaf that still has to move into the vault.
///
/// A leaf is a candidate when [`crate::config::leaf_is_secret_bearing`] matches
/// its name and its value is a non-empty string that is not already a
/// `symvault://` reference.
///
/// # Errors
///
/// As [`secret_leaves`].
pub fn plaintext_candidates(bytes: &[u8]) -> Result<Vec<Candidate>, String> {
    Ok(secret_leaves(bytes)?
        .into_iter()
        .filter(|leaf| leaf.kind == LeafKind::Plaintext)
        .map(|leaf| Candidate {
            key: leaf.key,
            path: leaf.path,
            field: CREDENTIAL_FIELD,
            value: leaf.value.unwrap_or_else(|| Zeroizing::new(String::new())),
        })
        .collect())
}

/// The dotted keys the masker must replace, without values.
///
/// # Errors
///
/// As [`secret_leaves`].
pub fn disclosing_keys(bytes: &[u8]) -> Result<Vec<String>, String> {
    Ok(secret_leaves(bytes)?
        .into_iter()
        .filter(|leaf| leaf.kind.discloses_a_value())
        .map(|leaf| leaf.key)
        .collect())
}

/// Whether one requested dotted path reads a secret-bearing value.
///
/// `config get` asks this about the exact path an operator typed. The answer is
/// derived from [`disclosing_keys`] — the same leaf set `config list` masks, the
/// migration rewrites and the Git scans report — so the classification follows
/// the **resolved leaf's position**, not the requested string's final segment
/// (review S18-F4). A path that names a secret leaf (`api_keys.0`,
/// `credentials.1.token`, `rotation.secret.0`) discloses a value, and so does a
/// path that selects a whole secret-bearing subtree (`api_keys`, `mcp`).
///
/// A non-secret plural element (`hosts.0`) and a numeric *mapping* key
/// (`counters.0: 42`) disclose nothing: only the leaf names the one classifier
/// marks secret, and a numeric segment is never assumed to be a sequence index.
/// A reference is not a value, so a path whose only leaves are references or
/// blanks is not gated (the caller prints the reference structurally).
///
/// # Errors
///
/// As [`secret_leaves`]: a document that cannot be analysed is a refusal, never
/// an unclassified value.
pub fn path_discloses_secret(bytes: &[u8], key: &str) -> Result<bool, String> {
    Ok(disclosing_paths(bytes)?.iter().any(|leaf| {
        leaf == key
            || leaf
                .strip_prefix(key)
                .is_some_and(|rest| rest.starts_with('.'))
    }))
}

/// Whether one `config get` scalar discloses a value.
///
/// Mirrors [`LeafKind::discloses_a_value`]: a non-empty plain string and every
/// non-string scalar are values; a `symvault://` reference, an empty string and
/// a null are structure.
fn scalar_discloses(scalar: &yaml_edit::Scalar) -> bool {
    if scalar.is_null() {
        return false;
    }
    let text = scalar.as_string();
    !text.is_empty() && !is_reference(&text)
}

/// The dotted paths of every secret-bearing leaf `config get` could read.
///
/// The traversal follows the tree the read addresses — the **first** document
/// and its root mapping (`lookup_scalar` starts at `Document::get(parts[0])`),
/// which is also what a multi-document file gives Go's decoder (frozen contract
/// case `get_multidoc_first`) — and applies [`crate::config::leaf_is_secret_bearing`]
/// with the same branches as [`secret_leaves`]: a mapping is descended and its
/// own names decide, a sequence under a secret name is a list of values, a
/// sequence of mappings is descended element by element, and a reference, an
/// empty value or a null discloses nothing.
///
/// A tag is not a shape (review S18-F5). `yaml_edit` keeps **every** tag as a
/// `TaggedNode` — `!!seq`, `!!map`, `!!str` and an application tag alike — so
/// the branch looks through the tag to the collection or scalar it wraps, using
/// the same mapping/sequence branches and the same enclosing secret flag as an
/// untagged node. A tag the traversal cannot see through (a tag on an alias, or
/// a node kind it does not know) under a secret-bearing name is **fail-closed**:
/// the path is treated as secret-bearing and masked, never printed.
///
/// An alias is read as the anchored value it names, with [`yaml_edit::AnchorRegistry`],
/// because that is the value `serde_yaml_ng` puts in its tree and therefore the
/// leaf [`secret_leaves`] masks and the migration moves. `lookup_scalar` still
/// prints only the alias name, so the value behind the alias stays unreadable on
/// both sides; the branch exists so the gate and the mask cannot disagree about
/// a path. A branch that would expand an anchor twice (a cycle such as
/// `a: &x [*x]`) stops and, under a secret-bearing name, fails closed.
///
/// It is iterative on purpose. `config get` still reads a document nested up to
/// yaml_edit's parser limit, while [`secret_leaves`] refuses anything deeper
/// than serde's recursion limit (128); a document in between must be classified
/// rather than refused, and the name rule — the one decision that matters — is
/// shared with the mask, the migration and the backup. The parity unit test
/// `the_read_side_traversal_agrees_with_secret_leaves` holds the two traversals
/// together.
///
/// # Errors
///
/// A document that is not UTF-8 or does not parse.
fn disclosing_paths(bytes: &[u8]) -> Result<Vec<String>, String> {
    use yaml_edit::YamlNode;

    /// The stack entry: the node, its dotted path, whether the enclosing key
    /// made the value secret, and the anchors this branch already expanded.
    type Pending = (YamlNode, String, bool, Vec<usize>);

    /// Push every child of `mapping`, each with its own secret flag: the names
    /// inside a subtree decide, whichever node kind carried the subtree.
    fn push_children(
        stack: &mut Vec<Pending>,
        mapping: &yaml_edit::Mapping,
        dotted: &str,
        chain: &[usize],
    ) {
        for (key, value) in mapping.iter() {
            let YamlNode::Scalar(name) = key else {
                continue;
            };
            let name = name.as_string();
            let secret = crate::config::leaf_is_secret_bearing(&name);
            let child = if dotted.is_empty() {
                name
            } else {
                format!("{dotted}.{name}")
            };
            stack.push((value, child, secret, chain.to_vec()));
        }
    }

    /// Push every item of a sequence, all under the flag its own key set: a
    /// sequence under a secret name is a list of *values*.
    fn push_items<I: IntoIterator<Item = YamlNode>>(
        stack: &mut Vec<Pending>,
        items: I,
        dotted: &str,
        secret: bool,
        chain: &[usize],
    ) {
        for (index, item) in items.into_iter().enumerate() {
            stack.push((item, format!("{dotted}.{index}"), secret, chain.to_vec()));
        }
    }

    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    let Some(document) = file.documents().next() else {
        return Ok(Vec::new());
    };
    let Some(mapping) = document.as_mapping() else {
        // `lookup_scalar` addresses the root mapping only, so nothing else is
        // readable through `config get`.
        return Ok(Vec::new());
    };
    let anchors = yaml_edit::AnchorRegistry::from_document(&document);
    let mut stack: Vec<Pending> = Vec::new();
    push_children(&mut stack, &mapping, "", &[]);
    let mut out = Vec::new();
    while let Some((node, dotted, secret, chain)) = stack.pop() {
        match node {
            YamlNode::Mapping(mapping) => push_children(&mut stack, &mapping, &dotted, &chain),
            YamlNode::Sequence(sequence) => {
                push_items(&mut stack, sequence.values(), &dotted, secret, &chain);
            }
            YamlNode::TaggedNode(tagged) => {
                if let Some(mapping) = tagged.as_mapping() {
                    // A tag on a collection is not a shape: descend it exactly
                    // as the untagged mapping, so the same names decide.
                    push_children(&mut stack, &mapping, &dotted, &chain);
                } else if let Some(sequence) = tagged.as_sequence() {
                    push_items(&mut stack, sequence.values(), &dotted, secret, &chain);
                } else if let Some(scalar) = tagged.value() {
                    if secret && scalar_discloses(&scalar) {
                        out.push(dotted);
                    }
                } else if secret {
                    // A tag the traversal cannot see through (on an alias, a
                    // `!!set` with no mapping view, …): fail closed rather than
                    // print a value nobody classified.
                    out.push(dotted);
                }
            }
            YamlNode::Scalar(scalar) => {
                if secret && scalar_discloses(&scalar) {
                    out.push(dotted);
                }
            }
            YamlNode::Alias(alias) => {
                match anchors.resolve_alias(&alias) {
                    Ok(resolved) => {
                        let start = resolved.byte_range().start as usize;
                        if chain.contains(&start) {
                            // The branch never ends here; the value is not
                            // readable, so a secret name fails closed.
                            if secret {
                                out.push(dotted);
                            }
                        } else {
                            let mut chain = chain;
                            chain.push(start);
                            stack.push((resolved, dotted, secret, chain));
                        }
                    }
                    Err(_) => {
                        // An undefined anchor: `secret_leaves` refuses the
                        // document and this one has no value to classify.
                        if secret {
                            out.push(dotted);
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The dotted keys of every plaintext secret-bearing leaf, without values.
///
/// # Errors
///
/// As [`plaintext_candidates`].
pub fn plaintext_keys(bytes: &[u8]) -> Result<Vec<String>, String> {
    Ok(plaintext_candidates(bytes)?
        .into_iter()
        .map(|candidate| candidate.key)
        .collect())
}

/// Rewrites a config document so every named key holds `replacement`.
///
/// The edit is positional: every byte outside the replaced scalars stays as it
/// was, so comments, key order and unrelated values survive. The caller
/// canonicalises indentation afterwards, exactly as `config set` does.
///
/// # Errors
///
/// A document that does not parse or a key the editor cannot address.
pub fn rewrite_values(bytes: &[u8], replacements: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    use yaml_edit::path::YamlPath;

    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(source)
        .map_err(|error| format!("the document cannot be edited: {error}"))?;
    let document = file
        .documents()
        .next()
        .ok_or_else(|| "the document holds no YAML document".to_owned())?;
    for (key, value) in replacements {
        document
            .try_set_path(key, value)
            .map_err(|error| format!("the key {key:?} cannot be rewritten: {error}"))?;
    }
    Ok(document.to_string().into_bytes())
}

/// The migration phases of §5.9.2a.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// G1 journaled; entries may be partially created.
    Journaled,
    /// G2 finished: every entry exists, the config is still plaintext.
    EntriesCreated,
    /// G3 finished: references only, the plaintext copy exists.
    ConfigRewritten,
    /// G4/G5 finished: verified, cleanup pending.
    Verified,
    /// Cleanup finished.
    Complete,
    /// G7 restored the config and deleted the journaled entries.
    RolledBack,
}

impl Phase {
    /// Stable journal spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Journaled => "journaled",
            Self::EntriesCreated => "entries_created",
            Self::ConfigRewritten => "config_rewritten",
            Self::Verified => "verified",
            Self::Complete => "complete",
            Self::RolledBack => "rolled_back",
        }
    }

    /// Parses the journal spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "journaled" => Self::Journaled,
            "entries_created" => Self::EntriesCreated,
            "config_rewritten" => Self::ConfigRewritten,
            "verified" => Self::Verified,
            "complete" => Self::Complete,
            "rolled_back" => Self::RolledBack,
            _ => return None,
        })
    }

    /// Whether the journal at this phase is finished (rule 1b of §5.9.2).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::RolledBack)
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One migrated key as the journal records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    /// Dotted config key.
    pub key: String,
    /// Entry path the migration wrote or is about to write.
    pub path: String,
    /// Field inside that entry.
    pub field: String,
    /// Whether this run (or an earlier one) completed the write. `false` means
    /// the path was recorded before its write and the entry must be treated as
    /// possibly absent.
    pub created: bool,
    /// Whether the entry already existed with the byte-identical value before
    /// this migration (G2 "skip when present and byte-identical").
    ///
    /// A pre-existing entry is not the migration's to delete: G7 removes only
    /// the entries this migration owns.
    #[serde(default)]
    pub preexisting: bool,
}

/// The `.config-secret-migration.json` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// Document schema.
    pub schema: u32,
    /// Current phase.
    pub phase: Phase,
    /// `sha256` of `config.yaml` before G3.
    pub old_hash: String,
    /// `sha256` of the rewritten `config.yaml`, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_hash: Option<String>,
    /// Which file holds the plaintext: `config.yaml` before G3,
    /// `config.yaml.pre-migration` after it.
    pub plaintext_source: String,
    /// Every key the journal owns.
    #[serde(default)]
    pub entries: Vec<JournalEntry>,
}

/// Which plaintext file the journal points at.
pub const SOURCE_CONFIG: &str = CONFIG_FILE;
/// The only other file the journal may name as its plaintext source.
pub const SOURCE_PRE_MIGRATION: &str = PRE_MIGRATION_FILE;

/// The length of a `sha256` in lowercase hex.
const HASH_LEN: usize = 64;

/// Whether `value` is a lowercase-hex `sha256` digest.
#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == HASH_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Journal {
    /// A fresh `journaled` journal (G1).
    #[must_use]
    pub fn journaled(old_hash: String) -> Self {
        Self {
            schema: JOURNAL_SCHEMA,
            phase: Phase::Journaled,
            old_hash,
            new_hash: None,
            plaintext_source: SOURCE_CONFIG.to_owned(),
            entries: Vec::new(),
        }
    }

    /// Parses the journal document and validates it.
    ///
    /// The journal is on-disk state that an attacker may be able to write (a
    /// restored archive, a compromised vault directory), and every field of it
    /// drives a filesystem or store mutation. [`Self::validate`] therefore runs
    /// here, so no caller can use an unvalidated journal.
    ///
    /// # Errors
    ///
    /// A malformed document, an unknown schema or phase, or any semantic
    /// violation [`Self::validate`] names.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let journal: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("the journal does not parse: {error}"))?;
        if journal.schema != JOURNAL_SCHEMA {
            return Err(format!(
                "unsupported journal schema {} (expected {JOURNAL_SCHEMA})",
                journal.schema
            ));
        }
        journal.validate()?;
        Ok(journal)
    }

    /// The semantic contract of a journal: what a reader may believe.
    ///
    /// The journal is untrusted input (review S18-C1). Shape checks alone let a
    /// forged journal name files outside the vault as plaintext input and
    /// arbitrary entries for deletion, so every value that reaches a read, a
    /// write or a delete is constrained here:
    ///
    /// - `plaintext_source` is one of the two fixed in-vault names
    ///   (`config.yaml`, `config.yaml.pre-migration`) — never a path fragment,
    ///   so `vault.join(source)` cannot leave the vault;
    /// - both hashes are lowercase hex `sha256` digests;
    /// - the phase, the source and `new_hash` agree: the copy becomes the
    ///   source only once G3 has recorded the rewritten document's hash, and the
    ///   phases after the rename must name both;
    /// - every entry path is *derived* from its key (`path ==
    ///   entry_path_for(key)`), stays inside the reserved `_config/` namespace
    ///   and is neither absolute nor traversing;
    /// - every field is `credential`, keys and paths are unique, and a
    ///   `preexisting` entry is necessarily `created`.
    ///
    /// # Errors
    ///
    /// A message naming the field and the reason; the caller fails closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != JOURNAL_SCHEMA {
            return Err(format!(
                "unsupported journal schema {} (expected {JOURNAL_SCHEMA})",
                self.schema
            ));
        }
        if !is_sha256_hex(&self.old_hash) {
            return Err(format!(
                "the journal's old_hash is not a sha256 digest: {:?}",
                self.old_hash
            ));
        }
        if let Some(new_hash) = self.new_hash.as_deref()
            && !is_sha256_hex(new_hash)
        {
            return Err(format!(
                "the journal's new_hash is not a sha256 digest: {new_hash:?}"
            ));
        }
        let source_ok = match self.phase {
            Phase::Journaled | Phase::RolledBack => self.plaintext_source == SOURCE_CONFIG,
            // G3 records the copy and the new hash *before* it flips the phase
            // (ADR 0047 row 18), so both sources are legal here.
            Phase::EntriesCreated => {
                self.plaintext_source == SOURCE_CONFIG
                    || self.plaintext_source == SOURCE_PRE_MIGRATION
            }
            Phase::ConfigRewritten | Phase::Verified | Phase::Complete => {
                self.plaintext_source == SOURCE_PRE_MIGRATION
            }
        };
        if !source_ok {
            return Err(format!(
                "the journal names {:?} as plaintext_source, which phase {} does not allow",
                self.plaintext_source, self.phase
            ));
        }
        match self.phase {
            Phase::ConfigRewritten | Phase::Verified | Phase::Complete => {
                if self.new_hash.is_none() {
                    return Err(format!(
                        "the journal has phase {} without new_hash",
                        self.phase
                    ));
                }
                if self.entries.is_empty() {
                    return Err(format!(
                        "the journal has phase {} without entries",
                        self.phase
                    ));
                }
            }
            Phase::Journaled => {}
            Phase::EntriesCreated | Phase::RolledBack => {
                if self.entries.is_empty() {
                    return Err(format!(
                        "the journal has phase {} without entries",
                        self.phase
                    ));
                }
            }
        }
        for entry in &self.entries {
            check_journal_key(&entry.key)?;
            if entry.field != CREDENTIAL_FIELD {
                return Err(format!(
                    "the journal names field {:?} for {}; only {CREDENTIAL_FIELD:?} is a config secret",
                    entry.field, entry.key
                ));
            }
            let expected = entry_path_for(&entry.key);
            if entry.path != expected {
                return Err(format!(
                    "the journal names {:?} for {}; a config secret lives at {expected:?}",
                    entry.path, entry.key
                ));
            }
            if entry.preexisting && !entry.created {
                return Err(format!(
                    "the journal calls {} preexisting without recording its write",
                    entry.path
                ));
            }
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if self.entries[..index]
                .iter()
                .any(|other| other.key == entry.key)
            {
                return Err(format!("the journal names {} twice", entry.key));
            }
            if self.entries[..index]
                .iter()
                .any(|other| other.path == entry.path)
            {
                return Err(format!(
                    "the journal names the entry {} twice ({} and {})",
                    entry.path,
                    self.entries[..index]
                        .iter()
                        .find(|other| other.path == entry.path)
                        .map_or("", |other| other.key.as_str()),
                    entry.key
                ));
            }
        }
        Ok(())
    }

    /// Renders the journal document.
    ///
    /// # Errors
    ///
    /// A serialisation failure (not reachable for this document shape).
    pub fn to_json(&self) -> Result<String, String> {
        let mut rendered = serde_json::to_string_pretty(self).map_err(|error| error.to_string())?;
        rendered.push('\n');
        Ok(rendered)
    }

    /// The journaled entry for one key.
    #[must_use]
    pub fn entry_for(&self, key: &str) -> Option<&JournalEntry> {
        self.entries.iter().find(|entry| entry.key == key)
    }

    /// Every reference the journal promises, as `(key, path, field)`.
    #[must_use]
    pub fn references(&self) -> Vec<(String, String, String)> {
        self.entries
            .iter()
            .map(|entry| (entry.key.clone(), entry.path.clone(), entry.field.clone()))
            .collect()
    }

    /// The hashes a resume accepts for `config.yaml`.
    #[must_use]
    pub fn known_hashes(&self) -> Vec<&str> {
        let mut hashes = vec![self.old_hash.as_str()];
        if let Some(new_hash) = self.new_hash.as_deref() {
            hashes.push(new_hash);
        }
        hashes
    }
}

/// What a startup must do, decided from disk state alone (§5.9.2a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// No journal, no plaintext secret: nothing to do.
    Idle,
    /// No journal, plaintext secret: start G0.
    Start,
    /// `journaled`: re-run G2 from `plaintext_source`, then G3–G6.
    ResumeFromG2,
    /// `entries_created`: G3–G6.
    ResumeFromG3,
    /// `config_rewritten` with the rollback copy present: G4–G6, rollback on
    /// failure.
    ResumeFromG4,
    /// `config_rewritten` without the copy: G4, and a failure is a conflict.
    ResumeFromG4NoRollback,
    /// `verified`: the pre-push scan and one resolve, then G6.
    ResumeFromG6,
    /// A terminal journal whose evidence matched: remove it and re-evaluate.
    RemoveTerminalJournal,
    /// A state the migration must not touch.
    Conflict(Conflict),
}

/// The conflicts of §5.9.2a, each with its own reason code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// `sha256(config.yaml)` matches neither journaled hash.
    ConfigEdited,
    /// A terminal `complete` journal whose references or document no longer
    /// hold up.
    TerminalEvidenceMismatch,
    /// A terminal `rolled_back` journal whose config is not the old document.
    RolledBackEvidenceMismatch,
    /// `config_rewritten` and no rollback copy: the failure cannot be undone.
    RollbackUnavailable,
}

impl Conflict {
    /// The reason code reported to the user.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ConfigEdited
            | Self::TerminalEvidenceMismatch
            | Self::RolledBackEvidenceMismatch => MIGRATION_CONFLICT,
            Self::RollbackUnavailable => ROLLBACK_UNAVAILABLE,
        }
    }
}

/// The inputs of [`decide`]: what the startup found on disk.
#[derive(Clone, Copy, Debug)]
pub struct State<'a> {
    /// The journal, when one exists.
    pub journal: Option<&'a Journal>,
    /// `sha256` of `config.yaml`, or `None` when the file is absent.
    pub config_hash: Option<&'a str>,
    /// Whether `config.yaml` holds a plaintext secret-bearing value.
    pub plaintext_present: bool,
    /// Whether `config.yaml.pre-migration` exists.
    pub pre_migration_present: bool,
    /// Whether a terminal `complete` journal's references still resolve (the
    /// caller evaluated them; unused for every other phase).
    pub terminal_evidence_ok: bool,
}

/// The pure resume decision of §5.9.2a.
#[must_use]
pub fn decide(state: State<'_>) -> Decision {
    let Some(journal) = state.journal else {
        return if state.plaintext_present {
            Decision::Start
        } else {
            Decision::Idle
        };
    };
    if journal.phase == Phase::RolledBack {
        // Rule 1b: the rollback is only believed when the config is the old
        // document again; otherwise the journal is evidence of a conflict.
        return if state.config_hash == Some(journal.old_hash.as_str()) {
            Decision::RemoveTerminalJournal
        } else {
            Decision::Conflict(Conflict::RolledBackEvidenceMismatch)
        };
    }
    if journal.phase == Phase::Complete {
        return if state.terminal_evidence_ok {
            Decision::RemoveTerminalJournal
        } else {
            Decision::Conflict(Conflict::TerminalEvidenceMismatch)
        };
    }
    // Every non-terminal phase accepts the old or the new document. A config
    // that is neither was edited by someone else while the journal was open.
    if !state
        .config_hash
        .is_some_and(|hash| journal.known_hashes().contains(&hash))
    {
        return Decision::Conflict(Conflict::ConfigEdited);
    }
    match journal.phase {
        Phase::Journaled => Decision::ResumeFromG2,
        Phase::EntriesCreated => Decision::ResumeFromG3,
        Phase::ConfigRewritten => {
            if state.pre_migration_present {
                Decision::ResumeFromG4
            } else {
                Decision::ResumeFromG4NoRollback
            }
        }
        Phase::Verified => Decision::ResumeFromG6,
        Phase::Complete | Phase::RolledBack => unreachable!("terminal phases returned above"),
    }
}

/// `sha256` of a document, lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The reference form of one journaled entry.
#[must_use]
pub fn reference_for(path: &str, field: &str) -> String {
    ConfigSecretRef {
        path: path.to_owned(),
        field: field.to_owned(),
    }
    .to_reference()
}

/// Whether `config.yaml` carries any plaintext secret-bearing value.
#[must_use]
pub fn has_plaintext_secret(bytes: &[u8]) -> bool {
    plaintext_candidates(bytes).is_ok_and(|candidates| !candidates.is_empty())
}

/// Whether one journaled key is a well-formed dotted config key.
fn check_journal_key(key: &str) -> Result<(), String> {
    let well_formed = !key.is_empty()
        && !key.starts_with('.')
        && !key.ends_with('.')
        && !key.contains("..")
        && !key.contains('/')
        && !key.chars().any(|character| u32::from(character) < 0x20);
    if !well_formed {
        return Err(format!(
            "the journal names {key:?}, which is not a config key"
        ));
    }
    Ok(())
}

/// Reads one dotted path out of a config document.
///
/// A numeric segment addresses a sequence element when the value there is a
/// sequence, exactly as the masker and the rewriter address it; otherwise it is
/// a mapping key. This is the read half of the one shared traversal, so a
/// sequence-nested secret that the migration rewrote is also the one the
/// verification reads back. A tag is not a shape (review S18-F5): the caller
/// gets the value the tag wraps, the same node [`secret_leaves`] classified, so
/// a `!custom`-tagged value is verified like an untagged one instead of being
/// reported as "not a scalar".
#[must_use]
pub fn lookup_dotted<'a>(
    value: &'a serde_yaml_ng::Value,
    key: &str,
) -> Option<&'a serde_yaml_ng::Value> {
    let mut current = untag(value);
    for part in key.split('.') {
        current = untag(match current {
            serde_yaml_ng::Value::Sequence(sequence) => {
                sequence.get(part.parse::<usize>().ok()?)?
            }
            other => other.get(part)?,
        });
    }
    Some(current)
}

/// Whether the journal actually describes the document in front of it.
///
/// `decide` compares hashes; this is the second half of the binding and the
/// reason a forged journal cannot name entries the config does not own: every
/// journaled key must be present in the document, and a key that already holds
/// a reference must hold *this* entry's reference. A journal that names a file
/// outside the vault, or an entry no config key maps to, never reaches a read,
/// a write or a delete.
///
/// # Errors
///
/// The first journaled key the document does not carry, does not hold as a
/// scalar, or holds as a different reference.
pub fn check_journal_binding(journal: &Journal, config: &[u8]) -> Result<(), String> {
    let source =
        std::str::from_utf8(config).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let document: serde_yaml_ng::Value = serde_yaml_ng::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    for entry in &journal.entries {
        let Some(value) = lookup_dotted(&document, &entry.key) else {
            return Err(format!(
                "the journal names {} which {CONFIG_FILE} does not hold",
                entry.key
            ));
        };
        match value {
            serde_yaml_ng::Value::String(text) => {
                let is_plaintext = !is_reference(text);
                if !is_plaintext && *text != reference_for(&entry.path, &entry.field) {
                    return Err(format!(
                        "the journal names {} for {}, but {CONFIG_FILE} holds a different reference",
                        entry.path, entry.key
                    ));
                }
            }
            serde_yaml_ng::Value::Number(_) | serde_yaml_ng::Value::Bool(_) => {}
            _ => {
                return Err(format!(
                    "the journal names {} which {CONFIG_FILE} does not hold as a scalar",
                    entry.key
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_roundtrips() {
        let reference = "symvault://_config/perplexity/api_key#credential";
        let parsed = ConfigSecretRef::parse(reference).expect("valid reference");
        assert_eq!(parsed.path, "_config/perplexity/api_key");
        assert_eq!(parsed.field, "credential");
        assert_eq!(parsed.to_reference(), reference);
    }

    #[test]
    fn reference_rejects_foreign_and_escaping_forms() {
        for value in [
            "plain-value",
            "op://vault/item/field",
            "symvault://",
            "symvault://mcp/x#f",
            "symvault://_config//x#f",
            "symvault://_config/../x#f",
            "symvault://_config/x",
            "symvault://_config/x#",
        ] {
            assert!(
                ConfigSecretRef::parse(value).is_err(),
                "{value} must not parse"
            );
        }
    }

    #[test]
    fn entry_paths_follow_the_documented_form() {
        assert_eq!(
            entry_path_for("mcp.perplexity.api_key"),
            "_config/perplexity/api_key"
        );
        assert_eq!(entry_path_for("mcp.openai.token"), "_config/openai/token");
        assert_eq!(entry_path_for("token"), "_config/token");
        assert_eq!(entry_path_for("a.b.c.d.api_key"), "_config/b/c/d/api_key");
        assert!(is_reserved_entry_path(&entry_path_for("mcp.x.api_key")));
        assert!(!is_reserved_entry_path("mcp/x"));
    }

    #[test]
    fn candidates_name_keys_and_keep_values_zeroized() {
        let document = b"security:\n  value_approval: off\nmcp:\n  perplexity:\n    api_key: p-live-key\n    base_url: https://example.invalid\n    rate_limit_per_min: 30\n  tokens_ttl: 10m\nvault:\n  authMethod: passphrase\n";
        let candidates = plaintext_candidates(document).expect("parses");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].key, "mcp.perplexity.api_key");
        assert_eq!(candidates[0].path, "_config/perplexity/api_key");
        assert_eq!(candidates[0].field, CREDENTIAL_FIELD);
        assert_eq!(
            candidates[0].reference(),
            "symvault://_config/perplexity/api_key#credential"
        );
    }

    #[test]
    fn a_reference_is_not_plaintext() {
        let document =
            b"mcp:\n  openai:\n    api_key: symvault://_config/openai/api_key#credential\n";
        assert!(!has_plaintext_secret(document));
        assert!(plaintext_candidates(document).expect("parses").is_empty());
    }

    #[test]
    fn unknown_token_keys_are_candidates() {
        let document = b"mcp:\n  acme:\n    token: t-1\n    tokens_ttl: 5m\n";
        let keys = plaintext_keys(document).expect("parses");
        assert_eq!(keys, vec!["mcp.acme.token".to_owned()]);
    }

    #[test]
    fn rewrite_replaces_only_the_named_scalars() {
        let document = b"# keep this comment\nmcp:\n  perplexity:\n    api_key: p-live-key # inline\n    base_url: https://example.invalid\n";
        let rewritten = rewrite_values(
            document,
            &[(
                "mcp.perplexity.api_key",
                "symvault://_config/perplexity/api_key#credential",
            )],
        )
        .expect("rewrite");
        let text = String::from_utf8(rewritten).expect("utf-8");
        assert!(text.contains("# keep this comment"));
        assert!(text.contains("symvault://_config/perplexity/api_key#credential"));
        assert!(!text.contains("p-live-key"));
        assert!(text.contains("base_url: https://example.invalid"));
    }

    fn journal(phase: Phase, new_hash: Option<&str>) -> Journal {
        Journal {
            schema: JOURNAL_SCHEMA,
            phase,
            old_hash: "old".to_owned(),
            new_hash: new_hash.map(str::to_owned),
            plaintext_source: SOURCE_CONFIG.to_owned(),
            entries: vec![JournalEntry {
                key: "mcp.perplexity.api_key".to_owned(),
                path: "_config/perplexity/api_key".to_owned(),
                field: CREDENTIAL_FIELD.to_owned(),
                created: true,
                preexisting: false,
            }],
        }
    }

    const OLD_HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const NEW_HASH: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// A journal that [`Journal::validate`] accepts, for the tests that have to
    /// get past it.
    fn hex_journal(phase: Phase, new_hash: Option<&str>) -> Journal {
        let source = match phase {
            Phase::ConfigRewritten | Phase::Verified | Phase::Complete => SOURCE_PRE_MIGRATION,
            Phase::Journaled | Phase::EntriesCreated | Phase::RolledBack => SOURCE_CONFIG,
        };
        Journal {
            schema: JOURNAL_SCHEMA,
            phase,
            old_hash: OLD_HASH.to_owned(),
            new_hash: new_hash.map(str::to_owned),
            plaintext_source: source.to_owned(),
            entries: vec![JournalEntry {
                key: "mcp.perplexity.api_key".to_owned(),
                path: "_config/perplexity/api_key".to_owned(),
                field: CREDENTIAL_FIELD.to_owned(),
                created: true,
                preexisting: false,
            }],
        }
    }

    /// The §5.9.2a table, one row per line, with the decision each row must
    /// produce.
    #[test]
    fn resume_table() {
        struct Row {
            label: &'static str,
            phase: Option<Phase>,
            new_hash: Option<&'static str>,
            config_hash: Option<&'static str>,
            plaintext: bool,
            copy: bool,
            terminal_ok: bool,
            expected: Decision,
        }
        let rows = [
            Row {
                label: "no journal, plaintext",
                phase: None,
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::Start,
            },
            Row {
                label: "no journal, references only",
                phase: None,
                new_hash: None,
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: false,
                expected: Decision::Idle,
            },
            Row {
                label: "journaled",
                phase: Some(Phase::Journaled),
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::ResumeFromG2,
            },
            Row {
                label: "entries_created",
                phase: Some(Phase::EntriesCreated),
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::ResumeFromG3,
            },
            Row {
                label: "config_rewritten with copy",
                phase: Some(Phase::ConfigRewritten),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: true,
                terminal_ok: false,
                expected: Decision::ResumeFromG4,
            },
            Row {
                label: "config_rewritten without copy",
                phase: Some(Phase::ConfigRewritten),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: false,
                expected: Decision::ResumeFromG4NoRollback,
            },
            Row {
                label: "verified",
                phase: Some(Phase::Verified),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: true,
                terminal_ok: false,
                expected: Decision::ResumeFromG6,
            },
            Row {
                label: "complete with evidence",
                phase: Some(Phase::Complete),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: true,
                expected: Decision::RemoveTerminalJournal,
            },
            Row {
                label: "complete without evidence",
                phase: Some(Phase::Complete),
                new_hash: Some("new"),
                config_hash: Some("new"),
                plaintext: false,
                copy: false,
                terminal_ok: false,
                expected: Decision::Conflict(Conflict::TerminalEvidenceMismatch),
            },
            Row {
                label: "rolled_back with the old document",
                phase: Some(Phase::RolledBack),
                new_hash: None,
                config_hash: Some("old"),
                plaintext: true,
                copy: false,
                terminal_ok: true,
                expected: Decision::RemoveTerminalJournal,
            },
            Row {
                label: "rolled_back with a different document",
                phase: Some(Phase::RolledBack),
                new_hash: None,
                config_hash: Some("other"),
                plaintext: true,
                copy: false,
                terminal_ok: true,
                expected: Decision::Conflict(Conflict::RolledBackEvidenceMismatch),
            },
            Row {
                label: "journaled, config edited",
                phase: Some(Phase::Journaled),
                new_hash: None,
                config_hash: Some("other"),
                plaintext: true,
                copy: false,
                terminal_ok: false,
                expected: Decision::Conflict(Conflict::ConfigEdited),
            },
            Row {
                label: "verified, config missing",
                phase: Some(Phase::Verified),
                new_hash: Some("new"),
                config_hash: None,
                plaintext: false,
                copy: true,
                terminal_ok: false,
                expected: Decision::Conflict(Conflict::ConfigEdited),
            },
        ];
        for row in rows {
            let journal = row.phase.map(|phase| journal(phase, row.new_hash));
            let decision = decide(State {
                journal: journal.as_ref(),
                config_hash: row.config_hash,
                plaintext_present: row.plaintext,
                pre_migration_present: row.copy,
                terminal_evidence_ok: row.terminal_ok,
            });
            assert_eq!(decision, row.expected, "{}", row.label);
        }
    }

    #[test]
    fn journal_roundtrips_and_rejects_unknown_fields() {
        let mut value = hex_journal(Phase::ConfigRewritten, Some(NEW_HASH));
        value.phase = Phase::Verified;
        let rendered = value.to_json().expect("renders");
        let parsed = Journal::from_json(rendered.as_bytes()).expect("parses");
        assert_eq!(parsed, value);
        let tampered = rendered.replace("\"schema\": ", "\"extra\": 1,\n  \"schema\": ");
        assert!(Journal::from_json(tampered.as_bytes()).is_err());
        // A journal written before the `preexisting` flag existed still reads:
        // the field defaults to "the migration owns this entry", which is the
        // pre-flag behaviour.
        let legacy = rendered.replace(",\n      \"preexisting\": false", "");
        let parsed = Journal::from_json(legacy.as_bytes()).expect("legacy journal parses");
        assert!(parsed.entries.iter().all(|entry| !entry.preexisting));
        let wrong_schema =
            rendered.replace(&format!("\"schema\": {JOURNAL_SCHEMA}"), "\"schema\": 9");
        assert!(Journal::from_json(wrong_schema.as_bytes()).is_err());
        let unknown_phase = rendered.replace("\"verified\"", "\"halfway\"");
        assert!(Journal::from_json(unknown_phase.as_bytes()).is_err());
    }

    /// Review S18-C1: the journal is untrusted input. Every field that reaches a
    /// read, a write or a delete is validated, and a violation is an error — not
    /// a mutation.
    #[test]
    fn journal_validation_rejects_every_hostile_field() {
        // A well-formed journal is the control: it must pass.
        for phase in [
            Phase::Journaled,
            Phase::EntriesCreated,
            Phase::ConfigRewritten,
            Phase::Verified,
            Phase::RolledBack,
        ] {
            let new_hash = matches!(
                phase,
                Phase::ConfigRewritten | Phase::Verified | Phase::Complete
            )
            .then_some(NEW_HASH);
            let journal = hex_journal(phase, new_hash);
            assert!(
                journal.validate().is_ok(),
                "{phase}: {:?}",
                journal.validate()
            );
        }

        struct Case {
            label: &'static str,
            mutate: fn(&mut Journal),
        }
        let cases = [
            Case {
                label: "absolute plaintext source",
                mutate: |journal| journal.plaintext_source = "/etc/passwd".to_owned(),
            },
            Case {
                label: "traversing plaintext source",
                mutate: |journal| {
                    journal.plaintext_source = "../../elsewhere/config.yaml".to_owned()
                },
            },
            Case {
                label: "rollback copy named by a pre-G3 phase",
                mutate: |journal| journal.plaintext_source = SOURCE_PRE_MIGRATION.to_owned(),
            },
            Case {
                label: "old_hash that is not a digest",
                mutate: |journal| journal.old_hash = "old".to_owned(),
            },
            Case {
                label: "uppercase new_hash",
                mutate: |journal| {
                    journal.phase = Phase::Verified;
                    journal.plaintext_source = SOURCE_PRE_MIGRATION.to_owned();
                    // A real hex letter, so upper case is actually distinguishable.
                    journal.new_hash = Some(format!("{}A", &NEW_HASH[..63]));
                },
            },
            Case {
                label: "rewritten phase without new_hash",
                mutate: |journal| {
                    journal.phase = Phase::Verified;
                    journal.plaintext_source = SOURCE_PRE_MIGRATION.to_owned();
                    journal.new_hash = None;
                },
            },
            Case {
                label: "foreign entry path",
                mutate: |journal| {
                    journal.entries[0].path = "identity.age".to_owned();
                },
            },
            Case {
                label: "escaping entry path",
                mutate: |journal| {
                    journal.entries[0].path = "_config/../../identity.age".to_owned();
                },
            },
            Case {
                label: "entry path that its key does not derive",
                mutate: |journal| {
                    journal.entries[0].path = "_config/somebody/else".to_owned();
                },
            },
            Case {
                label: "field other than credential",
                mutate: |journal| journal.entries[0].field = "password".to_owned(),
            },
            Case {
                label: "traversing key",
                mutate: |journal| {
                    journal.entries[0].key = "../mcp.perplexity.api_key".to_owned();
                },
            },
            Case {
                label: "preexisting without created",
                mutate: |journal| {
                    journal.entries[0].created = false;
                    journal.entries[0].preexisting = true;
                },
            },
            Case {
                label: "duplicate key",
                mutate: |journal| {
                    let second = journal.entries[0].clone();
                    journal.entries.push(second);
                },
            },
            Case {
                label: "duplicate path",
                // `entry_path_for` keeps the last three provider segments, so
                // these two keys share `_config/b/c/d/api_key`.
                mutate: |journal| {
                    journal.entries = vec![
                        JournalEntry {
                            key: "mcp.a.b.c.d.api_key".to_owned(),
                            path: "_config/b/c/d/api_key".to_owned(),
                            field: CREDENTIAL_FIELD.to_owned(),
                            created: true,
                            preexisting: false,
                        },
                        JournalEntry {
                            key: "mcp.x.b.c.d.api_key".to_owned(),
                            path: "_config/b/c/d/api_key".to_owned(),
                            field: CREDENTIAL_FIELD.to_owned(),
                            created: true,
                            preexisting: false,
                        },
                    ];
                },
            },
            Case {
                label: "post-G2 phase without entries",
                mutate: |journal| {
                    journal.phase = Phase::EntriesCreated;
                    journal.entries.clear();
                },
            },
        ];
        for case in cases {
            let mut journal = hex_journal(Phase::Journaled, None);
            (case.mutate)(&mut journal);
            assert!(
                journal.validate().is_err(),
                "{}: {:?} was accepted",
                case.label,
                journal
            );
        }
    }

    /// Review S18-C1: the journal must describe the document in front of it, so
    /// a forged journal can neither name entries the config does not own nor
    /// point a key at a different entry.
    #[test]
    fn journal_binding_follows_the_config() {
        let journal = hex_journal(Phase::ConfigRewritten, Some(NEW_HASH));
        let reference = reference_for("_config/perplexity/api_key", CREDENTIAL_FIELD);
        let matching = format!("mcp:\n  perplexity:\n    api_key: {reference}\n");
        assert!(check_journal_binding(&journal, matching.as_bytes()).is_ok());

        // Still plaintext (a pre-G3 phase) is allowed.
        let plaintext = b"mcp:\n  perplexity:\n    api_key: p-live\n";
        assert!(check_journal_binding(&journal, plaintext).is_ok());

        // A key the document does not carry at all.
        let missing = b"mcp:\n  other:\n    api_key: p-live\n";
        assert!(check_journal_binding(&journal, missing).is_err());

        // A reference to a different entry: the journal would resolve the wrong
        // value, so this is a conflict.
        let other =
            "mcp:\n  perplexity:\n    api_key: symvault://_config/somebody/else#credential\n";
        assert!(check_journal_binding(&journal, other.as_bytes()).is_err());

        // A structured value where the journal expects a scalar.
        let structured = b"mcp:\n  perplexity:\n    api_key:\n      nested: value\n";
        assert!(check_journal_binding(&journal, structured).is_err());
    }

    #[test]
    fn sequence_nested_secrets_are_leaves() {
        let document = br#"mcp:
  providers:
    - name: first
      api_key: p-first
    - name: second
      api_key: p-second
  secret:
    - p-plain-one
    - p-plain-two
  base_urls:
    - https://one.example.invalid
"#;
        let leaves = secret_leaves(document).expect("parses");
        let keys: Vec<&str> = leaves.iter().map(|leaf| leaf.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "mcp.providers.0.api_key",
                "mcp.providers.1.api_key",
                "mcp.secret.0",
                "mcp.secret.1",
            ],
            "a sequence of mappings and a sequence of values are both traversed"
        );
        assert_eq!(leaves[0].path, "_config/providers/0/api_key");
        assert!(leaves.iter().all(|leaf| leaf.kind == LeafKind::Plaintext));
        // A list of URLs under a non-secret name stays printable.
        assert!(!keys.iter().any(|key| key.contains("base_urls")));

        // The masker's key set is the same traversal.
        assert_eq!(
            disclosing_keys(document).expect("parses"),
            keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>()
        );
        // And the migration's candidates too.
        assert_eq!(
            plaintext_candidates(document)
                .expect("parses")
                .iter()
                .map(|candidate| candidate.key.as_str())
                .collect::<Vec<_>>(),
            keys
        );
    }

    #[test]
    fn sequence_nested_references_are_structure() {
        let document = b"mcp:\n  providers:\n    - api_key: symvault://_config/providers/0/api_key#credential\n    - api_key: p-still-plain\n";
        let leaves = secret_leaves(document).expect("parses");
        assert_eq!(leaves[0].kind, LeafKind::Reference);
        assert_eq!(leaves[1].kind, LeafKind::Plaintext);
        assert_eq!(
            disclosing_keys(document).expect("parses"),
            vec!["mcp.providers.1.api_key".to_owned()]
        );
        assert_eq!(plaintext_candidates(document).expect("parses").len(), 1);
    }

    /// Review S18-F2: a plural secret list derives one distinct entry per
    /// element and keeps the name it indexes, so two top-level lists cannot
    /// collapse into the same entry.
    #[test]
    fn plural_sequence_elements_keep_distinct_entry_paths() {
        for (key, path) in [
            ("mcp.tokens.0", "_config/tokens/0"),
            ("mcp.api_keys.0", "_config/api_keys/0"),
            ("mcp.secrets.1", "_config/secrets/1"),
            ("mcp.rotation.secrets.0", "_config/rotation/secrets/0"),
            ("mcp.perplexity.api_keys.0", "_config/perplexity/api_keys/0"),
            ("mcp.providers.0.api_key", "_config/providers/0/api_key"),
            ("mcp.perplexity.api_key", "_config/perplexity/api_key"),
            ("token", "_config/token"),
        ] {
            assert_eq!(entry_path_for(key), path, "{key}");
        }
        // Two different top-level lists keep two different entries.
        assert_ne!(
            entry_path_for("mcp.tokens.0"),
            entry_path_for("mcp.secrets.0")
        );
        let document = b"mcp:
  tokens:
    - t-one
  secrets:
    - s-one
";
        let mut paths: Vec<String> = plaintext_candidates(document)
            .expect("parses")
            .into_iter()
            .map(|candidate| candidate.path)
            .collect();
        paths.sort();
        assert_eq!(paths, vec!["_config/secrets/0", "_config/tokens/0"]);
    }

    /// S18-F4: the read-side predicate answers from the resolved leaf, so a
    /// sequence index, a nested sequence-of-mapping leaf and a subtree
    /// selection are secret-bearing, while a non-secret plural element and a
    /// numeric mapping key are not. A reference is not a value, so a reference
    /// leaf — and a subtree whose only leaves are references — stays printable.
    #[test]
    fn path_disclosure_follows_the_leaf_not_the_final_segment() {
        let document = b"mcp:\n  perplexity:\n    api_keys:\n      - k-one\n      - k-two\n    base_url: https://api.example.invalid\n  credentials:\n    - token: t-one\n  rotation:\n    secret:\n      - s-one\nhosts:\n  - host-one\ncounters:\n  0: 42\n";
        for secret in [
            "mcp.perplexity.api_keys.0",
            "mcp.perplexity.api_keys.1",
            "mcp.credentials.0.token",
            "mcp.rotation.secret.0",
            "mcp.perplexity.api_keys",
            "mcp",
        ] {
            assert!(
                path_discloses_secret(document, secret).expect("parses"),
                "{secret} discloses a value"
            );
        }
        for plain in [
            "hosts.0",
            "counters.0",
            "mcp.perplexity.base_url",
            "mcp.perplexity.api_keyz",
        ] {
            assert!(
                !path_discloses_secret(document, plain).expect("parses"),
                "{plain} stays printable"
            );
        }
        let migrated = b"mcp:\n  perplexity:\n    api_keys:\n      - symvault://_config/perplexity/api_keys/0#credential\n";
        assert!(!path_discloses_secret(migrated, "mcp.perplexity.api_keys.0").expect("parses"));
        assert!(!path_discloses_secret(migrated, "mcp.perplexity.api_keys").expect("parses"));
        // A subtree that still holds one plaintext value is a disclosure.
        let mixed = b"mcp:\n  perplexity:\n    api_keys:\n      - symvault://_config/perplexity/api_keys/0#credential\n      - k-two\n";
        assert!(path_discloses_secret(mixed, "mcp.perplexity.api_keys").expect("parses"));
    }

    /// S18-F4/S18-F5: the read-side traversal and the mask/migration traversal
    /// are two implementations of one rule; on every document both can read they
    /// must name the same disclosing leaves — including the node kinds the
    /// renderer can print but a naive walker skips: tagged scalars, tagged
    /// sequences and mappings (flow and block, `!!` and application tags), flow
    /// style, quoted keys, keys containing dots, anchors and aliases, and a
    /// sequence of mappings.
    #[test]
    fn the_read_side_traversal_agrees_with_secret_leaves() {
        for document in [
            b"mcp:\n  perplexity:\n    api_keys:\n      - k-one\n      - k-two\n    base_url: https://api.example.invalid\n  credentials:\n    - token: t-one\n  rotation:\n    secret:\n      - s-one\nhosts:\n  - host-one\ncounters:\n  0: 42\n".as_slice(),
            b"token: t\nsecret: null\nwebhooks:\n  - ''\n  - symvault://_config/x#credential\nproviders:\n  - api_key: k\n    name: n\n  - api_key: symvault://_config/y#credential\n".as_slice(),
            b"a:\n  b:\n    c:\n      password: p\nnumbers:\n  tokens:\n    - 42\n".as_slice(),
            // S18-F5: a tagged flow sequence, and a tagged scalar beside it.
            b"mcp:\n  perplexity:\n    api_keys: !!seq [k-one]\n    api_key: !!str k-two\n".as_slice(),
            // S18-F5: a tagged block sequence, and a tagged block mapping.
            b"api_keys: !!seq\n  - k-one\ncredentials: !!map\n  token: t-one\nmcp:\n  tokens: !!map\n    primary: t-two\n".as_slice(),
            // S18-F5: the same shapes under an application tag.
            b"api_keys: !custom [k-one]\ncredentials: !custom\n  token: t-one\ntoken: !custom p-canary\n".as_slice(),
            // Flow style, quoted keys and a key containing dots.
            b"mcp: {perplexity: {api_key: k, base_url: https://api.example.invalid}}\n\"token\": \"t\"\n'mcp.retry.token': t-two\nhosts: [h]\n".as_slice(),
            // Anchors and aliases: the alias is the anchored value on both
            // sides, so its path is classified, never printed.
            b"token: &t p-canary\nrefresh_token: *t\nbase_url: &u https://api.example.invalid\nmirror: *u\nmcp: &m\n  api_key: k\ncopy: *m\n".as_slice(),
            // A nested sequence of mappings inside a secret-bearing subtree.
            b"providers:\n  - name: n\n    credentials:\n      - token: t\n    hosts:\n      - h\n".as_slice(),
            // Tagged structure around references and blanks stays structure.
            b"api_keys: !!seq\n  - symvault://_config/a#credential\n  - ''\ntoken: !!str symvault://_config/b#credential\nsecret: null\n".as_slice(),
        ] {
            let mut expected = disclosing_keys(document).expect("parses");
            expected.sort();
            expected.dedup();
            assert_eq!(
                disclosing_paths(document).expect("parses"),
                expected,
                "{}",
                String::from_utf8_lossy(document)
            );
        }
    }

    /// S18-F5: a tagged collection discloses exactly the leaves the untagged
    /// collection does, so the reveal gate and the mask cannot be bypassed by
    /// writing `!!seq`/`!!map` (or an application tag) in front of the value.
    #[test]
    fn tagged_collections_are_classified_like_untagged_ones() {
        let cases: [(&[u8], &[&str], &[&str]); 4] = [
            (
                b"mcp:\n  perplexity:\n    api_keys: !!seq [p-canary]\n",
                &[
                    "mcp",
                    "mcp.perplexity",
                    "mcp.perplexity.api_keys",
                    "mcp.perplexity.api_keys.0",
                ],
                &[],
            ),
            (
                b"credentials: !!map {token: p-canary}\n",
                &["credentials", "credentials.token"],
                &[],
            ),
            (
                b"api_keys: !!seq\n  - p-canary\n",
                &["api_keys", "api_keys.0"],
                &[],
            ),
            (
                b"credentials: !custom\n  token: p-canary\n",
                &["credentials", "credentials.token"],
                &[],
            ),
        ];
        for (document, secret, plain) in cases {
            for key in secret {
                assert!(
                    path_discloses_secret(document, key).expect("parses"),
                    "{}: {key} discloses a value",
                    String::from_utf8_lossy(document)
                );
            }
            for key in plain {
                assert!(
                    !path_discloses_secret(document, key).expect("parses"),
                    "{}: {key} stays printable",
                    String::from_utf8_lossy(document)
                );
            }
        }

        // The mask/migration side names the same leaves as the untagged form.
        assert_eq!(
            disclosing_keys(b"api_keys: !!seq [k-one, k-two]\n").expect("parses"),
            vec!["api_keys.0".to_owned(), "api_keys.1".to_owned()]
        );
        assert_eq!(
            disclosing_keys(b"credentials: !custom {token: p-canary}\n").expect("parses"),
            vec!["credentials.token".to_owned()]
        );
        // A tagged scalar is the scalar it holds: plaintext, and migratable.
        assert_eq!(
            plaintext_keys(b"token: !custom p-canary\n").expect("parses"),
            vec!["token".to_owned()]
        );
        assert_eq!(
            plaintext_keys(b"api_keys: !!seq [p-canary]\n").expect("parses"),
            vec!["api_keys.0".to_owned()]
        );
        // A tagged reference is still structure.
        assert!(
            plaintext_keys(b"token: !!str symvault://_config/x#credential\n")
                .expect("parses")
                .is_empty()
        );
    }

    /// S18-F5: a tag the traversal cannot see through is not a value it may
    /// print. `yaml_edit` parses a tag on an alias while `serde_yaml_ng` refuses
    /// the document, so the whole-file traversal has no answer — and the read
    /// side fails closed on the secret-bearing name instead of staying silent.
    #[test]
    fn a_tag_the_traversal_cannot_see_through_fails_closed() {
        let tagged_alias = b"shared: &s p-canary\napi_keys: !custom *s\n";
        assert!(
            secret_leaves(tagged_alias).is_err(),
            "serde refuses a tagged alias"
        );
        assert!(
            path_discloses_secret(tagged_alias, "api_keys").expect("classifies"),
            "an unclassifiable node under a secret name is treated as secret"
        );
        assert!(
            path_discloses_secret(tagged_alias, "shared").is_ok(),
            "the anchored scalar itself is still classified"
        );
    }

    /// S18-F5: a self-referential anchor cannot loop the read-side traversal.
    /// The branch stops at the anchor it already expanded; a secret name fails
    /// closed, and `secret_leaves` refuses the document serde cannot expand.
    #[test]
    fn a_cyclic_alias_terminates_and_fails_closed() {
        let cyclic = b"api_keys: &x [*x]\nhosts: &y [*y]\n";
        assert!(path_discloses_secret(cyclic, "api_keys").expect("terminates"));
        assert!(!path_discloses_secret(cyclic, "hosts").expect("terminates"));
        assert!(secret_leaves(cyclic).is_err(), "serde refuses a cycle");
    }

    /// S18-F5: a document with several documents is refused whole-file (serde
    /// reads one) and classified by its first document on the read side, which
    /// is the document `config get` addresses (`get_multidoc_first`).
    #[test]
    fn a_multi_document_file_is_classified_by_its_first_document() {
        let multi = b"mcp:\n  perplexity:\n    api_keys: !!seq [p-one]\n---\nmcp:\n  perplexity:\n    api_key: p-two\n";
        assert!(secret_leaves(multi).is_err(), "serde reads one document");
        let first = b"mcp:\n  perplexity:\n    api_keys: !!seq [p-one]\n";
        assert_eq!(
            disclosing_paths(multi).expect("parses"),
            disclosing_paths(first).expect("parses")
        );
        assert_eq!(
            disclosing_paths(first).expect("parses"),
            vec!["mcp.perplexity.api_keys.0".to_owned()]
        );
        assert!(
            !path_discloses_secret(multi, "mcp.perplexity.api_key").expect("parses"),
            "a later document is not readable, so it is not gated"
        );
    }

    /// S18-F4: `config get` reads a document nested up to yaml_edit's parser
    /// limit, which is above serde's recursion limit. The classification must
    /// answer for a readable document instead of refusing it, and it must still
    /// gate a secret that sits below the depth the whole-file traversal refuses.
    #[test]
    fn a_deep_document_is_classified_rather_than_refused() {
        let mut deep = String::from("root:\n");
        let depth = 130;
        for level in 0..depth {
            deep.push_str(&"  ".repeat(level + 1));
            deep.push_str(&format!("level{level}:\n"));
        }
        deep.push_str(&"  ".repeat(depth + 1));
        deep.push_str("api_key: p-deep-canary\n");
        let bytes = deep.as_bytes();
        assert!(
            path_discloses_secret(bytes, "root").expect("classifies the readable depth"),
            "a secret below serde's recursion limit must still be gated"
        );
        assert!(
            secret_leaves(bytes).is_err(),
            "the whole-file traversal is expected to refuse this depth"
        );

        // The frozen contract's 256-deep empty sequence: no secret, no refusal.
        let mut empty = b"a: ".to_vec();
        empty.extend(std::iter::repeat_n(b'[', 256));
        empty.extend(std::iter::repeat_n(b']', 256));
        empty.push(b'\n');
        assert!(!path_discloses_secret(&empty, "a").expect("classifies the parser limit"));
    }

    #[test]
    fn terminal_phases_are_named() {
        assert!(Phase::Complete.is_terminal());
        assert!(Phase::RolledBack.is_terminal());
        for phase in [
            Phase::Journaled,
            Phase::EntriesCreated,
            Phase::ConfigRewritten,
            Phase::Verified,
        ] {
            assert!(!phase.is_terminal(), "{phase}");
            assert_eq!(Phase::parse(phase.as_str()), Some(phase));
        }
    }

    #[test]
    fn hashes_are_lowercase_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
