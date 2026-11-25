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
use unicode_normalization::UnicodeNormalization;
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

/// The cause a whole-document consumer reports for a multi-document stream.
pub const MULTI_DOCUMENT_CAUSE: &str =
    "the stream holds more than one YAML document, so it cannot be classified as a whole";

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
///
/// The comparison runs on a **normalised** spelling, because the vault lives on
/// a case-insensitive filesystem on every macOS host (APFS default) and one
/// storage location can be addressed many ways: `_CONFIG/token`,
/// `_Config/token`, `_config\\token`, `./_config//token` and a compatibility
/// spelling such as a fullwidth underscore all reach the same entry unless the
/// check folds them first (review S9/S10 I4). Paths are NFKC-folded, separators
/// unified, `.` and empty components dropped and ASCII case folded; a leading
/// `..` is left in place because the store refuses traversal separately and a
/// reserved-namespace write must never be the outcome of a spelling.
///
/// Every user-facing writer calls this (`set`, `create`, `import` and the
/// `access` write verbs), so one reservation rule covers every route into the
/// namespace the S18 config-secret migration owns.
#[must_use]
pub fn is_reserved_entry_path(path: &str) -> bool {
    let normalised = normalised_entry_path(path);
    normalised == "_config" || normalised.starts_with(RESERVED_ENTRY_PREFIX)
}

/// The folded form [`is_reserved_entry_path`] compares.
fn normalised_entry_path(path: &str) -> String {
    let folded: String = path.nfkc().collect();
    let mut segments: Vec<String> = Vec::new();
    for raw in folded.split(['/', '\\']) {
        match raw {
            "" | "." => continue,
            other => segments.push(other.to_lowercase()),
        }
    }
    segments.join("/")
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

/// What the config classifier can prove about one YAML node.
///
/// The secret classifier is an **allow-list**, not a list of rejected shapes
/// (review S18-F6/F7/F8). It understands exactly:
///
/// - mappings whose keys are plain or quoted string scalars (untagged or
///   `!!str`), with no unresolved merge key `<<`;
/// - sequences;
/// - scalars;
/// - the core tags that agree with the node they wrap: `!!str`, `!!int`,
///   `!!float`, `!!bool` and `!!null` on a scalar, `!!seq` on a sequence and
///   `!!map` on a mapping;
/// - anchors and aliases;
/// - an application tag (`!custom`) that wraps exactly one scalar, sequence or
///   mapping, which is the shape-neutral unwrap S18-F5 verified.
///
/// Everything else is [`NodeShape::Opaque`]: a complex, tagged, non-string or
/// alias mapping key, the key-carrying standard collections `!!set`, `!!pairs`
/// and `!!omap`, `!!binary` and every other tag outside the allow-list, a
/// standard tag that does not match its node kind, an unresolved merge key, and
/// any entry the parser hands over in a form the traversal cannot read.
///
/// An opaque node is **fail-closed** on every surface: `config get` treats it
/// (and its subtree, and every ancestor that would render it) as secret, so it
/// needs `--reveal` and an approval; `config list` masks the whole node;
/// the migration refuses to act and the Git/backup classifiers report the
/// document as secret-bearing. A construct nobody classified is never printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeShape {
    /// The allow-list understands the node's own shape.
    Understood,
    /// The node is a construct the classifier does not understand.
    Opaque,
}

/// Whether a plain scalar names a mapping key (`true`) or is a typed value.
///
/// Only a plain or quoted scalar can be a name. A plain `null`, boolean or
/// number is not: `serde_yaml_ng` types it, and a typed key was exactly the
/// silent skip of S18-F6 (`api_keys: {7: p-canary}` produced no leaf). The
/// test errs towards "typed" — a plain scalar that merely starts like a number
/// (`-x`, `.hidden`) is treated as opaque too, which fails closed.
fn plain_scalar_names_a_key(scalar: &yaml_edit::Scalar) -> bool {
    if scalar.is_quoted() || scalar.is_block() {
        return true;
    }
    if scalar.is_null()
        || scalar.as_bool().is_some()
        || scalar.as_i64().is_some()
        || scalar.as_f64().is_some()
    {
        return false;
    }
    let text = scalar.as_string();
    // A plain key that carries a YAML indicator where no plain scalar may hold
    // one is not a name this traversal may use. `yaml_edit` reads
    // `*k: p-canary` as one plain key, while `serde_yaml_ng` reads the alias
    // `*k` as the key `shared` and its value `p-canary`: two different trees for
    // one entry, so the mapping is opaque instead of classified from one of
    // them.
    if text.contains(['*', '&', '[', ']', '{', '}', ',', '|', '>', '%', '@', '`'])
        || text.contains(": ")
        || text.ends_with(':')
    {
        return false;
    }
    !matches!(
        text.chars().next(),
        Some(character) if character.is_ascii_digit() || matches!(character, '+' | '-' | '.' | '~')
    )
}

/// Whether a mapping name survives the dotted-path grammar unchanged.
///
/// One path string is shared by every consumer: `yaml_edit`'s `try_set_path`
/// (the mask and the migration rewrite), `lookup_dotted` (verification and the
/// journal binding) and the journal's own keys. That grammar reads an unescaped
/// `.` as a separator, `\` as an escape and `[` as the start of an index, so a
/// name carrying one of them cannot be addressed as one segment: `"a.api_key":
/// p` used to be masked at the **nested** path `a.api_key` while the literal key
/// kept its plaintext (review S18-F10). An empty name is not a segment either —
/// it used to disappear from the path and leave its value at the parent.
/// Control characters (C0, DEL and C1) make the enclosing mapping opaque too.
///
/// A bare number is *not* on that list: the grammar reads an index on an
/// existing mapping as the key it spells (`counters: {"0": 42}` addresses the
/// key `"0"`), which is the documented S18-F4 control.
fn path_segment_is_round_trippable(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|character| matches!(character, '.' | '\\' | '[') || character.is_control())
}

/// The name a mapping key gives its value, when the allow-list understands it.
fn key_name(key: &yaml_edit::YamlNode) -> Option<String> {
    use yaml_edit::YamlNode;
    let name = match key {
        YamlNode::Scalar(scalar) => plain_scalar_names_a_key(scalar).then(|| scalar.as_string())?,
        // A tagged key is a name only when the tag says it is a string and the
        // node under it is that string (`!!str 1` is the name `1`; `!!int 1`
        // and `!custom k` are not names this traversal may use).
        YamlNode::TaggedNode(tagged) => {
            if tagged.resolved_tag().as_deref() != Some("!!str") {
                return None;
            }
            tagged.value()?.as_string()
        }
        _ => return None,
    };
    path_segment_is_round_trippable(&name).then_some(name)
}

/// Whether a key is the merge key `<<` this traversal does not resolve.
///
/// The quoted `"<<"` is an ordinary name; only the plain merge key is opaque,
/// because its value's keys are the *parent's* keys and the classifier cannot
/// name or rewrite them.
fn is_merge_key(key: &yaml_edit::YamlNode) -> bool {
    matches!(
        key,
        yaml_edit::YamlNode::Scalar(scalar)
            if !scalar.is_quoted() && !scalar.is_block() && scalar.as_string() == "<<"
    )
}

/// Whether the classifier understands the shape of one node.
///
/// This is the shared allow-list: the whole-document classifier
/// ([`opaque_nodes`]), the read side ([`path_discloses_secret`]) and the masker
/// ([`masked_document`]) ask the same question. The check is about the node's
/// own tag and kind only; a mapping's keys and every child are checked by the
/// traversal itself.
#[must_use]
pub fn classify_node(node: &yaml_edit::YamlNode) -> NodeShape {
    use yaml_edit::YamlNode;
    match node {
        YamlNode::Scalar(_) | YamlNode::Sequence(_) | YamlNode::Mapping(_) => NodeShape::Understood,
        // An alias is the anchored value it names. An alias whose name runs
        // into the mapping colon (`*k: v`) is not that: `yaml_edit` reads the
        // value as the alias `*k:` and drops the rest as trivia, while
        // `serde_yaml_ng` reads the alias `*k` as a key and `v` as its value.
        // Two trees for one entry is not a shape this classifier may use.
        YamlNode::Alias(alias) => {
            if alias.name().ends_with(':') {
                NodeShape::Opaque
            } else {
                NodeShape::Understood
            }
        }
        YamlNode::TaggedNode(tagged) => {
            let Some(tag) = tagged.resolved_tag() else {
                return NodeShape::Opaque;
            };
            let scalar = tagged.value().is_some();
            let sequence = tagged.as_sequence().is_some();
            let mapping = tagged.as_mapping().is_some();
            if !tag.starts_with("!!") {
                // An application tag is shape-neutral only over exactly one
                // node the traversal can read; a tag on an alias is opaque.
                return if scalar || sequence || mapping {
                    NodeShape::Understood
                } else {
                    NodeShape::Opaque
                };
            }
            match tag.as_str() {
                "!!str" | "!!int" | "!!float" | "!!bool" | "!!null" => {
                    if scalar {
                        NodeShape::Understood
                    } else {
                        NodeShape::Opaque
                    }
                }
                "!!seq" => {
                    if sequence {
                        NodeShape::Understood
                    } else {
                        NodeShape::Opaque
                    }
                }
                "!!map" => {
                    if mapping {
                        NodeShape::Understood
                    } else {
                        NodeShape::Opaque
                    }
                }
                // `!!set`/`!!pairs`/`!!omap` carry data in keys, `!!binary` is
                // not a string this classifier may move, and every other
                // standard tag is not part of the allow-list.
                _ => NodeShape::Opaque,
            }
        }
    }
}

/// Every node of the first document the allow-list does not understand.
///
/// The result holds the dotted path of each **outermost** opaque node, in
/// document order, sorted and deduplicated. The empty path names the document
/// root itself (for example a root mapping with a complex key), which cannot be
/// masked in place and therefore refuses a masked view.
///
/// The traversal is iterative and shares [`classify_node`] with the read side,
/// so a shape cannot be opaque for one consumer and transparent for another. It
/// does not descend into an opaque node: the whole subtree is unclassified by
/// definition. It does not expand aliases either — the anchored node is visited
/// where it is defined, exactly the tree `serde_yaml_ng` reads.
///
/// # Errors
///
/// A document that is not UTF-8 or that `yaml_edit` cannot parse.
pub fn opaque_nodes(bytes: &[u8]) -> Result<Vec<String>, String> {
    use yaml_edit::YamlNode;

    /// One visited node: the node, the index of its parent, and the segment
    /// that names it under that parent. The chain materialises a path only when
    /// an opaque node is found, so a deeply nested document costs one entry per
    /// node rather than one path string per node.
    struct Frame {
        node: YamlNode,
        parent: Option<usize>,
        segment: String,
    }

    /// The children of a node the allow-list understands, or `None` when the
    /// node — or an entry the parser cannot wrap — is opaque.
    fn expand(node: &YamlNode) -> Option<Vec<(YamlNode, String)>> {
        let mut current = node.clone();
        loop {
            if classify_node(&current) == NodeShape::Opaque {
                return None;
            }
            match current {
                YamlNode::Scalar(_) | YamlNode::Alias(_) => return Some(Vec::new()),
                YamlNode::Sequence(sequence) => {
                    let items: Vec<YamlNode> = sequence.values().collect();
                    // `values()` silently skips an item it cannot wrap; a count
                    // mismatch is an entry nobody can classify.
                    if items.len() != sequence.len() {
                        return None;
                    }
                    return Some(
                        items
                            .into_iter()
                            .enumerate()
                            .map(|(index, item)| (item, index.to_string()))
                            .collect(),
                    );
                }
                YamlNode::Mapping(mapping) => {
                    let mut children = Vec::new();
                    for entry in mapping.entries() {
                        let (Some(key), Some(value)) = (entry.key_node(), entry.value_node())
                        else {
                            return None;
                        };
                        if is_merge_key(&key) {
                            return None;
                        }
                        let name = key_name(&key)?;
                        children.push((value, name));
                    }
                    return Some(children);
                }
                YamlNode::TaggedNode(tagged) => {
                    if tagged.value().is_some() {
                        return Some(Vec::new());
                    }
                    if let Some(sequence) = tagged.as_sequence() {
                        current = YamlNode::Sequence(sequence);
                        continue;
                    }
                    if let Some(mapping) = tagged.as_mapping() {
                        current = YamlNode::Mapping(mapping);
                        continue;
                    }
                    return None;
                }
            }
        }
    }

    fn path_of(frames: &[Frame], index: usize) -> String {
        let mut segments = Vec::new();
        let mut current = Some(index);
        while let Some(index) = current {
            let frame = &frames[index];
            if !frame.segment.is_empty() {
                segments.push(frame.segment.as_str());
            }
            current = frame.parent;
        }
        segments.reverse();
        segments.join(".")
    }

    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    let Some(document) = file.documents().next() else {
        return Ok(Vec::new());
    };
    let root = if let Some(mapping) = document.as_mapping() {
        YamlNode::Mapping(mapping)
    } else if let Some(sequence) = document.as_sequence() {
        YamlNode::Sequence(sequence)
    } else if let Some(scalar) = document.as_scalar() {
        YamlNode::Scalar(scalar)
    } else if let Some(tagged) = document.as_tagged() {
        YamlNode::TaggedNode(tagged)
    } else {
        return Ok(Vec::new());
    };
    // The document root is visited as a node so a root mapping with a complex
    // key is named by the empty path instead of being skipped.
    let mut frames: Vec<Frame> = vec![Frame {
        node: root,
        parent: None,
        segment: String::new(),
    }];
    let mut pending: Vec<usize> = vec![0];
    let mut out = Vec::new();
    while let Some(index) = pending.pop() {
        let node = frames[index].node.clone();
        match expand(&node) {
            None => out.push(path_of(&frames, index)),
            Some(children) => {
                for (child, segment) in children {
                    frames.push(Frame {
                        node: child,
                        parent: Some(index),
                        segment,
                    });
                    pending.push(frames.len() - 1);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Whether the byte stream holds more than one YAML document.
///
/// `config get` reads the **first** document (the frozen `get_multidoc_first`
/// contract), but no other surface may act on one document and let the rest
/// through: `config list` returned the original bytes whenever the first
/// document had nothing to mask, and the migration reported "nothing to
/// migrate" for a later document it never looked at (review S18-F9). Every
/// whole-document consumer counts the stream once, here, and refuses a stream
/// with a second document — including an empty or comment-only one, because it
/// is still a document the string-based path grammar cannot address.
///
/// # Errors
///
/// The stream is not UTF-8 or does not parse, so its cardinality is unknown; the
/// caller's own parser reports that refusal.
pub fn is_multi_document(bytes: &[u8]) -> Result<bool, String> {
    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    Ok(file.documents().nth(1).is_some())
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
/// A document that is not UTF-8, does not parse, or holds a construct outside
/// the allow-list ([`opaque_nodes`]) yields the cause; the caller refuses
/// rather than acting on a document it cannot read completely. A silently
/// skipped entry — the S18-F6/F7/F8 bypasses — would be a leaf set that omits a
/// value this traversal was asked to protect, so the refusal is the contract.
/// The same applies to an entry whose key the value tree types as something
/// other than a string while `yaml_edit` read it as a name: that is a parser
/// divergence, and the walk reports it instead of skipping the entry.
pub fn secret_leaves(bytes: &[u8]) -> Result<Vec<SecretLeaf>, String> {
    use serde_yaml_ng::Value;

    fn walk_mapping(
        mapping: &serde_yaml_ng::Mapping,
        prefix: &str,
        out: &mut Vec<SecretLeaf>,
        unreadable: &mut bool,
    ) {
        for (key, child) in mapping {
            let Some(name) = key.as_str() else {
                // `opaque_nodes` refuses every key the allow-list does not read
                // as a name, so reaching this branch means the two parsers
                // disagree about the entry. Refuse the document instead of
                // skipping the entry — a silent skip is exactly S18-F6.
                *unreadable = true;
                continue;
            };
            let dotted = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}.{name}")
            };
            let secret = crate::config::leaf_is_secret_bearing(name);
            match untag(child) {
                Value::Mapping(mapping) => walk_mapping(mapping, &dotted, out, unreadable),
                Value::Sequence(sequence) => {
                    walk_sequence(sequence, &dotted, secret, out, unreadable);
                }
                scalar => {
                    if secret {
                        out.push(scalar_leaf(&dotted, scalar));
                    }
                }
            }
        }
    }

    fn walk_sequence(
        sequence: &[Value],
        prefix: &str,
        secret: bool,
        out: &mut Vec<SecretLeaf>,
        unreadable: &mut bool,
    ) {
        for (index, item) in sequence.iter().enumerate() {
            let dotted = format!("{prefix}.{index}");
            match untag(item) {
                Value::Mapping(mapping) => walk_mapping(mapping, &dotted, out, unreadable),
                Value::Sequence(nested) => walk_sequence(nested, &dotted, secret, out, unreadable),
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
    // One document, or a refusal (review S18-F9): `serde_yaml_ng` reads the
    // first document of a stream, so a classification of a multi-document file
    // would describe a subset of what the file holds.
    if is_multi_document(bytes)? {
        return Err(MULTI_DOCUMENT_CAUSE.to_owned());
    }
    // The allow-list runs first: a construct this traversal does not positively
    // understand is refused whole-document, never skipped entry by entry
    // (review S18-F6/F7/F8).
    if let Some(first) = opaque_nodes(bytes)?.first() {
        let where_ = if first.is_empty() {
            "the document root".to_owned()
        } else {
            format!("{first:?}")
        };
        return Err(format!(
            "the document holds a YAML construct the secret classifier does not understand at \
             {where_} (a complex, tagged or non-string mapping key, a merge key, \
             !!set/!!pairs/!!omap, or a tag that does not match its node), so it cannot be \
             classified"
        ));
    }
    let document: Value = serde_yaml_ng::from_str(source)
        .map_err(|error| format!("the document does not parse: {error}"))?;
    let mut out = Vec::new();
    let mut unreadable = false;
    if let Value::Mapping(mapping) = &document {
        walk_mapping(mapping, "", &mut out, &mut unreadable);
    }
    if unreadable {
        return Err(
            "the document holds a mapping entry the two parsers read differently (a key that is \
             not a string in the value tree), so it cannot be classified"
                .to_owned(),
        );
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
/// As [`secret_leaves`] — including a document outside the allow-list, which
/// this function will not turn into a partial leaf set.
pub fn disclosing_keys(bytes: &[u8]) -> Result<Vec<String>, String> {
    Ok(secret_leaves(bytes)?
        .into_iter()
        .filter(|leaf| leaf.kind.discloses_a_value())
        .map(|leaf| leaf.key)
        .collect())
}

/// The masked view of a config document, or `None` when there is nothing to
/// mask.
///
/// One implementation for `config list` (review S18-C3/S18-F6/F7/F8): the
/// secret-bearing leaves of the shared traversal are replaced by `***`, and an
/// opaque node — a shape outside the allow-list ([`opaque_nodes`]) — is masked
/// **as a whole** (`api_keys: !!set {…}` becomes `api_keys: '***'`), because
/// its member names and values were never classified. The rest of the document
/// is still masked from the leaves the traversal does know, so one opaque entry
/// cannot keep an unrelated plaintext secret visible.
///
/// The second pass runs on the document with the opaque nodes already replaced:
/// what is left is inside the allow-list, so [`disclosing_keys`] can name it.
///
/// A document whose **root** is opaque cannot be masked in place (the whole
/// document is the construct); that is a refusal, never a raw print. A stream
/// with more than one document ([`is_multi_document`]) is a refusal too: the
/// caller treats `None` as "print the original bytes", so a masker that even
/// looked at one document would return the others verbatim (review S18-F9).
///
/// The last step proves the mask worked instead of assuming it: every
/// secret-bearing leaf of the masked bytes must hold `***`. A path the editor
/// addressed somewhere else — the S18-F10 dotted-name bug — would otherwise
/// return a document that still prints the plaintext.
///
/// # Errors
///
/// A stream that is not UTF-8 or does not parse, holds more than one document,
/// whose root is opaque, whose named leaves the editor cannot address, or that
/// still discloses a value after masking.
pub fn masked_document(bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    use yaml_edit::path::YamlPath;

    if is_multi_document(bytes)? {
        return Err(MULTI_DOCUMENT_CAUSE.to_owned());
    }
    let source =
        std::str::from_utf8(bytes).map_err(|_| "the document is not valid UTF-8".to_owned())?;
    let opaque = opaque_nodes(bytes)?;
    if opaque.iter().any(String::is_empty) {
        return Err(
            "the document root holds a YAML construct the secret classifier does not understand \
             (a complex, tagged or non-string mapping key, a merge key or a tag outside the \
             allow-list), so no masked view of it can be produced"
                .to_owned(),
        );
    }
    let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(source)
        .map_err(|error| format!("the document cannot be edited: {error}"))?;
    let Some(document) = file.documents().next() else {
        // An empty document holds nothing to mask, exactly as before this rule:
        // `config list` prints the (empty) bytes.
        return Ok(None);
    };
    for path in &opaque {
        document
            .try_set_path(path.as_str(), "***")
            .map_err(|_| format!("the unclassifiable YAML node {path:?} cannot be masked"))?;
    }
    let intermediate = document.to_string().into_bytes();
    let paths = disclosing_keys(&intermediate)?;
    let masked = if paths.is_empty() {
        if opaque.is_empty() {
            // Nothing to mask: `config list` prints the original bytes.
            return Ok(None);
        }
        intermediate
    } else {
        let file = <yaml_edit::YamlFile as std::str::FromStr>::from_str(
            std::str::from_utf8(&intermediate)
                .map_err(|_| "the document is not valid UTF-8".to_owned())?,
        )
        .map_err(|error| format!("the document cannot be edited: {error}"))?;
        let document = file
            .documents()
            .next()
            .ok_or_else(|| "the document holds no YAML document".to_owned())?;
        for path in paths {
            // A path the editor cannot address is a refusal, not a visible
            // value: the mask is the whole point of the listing.
            document
                .try_set_path(path.as_str(), "***")
                .map_err(|_| format!("the secret-bearing key {path:?} cannot be masked"))?;
        }
        document.to_string().into_bytes()
    };
    // Postcondition (review S18-F10): the bytes returned to `config list` hold
    // no disclosed value. A leaf that names a secret-bearing key and does not
    // hold the mask is a path this masker addressed somewhere else.
    for leaf in secret_leaves(&masked)? {
        if leaf.kind.discloses_a_value()
            && leaf.value.as_ref().map(|value| value.as_str()) != Some("***")
        {
            return Err(format!(
                "the secret-bearing key {:?} is still readable after masking",
                leaf.key
            ));
        }
    }
    Ok(Some(masked))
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
/// A non-secret plural element (`hosts.0`) and a *quoted* numeric mapping key
/// (`counters: {"0": 42}`) disclose nothing: only the leaf names the one
/// classifier marks secret, and a numeric segment is never assumed to be a
/// sequence index. A typed key (`counters: {0: 42}`) is outside the allow-list
/// and therefore opaque ([`opaque_nodes`]), not silently skipped.
/// A reference is not a value, so a path whose only leaves are references or
/// blanks is not gated (the caller prints the reference structurally).
///
/// # Errors
///
/// As [`secret_leaves`]: a document that cannot be analysed is a refusal, never
/// an unclassified value.
pub fn path_discloses_secret(bytes: &[u8], key: &str) -> Result<bool, String> {
    let inside = |leaf: &str| {
        leaf == key
            || leaf
                .strip_prefix(key)
                .is_some_and(|rest| rest.starts_with('.'))
    };
    if disclosing_paths(bytes)?.iter().any(|leaf| inside(leaf)) {
        return Ok(true);
    }
    // An opaque node is a subtree nobody classified, so its value is secret
    // whatever the enclosing name is called (review S18-F6/F7/F8): the read is
    // gated when the requested path is the node, contains it, or sits inside
    // it. The empty path is a document whose root is opaque, which gates every
    // readable path.
    Ok(opaque_nodes(bytes)?.iter().any(|node| {
        node.is_empty()
            || inside(node)
            || key
                .strip_prefix(node.as_str())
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
                    // A tag the traversal cannot see through (a tag on an
                    // alias, say): fail closed rather than print a value no
                    // traversal classified.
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
/// A stream that holds more than one document (the caller's classification
/// covers one document only; review S18-F9), a document that does not parse, or
/// a key the editor cannot address.
pub fn rewrite_values(bytes: &[u8], replacements: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    use yaml_edit::path::YamlPath;

    if is_multi_document(bytes)? {
        return Err(MULTI_DOCUMENT_CAUSE.to_owned());
    }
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

    /// Review S9/S10 I4: one storage location on a case-insensitive APFS
    /// volume, many spellings. Every one of them is the reserved namespace.
    #[test]
    fn the_reserved_prefix_is_case_insensitive_and_normalisation_safe() {
        for reserved in [
            "_config/token",
            "_CONFIG/token",
            "_Config/token",
            "_config\\token",
            "./_config/token",
            "//_config//token",
            "_config",
            "_CONFIG",
            // A fullwidth low line and a fullwidth `c` NFKC-fold onto `_config`.
            "\u{ff3f}config/token",
            "_\u{ff43}onfig/token",
        ] {
            assert!(
                is_reserved_entry_path(reserved),
                "{reserved:?} addresses the reserved namespace"
            );
        }
        for ordinary in [
            "github/login",
            "config/token",
            "_configuration/token",
            "notes/_config",
            "a/b/_CONFIG",
            "team/_configs/token",
        ] {
            assert!(
                !is_reserved_entry_path(ordinary),
                "{ordinary:?} is an ordinary entry path"
            );
        }
    }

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
        let document = b"mcp:\n  perplexity:\n    api_keys:\n      - k-one\n      - k-two\n    base_url: https://api.example.invalid\n  credentials:\n    - token: t-one\n  rotation:\n    secret:\n      - s-one\nhosts:\n  - host-one\ncounters:\n  \"0\": 42\n";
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
    /// style, quoted keys, anchors and aliases, and a sequence of mappings. A
    /// name the path grammar cannot address (a literal dot, a backslash, a
    /// bracket) is *not* in this corpus: `secret_leaves` refuses it whole-file
    /// while the read side gates its parent, which is the asserted divergence of
    /// the allow-list (review S18-F10).
    #[test]
    fn the_read_side_traversal_agrees_with_secret_leaves() {
        for document in [
            b"mcp:\n  perplexity:\n    api_keys:\n      - k-one\n      - k-two\n    base_url: https://api.example.invalid\n  credentials:\n    - token: t-one\n  rotation:\n    secret:\n      - s-one\nhosts:\n  - host-one\ncounters:\n  \"0\": 42\n".as_slice(),
            b"token: t\nsecret: null\nwebhooks:\n  - ''\n  - symvault://_config/x#credential\nproviders:\n  - api_key: k\n    name: n\n  - api_key: symvault://_config/y#credential\n".as_slice(),
            b"a:\n  b:\n    c:\n      password: p\nnumbers:\n  tokens:\n    - 42\n".as_slice(),
            // S18-F5: a tagged flow sequence, and a tagged scalar beside it.
            b"mcp:\n  perplexity:\n    api_keys: !!seq [k-one]\n    api_key: !!str k-two\n".as_slice(),
            // S18-F5: a tagged block sequence, and a tagged block mapping.
            b"api_keys: !!seq\n  - k-one\ncredentials: !!map\n  token: t-one\nmcp:\n  tokens: !!map\n    primary: t-two\n".as_slice(),
            // S18-F5: the same shapes under an application tag.
            b"api_keys: !custom [k-one]\ncredentials: !custom\n  token: t-one\ntoken: !custom p-canary\n".as_slice(),
            // Flow style, quoted keys and a quoted name with a colon.
            b"mcp: {perplexity: {api_key: k, base_url: https://api.example.invalid}}\n\"token\": \"t\"\n\"colon:key\": t-two\nhosts: [h]\n".as_slice(),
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

    /// S18-F6/F7/F8: the two traversals must agree about a shape neither can
    /// read. The read side (`disclosing_paths`, used by `config get`) gates the
    /// opaque node and every path that would render it, while the whole-file
    /// side (`secret_leaves`, used by the migration and the Git scans) refuses
    /// the document. Neither may stay silent, and neither may name a leaf the
    /// other cannot see.
    #[test]
    fn the_two_traversals_agree_that_an_opaque_shape_fails_closed() {
        let canary = "p-canary";
        let shapes = [
            (
                "complex key",
                format!("mcp:\n  ? [a, b]\n  : {{token: {canary}}}\n"),
                "mcp",
            ),
            (
                "tagged key",
                format!("api_keys:\n  !custom token: {canary}\n"),
                "api_keys",
            ),
            (
                "typed key",
                format!("api_keys:\n  7: {canary}\n"),
                "api_keys",
            ),
            (
                "alias key",
                format!("anchor: &k shared\napi_keys:\n  ? *k\n  : {canary}\n"),
                "api_keys",
            ),
            ("set", format!("api_keys: !!set\n  {canary}:\n"), "api_keys"),
            (
                "pairs",
                format!("api_keys: !!pairs\n  - {canary}: null\n"),
                "api_keys",
            ),
            (
                "omap",
                format!("api_keys: !!omap\n  - {canary}: null\n"),
                "api_keys",
            ),
            (
                "binary",
                "api_keys: !!binary cC1jYW5hcnk=\n".to_owned(),
                "api_keys",
            ),
            (
                "str on a mapping",
                format!("api_key: !!str {{nested: {canary}}}\n"),
                "api_key",
            ),
            (
                "seq on a mapping",
                format!("api_key: !!seq {{nested: {canary}}}\n"),
                "api_key",
            ),
            (
                "map on a sequence",
                format!("api_key: !!map [{canary}]\n"),
                "api_key",
            ),
            (
                "merge key",
                format!("mcp:\n  <<: {{token: {canary}}}\n"),
                "mcp",
            ),
        ];
        for (label, document, path) in shapes {
            let bytes = document.as_bytes();
            assert_eq!(
                opaque_nodes(bytes).expect("parses"),
                vec![path.to_owned()],
                "{label}"
            );
            assert!(
                secret_leaves(bytes).is_err(),
                "{label}: the whole-file side refuses"
            );
            assert!(
                path_discloses_secret(bytes, path).expect("classifies"),
                "{label}: the read side gates {path}"
            );
            // A path inside the opaque subtree is gated too: `config get` would
            // render it from the same unclassified node.
            assert!(
                path_discloses_secret(bytes, &format!("{path}.nested")).expect("classifies"),
                "{label}: a path inside the opaque subtree is gated"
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

    /// S18-F6/F7/F8: the classifier is an **allow-list**. A construct it does
    /// not positively understand is opaque, and an opaque node is fail-closed on
    /// every consumer: the read side gates it (whatever the enclosing name is
    /// called), the masker replaces the whole node, and the migration and Git
    /// classifiers refuse the document instead of producing a partial leaf set.
    #[test]
    fn shapes_outside_the_allow_list_are_opaque_everywhere() {
        /// What the allow-list must say about one document.
        #[derive(Clone, Copy)]
        enum Expect {
            /// The node at this path is outside the allow-list.
            Opaque(&'static str),
            /// The document root itself is outside the allow-list.
            OpaqueRoot,
            /// The document is understood, and this leaf is secret-bearing.
            Secret(&'static str),
            /// The document is understood and discloses nothing.
            Plain,
        }

        let canary = "p-canary";
        let cases: Vec<(&str, String, Expect)> = vec![
            (
                "complex key under a secret name",
                "mcp:\n  ? [provider, primary]\n  : {token: p-canary}\n".to_owned(),
                Expect::Opaque("mcp"),
            ),
            (
                "complex key under a non-secret name",
                "hosts:\n  ? [one, two]\n  : [p-canary]\n".to_owned(),
                Expect::Opaque("hosts"),
            ),
            (
                "tagged (!!int) key under a secret name",
                "api_keys:\n  !!int 9: p-canary\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "tagged (!!int) key under a non-secret name",
                "hosts:\n  !!int 9: p-canary\n".to_owned(),
                Expect::Opaque("hosts"),
            ),
            (
                "alias key under a secret name",
                "anchor: &k shared\napi_keys:\n  ? *k\n  : p-canary\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "alias key written as `*k: v`",
                "anchor: &k shared\napi_keys:\n  *k: p-canary\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "!!set under a secret name",
                "api_keys: !!set\n  p-canary:\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "!!set under a non-secret name",
                "hosts: !!set\n  p-canary:\n".to_owned(),
                Expect::Opaque("hosts"),
            ),
            (
                "!!pairs under a secret name",
                "api_keys: !!pairs\n  - p-canary: null\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "!!omap under a secret name",
                "api_keys: !!omap\n  - p-canary: null\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "!!binary under a secret name",
                "api_keys: !!binary cC1jYW5hcnk=\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "!!str on a flow mapping",
                "api_key: !!str {nested: p-canary}\n".to_owned(),
                Expect::Opaque("api_key"),
            ),
            (
                "!!str on a block mapping",
                "api_key: !!str\n  nested: p-canary\n".to_owned(),
                Expect::Opaque("api_key"),
            ),
            (
                "!!seq on a mapping",
                "api_key: !!seq {nested: p-canary}\n".to_owned(),
                Expect::Opaque("api_key"),
            ),
            (
                "!!map on a sequence",
                "api_key: !!map [p-canary]\n".to_owned(),
                Expect::Opaque("api_key"),
            ),
            (
                "merge key under a secret name",
                "mcp:\n  <<: {token: p-canary}\n".to_owned(),
                Expect::Opaque("mcp"),
            ),
            (
                "merge key under a non-secret name",
                "hosts:\n  <<: {name: p-canary}\n".to_owned(),
                Expect::Opaque("hosts"),
            ),
            (
                "typed (int) key under a secret name",
                "api_keys:\n  7: p-canary\n".to_owned(),
                Expect::Opaque("api_keys"),
            ),
            (
                "typed (int) key under a non-secret name",
                "hosts:\n  7: p-canary\n".to_owned(),
                Expect::Opaque("hosts"),
            ),
            (
                "complex key at the document root",
                "? [one, two]\n: {token: p-canary}\n".to_owned(),
                Expect::OpaqueRoot,
            ),
            // Controls: an application tag stays shape-neutral (S18-F5), a
            // quoted numeric key is a name, and `!!str` on a scalar is the
            // scalar it wraps.
            (
                "application tag on a scalar under a secret name",
                "api_key: !customly p-canary\n".to_owned(),
                Expect::Secret("api_key"),
            ),
            (
                "application tag on a scalar under a non-secret name",
                "hosts: !customly p-canary\n".to_owned(),
                Expect::Plain,
            ),
            (
                "quoted numeric key",
                "counters:\n  \"7\": 42\n".to_owned(),
                Expect::Plain,
            ),
            (
                "!!str on a scalar",
                "api_key: !!str p-canary\n".to_owned(),
                Expect::Secret("api_key"),
            ),
            (
                "!!map on a mapping",
                "credentials: !!map {token: p-canary}\n".to_owned(),
                Expect::Secret("credentials.token"),
            ),
        ];

        for (label, document, expect) in cases {
            let bytes = document.as_bytes();
            let masked = masked_document(bytes);
            match expect {
                Expect::Opaque(path) => {
                    assert_eq!(
                        opaque_nodes(bytes).expect("parses"),
                        vec![path.to_owned()],
                        "{label}: {document}"
                    );
                    assert!(
                        path_discloses_secret(bytes, path).expect("classifies"),
                        "{label}: {path} must be gated"
                    );
                    assert!(
                        !path_discloses_secret(bytes, "unrelated").expect("classifies"),
                        "{label}: an unrelated path stays printable"
                    );
                    let masked = masked.expect("a nested opaque node is maskable");
                    let masked =
                        String::from_utf8(masked.expect("something is masked")).expect("UTF-8");
                    assert!(masked.contains("***"), "{label}: nothing masked: {masked}");
                    assert!(!masked.contains(canary), "{label}: leaked: {masked}");
                    assert!(
                        secret_leaves(bytes).is_err(),
                        "{label}: the leaf set refuses an opaque node"
                    );
                    assert!(plaintext_candidates(bytes).is_err(), "{label}");
                    assert!(plaintext_keys(bytes).is_err(), "{label}");
                }
                Expect::OpaqueRoot => {
                    assert_eq!(
                        opaque_nodes(bytes).expect("parses"),
                        vec![String::new()],
                        "{label}: the root is opaque: {document}"
                    );
                    assert!(
                        path_discloses_secret(bytes, "mcp").expect("classifies"),
                        "{label}: every path is gated"
                    );
                    assert!(
                        masked.is_err(),
                        "{label}: a root opaque document cannot be masked"
                    );
                    assert!(plaintext_candidates(bytes).is_err(), "{label}");
                    assert!(plaintext_keys(bytes).is_err(), "{label}");
                }
                Expect::Secret(leaf) => {
                    assert!(
                        opaque_nodes(bytes).expect("parses").is_empty(),
                        "{label}: stays inside the allow-list: {document}"
                    );
                    assert!(
                        path_discloses_secret(bytes, leaf).expect("classifies"),
                        "{label}: {leaf} discloses a value"
                    );
                    assert!(
                        plaintext_keys(bytes)
                            .expect("classifies")
                            .contains(&leaf.to_owned()),
                        "{label}: the migration classifies {leaf}"
                    );
                    let masked = masked.expect("maskable");
                    let masked =
                        String::from_utf8(masked.expect("something is masked")).expect("UTF-8");
                    assert!(!masked.contains(canary), "{label}: leaked: {masked}");
                }
                Expect::Plain => {
                    assert!(
                        opaque_nodes(bytes).expect("parses").is_empty(),
                        "{label}: stays inside the allow-list: {document}"
                    );
                    assert!(
                        !path_discloses_secret(bytes, "hosts").expect("classifies")
                            && !path_discloses_secret(bytes, "counters").expect("classifies"),
                        "{label}: nothing is gated"
                    );
                }
            }
        }
    }

    /// S18-F6/F7/F8: the mask has nothing to replace in a document that holds no
    /// node at all — `config list` keeps printing the empty (or comment-only)
    /// bytes, as Go does (`list_empty` in `testdata/port/cli/config-inspect.json`).
    #[test]
    fn an_empty_document_has_nothing_to_mask() {
        for document in [b"".as_slice(), b"\n", b"# only a comment\n", b"~\n"] {
            assert_eq!(
                masked_document(document).expect("classifies"),
                None,
                "{}",
                String::from_utf8_lossy(document)
            );
            assert!(
                opaque_nodes(document).expect("classifies").is_empty(),
                "{}",
                String::from_utf8_lossy(document)
            );
        }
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

    /// S18-F9: a stream with more than one YAML document cannot be classified
    /// as a whole. `config list` interprets `Ok(None)` as "print the original
    /// bytes", so the masker must refuse such a stream — otherwise an empty,
    /// comment-only or benign first document returns the **later** documents
    /// verbatim (review round 6, Critical).
    #[test]
    fn s18_f9_a_multi_document_stream_has_no_masked_view() {
        // A leading `---` opens the *first* document, so an empty or
        // comment-only first document needs its own marker pair.
        for (label, stream) in [
            ("plain first", "hosts: [one]\n---\napi_keys: [p-later]\n"),
            ("empty first", "---\n---\napi_keys: [p-later]\n"),
            (
                "comment-only first",
                "---\n# nothing\n---\napi_keys: [p-later]\n",
            ),
            (
                "opaque later",
                "hosts: [one]\n---\napi_keys: !!set\n  p-later:\n",
            ),
            ("empty later", "hosts: [one]\n---\n"),
        ] {
            let bytes = stream.as_bytes();
            assert!(
                is_multi_document(bytes).expect("parses"),
                "{label}: the stream must count as more than one document"
            );
            assert!(
                masked_document(bytes).is_err(),
                "{label}: the masker returned a view of a multi-document stream"
            );
            assert!(
                secret_leaves(bytes).is_err(),
                "{label}: the classifier accepted a multi-document stream"
            );
            assert!(
                plaintext_keys(bytes).is_err(),
                "{label}: the plaintext scan accepted a multi-document stream"
            );
            // The read side keeps the frozen first-document contract: a later
            // document is neither readable nor gated by `config get`.
            assert!(
                disclosing_paths(bytes)
                    .expect("parses")
                    .iter()
                    .all(|path| !path.contains("later")),
                "{label}: a later document was classified as readable"
            );
        }
        // The single-document controls are unchanged.
        assert!(
            !is_multi_document(b"hosts: [one]\n").expect("parses"),
            "one document is one document"
        );
        assert_eq!(
            masked_document(b"hosts: [one]\n").expect("parses"),
            None,
            "a document without a secret still prints unchanged"
        );
        assert_eq!(
            masked_document(b"").expect("parses"),
            None,
            "an empty stream still prints unchanged"
        );
    }

    /// S18-F10: a mapping name the dotted-path grammar cannot round-trip is
    /// **opaque** under the allow-list. The classifier flattens names into a
    /// dot-joined path and `yaml_edit`'s parser reads an unescaped `.` as a
    /// separator, `\` as an escape and `[` as an index start, so a literal
    /// `"a.api_key"` used to be masked at a *different* path while the literal
    /// key kept its plaintext (review round 6, Critical).
    #[test]
    fn s18_f10_a_name_the_path_grammar_cannot_address_is_opaque() {
        for (label, document, canary) in [
            (
                "dotted leaf at the root",
                "\"a.api_key\": p-dotted-root\n",
                "p-dotted-root",
            ),
            (
                "dotted leaf under a parent",
                "mcp:\n  \"perplexity.api_key\": p-dotted-nested\n",
                "p-dotted-nested",
            ),
            (
                "dotted mapping under a secret name",
                "mcp:\n  \"retry.token\": p-dotted-map\n",
                "p-dotted-map",
            ),
            (
                "literal/nested collision",
                "\"a.b\": {api_key: p-literal}\na: {b: {api_key: p-nested}}\n",
                "p-literal",
            ),
            ("backslash", "\"a\\\\b\": p-backslash\n", "p-backslash"),
            ("bracket", "\"a[b]\": p-bracket\n", "p-bracket"),
            ("empty name", "\"\": p-empty\n", "p-empty"),
            ("DEL", "\"a\\x7Fb\": p-del\n", "p-del"),
            ("C1 NEL", "mcp:\n  \"a\\u0085b\": p-nel\n", "p-nel"),
        ] {
            let bytes = document.as_bytes();
            assert!(
                !opaque_nodes(bytes).expect("parses").is_empty(),
                "{label}: no opaque node was named"
            );
            assert!(
                secret_leaves(bytes).is_err(),
                "{label}: the classifier accepted a name it cannot address"
            );
            // The read side gates the opaque ancestor in text and JSON alike,
            // so `config get` cannot render the literal key either.
            for parent in opaque_nodes(bytes).expect("parses") {
                if !parent.is_empty() {
                    assert!(
                        path_discloses_secret(bytes, &parent).expect("parses"),
                        "{label}: the parent {parent:?} is not gated"
                    );
                }
            }
            match masked_document(bytes) {
                // A root-level opaque node cannot be masked in place: refusal.
                Err(_) => {}
                Ok(Some(masked)) => {
                    let text = String::from_utf8(masked).expect("utf-8");
                    assert!(
                        !text.contains(canary),
                        "{label}: the mask leaked {canary}: {text}"
                    );
                    assert!(text.contains("***"), "{label}: nothing was masked: {text}");
                }
                Ok(None) => panic!("{label}: the masker returned the raw document"),
            }
        }
        // A quoted name the grammar can address is still an ordinary name, and
        // a plain numeric name still resolves to the mapping key it spells.
        for document in [
            b"\"rate limit\": 3\nhosts: [h]\n".as_slice(),
            b"counters:\n  \"0\": 42\n".as_slice(),
            b"\"colon:key\": value\n".as_slice(),
        ] {
            assert!(
                opaque_nodes(document).expect("parses").is_empty(),
                "{}",
                String::from_utf8_lossy(document)
            );
        }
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
