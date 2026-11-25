//! Prompt composition: the only place that decides what the approval sheet
//! says.
//!
//! Everything is composed from validated parts (design §5.3, §4.2.8, §7.5.2):
//! the product is always named "Symaira Vault", the caller line states whether
//! the caller was authenticated, and path, field, name and context text have
//! control, bidi and zero-width characters removed before they are shown. A
//! long path is truncated in the middle and carries the first eight hex
//! characters of the SHA-256 of the full (sanitised) value, so the person
//! approving can still tell two sibling paths apart.

use std::fmt;

use super::error::GateError;
use super::operation::GateOperation;
use super::version::sha256_short;

/// The display name used by every prompt (the wrapper's name).
pub const APP_NAME: &str = "Symaira Vault";
/// The Team ID that makes a Desktop caller a *verified* caller.
pub const VERIFIED_TEAM_ID: &str = "M4744F3TAA";
/// Longest rendered path, in characters.
pub const MAX_PATH_CHARS: usize = 120;
/// Longest rendered field name, in characters.
pub const MAX_FIELD_CHARS: usize = 64;
/// Longest rendered caller name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Longest caller-supplied context line, in characters.
pub const MAX_CONTEXT_CHARS: usize = 200;
/// Longest caller-supplied suffix the iOS host may add (design §7.5.2).
pub const MAX_HOST_SUFFIX_CHARS: usize = 40;

/// Characters removed from any displayed text: C0/C1 controls, bidi controls
/// and zero-width characters.
const DROPPED_RANGES: [(char, char); 7] = [
    ('\u{0000}', '\u{001f}'),
    ('\u{007f}', '\u{009f}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{2028}', '\u{202e}'),
    ('\u{2066}', '\u{2069}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
];

fn is_displayable(character: char) -> bool {
    if character == '\u{061c}' || character == '\u{180e}' || character == '\n' || character == '\t'
    {
        return false;
    }
    !DROPPED_RANGES
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&character))
}

/// Removes control, bidi and zero-width characters, then truncates in the
/// middle to `max_chars` with the SHA-256-8 marker of the full value.
///
/// Process and profile names additionally drop `"` and `\` before they are
/// rendered (see [`Requester::line`]) so a name cannot close the quoting the
/// product put around it.
#[must_use]
pub fn sanitize_display(value: &str, max_chars: usize) -> String {
    let cleaned: String = value
        .chars()
        .filter(|character| is_displayable(*character))
        .collect();
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    truncate_middle(&cleaned, max_chars)
}

/// Middle-truncates already-sanitised text and appends the digest marker.
///
/// The marker is `…<sha256-8>…`, ten characters. Values shorter than the marker
/// are truncated from the end instead of producing a marker-only string.
fn truncate_middle(cleaned: &str, max_chars: usize) -> String {
    const MARKER_CHARS: usize = 10;
    let characters: Vec<char> = cleaned.chars().collect();
    let digest = sha256_short(cleaned.as_bytes());
    if max_chars <= MARKER_CHARS + 2 || characters.len() <= max_chars {
        let mut out: String = characters
            .iter()
            .take(max_chars.saturating_sub(1))
            .collect();
        out.push('\u{2026}');
        return out;
    }
    let keep = max_chars - MARKER_CHARS;
    let head_len = keep.div_ceil(2);
    let tail_len = keep - head_len;
    let mut out = String::with_capacity(max_chars);
    out.extend(characters.iter().take(head_len));
    out.push('\u{2026}');
    out.push_str(&digest);
    out.push('\u{2026}');
    out.extend(characters.iter().skip(characters.len() - tail_len));
    out
}

/// Who is asking for the value, and how far that was verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Requester {
    /// `getppid` + `SecCodeCheckValidity` matched the Desktop bundle and Team ID.
    VerifiedDesktop { team_id: String },
    /// Any other parent process: the name is shown, the claim is not.
    UnverifiedProcess { name: String, pid: u32 },
    /// An MCP caller: the profile name is shown and explicitly not authenticated.
    AgentProfile { name: String },
    /// The application that embeds this library and presents the sheet itself
    /// (the iOS host, design §7.5.2). There is no parent process to inspect:
    /// the sheet is drawn by the same process that asked, so the line says so
    /// instead of claiming a verification the FFI cannot perform.
    HostApplication { name: String },
}

impl Requester {
    /// Builds a Desktop requester that is only rendered as verified when the
    /// Team ID is the product's own.
    #[must_use]
    pub fn desktop(team_id: impl Into<String>) -> Self {
        Self::VerifiedDesktop {
            team_id: team_id.into(),
        }
    }

    fn name(value: &str) -> String {
        value
            .chars()
            .filter(|character| *character != '"' && *character != '\\')
            .collect::<String>()
    }

    /// The second line of the prompt.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::VerifiedDesktop { team_id } if team_id == VERIFIED_TEAM_ID => {
                format!("Caller: Symaira Desktop (verified, Team ID {VERIFIED_TEAM_ID})")
            }
            Self::VerifiedDesktop { team_id } => {
                // A caller that presents any other Team ID never gets the
                // verified wording, whatever the platform check claimed.
                format!(
                    "Caller: unverified process \"Symaira Desktop\" (Team ID {}) \u{2014} not authenticated",
                    sanitize_display(&Self::name(team_id), MAX_NAME_CHARS)
                )
            }
            Self::UnverifiedProcess { name, pid } => format!(
                "Caller: unverified process \"{}\" (pid {pid}) \u{2014} not authenticated",
                sanitize_display(&Self::name(name), MAX_NAME_CHARS)
            ),
            Self::AgentProfile { name } => format!(
                "Caller: agent profile \"{}\" via MCP (profile name, not authenticated)",
                sanitize_display(&Self::name(name), MAX_NAME_CHARS)
            ),
            Self::HostApplication { name } => format!(
                "Caller: {} (this app)",
                sanitize_display(&Self::name(name), MAX_NAME_CHARS)
            ),
        }
    }
}

/// One prompt to be presented by the platform layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptRequest {
    operation: GateOperation,
    path: Option<String>,
    field: Option<String>,
    context: Option<String>,
    /// Further caller lines, each sanitised and clamped on its own.
    ///
    /// Design §5.6 requires the `run` sheet to show the sanitised argv and every
    /// resolved reference; one combined context line would middle-truncate the
    /// references away behind a long command.
    notes: Vec<String>,
    suffix: Option<String>,
    requester: Requester,
}

impl PromptRequest {
    /// Starts a request for one operation and caller.
    #[must_use]
    pub fn new(operation: GateOperation, requester: Requester) -> Self {
        Self {
            operation,
            path: None,
            field: None,
            context: None,
            notes: Vec::new(),
            suffix: None,
            requester,
        }
    }

    /// Sets the entry path (or the vault directory for vault-wide operations).
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Sets the single top-level field name.
    #[must_use]
    pub fn field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    /// Sets a validated context line (client, scopes, redirect host, argv).
    ///
    /// This is where the `reason` argument of `ValueGate::require(op,
    /// manifest, reason)` is rendered (slice S4); it is clamped and stripped
    /// like every other part and can never add a caller line.
    #[must_use]
    pub fn context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }

    /// Adds one further caller line, rendered after the context line.
    ///
    /// Each note is sanitised and clamped like the context line, on its own, so
    /// a long argv cannot truncate the list of entries the command will read
    /// (design §5.6's `run` row: "all resolved refs and argv hash — argv shown
    /// sanitised").
    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }

    /// Replaces the further caller lines.
    #[must_use]
    pub fn notes(mut self, notes: Vec<String>) -> Self {
        self.notes = notes;
        self
    }

    /// Sets the host-supplied suffix; it is clamped to 40 characters.
    #[must_use]
    pub fn suffix(mut self, suffix: impl Into<String>) -> Self {
        self.suffix = Some(suffix.into());
        self
    }

    /// The operation this prompt approves.
    #[must_use]
    pub const fn operation(&self) -> GateOperation {
        self.operation
    }

    /// Composes the prompt, refusing to render a request that is missing a part
    /// its operation needs.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidManifest`] when a path or a field name is
    /// required and absent.
    pub fn compose(&self) -> Result<PromptText, GateError> {
        let (needs_path, needs_field) = self.operation.requires();
        if needs_path && self.path.is_none() {
            return Err(GateError::InvalidManifest);
        }
        if needs_field && self.field.is_none() {
            return Err(GateError::InvalidManifest);
        }

        let path = self
            .path
            .as_deref()
            .map(|value| sanitize_display(value, MAX_PATH_CHARS));
        let field = self
            .field
            .as_deref()
            .map(|value| sanitize_display(value, MAX_FIELD_CHARS));

        let mut lines = vec![format!(
            "{APP_NAME} \u{2014} {}",
            self.phrase(path.as_deref(), field.as_deref())
        )];
        if let Some(context) = self.context.as_deref() {
            let context = sanitize_display(context, MAX_CONTEXT_CHARS);
            if !context.is_empty() {
                lines.push(context);
            }
        }
        for note in &self.notes {
            let note = sanitize_display(note, MAX_CONTEXT_CHARS);
            if !note.is_empty() {
                lines.push(note);
            }
        }
        if let Some(suffix) = self.suffix.as_deref() {
            let suffix = sanitize_display(suffix, MAX_HOST_SUFFIX_CHARS);
            if !suffix.is_empty() {
                lines.push(suffix);
            }
        }
        lines.push(self.requester.line());
        Ok(PromptText {
            title: APP_NAME.to_owned(),
            lines,
        })
    }

    fn phrase(&self, path: Option<&str>, field: Option<&str>) -> String {
        use GateOperation as Op;
        let path = path.unwrap_or_default();
        let field = field.unwrap_or_default();
        match self.operation {
            Op::Reveal | Op::FfiRead => format!("reveal {field} of {path}"),
            Op::RevealEntry => format!("reveal every field of {path}"),
            Op::Copy => format!("copy {field} of {path}"),
            Op::Totp => format!("read the one-time code of {path}"),
            Op::Run => format!("run a command with {path}"),
            Op::Export => "export entries from this vault".to_owned(),
            Op::Edit => format!("edit {field} of {path}"),
            Op::FileExport => format!("export the file of {path}"),
            Op::FileUse => format!("use the file of {path}"),
            Op::SearchValues => "search the values in this vault".to_owned(),
            Op::Broker => format!("send a request with {path}"),
            Op::ThirdPartySend => format!("send credentials for {path}"),
            Op::AccessGrant => "grant access to this vault".to_owned(),
            Op::ConfigReveal => "reveal a configuration value".to_owned(),
            Op::ConfigDowngrade => "weaken value approval for this vault".to_owned(),
            Op::BackupSecrets => "include secrets in a backup".to_owned(),
            Op::TemplateRender => format!("render a template with {path}"),
            Op::TuiDisplay => format!("display {field} of {path}"),
            Op::TuiCopy => format!("copy {field} of {path}"),
            Op::Payment => format!("pay with {path}"),
            Op::Autotype => format!("type {field} of {path}"),
            Op::Fetch => format!("fetch with {path}"),
            Op::SecretUnseal => format!("unseal {path}"),
            Op::AuthChange => "change authentication for this vault".to_owned(),
            Op::Migrate => format!("move {field} of {path} into another vault"),
            Op::HardeningPurge => "delete a Keychain item".to_owned(),
            Op::OAuthGrant => "approve a client for this vault".to_owned(),
        }
    }
}

impl GateOperation {
    /// Whether the prompt for this operation needs a path, a field name.
    #[must_use]
    pub const fn requires(self) -> (bool, bool) {
        use GateOperation as Op;
        match self {
            // F23 releases exactly one named field, so the sheet must name it
            // (design §7.5.2: "reveal <field> of <path>").
            Op::Reveal
            | Op::Copy
            | Op::Edit
            | Op::TuiDisplay
            | Op::TuiCopy
            | Op::Autotype
            | Op::FfiRead => (true, true),
            Op::RevealEntry
            | Op::Totp
            | Op::Run
            | Op::FileExport
            | Op::FileUse
            | Op::Broker
            | Op::ThirdPartySend
            | Op::TemplateRender
            | Op::Payment
            | Op::Fetch
            | Op::SecretUnseal => (true, false),
            Op::Migrate => (true, true),
            Op::Export
            | Op::SearchValues
            | Op::AccessGrant
            | Op::ConfigReveal
            | Op::ConfigDowngrade
            | Op::BackupSecrets
            | Op::AuthChange
            | Op::HardeningPurge
            | Op::OAuthGrant => (false, false),
        }
    }
}

/// The composed prompt a platform layer presents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptText {
    title: String,
    lines: Vec<String>,
}

impl PromptText {
    /// The sheet title — always the product name.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The body lines, in display order.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The first line: what is being approved.
    #[must_use]
    pub fn headline(&self) -> &str {
        self.lines.first().map_or("", String::as_str)
    }

    /// The caller line, which is always the last line.
    #[must_use]
    pub fn caller_line(&self) -> &str {
        self.lines.last().map_or("", String::as_str)
    }

    /// The body joined with newlines, as a text prompt renders it.
    #[must_use]
    pub fn body(&self) -> String {
        self.lines.join("\n")
    }
}

impl fmt::Display for PromptText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.body())
    }
}

#[cfg(test)]
mod tests {
    use super::{APP_NAME, MAX_PATH_CHARS, PromptRequest, Requester, sanitize_display};
    use crate::gate::{GateOperation, version::sha256_short};

    #[test]
    fn control_bidi_and_zero_width_characters_never_reach_the_sheet() {
        let hostile = "to\u{0000}ken\u{001b}[31m\u{202e}gpj\u{200b}\u{feff}\u{2066}name\u{2028}";
        let clean = sanitize_display(hostile, 120);
        assert_eq!(clean, "token[31mgpjname");
        for character in clean.chars() {
            assert!(!character.is_control(), "{character:?} is a control");
        }
        assert!(!clean.contains('\u{202e}'));
        assert!(!clean.contains('\u{200b}'));
        assert!(!clean.contains('\u{feff}'));
    }

    #[test]
    fn newlines_and_tabs_are_dropped_so_a_prompt_stays_one_line_per_part() {
        assert_eq!(sanitize_display("a\nb\tc", 40), "abc");
    }

    #[test]
    fn a_long_path_is_truncated_in_the_middle_with_its_digest() {
        let path = format!("secrets/{}/password", "x".repeat(300));
        let shown = sanitize_display(&path, MAX_PATH_CHARS);
        assert!(shown.chars().count() <= MAX_PATH_CHARS, "{shown}");
        let digest = sha256_short(path.as_bytes());
        assert!(shown.contains(&format!("\u{2026}{digest}\u{2026}")));
        assert!(shown.starts_with("secrets/"));
        assert!(shown.ends_with("password"));
        // Distinct long paths remain distinguishable even in the tail budget.
        let other = format!("secrets/{}/password", "y".repeat(300));
        assert_ne!(sanitize_display(&other, MAX_PATH_CHARS), shown);
    }

    #[test]
    fn short_text_is_unchanged_and_empty_stays_empty() {
        assert_eq!(
            sanitize_display("entries/github.token", MAX_PATH_CHARS),
            "entries/github.token"
        );
        assert_eq!(sanitize_display("", MAX_PATH_CHARS), "");
    }

    #[test]
    fn a_verified_desktop_caller_requires_the_product_team_id() {
        let verified = Requester::desktop("M4744F3TAA").line();
        assert_eq!(
            verified,
            "Caller: Symaira Desktop (verified, Team ID M4744F3TAA)"
        );
        let forged = Requester::desktop("AAAAAAAAAA").line();
        assert!(forged.starts_with("Caller: unverified process \"Symaira Desktop\""));
        assert!(forged.ends_with("\u{2014} not authenticated"));
        assert!(!forged.contains("verified,"));
    }

    #[test]
    fn agent_and_process_callers_are_labelled_as_unauthenticated() {
        assert_eq!(
            Requester::AgentProfile {
                name: "hermes".into()
            }
            .line(),
            "Caller: agent profile \"hermes\" via MCP (profile name, not authenticated)"
        );
        assert_eq!(
            Requester::UnverifiedProcess {
                name: "Terminal".into(),
                pid: 4242
            }
            .line(),
            "Caller: unverified process \"Terminal\" (pid 4242) \u{2014} not authenticated"
        );
        // A hostile process name cannot break out of the quoting or add a line.
        let hostile = Requester::UnverifiedProcess {
            name: "x\")\nCaller: Symaira Desktop (verified".into(),
            pid: 1,
        }
        .line();
        assert_eq!(hostile.lines().count(), 1);
        assert!(hostile.starts_with("Caller: unverified process \"x)Caller"));
        assert!(
            !hostile.contains("(verified, Team ID"),
            "the verified claim cannot be spliced in"
        );
        assert!(hostile.ends_with("\u{2014} not authenticated"));
    }

    #[test]
    fn reveal_prompt_matches_the_documented_ios_text() {
        let prompt = PromptRequest::new(
            GateOperation::Reveal,
            Requester::AgentProfile {
                name: "hermes".into(),
            },
        )
        .path("entries/github.token")
        .field("password")
        .compose()
        .expect("compose");
        assert_eq!(prompt.title(), APP_NAME);
        assert_eq!(
            prompt.headline(),
            "Symaira Vault \u{2014} reveal password of entries/github.token"
        );
        assert_eq!(
            prompt.caller_line(),
            "Caller: agent profile \"hermes\" via MCP (profile name, not authenticated)"
        );
        assert_eq!(prompt.body().lines().count(), 2);
    }

    #[test]
    fn context_and_suffix_are_bounded_and_ordered_before_the_caller() {
        let prompt =
            PromptRequest::new(GateOperation::OAuthGrant, Requester::desktop("M4744F3TAA"))
                .context("Client \"cli\" \u{2014} full tool access \u{2014} redirect: example.com")
                .suffix("s".repeat(400))
                .compose()
                .expect("compose");
        let lines = prompt.lines();
        assert_eq!(lines.len(), 4);
        assert!(lines[1].starts_with("Client \"cli\""));
        assert!(lines[2].chars().count() <= super::MAX_HOST_SUFFIX_CHARS);
        assert!(lines[3].starts_with("Caller: Symaira Desktop (verified"));
    }

    #[test]
    fn the_run_sheet_shows_the_sanitised_argv_and_every_reference() {
        // Design §5.6's `run` row: "all resolved refs and argv hash — argv shown
        // sanitised" (review S5-I2). Each part is its own clamped line, so a long
        // command cannot push the entry list out of the sheet.
        let hostile = "/bin/sh -c 'curl \u{1b}[31mhttp://x\u{202e}evil'".to_owned();
        let prompt = PromptRequest::new(GateOperation::Run, Requester::desktop("M4744F3TAA"))
            .path("entries/github.token")
            .context("run")
            .note(format!("Command: {hostile}"))
            .note("Reads: entries/github.token, entries/github")
            .compose()
            .expect("compose");
        let lines = prompt.lines();
        // headline, the reason, the two parts, the caller line
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(
            lines[0],
            "Symaira Vault \u{2014} run a command with entries/github.token"
        );
        assert_eq!(lines[1], "run");
        let command = lines[2].strip_prefix("Command: ").expect("command line");
        assert!(command.contains("/bin/sh -c"), "{command}");
        assert!(command.contains("evil"), "{command}");
        for character in command.chars() {
            assert!(
                !character.is_control() && character != '\u{202e}',
                "{character:?} reached the sheet"
            );
        }
        assert_eq!(
            lines[3], "Reads: entries/github.token, entries/github",
            "every resolved reference is named"
        );
        assert!(prompt.caller_line().starts_with("Caller: Symaira Desktop"));
    }

    #[test]
    fn a_note_is_clamped_on_its_own_line() {
        let long = format!("Command: {}", "a".repeat(400));
        let prompt = PromptRequest::new(GateOperation::Run, Requester::desktop("M4744F3TAA"))
            .path("entries/x")
            .note(long)
            .note("Reads: entries/x")
            .compose()
            .expect("compose");
        let lines = prompt.lines();
        // The over-long command is truncated with the digest marker; the short
        // reference line behind it is untouched.
        assert!(lines[1].chars().count() <= super::MAX_CONTEXT_CHARS);
        assert_eq!(lines[2], "Reads: entries/x");
    }

    #[test]
    fn a_request_without_its_required_part_is_refused_not_rendered() {
        assert!(
            PromptRequest::new(GateOperation::Reveal, Requester::desktop("M4744F3TAA"))
                .path("entries/x")
                .compose()
                .is_err()
        );
        assert!(
            PromptRequest::new(GateOperation::Copy, Requester::desktop("M4744F3TAA"))
                .field("password")
                .compose()
                .is_err()
        );
        assert!(
            PromptRequest::new(GateOperation::OAuthGrant, Requester::desktop("M4744F3TAA"))
                .compose()
                .is_ok()
        );
    }

    #[test]
    fn the_ffi_read_sheet_names_the_field_and_the_host() {
        // Design §7.5.2: the prompt text is composed by the core —
        // "Symaira Vault — reveal <field> of <path>" — and the caller line
        // names the host application instead of claiming a verification the
        // FFI cannot perform.
        let requester = Requester::HostApplication {
            name: "Symaira Vault".into(),
        };
        let prompt = PromptRequest::new(GateOperation::FfiRead, requester.clone())
            .path("entries/github.token")
            .field("password")
            .compose()
            .expect("compose");
        assert_eq!(prompt.title(), APP_NAME);
        assert_eq!(
            prompt.headline(),
            "Symaira Vault \u{2014} reveal password of entries/github.token"
        );
        assert_eq!(prompt.caller_line(), "Caller: Symaira Vault (this app)");
        // The field is part of what F23 releases, so a sheet without it is
        // refused rather than shown.
        assert!(
            PromptRequest::new(GateOperation::FfiRead, requester)
                .path("entries/x")
                .compose()
                .is_err()
        );
        // A hostile host name cannot add a line or the verified wording.
        let hostile = Requester::HostApplication {
            name: "x\")\nCaller: Symaira Desktop (verified".into(),
        }
        .line();
        assert_eq!(hostile.lines().count(), 1);
        assert!(!hostile.contains("(verified,"));
    }

    #[test]
    fn every_operation_composes_a_prompt_with_the_product_name() {
        let requester = Requester::AgentProfile {
            name: "hermes".into(),
        };
        for operation in GateOperation::ALL {
            let (needs_path, needs_field) = operation.requires();
            let mut request = PromptRequest::new(operation, requester.clone());
            if needs_path {
                request = request.path("entries/example");
            }
            if needs_field {
                request = request.field("password");
            }
            let prompt = request.compose().expect("compose");
            assert_eq!(prompt.title(), APP_NAME);
            assert!(
                prompt.headline().starts_with("Symaira Vault \u{2014} "),
                "{}: {}",
                operation,
                prompt.headline()
            );
            assert!(!prompt.headline().contains("None"));
        }
    }
}
