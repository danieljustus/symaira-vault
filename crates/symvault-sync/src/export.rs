use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, io, io::Write};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("export I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("export JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("export CSV failed: {0}")]
    Csv(#[from] csv::Error),
    #[error("export zip failed: {0}")]
    Zip(#[from] zip::result::ZipError),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExportEntry {
    pub path: String,
    pub data: BTreeMap<String, Value>,
}

/// Writes the Go JSON export shape, including its two-space indentation and
/// trailing newline. BTreeMap preserves encoding/json's sorted map keys.
pub fn json<W: Write>(output: W, entries: &[ExportEntry]) -> Result<(), ExportError> {
    json_with_mapping(output, entries, &BTreeMap::new())
}

pub fn json_with_mapping<W: Write>(
    output: W,
    entries: &[ExportEntry],
    mapping: &BTreeMap<String, String>,
) -> Result<(), ExportError> {
    let mut stream = JsonStream::new(output, mapping);
    for entry in entries {
        stream.write_entry(entry)?;
    }
    stream.finish()
}

/// Entry-at-a-time JSON export with the same bytes as the batch API.
pub struct JsonStream<'a, W: Write> {
    output: W,
    mapping: &'a BTreeMap<String, String>,
    started: bool,
}
impl<'a, W: Write> JsonStream<'a, W> {
    pub fn new(output: W, mapping: &'a BTreeMap<String, String>) -> Self {
        Self {
            output,
            mapping,
            started: false,
        }
    }
    pub fn write_entry(&mut self, entry: &ExportEntry) -> Result<(), ExportError> {
        use serde_json::ser::Formatter;
        self.output
            .write_all(if self.started { b",\n" } else { b"[\n" })?;
        let data: BTreeMap<_, _> = entry
            .data
            .iter()
            .map(|(key, value)| (self.mapping.get(key).unwrap_or(key), value))
            .collect();
        let row = serde_json::json!({"data": data, "path": entry.path});
        let rendered = go_json_numbers(&serde_json::to_string_pretty(&row)?);
        for (index, line) in rendered.lines().enumerate() {
            if index > 0 {
                self.output.write_all(b"\n")?;
            }
            self.output.write_all(b"  ")?;
            symvault_gojson::GoFormatter.write_string_fragment(&mut self.output, line)?;
        }
        self.started = true;
        Ok(())
    }
    pub fn finish(mut self) -> Result<(), ExportError> {
        self.output
            .write_all(if self.started { b"\n]\n" } else { b"[]" })?;
        Ok(())
    }
}

fn go_json_numbers(rendered: &str) -> String {
    let bytes = rendered.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let (mut index, mut in_string, mut escaped) = (0, false, false);
    while index < bytes.len() {
        if in_string {
            let byte = bytes[index];
            output.push(byte);
            index += 1;
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if bytes[index] == b'"' {
            output.push(bytes[index]);
            index += 1;
            in_string = true;
        } else if bytes[index] == b'-' || bytes[index].is_ascii_digit() {
            let start = index;
            while bytes
                .get(index)
                .is_some_and(|byte| !matches!(*byte, b',' | b']' | b'}' | b' ' | b'\n' | b'\t'))
            {
                index += 1;
            }
            let token = std::str::from_utf8(&bytes[start..index]).expect("JSON number is ASCII");
            // Go loads stored entry data into map[string]any, which decodes
            // every JSON number as float64 before json.Marshal, including
            // integer tokens nested in arrays and objects.
            let value: f64 = token.parse().expect("serde_json emitted a valid number");
            output.extend_from_slice(go_json_float(value).as_bytes());
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(output).expect("JSON output is UTF-8")
}

/// Writes the Go CSV export shape: path first, then sorted non-attachment
/// fields. Attachment fields are intentionally omitted because CSV is lossy.
pub fn csv<W: Write>(output: W, entries: &[ExportEntry]) -> Result<(), ExportError> {
    csv_with_mapping(output, entries, &BTreeMap::new(), None)
}

pub fn csv_with_mapping<W: Write>(
    mut output: W,
    entries: &[ExportEntry],
    mapping: &BTreeMap<String, String>,
    mut notices: Option<&mut dyn Write>,
) -> Result<(), ExportError> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut fields = std::collections::BTreeSet::new();
    for entry in entries {
        for key in entry.data.keys() {
            if !is_attachment(key) {
                fields.insert(key.clone());
            }
        }
    }
    let mut headers = vec!["path".to_owned()];
    headers.extend(
        fields
            .iter()
            .map(|key| mapping.get(key).unwrap_or(key).clone()),
    );
    write_csv_record(&mut output, &headers)?;
    for entry in entries {
        let mut row = Vec::with_capacity(headers.len());
        row.push(entry.path.clone());
        row.extend(fields.iter().map(|key| {
            if key == "__path__" {
                entry.path.clone()
            } else {
                entry.data.get(key).map(value_string).unwrap_or_default()
            }
        }));
        write_csv_record(&mut output, &row)?;
        if entry.data.keys().any(|key| is_attachment(key))
            && let Some(writer) = notices.as_mut()
        {
            writeln!(
                writer,
                "attachment data omitted for entry {}; use --format json for a lossless export",
                entry.path
            )?;
        }
    }

    Ok(())
}

/// The built-in password-manager CSV export profiles. Each profile writes the
/// header set and order of the importer profile of the same name
/// (`crate::importer::default_csv_mapping`), so `symvault export --format
/// apple|chrome|firefox` re-imports through `symvault import --format
/// apple|chrome|firefox` without a mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Apple,
    Chrome,
    Firefox,
}

impl Profile {
    /// The columns written, in order.
    #[must_use]
    pub const fn headers(self) -> &'static [&'static str] {
        match self {
            Self::Apple => &["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
            Self::Chrome => &["name", "url", "username", "password", "note"],
            Self::Firefox => &[
                "url",
                "username",
                "password",
                "httpRealm",
                "formActionOrigin",
                "guid",
                "timeCreated",
                "timeLastUsed",
                "timePasswordChanged",
            ],
        }
    }

    /// The profile name used in warnings and in the CLI.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Apple => "apple",
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
        }
    }

    /// The stored entry fields the profile's columns can carry. Every other
    /// field is skipped with a per-entry notice rather than flattened into a
    /// cell (`map[...]`/`<nil>` never reaches the output).
    const fn carries(self) -> &'static [&'static str] {
        match self {
            Self::Apple => &["url", "username", "password", "notes", "totp"],
            Self::Chrome => &["url", "username", "password", "notes"],
            Self::Firefox => &["url", "username", "password"],
        }
    }
}

/// Writes one built-in CSV profile: the fixed header row, then one row per
/// entry. Structured or unmapped fields are omitted with a notice instead of
/// being rendered as Go `map[...]` text.
pub fn csv_profile<W: Write>(
    mut output: W,
    entries: &[ExportEntry],
    profile: Profile,
    mut notices: Option<&mut dyn Write>,
) -> Result<(), ExportError> {
    if entries.is_empty() {
        return Ok(());
    }
    write_csv_record(
        &mut output,
        &profile
            .headers()
            .iter()
            .map(|header| (*header).to_owned())
            .collect::<Vec<_>>(),
    )?;
    for entry in entries {
        let (row, warnings) = profile_row(entry, profile);
        write_csv_record(&mut output, &row)?;
        if let Some(writer) = notices.as_mut() {
            for warning in warnings {
                writeln!(writer, "{warning}")?;
            }
        }
    }
    Ok(())
}

fn profile_row(entry: &ExportEntry, profile: Profile) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let field = |name: &str| entry.data.get(name).and_then(cell).unwrap_or_default();
    let mut row = Vec::with_capacity(profile.headers().len());
    for header in profile.headers() {
        row.push(match *header {
            "Title" | "name" => entry.path.clone(),
            "URL" | "url" => field("url"),
            "Username" | "username" => field("username"),
            "Password" | "password" => field("password"),
            "Notes" | "note" => field("notes"),
            "OTPAuth" => match entry.data.get("totp") {
                None => String::new(),
                Some(value) => match otpauth_uri(entry, value) {
                    Ok(uri) => uri,
                    Err(reason) => {
                        warnings.push(format!(
                            "export: entry {}: {reason}; OTPAuth left empty",
                            entry.path
                        ));
                        String::new()
                    }
                },
            },
            _ => String::new(),
        });
    }
    for (key, value) in &entry.data {
        if is_attachment(key) {
            warnings.push(format!(
                "export: entry {}: attachment data omitted; use --format json for a lossless export",
                entry.path
            ));
        } else if !profile.carries().contains(&key.as_str()) {
            let reason = if key == "totp" {
                format!(
                    "TOTP seed omitted: the {} CSV profile has no OTPAuth column",
                    profile.name()
                )
            } else if key == "notes" && profile == Profile::Firefox {
                "notes omitted: the firefox CSV profile has no notes column".to_owned()
            } else {
                format!(
                    "field \"{key}\" is not representable in the {} CSV profile and was omitted",
                    profile.name()
                )
            };
            warnings.push(format!("export: entry {}: {reason}", entry.path));
        } else if key != "totp" && cell(value).is_none() {
            // A structured value cannot be one cell. `totp` is rendered by the
            // OTPAuth column above; anything else is skipped, never formatted.
            warnings.push(format!(
                "export: entry {}: field \"{key}\" has a structured value and was omitted",
                entry.path
            ));
        }
    }
    (row, warnings)
}

/// A single CSV cell, or `None` when the value has no flat text form. `null`
/// is an empty cell, never Go's `<nil>`.
fn cell(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(go_float(number.as_f64().expect("finite JSON number"))),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// Renders the stored structured TOTP seed as an `otpauth://totp/...` URI, the
/// reverse of the importer's #734 normalizer. Only the parameter spelling is
/// produced here; the importer owns validation.
fn otpauth_uri(entry: &ExportEntry, value: &Value) -> Result<String, String> {
    let mut issuer = String::new();
    let (secret, algorithm, digits, period) = match value {
        Value::Object(map) => {
            let secret = map
                .get("secret")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|secret| !secret.is_empty())
                .ok_or("TOTP seed has no secret")?;
            if let Some(name) = map.get("issuer").and_then(Value::as_str).map(str::trim) {
                issuer = name.to_owned();
            }
            (
                secret.to_owned(),
                map.get("algorithm")
                    .and_then(Value::as_str)
                    .filter(|algorithm| !algorithm.is_empty())
                    .map(str::to_ascii_uppercase)
                    .unwrap_or_else(|| "SHA1".to_owned()),
                map.get("digits")
                    .and_then(Value::as_i64)
                    .filter(|digits| *digits != 0)
                    .unwrap_or(6),
                map.get("period")
                    .and_then(Value::as_i64)
                    .filter(|period| *period != 0)
                    .unwrap_or(30),
            )
        }
        Value::String(text) if text.trim().to_ascii_lowercase().starts_with("otpauth://") => {
            return Ok(text.trim().to_owned());
        }
        Value::String(text) if !text.trim().is_empty() => {
            (text.trim().to_owned(), "SHA1".to_owned(), 6, 30)
        }
        _ => return Err("TOTP seed is not a structured value".to_owned()),
    };
    if issuer.is_empty() {
        issuer = entry
            .path
            .rsplit('/')
            .next()
            .filter(|segment| !segment.is_empty())
            .unwrap_or_default()
            .to_owned();
    }
    let account = entry
        .data
        .get("username")
        .and_then(cell)
        .unwrap_or_default();
    let label = match (issuer.is_empty(), account.is_empty()) {
        (false, false) => format!("{}:{}", otpauth_escape(&issuer), otpauth_escape(&account)),
        (false, true) => otpauth_escape(&issuer),
        (true, false) => otpauth_escape(&account),
        (true, true) => otpauth_escape(&entry.path),
    };
    let mut uri = format!("otpauth://totp/{label}?secret={}", otpauth_escape(&secret));
    if !issuer.is_empty() {
        uri.push_str("&issuer=");
        uri.push_str(&otpauth_escape(&issuer));
    }
    uri.push_str(&format!(
        "&algorithm={algorithm}&digits={digits}&period={period}"
    ));
    Ok(uri)
}

/// Percent-encodes everything outside the RFC 3986 unreserved set, which is
/// the canonical `otpauth://` label/query spelling.
fn otpauth_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

fn value_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => "<nil>".to_owned(),
        Value::Bool(value) => value.to_string(),
        // The Go loader decodes all stored JSON numbers to float64 before
        // fmt.Sprintf("%v", value), even when the source token is an integer.
        Value::Number(value) => go_float(value.as_f64().expect("finite JSON number")),
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(value_string)
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Value::Object(values) => format!(
            "map[{}]",
            values
                .iter()
                .map(|(key, value)| format!("{key}:{}", value_string(value)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    }
}

fn go_float(value: f64) -> String {
    go_float_with_exponent_range(value, -4, 6, true)
}

fn go_json_float(value: f64) -> String {
    go_float_with_exponent_range(value, -6, 21, false)
}

fn go_float_with_exponent_range(
    value: f64,
    min_exponent: i32,
    max_exponent: i32,
    pad_exponent: bool,
) -> String {
    if value == 0.0 && value.is_sign_negative() {
        return "-0".to_owned();
    }
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("scientific float");
    let exponent: i32 = exponent.parse().expect("float exponent");
    if !(min_exponent..max_exponent).contains(&exponent) {
        let sign = if exponent < 0 { "-" } else { "+" };
        if pad_exponent {
            format!("{mantissa}e{sign}{:02}", exponent.abs())
        } else {
            format!("{mantissa}e{sign}{}", exponent.abs())
        }
    } else {
        value.to_string()
    }
}

fn is_attachment(key: &str) -> bool {
    key.starts_with("file_b64_") || matches!(key, "chunk_count" | "chunk_size")
}

fn write_csv_record(output: &mut impl Write, fields: &[String]) -> io::Result<()> {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            output.write_all(b",")?;
        }
        // encoding/csv additionally quotes leading Unicode whitespace and
        // PostgreSQL's end-of-data sentinel, unlike csv::Writer's defaults.
        let quote = field == "\\."
            || field.contains([',', '\"', '\r', '\n'])
            || field.chars().next().is_some_and(char::is_whitespace);
        if quote {
            output.write_all(b"\"")?;
        }
        output.write_all(field.replace('"', "\"\"").as_bytes())?;
        if quote {
            output.write_all(b"\"")?;
        }
    }
    output.write_all(b"\n")
}
