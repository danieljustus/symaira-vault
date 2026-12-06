use crate::cli_artifacts as artifact;
use std::borrow::Cow;
use std::io::{self, Write};

pub fn flag_help_topic(args: &[std::ffi::OsString]) -> Option<&'static str> {
    artifact::flag_help(args)
}

pub fn write_nested<W: Write>(topic: &str, output: &mut W) -> io::Result<()> {
    let path = if topic.is_empty() {
        "symvault".to_owned()
    } else {
        format!("symvault {topic}")
    };
    let help =
        artifact::help_page(&path).ok_or_else(|| io::Error::other("unknown frozen help topic"))?;
    output.write_all(documented_help(&path, artifact::render(&help)).as_bytes())
}

pub fn write<W: Write>(_root: clap::Command, path: &[String], output: &mut W) -> io::Result<()> {
    let mut selected = artifact::root();
    let mut matched = false;
    for part in path {
        // cobra's topic walk skips a lone `-` like any flag-looking token (`help - list` is
        // the help of `list`, `help -` the root help); an unknown topic still names it.
        if part == "-" {
            continue;
        }
        let Some(next) = artifact::child(selected, part) else {
            if !matched {
                return write_unknown_topic(path, &mut io::stderr().lock());
            }
            break;
        };
        matched = true;
        selected = next;
    }
    let page = artifact::help_page(&selected.path)
        .ok_or_else(|| io::Error::other("missing frozen help page"))?;
    output.write_all(documented_help(&selected.path, artifact::render(&page)).as_bytes())
}

/// ADR 0056: the captured Go pages predate verified encrypted Git delivery.
/// Replace the affected command prose; keep frozen flag and global usage data.
/// Issue #1675: the captured `migrate` page also predates the hidden hardening
/// group that completes a half-finished cutover, so that page gains one closing
/// paragraph and nothing else.
fn documented_help<'a>(path: &str, frozen: Cow<'a, str>) -> Cow<'a, str> {
    if path == "symvault migrate" {
        return migrate_help(frozen);
    }
    let prose = match path {
        "symvault device pair" => {
            "Generate a pairing token for an existing vault.\n\nWith a usable origin, publish an encrypted invitation in a dedicated Git ref.\nThe pairing file remains available for manual transfer. Only give the token\nto the intended device. After it joins, run 'symvault device accept <token>'.\n\nUsage:\n  symvault device pair [flags]\n\n"
        }
        "symvault device join" => {
            "Join an existing vault and generate a local device identity.\n\nGit transport requires a verified encrypted invitation from 'device pair'.\nJoin checks out the vault branch bound to that invitation and succeeds only\nafter the encrypted response commit is pushed and read back from origin. If\ndelivery cannot be verified, keep the local vault and check origin before\nretrying with a new invitation.\n\nFor file transport, copy the printed response artifact to .symvault/pairing/\non the existing device. With either transport, run 'device accept <token>'\non the existing device to re-encrypt the entries.\n\nUsage:\n  symvault device join <remote-url> <token> [flags]\n  symvault device join --pairing-file <path> <token> [flags]\n\n"
        }
        "symvault device accept" => {
            "Accept a device join request and re-encrypt the vault entries.\n\nFor Git pairing, the issuing device reads the encrypted response from origin.\nKeep the invited vault branch checked out. Accept verifies delivery to that\nbranch before reporting success; then pull on the joining device.\n\nFor file pairing, deliver the response to .symvault/pairing/ before accepting;\nthen transfer the re-encrypted entries without overwriting the new identity.\n\nUsage:\n  symvault device accept <token> [flags]\n\n"
        }
        _ => return frozen,
    };
    let Some((_, flags)) = frozen.split_once("\nFlags:\n") else {
        return frozen;
    };
    let flags = flags.replace(
        "path to the <token>.json invitation artifact",
        "path to the invitation artifact",
    );
    format!("{prose}Flags:\n{flags}").into()
}

/// Issue #1675: `migrate --help` hid the only group that completes a
/// half-finished hardening cutover. Every frozen byte stays; one closing
/// paragraph names the same commands the refusal prints.
///
/// Issue #1661 appends a second paragraph, before the hardening one, that names
/// `migrate pq` — the frozen Go page cannot list a subcommand that did not
/// exist. `agent_mode_gate` cuts both paragraphs before replaying the recording.
fn migrate_help<'a>(frozen: Cow<'a, str>) -> Cow<'a, str> {
    let mut text = frozen.into_owned();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(
        "\nPost-quantum transition:\n\
         'symvault migrate pq' re-encrypts every entry of a vault from X25519 to\n\
         hybrid mlkem768x25519 recipients. It writes a verified backup first,\n\
         keeps the old key in identity-legacy.age for reading older entries, and\n\
         supports '--dry-run' to preview. See docs/migration-pq.md.\n",
    );
    text.push_str(
        "\nHardening cutover:\n\
         A vault that has not finished the keychain hardening cutover refuses\n\
         product commands with 'hardening_migration_required' (exit 5). Inspect it\n\
         with 'symvault hardening status' and complete it with\n\
         'symvault hardening migrate' (see docs/migration-0.26.md).\n",
    );
    text.into()
}

fn write_unknown_topic<W: Write>(path: &[String], output: &mut W) -> io::Result<()> {
    let root = &artifact::DATA.help["symvault"];
    let (_, usage) = root
        .split_once("Usage:\n")
        .ok_or_else(|| io::Error::other("root help lacks Usage"))?;
    // Go prints the argument slice with `%#q`: every word is backquoted when it
    // can be, otherwise double-quoted like strconv.Quote.
    let words: Vec<String> = path.iter().map(|word| go_alt_quote(word)).collect();
    writeln!(output, "Unknown help topic [{}]", words.join(" "))?;
    writeln!(output, "Usage:")?;
    for line in usage
        .split_inclusive('\n')
        .filter(|line| !line.contains("-h, --help"))
    {
        output.write_all(line.as_bytes())?;
    }
    Ok(())
}

/// `fmt`'s `%#q` for a string: a raw string when `strconv.CanBackquote` allows
/// it, a `strconv.Quote` literal otherwise.
fn go_alt_quote(word: &str) -> String {
    let can_backquote = word
        .chars()
        .all(|ch| (ch == '\t' || !ch.is_control()) && ch != '`' && ch != '\u{feff}');
    if can_backquote {
        format!("`{word}`")
    } else {
        artifact::quote_go_string(word)
    }
}

#[cfg(test)]
mod tests {
    use super::go_alt_quote;

    #[test]
    fn unknown_topic_words_are_quoted_like_go_percent_hash_q() {
        assert_eq!(go_alt_quote("x"), "`x`");
        assert_eq!(go_alt_quote(""), "``");
        // A backquote cannot sit in a raw string, so Go falls back to strconv.Quote.
        assert_eq!(go_alt_quote("a`b"), "\"a`b\"");
        assert_eq!(go_alt_quote("a\nb"), "\"a\\nb\"");
        assert_eq!(go_alt_quote("tab\there"), "`tab\there`");
    }
}
