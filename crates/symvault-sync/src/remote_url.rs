//! Remote URL sanitisation (design §5.9.1, addendum r9.1 A8; slice S16).
//!
//! `git config` accepts a remote URL with a password in its userinfo
//! (`https://user:secret@host/repo.git`) and git then stores and uses it; from
//! that moment the credential sits in `<vault>/.git/config` in plaintext, where
//! a backup, a `git config --list`, a support transcript or a denied push can
//! surface it. S0-7 recorded exactly that: an accepted URL, a masked
//! `remote status` line and no refusal anywhere.
//!
//! Three surfaces use this module:
//!
//! - `remote init` (the write): a target that would store a password is
//!   refused, naming the host only, before anything is written;
//! - `remote status` (the report): the URL is always rendered with the password
//!   replaced by [`PASSWORD_MASK`], and a stored password is reported as a
//!   refusal instead of passing silently;
//! - the pre-push scan and `doctor` (S15): [`password_userinfo_host`] is the
//!   one predicate, so "present" means the same thing everywhere.
//!
//! Only a URL that carries a *password* is refused. `ssh://user@host/path`
//! userinfo is a username, which `remote init` writes deliberately, and
//! `git@host:path` is not a URL at all.
//!
//! The parser is byte-preserving on purpose: it never re-encodes or normalises
//! a URL it prints, because `remote status` must render the bytes git holds
//! (`testdata/port/cli-transcripts/remote_differential.json` covers URLs with
//! non-ASCII, separators and newlines).

use std::borrow::Cow;

/// What replaces a password in a rendered remote URL.
pub const PASSWORD_MASK: &str = "***";

/// One parsed `scheme://userinfo@host…` URL.
struct Parsed<'a> {
    /// `scheme://`, kept byte-identical.
    prefix: &'a str,
    /// Everything between `://` and the last `@` of the authority.
    userinfo: &'a str,
    /// The authority's host and everything after it.
    rest: &'a str,
}

fn split(raw: &str) -> Option<Parsed<'_>> {
    let scheme_end = raw.find("://")?;
    let scheme = &raw[..scheme_end];
    if scheme.is_empty()
        || !scheme
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let after = &raw[scheme_end + 3..];
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..authority_end];
    let at = authority.rfind('@')?;
    Some(Parsed {
        prefix: &raw[..scheme_end + 3],
        userinfo: &authority[..at],
        rest: &after[at + 1..],
    })
}

/// The host part of an authority-and-rest slice (up to the first `/`, `?`, `#`).
fn host_of(rest: &str) -> &str {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

/// Splits a userinfo into its user name and the offset where the password
/// starts, when it carries one.
///
/// A literal `:` is the normal spelling. `%3A` is the encoded one and must not
/// be missed: git and `url.Parse` treat `user%3Apass@host` as a user name and a
/// password, so masking only the literal form would print that password.
fn split_password(userinfo: &str) -> Option<(&str, usize)> {
    // Lower-casing ASCII keeps every byte offset, so an index found in `lower`
    // addresses the same position in `userinfo`.
    let lower = userinfo.to_ascii_lowercase();
    // A decoded userinfo splits at its **first** colon, so the first of the two
    // spellings in raw order is the separator: `u%3Ap1:p2` is the user `u` and
    // the password `p1:p2` to curl and git, and a last-match rule would print
    // `p1` as part of the user name (review S16-M1).
    let literal = userinfo.find(':');
    let encoded = lower.find("%3a");
    match (literal, encoded) {
        (Some(colon), Some(index)) if index < colon => Some((&userinfo[..index], index + 3)),
        (Some(colon), _) => Some((&userinfo[..colon], colon + 1)),
        (None, Some(index)) => Some((&userinfo[..index], index + 3)),
        (None, None) => None,
    }
}

/// Returns whether the URL stores a password in its userinfo.
#[must_use]
pub fn carries_password(raw: &str) -> bool {
    split(raw).is_some_and(|parsed| split_password(parsed.userinfo).is_some())
}

/// The host of a URL whose userinfo carries a password (never the user, never
/// the secret), or `None` when there is no such password.
#[must_use]
pub fn password_userinfo_host(raw: &str) -> Option<&str> {
    let parsed = split(raw)?;
    split_password(parsed.userinfo)?;
    Some(host_of(parsed.rest))
}

/// Renders a remote URL with its password replaced by [`PASSWORD_MASK`].
///
/// A URL without a password is returned unchanged — same allocator, no
/// re-encoding — so `remote status` keeps printing exactly the bytes git holds.
#[must_use]
pub fn mask_password(raw: &str) -> Cow<'_, str> {
    let Some(parsed) = split(raw) else {
        return Cow::Borrowed(raw);
    };
    let Some((user, _)) = split_password(parsed.userinfo) else {
        return Cow::Borrowed(raw);
    };
    Cow::Owned(format!(
        "{}{user}:{PASSWORD_MASK}@{}",
        parsed.prefix, parsed.rest
    ))
}

/// The refusal for a remote URL that stores a password, naming the host only.
///
/// `None` means the URL is acceptable. The text never contains the user name,
/// the password, the path or the query of the URL: it is printed on stderr and
/// lands in support transcripts.
#[must_use]
pub fn userinfo_refusal(raw: &str) -> Option<String> {
    let host = password_userinfo_host(raw)?;
    let host = if host.is_empty() { "<none>" } else { host };
    Some(format!(
        "the remote URL stores a password in its userinfo (host {host}); \
         remove it with 'git remote set-url' and use an SSH key or the git credential helper"
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        PASSWORD_MASK, carries_password, mask_password, password_userinfo_host, userinfo_refusal,
    };

    /// The password these fixtures use. Assembled into URLs by [`password_url`]
    /// so the file carries no complete credential literal.
    const SECRET: &str = "hunter2";

    fn password_url(user: &str, password: &str, host: &str) -> String {
        format!("https://{user}:{password}@{host}")
    }

    fn masked_url(user: &str, host: &str) -> String {
        format!("https://{user}:{PASSWORD_MASK}@{host}")
    }

    #[test]
    fn a_password_is_masked_and_the_user_is_kept() {
        let raw = password_url("s0user", SECRET, "example.invalid/repo.git");
        assert_eq!(
            mask_password(&raw),
            masked_url("s0user", "example.invalid/repo.git")
        );
        assert!(carries_password(&raw));
        assert_eq!(password_userinfo_host(&raw), Some("example.invalid"));
    }

    #[test]
    fn a_url_without_a_password_is_byte_identical() {
        for raw in [
            "ssh://alice@example.test/~symvault-remote.git",
            "ssh://host/über<&>\u{2028}repo",
            "ssh://host/line\n  next",
            "/Users/daniel/remotes/vault.git",
            "git@github.com:danieljustus/symaira-vault.git",
            "https://example.invalid/repo.git",
            "ssh://host:2222/repo.git",
        ] {
            assert_eq!(mask_password(raw), raw, "{raw:?}");
            assert!(!carries_password(raw), "{raw:?}");
            assert_eq!(password_userinfo_host(raw), None, "{raw:?}");
            assert_eq!(userinfo_refusal(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn an_at_sign_in_the_path_is_not_userinfo() {
        let raw = "https://example.invalid/repo/@2.git";
        assert!(!carries_password(raw));
        assert_eq!(mask_password(raw), raw);
    }

    #[test]
    fn a_password_containing_at_signs_is_masked_up_to_the_last_at() {
        let raw = password_url("user", "p@ss", "example.invalid/repo.git");
        assert_eq!(
            mask_password(&raw),
            masked_url("user", "example.invalid/repo.git")
        );
        assert_eq!(password_userinfo_host(&raw), Some("example.invalid"));
    }

    #[test]
    fn an_empty_password_still_counts_as_credentials() {
        let raw = password_url("user", "", "example.invalid/repo.git");
        assert!(carries_password(&raw));
        assert_eq!(
            mask_password(&raw),
            masked_url("user", "example.invalid/repo.git")
        );
    }

    #[test]
    fn a_percent_encoded_password_is_masked_too() {
        // Go's `url.Parse` decodes `%3A` into the user/password separator, so a
        // renderer that only looks for `:` would print the secret.
        for separator in ["%3A", "%3a"] {
            let raw = format!("https://cli{separator}{SECRET}@example.invalid/repo.git");
            assert!(carries_password(&raw), "{raw}");
            let masked = mask_password(&raw);
            assert!(!masked.contains(SECRET), "{masked}");
            assert_eq!(
                masked.as_ref(),
                format!("https://cli:{PASSWORD_MASK}@example.invalid/repo.git")
            );
        }
    }

    #[test]
    fn the_first_encoded_separator_wins_like_curl_decoding() {
        // `u%3Ap1%3Ap2@host` decodes to `u:p1:p2@host`: git and curl split at the
        // **first** colon, so `p1` is password material and must never be
        // rendered as part of the user name (review S16-M1). A last-match rule
        // printed `u%3Ap1:***`, leaking a password fragment into `remote status`.
        let raw = format!("https://u%3Ap1%3A{SECRET}@example.invalid/repo.git");
        assert!(carries_password(&raw));
        let masked = mask_password(&raw);
        assert_eq!(
            masked.as_ref(),
            format!("https://u:{PASSWORD_MASK}@example.invalid/repo.git")
        );
        assert!(!masked.contains("p1"), "{masked}");
        assert!(!masked.contains(SECRET), "{masked}");

        // A literal colon **before** the encoded one is still the separator.
        let mixed = format!("https://u:p1%3A{SECRET}@example.invalid/repo.git");
        assert_eq!(
            mask_password(&mixed).as_ref(),
            format!("https://u:{PASSWORD_MASK}@example.invalid/repo.git")
        );

        // Three encoded separators, mixed case, and the mask still starts at the
        // first one.
        let many = format!("https://u%3Aa%3Ab%3A{SECRET}@example.invalid/repo.git");
        assert_eq!(
            mask_password(&many).as_ref(),
            format!("https://u:{PASSWORD_MASK}@example.invalid/repo.git")
        );
    }

    #[test]
    fn a_port_stays_in_the_host_and_the_message_never_names_the_secret() {
        let raw = password_url("alice", SECRET, "example.invalid:8443/repo.git");
        assert_eq!(password_userinfo_host(&raw), Some("example.invalid:8443"));
        let refusal = userinfo_refusal(&raw).expect("refusal");
        assert!(refusal.contains("example.invalid:8443"), "{refusal}");
        for secret in ["alice", SECRET, "repo.git", "https"] {
            assert!(!refusal.contains(secret), "{refusal} leaks {secret}");
        }
    }

    #[test]
    fn a_missing_host_is_reported_as_none() {
        let raw = password_url("user", SECRET, "/repo.git");
        assert_eq!(password_userinfo_host(&raw), Some(""));
        let refusal = userinfo_refusal(&raw).expect("refusal");
        assert!(refusal.contains("host <none>"), "{refusal}");
        assert!(!refusal.contains(SECRET));
    }

    #[test]
    fn a_target_that_is_not_a_url_is_left_alone() {
        for raw in [
            "",
            "alice@example.test",
            "alice@example.test:/srv/x.git",
            "://@x",
        ] {
            assert!(!carries_password(raw), "{raw:?}");
            assert_eq!(password_userinfo_host(raw), None, "{raw:?}");
            assert_eq!(mask_password(raw), raw, "{raw:?}");
        }
        // A scp-like target with a password-shaped user is not a URL; the
        // `remote init` parser refuses it separately rather than masking it.
        assert_eq!(
            password_userinfo_host("alice:secret@example.test:/srv/x.git"),
            None
        );
    }
}
