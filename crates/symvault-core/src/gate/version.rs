//! Version tokens and SHA-256 helpers for the approval manifests.
//!
//! A version token is the first 16 hex characters (8 bytes) of SHA-256 over an
//! entry's **ciphertext file bytes**. Hashing never decrypts and never parses,
//! so it is safe to run before an approval exists and it cannot leak plaintext.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::error::GateError;

/// Number of hex characters in a version token.
pub const VERSION_TOKEN_HEX_LEN: usize = 16;

/// Full SHA-256 digest rendered as 64 lowercase hex characters.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        push_hex_byte(&mut out, byte);
    }
    out
}

/// First eight hex characters of the full SHA-256 digest.
///
/// Used for the middle-truncation marker of a long prompt path and for the
/// abbreviated digest in the audit trail.
#[must_use]
pub fn sha256_short(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(8);
    for byte in &digest[..4] {
        push_hex_byte(&mut out, *byte);
    }
    out
}

fn push_hex_byte(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(char::from(HEX[usize::from(byte >> 4)]));
    out.push(char::from(HEX[usize::from(byte & 0x0f)]));
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The compare-and-set token of one entry or subject.
///
/// The value is stored as raw bytes so equality, ordering and hashing cannot
/// depend on hex letter case. Parsing accepts either case and rendering is
/// always lowercase.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VersionToken([u8; 8]);

impl VersionToken {
    /// Derives the token from an entry's ciphertext file bytes.
    #[must_use]
    pub fn from_ciphertext(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut token = [0_u8; 8];
        token.copy_from_slice(&digest[..8]);
        Self(token)
    }

    /// Parses a 16-hex-character token in either letter case.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidVersionToken`] unless the input is exactly
    /// [`VERSION_TOKEN_HEX_LEN`] hexadecimal characters.
    pub fn parse(value: &str) -> Result<Self, GateError> {
        let bytes = value.as_bytes();
        if bytes.len() != VERSION_TOKEN_HEX_LEN {
            return Err(GateError::InvalidVersionToken);
        }
        let mut token = [0_u8; 8];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (index, pair) in pairs.iter().enumerate() {
            let high = hex_value(pair[0]).ok_or(GateError::InvalidVersionToken)?;
            let low = hex_value(pair[1]).ok_or(GateError::InvalidVersionToken)?;
            token[index] = (high << 4) | low;
        }
        Ok(Self(token))
    }

    /// Returns whether these bytes hash to this token.
    #[must_use]
    pub fn matches_ciphertext(self, bytes: &[u8]) -> bool {
        self == Self::from_ciphertext(bytes)
    }

    /// Renders the token as 16 lowercase hex characters.
    #[must_use]
    pub fn as_hex(self) -> String {
        let mut out = String::with_capacity(VERSION_TOKEN_HEX_LEN);
        for byte in self.0 {
            push_hex_byte(&mut out, byte);
        }
        out
    }
}

impl fmt::Display for VersionToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.as_hex())
    }
}

impl FromStr for VersionToken {
    type Err = GateError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl Serialize for VersionToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_hex())
    }
}

impl<'de> Deserialize<'de> for VersionToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{VERSION_TOKEN_HEX_LEN, VersionToken, sha256_hex, sha256_short};

    #[test]
    fn empty_ciphertext_has_the_documented_sha256_prefix() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            VersionToken::from_ciphertext(b"").as_hex(),
            "e3b0c44298fc1c14"
        );
        assert_eq!(sha256_short(b""), "e3b0c442");
    }

    #[test]
    fn token_is_the_first_16_hex_of_the_full_digest() {
        let ciphertext = b"age-encryption.org/v1\n-> X25519 c29tZWtleQ\n";
        let full = sha256_hex(ciphertext);
        let token = VersionToken::from_ciphertext(ciphertext);
        assert_eq!(token.as_hex(), full[..VERSION_TOKEN_HEX_LEN]);
        assert!(token.matches_ciphertext(ciphertext));
        assert!(!token.matches_ciphertext(b"different bytes"));
    }

    #[test]
    fn parse_normalises_case_and_rejects_other_shapes() {
        let lower = "0123456789abcdef";
        let parsed = VersionToken::parse(lower).expect("valid token");
        assert_eq!(parsed.as_hex(), lower);
        assert_eq!(
            VersionToken::parse("0123456789ABCDEF").expect("uppercase token"),
            parsed
        );
        for bad in [
            "",
            "0123456789abcde",
            "0123456789abcdef0",
            "0123456789abcdeZ",
            "0x23456789abcdef",
            " 123456789abcdef",
        ] {
            assert!(
                VersionToken::parse(bad).is_err(),
                "{bad:?} must not parse as a version token"
            );
        }
    }

    #[test]
    fn serde_roundtrip_is_a_hex_string() {
        let token = VersionToken::from_ciphertext(b"ciphertext");
        let json = serde_json::to_string(&token).expect("serialize");
        assert_eq!(json, format!("\"{}\"", token.as_hex()));
        let decoded: VersionToken = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, token);
    }
}
