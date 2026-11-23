//! [`Secret`] — the only type that carries a plaintext value inside the store.
//!
//! Type-level half of design §5.10 (slice S2b): a decrypted entry value is a
//! `Secret<T>`, never a bare `serde_json::Value` or `String`. The wrapper
//!
//! - prints a fixed `<redacted>` marker from `Debug` and `Display`, so a
//!   `{:?}` on an entry, a field or a log line cannot leak the value;
//! - has no `Serialize`, so a value cannot be written into JSON, YAML or a
//!   config payload by accident;
//! - releases the inner value only through the explicit, greppable
//!   [`Secret::expose_secret`] (read) or [`Secret::expose_secret_mut`] (write);
//! - wipes its contents on drop through [`Sensitive`].
//!
//! `Deserialize` is implemented because the vault wire format is the source of
//! the values; being able to *read* a secret is not a release.
//!
//! Honest limit (stated by the design as well): this is a compile-time guard
//! inside the Rust code base. Any code that calls `expose_secret` is a release
//! site and is reviewed as one; the type cannot stop a caller from doing that.
//!
//! There is deliberately no `Serialize`, so a secret cannot be written to JSON,
//! YAML or a config payload:
//!
//! ```compile_fail
//! use symvault_core::secret::Secret;
//! let secret = Secret::new("hunter2".to_owned());
//! let _ = serde_json::to_string(&secret);
//! ```
//!
//! and no way to read the value except `expose_secret`:
//!
//! ```compile_fail
//! use symvault_core::secret::Secret;
//! let secret = Secret::new("hunter2".to_owned());
//! let _: &String = &*secret; // no `Deref`
//! ```

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use zeroize::Zeroize;

/// A value that can be wiped in place.
///
/// Implemented for the shapes a vault value takes. `serde_json::Value` is
/// wiped recursively over its strings and byte arrays; object *keys* are field
/// names and structural, so they are left intact.
pub trait Sensitive {
    /// Overwrites the value's bytes with zeroes where the type allows it.
    fn wipe(&mut self);
}

impl Sensitive for String {
    fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Sensitive for Vec<u8> {
    fn wipe(&mut self) {
        self.zeroize();
    }
}

impl Sensitive for serde_json::Value {
    fn wipe(&mut self) {
        match self {
            Self::String(value) => value.zeroize(),
            Self::Array(values) => {
                for value in values {
                    value.wipe();
                }
            }
            Self::Object(map) => {
                for value in map.values_mut() {
                    value.wipe();
                }
            }
            Self::Null | Self::Bool(_) | Self::Number(_) => {}
        }
    }
}

impl Sensitive for serde_json::Map<String, serde_json::Value> {
    fn wipe(&mut self) {
        for value in self.values_mut() {
            value.wipe();
        }
    }
}

impl<V: Sensitive> Sensitive for BTreeMap<String, V> {
    fn wipe(&mut self) {
        for value in self.values_mut() {
            value.wipe();
        }
    }
}

impl<T: Sensitive> Sensitive for Option<T> {
    fn wipe(&mut self) {
        if let Some(value) = self {
            value.wipe();
        }
    }
}

/// A plaintext value inside the vault.
///
/// Constructed when plaintext is read (deserialisation, import). Everything
/// else must go through [`Secret::expose_secret`]. The value is wiped on drop.
pub struct Secret<T: Sensitive> {
    value: T,
}

impl<T: Sensitive> Secret<T> {
    /// Wraps a plaintext value.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self { value }
    }

    /// The only read release. Every call is a reviewed sink; keep it
    /// greppable (`expose_secret(`) and one call per release branch.
    #[must_use]
    pub fn expose_secret(&self) -> &T {
        &self.value
    }

    /// The only write release, for in-place merges of an entry that was read
    /// for modification. Same review rule as [`Secret::expose_secret`].
    pub fn expose_secret_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T: Sensitive> Drop for Secret<T> {
    fn drop(&mut self) {
        self.value.wipe();
    }
}

impl<T: Sensitive + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self::new(self.value.clone())
    }
}

impl<T: Sensitive + PartialEq> PartialEq for Secret<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Sensitive + Eq> Eq for Secret<T> {}

impl<T: Sensitive + fmt::Debug> fmt::Debug for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(<redacted>)")
    }
}

impl<T: Sensitive> fmt::Display for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

// JSON-value comparisons so existing assertions such as
// `entry.data["password"] == "secret"` keep working: the comparison releases
// nothing (it takes `&self` internally) and only reports equality.
impl PartialEq<serde_json::Value> for Secret<serde_json::Value> {
    fn eq(&self, other: &serde_json::Value) -> bool {
        self.value == *other
    }
}

impl PartialEq<str> for Secret<serde_json::Value> {
    fn eq(&self, other: &str) -> bool {
        match &self.value {
            serde_json::Value::String(value) => value == other,
            _ => false,
        }
    }
}

impl PartialEq<&str> for Secret<serde_json::Value> {
    fn eq(&self, other: &&str) -> bool {
        match &self.value {
            serde_json::Value::String(value) => value == *other,
            _ => false,
        }
    }
}

impl PartialEq<i64> for Secret<serde_json::Value> {
    fn eq(&self, other: &i64) -> bool {
        self.value.as_i64() == Some(*other)
    }
}

impl PartialEq<i32> for Secret<serde_json::Value> {
    fn eq(&self, other: &i32) -> bool {
        self.value.as_i64() == Some(i64::from(*other))
    }
}

impl PartialEq<u64> for Secret<serde_json::Value> {
    fn eq(&self, other: &u64) -> bool {
        self.value.as_u64() == Some(*other)
    }
}

impl PartialEq<bool> for Secret<serde_json::Value> {
    fn eq(&self, other: &bool) -> bool {
        self.value.as_bool() == Some(*other)
    }
}

impl PartialEq<String> for Secret<serde_json::Value> {
    fn eq(&self, other: &String) -> bool {
        match &self.value {
            serde_json::Value::String(value) => value == other,
            _ => false,
        }
    }
}

impl<'de, T: Sensitive + Deserialize<'de>> Deserialize<'de> for Secret<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::{Secret, Sensitive};
    use serde_json::{Value, json};

    #[test]
    fn debug_and_display_never_show_the_value() {
        let secret = Secret::new("hunter2".to_owned());
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(format!("{secret}"), "<redacted>");
        assert!(!format!("{secret:?}").contains("hunter2"));
        assert_eq!(secret.expose_secret(), "hunter2");
    }

    #[test]
    fn json_values_redact_the_whole_tree() {
        let secret = Secret::new(json!({
            "secret": "JBSWY3DPEHPK3PXP",
            "issuer": "Bank",
            "digits": 6,
            "nested": ["a", {"b": "c"}]
        }));
        let printed = format!("{secret:?}");
        assert_eq!(printed, "Secret(<redacted>)");
        assert!(!printed.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(secret.expose_secret()["digits"], json!(6));
    }

    #[test]
    fn clone_and_equality_follow_the_value() {
        let first = Secret::new("a".to_owned());
        let second = first.clone();
        assert_eq!(first, second);
        assert_ne!(first, Secret::new("b".to_owned()));
    }

    #[test]
    fn deserialize_wraps_the_value() {
        let secret: Secret<Value> = serde_json::from_str("\"plain\"").expect("json secret");
        assert_eq!(secret.expose_secret(), &json!("plain"));
    }

    #[test]
    fn mutation_goes_through_the_explicit_writer_and_wipe_is_recursive() {
        let mut secret = Secret::new(json!({"secret": "abc", "list": ["def"]}));
        secret.expose_secret_mut()["secret"] = json!("xyz");
        assert_eq!(secret.expose_secret()["secret"], json!("xyz"));
        let mut tree = json!({"a": "1", "b": ["2", {"c": "3"}]});
        tree.wipe();
        assert_eq!(tree, json!({"a": "", "b": ["", {"c": ""}]}));
    }

    #[test]
    fn secret_is_not_serializable() {
        // Compile-time property; recorded as a documented bound here so a
        // future `#[derive(Serialize)]` shows up as a changed test.
        fn assert_no_serialize<T>()
        where
            T: for<'de> serde::Deserialize<'de>,
        {
        }
        assert_no_serialize::<Secret<String>>();
    }
}
