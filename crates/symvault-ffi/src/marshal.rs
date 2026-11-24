//! Go's JSON number rendering (`strconv`'s `'f'`/`'e'` rule).
//!
//! The entry marshaller that used this lived only for `ReadEntryJSON`, which
//! slice S6 removed from the ABI (design §7.5.1); the number rule stays
//! because the remaining projections print numbers the same way.

/// Go's `float64` rendering inside `encoding/json`.
pub(crate) fn go_float(value: f64) -> String {
    let magnitude = value.abs();
    if magnitude != 0.0 && !(1e-6..1e21).contains(&magnitude) {
        // 'e' form: shortest digits, exponent with a sign and at least two
        // digits, then Go trims a single leading zero of a negative exponent.
        let text = format!("{value:e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let (sign, digits) = match exponent.strip_prefix('-') {
            Some(digits) => ('-', digits),
            None => ('+', exponent),
        };
        let digits = if sign == '+' && digits.len() < 2 {
            format!("0{digits}")
        } else {
            digits.to_owned()
        };
        return format!("{mantissa}e{sign}{digits}");
    }
    format!("{value}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_keys_are_sorted() {
        let value: serde_json::Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        assert_eq!(serde_json::to_string(&value).unwrap(), r#"{"a":2,"b":1}"#);
    }

    #[test]
    fn floats_follow_go_strconv() {
        assert_eq!(go_float(1.0), "1");
        assert_eq!(go_float(1.5), "1.5");
        assert_eq!(go_float(-0.0), "-0");
        assert_eq!(go_float(1e21), "1e+21");
        assert_eq!(go_float(1e-7), "1e-7");
        assert_eq!(
            go_float(12_345_678_901_234_567_890.0),
            "12345678901234567000"
        );
        assert_eq!(go_float(1.5e-10), "1.5e-10");
        assert_eq!(go_float(1e25), "1e+25");
    }
}
