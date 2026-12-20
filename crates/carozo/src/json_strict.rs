//! Bounded, duplicate-key-rejecting JSON deserializer shared across all
//! protocol parsers in `carozo`.
//!
//! # Security invariant
//!
//! Rejects duplicate object keys at every nesting level, enforces an explicit
//! recursion depth ceiling before allocating child containers, rejects
//! non-finite floating-point numbers, and rejects trailing tokens after the
//! root JSON value.

use core::fmt;

use serde::Deserializer;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// Default maximum container nesting depth enforced by
/// [`parse_unique_json_object`].
pub(crate) const DEFAULT_MAX_JSON_DEPTH: usize = 8;

/// Closed failure reason returned by [`parse_unique_json_value`].
///
/// # Security invariant
///
/// Carries zero untrusted input bytes so callers can classify duplicate keys
/// and excessive nesting without echoing attacker-controlled payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StrictJsonError {
    /// Two members of the same JSON object carried identical key names.
    DuplicateKey,
    /// Container nesting exceeded the caller-supplied maximum depth.
    TooDeep,
    /// The input was not well-formed UTF-8 JSON or carried trailing tokens.
    Malformed,
}

/// Parses one JSON value while rejecting duplicate object keys at every depth,
/// container nesting deeper than `max_depth`, non-finite numbers, and trailing
/// tokens.
pub(crate) fn parse_unique_json_value(
    bytes: &[u8],
    max_depth: usize,
) -> Result<Value, StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = UniqueValueSeed {
        depth: 0,
        max_depth,
    }
    .deserialize(&mut deserializer)
    .map_err(|err| {
        let msg = err.to_string();
        if msg.contains("duplicate_key") {
            StrictJsonError::DuplicateKey
        } else if msg.contains("max_depth") {
            StrictJsonError::TooDeep
        } else {
            StrictJsonError::Malformed
        }
    })?;
    deserializer.end().map_err(|_| StrictJsonError::Malformed)?;
    Ok(value)
}

/// Parses one top-level JSON object while rejecting duplicate object keys at
/// every nesting level up to [`DEFAULT_MAX_JSON_DEPTH`].
pub(crate) fn parse_unique_json_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match parse_unique_json_value(bytes, DEFAULT_MAX_JSON_DEPTH) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// Bounded JSON value deserializer that refuses duplicate object keys.
struct UniqueValueSeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for UniqueValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > self.max_depth {
            return Err(serde::de::Error::custom("max_depth"));
        }
        deserializer.deserialize_any(UniqueValueVisitor {
            depth: self.depth,
            max_depth: self.max_depth,
        })
    }
}

struct UniqueValueVisitor {
    depth: usize,
    max_depth: usize,
}

impl<'de> Visitor<'de> for UniqueValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| serde::de::Error::custom("non_finite_number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= self.max_depth {
            return Err(serde::de::Error::custom("max_depth"));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(UniqueValueSeed {
            depth: self.depth + 1,
            max_depth: self.max_depth,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= self.max_depth {
            return Err(serde::de::Error::custom("max_depth"));
        }
        let mut entries = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate_key"));
            }
            let value = map.next_value_seed(UniqueValueSeed {
                depth: self.depth + 1,
                max_depth: self.max_depth,
            })?;
            entries.insert(key, value);
        }
        Ok(Value::Object(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_excessive_depth_non_objects_and_trailing_tokens() {
        assert_eq!(
            parse_unique_json_value(br#"{"a":1,"a":2}"#, DEFAULT_MAX_JSON_DEPTH),
            Err(StrictJsonError::DuplicateKey)
        );
        assert_eq!(
            parse_unique_json_value(br#"{"outer":{"x":1,"x":2}}"#, DEFAULT_MAX_JSON_DEPTH),
            Err(StrictJsonError::DuplicateKey)
        );
        assert_eq!(
            parse_unique_json_value(br#"[[[1]]]"#, 2),
            Err(StrictJsonError::TooDeep)
        );
        assert_eq!(
            parse_unique_json_value(br#"{"a":1} {"b":2}"#, DEFAULT_MAX_JSON_DEPTH),
            Err(StrictJsonError::Malformed)
        );
        assert!(parse_unique_json_object(br#"[1, 2, 3]"#).is_none());
        let obj = parse_unique_json_object(br#"{"a":1,"b":[true,null,"ok"]}"#).unwrap();
        assert_eq!(obj["a"], Value::from(1));
    }
}
