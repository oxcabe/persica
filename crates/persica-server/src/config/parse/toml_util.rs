//! Shared TOML table and primitive field extraction helpers.

use core::net::SocketAddr;

use carozo::Lifetime;
use toml::{Table, Value};

use super::super::error::{Detail, Problem};
use super::super::types::EntropySource;

/// The field that names the source of the bytes that the process mints.
pub(super) const ENTROPY_FIELD: &str = "entropy";

/// The value that names the entropy source of the operating system.
const ENTROPY_SYSTEM: &str = "system";

/// The value that names the counting entropy source.
const ENTROPY_COUNTER: &str = "counter";

/// Maximum length of an environment variable name in `store.url_env`.
const MAX_ENV_VAR_NAME_LENGTH: usize = 128;

/// Refuses every field of `table` that `allowed` does not name.
pub(super) fn reject_unknown(
    table: &Table,
    prefix: &str,
    allowed: &'static [&'static str],
) -> Result<(), Detail> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(Detail::field(
                format!("{prefix}{key}"),
                Problem::Unknown { allowed },
            ));
        }
    }
    Ok(())
}

/// Returns the table named `name`, or a refusal that names the field.
pub(super) fn table<'a>(root: &'a Table, name: &'static str) -> Result<&'a Table, Detail> {
    match root.get(name) {
        None => Err(Detail::field(name, Problem::Missing)),
        Some(Value::Table(table)) => Ok(table),
        Some(_) => Err(Detail::field(name, Problem::NotTable)),
    }
}

/// Returns the string field `key` of `table`, or a refusal that names it.
pub(super) fn text_field<'a>(
    table: &'a Table,
    prefix: &str,
    key: &'static str,
) -> Result<&'a str, Detail> {
    match table.get(key) {
        None => Err(Detail::field(format!("{prefix}{key}"), Problem::Missing)),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(Detail::field(format!("{prefix}{key}"), Problem::NotText)),
    }
}

/// Reads an optional non-empty string field from `table`.
pub(super) fn optional_non_empty_text<'a>(
    table: &'a Table,
    prefix: &str,
    key: &'static str,
) -> Result<Option<&'a str>, Detail> {
    let field = format!("{prefix}{key}");
    match table.get(key) {
        None => Ok(None),
        Some(Value::String(value)) if value.is_empty() => Err(Detail::field(field, Problem::Empty)),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(Detail::field(field, Problem::NotText)),
    }
}

/// Returns the parsed socket address in `key`, or a refusal that names it.
pub(super) fn socket_addr_field(
    table: &Table,
    prefix: &str,
    key: &'static str,
) -> Result<SocketAddr, Detail> {
    let raw = text_field(table, prefix, key)?;
    raw.parse::<SocketAddr>().map_err(|error| {
        Detail::field(
            format!("{prefix}{key}"),
            Problem::Address {
                message: error.to_string(),
            },
        )
    })
}

/// Returns the non-empty list of non-empty strings in `key`, or a refusal that
/// names it.
pub(super) fn text_array<'a>(
    table: &'a Table,
    prefix: &str,
    key: &'static str,
) -> Result<Vec<&'a str>, Detail> {
    let field = format!("{prefix}{key}");
    let Some(value) = table.get(key) else {
        return Err(Detail::field(field, Problem::Missing));
    };
    let Value::Array(entries) = value else {
        return Err(Detail::field(field, Problem::NotTextArray));
    };
    if entries.is_empty() {
        return Err(Detail::field(field, Problem::Empty));
    }
    let mut texts = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            Value::String(text) if !text.is_empty() => texts.push(text.as_str()),
            Value::String(_) => return Err(Detail::field(field, Problem::Empty)),
            _ => return Err(Detail::field(field, Problem::NotTextArray)),
        }
    }
    Ok(texts)
}

/// Returns the optional list of strings in `key`, or an empty vector when the
/// field is absent.
///
/// An empty array is accepted and returns an empty vector. Individual string
/// elements are returned verbatim so domain validators can report specific
/// element errors.
pub(super) fn optional_text_array<'a>(
    table: &'a Table,
    prefix: &str,
    key: &'static str,
) -> Result<Vec<&'a str>, Detail> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let field = format!("{prefix}{key}");
    let Value::Array(entries) = value else {
        return Err(Detail::field(field, Problem::NotTextArray));
    };
    let mut texts = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::String(text) = entry else {
            return Err(Detail::field(field, Problem::NotTextArray));
        };
        texts.push(text.as_str());
    }
    Ok(texts)
}

/// Returns the optional list of non-empty strings in `key`, or an empty vector
/// when the field is absent.
///
/// An empty array returns an empty vector, while an empty string element
/// returns [`Problem::Empty`].
pub(super) fn optional_non_empty_text_array<'a>(
    table: &'a Table,
    prefix: &str,
    key: &'static str,
) -> Result<Vec<&'a str>, Detail> {
    let items = optional_text_array(table, prefix, key)?;
    if items.iter().any(|item| item.is_empty()) {
        return Err(Detail::field(format!("{prefix}{key}"), Problem::Empty));
    }
    Ok(items)
}

/// Returns the boolean field `key` of `table`, defaulting to `false` when
/// absent.
///
/// A present field must be a boolean so non-boolean values fail during parsing.
pub(super) fn boolean_field(
    table: &Table,
    prefix: &str,
    key: &'static str,
) -> Result<bool, Detail> {
    boolean_field_with_default(table, prefix, key, false)
}

/// Parses an optional boolean field with a caller-supplied default.
pub(super) fn boolean_field_with_default(
    table: &Table,
    prefix: &str,
    key: &'static str,
    default: bool,
) -> Result<bool, Detail> {
    match table.get(key) {
        None => Ok(default),
        Some(Value::Boolean(value)) => Ok(*value),
        Some(_) => Err(Detail::field(format!("{prefix}{key}"), Problem::NotBoolean)),
    }
}

/// Reads an optional integer bounded inclusively by `min..=max`.
pub(super) fn optional_bounded_u64(
    table: &Table,
    prefix: &str,
    key: &'static str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64, Detail> {
    let field = format!("{prefix}{key}");
    let Some(raw) = table.get(key) else {
        return Ok(default);
    };
    let Value::Integer(value) = raw else {
        return Err(Detail::field(field, Problem::NotIntegerValue));
    };
    let Ok(parsed) = u64::try_from(*value) else {
        return Err(Detail::field(field, Problem::OutOfRange { min, max }));
    };
    if parsed < min || parsed > max {
        return Err(Detail::field(field, Problem::OutOfRange { min, max }));
    }
    Ok(parsed)
}

/// Returns the second count of `key` as a duration, or a refusal that names it.
///
/// The accepted domain is a positive integer that [`Lifetime::from_secs`] can
/// represent. Zero is refused because a credential with a zero lifetime can
/// never be used.
pub(super) fn lifetime_field(
    table: &Table,
    prefix: &str,
    key: &'static str,
) -> Result<Lifetime, Detail> {
    let field = format!("{prefix}{key}");
    let count = match table.get(key) {
        None => return Err(Detail::field(field, Problem::Missing)),
        Some(Value::Integer(value)) => *value,
        Some(_) => return Err(Detail::field(field, Problem::NotInteger)),
    };
    let Ok(seconds) = u64::try_from(count) else {
        return Err(Detail::field(field, Problem::NotPositive));
    };
    if seconds == 0 {
        return Err(Detail::field(field, Problem::NotPositive));
    }
    Lifetime::from_secs(seconds).ok_or_else(|| Detail::field(field, Problem::TooLarge))
}

/// Returns an optional lifetime field, or a refusal that names it.
pub(super) fn optional_lifetime_field(
    table: &Table,
    prefix: &str,
    key: &'static str,
) -> Result<Option<Lifetime>, Detail> {
    if table.get(key).is_none() {
        return Ok(None);
    }
    lifetime_field(table, prefix, key).map(Some)
}

/// Returns the entropy source field of the server table, or the system source
/// when the document omits it.
pub(super) fn entropy_field(server: &Table) -> Result<EntropySource, Detail> {
    let field = format!("server.{ENTROPY_FIELD}");
    match server.get(ENTROPY_FIELD) {
        None => Ok(EntropySource::System),
        Some(Value::String(value)) if value == ENTROPY_SYSTEM => Ok(EntropySource::System),
        Some(Value::String(value)) if value == ENTROPY_COUNTER => Ok(EntropySource::Counter),
        Some(_) => Err(Detail::field(field, Problem::EntropySource)),
    }
}

/// Validates a POSIX environment variable name using a linear byte scan.
pub(super) fn is_env_var_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENV_VAR_NAME_LENGTH {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}
