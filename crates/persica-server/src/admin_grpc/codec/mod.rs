//! Shared Proto3 codec primitives and resource-specific codecs for unary
//! administrative gRPC messages.
//!
//! Organizes request decoders and response encoders by resource domain so each
//! resource's wire schema lives in one module.
//!
//! # Security invariant
//!
//! Every decoder enforces strict Proto3 validation through [`ProtoReader`]:
//! unknown fields, duplicate singular fields, non-UTF-8 strings, invalid enum
//! values, and repeated lists exceeding [`MAX_REPEATED_ITEMS`] fail closed.

pub(super) mod clients;
pub(super) mod federation;
pub(super) mod ops;
pub(super) mod principals;

use super::framing::RpcError;
use crate::admin_control::AdminError;
use crate::proto_wire::{MAX_REPEATED_ITEMS, ProtoError, ProtoReader, WireType, expect_wire_type};

/// Converts an optional wire `limit` into a bounded `u16` page limit.
pub(super) fn parse_list_limit(
    raw_limit: Option<u32>,
    default_limit: u16,
) -> Result<u16, RpcError> {
    match raw_limit {
        None => Ok(default_limit),
        Some(limit) => u16::try_from(limit)
            .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_query"))),
    }
}

/// Validates that a Proto3 request message carries zero fields.
pub(super) fn decode_empty_request(payload: &[u8]) -> Result<(), ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    if reader.next_tag()?.is_some() {
        return Err(ProtoError::UnknownField);
    }
    Ok(())
}

/// Decodes a Proto3 request message carrying one optional string in field `1`.
pub(super) fn decode_single_string_request(payload: &[u8]) -> Result<&str, ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut value: Option<&str> = None;
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if value.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                value = Some(reader.read_str()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    Ok(value.unwrap_or(""))
}

/// Decodes a Proto3 request message carrying two optional strings in fields
/// `1` and `2`.
pub(super) fn decode_two_string_request(payload: &[u8]) -> Result<(&str, &str), ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut first: Option<&str> = None;
    let mut second: Option<&str> = None;
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if first.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                first = Some(reader.read_str()?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if second.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                second = Some(reader.read_str()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    Ok((first.unwrap_or(""), second.unwrap_or("")))
}

/// Decodes a keyset pagination request (`after = 1`, `limit = 2`).
pub(super) fn decode_list_request(
    payload: &[u8],
) -> Result<(Option<&str>, Option<u32>), ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut after: Option<&str> = None;
    let mut limit: Option<u32> = None;
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if after.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                after = Some(reader.read_str()?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if limit.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                limit = Some(reader.read_u32()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    Ok((after, limit))
}

/// Appends `value` to `list` while enforcing [`MAX_REPEATED_ITEMS`].
pub(super) fn push_bounded_string(list: &mut Vec<String>, value: &str) -> Result<(), ProtoError> {
    if list.len() >= MAX_REPEATED_ITEMS {
        return Err(ProtoError::TooManyItems);
    }
    list.push(value.to_owned());
    Ok(())
}

/// Decodes one `GrantType` Proto3 enum value into its canonical OAuth wire
/// string.
pub(super) fn decode_grant_type_enum(raw: i32) -> Result<&'static str, ProtoError> {
    match raw {
        1 => Ok("authorization_code"),
        2 => Ok("refresh_token"),
        3 => Ok("client_credentials"),
        4 => Ok("urn:ietf:params:oauth:grant-type:token-exchange"),
        5 => Ok("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        6 => Ok("urn:ietf:params:oauth:token-type:id-jag"),
        _ => Err(ProtoError::InvalidEnum),
    }
}
