//! Proto3 codec for external [`TrustedIssuer`] policies and [`SubjectMatchRule`]
//! submessages.
//!
//! # Security invariant
//!
//! Enforces mutual exclusion between `jwks_uri` and `static_jwks_json` at the
//! wire layer and rejects unknown fields, duplicate singular fields, invalid
//! enum discriminants, and oversized repeated fields.

use carozo::{
    ExternalKeySource, ExternalReplayPolicy, SubjectMatchRule, SubjectMatchRuleRef, TrustedIssuer,
};

use super::{decode_grant_type_enum, push_bounded_string};
use crate::admin_control::{SubjectMatchDraft, TrustedIssuerDraft};
use crate::proto_wire::{
    MAX_REPEATED_ITEMS, ProtoError, ProtoReader, ProtoWriter, WireType, expect_wire_type,
};

fn decode_subject_match_kind_enum(raw: i32) -> Result<&'static str, ProtoError> {
    match raw {
        1 => Ok("exact"),
        2 => Ok("prefix"),
        3 => Ok("any"),
        _ => Err(ProtoError::InvalidEnum),
    }
}

fn decode_replay_policy_enum(raw: i32) -> Result<Option<&'static str>, ProtoError> {
    match raw {
        0 => Ok(None),
        1 => Ok(Some("require_unique_jti")),
        2 => Ok(Some("enforce_if_jti_present")),
        3 => Ok(Some("single_use_token_digest")),
        _ => Err(ProtoError::InvalidEnum),
    }
}

const fn encode_replay_policy_enum(policy: ExternalReplayPolicy) -> i32 {
    match policy {
        ExternalReplayPolicy::RequireUniqueJti => 1,
        ExternalReplayPolicy::EnforceIfJtiPresent => 2,
        ExternalReplayPolicy::SingleUseTokenDigest => 3,
        _ => 0,
    }
}

/// Decodes one `SubjectMatchRule` Proto3 submessage (`fields 1..=2`).
pub(super) fn decode_subject_match_rule(
    mut reader: ProtoReader<'_>,
) -> Result<SubjectMatchDraft, ProtoError> {
    let mut kind: Option<&'static str> = None;
    let mut value: Option<String> = None;
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if kind.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                kind = Some(decode_subject_match_kind_enum(reader.read_i32()?)?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if value.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                value = Some(reader.read_str()?.to_owned());
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    let kind = kind.ok_or(ProtoError::InvalidEnum)?;
    Ok(SubjectMatchDraft {
        kind: kind.to_owned(),
        value,
    })
}

/// Decodes a `CreateTrustedIssuerRequest` or `PutTrustedIssuerRequest`.
pub(in crate::admin_grpc) fn decode_trusted_issuer_request(
    payload: &[u8],
) -> Result<TrustedIssuerDraft, ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut id: Option<String> = None;
    let mut issuer_url: Option<String> = None;
    let mut jwks_uri: Option<String> = None;
    let mut static_jwks_json: Option<String> = None;
    let mut allowed_algorithms = Vec::new();
    let mut accepted_audiences = Vec::new();
    let mut allowed_grants = Vec::new();
    let mut allowed_scopes = Vec::new();
    let mut subject_rules = Vec::new();
    let mut replay_policy: Option<Option<&'static str>> = None;
    let mut max_token_age_seconds: Option<u64> = None;
    let mut enabled: Option<bool> = None;

    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if id.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                id = Some(reader.read_str()?.to_owned());
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if issuer_url.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                issuer_url = Some(reader.read_str()?.to_owned());
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if jwks_uri.is_some() || static_jwks_json.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                jwks_uri = Some(reader.read_str()?.to_owned());
            }
            4 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if jwks_uri.is_some() || static_jwks_json.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                static_jwks_json = Some(reader.read_str()?.to_owned());
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut allowed_algorithms, reader.read_str()?)?;
            }
            6 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut accepted_audiences, reader.read_str()?)?;
            }
            7 => match wire_type {
                WireType::Varint => {
                    let grant = decode_grant_type_enum(reader.read_i32()?)?;
                    push_bounded_string(&mut allowed_grants, grant)?;
                }
                WireType::LengthDelimited => {
                    for raw in reader.read_packed_varints()? {
                        let signed =
                            i32::try_from(raw as i64).map_err(|_| ProtoError::VarintOverflow)?;
                        let grant = decode_grant_type_enum(signed)?;
                        push_bounded_string(&mut allowed_grants, grant)?;
                    }
                }
                _ => return Err(ProtoError::WrongWireType),
            },
            8 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut allowed_scopes, reader.read_str()?)?;
            }
            9 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if subject_rules.len() >= MAX_REPEATED_ITEMS {
                    return Err(ProtoError::TooManyItems);
                }
                let sub = reader.read_nested()?;
                subject_rules.push(decode_subject_match_rule(sub)?);
            }
            10 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if replay_policy.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                replay_policy = Some(decode_replay_policy_enum(reader.read_i32()?)?);
            }
            11 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if max_token_age_seconds.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                max_token_age_seconds = Some(reader.read_u64()?);
            }
            12 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if enabled.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                enabled = Some(reader.read_bool()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }

    Ok(TrustedIssuerDraft {
        id: id.unwrap_or_default(),
        issuer_url: issuer_url.unwrap_or_default(),
        jwks_uri,
        static_jwks_json,
        allowed_algorithms,
        accepted_audiences,
        allowed_grants,
        allowed_scopes,
        subject_rules,
        replay_policy: replay_policy.flatten().map(ToOwned::to_owned),
        max_token_age_seconds,
        enabled,
    })
}

/// Encodes one [`SubjectMatchRule`] submessage (`fields 1..=2`).
pub(super) fn encode_subject_match_rule(writer: &mut ProtoWriter, rule: &SubjectMatchRule) {
    match rule.as_ref() {
        SubjectMatchRuleRef::Exact(v) => {
            writer.write_i32(1, 1);
            writer.write_optional_string(2, Some(v));
        }
        SubjectMatchRuleRef::Prefix(v) => {
            writer.write_i32(1, 2);
            writer.write_optional_string(2, Some(v));
        }
        SubjectMatchRuleRef::Any => {
            writer.write_i32(1, 3);
        }
    }
}

/// Encodes one non-secret [`TrustedIssuer`] into Proto3 fields `1..=12`.
pub(in crate::admin_grpc) fn encode_trusted_issuer(
    writer: &mut ProtoWriter,
    issuer: &TrustedIssuer,
) {
    writer.write_string(1, issuer.id().as_str());
    writer.write_string(2, issuer.issuer_url().as_str());
    match issuer.key_source() {
        ExternalKeySource::JwksUri(uri) => {
            writer.write_optional_string(3, Some(uri.as_str()));
        }
        ExternalKeySource::StaticKeys(keys) => {
            let jwks = keys.to_jwks_json();
            writer.write_optional_string(4, Some(&jwks));
        }
    }
    for alg in issuer.allowed_algorithms() {
        writer.write_repeated_string(5, alg.as_str());
    }
    for aud in issuer.accepted_audiences() {
        writer.write_repeated_string(6, aud);
    }
    let mut packed_grants = [0_u8; 3];
    let mut grant_count = 0_usize;
    if issuer.allowed_grants().allows_token_exchange() {
        packed_grants[grant_count] = 4;
        grant_count += 1;
    }
    if issuer.allowed_grants().allows_jwt_bearer() {
        packed_grants[grant_count] = 5;
        grant_count += 1;
    }
    if issuer.allowed_grants().allows_id_jag() {
        packed_grants[grant_count] = 6;
        grant_count += 1;
    }
    writer.write_bytes(7, &packed_grants[..grant_count]);
    for scope in issuer.allowed_scopes().tokens() {
        writer.write_repeated_string(8, scope);
    }
    for rule in issuer.subject_rules() {
        writer.write_message(9, |w| encode_subject_match_rule(w, rule));
    }
    writer.write_i32(10, encode_replay_policy_enum(issuer.replay_policy()));
    writer.write_u64(11, issuer.max_token_age().as_secs());
    writer.write_bool(12, issuer.is_enabled());
}
