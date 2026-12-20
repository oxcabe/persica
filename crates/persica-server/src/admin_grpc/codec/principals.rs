//! Proto3 codec for [`Principal`] and [`PrincipalFactors`] messages.
//!
//! # Security invariant
//!
//! Wraps incoming Argon2id password verifiers in [`Zeroizing`] during decoding,
//! shares one strict decoder for `CreatePrincipalRequest` and
//! `PutPrincipalRequest`, and emits only non-secret identity and factor
//! metadata in responses.

use carozo::{Principal, PrincipalFactors};
use zeroize::Zeroizing;

use crate::admin_control::{PrincipalDraft, PrincipalPutDraft};
use crate::proto_wire::{ProtoError, ProtoReader, ProtoWriter, WireType, expect_wire_type};

/// Decoded wire fields shared by `CreatePrincipalRequest` and
/// `PutPrincipalRequest`.
pub(in crate::admin_grpc) struct DecodedPrincipalRequest {
    subject: String,
    name: String,
    verifier: Option<Zeroizing<String>>,
    display_name: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
}

impl DecodedPrincipalRequest {
    /// Converts the decoded wire fields into a [`PrincipalDraft`] for
    /// `CreatePrincipal`.
    pub(in crate::admin_grpc) fn into_create_draft(self) -> PrincipalDraft {
        PrincipalDraft {
            subject: self.subject,
            name: self.name,
            verifier: self
                .verifier
                .unwrap_or_else(|| Zeroizing::new(String::new())),
            display_name: self.display_name,
            email: self.email,
            email_verified: self.email_verified.unwrap_or(false),
        }
    }

    /// Converts the decoded wire fields into a [`PrincipalPutDraft`] for
    /// `PutPrincipal`.
    pub(in crate::admin_grpc) fn into_put_draft(self) -> PrincipalPutDraft {
        PrincipalPutDraft {
            subject: self.subject,
            name: self.name,
            verifier: self.verifier,
            display_name: self.display_name,
            email: self.email,
            email_verified: self.email_verified.unwrap_or(false),
        }
    }
}

/// Decodes a `CreatePrincipalRequest` or `PutPrincipalRequest` (`fields 1..=6`).
pub(in crate::admin_grpc) fn decode_principal_request(
    payload: &[u8],
) -> Result<DecodedPrincipalRequest, ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut subject: Option<String> = None;
    let mut name: Option<String> = None;
    let mut verifier: Option<Zeroizing<String>> = None;
    let mut display_name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut email_verified: Option<bool> = None;

    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if subject.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                subject = Some(reader.read_str()?.to_owned());
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if name.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                name = Some(reader.read_str()?.to_owned());
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if verifier.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                verifier = Some(reader.read_zeroizing_string()?);
            }
            4 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if display_name.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                display_name = Some(reader.read_str()?.to_owned());
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if email.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                email = Some(reader.read_str()?.to_owned());
            }
            6 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if email_verified.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                email_verified = Some(reader.read_bool()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }

    Ok(DecodedPrincipalRequest {
        subject: subject.unwrap_or_default(),
        name: name.unwrap_or_default(),
        verifier,
        display_name,
        email,
        email_verified,
    })
}

/// Encodes one [`Principal`] wrapped inside field `1` of
/// `CreatePrincipalResponse` or `GetPrincipalResponse`.
pub(in crate::admin_grpc) fn encode_single_principal_response(principal: &Principal) -> Vec<u8> {
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| encode_principal(w, principal));
    writer.into_bytes()
}

/// Encodes one non-secret [`Principal`] into Proto3 fields `1..=5`.
pub(in crate::admin_grpc) fn encode_principal(writer: &mut ProtoWriter, principal: &Principal) {
    writer.write_string(1, principal.id().as_str());
    writer.write_string(2, principal.name().as_str());
    writer.write_optional_string(3, principal.profile().display_name());
    writer.write_optional_string(4, principal.profile().email());
    writer.write_bool(5, principal.profile().email_verified());
}

/// Encodes one non-secret [`PrincipalFactors`] into Proto3 fields `1..=2`.
pub(in crate::admin_grpc) fn encode_principal_factors(
    writer: &mut ProtoWriter,
    factors: &PrincipalFactors,
) {
    if let Some(totp) = factors.totp {
        writer.write_message(1, |w| {
            w.write_string(1, totp.algorithm.as_str());
            w.write_u32(2, totp.recovery_codes_remaining);
        });
    }
    for passkey in &factors.passkeys {
        writer.write_message(2, |w| {
            w.write_string(1, &passkey.credential_id);
            w.write_string(2, passkey.algorithm.as_str());
            w.write_u32(3, passkey.sign_count);
            w.write_i64(4, passkey.created_at_ms);
            w.write_optional_i64(5, passkey.last_used_at_ms);
            w.write_string(6, &passkey.label);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_request_decoder_handles_create_and_put_and_rejects_duplicates() {
        let mut msg = ProtoWriter::new();
        msg.write_string(1, "sub-1");
        msg.write_string(2, "alice");
        msg.write_string(4, "Alice");
        msg.write_string(5, "alice@example.test");
        msg.write_bool(6, true);

        let put_draft = decode_principal_request(msg.as_slice())
            .expect("valid put payload")
            .into_put_draft();
        assert_eq!(put_draft.subject, "sub-1");
        assert_eq!(put_draft.name, "alice");
        assert!(put_draft.verifier.is_none());
        assert_eq!(put_draft.display_name.as_deref(), Some("Alice"));
        assert_eq!(put_draft.email.as_deref(), Some("alice@example.test"));
        assert!(put_draft.email_verified);

        let create_draft = decode_principal_request(msg.as_slice())
            .expect("valid create payload")
            .into_create_draft();
        assert!(create_draft.verifier.is_empty());

        let mut duplicate = ProtoWriter::new();
        duplicate.write_string(1, "sub-1");
        duplicate.write_string(1, "sub-2");
        assert_eq!(
            decode_principal_request(duplicate.as_slice()).err(),
            Some(ProtoError::DuplicateField)
        );
    }
}
