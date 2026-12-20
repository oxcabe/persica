//! Proto3 codec for [`Client`], [`DelegationPolicy`], [`IdJagTarget`], and
//! client lifecycle status messages.
//!
//! # Security invariant
//!
//! Wraps client secret verifiers in [`Zeroizing`] during decoding, rejects
//! conflicting `oneof` authentication fields and unknown wire tags, and omits
//! secret verifiers from every encoded client view.

use carozo::{
    CertThumbprint, Client, ClientAuth, ClientStatus, ClientType, DelegationPolicy, IdJagTarget,
    MAX_ID_JAG_LIFETIME_SECONDS, RegisteredRedirects, TlsClientAuthSubjectRef,
};
use zeroize::Zeroizing;

use super::federation::{decode_subject_match_rule, encode_subject_match_rule};
use super::{decode_grant_type_enum, push_bounded_string};
use crate::admin_control::{
    ClientDraft, DelegationPolicyDraft, IdJagTargetDraft, SubjectMatchDraft,
};
use crate::proto_wire::{
    MAX_REPEATED_ITEMS, ProtoError, ProtoReader, ProtoWriter, WireType, expect_wire_type,
};

enum DecodedClientAuth {
    SecretVerifier(Zeroizing<String>),
    JwksJson(String),
}

/// Decoded `CreateClientRequest` or `PutClientRequest` wire fields.
pub(in crate::admin_grpc) struct DecodedCreateClient {
    identifier: String,
    client_type: &'static str,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    scopes: Vec<String>,
    audience: Vec<String>,
    grant_types: Vec<String>,
    access_token_lifetime_seconds: Option<u64>,
    issue_refresh_tokens: Option<bool>,
    auth: Option<DecodedClientAuth>,
    introspect_audiences: Vec<String>,
    require_pushed_authorization_requests: bool,
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
    tls_client_auth_subject_dn: Option<String>,
    tls_client_auth_san_dns: Option<String>,
    tls_client_auth_san_uri: Option<String>,
    tls_client_auth_san_ip: Option<String>,
    tls_client_auth_san_email: Option<String>,
    mtls_cert_thumbprints: Vec<String>,
    federated_issuer_id: Option<String>,
    federated_subject_match: Option<SubjectMatchDraft>,
    status: Option<&'static str>,
    expires_at_ms: Option<i64>,
    owner_contact: Option<String>,
    max_token_lifetime_seconds: Option<u64>,
    tokens_per_minute: Option<u32>,
    delegation_policy: Option<DelegationPolicyDraft>,
    authorization_details_types: Vec<String>,
}

impl DecodedCreateClient {
    /// Converts the decoded wire fields into a transport-neutral [`ClientDraft`].
    pub(in crate::admin_grpc) fn into_draft(self) -> ClientDraft {
        let (secret_verifier, jwks_json) = match self.auth {
            Some(DecodedClientAuth::SecretVerifier(verifier)) => (Some(verifier), None),
            Some(DecodedClientAuth::JwksJson(jwks)) => (None, Some(jwks)),
            None => (None, None),
        };
        ClientDraft {
            identifier: self.identifier,
            client_type: self.client_type.to_owned(),
            redirect_uris: (!self.redirect_uris.is_empty()).then_some(self.redirect_uris),
            post_logout_redirect_uris: (!self.post_logout_redirect_uris.is_empty())
                .then_some(self.post_logout_redirect_uris),
            scopes: self.scopes,
            audience: self.audience,
            access_token_lifetime_seconds: self.access_token_lifetime_seconds,
            secret_verifier,
            jwks_json,
            tls_client_auth_subject_dn: self.tls_client_auth_subject_dn,
            tls_client_auth_san_dns: self.tls_client_auth_san_dns,
            tls_client_auth_san_uri: self.tls_client_auth_san_uri,
            tls_client_auth_san_ip: self.tls_client_auth_san_ip,
            tls_client_auth_san_email: self.tls_client_auth_san_email,
            mtls_cert_thumbprints: (!self.mtls_cert_thumbprints.is_empty())
                .then_some(self.mtls_cert_thumbprints),
            federated_issuer_id: self.federated_issuer_id,
            federated_subject_match: self.federated_subject_match,
            grant_types: (!self.grant_types.is_empty()).then_some(self.grant_types),
            issue_refresh_tokens: self.issue_refresh_tokens,
            require_pushed_authorization_requests: self.require_pushed_authorization_requests,
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens,
            introspect_audiences: (!self.introspect_audiences.is_empty())
                .then_some(self.introspect_audiences),
            status: self.status.map(ToOwned::to_owned),
            expires_at_ms: self.expires_at_ms,
            owner_contact: self.owner_contact,
            max_token_lifetime_seconds: self.max_token_lifetime_seconds,
            tokens_per_minute: self.tokens_per_minute,
            delegation_policy: self.delegation_policy,
            authorization_details_types: self.authorization_details_types,
        }
    }
}

fn decode_client_type_enum(raw: i32) -> Result<&'static str, ProtoError> {
    match raw {
        1 => Ok("native"),
        2 => Ok("web"),
        _ => Err(ProtoError::InvalidEnum),
    }
}

fn decode_client_status_enum(raw: i32) -> Result<ClientStatus, ProtoError> {
    match raw {
        1 => Ok(ClientStatus::Active),
        2 => Ok(ClientStatus::Suspended),
        _ => Err(ProtoError::InvalidEnum),
    }
}

/// Encodes [`ClientStatus`] into its Proto3 `ClientStatus` enum discriminant.
pub(in crate::admin_grpc) const fn encode_client_status_enum(status: ClientStatus) -> i32 {
    match status {
        ClientStatus::Active => 1,
        ClientStatus::Suspended => 2,
        _ => 0,
    }
}

fn decode_id_jag_target(mut reader: ProtoReader<'_>) -> Result<IdJagTargetDraft, ProtoError> {
    let mut target_issuer: Option<String> = None;
    let mut allowed_resources = Vec::new();
    let mut target_client_id: Option<String> = None;
    let mut allowed_scopes = Vec::new();
    let mut max_lifetime_seconds: Option<u64> = None;
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if target_issuer.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                target_issuer = Some(reader.read_str()?.to_owned());
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut allowed_resources, reader.read_str()?)?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if target_client_id.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                target_client_id = Some(reader.read_str()?.to_owned());
            }
            4 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut allowed_scopes, reader.read_str()?)?;
            }
            5 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if max_lifetime_seconds.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                max_lifetime_seconds = Some(reader.read_u64()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    Ok(IdJagTargetDraft {
        target_issuer: target_issuer.unwrap_or_default(),
        allowed_resources,
        target_client_id,
        allowed_scopes,
        max_lifetime_seconds: max_lifetime_seconds.unwrap_or(MAX_ID_JAG_LIFETIME_SECONDS),
    })
}

fn decode_delegation_policy(
    mut reader: ProtoReader<'_>,
) -> Result<DelegationPolicyDraft, ProtoError> {
    let mut allow_local: Option<bool> = None;
    let mut allowed_issuers = Vec::new();
    let mut max_actor_depth: Option<u32> = None;
    let mut max_token_lifetime_seconds: Option<u64> = None;
    let mut allowed_target_audiences = Vec::new();
    let mut id_jag_targets = Vec::new();
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if allow_local.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                allow_local = Some(reader.read_bool()?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut allowed_issuers, reader.read_str()?)?;
            }
            3 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if max_actor_depth.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                max_actor_depth = Some(reader.read_u32()?);
            }
            4 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if max_token_lifetime_seconds.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                max_token_lifetime_seconds = Some(reader.read_u64()?);
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut allowed_target_audiences, reader.read_str()?)?;
            }
            6 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if id_jag_targets.len() >= MAX_REPEATED_ITEMS {
                    return Err(ProtoError::TooManyItems);
                }
                let sub = reader.read_nested()?;
                id_jag_targets.push(decode_id_jag_target(sub)?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    let depth =
        u8::try_from(max_actor_depth.unwrap_or(1)).map_err(|_| ProtoError::VarintOverflow)?;
    Ok(DelegationPolicyDraft {
        allow_local_subject_tokens: allow_local.unwrap_or(false),
        allowed_subject_issuers: allowed_issuers,
        max_actor_depth: depth,
        max_token_lifetime_seconds,
        allowed_target_audiences: (!allowed_target_audiences.is_empty())
            .then_some(allowed_target_audiences),
        id_jag_targets,
    })
}

/// Decodes a `SetClientStatusRequest` (`identifier = 1`, `status = 2`).
pub(in crate::admin_grpc) fn decode_set_client_status_request(
    payload: &[u8],
) -> Result<(&str, ClientStatus), ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut identifier: Option<&str> = None;
    let mut status: Option<ClientStatus> = None;
    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if identifier.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                identifier = Some(reader.read_str()?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if status.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                status = Some(decode_client_status_enum(reader.read_i32()?)?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }
    let status = status.ok_or(ProtoError::InvalidEnum)?;
    Ok((identifier.unwrap_or(""), status))
}

/// Decodes a `CreateClientRequest` or `PutClientRequest`.
pub(in crate::admin_grpc) fn decode_create_client_request(
    payload: &[u8],
) -> Result<DecodedCreateClient, ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut identifier: Option<String> = None;
    let mut client_type: Option<&'static str> = None;
    let mut redirect_uris = Vec::new();
    let mut post_logout_redirect_uris = Vec::new();
    let mut scopes = Vec::new();
    let mut audience = Vec::new();
    let mut grant_types = Vec::new();
    let mut access_token_lifetime_seconds: Option<u64> = None;
    let mut issue_refresh_tokens: Option<bool> = None;
    let mut auth: Option<DecodedClientAuth> = None;
    let mut introspect_audiences = Vec::new();
    let mut require_par: Option<bool> = None;
    let mut dpop_bound: Option<bool> = None;
    let mut mtls_bound: Option<bool> = None;
    let mut tls_subject_dn: Option<String> = None;
    let mut tls_san_dns: Option<String> = None;
    let mut tls_san_uri: Option<String> = None;
    let mut tls_san_ip: Option<String> = None;
    let mut tls_san_email: Option<String> = None;
    let mut mtls_cert_thumbprints = Vec::new();
    let mut federated_issuer_id: Option<String> = None;
    let mut federated_subject_match: Option<SubjectMatchDraft> = None;
    let mut status: Option<&'static str> = None;
    let mut expires_at_ms: Option<i64> = None;
    let mut owner_contact: Option<String> = None;
    let mut max_token_lifetime_seconds: Option<u64> = None;
    let mut tokens_per_minute: Option<u32> = None;
    let mut delegation_policy: Option<DelegationPolicyDraft> = None;
    let mut authorization_details_types = Vec::new();

    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if identifier.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                identifier = Some(reader.read_str()?.to_owned());
            }
            2 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if client_type.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                client_type = Some(decode_client_type_enum(reader.read_i32()?)?);
            }
            3 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut redirect_uris, reader.read_str()?)?;
            }
            4 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut post_logout_redirect_uris, reader.read_str()?)?;
            }
            5 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut scopes, reader.read_str()?)?;
            }
            6 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut audience, reader.read_str()?)?;
            }
            7 => match wire_type {
                WireType::Varint => {
                    let grant = decode_grant_type_enum(reader.read_i32()?)?;
                    push_bounded_string(&mut grant_types, grant)?;
                }
                WireType::LengthDelimited => {
                    for raw in reader.read_packed_varints()? {
                        let signed =
                            i32::try_from(raw as i64).map_err(|_| ProtoError::VarintOverflow)?;
                        let grant = decode_grant_type_enum(signed)?;
                        push_bounded_string(&mut grant_types, grant)?;
                    }
                }
                _ => return Err(ProtoError::WrongWireType),
            },
            8 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if access_token_lifetime_seconds.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                access_token_lifetime_seconds = Some(reader.read_u64()?);
            }
            9 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if issue_refresh_tokens.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                issue_refresh_tokens = Some(reader.read_bool()?);
            }
            10 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if auth.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                auth = Some(DecodedClientAuth::SecretVerifier(
                    reader.read_zeroizing_string()?,
                ));
            }
            11 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if auth.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                auth = Some(DecodedClientAuth::JwksJson(reader.read_str()?.to_owned()));
            }
            12 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut introspect_audiences, reader.read_str()?)?;
            }
            13 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if require_par.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                require_par = Some(reader.read_bool()?);
            }
            14 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if dpop_bound.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                dpop_bound = Some(reader.read_bool()?);
            }
            15 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if mtls_bound.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                mtls_bound = Some(reader.read_bool()?);
            }
            16 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if tls_subject_dn.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                tls_subject_dn = Some(reader.read_str()?.to_owned());
            }
            17 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if tls_san_dns.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                tls_san_dns = Some(reader.read_str()?.to_owned());
            }
            18 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if tls_san_uri.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                tls_san_uri = Some(reader.read_str()?.to_owned());
            }
            19 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if tls_san_ip.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                tls_san_ip = Some(reader.read_str()?.to_owned());
            }
            20 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if tls_san_email.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                tls_san_email = Some(reader.read_str()?.to_owned());
            }
            21 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut mtls_cert_thumbprints, reader.read_str()?)?;
            }
            22 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if federated_issuer_id.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                federated_issuer_id = Some(reader.read_str()?.to_owned());
            }
            23 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if federated_subject_match.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                let sub = reader.read_nested()?;
                federated_subject_match = Some(decode_subject_match_rule(sub)?);
            }
            24 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if status.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                status = Some(decode_client_status_enum(reader.read_i32()?)?.as_str());
            }
            25 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if expires_at_ms.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                expires_at_ms = Some(reader.read_i64()?);
            }
            26 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if owner_contact.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                owner_contact = Some(reader.read_str()?.to_owned());
            }
            27 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if max_token_lifetime_seconds.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                max_token_lifetime_seconds = Some(reader.read_u64()?);
            }
            28 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if tokens_per_minute.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                tokens_per_minute = Some(reader.read_u32()?);
            }
            29 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if delegation_policy.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                let sub = reader.read_nested()?;
                delegation_policy = Some(decode_delegation_policy(sub)?);
            }
            30 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                push_bounded_string(&mut authorization_details_types, reader.read_str()?)?;
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }

    let client_type = client_type.ok_or(ProtoError::InvalidEnum)?;
    Ok(DecodedCreateClient {
        identifier: identifier.unwrap_or_default(),
        client_type,
        redirect_uris,
        post_logout_redirect_uris,
        scopes,
        audience,
        grant_types,
        access_token_lifetime_seconds,
        issue_refresh_tokens,
        auth,
        introspect_audiences,
        require_pushed_authorization_requests: require_par.unwrap_or(false),
        dpop_bound_access_tokens: dpop_bound.unwrap_or(false),
        tls_client_certificate_bound_access_tokens: mtls_bound.unwrap_or(false),
        tls_client_auth_subject_dn: tls_subject_dn,
        tls_client_auth_san_dns: tls_san_dns,
        tls_client_auth_san_uri: tls_san_uri,
        tls_client_auth_san_ip: tls_san_ip,
        tls_client_auth_san_email: tls_san_email,
        mtls_cert_thumbprints,
        federated_issuer_id,
        federated_subject_match,
        status,
        expires_at_ms,
        owner_contact,
        max_token_lifetime_seconds,
        tokens_per_minute,
        delegation_policy,
        authorization_details_types,
    })
}

/// Encodes one [`Client`] wrapped inside field `1` of `CreateClientResponse`,
/// `GetClientResponse`, or `UpdateClientJwksResponse`.
pub(in crate::admin_grpc) fn encode_single_client_response(client: &Client) -> Vec<u8> {
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| encode_client(w, client));
    writer.into_bytes()
}

fn encode_id_jag_target(writer: &mut ProtoWriter, target: &IdJagTarget) {
    writer.write_string(1, target.target_issuer().as_str());
    for resource in target.allowed_resources().entries() {
        writer.write_repeated_string(2, resource);
    }
    writer.write_optional_string(
        3,
        target
            .target_client_id()
            .map(carozo::ClientIdentifier::as_str),
    );
    for scope in target.allowed_scopes().tokens() {
        writer.write_repeated_string(4, scope);
    }
    writer.write_u64(5, target.max_lifetime().as_secs());
}

fn encode_delegation_policy(writer: &mut ProtoWriter, policy: &DelegationPolicy) {
    writer.write_bool(1, policy.allow_local_subject_tokens());
    for issuer in policy.allowed_subject_issuers() {
        writer.write_repeated_string(2, issuer.as_str());
    }
    writer.write_u32(3, u32::from(policy.max_actor_depth()));
    writer.write_optional_u64(
        4,
        policy.max_token_lifetime().map(carozo::Lifetime::as_secs),
    );
    if let Some(auds) = policy.allowed_target_audiences() {
        for aud in auds.entries() {
            writer.write_repeated_string(5, aud);
        }
    }
    for target in policy.id_jag_targets() {
        writer.write_message(6, |w| encode_id_jag_target(w, target));
    }
}

/// Encodes one non-secret [`Client`] into Proto3 fields `1..=31`.
pub(in crate::admin_grpc) fn encode_client(writer: &mut ProtoWriter, client: &Client) {
    writer.write_string(1, client.id().as_str());
    let client_type_code = match client.client_type() {
        ClientType::Native => 1_i32,
        ClientType::Web => 2_i32,
        _ => 0_i32,
    };
    writer.write_i32(2, client_type_code);
    let auth_method_code = match client.auth() {
        ClientAuth::None => 1_i32,
        ClientAuth::SecretBasic(_) => 2_i32,
        ClientAuth::PrivateKeyJwt(_) => 3_i32,
        ClientAuth::TlsClientAuth(_) => 4_i32,
        ClientAuth::SelfSignedTlsClientAuth(_) => 5_i32,
        ClientAuth::FederatedJwt(_) => 6_i32,
        _ => 0_i32,
    };
    writer.write_i32(3, auth_method_code);
    writer.write_bool(4, client.auth().is_confidential());
    if let Some(redirects) = client.redirects() {
        for uri in RegisteredRedirects::to_stored_uris(redirects) {
            writer.write_repeated_string(5, &uri);
        }
    }
    if let Some(post_logout) = client.post_logout_redirects() {
        for uri in RegisteredRedirects::to_stored_uris(post_logout) {
            writer.write_repeated_string(6, &uri);
        }
    }
    for scope in client.scopes().tokens() {
        writer.write_repeated_string(7, scope);
    }
    for aud in client.audience().entries() {
        writer.write_repeated_string(8, aud);
    }
    let mut packed_grants = [0_u8; 5];
    let mut grant_count = 0_usize;
    let grants = client.allowed_grants();
    if grants.has_authorization_code() {
        packed_grants[grant_count] = 1;
        grant_count += 1;
    }
    if grants.has_refresh_token() {
        packed_grants[grant_count] = 2;
        grant_count += 1;
    }
    if grants.has_client_credentials() {
        packed_grants[grant_count] = 3;
        grant_count += 1;
    }
    if grants.has_token_exchange() {
        packed_grants[grant_count] = 4;
        grant_count += 1;
    }
    if grants.has_jwt_bearer() {
        packed_grants[grant_count] = 5;
        grant_count += 1;
    }
    writer.write_bytes(9, &packed_grants[..grant_count]);
    writer.write_optional_u64(
        10,
        client
            .access_token_lifetime_override()
            .map(carozo::Lifetime::as_secs),
    );
    writer.write_bool(11, client.issues_refresh_tokens());
    if let Some(introspect) = client.introspect_audiences() {
        for aud in introspect.entries() {
            writer.write_repeated_string(12, aud);
        }
    }
    writer.write_bool(13, client.requires_pushed_authorization_requests());
    writer.write_bool(14, client.requires_dpop_bound_access_tokens());
    match client.auth() {
        ClientAuth::PrivateKeyJwt(keys) => {
            let jwks = keys.to_jwks_json();
            writer.write_optional_string(15, Some(&jwks));
        }
        ClientAuth::TlsClientAuth(subject) => match subject.as_ref() {
            TlsClientAuthSubjectRef::SubjectDn(v) => writer.write_optional_string(17, Some(v)),
            TlsClientAuthSubjectRef::SanDns(v) => writer.write_optional_string(18, Some(v)),
            TlsClientAuthSubjectRef::SanUri(v) => writer.write_optional_string(19, Some(v)),
            TlsClientAuthSubjectRef::Spiffe(id) => {
                writer.write_optional_string(19, Some(id.as_str()));
            }
            TlsClientAuthSubjectRef::SanIp(ip) => {
                let s = ip.to_string();
                writer.write_optional_string(20, Some(&s));
            }
            TlsClientAuthSubjectRef::SanEmail(v) => writer.write_optional_string(21, Some(v)),
        },
        ClientAuth::SelfSignedTlsClientAuth(set) => {
            for thumb in set.thumbprints() {
                let encoded = CertThumbprint::encode(thumb);
                writer.write_repeated_string(22, &encoded);
            }
        }
        ClientAuth::FederatedJwt(binding) => {
            writer.write_optional_string(23, Some(binding.issuer_id().as_str()));
            writer.write_message(24, |w| {
                encode_subject_match_rule(w, binding.subject_match())
            });
        }
        _ => {}
    }
    writer.write_bool(
        16,
        client.requires_tls_client_certificate_bound_access_tokens(),
    );
    writer.write_i32(25, encode_client_status_enum(client.lifecycle().status()));
    writer.write_optional_i64(
        26,
        client
            .lifecycle()
            .expires_at()
            .map(carozo::Timestamp::as_millis),
    );
    writer.write_optional_string(
        27,
        client
            .lifecycle()
            .owner_contact()
            .map(carozo::OwnerContact::as_str),
    );
    writer.write_optional_u64(
        28,
        client
            .workload_governance()
            .max_token_lifetime()
            .map(carozo::Lifetime::as_secs),
    );
    if let Some(tpm) = client.workload_governance().tokens_per_minute() {
        writer.write_varint_field(29, u64::from(tpm));
    }
    if let Some(policy) = client.delegation_policy() {
        writer.write_message(30, |w| encode_delegation_policy(w, policy));
    }
    for detail_type in client.authorization_details_types() {
        writer.write_repeated_string(31, detail_type.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_client_decoder_accepts_packed_and_unpacked_grants_and_rejects_conflicts() {
        // Packed repeated GrantType [AUTHORIZATION_CODE(1), REFRESH_TOKEN(2)].
        let mut packed = ProtoWriter::new();
        packed.write_string(1, "client-packed");
        packed.write_i32(2, 1); // NATIVE
        packed.write_repeated_string(3, "http://127.0.0.1:5173/cb");
        packed.write_repeated_string(5, "openid");
        packed.write_repeated_string(6, "https://api.example.test");
        packed.write_bytes(7, &[1, 2]);
        let decoded = decode_create_client_request(packed.as_slice()).expect("packed grants");
        assert_eq!(decoded.identifier, "client-packed");
        assert_eq!(decoded.client_type, "native");
        assert_eq!(
            decoded.grant_types,
            vec!["authorization_code", "refresh_token"]
        );

        // Unpacked repeated GrantType [CLIENT_CREDENTIALS(3)].
        let mut unpacked = ProtoWriter::new();
        unpacked.write_string(1, "client-unpacked");
        unpacked.write_i32(2, 2); // WEB
        unpacked.write_varint_field(7, 3);
        unpacked.write_string(10, "sha256$verifier");
        let decoded = decode_create_client_request(unpacked.as_slice()).expect("unpacked grants");
        assert_eq!(decoded.client_type, "web");
        assert_eq!(decoded.grant_types, vec!["client_credentials"]);
        assert!(matches!(
            decoded.auth,
            Some(DecodedClientAuth::SecretVerifier(_))
        ));

        // Conflicting oneof auth (both field 10 and field 11) -> DuplicateField.
        let mut conflict = ProtoWriter::new();
        conflict.write_string(1, "client-conflict");
        conflict.write_i32(2, 2);
        conflict.write_string(10, "sha256$verifier");
        conflict.write_string(11, "{\"keys\":[]}");
        assert_eq!(
            decode_create_client_request(conflict.as_slice()).err(),
            Some(ProtoError::DuplicateField)
        );

        // Omitted or UNSPECIFIED client_type -> InvalidEnum.
        let mut omitted_type = ProtoWriter::new();
        omitted_type.write_string(1, "client-no-type");
        assert_eq!(
            decode_create_client_request(omitted_type.as_slice()).err(),
            Some(ProtoError::InvalidEnum)
        );

        let mut unspecified_grant = ProtoWriter::new();
        unspecified_grant.write_string(1, "client-bad-grant");
        unspecified_grant.write_i32(2, 1);
        unspecified_grant.write_bytes(7, &[0]);
        assert_eq!(
            decode_create_client_request(unspecified_grant.as_slice()).err(),
            Some(ProtoError::InvalidEnum)
        );
    }
}
