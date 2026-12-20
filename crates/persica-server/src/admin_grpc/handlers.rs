//! Unary RPC dispatch and handlers bridging Proto3 codecs to [`AdminControl`].
//!
//! # Security invariant
//!
//! Runs strictly after [`AdminControl::authorize`] and framing validation
//! succeed. Every handler maps [`AdminError`] and
//! [`crate::proto_wire::ProtoError`] values to closed [`RpcError`] status codes
//! without echoing caller input.

use carozo::{
    AuditEventKind, AuditQuery, ClientId, DEFAULT_AUDIT_QUERY_LIMIT, DEFAULT_LIST_LIMIT, KeyId,
    PasskeyCredentialId, PrincipalId, PrincipalName, Timestamp, TrustedIssuerId,
};

use super::codec::{self, clients, federation, ops, principals};
use super::framing::RpcError;
use super::{GrpcCode, GrpcMethod};
use crate::admin_control::{AdminControl, AdminError};
use crate::proto_wire::ProtoWriter;

/// Canonical service name accepted by `grpc.health.v1.Health/Check`.
const ADMIN_SERVICE_NAME: &str = "persica.admin.v1.AdminService";

/// Signing key lifecycle transition dispatched by [`handle_key_transition`].
#[derive(Clone, Copy)]
enum KeyTransition {
    Stage,
    Promote,
    Retire,
}

/// Dispatches one decoded unary RPC payload to its [`AdminControl`] handler.
pub(super) async fn dispatch_rpc(
    control: &AdminControl,
    method: GrpcMethod,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    match method {
        GrpcMethod::HealthCheck => handle_health_check(control, payload).await,
        GrpcMethod::CreateClient => handle_create_client(control, payload, now).await,
        GrpcMethod::PutClient => handle_put_client(control, payload, now).await,
        GrpcMethod::GetClient => handle_get_client(control, payload, now).await,
        GrpcMethod::ListClients => handle_list_clients(control, payload, now).await,
        GrpcMethod::DeleteClient => handle_delete_client(control, payload, now).await,
        GrpcMethod::UpdateClientJwks => handle_update_client_jwks(control, payload, now).await,
        GrpcMethod::SetClientStatus => handle_set_client_status(control, payload, now).await,
        GrpcMethod::CreateTrustedIssuer => {
            handle_create_trusted_issuer(control, payload, now).await
        }
        GrpcMethod::PutTrustedIssuer => handle_put_trusted_issuer(control, payload, now).await,
        GrpcMethod::GetTrustedIssuer => handle_get_trusted_issuer(control, payload, now).await,
        GrpcMethod::ListTrustedIssuers => handle_list_trusted_issuers(control, payload, now).await,
        GrpcMethod::DeleteTrustedIssuer => {
            handle_delete_trusted_issuer(control, payload, now).await
        }
        GrpcMethod::CreatePrincipal => handle_create_principal(control, payload, now).await,
        GrpcMethod::PutPrincipal => handle_put_principal(control, payload, now).await,
        GrpcMethod::GetPrincipal => handle_get_principal(control, payload, now).await,
        GrpcMethod::ListPrincipals => handle_list_principals(control, payload, now).await,
        GrpcMethod::DeletePrincipal => handle_delete_principal(control, payload, now).await,
        GrpcMethod::ListPrincipalFactors => {
            handle_list_principal_factors(control, payload, now).await
        }
        GrpcMethod::DeletePrincipalPasskey => {
            handle_delete_principal_passkey(control, payload, now).await
        }
        GrpcMethod::DeletePrincipalTotp => {
            handle_delete_principal_totp(control, payload, now).await
        }
        GrpcMethod::ClearLockout => handle_clear_lockout(control, payload, now).await,
        GrpcMethod::ListKeys => handle_list_keys(control, payload).await,
        GrpcMethod::StageKey => {
            handle_key_transition(control, KeyTransition::Stage, payload, now).await
        }
        GrpcMethod::PromoteKey => {
            handle_key_transition(control, KeyTransition::Promote, payload, now).await
        }
        GrpcMethod::RetireKey => {
            handle_key_transition(control, KeyTransition::Retire, payload, now).await
        }
        GrpcMethod::QueryAudit => handle_query_audit(control, payload).await,
        GrpcMethod::GetTlsCertificate => handle_get_tls_certificate(control, payload),
        GrpcMethod::ReloadTlsCertificate => {
            handle_reload_tls_certificate(control, payload, now).await
        }
        GrpcMethod::Unknown => Err(RpcError::status(GrpcCode::Unimplemented, "unimplemented")),
    }
}

async fn handle_health_check(control: &AdminControl, payload: &[u8]) -> Result<Vec<u8>, RpcError> {
    let service = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    if !service.is_empty() && service != ADMIN_SERVICE_NAME {
        return Err(RpcError::status(GrpcCode::NotFound, "unknown_service"));
    }
    let ready = control.check_readiness().await;
    Ok(ops::encode_health_check_response(ready))
}

async fn handle_create_client(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let decoded = clients::decode_create_client_request(payload).map_err(RpcError::from_proto)?;
    let draft = decoded.into_draft();
    let created = control
        .create_client(draft, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(clients::encode_single_client_response(&created))
}

async fn handle_put_client(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let decoded = clients::decode_create_client_request(payload).map_err(RpcError::from_proto)?;
    let draft = decoded.into_draft();
    let (client, created) = control
        .put_client(draft, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| clients::encode_client(w, &client));
    writer.write_bool(2, created);
    Ok(writer.into_bytes())
}

async fn handle_get_client(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_id = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = ClientId::parse(raw_id)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_client_id")))?;
    let client = control
        .get_client(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(clients::encode_single_client_response(&client))
}

async fn handle_list_clients(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let (raw_after, raw_limit) =
        codec::decode_list_request(payload).map_err(RpcError::from_proto)?;
    let after = match raw_after {
        Some(raw) => Some(
            ClientId::parse(raw)
                .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_query")))?,
        ),
        None => None,
    };
    let limit = codec::parse_list_limit(raw_limit, DEFAULT_LIST_LIMIT)?;
    let page = control
        .list_clients(after, limit, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    for client in &page.items {
        writer.write_message(1, |w| clients::encode_client(w, client));
    }
    writer.write_optional_string(2, page.next_cursor.as_ref().map(ClientId::as_str));
    Ok(writer.into_bytes())
}

async fn handle_delete_client(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_id = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = ClientId::parse(raw_id)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_client_id")))?;
    control
        .delete_client(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(Vec::new())
}

async fn handle_update_client_jwks(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let (raw_id, jwks_json) =
        codec::decode_two_string_request(payload).map_err(RpcError::from_proto)?;
    let id = ClientId::parse(raw_id)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_client_id")))?;
    let client = control
        .update_client_jwks(id, jwks_json.as_bytes(), now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(clients::encode_single_client_response(&client))
}

async fn handle_set_client_status(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let (raw_id, status) =
        clients::decode_set_client_status_request(payload).map_err(RpcError::from_proto)?;
    let id = ClientId::parse(raw_id)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_client_id")))?;
    let id_str = id.as_str().to_owned();
    let (updated_status, revoked_grants) = control
        .set_client_status(id, status, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_string(1, &id_str);
    writer.write_i32(2, clients::encode_client_status_enum(updated_status));
    writer.write_u64(3, revoked_grants);
    Ok(writer.into_bytes())
}

async fn handle_create_trusted_issuer(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let draft = federation::decode_trusted_issuer_request(payload).map_err(RpcError::from_proto)?;
    let created = control
        .create_trusted_issuer(draft, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| federation::encode_trusted_issuer(w, &created));
    Ok(writer.into_bytes())
}

async fn handle_put_trusted_issuer(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let draft = federation::decode_trusted_issuer_request(payload).map_err(RpcError::from_proto)?;
    let (issuer, created) = control
        .put_trusted_issuer(draft, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| federation::encode_trusted_issuer(w, &issuer));
    writer.write_bool(2, created);
    Ok(writer.into_bytes())
}

async fn handle_get_trusted_issuer(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_id = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = TrustedIssuerId::parse(raw_id).map_err(|_| {
        RpcError::from_admin(AdminError::InvalidArgument("invalid_trusted_issuer_id"))
    })?;
    let issuer = control
        .get_trusted_issuer(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| federation::encode_trusted_issuer(w, &issuer));
    Ok(writer.into_bytes())
}

async fn handle_list_trusted_issuers(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let (raw_after, raw_limit) =
        codec::decode_list_request(payload).map_err(RpcError::from_proto)?;
    let after = match raw_after {
        Some(raw) => Some(
            TrustedIssuerId::parse(raw)
                .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_query")))?,
        ),
        None => None,
    };
    let limit = codec::parse_list_limit(raw_limit, DEFAULT_LIST_LIMIT)?;
    let page = control
        .list_trusted_issuers(after, limit, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    for issuer in &page.items {
        writer.write_message(1, |w| federation::encode_trusted_issuer(w, issuer));
    }
    writer.write_optional_string(2, page.next_cursor.as_ref().map(TrustedIssuerId::as_str));
    Ok(writer.into_bytes())
}

async fn handle_delete_trusted_issuer(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_id = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = TrustedIssuerId::parse(raw_id).map_err(|_| {
        RpcError::from_admin(AdminError::InvalidArgument("invalid_trusted_issuer_id"))
    })?;
    control
        .delete_trusted_issuer(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(Vec::new())
}

async fn handle_create_principal(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let decoded = principals::decode_principal_request(payload).map_err(RpcError::from_proto)?;
    let draft = decoded.into_create_draft();
    let created = control
        .create_principal(draft, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(principals::encode_single_principal_response(&created))
}

async fn handle_put_principal(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let decoded = principals::decode_principal_request(payload).map_err(RpcError::from_proto)?;
    let draft = decoded.into_put_draft();
    let (principal, created) = control
        .put_principal(draft, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| principals::encode_principal(w, &principal));
    writer.write_bool(2, created);
    Ok(writer.into_bytes())
}

async fn handle_get_principal(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_subject = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = PrincipalId::parse(raw_subject)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_subject")))?;
    let principal = control
        .get_principal(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(principals::encode_single_principal_response(&principal))
}

async fn handle_list_principals(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let (raw_after, raw_limit) =
        codec::decode_list_request(payload).map_err(RpcError::from_proto)?;
    let after = match raw_after {
        Some(raw) => Some(
            PrincipalId::parse(raw)
                .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_query")))?,
        ),
        None => None,
    };
    let limit = codec::parse_list_limit(raw_limit, DEFAULT_LIST_LIMIT)?;
    let page = control
        .list_principals(after, limit, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    for principal in &page.items {
        writer.write_message(1, |w| principals::encode_principal(w, principal));
    }
    writer.write_optional_string(2, page.next_cursor.as_ref().map(PrincipalId::as_str));
    Ok(writer.into_bytes())
}

async fn handle_delete_principal(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_subject = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = PrincipalId::parse(raw_subject)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_subject")))?;
    control
        .delete_principal(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(Vec::new())
}

async fn handle_list_principal_factors(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_subject = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = PrincipalId::parse(raw_subject)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_subject")))?;
    let factors = control
        .list_factors(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    let mut writer = ProtoWriter::new();
    writer.write_message(1, |w| principals::encode_principal_factors(w, &factors));
    Ok(writer.into_bytes())
}

async fn handle_delete_principal_passkey(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let (raw_subject, raw_credential_id) =
        codec::decode_two_string_request(payload).map_err(RpcError::from_proto)?;
    let id = PrincipalId::parse(raw_subject)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_subject")))?;
    let credential_id =
        PasskeyCredentialId::parse_base64url(raw_credential_id).ok_or_else(|| {
            RpcError::from_admin(AdminError::InvalidArgument("invalid_credential_id"))
        })?;
    control
        .delete_passkey(id, credential_id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(Vec::new())
}

async fn handle_delete_principal_totp(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_subject = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let id = PrincipalId::parse(raw_subject)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_subject")))?;
    control
        .delete_totp(id, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(Vec::new())
}

async fn handle_clear_lockout(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_name = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let name = PrincipalName::parse(raw_name)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_name")))?;
    control
        .clear_lockout(name, now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(Vec::new())
}

async fn handle_list_keys(control: &AdminControl, payload: &[u8]) -> Result<Vec<u8>, RpcError> {
    codec::decode_empty_request(payload).map_err(RpcError::from_proto)?;
    let snapshot = control.list_keys().await.map_err(RpcError::from_admin)?;
    Ok(ops::encode_key_ring_response(&snapshot))
}

async fn handle_key_transition(
    control: &AdminControl,
    transition: KeyTransition,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    let raw_kid = codec::decode_single_string_request(payload).map_err(RpcError::from_proto)?;
    let kid = KeyId::parse(raw_kid)
        .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_key_id")))?;
    let snapshot = match transition {
        KeyTransition::Stage => control.stage_key(kid, now).await,
        KeyTransition::Promote => control.promote_key(kid, now).await,
        KeyTransition::Retire => control.retire_key(kid, now).await,
    }
    .map_err(RpcError::from_admin)?;
    Ok(ops::encode_key_ring_response(&snapshot))
}

async fn handle_query_audit(control: &AdminControl, payload: &[u8]) -> Result<Vec<u8>, RpcError> {
    let decoded = ops::decode_query_audit_request(payload).map_err(RpcError::from_proto)?;
    let kind =
        match decoded.event {
            Some(raw) => Some(AuditEventKind::parse(raw).ok_or_else(|| {
                RpcError::from_admin(AdminError::InvalidArgument("invalid_query"))
            })?),
            None => None,
        };
    let limit = codec::parse_list_limit(decoded.limit, DEFAULT_AUDIT_QUERY_LIMIT)?;
    let query = AuditQuery::new(
        decoded.after_seq,
        kind,
        decoded.since_ms.map(Timestamp::from_millis),
        decoded.until_ms.map(Timestamp::from_millis),
        limit,
    )
    .map_err(|_| RpcError::from_admin(AdminError::InvalidArgument("invalid_query")))?;
    let page = control
        .query_audit(query)
        .await
        .map_err(RpcError::from_admin)?;
    ops::encode_audit_page_response(&page)
}

fn handle_get_tls_certificate(control: &AdminControl, payload: &[u8]) -> Result<Vec<u8>, RpcError> {
    codec::decode_empty_request(payload).map_err(RpcError::from_proto)?;
    let meta = control
        .get_tls_certificate()
        .map_err(RpcError::from_admin)?;
    Ok(ops::encode_tls_certificate_response(&meta))
}

async fn handle_reload_tls_certificate(
    control: &AdminControl,
    payload: &[u8],
    now: Timestamp,
) -> Result<Vec<u8>, RpcError> {
    codec::decode_empty_request(payload).map_err(RpcError::from_proto)?;
    let meta = control
        .reload_tls_certificate(now)
        .await
        .map_err(RpcError::from_admin)?;
    Ok(ops::encode_tls_certificate_response(&meta))
}
