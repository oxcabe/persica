//! The OAuth 2.0 token revocation endpoint (`POST /oauth2/revoke`, RFC 7009).
//!
//! Validates the request media type and optional `Authorization` header,
//! invokes [`carozo::revoke`], emits the returned audit trail, and renders
//! `200 OK` with an empty body and cache-prevention headers on success.
//!
//! # Security invariant
//!
//! Requests without `Content-Type: application/x-www-form-urlencoded` or with
//! non-UTF-8 bodies answer `400 invalid_request`. Under RFC 6749 section 5.2,
//! `invalid_client` answers `401` with `WWW-Authenticate: Basic realm="persica"`
//! when an HTTP `Authorization` header was supplied, and `400` without
//! `WWW-Authenticate` when no `Authorization` header was supplied. Every
//! response carries `Cache-Control: no-store`, `Pragma: no-cache`, and
//! `X-Content-Type-Options: nosniff`.

use bytes::Bytes;
use carozo::{
    Endpoint, ErrorCode, KeyDirectory, Outcome, PresentedClientCert, ProtocolError, Timestamp,
    TokenValidationCaps, revoke,
};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::Full;

use crate::composition::Adapters;
use crate::config::EndpointConfig;
use crate::diagnostics;
use crate::http_util;

/// The path that the token revocation endpoint answers.
pub const REVOKE_PATH: &str = Endpoint::Revocation.path();

/// Answers one `POST /oauth2/revoke` request.
///
/// # Security invariant
///
/// Emits every event in the returned [`carozo::AuditTrail`] before writing
/// the HTTP answer. Infrastructure faults answer `503` with cache-prevention
/// headers and no body.
pub async fn serve(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    keys: &dyn KeyDirectory,
    presented_cert: Option<&PresentedClientCert>,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response<Full<Bytes>> {
    if !http_util::is_form_urlencoded(headers) {
        return http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None);
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None);
    };
    let Ok(auth_header) = http_util::extract_authorization(headers) else {
        return http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidClient), true, None);
    };
    let caps = TokenValidationCaps {
        now,
        issuer: endpoint.issuer(),
        clients: adapters.client_lookup().as_ref(),
        client_metadata: adapters.client_metadata().as_ref(),
        grants: adapters.grants().as_ref(),
        replay: adapters.replay_store().as_ref(),
        keys,
        presented_cert,
    };
    let decision = match revoke(&caps, auth_header, text).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(()) => http_util::empty_no_store(StatusCode::OK),
        Outcome::Denied(error) => http_util::oauth_denial(error, auth_header.is_some(), None),
    }
}
