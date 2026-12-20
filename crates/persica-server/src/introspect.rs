//! The OAuth 2.0 token introspection endpoint (`POST /oauth2/introspect`, RFC
//! 7662).
//!
//! Validates the request media type and required confidential `Authorization`
//! header, invokes [`carozo::introspect`], emits the returned audit trail,
//! and renders the RFC 7662 JSON response with cache-prevention headers.
//!
//! # Security invariant
//!
//! This route never emits CORS headers because confidential client secrets
//! must not live in browser origins. Under RFC 6749 section 5.2,
//! `invalid_client` answers `401` with `WWW-Authenticate: Basic realm="persica"`
//! when an HTTP `Authorization` header was supplied, and `400` without
//! `WWW-Authenticate` when no `Authorization` header was supplied. Every
//! answer carries `Cache-Control: no-store`, `Pragma: no-cache`, and
//! `X-Content-Type-Options: nosniff`.

use bytes::Bytes;
use carozo::{
    Endpoint, ErrorCode, KeyDirectory, Outcome, PresentedClientCert, ProtocolError, Timestamp,
    TokenValidationCaps, introspect,
};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::Full;

use crate::composition::Adapters;
use crate::config::EndpointConfig;
use crate::diagnostics;
use crate::http_util;

/// The path that the token introspection endpoint answers.
pub const INTROSPECT_PATH: &str = Endpoint::Introspection.path();

/// Answers one `POST /oauth2/introspect` request.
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
    let decision = match introspect(&caps, auth_header, text).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(response) => http_util::with_no_store(http_util::json_bytes(
            StatusCode::OK,
            Bytes::from(response.to_json()),
        )),
        Outcome::Denied(error) => http_util::oauth_denial(error, auth_header.is_some(), None),
    }
}
