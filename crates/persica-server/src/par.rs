//! The Pushed Authorization Request endpoint (`POST /oauth2/par`, RFC 9126
//! and RFC 10070 section 5).
//!
//! Validates the request media type and UTF-8 body, invokes
//! [`carozo::push_authorization_request`], emits the returned audit trail,
//! and renders `201 Created` on success or a JSON error response on denial.
//!
//! # Security invariant
//!
//! The body reaches this module inside the adapter body limit (`65,536` bytes)
//! and read deadline (`15` seconds). Requests without
//! `Content-Type: application/x-www-form-urlencoded` are denied with
//! `400 invalid_request` before reaching the core. Every response carries
//! `Cache-Control: no-cache, no-store`, `Pragma: no-cache`, and
//! `X-Content-Type-Options: nosniff`. Cross-origin headers are never emitted on
//! this endpoint. `invalid_client` returns `401 Unauthorized` with
//! `WWW-Authenticate: Basic realm="persica"` when an HTTP `Authorization` header
//! was supplied, and `400 Bad Request` for form-based authentication failures
//! such as `private_key_jwt`.

use bytes::Bytes;
use carozo::{
    Decision, DpopNonce, Endpoint, Entropy, ErrorCode, Issuer, Outcome, ParCaps, ParOutcome,
    ParResponse, PresentedClientCert, ProtocolError, Timestamp, push_authorization_request,
};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::Full;

use crate::composition::Adapters;
use crate::config::EndpointConfig;
use crate::diagnostics;
use crate::dpop;
use crate::http_util;

/// The exact path that the pushed authorization request endpoint answers.
pub const PAR_PATH: &str = Endpoint::Par.path();

/// The cache-prevention header emitted on every PAR response per RFC 9126
/// section 2.2.
pub const CACHE_CONTROL: &str = "no-cache, no-store";

/// The HTTP/1.0 cache-prevention header emitted on every PAR response.
pub const PRAGMA: &str = http_util::NO_CACHE;

/// Answers one `POST /oauth2/par` request.
///
/// # Security invariant
///
/// Emits every security event from the returned [`Decision`] before rendering
/// the HTTP status and JSON body. An unreachable capability answers `503` with
/// an empty body and cache-prevention headers.
pub async fn serve(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    dpop_origin: Option<&Issuer>,
    presented_cert: Option<&PresentedClientCert>,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response<Full<Bytes>> {
    if !http_util::is_form_urlencoded(headers) {
        return denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None);
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None);
    };
    let Ok(auth_header) = http_util::extract_authorization(headers) else {
        return denial(ProtocolError::new(ErrorCode::InvalidClient), true, None);
    };
    let Ok(dpop_header) = dpop::extract_dpop_header(headers) else {
        return denial(ProtocolError::new(ErrorCode::InvalidDpopProof), false, None);
    };
    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = ParCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        clients: adapters.client_lookup().as_ref(),
        client_metadata: adapters.client_metadata().as_ref(),
        par: adapters.par_store().as_ref(),
        replay: adapters.replay_store().as_ref(),
        entropy,
        dpop_nonce_key: adapters.dpop_nonce_key(),
        dpop_origin,
        presented_cert,
    };
    let decision: Decision<ParOutcome> =
        match push_authorization_request(&caps, auth_header, dpop_header, text).await {
            Ok(decision) => decision,
            Err(fault) => {
                return http_util::fault_response_with_cache_control(fault, CACHE_CONTROL);
            }
        };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(ParOutcome::Pushed(response)) => {
            let mut answer = created_response(&response);
            if let Some(nonce) = response.dpop_nonce() {
                dpop::insert_dpop_nonce_header(&mut answer, nonce);
            }
            answer
        }
        Outcome::Granted(ParOutcome::UseDpopNonce(nonce)) => denial(
            ProtocolError::new(ErrorCode::UseDpopNonce),
            false,
            Some(&nonce),
        ),
        Outcome::Denied(error) => denial(error, auth_header.is_some(), None),
    }
}

/// Renders an RFC 9126 section 2.2 `201 Created` JSON response.
fn created_response(response: &ParResponse) -> Response<Full<Bytes>> {
    http_util::with_cache_directives(
        http_util::json_bytes(StatusCode::CREATED, Bytes::from(response.to_json())),
        CACHE_CONTROL,
    )
}

/// Renders an RFC 9126 section 2.3 JSON error response with no
/// `error_description`.
///
/// # Security invariant
///
/// Emits `401 Unauthorized` with `WWW-Authenticate: Basic realm="persica"` only
/// when `denial.code()` is [`ErrorCode::InvalidClient`] and `basic_challenge`
/// is true; every other denial emits `400 Bad Request` with the closed error
/// code alone and RFC 9126 cache-prevention headers.
pub(crate) fn denial(
    denial: ProtocolError,
    basic_challenge: bool,
    dpop_nonce: Option<&DpopNonce>,
) -> Response<Full<Bytes>> {
    http_util::oauth_denial_with_cache_control(denial, basic_challenge, dpop_nonce, CACHE_CONTROL)
}

#[cfg(test)]
mod tests {
    use http::header::{
        CACHE_CONTROL as CACHE_CONTROL_HEADER, PRAGMA as PRAGMA_HEADER, WWW_AUTHENTICATE,
        X_CONTENT_TYPE_OPTIONS,
    };

    use crate::pages::NOSNIFF;
    use crate::token::WWW_AUTHENTICATE_BASIC;

    use super::*;

    #[test]
    fn denial_returns_401_only_for_basic_challenge_and_400_for_form_auth() {
        let basic = denial(ProtocolError::new(ErrorCode::InvalidClient), true, None);
        assert_eq!(basic.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            basic.headers().get(WWW_AUTHENTICATE).unwrap(),
            WWW_AUTHENTICATE_BASIC
        );
        assert_eq!(
            basic.headers().get(CACHE_CONTROL_HEADER).unwrap(),
            CACHE_CONTROL
        );
        assert_eq!(basic.headers().get(PRAGMA_HEADER).unwrap(), PRAGMA);
        assert_eq!(
            basic.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            NOSNIFF
        );

        let jwt = denial(ProtocolError::new(ErrorCode::InvalidClient), false, None);
        assert_eq!(jwt.status(), StatusCode::BAD_REQUEST);
        assert!(jwt.headers().get(WWW_AUTHENTICATE).is_none());
        assert_eq!(
            jwt.headers().get(CACHE_CONTROL_HEADER).unwrap(),
            CACHE_CONTROL
        );
    }
}
