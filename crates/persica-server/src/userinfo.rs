//! The OpenID Connect UserInfo HTTP adapter (`GET` and `POST /oauth2/userinfo`).
//!
//! Extracts either an RFC 6750 `Bearer` access token (from `Authorization` or a
//! `POST` form body `access_token`) or an RFC 9449 `DPoP` access token paired
//! with a `DPoP` proof header, refuses dual-supplied tokens and duplicate
//! `DPoP` headers, delegates verification and scope-filtered claim release to
//! [`carozo::userinfo`], emits the audit trail, and renders JSON claims or
//! RFC 6750 / RFC 9449 `WWW-Authenticate` error challenges and `DPoP-Nonce`
//! headers.
//!
//! # Security invariant
//!
//! Query-parameter access tokens are never accepted (OAuth 2.1 section 5.1.1).
//! Every response carries `Cache-Control: no-store`, `Pragma: no-cache`, and
//! `X-Content-Type-Options: nosniff`. Exact-origin CORS with
//! `Access-Control-Expose-Headers: DPoP-Nonce, WWW-Authenticate` is applied by
//! the caller (`service.rs`) per OpenID Connect Core 1.0 section 5.3.1 and
//! RFC 9449 section 9.

use bytes::Bytes;
use carozo::{
    DpopHttpMethod, DpopNonce, Endpoint, Form, Issuer, KeyDirectory, Outcome, PresentedClientCert,
    Timestamp, UserinfoCaps, UserinfoChallengeScheme, UserinfoCredentials, UserinfoError,
    UserinfoOutcome, userinfo,
};
use http::header::WWW_AUTHENTICATE;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body_util::Full;

use crate::composition::Adapters;
use crate::config::EndpointConfig;
use crate::diagnostics;
use crate::dpop;
use crate::http_util;

/// The path that the UserInfo endpoint answers.
pub const USERINFO_PATH: &str = Endpoint::Userinfo.path();

/// The form field that carries a bearer token on a `POST /oauth2/userinfo` body
/// per RFC 6750 section 2.2.
const ACCESS_TOKEN_FIELD: &str = "access_token";

/// Extracts a `Bearer` or `DPoP` credential from an HTTP `Authorization`
/// header (RFC 6750 section 2.1 and RFC 9449 section 7.1).
enum AuthHeader<'a> {
    /// No `Authorization` header was supplied.
    Absent,
    /// Valid `Bearer <token>` header value.
    Bearer(&'a str),
    /// Valid `DPoP <token>` header value.
    Dpop(&'a str),
    /// Multiple, non-ASCII, unsupported scheme, or empty `Authorization` header.
    Malformed,
}

/// Parses the `Authorization` header for one `Bearer` or `DPoP` credential.
fn extract_auth_header(headers: &HeaderMap) -> AuthHeader<'_> {
    let Ok(raw) = http_util::extract_authorization(headers) else {
        return AuthHeader::Malformed;
    };
    let Some(header) = raw else {
        return AuthHeader::Absent;
    };
    let Some((scheme, token)) = header.split_once(' ') else {
        return AuthHeader::Malformed;
    };
    if token.is_empty() || token.contains(' ') {
        return AuthHeader::Malformed;
    }
    if scheme.eq_ignore_ascii_case("Bearer") {
        AuthHeader::Bearer(token)
    } else if scheme.eq_ignore_ascii_case("DPoP") {
        AuthHeader::Dpop(token)
    } else {
        AuthHeader::Malformed
    }
}

/// Answers a `GET` or `POST /oauth2/userinfo` request.
///
/// # Security invariant
///
/// Refuses requests presenting duplicate `DPoP` headers with `401`
/// `invalid_dpop_proof`, requests presenting both an `Authorization` header and
/// a form-body `access_token` with `400 invalid_request`, missing credentials
/// with `401` and `WWW-Authenticate: Bearer realm="persica"`, `Authorization: DPoP`
/// without a `DPoP` proof header with `401` `invalid_dpop_proof`, and invalid
/// or insufficient-scope tokens with the RFC 6750 or RFC 9449 challenge.
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    keys: &dyn KeyDirectory,
    dpop_origin: Option<&Issuer>,
    presented_cert: Option<&PresentedClientCert>,
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response<Full<Bytes>> {
    let Ok(dpop_header) = dpop::extract_dpop_header(headers) else {
        return dpop_error(UserinfoError::InvalidDpopProof);
    };

    let auth_header = extract_auth_header(headers);
    if matches!(auth_header, AuthHeader::Malformed) {
        return bearer_error(UserinfoError::InvalidToken);
    }

    let post_form = if *method == Method::POST && !body.is_empty() {
        if !http_util::is_form_urlencoded(headers) {
            return if matches!(auth_header, AuthHeader::Dpop(_)) {
                dpop_error(UserinfoError::InvalidRequest)
            } else {
                bearer_error(UserinfoError::InvalidRequest)
            };
        }
        let Ok(text) = core::str::from_utf8(body) else {
            return if matches!(auth_header, AuthHeader::Dpop(_)) {
                dpop_error(UserinfoError::InvalidRequest)
            } else {
                bearer_error(UserinfoError::InvalidRequest)
            };
        };
        let Ok(form) = Form::parse(text) else {
            return if matches!(auth_header, AuthHeader::Dpop(_)) {
                dpop_error(UserinfoError::InvalidRequest)
            } else {
                bearer_error(UserinfoError::InvalidRequest)
            };
        };
        Some(form)
    } else {
        None
    };
    let body_token = post_form
        .as_ref()
        .and_then(|form| form.value(ACCESS_TOKEN_FIELD));

    let credentials = match (auth_header, body_token, dpop_header) {
        (AuthHeader::Dpop(_), Some(_), _) => return dpop_error(UserinfoError::InvalidRequest),
        (AuthHeader::Dpop(access_token), None, Some(dpop_proof)) => {
            let dpop_method = if *method == Method::GET {
                DpopHttpMethod::Get
            } else if *method == Method::POST {
                DpopHttpMethod::Post
            } else {
                return dpop_error(UserinfoError::InvalidRequest);
            };
            UserinfoCredentials::Dpop {
                access_token,
                dpop_proof,
                method: dpop_method,
            }
        }
        (AuthHeader::Dpop(_), None, None) => return dpop_error(UserinfoError::InvalidDpopProof),
        (AuthHeader::Bearer(_), Some(_), _) => return bearer_error(UserinfoError::InvalidRequest),
        (AuthHeader::Bearer(token), None, _) | (AuthHeader::Absent, Some(token), _) => {
            UserinfoCredentials::Bearer(token)
        }
        (AuthHeader::Absent, None, _) => return missing_bearer(),
        (AuthHeader::Malformed, _, _) => return bearer_error(UserinfoError::InvalidToken),
    };

    let policy = endpoint.policy();
    let caps = UserinfoCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        grants: adapters.grants().as_ref(),
        replay: adapters.replay_store().as_ref(),
        principals: adapters.principal_lookup().as_ref(),
        keys,
        dpop_nonce_key: adapters.dpop_nonce_key(),
        dpop_origin,
        presented_cert,
    };

    let decision = match userinfo(&caps, credentials).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };

    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(UserinfoOutcome::Claims { claims, dpop_nonce }) => {
            let mut response = http_util::with_no_store(http_util::json_bytes(
                StatusCode::OK,
                Bytes::from(claims.to_json()),
            ));
            if let Some(nonce) = dpop_nonce {
                dpop::insert_dpop_nonce_header(&mut response, &nonce);
            }
            response
        }
        Outcome::Granted(UserinfoOutcome::UseDpopNonce(nonce)) => dpop_use_nonce(&nonce),
        Outcome::Granted(UserinfoOutcome::Denied { error, scheme }) => match scheme {
            UserinfoChallengeScheme::Bearer => bearer_error(error),
            UserinfoChallengeScheme::Dpop => dpop_error(error),
        },
        Outcome::Denied(_) => bearer_error(UserinfoError::InvalidToken),
    }
}

/// Builds an empty `no-store` response carrying `WWW-Authenticate: <challenge>`.
fn challenge_response(status: StatusCode, challenge: &'static str) -> Response<Full<Bytes>> {
    let mut response = http_util::empty_no_store(status);
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    response
}

/// Builds a `401 Unauthorized` response with a realm-only `Bearer` challenge
/// when no credential was presented (RFC 6750 section 3.1).
fn missing_bearer() -> Response<Full<Bytes>> {
    challenge_response(StatusCode::UNAUTHORIZED, "Bearer realm=\"persica\"")
}

/// Builds an RFC 6750 section 3.1 error response with `WWW-Authenticate: Bearer`.
fn bearer_error(error: UserinfoError) -> Response<Full<Bytes>> {
    let (status, challenge) = match error {
        UserinfoError::InvalidRequest => (
            StatusCode::BAD_REQUEST,
            "Bearer realm=\"persica\", error=\"invalid_request\"",
        ),
        UserinfoError::InvalidToken => (
            StatusCode::UNAUTHORIZED,
            "Bearer realm=\"persica\", error=\"invalid_token\"",
        ),
        UserinfoError::InsufficientScope => (
            StatusCode::FORBIDDEN,
            "Bearer realm=\"persica\", error=\"insufficient_scope\", scope=\"openid\"",
        ),
        UserinfoError::InvalidDpopProof => return dpop_error(UserinfoError::InvalidDpopProof),
    };
    challenge_response(status, challenge)
}

/// Builds an RFC 9449 section 7.1 error response with `WWW-Authenticate: DPoP`.
fn dpop_error(error: UserinfoError) -> Response<Full<Bytes>> {
    let (status, challenge) = match error {
        UserinfoError::InvalidRequest => (
            StatusCode::BAD_REQUEST,
            dpop::WWW_AUTHENTICATE_DPOP_INVALID_REQUEST,
        ),
        UserinfoError::InvalidToken => (
            StatusCode::UNAUTHORIZED,
            dpop::WWW_AUTHENTICATE_DPOP_INVALID_TOKEN,
        ),
        UserinfoError::InsufficientScope => (
            StatusCode::FORBIDDEN,
            dpop::WWW_AUTHENTICATE_DPOP_INSUFFICIENT_SCOPE,
        ),
        UserinfoError::InvalidDpopProof => (
            StatusCode::UNAUTHORIZED,
            dpop::WWW_AUTHENTICATE_DPOP_INVALID_PROOF,
        ),
    };
    challenge_response(status, challenge)
}

/// Builds an RFC 9449 section 9 `401 Unauthorized` `use_dpop_nonce` challenge
/// paired with the fresh resource-server `DPoP-Nonce` header.
fn dpop_use_nonce(nonce: &DpopNonce) -> Response<Full<Bytes>> {
    let mut response = challenge_response(
        StatusCode::UNAUTHORIZED,
        dpop::WWW_AUTHENTICATE_DPOP_USE_NONCE,
    );
    dpop::insert_dpop_nonce_header(&mut response, nonce);
    response
}
