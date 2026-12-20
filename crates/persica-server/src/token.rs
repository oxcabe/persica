//! The token endpoint: the code exchange and the token response.
//!
//! The endpoint validates the request media type, hands the body to the core
//! exchange use case, emits the returned audit trail, and renders the minted
//! token or denial as JSON. It performs no protocol decision of its own: code
//! redemption, client binding, proof-key verification, and token signing belong
//! to the core use case.
//!
//! # Security invariant
//!
//! The body reaches this module inside the adapter body limit and read
//! deadline. Requests without `Content-Type: application/x-www-form-urlencoded`
//! are denied with `invalid_request` before reaching the core. Every answer
//! carries `X-Content-Type-Options: nosniff`, and every token or denial answer
//! carries [`CACHE_CONTROL`] and [`PRAGMA`] so a shared cache cannot store a
//! credential. Every driving-port decision emits its audit trail through
//! [`crate::diagnostics::persist_decision`]. A denial carries one registered
//! error code and no `error_description`. The status is `401` with
//! `WWW-Authenticate: Basic realm="persica"` for `invalid_client` when an HTTP
//! `Authorization` header was supplied under RFC 6749 section 5.2, and `400`
//! with no `WWW-Authenticate` header for every other denial.

use bytes::Bytes;
use carozo::{
    ActiveSigningKey, AuthorizationDetails, Client, ClientId, ClientLookup, Decision, Endpoint,
    Entropy, ErrorCode, FederationCaps, Issuer, KeyDirectory, Lifetime, Outcome, PortFuture,
    PresentedClientCert, ProtocolError, Signer, Timestamp, TokenCaps, TokenOutcome, TokenResponse,
    Unavailable, exchange,
};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::Full;
use serde::Serialize;

use crate::composition::Adapters;
use crate::config::EndpointConfig;
use crate::diagnostics;
use crate::dpop;
use crate::http_util;

/// The path that the token endpoint answers.
///
/// The discovery document publishes this value and the route table holds the
/// same path, so a client that reads the document reaches the route that
/// answers it.
pub const TOKEN_PATH: &str = Endpoint::Token.path();

/// The header value that forbids a cache from storing a credential.
pub const CACHE_CONTROL: &str = http_util::NO_STORE;

/// The header value that forbids a cache in an HTTP/1.0 intermediary from
/// storing a credential.
pub const PRAGMA: &str = http_util::NO_CACHE;

/// The `WWW-Authenticate` challenge returned on `401 invalid_client` per RFC
/// 6749 section 5.2.
pub const WWW_AUTHENTICATE_BASIC: &str = http_util::WWW_AUTHENTICATE_BASIC;

/// JSON serialization layout for RFC 6749 section 5.1 token responses.
#[derive(Serialize)]
struct TokenJsonResponse<'a> {
    access_token: &'a str,
    token_type: &'a str,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_token_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<&'a AuthorizationDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<&'a str>,
}

/// Answers a code exchange or refresh-token rotation that arrived in the
/// request body.
///
/// # Security invariant
///
/// A request whose `Content-Type` header is missing or not
/// `application/x-www-form-urlencoded`, or whose body is not valid UTF-8,
/// receives an `invalid_request` denial with cache-prevention headers. Multiple
/// or non-ASCII `Authorization` headers receive `401 invalid_client` with
/// `WWW-Authenticate: Basic`. Every decision returned by [`exchange`] emits its
/// audit trail before rendering the response. An unreachable capability answers
/// `503` with cache-prevention and `nosniff` headers and no body.
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    keys: &dyn KeyDirectory,
    signer: &dyn Signer,
    active_key: &ActiveSigningKey,
    retention: Option<Lifetime>,
    dpop_origin: Option<&Issuer>,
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
    let Ok(dpop_header) = dpop::extract_dpop_header(headers) else {
        return http_util::oauth_denial(
            ProtocolError::new(ErrorCode::InvalidDpopProof),
            false,
            None,
        );
    };
    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let clients = SigningClients {
        registry: adapters.client_lookup().as_ref(),
        retention,
    };
    let caps = TokenCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        clients: &clients,
        client_metadata: adapters.client_metadata().as_ref(),
        grants: adapters.grants().as_ref(),
        replay: adapters.replay_store().as_ref(),
        signer,
        key: active_key,
        federation: FederationCaps {
            keys,
            trusted_issuers: adapters.trusted_issuers().as_ref(),
            external_keys: adapters.external_keys().as_ref(),
        },
        quota: adapters.quota().as_ref(),
        entropy,
        dpop_nonce_key: adapters.dpop_nonce_key(),
        dpop_origin,
        presented_cert,
    };
    let decision: Decision<TokenOutcome> =
        match exchange(&caps, auth_header, dpop_header, text).await {
            Ok(decision) => decision,
            Err(fault) => return http_util::fault_response(fault),
        };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(TokenOutcome::Issued(response)) => {
            let mut answer = token_response(&response);
            if let Some(nonce) = response.dpop_nonce() {
                dpop::insert_dpop_nonce_header(&mut answer, nonce);
            }
            answer
        }
        Outcome::Granted(TokenOutcome::UseDpopNonce(nonce)) => http_util::oauth_denial(
            ProtocolError::new(ErrorCode::UseDpopNonce),
            false,
            Some(&nonce),
        ),
        Outcome::Granted(TokenOutcome::RateLimited { retry_after }) => {
            let retry_after_secs = retry_after.as_millis().div_ceil(1_000).max(1);
            crate::service::rate_limited_response(retry_after_secs)
        }
        Outcome::Denied(denial_error) => {
            http_util::oauth_denial(denial_error, auth_header.is_some(), None)
        }
    }
}

/// A client edited after signing admission may require a longer lifetime
/// than the pinned generation can guarantee. Refuse before consuming a grant.
struct SigningClients<'a> {
    registry: &'a dyn ClientLookup,
    retention: Option<Lifetime>,
}

impl ClientLookup for SigningClients<'_> {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        let Some(retention) = self.retention else {
            return self.registry.find(id);
        };
        Box::pin(async move {
            let client = self.registry.find(id).await?;
            if let Some(client) = &client
                && !crate::clients::fits_retention(client, retention)
            {
                return Err(Unavailable::new("signing_retention"));
            }
            Ok(client)
        })
    }
}

/// Builds the answer that carries the token that the core minted.
///
/// # Security invariant
///
/// The body is serialized with `serde_json` from validated response fields
/// alone, and RFC 6749 section 5.1 cache-prevention directives travel with the
/// body so intermediaries cannot cache credentials.
fn token_response(response: &TokenResponse) -> Response<Full<Bytes>> {
    let scope_text = response.scope().map(ToString::to_string);
    let refresh_encoded = response.refresh_token().map(|token| token.encode());
    let payload = TokenJsonResponse {
        access_token: response.access_token().as_str(),
        token_type: response.token_type(),
        expires_in: response.expires_in().as_secs(),
        issued_token_type: response.issued_token_type(),
        scope: scope_text.as_deref(),
        authorization_details: response.authorization_details(),
        refresh_token: refresh_encoded.as_deref().map(String::as_str),
        id_token: response.id_token().map(carozo::IdToken::as_str),
    };
    http_util::json_no_store(StatusCode::OK, &payload)
}

#[cfg(test)]
mod tests {
    use http::header::{
        CACHE_CONTROL as CACHE_CONTROL_HEADER, PRAGMA as PRAGMA_HEADER, WWW_AUTHENTICATE,
        X_CONTENT_TYPE_OPTIONS,
    };

    use crate::pages::NOSNIFF;

    use super::*;

    #[tokio::test]
    async fn issuance_rejects_a_client_policy_that_outlives_the_pinned_key() {
        use crate::memory::MemoryClientRegistry;
        use carozo::{Audience, ClientSpec, ClientType, RegisteredRedirects, Scope};

        let id = ClientId::parse("changed").unwrap();
        let mut spec = ClientSpec::interactive(
            id.clone(),
            RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/cb"]).unwrap(),
            Scope::parse("read").unwrap(),
            Audience::parse_single("https://api.example.test").unwrap(),
        );
        let updated = Lifetime::from_millis(120_000);
        spec.access_token_lifetime = Some(updated);
        let registry = MemoryClientRegistry::new([Client::build(spec).unwrap()]).unwrap();
        let mut clients = SigningClients {
            registry: &registry,
            retention: Some(Lifetime::from_millis(60_000)),
        };
        assert!(clients.find(id.clone()).await.is_err());
        clients.retention = Some(updated);
        assert!(clients.find(id).await.unwrap().is_some());
    }

    #[test]
    fn token_json_response_escapes_special_characters_and_preserves_utf8() {
        let payload = TokenJsonResponse {
            access_token: "a\"b\\c\nd\u{1}",
            token_type: "Bearer",
            expires_in: 300,
            issued_token_type: None,
            scope: Some("café 日本語 ✓"),
            authorization_details: None,
            refresh_token: None,
            id_token: None,
        };
        let bytes = serde_json::to_vec(&payload).expect("serializes");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
        assert_eq!(parsed["access_token"].as_str(), Some("a\"b\\c\nd\u{1}"));
        assert_eq!(parsed["token_type"].as_str(), Some("Bearer"));
        assert_eq!(parsed["expires_in"].as_u64(), Some(300));
        assert_eq!(parsed["scope"].as_str(), Some("café 日本語 ✓"));
        assert!(parsed.get("refresh_token").is_none());
        assert!(parsed.get("id_token").is_none());
    }

    #[test]
    fn a_denial_carries_the_code_and_no_description() {
        let response =
            http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidGrant), false, None);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL_HEADER)
                .expect("a directive"),
            CACHE_CONTROL
        );
        assert_eq!(
            response
                .headers()
                .get(PRAGMA_HEADER)
                .expect("a pragma directive"),
            PRAGMA
        );
        assert_eq!(
            response
                .headers()
                .get(X_CONTENT_TYPE_OPTIONS)
                .expect("a nosniff directive"),
            NOSNIFF
        );
    }

    #[test]
    fn the_client_denial_answers_401_only_when_basic_challenge_is_requested() {
        let with_header =
            http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidClient), true, None);
        assert_eq!(with_header.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            with_header
                .headers()
                .get(WWW_AUTHENTICATE)
                .expect("WWW-Authenticate header"),
            WWW_AUTHENTICATE_BASIC
        );

        let without_header =
            http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidClient), false, None);
        assert_eq!(without_header.status(), StatusCode::BAD_REQUEST);
        assert!(without_header.headers().get(WWW_AUTHENTICATE).is_none());
    }
}
