//! Independent client interoperability verification suite.
//!
//! This module validates discovery metadata and the JSON Web Key Set published
//! by a running server using the third-party `openidconnect` crate, which
//! shares no serialization code with `carozo` or `persica-server`.
//!
//! # Security Invariant
//!
//! Every fetch enforces TLS 1.3 with ALPN `h2`, trusts only the certificate
//! file passed by the caller, follows no redirects, and verifies exact typed
//! equality against the published sample configuration.

use std::path::Path;

use openidconnect::core::{
    CoreClientAuthMethod, CoreGrantType, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreResponseMode, CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::{JsonWebKey as _, JsonWebKeyAlgorithm, Scope};

use crate::wire;

/// The identifier that the sample configuration publishes for its fixture key.
const PUBLISHED_KEY_ID: &str = "es256-fixture";

/// Validates the discovery documents and key set of a running server through
/// the independent `openidconnect` client library.
///
/// # Security Invariant
///
/// Trusts only `trust_cert`, negotiates `h2` over TLS 1.3 on every request,
/// verifies byte equality between both well-known discovery endpoints, and
/// checks every published metadata and JWK member against strict expected
/// values.
///
/// # Errors
///
/// Returns an error string when any fetch fails, when a response status or
/// media type is unexpected, or when any parsed metadata or JWK field differs
/// from the expected interoperability contract.
pub fn run(base_url: &str, trust_cert: &Path) -> Result<(), String> {
    let base = base_url.trim_end_matches('/');

    let oauth = fetch(
        &format!("{base}/.well-known/oauth-authorization-server"),
        trust_cert,
    )?;
    let oidc = fetch(
        &format!("{base}/.well-known/openid-configuration"),
        trust_cert,
    )?;
    if oauth != oidc {
        return Err(String::from(
            "the two well-known paths do not publish one document",
        ));
    }

    let metadata: CoreProviderMetadata = serde_json::from_slice(&oauth)
        .map_err(|error| format!("the independent client failed to parse discovery: {error}"))?;

    if metadata.issuer().as_str() != base {
        return Err(format!(
            "issuer mismatch: expected {base}, got {}",
            metadata.issuer().as_str()
        ));
    }
    if metadata.authorization_endpoint().as_str() != format!("{base}/oauth2/authorize") {
        return Err(format!(
            "authorization_endpoint mismatch: got {}",
            metadata.authorization_endpoint().as_str()
        ));
    }
    let token_endpoint = metadata
        .token_endpoint()
        .ok_or_else(|| String::from("the document omits token_endpoint"))?;
    if token_endpoint.as_str() != format!("{base}/oauth2/token") {
        return Err(format!(
            "token_endpoint mismatch: got {}",
            token_endpoint.as_str()
        ));
    }
    let userinfo_endpoint = metadata
        .userinfo_endpoint()
        .ok_or_else(|| String::from("the document omits userinfo_endpoint"))?;
    if userinfo_endpoint.as_str() != format!("{base}/oauth2/userinfo") {
        return Err(format!(
            "userinfo_endpoint mismatch: got {}",
            userinfo_endpoint.as_str()
        ));
    }
    if metadata.jwks_uri().as_str() != format!("{base}/oauth2/jwks") {
        return Err(format!(
            "jwks_uri mismatch: got {}",
            metadata.jwks_uri().as_str()
        ));
    }

    let response_types = metadata.response_types_supported();
    if response_types.len() != 1 || response_types[0].as_slice() != [CoreResponseType::Code] {
        return Err(String::from(
            "response_types_supported does not equal [[\"code\"]]",
        ));
    }
    if metadata.response_modes_supported().map(Vec::as_slice)
        != Some([CoreResponseMode::Query].as_slice())
    {
        return Err(String::from(
            "response_modes_supported does not equal [\"query\"]",
        ));
    }
    let expected_grants = [
        CoreGrantType::AuthorizationCode,
        CoreGrantType::RefreshToken,
        CoreGrantType::ClientCredentials,
        CoreGrantType::Extension("urn:ietf:params:oauth:grant-type:token-exchange".to_owned()),
        CoreGrantType::JwtBearer,
    ];
    if metadata.grant_types_supported().map(Vec::as_slice) != Some(expected_grants.as_slice()) {
        return Err(String::from(
            "grant_types_supported does not match expected grant types",
        ));
    }
    let expected_auth_methods = [
        CoreClientAuthMethod::None,
        CoreClientAuthMethod::ClientSecretBasic,
        CoreClientAuthMethod::PrivateKeyJwt,
    ];
    if metadata
        .token_endpoint_auth_methods_supported()
        .map(Vec::as_slice)
        != Some(expected_auth_methods.as_slice())
    {
        return Err(String::from(
            "token_endpoint_auth_methods_supported does not match expected methods",
        ));
    }
    let expected_scopes = [
        Scope::new("email".to_owned()),
        Scope::new("example:read".to_owned()),
        Scope::new("openid".to_owned()),
        Scope::new("profile".to_owned()),
    ];
    if metadata.scopes_supported().map(Vec::as_slice) != Some(expected_scopes.as_slice()) {
        return Err(String::from(
            "scopes_supported does not match expected registered scopes",
        ));
    }
    if metadata.subject_types_supported().as_slice() != [CoreSubjectIdentifierType::Public] {
        return Err(String::from(
            "subject_types_supported does not equal [\"public\"]",
        ));
    }
    if metadata.id_token_signing_alg_values_supported().as_slice()
        != [CoreJwsSigningAlgorithm::EcdsaP256Sha256]
    {
        return Err(String::from(
            "id_token_signing_alg_values_supported does not equal [\"ES256\"]",
        ));
    }

    let jwks_bytes = fetch(metadata.jwks_uri().as_str(), trust_cert)?;
    let key_set: CoreJsonWebKeySet = serde_json::from_slice(&jwks_bytes)
        .map_err(|error| format!("the independent client failed to parse JWKS: {error}"))?;
    let keys = key_set.keys();
    if keys.len() != 1 {
        return Err(format!(
            "the set must publish one signing key, found {}",
            keys.len()
        ));
    }
    let key = &keys[0];
    let key_id = key
        .key_id()
        .ok_or_else(|| String::from("the published key carries no kid"))?;
    if key_id.as_str() != PUBLISHED_KEY_ID {
        return Err(format!(
            "key identifier mismatch: expected {PUBLISHED_KEY_ID}, got {}",
            key_id.as_str()
        ));
    }
    if key.key_use().map(|usage| usage.as_ref()) != Some("sig") {
        return Err(String::from("the key is not published for signature use"));
    }
    match key.signing_alg() {
        JsonWebKeyAlgorithm::Algorithm(algorithm)
            if algorithm == &CoreJwsSigningAlgorithm::EcdsaP256Sha256 =>
        {
            Ok(())
        }
        other => Err(format!("the key signing algorithm is not ES256: {other:?}")),
    }
}

/// Fetches one document that must answer `200` with a JSON media type over
/// HTTP/2.
fn fetch(url: &str, trust: &Path) -> Result<Vec<u8>, String> {
    let response = wire::get(url, Some(trust))
        .map_err(|error| format!("the document at {url} could not be fetched: {error}"))?;
    if response.protocol() != wire::Protocol::H2 {
        return Err(format!("the listener at {url} did not negotiate h2"));
    }
    if response.status() != 200 {
        return Err(format!(
            "the document at {url} answered {} instead of 200",
            response.status()
        ));
    }
    if !response.is_json() {
        return Err(format!(
            "the document at {url} does not carry a JSON media type"
        ));
    }
    Ok(response.body().to_vec())
}
