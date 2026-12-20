//! Token lifecycle, rotation, revocation, and introspection verification suite.
//!
//! This module drives refresh token rotation, four-way concurrent over-the-wire
//! refresh contention and replay revocation, authorization-code replay
//! revocation, RFC 7009 token revocation across public and confidential
//! clients, and RFC 7662 token introspection over TLS 1.3 and HTTP/2.
//!
//! # Security Invariant
//!
//! Trusts only the certificate passed by the caller, follows no redirects,
//! sends credentials only to same-origin endpoints discovered from the base
//! URL, and omits tokens, secrets, and cookies from returned failure text.

use std::path::Path;
use std::sync::Barrier;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::Method;
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderValue,
    LOCATION, ORIGIN, PRAGMA, SET_COOKIE, VARY, WWW_AUTHENTICATE,
};
use serde_json::Value;

use crate::scan::{self, form, parameter, push_pair};
use crate::token;
use crate::url::Url;
use crate::wire::{self, Request, Response};

const OAUTH_WELL_KNOWN: &str = "/.well-known/oauth-authorization-server";
const PUBLIC_CLIENT: &str = "sample-app";
const PUBLIC_REDIRECT: &str = "http://127.0.0.1:5173/callback";
const PUBLIC_ORIGIN: &str = "http://127.0.0.1:5173";
const CONF_CLIENT: &str = "sample-confidential";
const CONF_REDIRECT: &str = "https://127.0.0.1:5174/callback";
const CONF_SECRET: &str = "sample-confidential-secret-for-development";
const SCOPE: &str = "example:read";
const PRINCIPAL_NAME: &str = "demo";
const PRINCIPAL_PASSWORD: &str = "demo-password-for-development";
const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";
const SESSION_COOKIE: &str = "__Host-persica-session";
const FORM: &str = "application/x-www-form-urlencoded";
const MAX_COOKIE_BYTES: usize = 2_048;

struct Endpoints {
    issuer: String,
    authorization: String,
    token: String,
    revocation: String,
    introspection: String,
}

struct Report {
    assertions: usize,
}

impl Report {
    fn new() -> Self {
        Self { assertions: 0 }
    }

    fn assert_ok(&mut self, description: &str, ok: bool, detail: &str) -> Result<(), String> {
        self.assertions += 1;
        if ok {
            Ok(())
        } else {
            Err(format!("{description}: {detail}"))
        }
    }
}

/// Runs the token lifecycle, refresh contention, revocation, and introspection
/// verification suite against `base_url`.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Validates that every discovered endpoint shares the origin of `base_url`
/// before sending any credentials, and trusts only `trust_cert`.
///
/// # Errors
///
/// Returns an error string when `base_url` is not an absolute URL, when a
/// transport or JSON failure occurs, or when any protocol assertion fails.
pub fn run(base_url: &str, trust_cert: &Path) -> Result<usize, String> {
    let base = base_url.trim_end_matches('/');
    let Some(parsed_base) = Url::parse(base) else {
        return Err(String::from(
            "token-lifecycle-check: base URL is not absolute",
        ));
    };

    let mut report = Report::new();
    run_inner(&mut report, base, &parsed_base, trust_cert)?;
    Ok(report.assertions)
}

fn run_inner(
    report: &mut Report,
    base: &str,
    base_url: &Url<'_>,
    trust: &Path,
) -> Result<(), String> {
    let discovery_resp =
        wire::get(&format!("{base}{OAUTH_WELL_KNOWN}"), Some(trust)).map_err(|e| e.to_string())?;
    report.assert_ok(
        "discovery answers 200 JSON",
        discovery_resp.status() == 200,
        "discovery did not answer 200",
    )?;
    let discovery: Value =
        serde_json::from_slice(discovery_resp.body()).map_err(|e| e.to_string())?;

    let member_str = |name: &str| -> Result<String, String> {
        discovery
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("missing string member {name}"))
    };
    let endpoints = Endpoints {
        issuer: member_str("issuer")?,
        authorization: member_str("authorization_endpoint")?,
        token: member_str("token_endpoint")?,
        revocation: member_str("revocation_endpoint")?,
        introspection: member_str("introspection_endpoint")?,
    };

    for (name, url) in [
        ("authorization_endpoint", &endpoints.authorization),
        ("token_endpoint", &endpoints.token),
        ("revocation_endpoint", &endpoints.revocation),
        ("introspection_endpoint", &endpoints.introspection),
    ] {
        let same_origin = Url::parse(url).is_some_and(|u| u.origin() == base_url.origin());
        report.assert_ok(
            &format!("discovery {name} shares origin with base URL"),
            same_origin,
            "endpoint left base origin",
        )?;
    }

    report.assert_ok(
        "discovery publishes 27 OpenID Connect metadata members",
        discovery.as_object().map_or(0, |m| m.len()) == 27,
        "unexpected discovery member count",
    )?;
    report.assert_ok(
        "discovery publishes OAuth 2.1, client_credentials, token-exchange, and jwt-bearer grant types and endpoint auth methods",
        discovery["grant_types_supported"]
            == serde_json::json!([
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:token-exchange",
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            ])
            && discovery["token_endpoint_auth_methods_supported"]
                == serde_json::json!(["none", "client_secret_basic", "private_key_jwt"])
            && discovery["revocation_endpoint_auth_methods_supported"]
                == serde_json::json!(["none", "client_secret_basic", "private_key_jwt"])
            && discovery["introspection_endpoint_auth_methods_supported"]
                == serde_json::json!(["client_secret_basic", "private_key_jwt"]),
        "discovery capability lists did not match expected values",
    )?;

    let conf_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{CONF_CLIENT}:{CONF_SECRET}"))
    );
    let conf_wrong_basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{CONF_CLIENT}:wrong-secret-for-test"))
    );

    // 1. Public authorization-code flow -> initial access + refresh tokens.
    let (at0, rt0) = complete_public_flow(trust, &endpoints)?;
    let jti0 = jwt_jti(&at0)?;

    // 2. Introspection authentication and no-CORS rules.
    let unauth_introspect = post_with(
        trust,
        &endpoints.introspection,
        None,
        Some(PUBLIC_ORIGIN),
        &form(&[("client_id", PUBLIC_CLIENT), ("token", &at0)]),
    )?;
    report.assert_ok(
        "unauthenticated or public /oauth2/introspect answers 400 invalid_client with no WWW-Authenticate and no CORS",
        unauth_introspect.status() == 400
            && unauth_introspect.body() == br#"{"error":"invalid_client"}"#
            && unauth_introspect.header(&WWW_AUTHENTICATE).is_none()
            && unauth_introspect.header(&ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
        "introspect without Authorization did not answer 400 invalid_client without WWW-Authenticate or emitted CORS",
    )?;

    let bad_basic_introspect = post_with(
        trust,
        &endpoints.introspection,
        Some(&conf_wrong_basic),
        Some(PUBLIC_ORIGIN),
        &form(&[("token", &at0)]),
    )?;
    report.assert_ok(
        "/oauth2/introspect with invalid HTTP Basic credentials answers 401 invalid_client with WWW-Authenticate and no CORS",
        bad_basic_introspect.status() == 401
            && bad_basic_introspect.body() == br#"{"error":"invalid_client"}"#
            && bad_basic_introspect.header(&WWW_AUTHENTICATE) == Some("Basic realm=\"persica\"")
            && bad_basic_introspect
                .header(&ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
        "introspect with invalid Basic header did not enforce 401 Basic challenge or emitted CORS",
    )?;

    // 3. Confidential introspection of active access and refresh tokens.
    let active_at = introspect(trust, &endpoints, &conf_basic, &at0, None)?;
    report.assert_ok(
        "RFC 7662 introspection reports active ES256 access token metadata",
        active_at["active"] == true
            && active_at["scope"] == SCOPE
            && active_at["client_id"] == PUBLIC_CLIENT
            && active_at["token_type"] == "Bearer"
            && active_at["sub"] == PRINCIPAL_NAME
            && active_at["aud"] == "https://api.example.test"
            && active_at["iss"] == endpoints.issuer
            && active_at["jti"] == jti0
            && active_at["exp"].is_i64()
            && active_at["iat"].is_i64(),
        "active access token introspection metadata mismatch",
    )?;

    let active_rt = introspect(trust, &endpoints, &conf_basic, &rt0, Some("refresh_token"))?;
    report.assert_ok(
        "RFC 7662 introspection reports active refresh token metadata",
        active_rt["active"] == true
            && active_rt["scope"] == SCOPE
            && active_rt["client_id"] == PUBLIC_CLIENT
            && active_rt.get("token_type").is_none()
            && active_rt.get("jti").is_none()
            && active_rt["sub"] == PRINCIPAL_NAME
            && active_rt["iss"] == endpoints.issuer,
        "active refresh token introspection metadata mismatch",
    )?;

    // 4. Refresh rotation chain, invalid_scope non-burn, and unique jti.
    let bad_scope = post_with(
        trust,
        &endpoints.token,
        None,
        None,
        &form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt0),
            ("client_id", PUBLIC_CLIENT),
            ("scope", "admin:all"),
        ]),
    )?;
    report.assert_ok(
        "refresh request with excessive scope returns 400 invalid_scope without burning rt0",
        bad_scope.status() == 400 && bad_scope.body() == br#"{"error":"invalid_scope"}"#,
        "excessive refresh scope did not return 400 invalid_scope",
    )?;

    let (at1, rt1) = rotate_refresh(trust, &endpoints, None, Some(PUBLIC_CLIENT), &rt0)?;
    let jti1 = jwt_jti(&at1)?;
    report.assert_ok(
        "refresh rotation issues a new refresh token and unique access token jti",
        rt1 != rt0 && jti1 != jti0,
        "rotation reused refresh token or jti",
    )?;

    let rotated_rt0 = introspect_raw(trust, &endpoints, &conf_basic, &rt0, None)?;
    report.assert_ok(
        "rotated refresh token introspects to exact {\"active\":false}",
        rotated_rt0 == br#"{"active":false}"#,
        "rotated refresh token did not return exact {\"active\":false}",
    )?;

    // 5. Concurrent over-the-wire refresh contention race (4 threads on rt1).
    let barrier = Barrier::new(4);
    let results: Vec<Result<Response, String>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let barrier = &barrier;
                let url = endpoints.token.as_str();
                let body = form(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &rt1),
                    ("client_id", PUBLIC_CLIENT),
                ]);
                s.spawn(move || {
                    barrier.wait();
                    post_with(trust, url, None, None, &body)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut winning_rt2: Option<String> = None;
    let mut winning_at2: Option<String> = None;
    let mut invalid_grants = 0usize;
    let mut unexpected = 0usize;
    for res in results {
        let resp = res?;
        if resp.status() == 200 {
            let v: Value = serde_json::from_slice(resp.body()).map_err(|e| e.to_string())?;
            winning_at2 = v["access_token"].as_str().map(str::to_owned);
            winning_rt2 = v["refresh_token"].as_str().map(str::to_owned);
        } else if resp.status() == 400 && resp.body() == br#"{"error":"invalid_grant"}"# {
            invalid_grants += 1;
        } else {
            unexpected += 1;
        }
    }
    report.assert_ok(
        "4-way concurrent refresh race produces exactly 1 winner and 3 invalid_grant replays",
        winning_rt2.is_some() && invalid_grants == 3 && unexpected == 0,
        "concurrent refresh race produced wrong winner/replay counts",
    )?;

    let rt2 = winning_rt2.unwrap();
    let at2 = winning_at2.unwrap();
    let after_race = post_with(
        trust,
        &endpoints.token,
        None,
        None,
        &form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt2),
            ("client_id", PUBLIC_CLIENT),
        ]),
    )?;
    report.assert_ok(
        "concurrent replay revoked the grant so the winning successor rt2 fails invalid_grant",
        after_race.status() == 400 && after_race.body() == br#"{"error":"invalid_grant"}"#,
        "successor refresh token remained valid after concurrent replay",
    )?;
    report.assert_ok(
        "revoked successor refresh and access tokens both introspect to exact {\"active\":false}",
        introspect_raw(trust, &endpoints, &conf_basic, &rt2, None)? == br#"{"active":false}"#
            && introspect_raw(trust, &endpoints, &conf_basic, &at2, None)?
                == br#"{"active":false}"#,
        "revoked tokens remained active on /oauth2/introspect",
    )?;

    // 6. Authorization-code replay revokes the grant immediately.
    let (code, verifier) = authorize_code(trust, &endpoints, PUBLIC_CLIENT, PUBLIC_REDIRECT)?;
    let code_body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", PUBLIC_REDIRECT),
        ("client_id", PUBLIC_CLIENT),
        ("code_verifier", &verifier),
    ]);
    let first_ex = post_with(trust, &endpoints.token, None, None, &code_body)?;
    report.assert_ok(
        "fresh code exchange succeeds",
        first_ex.status() == 200,
        "fresh code exchange failed",
    )?;
    let first_json: Value = serde_json::from_slice(first_ex.body()).map_err(|e| e.to_string())?;
    let code_at = first_json["access_token"].as_str().unwrap().to_owned();
    let code_rt = first_json["refresh_token"].as_str().unwrap().to_owned();

    let code_replay = post_with(trust, &endpoints.token, None, None, &code_body)?;
    report.assert_ok(
        "replaying consumed authorization code returns 400 invalid_grant and revokes the grant",
        code_replay.status() == 400
            && code_replay.body() == br#"{"error":"invalid_grant"}"#
            && introspect_raw(trust, &endpoints, &conf_basic, &code_at, None)?
                == br#"{"active":false}"#
            && introspect_raw(trust, &endpoints, &conf_basic, &code_rt, None)?
                == br#"{"active":false}"#,
        "code replay did not revoke issued access and refresh tokens",
    )?;

    // 7. RFC 7009 revocation: cross-client isolation, CORS, refresh and access revocation.
    let (pub_at, pub_rt) = complete_public_flow(trust, &endpoints)?;

    let cross_client = post_with(
        trust,
        &endpoints.revocation,
        Some(&conf_basic),
        None,
        &form(&[("token", &pub_rt), ("token_type_hint", "unknown_hint")]),
    )?;
    report.assert_ok(
        "cross-client revocation returns 200 empty body without revoking victim grant",
        cross_client.status() == 200
            && cross_client.body().is_empty()
            && introspect(trust, &endpoints, &conf_basic, &pub_rt, None)?["active"] == true,
        "cross-client revocation failed or mutated victim grant",
    )?;

    let self_revoke = post_with(
        trust,
        &endpoints.revocation,
        None,
        Some(PUBLIC_ORIGIN),
        &form(&[("client_id", PUBLIC_CLIENT), ("token", &pub_rt)]),
    )?;
    report.assert_ok(
        "public client revocation returns 200 empty body with exact-origin CORS and cache directives",
        self_revoke.status() == 200
            && self_revoke.body().is_empty()
            && self_revoke.header(&CACHE_CONTROL) == Some("no-store")
            && self_revoke.header(&PRAGMA) == Some("no-cache")
            && self_revoke.header(&ACCESS_CONTROL_ALLOW_ORIGIN) == Some(PUBLIC_ORIGIN)
            && self_revoke.header(&VARY) == Some("Origin"),
        "revocation response headers did not satisfy RFC 7009 + CORS",
    )?;
    report.assert_ok(
        "after revocation, both refresh and access tokens immediately report {\"active\":false}",
        introspect_raw(trust, &endpoints, &conf_basic, &pub_rt, None)? == br#"{"active":false}"#
            && introspect_raw(trust, &endpoints, &conf_basic, &pub_at, None)?
                == br#"{"active":false}"#,
        "revoked tokens remained active",
    )?;

    // 8. Confidential client flow with Basic auth and access-token revocation.
    let (conf_code, conf_verifier) = authorize_code(trust, &endpoints, CONF_CLIENT, CONF_REDIRECT)?;
    let conf_without_basic = post_with(
        trust,
        &endpoints.token,
        None,
        None,
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", &conf_code),
            ("redirect_uri", CONF_REDIRECT),
            ("client_id", CONF_CLIENT),
            ("code_verifier", &conf_verifier),
        ]),
    )?;
    report.assert_ok(
        "confidential client without Authorization header receives 400 invalid_client without WWW-Authenticate or burning code",
        conf_without_basic.status() == 400
            && conf_without_basic.body() == br#"{"error":"invalid_client"}"#
            && conf_without_basic.header(&WWW_AUTHENTICATE).is_none(),
        "confidential client body-only auth check failed",
    )?;

    let conf_bad_basic = post_with(
        trust,
        &endpoints.token,
        Some(&conf_wrong_basic),
        None,
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", &conf_code),
            ("redirect_uri", CONF_REDIRECT),
            ("code_verifier", &conf_verifier),
        ]),
    )?;
    report.assert_ok(
        "confidential client with invalid Basic header receives 401 invalid_client with WWW-Authenticate without burning code",
        conf_bad_basic.status() == 401
            && conf_bad_basic.body() == br#"{"error":"invalid_client"}"#
            && conf_bad_basic.header(&WWW_AUTHENTICATE) == Some("Basic realm=\"persica\""),
        "confidential client invalid Basic auth check failed",
    )?;

    let conf_ex = post_with(
        trust,
        &endpoints.token,
        Some(&conf_basic),
        None,
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", &conf_code),
            ("redirect_uri", CONF_REDIRECT),
            ("code_verifier", &conf_verifier),
        ]),
    )?;
    report.assert_ok(
        "confidential client exchanges code with HTTP Basic",
        conf_ex.status() == 200,
        "confidential client code exchange failed",
    )?;
    let conf_json: Value = serde_json::from_slice(conf_ex.body()).map_err(|e| e.to_string())?;
    let conf_at = conf_json["access_token"].as_str().unwrap().to_owned();
    let conf_rt = conf_json["refresh_token"].as_str().unwrap().to_owned();

    let revoke_at = post_with(
        trust,
        &endpoints.revocation,
        Some(&conf_basic),
        None,
        &form(&[("token", &conf_at), ("token_type_hint", "access_token")]),
    )?;
    report.assert_ok(
        "revoking a confidential client's access token revokes its entire grant immediately",
        revoke_at.status() == 200
            && revoke_at.body().is_empty()
            && introspect_raw(trust, &endpoints, &conf_basic, &conf_at, None)?
                == br#"{"active":false}"#
            && introspect_raw(trust, &endpoints, &conf_basic, &conf_rt, None)?
                == br#"{"active":false}"#,
        "revoking access token did not invalidate the owning grant",
    )?;

    // 9. Unknown and tampered tokens introspect strictly to {"active":false}.
    let tampered = format!("{conf_at}A");
    report.assert_ok(
        "unknown and tampered tokens introspect strictly to {\"active\":false}",
        introspect_raw(trust, &endpoints, &conf_basic, "not-a-valid-token", None)?
            == br#"{"active":false}"#
            && introspect_raw(trust, &endpoints, &conf_basic, &tampered, None)?
                == br#"{"active":false}"#,
        "unknown or tampered token did not return exact {\"active\":false}",
    )?;

    Ok(())
}

fn mint_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(carozo_crypto::sha256(verifier.as_bytes()))
}

fn authorize_code(
    trust: &Path,
    endpoints: &Endpoints,
    client_id: &str,
    redirect_uri: &str,
) -> Result<(String, String), String> {
    let verifier = mint_token()?;
    let state = mint_token()?;
    let challenge = pkce_challenge(&verifier);
    let mut query = String::new();
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", SCOPE),
        ("state", &state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ] {
        push_pair(&mut query, k, v, '&');
    }
    let page = wire::get(&format!("{}?{query}", endpoints.authorization), Some(trust))
        .map_err(|e| e.to_string())?;
    let handle = extract_handle(page.body()).ok_or("missing sign-in handle")?;
    let sign_in = post_cookies(
        trust,
        &endpoints.authorization,
        &format!("{CORRELATOR_COOKIE}={handle}"),
        &form(&[
            ("handle", &handle),
            ("username", PRINCIPAL_NAME),
            ("password", PRINCIPAL_PASSWORD),
        ]),
    )?;
    let consent_handle = extract_handle(sign_in.body()).ok_or("missing consent handle")?;
    let session = extract_cookie(&sign_in, SESSION_COOKIE).ok_or("missing session cookie")?;
    let approve = post_cookies(
        trust,
        &endpoints.authorization,
        &format!("{CORRELATOR_COOKIE}={consent_handle}; {SESSION_COOKIE}={session}"),
        &form(&[("handle", &consent_handle), ("decision", "approve")]),
    )?;
    let location = approve
        .header(&LOCATION)
        .ok_or("missing redirect location")?;
    let code = parameter(location, "code").ok_or("missing code parameter")?;
    Ok((code, verifier))
}

fn complete_public_flow(trust: &Path, endpoints: &Endpoints) -> Result<(String, String), String> {
    let (code, verifier) = authorize_code(trust, endpoints, PUBLIC_CLIENT, PUBLIC_REDIRECT)?;
    let resp = post_with(
        trust,
        &endpoints.token,
        None,
        None,
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", PUBLIC_REDIRECT),
            ("client_id", PUBLIC_CLIENT),
            ("code_verifier", &verifier),
        ]),
    )?;
    if resp.status() != 200 {
        return Err(format!("token exchange returned {}", resp.status()));
    }
    let json: Value = serde_json::from_slice(resp.body()).map_err(|e| e.to_string())?;
    let at = json["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_owned();
    let rt = json["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token")?
        .to_owned();
    Ok((at, rt))
}

fn rotate_refresh(
    trust: &Path,
    endpoints: &Endpoints,
    auth: Option<&str>,
    client_id: Option<&str>,
    rt: &str,
) -> Result<(String, String), String> {
    let mut pairs = vec![("grant_type", "refresh_token"), ("refresh_token", rt)];
    if let Some(id) = client_id {
        pairs.push(("client_id", id));
    }
    let resp = post_with(trust, &endpoints.token, auth, None, &form(&pairs))?;
    if resp.status() != 200 {
        return Err(format!("refresh rotation returned {}", resp.status()));
    }
    let json: Value = serde_json::from_slice(resp.body()).map_err(|e| e.to_string())?;
    Ok((
        json["access_token"].as_str().unwrap().to_owned(),
        json["refresh_token"].as_str().unwrap().to_owned(),
    ))
}

fn introspect_raw(
    trust: &Path,
    endpoints: &Endpoints,
    auth: &str,
    tok: &str,
    hint: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut pairs = vec![("token", tok)];
    if let Some(h) = hint {
        pairs.push(("token_type_hint", h));
    }
    let resp = post_with(
        trust,
        &endpoints.introspection,
        Some(auth),
        None,
        &form(&pairs),
    )?;
    if resp.status() != 200 {
        return Err(format!("introspect returned {}", resp.status()));
    }
    Ok(resp.body().to_vec())
}

fn introspect(
    trust: &Path,
    endpoints: &Endpoints,
    auth: &str,
    tok: &str,
    hint: Option<&str>,
) -> Result<Value, String> {
    let body = introspect_raw(trust, endpoints, auth, tok, hint)?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

fn jwt_jti(compact: &str) -> Result<String, String> {
    let claims = token::parse_claims(compact).ok_or("could not parse JWT claims")?;
    claims
        .get("jti")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| String::from("missing jti claim"))
}

fn post_with(
    trust: &Path,
    url: &str,
    auth: Option<&str>,
    origin: Option<&str>,
    body: &str,
) -> Result<Response, String> {
    let mut req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(body.as_bytes().to_vec());
    if let Some(auth_val) = auth {
        req = req.with_header(
            AUTHORIZATION,
            HeaderValue::from_str(auth_val).map_err(|e| e.to_string())?,
        );
    }
    if let Some(origin_val) = origin {
        req = req.with_header(
            ORIGIN,
            HeaderValue::from_str(origin_val).map_err(|e| e.to_string())?,
        );
    }
    wire::send(url, Some(trust), &req).map_err(|e| e.to_string())
}

fn post_cookies(trust: &Path, url: &str, cookies: &str, body: &str) -> Result<Response, String> {
    let req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(cookies).map_err(|e| e.to_string())?,
        )
        .with_body(body.as_bytes().to_vec());
    wire::send(url, Some(trust), &req).map_err(|e| e.to_string())
}

fn extract_handle(body: &[u8]) -> Option<String> {
    scan::hidden_field(body, "handle").map(str::to_owned)
}

fn extract_cookie(resp: &Response, name: &str) -> Option<String> {
    for raw in resp.header_values(&SET_COOKIE) {
        let pair = raw.split(';').next().unwrap_or("");
        if let Some((k, v)) = pair.split_once('=')
            && k.trim() == name
            && !v.is_empty()
            && v.len() <= MAX_COOKIE_BYTES
        {
            return Some(v.to_owned());
        }
    }
    None
}
