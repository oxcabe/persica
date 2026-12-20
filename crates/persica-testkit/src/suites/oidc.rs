//! OpenID Connect and live key-rotation verification suite.
//!
//! This module drives a running `persica-server` over TLS 1.3 with ALPN `h2`,
//! verifying 27-member discovery, third-party ID token validation with
//! `openidconnect 4.1.0`, `prompt`, `max_age`, `nonce`, and `at_hash` rules,
//! `GET` and `POST /oauth2/userinfo`, refreshed ID tokens preserving
//! `auth_time`, RP-initiated logout (`GET` and `POST /oauth2/session/end`),
//! and zero-failure live key rotation under concurrent HTTP/2 load.
//!
//! # Security Invariant
//!
//! Trusts only the certificate passed by the caller, follows no redirects,
//! sends credentials only to endpoints on the configured base origin, and omits
//! tokens, cookies, and secrets from returned error strings.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::str::FromStr as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::Method;
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderValue,
    LOCATION, ORIGIN, SET_COOKIE, VARY, WWW_AUTHENTICATE,
};
use openidconnect::core::{
    CoreIdToken, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreProviderMetadata,
};
use openidconnect::{
    AccessToken, AccessTokenHash, ClientId as OidcClientId, IssuerUrl, Nonce as OidcNonce,
};
use serde_json::Value;

use crate::scan::{self, form, parameter};
use crate::url::Url;
use crate::wire::{self, Request, Response};

const OIDC_WELL_KNOWN: &str = "/.well-known/openid-configuration";
const CLIENT_ID: &str = "sample-app";
const REDIRECT_URI: &str = "http://127.0.0.1:5173/callback";
const POST_LOGOUT_URI: &str = "http://127.0.0.1:5173/signed-out";
const ORIGIN_HEADER: &str = "http://127.0.0.1:5173";
const PRINCIPAL_NAME: &str = "demo";
const PRINCIPAL_PASSWORD: &str = "demo-password-for-development";
const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";
const SESSION_COOKIE: &str = "__Host-persica-session";
const LOGOUT_COOKIE: &str = "__Host-persica-logout";
const FORM: &str = "application/x-www-form-urlencoded";

struct Endpoints {
    issuer: String,
    authorization: String,
    token: String,
    revocation: String,
    userinfo: String,
    end_session: String,
    jwks: String,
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
            println!("ok: {description}");
            Ok(())
        } else {
            println!("FAIL: {description}");
            println!("  {detail}");
            Err(format!("{description}: {detail}"))
        }
    }
}

/// Runs the OpenID Connect end-to-end verification suite against `base_url`.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Trusts only `trust_cert`, enforces same-origin validation on every
/// discovered endpoint, and verifies issued ID tokens through independent
/// `openidconnect` verification logic.
///
/// # Errors
///
/// Returns an error string when `base_url` is not absolute or when any
/// discovery, ID token, UserInfo, refresh, or RP-initiated logout check fails.
pub fn run(base_url: &str, trust_cert: &Path) -> Result<usize, String> {
    let base = base_url.trim_end_matches('/');
    let Some(parsed_base) = Url::parse(base) else {
        return Err(String::from("oidc-check: base URL is not absolute"));
    };
    let mut report = Report::new();
    run_oidc(&mut report, base, &parsed_base, trust_cert)?;
    Ok(report.assertions)
}

/// Drives concurrent TLS 1.3 and HTTP/2 traffic across live `SIGHUP` signing
/// key rotations and verifies zero failed requests across both ES256 and
/// Ed25519 keys.
///
/// # Security Invariant
///
/// Trusts only `trust_cert`, verifies every rotated ID token against the live
/// JWKS endpoint using [`carozo::VerifiedIdToken::verify`], and fails closed
/// when any single request fails or either rotated key algorithm is absent.
///
/// # Errors
///
/// Returns an error string when `base_url` is not absolute, when any worker
/// request fails during rotation, or when both rotated key IDs and algorithms
/// are not observed.
pub fn run_rotate_load(
    base_url: &str,
    trust_cert: &Path,
    duration_secs: u64,
) -> Result<(), String> {
    let base = base_url.trim_end_matches('/');
    let Some(parsed_base) = Url::parse(base) else {
        return Err(String::from("oidc-check: base URL is not absolute"));
    };
    run_rotate_load_inner(
        base,
        &parsed_base,
        trust_cert,
        Duration::from_secs(duration_secs),
    )
}

/// Mints one fresh ES256 key (`es256-rot-1.pem`) and one fresh Ed25519 key
/// (`ed25519-rot-2.pem`) in `dir` at mode `0600`.
///
/// # Security Invariant
///
/// Generates fresh private key material from operating-system entropy and sets
/// restrictive `0600` permissions on Unix platforms.
///
/// # Errors
///
/// Returns an error string when directory creation, entropy generation, PKCS#8
/// encoding, or file permission updates fail.
pub fn mint_rotation_keys(dir: &Path) -> Result<(), String> {
    use p256::pkcs8::{EncodePrivateKey as _, LineEnding};

    fs::create_dir_all(dir).map_err(|e| format!("create key dir: {e}"))?;

    let mut es256_scalar = [0u8; 32];
    getrandom::fill(&mut es256_scalar).map_err(|e| format!("getrandom: {e}"))?;
    let secret = p256::SecretKey::from_bytes((&es256_scalar).into())
        .map_err(|e| format!("p256 key: {e}"))?;
    let es256_pem = secret
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("encode es256 pkcs8: {e}"))?;
    write_private_file(&dir.join("es256-rot-1.pem"), es256_pem.as_bytes())?;

    // RFC 8410 Ed25519 PKCS#8 v1 PrivateKeyInfo DER: fixed 16-byte prefix + 32-byte seed.
    let mut ed_seed = [0u8; 32];
    getrandom::fill(&mut ed_seed).map_err(|e| format!("getrandom: {e}"))?;
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(&ed_seed);
    let b64 = STANDARD.encode(&der);
    let ed_pem = format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n");
    write_private_file(&dir.join("ed25519-rot-2.pem"), ed_pem.as_bytes())?;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
    }
    Ok(())
}

fn fetch_endpoints(
    base: &str,
    base_url: &Url<'_>,
    trust: &Path,
) -> Result<(Endpoints, Value), String> {
    let resp =
        wire::get(&format!("{base}{OIDC_WELL_KNOWN}"), Some(trust)).map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("discovery returned {}", resp.status()));
    }
    let discovery: Value = serde_json::from_slice(resp.body()).map_err(|e| e.to_string())?;
    let member = |name: &str| -> Result<String, String> {
        let value = discovery
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing string member {name}"))?;
        if name != "issuer" {
            let same = Url::parse(value).is_some_and(|u| u.origin() == base_url.origin());
            if !same {
                return Err(format!("{name} left base origin"));
            }
        }
        Ok(value.to_owned())
    };
    let endpoints = Endpoints {
        issuer: member("issuer")?,
        authorization: member("authorization_endpoint")?,
        token: member("token_endpoint")?,
        revocation: member("revocation_endpoint")?,
        userinfo: member("userinfo_endpoint")?,
        end_session: member("end_session_endpoint")?,
        jwks: member("jwks_uri")?,
    };
    Ok((endpoints, discovery))
}

fn run_oidc(
    report: &mut Report,
    base: &str,
    base_url: &Url<'_>,
    trust: &Path,
) -> Result<(), String> {
    let (endpoints, discovery) = fetch_endpoints(base, base_url, trust)?;
    report.assert_ok(
        "discovery publishes 27 OpenID Connect metadata members",
        discovery.as_object().map_or(0, |m| m.len()) == 27,
        "unexpected member count",
    )?;
    report.assert_ok(
        "discovery publishes userinfo_endpoint, end_session_endpoint, and claims_supported",
        endpoints.userinfo.ends_with("/oauth2/userinfo")
            && endpoints.end_session.ends_with("/oauth2/session/end")
            && discovery["claims_supported"]
                == serde_json::json!([
                    "sub",
                    "name",
                    "preferred_username",
                    "email",
                    "email_verified",
                    "auth_time",
                    "nonce",
                    "acr",
                    "amr"
                ]),
        "missing or unexpected OIDC discovery members",
    )?;

    // Parse discovery and JWKS with independent openidconnect 4.1.0 library.
    let metadata: CoreProviderMetadata = serde_json::from_value(discovery.clone())
        .map_err(|e| format!("openidconnect failed to parse discovery: {e}"))?;
    let jwks_resp = wire::get(&endpoints.jwks, Some(trust)).map_err(|e| e.to_string())?;
    let oidc_jwks: CoreJsonWebKeySet = serde_json::from_slice(jwks_resp.body())
        .map_err(|e| format!("openidconnect failed to parse JWKS: {e}"))?;
    report.assert_ok(
        "openidconnect parses discovery and JWKS",
        metadata.issuer().as_str() == endpoints.issuer && !oidc_jwks.keys().is_empty(),
        "metadata issuer or JWKS mismatch",
    )?;

    // 1. prompt=none without session -> 303 error=login_required.
    let verifier = mint_random_token();
    let challenge = pkce_challenge(&verifier);
    let none_query = form(&[
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid"),
        ("state", "prompt-none-1"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("prompt", "none"),
    ]);
    let none_resp = wire::get(
        &format!("{}?{none_query}", endpoints.authorization),
        Some(trust),
    )
    .map_err(|e| e.to_string())?;
    let none_loc = none_resp.header(&LOCATION).unwrap_or("");
    report.assert_ok(
        "prompt=none without session returns 303 error=login_required",
        none_resp.status() == 303
            && query_param(none_loc, "error").as_deref() == Some("login_required")
            && query_param(none_loc, "state").as_deref() == Some("prompt-none-1"),
        "expected login_required redirect",
    )?;

    // 2. Full OIDC Authorization Code + PKCE flow with scope="openid profile email" + nonce.
    let nonce_str = format!("oidc-nonce-{}", mint_random_token());
    let (session, access_token, refresh_token, id_token_str) = complete_oidc_flow(
        trust,
        &endpoints,
        "openid profile email",
        Some(&nonce_str),
        None,
    )?;
    let id_token = id_token_str.ok_or("token response omitted id_token for openid scope")?;

    // Validate ID token with third-party openidconnect 4.1.0 library (signature, iss, aud, exp, nonce, at_hash).
    let oidc_verifier = CoreIdTokenVerifier::new_public_client(
        OidcClientId::new(CLIENT_ID.to_owned()),
        IssuerUrl::new(endpoints.issuer.clone()).map_err(|e| e.to_string())?,
        oidc_jwks,
    )
    .set_allowed_algs(vec![CoreJwsSigningAlgorithm::EcdsaP256Sha256]);
    let parsed_id_token =
        CoreIdToken::from_str(&id_token).map_err(|e| format!("CoreIdToken::from_str: {e}"))?;
    let claims = parsed_id_token
        .claims(&oidc_verifier, &OidcNonce::new(nonce_str))
        .map_err(|e| format!("openidconnect ID token verification failed: {e}"))?;
    let sig_alg = parsed_id_token
        .signing_alg()
        .map_err(|e| format!("signing_alg: {e}"))?;
    let signing_key = parsed_id_token
        .signing_key(&oidc_verifier)
        .map_err(|e| format!("signing_key: {e}"))?;
    let expected_at_hash = AccessTokenHash::from_token(
        &AccessToken::new(access_token.clone()),
        sig_alg,
        signing_key,
    )
    .map_err(|e| format!("AccessTokenHash::from_token: {e}"))?;
    let orig_auth_time = claims.auth_time();
    report.assert_ok(
        "openidconnect 4.1.0 validates issued ID token signature, iss, aud, sub, nonce, auth_time, and at_hash",
        claims.subject().as_str() == "demo"
            && orig_auth_time.is_some()
            && claims.access_token_hash() == Some(&expected_at_hash),
        "third-party ID token claims check failed",
    )?;

    // 3. prompt=none with live session -> consent_required; prompt=login & max_age=0 -> sign-in form.
    let none_live = get_with_cookie(
        &format!("{}?{none_query}", endpoints.authorization),
        &format!("{SESSION_COOKIE}={session}"),
        trust,
    )?;
    let none_live_loc = none_live.header(&LOCATION).unwrap_or("");
    report.assert_ok(
        "prompt=none with live session returns 303 error=consent_required",
        none_live.status() == 303
            && query_param(none_live_loc, "error").as_deref() == Some("consent_required"),
        "expected consent_required redirect",
    )?;

    let login_query = form(&[
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("prompt", "login"),
    ]);
    let login_resp = get_with_cookie(
        &format!("{}?{login_query}", endpoints.authorization),
        &format!("{SESSION_COOKIE}={session}"),
        trust,
    )?;
    let login_html = core::str::from_utf8(login_resp.body()).unwrap_or("");
    report.assert_ok(
        "prompt=login forces fresh sign-in form even with live session",
        login_resp.status() == 200 && login_html.contains("name=\"password\""),
        "expected sign-in form for prompt=login",
    )?;

    let max_age_query = form(&[
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("max_age", "0"),
    ]);
    let max_age_resp = get_with_cookie(
        &format!("{}?{max_age_query}", endpoints.authorization),
        &format!("{SESSION_COOKIE}={session}"),
        trust,
    )?;
    let max_age_html = core::str::from_utf8(max_age_resp.body()).unwrap_or("");
    report.assert_ok(
        "max_age=0 forces fresh sign-in form even with live session",
        max_age_resp.status() == 200 && max_age_html.contains("name=\"password\""),
        "expected sign-in form for max_age=0",
    )?;

    // 4. GET /oauth2/userinfo with Bearer + exact-origin CORS.
    let ui_get_req = Request::new(Method::GET)
        .with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {access_token}")).map_err(|e| e.to_string())?,
        )
        .with_header(ORIGIN, HeaderValue::from_static(ORIGIN_HEADER));
    let ui_get =
        wire::send(&endpoints.userinfo, Some(trust), &ui_get_req).map_err(|e| e.to_string())?;
    let ui_json: Value = serde_json::from_slice(ui_get.body()).map_err(|e| e.to_string())?;
    report.assert_ok(
        "GET /oauth2/userinfo returns scope-filtered OIDC profile+email claims and exact-origin CORS",
        ui_get.status() == 200
            && ui_get.header(&ACCESS_CONTROL_ALLOW_ORIGIN) == Some(ORIGIN_HEADER)
            && ui_get.header(&VARY) == Some("Origin")
            && ui_get.header(&CACHE_CONTROL) == Some("no-store")
            && ui_json["sub"] == "demo"
            && ui_json["name"] == "Demo User"
            && ui_json["preferred_username"] == "demo"
            && ui_json["email"] == "demo@example.test"
            && ui_json["email_verified"] == true,
        "GET /oauth2/userinfo claims or headers mismatch",
    )?;

    // 5. POST /oauth2/userinfo with form body access_token.
    let ui_post_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(form(&[("access_token", &access_token)]).into_bytes());
    let ui_post =
        wire::send(&endpoints.userinfo, Some(trust), &ui_post_req).map_err(|e| e.to_string())?;
    let ui_post_json: Value = serde_json::from_slice(ui_post.body()).map_err(|e| e.to_string())?;
    report.assert_ok(
        "POST /oauth2/userinfo with form access_token returns identical claims",
        ui_post.status() == 200 && ui_post_json == ui_json,
        "POST /oauth2/userinfo mismatch",
    )?;

    // 6. Refresh token rotation emits refreshed id_token preserving auth_time and omitting nonce.
    let ref_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh_token),
                ("client_id", CLIENT_ID),
            ])
            .into_bytes(),
        );
    let ref_resp =
        wire::send(&endpoints.token, Some(trust), &ref_req).map_err(|e| e.to_string())?;
    let ref_json: Value = serde_json::from_slice(ref_resp.body()).map_err(|e| e.to_string())?;
    let refreshed_id_str = ref_json["id_token"]
        .as_str()
        .ok_or("refresh response omitted id_token")?;
    let refreshed_id =
        CoreIdToken::from_str(refreshed_id_str).map_err(|e| format!("refreshed id_token: {e}"))?;
    let refreshed_claims = refreshed_id
        .claims(&oidc_verifier, |nonce: Option<&OidcNonce>| {
            if nonce.is_none() {
                Ok(())
            } else {
                Err("refreshed id_token unexpectedly carried nonce".to_owned())
            }
        })
        .map_err(|e| format!("openidconnect refreshed id_token verification failed: {e}"))?;
    report.assert_ok(
        "refresh rotation emits refreshed ID token preserving auth_time and omitting nonce",
        ref_resp.status() == 200
            && refreshed_claims.subject().as_str() == "demo"
            && refreshed_claims.auth_time() == orig_auth_time
            && refreshed_claims.nonce().is_none(),
        "refreshed ID token claims mismatch",
    )?;

    // 7. Non-openid token receives 403 insufficient_scope at /oauth2/userinfo.
    let (_s2, api_only_at, _rt2, no_id) =
        complete_oidc_flow(trust, &endpoints, "example:read", None, None)?;
    report.assert_ok(
        "non-openid authorization flow omits id_token",
        no_id.is_none(),
        "unexpected id_token for non-openid scope",
    )?;
    let scope_req = Request::new(Method::GET).with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {api_only_at}")).map_err(|e| e.to_string())?,
    );
    let scope_resp =
        wire::send(&endpoints.userinfo, Some(trust), &scope_req).map_err(|e| e.to_string())?;
    report.assert_ok(
        "non-openid access token receives 403 insufficient_scope at /oauth2/userinfo",
        scope_resp.status() == 403
            && scope_resp
                .header(&WWW_AUTHENTICATE)
                .is_some_and(|w| w.contains("insufficient_scope")),
        "expected 403 insufficient_scope",
    )?;

    // 8. Revoking grant immediately rejects bearer access token at /oauth2/userinfo (401 invalid_token).
    let rev_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(form(&[("client_id", CLIENT_ID), ("token", &access_token)]).into_bytes());
    let rev_resp =
        wire::send(&endpoints.revocation, Some(trust), &rev_req).map_err(|e| e.to_string())?;
    let revoked_ui =
        wire::send(&endpoints.userinfo, Some(trust), &ui_get_req).map_err(|e| e.to_string())?;
    report.assert_ok(
        "revoking grant immediately causes /oauth2/userinfo to answer 401 invalid_token",
        rev_resp.status() == 200
            && revoked_ui.status() == 401
            && revoked_ui
                .header(&WWW_AUTHENTICATE)
                .is_some_and(|w| w.contains("invalid_token")),
        "expected 401 invalid_token after revocation",
    )?;

    // 9. RP-initiated logout: unregistered redirect refuses 400 with no Location.
    let bad_logout = wire::get(
        &format!(
            "{}?{}",
            endpoints.end_session,
            form(&[
                ("client_id", CLIENT_ID),
                ("post_logout_redirect_uri", "https://evil.example/phish")
            ])
        ),
        Some(trust),
    )
    .map_err(|e| e.to_string())?;
    report.assert_ok(
        "RP-initiated logout refuses unregistered post_logout_redirect_uri with 400 and no Location",
        bad_logout.status() == 400 && bad_logout.header(&LOCATION).is_none(),
        "expected 400 without Location",
    )?;

    // 10. Live session without id_token_hint renders confirmation form with double-submit CSRF cookie.
    let confirm_get = get_with_cookie(
        &format!(
            "{}?{}",
            endpoints.end_session,
            form(&[
                ("client_id", CLIENT_ID),
                ("post_logout_redirect_uri", POST_LOGOUT_URI),
                ("state", "logout-confirm")
            ])
        ),
        &format!("{SESSION_COOKIE}={session}"),
        trust,
    )?;
    let csrf_cookie = find_cookie(&confirm_get, LOGOUT_COOKIE);
    let csrf_form = scan::hidden_field(confirm_get.body(), "token");
    report.assert_ok(
        "logout without id_token_hint renders confirmation form with matching __Host-persica-logout cookie",
        confirm_get.status() == 200 && csrf_cookie.is_some() && csrf_cookie.as_deref() == csrf_form,
        "missing or mismatched logout CSRF token",
    )?;
    let csrf = csrf_cookie.unwrap_or_default();

    let confirm_post = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!(
                "{SESSION_COOKIE}={session}; {LOGOUT_COOKIE}={csrf}"
            ))
            .map_err(|e| e.to_string())?,
        )
        .with_body(
            form(&[
                ("token", &csrf),
                ("client_id", CLIENT_ID),
                ("post_logout_redirect_uri", POST_LOGOUT_URI),
                ("state", "logout-confirm"),
                ("decision", "approve"),
            ])
            .into_bytes(),
        );
    let confirm_done = wire::send(&endpoints.end_session, Some(trust), &confirm_post)
        .map_err(|e| e.to_string())?;
    let expected_confirm_loc = format!("{POST_LOGOUT_URI}?state=logout-confirm");
    report.assert_ok(
        "logout confirmation POST redirects 303 with state and clears __Host-persica-session",
        confirm_done.status() == 303
            && confirm_done.header(&LOCATION) == Some(expected_confirm_loc.as_str())
            && confirm_done
                .header_values(&SET_COOKIE)
                .any(|c| c.starts_with("__Host-persica-session=; Max-Age=0")),
        "logout confirmation redirect or cookie clearing failed",
    )?;

    // 11. Fresh session + matching id_token_hint auto-logouts immediately.
    let (session2, _at2, _rt_final, id2_opt) =
        complete_oidc_flow(trust, &endpoints, "openid", Some("hint-nonce"), None)?;
    let id2 = id2_opt.ok_or("missing id_token for auto-logout check")?;
    let auto_resp = get_with_cookie(
        &format!(
            "{}?{}",
            endpoints.end_session,
            form(&[
                ("id_token_hint", &id2),
                ("post_logout_redirect_uri", POST_LOGOUT_URI),
                ("state", "logout-hint")
            ])
        ),
        &format!("{SESSION_COOKIE}={session2}"),
        trust,
    )?;
    let expected_hint_loc = format!("{POST_LOGOUT_URI}?state=logout-hint");
    report.assert_ok(
        "matching id_token_hint auto-logouts with 303 redirect and clears __Host-persica-session",
        auto_resp.status() == 303
            && auto_resp.header(&LOCATION) == Some(expected_hint_loc.as_str())
            && auto_resp
                .header_values(&SET_COOKIE)
                .any(|c| c.starts_with("__Host-persica-session=; Max-Age=0")),
        "auto-logout with id_token_hint failed",
    )?;

    Ok(())
}

/// Drives concurrent TLS 1.3 / HTTP/2 traffic across live SIGHUP key rotations
/// and asserts zero failed requests and tokens observed from both ES256 and
/// Ed25519 keys.
fn run_rotate_load_inner(
    base: &str,
    base_url: &Url<'_>,
    trust: &Path,
    duration: Duration,
) -> Result<(), String> {
    let (endpoints, _) = fetch_endpoints(base, base_url, trust)?;
    let (_session, initial_at, initial_rt, initial_id) =
        complete_oidc_flow(trust, &endpoints, "openid profile", Some("rot-init"), None)?;
    let initial_id = initial_id.ok_or("initial flow omitted id_token")?;

    let stop = Arc::new(AtomicBool::new(false));
    let failures = Arc::new(AtomicUsize::new(0));
    let first_failure = Arc::new(Mutex::new(None::<String>));
    let seen_kids = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let seen_algs = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let requests = Arc::new(AtomicUsize::new(0));

    record_jwt_header(&initial_id, &seen_kids, &seen_algs)?;

    let record_err = |failures: &AtomicUsize, first: &Mutex<Option<String>>, msg: String| {
        failures.fetch_add(1, Ordering::Relaxed);
        let mut guard = first.lock().unwrap();
        if guard.is_none() {
            *guard = Some(msg);
        }
    };

    let mut handles = Vec::new();

    // Worker 1: continuous refresh-token rotation + UserInfo + core witness verification.
    {
        let stop = Arc::clone(&stop);
        let failures = Arc::clone(&failures);
        let first_failure = Arc::clone(&first_failure);
        let seen_kids = Arc::clone(&seen_kids);
        let seen_algs = Arc::clone(&seen_algs);
        let requests = Arc::clone(&requests);
        let token_url = endpoints.token.clone();
        let userinfo_url = endpoints.userinfo.clone();
        let jwks_url = endpoints.jwks.clone();
        let issuer_str = endpoints.issuer.clone();
        let trust = trust.to_path_buf();
        handles.push(thread::spawn(move || {
            let mut rt = initial_rt;
            let mut at = initial_at;
            let core_issuer = carozo::Issuer::parse(&issuer_str).unwrap();
            let core_client = carozo::ClientId::parse(CLIENT_ID).unwrap();

            while !stop.load(Ordering::Relaxed) {
                let ui_req = Request::new(Method::GET).with_header(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {at}")).unwrap(),
                );
                match wire::send(&userinfo_url, Some(&trust), &ui_req) {
                    Ok(resp) if resp.status() == 200 => {
                        requests.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(resp) => record_err(
                        &failures,
                        &first_failure,
                        format!("userinfo returned {}", resp.status()),
                    ),
                    Err(e) => record_err(&failures, &first_failure, format!("userinfo error: {e}")),
                }

                let req = Request::new(Method::POST)
                    .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
                    .with_body(
                        form(&[
                            ("grant_type", "refresh_token"),
                            ("refresh_token", &rt),
                            ("client_id", CLIENT_ID),
                        ])
                        .into_bytes(),
                    );
                match wire::send(&token_url, Some(&trust), &req) {
                    Ok(resp) if resp.status() == 200 => {
                        requests.fetch_add(1, Ordering::Relaxed);
                        match serde_json::from_slice::<Value>(resp.body()) {
                            Ok(json) => {
                                let Some(new_at) = json["access_token"].as_str() else {
                                    record_err(
                                        &failures,
                                        &first_failure,
                                        "missing access_token".into(),
                                    );
                                    break;
                                };
                                let Some(new_rt) = json["refresh_token"].as_str() else {
                                    record_err(
                                        &failures,
                                        &first_failure,
                                        "missing refresh_token".into(),
                                    );
                                    break;
                                };
                                let Some(new_id) = json["id_token"].as_str() else {
                                    record_err(
                                        &failures,
                                        &first_failure,
                                        "missing id_token".into(),
                                    );
                                    break;
                                };
                                if let Err(e) = record_jwt_header(new_id, &seen_kids, &seen_algs) {
                                    record_err(&failures, &first_failure, e);
                                }
                                match fetch_core_jwks(&jwks_url, &trust) {
                                    Ok(key_set) => {
                                        let now_ms = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap()
                                            .as_millis()
                                            as i64;
                                        let core_client_id = carozo::ClientIdentifier::Registered(
                                            core_client.clone(),
                                        );
                                        if let Err(e) = carozo::VerifiedIdToken::verify(
                                            new_id,
                                            &core_issuer,
                                            &core_client_id,
                                            &key_set,
                                            carozo::Timestamp::from_millis(now_ms),
                                            None,
                                            Some(new_at),
                                        ) {
                                            record_err(
                                                &failures,
                                                &first_failure,
                                                format!("VerifiedIdToken::verify failed: {e:?}"),
                                            );
                                        }
                                    }
                                    Err(e) => record_err(&failures, &first_failure, e),
                                }
                                at = new_at.to_owned();
                                rt = new_rt.to_owned();
                            }
                            Err(e) => {
                                record_err(&failures, &first_failure, format!("json parse: {e}"));
                                break;
                            }
                        }
                    }
                    Ok(resp) => {
                        record_err(
                            &failures,
                            &first_failure,
                            format!("refresh returned {}", resp.status()),
                        );
                        break;
                    }
                    Err(e) => {
                        record_err(&failures, &first_failure, format!("refresh error: {e}"));
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(25));
            }
        }));
    }

    // Workers 2..=4: continuous concurrent discovery + JWKS reads during SIGHUP reloads.
    for _ in 0..3 {
        let stop = Arc::clone(&stop);
        let failures = Arc::clone(&failures);
        let first_failure = Arc::clone(&first_failure);
        let requests = Arc::clone(&requests);
        let disc_url = format!("{base}{OIDC_WELL_KNOWN}");
        let jwks_url = endpoints.jwks.clone();
        let trust = trust.to_path_buf();
        handles.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for url in [&disc_url, &jwks_url] {
                    match wire::get(url, Some(&trust)) {
                        Ok(resp) if resp.status() == 200 => {
                            requests.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(resp) => record_err(
                            &failures,
                            &first_failure,
                            format!("{url} returned {}", resp.status()),
                        ),
                        Err(e) => {
                            record_err(&failures, &first_failure, format!("{url} error: {e}"))
                        }
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
        }));
    }

    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().map_err(|_| "worker thread panicked".to_owned())?;
    }

    let total_failures = failures.load(Ordering::Relaxed);
    let total_requests = requests.load(Ordering::Relaxed);
    let kids = seen_kids.lock().unwrap().clone();
    let algs = seen_algs.lock().unwrap().clone();

    if total_failures > 0 {
        let detail = first_failure
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "unknown error".to_owned());
        return Err(format!(
            "{total_failures} failed requests out of {total_requests} during SIGHUP key rotation: {detail}"
        ));
    }
    if !kids.contains("es256-rot-1") || !kids.contains("ed25519-rot-2") {
        return Err(format!(
            "expected tokens signed by both es256-rot-1 and ed25519-rot-2, observed kids={kids:?}, algs={algs:?}"
        ));
    }
    if !algs.contains("ES256") || !algs.contains("Ed25519") {
        return Err(format!(
            "expected both ES256 and Ed25519 signatures, observed algs={algs:?}"
        ));
    }

    println!(
        "ok: SIGHUP key rotation under load completed {total_requests} HTTP/2 requests with 0 failures across kids={kids:?} algs={algs:?}"
    );
    Ok(())
}

fn fetch_core_jwks(jwks_url: &str, trust: &Path) -> Result<carozo::PublicKeySet, String> {
    let resp = wire::get(jwks_url, Some(trust)).map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("jwks returned {}", resp.status()));
    }
    let doc: Value = serde_json::from_slice(resp.body()).map_err(|e| e.to_string())?;
    let arr = doc["keys"]
        .as_array()
        .ok_or_else(|| "jwks missing keys array".to_owned())?;
    let mut keys = Vec::with_capacity(arr.len());
    for entry in arr {
        let kid = carozo::KeyId::parse(entry["kid"].as_str().ok_or("missing kid")?)
            .map_err(|e| e.to_string())?;
        match entry["kty"].as_str() {
            Some("EC") => {
                let x = decode_32(entry["x"].as_str().ok_or("missing x")?)?;
                let y = decode_32(entry["y"].as_str().ok_or("missing y")?)?;
                keys.push(carozo::PublicKey::es256(kid, x, y).map_err(|e| e.to_string())?);
            }
            Some("OKP") => {
                let x = decode_32(entry["x"].as_str().ok_or("missing x")?)?;
                keys.push(carozo::PublicKey::ed25519(kid, x).map_err(|e| e.to_string())?);
            }
            other => return Err(format!("unexpected kty {other:?}")),
        }
    }
    carozo::PublicKeySet::new(keys).map_err(|e| e.to_string())
}

fn decode_32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|e| format!("base64url decode: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "coordinate did not decode to 32 bytes".to_owned())
}

fn record_jwt_header(
    compact: &str,
    kids: &Mutex<BTreeSet<String>>,
    algs: &Mutex<BTreeSet<String>>,
) -> Result<(), String> {
    let header_b64 = compact
        .split('.')
        .next()
        .ok_or_else(|| "malformed JWT".to_owned())?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| format!("header b64: {e}"))?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("header json: {e}"))?;
    if let Some(kid) = header["kid"].as_str() {
        kids.lock().unwrap().insert(kid.to_owned());
    }
    if let Some(alg) = header["alg"].as_str() {
        algs.lock().unwrap().insert(alg.to_owned());
    }
    Ok(())
}

fn complete_oidc_flow(
    trust: &Path,
    endpoints: &Endpoints,
    scope: &str,
    nonce: Option<&str>,
    max_age: Option<&str>,
) -> Result<(String, String, String, Option<String>), String> {
    let verifier = mint_random_token();
    let challenge = pkce_challenge(&verifier);
    let state = mint_random_token();

    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", scope),
        ("state", state.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    if let Some(n) = nonce {
        pairs.push(("nonce", n));
    }
    if let Some(m) = max_age {
        pairs.push(("max_age", m));
    }
    let query = form(&pairs);

    // Exercise a form start through consent and the independent ID token check.
    let start = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(query.into_bytes());
    let initial =
        wire::send(&endpoints.authorization, Some(trust), &start).map_err(|e| e.to_string())?;
    if initial.status() != 200 {
        return Err(format!("POST authorize returned {}", initial.status()));
    }
    let handle = scan::hidden_field(initial.body(), "handle").ok_or("missing sign-in handle")?;
    let correlator = find_cookie(&initial, CORRELATOR_COOKIE).ok_or("missing correlator cookie")?;

    let signin_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={correlator}"))
                .map_err(|e| e.to_string())?,
        )
        .with_body(
            form(&[
                ("handle", handle),
                ("username", PRINCIPAL_NAME),
                ("password", PRINCIPAL_PASSWORD),
            ])
            .into_bytes(),
        );
    let signin_resp = wire::send(&endpoints.authorization, Some(trust), &signin_req)
        .map_err(|e| e.to_string())?;
    if signin_resp.status() != 200 {
        return Err(format!("POST sign-in returned {}", signin_resp.status()));
    }
    let session = find_cookie(&signin_resp, SESSION_COOKIE).ok_or("missing session cookie")?;
    let next_correlator =
        find_cookie(&signin_resp, CORRELATOR_COOKIE).ok_or("missing rotated correlator")?;
    let consent_handle =
        scan::hidden_field(signin_resp.body(), "handle").ok_or("missing consent handle")?;

    let consent_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!(
                "{CORRELATOR_COOKIE}={next_correlator}; {SESSION_COOKIE}={session}"
            ))
            .map_err(|e| e.to_string())?,
        )
        .with_body(form(&[("handle", consent_handle), ("decision", "approve")]).into_bytes());
    let consent_resp = wire::send(&endpoints.authorization, Some(trust), &consent_req)
        .map_err(|e| e.to_string())?;
    if consent_resp.status() != 303 {
        return Err(format!("POST consent returned {}", consent_resp.status()));
    }
    let loc = consent_resp
        .header(&LOCATION)
        .ok_or("missing consent Location")?;
    let code = query_param(loc, "code").ok_or("missing code in redirect")?;

    let tok_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(
            form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("client_id", CLIENT_ID),
                ("code_verifier", &verifier),
            ])
            .into_bytes(),
        );
    let tok_resp =
        wire::send(&endpoints.token, Some(trust), &tok_req).map_err(|e| e.to_string())?;
    if tok_resp.status() != 200 {
        return Err(format!("POST token returned {}", tok_resp.status()));
    }
    let json: Value = serde_json::from_slice(tok_resp.body()).map_err(|e| e.to_string())?;
    let at = json["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_owned();
    let rt = json["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token")?
        .to_owned();
    let id = json
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok((session, at, rt, id))
}

fn get_with_cookie(url: &str, cookie: &str, trust: &Path) -> Result<Response, String> {
    let req = Request::new(Method::GET).with_header(
        COOKIE,
        HeaderValue::from_str(cookie).map_err(|e| e.to_string())?,
    );
    wire::send(url, Some(trust), &req).map_err(|e| e.to_string())
}

fn find_cookie(response: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    response.header_values(&SET_COOKIE).find_map(|header| {
        let rest = header.strip_prefix(&prefix)?;
        let value = rest.split(';').next()?;
        (!value.is_empty()).then(|| value.to_owned())
    })
}

fn query_param(url: &str, name: &str) -> Option<String> {
    parameter(url, name)
}

fn mint_random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS entropy available");
    URL_SAFE_NO_PAD.encode(bytes)
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(carozo_crypto::sha256(verifier.as_bytes()))
}
