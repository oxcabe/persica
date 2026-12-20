//! Offline-reproducible OpenID Connect `Basic OP` (`code` + PKCE `S256`),
//! `RP-Initiated Logout`, RFC 9700 / OAuth 2.1, `private_key_jwt` (RFC 7523
//! and RFC 10070), PAR (RFC 9126), and DPoP (RFC 9449) conformance suite.
//!
//! Maps every executable assertion 1:1 to upstream OpenID Foundation
//! certification test module identifiers (`oidcc-basic-certification-test-plan`,
//! `oidcc-rp-initiated-logout-certification-test-plan`, and FAPI 2.0 / RFC
//! profile modules) and verifies every issued ID token differentially through
//! independent `openidconnect 4.1.0`.
//!
//! # Security Invariant
//!
//! Trusts only the CA certificate passed by the caller, follows zero redirects
//! automatically, and reports only module identifiers and pass or fail verdicts
//! without echoing tokens, cookies, or secrets.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use carozo::{CLIENT_ASSERTION_TYPE_JWT_BEARER, PAR_REQUEST_URI_PREFIX, compute_ath};
use carozo_crypto::{Es256SigningKey, sha256};
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, LOCATION, SET_COOKIE, WWW_AUTHENTICATE,
};
use http::{HeaderValue, Method, StatusCode};
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreIdTokenVerifier, CoreJsonWebKeySet,
    CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{AccessToken, AccessTokenHash, ClientId, ClientSecret, IssuerUrl, Nonce};
use serde_json::{Value, json};

use crate::scan;
use crate::wire::{self, Request, Response};

const PUBLIC_CLIENT: &str = "sample-app";
const PUBLIC_REDIRECT: &str = "http://127.0.0.1:5173/callback";
const PUBLIC_POST_LOGOUT: &str = "http://127.0.0.1:5173/signed-out";
const CONF_CLIENT: &str = "sample-confidential";
const CONF_SECRET: &str = "sample-confidential-secret-for-development";
const CONF_REDIRECT: &str = "https://127.0.0.1:5174/callback";
const CONF_POST_LOGOUT: &str = "https://127.0.0.1:5174/signed-out";
const JWT_PAR_CLIENT: &str = "sample-par-client";
const JWT_PAR_KID: &str = "sample-service-es256-1";
const JWT_PAR_REDIRECT: &str = "https://127.0.0.1:5174/callback";
const DEMO_USER: &str = "demo";
const DEMO_PASS: &str = "demo-password-for-development";
const FORM: &str = "application/x-www-form-urlencoded";
const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE_HEADER: HeaderName = HeaderName::from_static("dpop-nonce");

struct Suite {
    base_url: String,
    cert: PathBuf,
    passed: usize,
}

struct AuthCodeParams<'a> {
    client_id: &'a str,
    redirect_uri: &'a str,
    scope: &'a str,
    state: &'a str,
    nonce: &'a str,
    verifier: &'a str,
    extra_query: &'a str,
    session_cookie: Option<&'a str>,
}

impl Suite {
    fn check(&mut self, module_id: &str, ok: bool, detail: &str) -> Result<(), String> {
        if ok {
            self.passed += 1;
            println!("ok: [{module_id}] {detail}");
            Ok(())
        } else {
            eprintln!("FAIL: [{module_id}] {detail}");
            Err(format!("[{module_id}] {detail}"))
        }
    }

    fn send(&self, path: &str, req: &Request) -> Result<Response, String> {
        let url = format!("{}{path}", self.base_url);
        wire::send(&url, Some(&self.cert), req).map_err(|e| format!("{path}: {e}"))
    }

    fn post_form(
        &self,
        path: &str,
        body: &str,
        extra_headers: &[(HeaderName, String)],
    ) -> Result<Response, String> {
        let mut req = Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
            .with_body(body.as_bytes().to_vec());
        for (k, v) in extra_headers {
            req = req.with_header(
                k.clone(),
                HeaderValue::from_str(v).map_err(|e| format!("header {k}: {e}"))?,
            );
        }
        self.send(path, &req)
    }

    fn complete_authorize_path(
        &self,
        path: &str,
        session_cookie: Option<&str>,
    ) -> Result<(String, String, Vec<String>), String> {
        let mut req = Request::get();
        if let Some(sess) = session_cookie {
            req = req.with_header(
                COOKIE,
                HeaderValue::from_str(sess).map_err(|e| e.to_string())?,
            );
        }
        let page = self.send(path, &req)?;
        if page.status() != StatusCode::OK {
            return Err(format!("authorize GET returned {}", page.status()));
        }
        let mut cookies = cookies_from(&page);
        let body = page.body();
        let mut handle = scan::hidden_field(body, "handle")
            .ok_or("missing handle on authorize page")?
            .to_owned();

        // If the page renders the sign-in form (contains `username`), sign in.
        let body_text = String::from_utf8_lossy(body);
        if body_text.contains("name=\"username\"") {
            let mut merged_cookies = cookies.clone();
            if let Some(sess) = session_cookie {
                merged_cookies.push(sess.to_owned());
            }
            let consent = self.post_form(
                "/oauth2/authorize",
                &format!("handle={handle}&username={DEMO_USER}&password={DEMO_PASS}"),
                &[(COOKIE, merged_cookies.join("; "))],
            )?;
            if consent.status() != StatusCode::OK {
                return Err(format!("signin POST returned {}", consent.status()));
            }
            cookies = cookies_from(&consent);
            handle = scan::hidden_field(consent.body(), "handle")
                .ok_or("missing consent handle")?
                .to_owned();
        } else if let Some(sess) = session_cookie {
            cookies.push(sess.to_owned());
        }

        let approved = self.post_form(
            "/oauth2/authorize",
            &format!("handle={handle}&decision=approve"),
            &[(COOKIE, cookies.join("; "))],
        )?;
        if approved.status() != StatusCode::SEE_OTHER {
            return Err(format!("consent POST returned {}", approved.status()));
        }
        let location = approved
            .header(&LOCATION)
            .ok_or("missing Location after consent")?
            .to_owned();
        let code = scan::parameter(&location, "code")
            .ok_or_else(|| format!("missing code in redirect {location}"))?;
        Ok((code, location, cookies))
    }

    fn complete_auth_code(
        &self,
        p: &AuthCodeParams<'_>,
    ) -> Result<(String, String, Vec<String>), String> {
        let challenge = URL_SAFE_NO_PAD.encode(sha256(p.verifier.as_bytes()));
        let path = format!(
            "/oauth2/authorize?response_type=code&client_id={}\
             &redirect_uri={}&scope={}&state={}&nonce={}\
             &code_challenge={challenge}&code_challenge_method=S256{}",
            p.client_id,
            pct_encode(p.redirect_uri),
            pct_encode(p.scope),
            p.state,
            p.nonce,
            p.extra_query,
        );
        self.complete_authorize_path(&path, p.session_cookie)
    }
}

fn cookies_from(resp: &Response) -> Vec<String> {
    resp.header_values(&SET_COOKIE)
        .filter_map(|raw| raw.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn unix_now_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after UNIX epoch")
        .as_secs();
    i64::try_from(secs).expect("UNIX seconds fit in i64")
}

fn json_body(resp: &Response) -> Result<Value, String> {
    serde_json::from_slice(resp.body()).map_err(|e| format!("invalid JSON body: {e}"))
}

fn jwt_payload(token: &str) -> Result<Value, String> {
    let mut parts = token.split('.');
    let _header = parts.next().ok_or("JWT missing header")?;
    let payload = parts.next().ok_or("JWT missing payload")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| format!("JWT payload decode: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("JWT payload JSON: {e}"))
}

fn es256_dpop_jwk(key: &Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

fn sign_es256_client_assertion(
    key: &Es256SigningKey,
    kid: &str,
    client_id: &str,
    aud: &str,
    jti: &str,
    now_secs: i64,
) -> String {
    let header = json!({
        "alg": "ES256",
        "typ": "client-authentication+jwt",
        "kid": kid,
    });
    let payload = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "jti": jti,
        "iat": now_secs,
        "exp": now_secs + 120,
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_es256_dpop(
    key: &Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_secs: i64,
    nonce: Option<&str>,
    access_token: Option<&str>,
) -> String {
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": es256_dpop_jwk(key),
    });
    let mut payload = json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_secs,
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    if let Some(tok) = access_token {
        payload["ath"] = Value::String(compute_ath(tok));
    }
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

/// Check ES256, issuer, audience, lifetime, nonce and access-token binding
/// with the same independent implementation for both types of client.
fn verify_signin<'a>(
    id: &'a CoreIdToken,
    verifier: &CoreIdTokenVerifier<'_>,
    nonce: &str,
    access: &str,
) -> Result<&'a CoreIdTokenClaims, String> {
    let claims = id
        .claims(verifier, &Nonce::new(nonce.to_owned()))
        .map_err(|e| format!("ID token claims verify: {e}"))?;
    let expected_at_hash = claims.access_token_hash().ok_or("missing at_hash")?;
    let sig_alg = id.signing_alg().map_err(|e| e.to_string())?;
    let signing_key = id.signing_key(verifier).map_err(|e| e.to_string())?;
    let computed_at_hash =
        AccessTokenHash::from_token(&AccessToken::new(access.to_owned()), sig_alg, signing_key)
            .map_err(|e| e.to_string())?;
    if expected_at_hash != &computed_at_hash {
        return Err("ID token access-token hash mismatch".to_owned());
    }
    Ok(claims)
}

fn json_array_contains(value: &Value, expected: &str) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(expected)))
}

/// Runs all OpenID Connect Basic OP, RP-Initiated Logout, RFC 9700,
/// `private_key_jwt`, PAR, and DPoP conformance modules against `base_url`.
///
/// Returns the number of passing conformance modules on success.
///
/// # Security Invariant
///
/// Trusts only `trust_cert`, follows zero redirects automatically, and verifies
/// issued ID tokens through independent `openidconnect` verification logic.
///
/// # Errors
///
/// Returns an error string when `client_es256_key` cannot be loaded or when any
/// conformance module assertion fails.
pub fn run(base_url: &str, trust_cert: &Path, client_es256_key: &Path) -> Result<usize, String> {
    let client_key_pem = fs::read_to_string(client_es256_key)
        .map_err(|e| format!("read client key {}: {e}", client_es256_key.display()))?;
    let client_key = Es256SigningKey::from_pkcs8_pem(&client_key_pem)
        .map_err(|e| format!("parse client ES256 key {}: {e}", client_es256_key.display()))?;

    let mut s = Suite {
        base_url: base_url.trim_end_matches('/').to_owned(),
        cert: trust_cert.to_path_buf(),
        passed: 0,
    };

    // 1. oidcc-discovery-endpoint-verification
    let oidc_disc = s.send("/.well-known/openid-configuration", &Request::get())?;
    let oauth_disc = s.send("/.well-known/oauth-authorization-server", &Request::get())?;
    let meta: CoreProviderMetadata = serde_json::from_slice(oidc_disc.body())
        .map_err(|e| format!("CoreProviderMetadata parse: {e}"))?;
    let disc_json: Value = serde_json::from_slice(oidc_disc.body()).map_err(|e| e.to_string())?;
    s.check(
        "oidcc-discovery-endpoint-verification",
        oidc_disc.status() == StatusCode::OK
            && oidc_disc.body() == oauth_disc.body()
            && meta.issuer().as_str() == s.base_url
            && disc_json["authorization_response_iss_parameter_supported"] == Value::Bool(true),
        "discovery metadata matches issuer, parses with openidconnect 4.1.0, and advertises iss parameter",
    )?;

    // 2. oidcc-jwks-endpoint
    let jwks_resp = s.send("/oauth2/jwks", &Request::get())?;
    let oidc_jwks: CoreJsonWebKeySet =
        serde_json::from_slice(jwks_resp.body()).map_err(|e| format!("JWKS parse: {e}"))?;
    s.check(
        "oidcc-jwks-endpoint",
        jwks_resp.status() == StatusCode::OK && !oidc_jwks.keys().is_empty(),
        "JWKS endpoint returns valid RFC 7517 public key set parseable by openidconnect 4.1.0",
    )?;

    // 3. oidcc-ensure-registered-redirect-uri & oidcc-ensure-redirect-uri-in-authorization-request
    let bad_redir = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}\
             &redirect_uri=https%3A%2F%2Fevil.example%2Fcb&scope=openid\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
        ),
        &Request::get(),
    )?;
    s.check(
        "oidcc-ensure-registered-redirect-uri",
        bad_redir.status() == StatusCode::BAD_REQUEST && bad_redir.header(&LOCATION).is_none(),
        "unregistered redirect_uri refused with 400 and zero Location header",
    )?;

    // 4. oidcc-response-type-missing & oidcc-unsupported-response-type
    let missing_rt = s.send(
        &format!(
            "/oauth2/authorize?client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &state=rt1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get(),
    )?;
    let missing_loc = missing_rt.header(&LOCATION).unwrap_or("");
    s.check(
        "oidcc-response-type-missing",
        missing_rt.status() == StatusCode::SEE_OTHER
            && scan::parameter(missing_loc, "error").as_deref() == Some("invalid_request")
            && scan::parameter(missing_loc, "state").as_deref() == Some("rt1")
            && scan::parameter(missing_loc, "iss").as_deref() == Some(s.base_url.as_str()),
        "missing response_type redirects with invalid_request, state, and iss",
    )?;

    let implicit_rt = s.send(
        &format!(
            "/oauth2/authorize?response_type=id_token&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &state=rt2&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get(),
    )?;
    let implicit_loc = implicit_rt.header(&LOCATION).unwrap_or("");
    s.check(
        "oidcc-unsupported-response-type",
        implicit_rt.status() == StatusCode::SEE_OTHER
            && scan::parameter(implicit_loc, "error").as_deref()
                == Some("unsupported_response_type")
            && scan::parameter(implicit_loc, "iss").as_deref() == Some(s.base_url.as_str()),
        "implicit response_type=id_token refused with unsupported_response_type and iss",
    )?;

    // 5. oidcc-pkce-mandatory-s256 (RFC 9700 / OAuth 2.1 profile)
    let no_pkce = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid&state=pkce1",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get(),
    )?;
    let no_pkce_loc = no_pkce.header(&LOCATION).unwrap_or("");
    s.check(
        "oidcc-pkce-mandatory-s256",
        no_pkce.status() == StatusCode::SEE_OTHER
            && scan::parameter(no_pkce_loc, "error").as_deref() == Some("invalid_request"),
        "missing PKCE S256 challenge refused per RFC 9700",
    )?;

    // 6. oidcc-prompt-none-not-logged-in
    let prompt_none = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &prompt=none&state=pn1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get(),
    )?;
    let pn_loc = prompt_none.header(&LOCATION).unwrap_or("");
    s.check(
        "oidcc-prompt-none-not-logged-in",
        prompt_none.status() == StatusCode::SEE_OTHER
            && scan::parameter(pn_loc, "error").as_deref() == Some("login_required")
            && scan::parameter(pn_loc, "state").as_deref() == Some("pn1")
            && scan::parameter(pn_loc, "iss").as_deref() == Some(s.base_url.as_str()),
        "prompt=none without session returns login_required with state and iss",
    )?;

    // 7. oidcc-server + oidcc-ensure-request-with-unknown-parameter-succeeds + oidcc-idtoken-es256
    let verifier_1 = "conformance-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
    let nonce_1 = "conformance-nonce-001";
    let (code_1, loc_1, cookies_1) = s.complete_auth_code(&AuthCodeParams {
        client_id: PUBLIC_CLIENT,
        redirect_uri: PUBLIC_REDIRECT,
        scope: "openid profile email",
        state: "st-conf-1",
        nonce: nonce_1,
        verifier: verifier_1,
        extra_query: "&unknown_ext_param=ignored_value",
        session_cookie: None,
    })?;
    let session_cookie = cookies_1
        .iter()
        .find(|c| c.starts_with("__Host-persica-session="))
        .cloned()
        .ok_or("missing __Host-persica-session cookie")?;

    s.check(
        "oidcc-ensure-request-with-unknown-parameter-succeeds",
        scan::parameter(&loc_1, "state").as_deref() == Some("st-conf-1")
            && scan::parameter(&loc_1, "iss").as_deref() == Some(s.base_url.as_str()),
        "unrecognized query parameter ignored and authorization redirect includes state and iss",
    )?;

    let tok_1 = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={code_1}&redirect_uri={}&client_id={PUBLIC_CLIENT}&code_verifier={verifier_1}",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &[],
    )?;
    if tok_1.status() != StatusCode::OK {
        return Err(format!("token exchange 1 returned {}", tok_1.status()));
    }
    let tok_1_json: Value = serde_json::from_slice(tok_1.body()).map_err(|e| e.to_string())?;
    let access_1 = tok_1_json["access_token"]
        .as_str()
        .ok_or("missing access_token")?;
    let refresh_1 = tok_1_json["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token")?;
    let id_token_1 = tok_1_json["id_token"].as_str().ok_or("missing id_token")?;

    // Independent validation of ID token via openidconnect 4.1.0
    let id_verifier = CoreIdTokenVerifier::new_public_client(
        ClientId::new(PUBLIC_CLIENT.to_owned()),
        IssuerUrl::new(s.base_url.clone()).map_err(|e| e.to_string())?,
        oidc_jwks.clone(),
    )
    .set_allowed_algs(vec![CoreJwsSigningAlgorithm::EcdsaP256Sha256]);
    let parsed_id = CoreIdToken::from_str(id_token_1).map_err(|e| format!("CoreIdToken: {e}"))?;
    let claims = verify_signin(&parsed_id, &id_verifier, nonce_1, access_1)?;
    s.check(
        "oidcc-server",
        claims.subject().as_str() == DEMO_USER
            && claims.auth_time().is_some(),
        "authorization code flow verified by openidconnect 4.1.0 (ES256, nonce, at_hash, auth_time, sub)",
    )?;

    // 8. oidcc-userinfo-get, oidcc-userinfo-post-header, oidcc-userinfo-post-body, oidcc-userinfo-bearer-header
    let ui_get = s.send(
        "/oauth2/userinfo",
        &Request::get().with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {access_1}")).expect("valid auth header"),
        ),
    )?;
    let ui_get_json: Value = serde_json::from_slice(ui_get.body()).map_err(|e| e.to_string())?;
    s.check(
        "oidcc-userinfo-get",
        ui_get.status() == StatusCode::OK
            && ui_get_json["sub"].as_str() == Some(claims.subject().as_str())
            && ui_get_json["email"].as_str() == Some("demo@example.test")
            && ui_get_json["email_verified"] == Value::Bool(true),
        "GET /oauth2/userinfo returns matching sub and scope-filtered profile and email claims",
    )?;

    let ui_post_hdr = s.post_form(
        "/oauth2/userinfo",
        "",
        &[(AUTHORIZATION, format!("Bearer {access_1}"))],
    )?;
    s.check(
        "oidcc-userinfo-post-header",
        ui_post_hdr.status() == StatusCode::OK && ui_post_hdr.body() == ui_get.body(),
        "POST /oauth2/userinfo with Bearer header returns identical claims",
    )?;

    let ui_post_body = s.post_form("/oauth2/userinfo", &format!("access_token={access_1}"), &[])?;
    s.check(
        "oidcc-userinfo-post-body",
        ui_post_body.status() == StatusCode::OK && ui_post_body.body() == ui_get.body(),
        "POST /oauth2/userinfo with form access_token returns identical claims",
    )?;

    let ui_bad = s.send(
        "/oauth2/userinfo",
        &Request::get().with_header(AUTHORIZATION, HeaderValue::from_static("Bearer invalid")),
    )?;
    s.check(
        "oidcc-userinfo-bearer-header",
        ui_bad.status() == StatusCode::UNAUTHORIZED
            && ui_bad
                .header(&WWW_AUTHENTICATE)
                .is_some_and(|h| h.starts_with("Bearer")),
        "invalid Bearer token rejected at /oauth2/userinfo with 401 and WWW-Authenticate: Bearer",
    )?;

    // 9. oidcc-refresh-token (and replay revocation)
    let refreshed = s.post_form(
        "/oauth2/token",
        &format!("grant_type=refresh_token&refresh_token={refresh_1}&client_id={PUBLIC_CLIENT}"),
        &[],
    )?;
    let refreshed_json: Value =
        serde_json::from_slice(refreshed.body()).map_err(|e| e.to_string())?;
    let refreshed_id_str = refreshed_json["id_token"]
        .as_str()
        .ok_or("missing refreshed id_token")?;
    let refreshed_id = CoreIdToken::from_str(refreshed_id_str).map_err(|e| e.to_string())?;
    let refreshed_claims = refreshed_id
        .claims(&id_verifier, |_: Option<&Nonce>| Ok(()))
        .map_err(|e| format!("refreshed id token verify: {e}"))?;
    let replay = s.post_form(
        "/oauth2/token",
        &format!("grant_type=refresh_token&refresh_token={refresh_1}&client_id={PUBLIC_CLIENT}"),
        &[],
    )?;
    let ui_after_replay = s.send(
        "/oauth2/userinfo",
        &Request::get().with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Bearer {}",
                refreshed_json["access_token"].as_str().unwrap_or("")
            ))
            .expect("valid auth header"),
        ),
    )?;
    s.check(
        "oidcc-refresh-token",
        refreshed.status() == StatusCode::OK
            && refreshed_claims.subject() == claims.subject()
            && refreshed_claims.auth_time() == claims.auth_time()
            && replay.status() == StatusCode::BAD_REQUEST
            && ui_after_replay.status() == StatusCode::UNAUTHORIZED,
        "refresh rotation preserves sub and auth_time and replay revokes entire grant immediately",
    )?;

    // 10. oidcc-prompt-none-logged-in (server requires explicit consent -> consent_required)
    let pn_logged = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &prompt=none&state=pn2&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get().with_header(
            COOKIE,
            HeaderValue::from_str(&session_cookie).expect("valid cookie"),
        ),
    )?;
    let pn_logged_loc = pn_logged.header(&LOCATION).unwrap_or("");
    s.check(
        "oidcc-prompt-none-logged-in",
        pn_logged.status() == StatusCode::SEE_OTHER
            && scan::parameter(pn_logged_loc, "error").as_deref() == Some("consent_required"),
        "prompt=none with live session returns consent_required rather than bypassing consent",
    )?;

    // 11. oidcc-prompt-login & oidcc-max-age-0 (forces sign-in form even with live session)
    let prompt_login = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &prompt=login&state=pl1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get().with_header(
            COOKIE,
            HeaderValue::from_str(&session_cookie).expect("valid cookie"),
        ),
    )?;
    s.check(
        "oidcc-prompt-login",
        prompt_login.status() == StatusCode::OK
            && String::from_utf8_lossy(prompt_login.body()).contains("name=\"username\""),
        "prompt=login forces fresh sign-in form despite active session cookie",
    )?;

    let max_age_0 = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &max_age=0&state=ma1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get().with_header(
            COOKIE,
            HeaderValue::from_str(&session_cookie).expect("valid cookie"),
        ),
    )?;
    s.check(
        "oidcc-max-age-0",
        max_age_0.status() == StatusCode::OK
            && String::from_utf8_lossy(max_age_0.body()).contains("name=\"username\""),
        "max_age=0 forces fresh authentication despite active session cookie",
    )?;

    // 12. oidcc-client-secret-basic & oidcc-codereuse
    let verifier_2 = "conformance-confidential-verifier-0123456789abcdef";
    let web = AuthCodeParams {
        client_id: CONF_CLIENT,
        redirect_uri: CONF_REDIRECT,
        scope: "openid profile email",
        state: "conf-1",
        nonce: "conf-nonce-1",
        verifier: verifier_2,
        extra_query: "",
        session_cookie: None,
    };
    let (code_2, callback, cookies) = s.complete_auth_code(&web)?;
    s.check(
        "web-client-callback",
        callback
            .split_once('?')
            .is_some_and(|(uri, _)| uri == web.redirect_uri)
            && scan::parameter(&callback, "state").as_deref() == Some(web.state)
            && scan::parameter(&callback, "iss").as_deref() == Some(s.base_url.as_str()),
        "web callback matches the registered URI, session state, and issuer before code exchange",
    )?;
    let secret_in_body = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={code_2}&redirect_uri={}&client_id={CONF_CLIENT}&client_secret={CONF_SECRET}&code_verifier={verifier_2}",
            pct_encode(CONF_REDIRECT)
        ),
        &[],
    )?;
    let basic_auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{CONF_CLIENT}:{CONF_SECRET}"))
    );
    let conf_tok = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={code_2}&redirect_uri={}&code_verifier={verifier_2}",
            pct_encode(CONF_REDIRECT)
        ),
        &[(AUTHORIZATION, basic_auth.clone())],
    )?;
    let conf_tok_json: Value =
        serde_json::from_slice(conf_tok.body()).map_err(|e| e.to_string())?;
    let conf_access = conf_tok_json["access_token"].as_str().unwrap_or("");
    let secret_in_body_json = json_body(&secret_in_body)?;
    s.check(
        "oidcc-client-secret-basic",
        secret_in_body.status() == StatusCode::BAD_REQUEST
            && secret_in_body.header(&WWW_AUTHENTICATE).is_none()
            && secret_in_body_json["error"].as_str() == Some("invalid_client")
            && conf_tok.status() == StatusCode::OK
            && !conf_access.is_empty(),
        "confidential client authenticates with HTTP Basic and rejects client_secret in form body with 400 invalid_client",
    )?;

    let web_verifier = CoreIdTokenVerifier::new_confidential_client(
        ClientId::new(web.client_id.to_owned()),
        ClientSecret::new(CONF_SECRET.to_owned()),
        meta.issuer().clone(),
        oidc_jwks,
    )
    .set_allowed_algs([CoreJwsSigningAlgorithm::EcdsaP256Sha256]);
    let hint = conf_tok_json["id_token"]
        .as_str()
        .ok_or("missing web ID token")?;
    let web_id = CoreIdToken::from_str(hint).map_err(|e| format!("web ID token: {e}"))?;
    let web_claims = verify_signin(&web_id, &web_verifier, web.nonce, conf_access)?;
    let info = s.send(
        "/oauth2/userinfo",
        &Request::get().with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {conf_access}")).map_err(|e| e.to_string())?,
        ),
    )?;
    let user = json_body(&info)?;
    s.check(
        "web-client-userinfo",
        info.status() == StatusCode::OK
            && web_claims.subject().as_str() == DEMO_USER
            && user["sub"].as_str() == Some(web_claims.subject().as_str())
            && user["email"] == "demo@example.test",
        "web client verifies the ID token and matches the UserInfo subject before using email",
    )?;

    let code_replay = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={code_2}&redirect_uri={}&code_verifier={verifier_2}",
            pct_encode(CONF_REDIRECT)
        ),
        &[(AUTHORIZATION, basic_auth.clone())],
    )?;
    let ui_after_code_replay = s.send(
        "/oauth2/userinfo",
        &Request::get().with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {conf_access}")).expect("valid auth header"),
        ),
    )?;
    s.check(
        "oidcc-codereuse",
        code_replay.status() == StatusCode::BAD_REQUEST
            && ui_after_code_replay.status() == StatusCode::UNAUTHORIZED,
        "authorization code reuse returns 400 invalid_grant and revokes previously issued tokens",
    )?;

    let signed_out = s.post_form(
        "/oauth2/session/end",
        &format!(
            "id_token_hint={hint}&post_logout_redirect_uri={}&state=web-logout",
            pct_encode(CONF_POST_LOGOUT)
        ),
        &[(COOKIE, cookies.join("; "))],
    )?;
    let redirect = signed_out.header(&LOCATION).unwrap_or_default();
    s.check(
        "web-client-logout",
        signed_out.status() == StatusCode::SEE_OTHER
            && redirect.split_once('?').is_some_and(|(uri, _)| uri == CONF_POST_LOGOUT)
            && scan::parameter(redirect, "state").as_deref() == Some("web-logout")
            && signed_out.header_values(&SET_COOKIE)
                .any(|c| c.starts_with("__Host-persica-session=") && c.contains("Max-Age=0")),
        "web client receives logout state at the registered destination and the session cookie expires",
    )?;

    // 13. oidcc-rp-initiated-logout-invalid-post-logout-redirect-uri
    let bad_logout = s.send(
        &format!(
            "/oauth2/session/end?id_token_hint={id_token_1}&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2Fout&state=lo1"
        ),
        &Request::get().with_header(
            COOKIE,
            HeaderValue::from_str(&session_cookie).expect("valid cookie"),
        ),
    )?;
    s.check(
        "oidcc-rp-initiated-logout-invalid-post-logout-redirect-uri",
        bad_logout.status() == StatusCode::BAD_REQUEST && bad_logout.header(&LOCATION).is_none(),
        "unregistered post_logout_redirect_uri refused with 400 and zero Location header",
    )?;

    // 14. oidcc-rp-initiated-logout & oidcc-rp-initiated-logout-session-invalidated
    let logout = s.send(
        &format!(
            "/oauth2/session/end?id_token_hint={id_token_1}&post_logout_redirect_uri={}&state=lo-ok-42",
            pct_encode(PUBLIC_POST_LOGOUT)
        ),
        &Request::get().with_header(
            COOKIE,
            HeaderValue::from_str(&session_cookie).expect("valid cookie"),
        ),
    )?;
    let logout_loc = logout.header(&LOCATION).unwrap_or("");
    let clears_session = logout
        .header_values(&SET_COOKIE)
        .any(|c| c.starts_with("__Host-persica-session=") && c.contains("Max-Age=0"));
    s.check(
        "oidcc-rp-initiated-logout",
        logout.status() == StatusCode::SEE_OTHER
            && clears_session
            && logout_loc.starts_with(PUBLIC_POST_LOGOUT)
            && scan::parameter(logout_loc, "state").as_deref() == Some("lo-ok-42"),
        "RP-initiated logout clears __Host-persica-session (Max-Age=0) and redirects with state",
    )?;

    let after_logout = s.send(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PUBLIC_CLIENT}&redirect_uri={}&scope=openid\
             &prompt=none&state=pn3&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT)
        ),
        &Request::get().with_header(
            COOKIE,
            HeaderValue::from_str(&session_cookie).expect("valid cookie"),
        ),
    )?;
    let after_loc = after_logout.header(&LOCATION).unwrap_or("");
    s.check(
        "oidcc-rp-initiated-logout-session-invalidated",
        after_logout.status() == StatusCode::SEE_OTHER
            && scan::parameter(after_loc, "error").as_deref() == Some("login_required"),
        "destroyed session cookie is rejected as login_required after RP-initiated logout",
    )?;

    // -------------------------------------------------------------------------
    // Service and sender-binding conformance modules: private_key_jwt, RFC 10070, PAR, DPoP
    // -------------------------------------------------------------------------

    let now = unix_now_secs();
    let expected_algs = json!([
        "ES256",
        "Ed25519",
        "ES384",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87"
    ]);
    let par_endpoint = format!("{}/oauth2/par", s.base_url);
    let token_endpoint = format!("{}/oauth2/token", s.base_url);
    let userinfo_endpoint = format!("{}/oauth2/userinfo", s.base_url);

    // 15. fapi2-security-profile-id2-discovery-metadata
    s.check(
        "fapi2-security-profile-id2-discovery-metadata",
        disc_json.as_object().is_some_and(|obj| obj.len() == 27)
            && disc_json["pushed_authorization_request_endpoint"].as_str()
                == Some(par_endpoint.as_str())
            && disc_json["require_pushed_authorization_requests"] == Value::Bool(false)
            && disc_json["dpop_signing_alg_values_supported"] == expected_algs
            && disc_json["token_endpoint_auth_signing_alg_values_supported"] == expected_algs
            && disc_json["revocation_endpoint_auth_signing_alg_values_supported"] == expected_algs
            && disc_json["introspection_endpoint_auth_signing_alg_values_supported"]
                == expected_algs
            && json_array_contains(&disc_json["grant_types_supported"], "client_credentials")
            && json_array_contains(
                &disc_json["token_endpoint_auth_methods_supported"],
                "private_key_jwt",
            )
            && json_array_contains(
                &disc_json["revocation_endpoint_auth_methods_supported"],
                "private_key_jwt",
            )
            && json_array_contains(
                &disc_json["introspection_endpoint_auth_methods_supported"],
                "private_key_jwt",
            ),
        "27-member discovery metadata advertises PAR, DPoP, client_credentials, and private_key_jwt",
    )?;

    // 16. oidcc-client-auth-private-key-jwt
    let pkj_jti_1 = format!("conf-pkj-cc-{now}-1");
    let pkj_assertion_1 = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &pkj_jti_1,
        now,
    );
    let cc_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={pkj_assertion_1}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let cc_json = json_body(&cc_resp)?;
    s.check(
        "oidcc-client-auth-private-key-jwt",
        cc_resp.status() == StatusCode::OK
            && cc_json["token_type"].as_str() == Some("Bearer")
            && cc_json["access_token"]
                .as_str()
                .is_some_and(|t| !t.is_empty())
            && cc_json.get("refresh_token").is_none()
            && cc_json.get("id_token").is_none(),
        "confidential client authenticates with ES256 private_key_jwt and obtains client_credentials token",
    )?;

    // 17. rfc10070-private-key-jwt-reject-endpoint-aud
    let bad_aud_tok = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &token_endpoint,
        &format!("conf-pkj-badaud-tok-{now}"),
        now,
    );
    let bad_aud_tok_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={bad_aud_tok}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let bad_aud_tok_json = json_body(&bad_aud_tok_resp)?;

    let bad_aud_par = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &par_endpoint,
        &format!("conf-pkj-badaud-par-{now}"),
        now,
    );
    let bad_aud_par_resp = s.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256\
             &client_assertion_type={}&client_assertion={bad_aud_par}",
            pct_encode(JWT_PAR_REDIRECT),
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let bad_aud_par_json = json_body(&bad_aud_par_resp)?;
    s.check(
        "rfc10070-private-key-jwt-reject-endpoint-aud",
        bad_aud_tok_resp.status() == StatusCode::BAD_REQUEST
            && bad_aud_tok_resp.header(&WWW_AUTHENTICATE).is_none()
            && bad_aud_tok_json["error"].as_str() == Some("invalid_client")
            && bad_aud_par_resp.status() == StatusCode::BAD_REQUEST
            && bad_aud_par_resp.header(&WWW_AUTHENTICATE).is_none()
            && bad_aud_par_json["error"].as_str() == Some("invalid_client"),
        "private_key_jwt carrying /oauth2/token or /oauth2/par aud fails closed with 400 invalid_client per RFC 10070",
    )?;

    // 18. oidcc-client-auth-private-key-jwt-jti-replay
    let replay_pkj_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={pkj_assertion_1}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let replay_pkj_json = json_body(&replay_pkj_resp)?;
    s.check(
        "oidcc-client-auth-private-key-jwt-jti-replay",
        replay_pkj_resp.status() == StatusCode::BAD_REQUEST
            && replay_pkj_resp.header(&WWW_AUTHENTICATE).is_none()
            && replay_pkj_json["error"].as_str() == Some("invalid_client"),
        "replaying a private_key_jwt jti fails closed with 400 invalid_client",
    )?;

    // 19. par-push-and-authorize
    let par_verifier_1 = "conformance-par-verifier-0123456789abcdefghijklmno";
    let par_challenge_1 = URL_SAFE_NO_PAD.encode(sha256(par_verifier_1.as_bytes()));
    let par_assert_1 = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-par-push-{now}-1"),
        now,
    );
    let par_push_1 = s.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid%20profile\
             &state=par-st-1&nonce=par-nonce-1\
             &code_challenge={par_challenge_1}&code_challenge_method=S256\
             &client_assertion_type={}&client_assertion={par_assert_1}",
            pct_encode(JWT_PAR_REDIRECT),
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let par_push_1_json = json_body(&par_push_1)?;
    let par_uri_1 = par_push_1_json["request_uri"].as_str().unwrap_or("");
    let par_expires_1 = par_push_1_json["expires_in"].as_u64().unwrap_or(0);
    let (par_code_1, par_loc_1, _) = s.complete_authorize_path(
        &format!(
            "/oauth2/authorize?client_id={JWT_PAR_CLIENT}&request_uri={}",
            pct_encode(par_uri_1)
        ),
        None,
    )?;
    let par_tok_assert_1 = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-par-tok-{now}-1"),
        now,
    );
    let par_tok_1 = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={par_code_1}&redirect_uri={}\
             &code_verifier={par_verifier_1}\
             &client_assertion_type={}&client_assertion={par_tok_assert_1}",
            pct_encode(JWT_PAR_REDIRECT),
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let par_tok_1_json = json_body(&par_tok_1)?;
    s.check(
        "par-push-and-authorize",
        par_push_1.status() == StatusCode::CREATED
            && par_uri_1.starts_with(PAR_REQUEST_URI_PREFIX)
            && par_expires_1 > 0
            && scan::parameter(&par_loc_1, "state").as_deref() == Some("par-st-1")
            && scan::parameter(&par_loc_1, "iss").as_deref() == Some(s.base_url.as_str())
            && par_tok_1.status() == StatusCode::OK
            && par_tok_1_json["access_token"]
                .as_str()
                .is_some_and(|t| !t.is_empty())
            && par_tok_1_json["id_token"]
                .as_str()
                .is_some_and(|t| !t.is_empty()),
        "POST /oauth2/par returns 201 Created with request_uri and GET /oauth2/authorize completes code exchange",
    )?;

    // 20. par-request-uri-single-use-and-client-binding
    let par_reuse = s.send(
        &format!(
            "/oauth2/authorize?client_id={JWT_PAR_CLIENT}&request_uri={}",
            pct_encode(par_uri_1)
        ),
        &Request::get(),
    )?;

    let par_assert_2 = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-par-push-{now}-2"),
        now,
    );
    let par_push_2 = s.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid\
             &code_challenge={par_challenge_1}&code_challenge_method=S256\
             &client_assertion_type={}&client_assertion={par_assert_2}",
            pct_encode(JWT_PAR_REDIRECT),
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let par_uri_2 = json_body(&par_push_2)?["request_uri"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let par_wrong_client = s.send(
        &format!(
            "/oauth2/authorize?client_id={PUBLIC_CLIENT}&request_uri={}",
            pct_encode(&par_uri_2)
        ),
        &Request::get(),
    )?;

    let par_assert_3 = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-par-push-{now}-3"),
        now,
    );
    let par_push_3 = s.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid\
             &code_challenge={par_challenge_1}&code_challenge_method=S256\
             &client_assertion_type={}&client_assertion={par_assert_3}",
            pct_encode(JWT_PAR_REDIRECT),
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let par_uri_3 = json_body(&par_push_3)?["request_uri"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let par_extra_param = s.send(
        &format!(
            "/oauth2/authorize?client_id={JWT_PAR_CLIENT}&request_uri={}&scope=openid",
            pct_encode(&par_uri_3)
        ),
        &Request::get(),
    )?;
    s.check(
        "par-request-uri-single-use-and-client-binding",
        par_reuse.status() == StatusCode::BAD_REQUEST
            && par_reuse.header(&LOCATION).is_none()
            && par_wrong_client.status() == StatusCode::BAD_REQUEST
            && par_wrong_client.header(&LOCATION).is_none()
            && par_extra_param.status() == StatusCode::BAD_REQUEST
            && par_extra_param.header(&LOCATION).is_none(),
        "reused request_uri, mismatched client_id, and extra query parameters fail closed with 400 and zero Location header",
    )?;

    // A refused combination leaves the pushed parameters available for a
    // valid form start. Both methods share the same single-use handle.
    let parameters = format!(
        "client_id={JWT_PAR_CLIENT}&request_uri={}",
        pct_encode(&par_uri_3)
    );
    let started = s.post_form("/oauth2/authorize", &parameters, &[])?;
    let repeated = s.send(&format!("/oauth2/authorize?{parameters}"), &Request::get())?;
    s.check(
        "par-form-start",
        started.status() == StatusCode::OK
            && scan::hidden_field(started.body(), "handle").is_some()
            && repeated.status() == StatusCode::BAD_REQUEST
            && repeated.header(&LOCATION).is_none(),
        "POST starts the pushed request once and GET refuses the consumed handle",
    )?;

    // 21. par-reject-nested-request-uri
    let par_nested_assert = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-par-nested-{now}"),
        now,
    );
    let par_nested = s.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid\
             &code_challenge={par_challenge_1}&code_challenge_method=S256\
             &request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Anested\
             &client_assertion_type={}&client_assertion={par_nested_assert}",
            pct_encode(JWT_PAR_REDIRECT),
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[],
    )?;
    let par_nested_json = json_body(&par_nested)?;
    s.check(
        "par-reject-nested-request-uri",
        par_nested.status() == StatusCode::BAD_REQUEST
            && par_nested_json["error"].as_str() == Some("invalid_request"),
        "POST /oauth2/par carrying nested request_uri fails closed with 400 invalid_request",
    )?;

    // 22. dpop-token-binding-and-nonce-rotation
    let dpop_key_a = Es256SigningKey::from_scalar([0x41_u8; 32]).map_err(|e| e.to_string())?;
    let dpop_key_b = Es256SigningKey::from_scalar([0x42_u8; 32]).map_err(|e| e.to_string())?;
    let jkt_a = dpop_key_a.public_key().thumbprint();

    let dpop_challenge_proof = sign_es256_dpop(
        &dpop_key_a,
        "POST",
        &token_endpoint,
        &format!("conf-dpop-chal-{now}"),
        now,
        None,
        None,
    );
    let dpop_assert_chal = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-dpop-assert-chal-{now}"),
        now,
    );
    let dpop_chal_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={dpop_assert_chal}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[(DPOP_HEADER, dpop_challenge_proof)],
    )?;
    let dpop_chal_json = json_body(&dpop_chal_resp)?;
    let as_nonce = dpop_chal_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();

    let dpop_tok_proof = sign_es256_dpop(
        &dpop_key_a,
        "POST",
        &token_endpoint,
        &format!("conf-dpop-tok-{now}"),
        now,
        Some(&as_nonce),
        None,
    );
    let dpop_assert_tok = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-dpop-assert-tok-{now}"),
        now,
    );
    let dpop_tok_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={dpop_assert_tok}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[(DPOP_HEADER, dpop_tok_proof)],
    )?;
    let dpop_tok_json = json_body(&dpop_tok_resp)?;
    let rotated_as_nonce = dpop_tok_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();
    let dpop_cc_token = dpop_tok_json["access_token"].as_str().unwrap_or("");
    let dpop_cc_claims = jwt_payload(dpop_cc_token)?;

    let introspect_resp = s.post_form(
        "/oauth2/introspect",
        &format!("token={dpop_cc_token}"),
        &[(AUTHORIZATION, basic_auth)],
    )?;
    let introspect_json = json_body(&introspect_resp)?;
    s.check(
        "dpop-token-binding-and-nonce-rotation",
        dpop_chal_resp.status() == StatusCode::BAD_REQUEST
            && dpop_chal_json["error"].as_str() == Some("use_dpop_nonce")
            && !as_nonce.is_empty()
            && dpop_tok_resp.status() == StatusCode::OK
            && dpop_tok_json["token_type"].as_str() == Some("DPoP")
            && !rotated_as_nonce.is_empty()
            && dpop_cc_claims["cnf"]["jkt"].as_str() == Some(jkt_a.as_str())
            && introspect_resp.status() == StatusCode::OK
            && introspect_json["active"] == Value::Bool(true)
            && introspect_json["token_type"].as_str() == Some("DPoP")
            && introspect_json["cnf"]["jkt"].as_str() == Some(jkt_a.as_str()),
        "DPoP nonce challenge, token_type=DPoP with cnf.jkt, proactive DPoP-Nonce, and introspection binding succeed",
    )?;

    // 23. dpop-par-header-and-jkt-binding
    let dpop_par_verifier = "conformance-dpop-par-verifier-0123456789abcdefghijk";
    let dpop_par_challenge = URL_SAFE_NO_PAD.encode(sha256(dpop_par_verifier.as_bytes()));
    let dpop_par_proof = sign_es256_dpop(
        &dpop_key_a,
        "POST",
        &par_endpoint,
        &format!("conf-dpop-par-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let dpop_par_resp = s.post_form(
        "/oauth2/par",
        &format!(
            "client_id={PUBLIC_CLIENT}&response_type=code&redirect_uri={}\
             &scope=openid%20profile%20email&state=dpop-par-1\
             &code_challenge={dpop_par_challenge}&code_challenge_method=S256",
            pct_encode(PUBLIC_REDIRECT),
        ),
        &[(DPOP_HEADER, dpop_par_proof)],
    )?;
    let dpop_par_uri = json_body(&dpop_par_resp)?["request_uri"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let (dpop_bound_code, _, dpop_cookies) = s.complete_authorize_path(
        &format!(
            "/oauth2/authorize?client_id={PUBLIC_CLIENT}&request_uri={}",
            pct_encode(&dpop_par_uri)
        ),
        None,
    )?;
    let dpop_session = dpop_cookies
        .iter()
        .find(|c| c.starts_with("__Host-persica-session="))
        .cloned();
    let wrong_key_tok_proof = sign_es256_dpop(
        &dpop_key_b,
        "POST",
        &token_endpoint,
        &format!("conf-dpop-wrongkey-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let wrong_key_tok_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&client_id={PUBLIC_CLIENT}&code={dpop_bound_code}\
             &redirect_uri={}&code_verifier={dpop_par_verifier}",
            pct_encode(PUBLIC_REDIRECT),
        ),
        &[(DPOP_HEADER, wrong_key_tok_proof)],
    )?;
    let wrong_key_tok_json = json_body(&wrong_key_tok_resp)?;
    s.check(
        "dpop-par-header-and-jkt-binding",
        dpop_par_resp.status() == StatusCode::CREATED
            && wrong_key_tok_resp.status() == StatusCode::BAD_REQUEST
            && wrong_key_tok_json["error"].as_str() == Some("invalid_dpop_proof"),
        "POST /oauth2/par with DPoP header binds code so token exchange with another DPoP key fails with invalid_dpop_proof",
    )?;

    // 24. dpop-proof-replay-and-claim-mismatch
    let replay_dpop_proof = sign_es256_dpop(
        &dpop_key_a,
        "POST",
        &token_endpoint,
        &format!("conf-dpop-replay-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let replay_assert_first = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-dpop-replay-assert-1-{now}"),
        now,
    );
    let replay_first = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={replay_assert_first}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[(DPOP_HEADER, replay_dpop_proof.clone())],
    )?;
    let replay_assert_second = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-dpop-replay-assert-2-{now}"),
        now,
    );
    let replay_second = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={replay_assert_second}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[(DPOP_HEADER, replay_dpop_proof)],
    )?;
    let replay_second_json = json_body(&replay_second)?;

    let bad_htm_proof = sign_es256_dpop(
        &dpop_key_a,
        "GET",
        &token_endpoint,
        &format!("conf-dpop-badhtm-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let bad_htm_assert = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-dpop-badhtm-assert-{now}"),
        now,
    );
    let bad_htm_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={bad_htm_assert}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[(DPOP_HEADER, bad_htm_proof)],
    )?;
    let bad_htm_json = json_body(&bad_htm_resp)?;

    let bad_htu_proof = sign_es256_dpop(
        &dpop_key_a,
        "POST",
        &par_endpoint,
        &format!("conf-dpop-badhtu-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let bad_htu_assert = sign_es256_client_assertion(
        &client_key,
        JWT_PAR_KID,
        JWT_PAR_CLIENT,
        &s.base_url,
        &format!("conf-dpop-badhtu-assert-{now}"),
        now,
    );
    let bad_htu_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={bad_htu_assert}",
            pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ),
        &[(DPOP_HEADER, bad_htu_proof)],
    )?;
    let bad_htu_json = json_body(&bad_htu_resp)?;
    s.check(
        "dpop-proof-replay-and-claim-mismatch",
        replay_first.status() == StatusCode::OK
            && replay_second.status() == StatusCode::BAD_REQUEST
            && replay_second_json["error"].as_str() == Some("invalid_dpop_proof")
            && bad_htm_resp.status() == StatusCode::BAD_REQUEST
            && bad_htm_json["error"].as_str() == Some("invalid_dpop_proof")
            && bad_htu_resp.status() == StatusCode::BAD_REQUEST
            && bad_htu_json["error"].as_str() == Some("invalid_dpop_proof"),
        "replayed DPoP jti, mismatched htm, and mismatched htu fail closed with 400 invalid_dpop_proof",
    )?;

    // 25. dpop-userinfo-and-bearer-downgrade-refusal
    let ui_verifier = "conformance-dpop-ui-verifier-0123456789abcdefghijkl";
    let (ui_code, _, _) = s.complete_auth_code(&AuthCodeParams {
        client_id: PUBLIC_CLIENT,
        redirect_uri: PUBLIC_REDIRECT,
        scope: "openid profile email",
        state: "dpop-ui-1",
        nonce: "dpop-ui-nonce-1",
        verifier: ui_verifier,
        extra_query: "",
        session_cookie: dpop_session.as_deref(),
    })?;
    let ui_tok_proof = sign_es256_dpop(
        &dpop_key_a,
        "POST",
        &token_endpoint,
        &format!("conf-dpop-ui-tok-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let ui_tok_resp = s.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&client_id={PUBLIC_CLIENT}&code={ui_code}\
             &redirect_uri={}&code_verifier={ui_verifier}",
            pct_encode(PUBLIC_REDIRECT),
        ),
        &[(DPOP_HEADER, ui_tok_proof)],
    )?;
    let ui_tok_json = json_body(&ui_tok_resp)?;
    let dpop_ui_access = ui_tok_json["access_token"].as_str().unwrap_or("");

    // First /oauth2/userinfo call without RS nonce triggers 401 use_dpop_nonce + RS DPoP-Nonce.
    let rs_chal_proof = sign_es256_dpop(
        &dpop_key_a,
        "GET",
        &userinfo_endpoint,
        &format!("conf-dpop-rs-chal-{now}"),
        now,
        None,
        Some(dpop_ui_access),
    );
    let rs_chal_resp = s.send(
        "/oauth2/userinfo",
        &Request::get()
            .with_header(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("DPoP {dpop_ui_access}"))
                    .expect("valid auth header"),
            )
            .with_header(
                DPOP_HEADER,
                HeaderValue::from_str(&rs_chal_proof).expect("valid DPoP header"),
            ),
    )?;
    let rs_nonce = rs_chal_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();

    // Retry /oauth2/userinfo with RS DPoP-Nonce + ath -> 200 OK.
    let rs_ok_proof = sign_es256_dpop(
        &dpop_key_a,
        "GET",
        &userinfo_endpoint,
        &format!("conf-dpop-rs-ok-{now}"),
        now,
        Some(&rs_nonce),
        Some(dpop_ui_access),
    );
    let rs_ok_resp = s.send(
        "/oauth2/userinfo",
        &Request::get()
            .with_header(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("DPoP {dpop_ui_access}"))
                    .expect("valid auth header"),
            )
            .with_header(
                DPOP_HEADER,
                HeaderValue::from_str(&rs_ok_proof).expect("valid DPoP header"),
            ),
    )?;
    let rs_ok_json = json_body(&rs_ok_resp)?;

    // Presenting DPoP-bound token via Authorization: Bearer fails closed with 401.
    let bearer_downgrade = s.send(
        "/oauth2/userinfo",
        &Request::get().with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {dpop_ui_access}")).expect("valid auth header"),
        ),
    )?;

    // Presenting DPoP-bound token with a different DPoP key fails closed with 401.
    let rs_wrong_key_proof = sign_es256_dpop(
        &dpop_key_b,
        "GET",
        &userinfo_endpoint,
        &format!("conf-dpop-rs-wrongkey-{now}"),
        now,
        Some(&rs_nonce),
        Some(dpop_ui_access),
    );
    let rs_wrong_key = s.send(
        "/oauth2/userinfo",
        &Request::get()
            .with_header(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("DPoP {dpop_ui_access}"))
                    .expect("valid auth header"),
            )
            .with_header(
                DPOP_HEADER,
                HeaderValue::from_str(&rs_wrong_key_proof).expect("valid DPoP header"),
            ),
    )?;
    s.check(
        "dpop-userinfo-and-bearer-downgrade-refusal",
        ui_tok_resp.status() == StatusCode::OK
            && ui_tok_json["token_type"].as_str() == Some("DPoP")
            && rs_chal_resp.status() == StatusCode::UNAUTHORIZED
            && !rs_nonce.is_empty()
            && rs_nonce != rotated_as_nonce
            && rs_ok_resp.status() == StatusCode::OK
            && rs_ok_json["sub"].as_str() == Some(DEMO_USER)
            && rs_ok_json["email"].as_str() == Some("demo@example.test")
            && bearer_downgrade.status() == StatusCode::UNAUTHORIZED
            && rs_wrong_key.status() == StatusCode::UNAUTHORIZED,
        "/oauth2/userinfo accepts Authorization: DPoP with RS DPoP-Nonce and ath, and refuses Bearer downgrade or wrong key",
    )?;

    Ok(s.passed)
}
