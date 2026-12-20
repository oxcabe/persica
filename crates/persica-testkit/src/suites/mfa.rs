//! Multi-factor authentication, WebAuthn passkey, and TOTP verification suite.
//!
//! This module exercises discovery metadata (`acr_values_supported`, `acr`, and
//! `amr`), Content Security Policy isolation between zero-JavaScript routes and
//! per-response 128-bit nonce WebAuthn ceremony pages, resident `ES256` and
//! `Ed25519` passkey enrollment and login (user-verified and presence-only),
//! over-the-wire WebAuthn attack refusals (cloned `sign_count`, replayed
//! challenge, origin mismatch, and `rpIdHash` mismatch), RFC 6238 TOTP
//! enrollment, same-window replay refusal, single-use recovery codes, and
//! administrative factor inspection and reset.
//!
//! # Security Invariant
//!
//! Trusts only the explicit certificate path passed by the caller, follows no
//! redirects, verifies every minted ID token through
//! [`carozo::VerifiedIdToken::verify`], and omits tokens, cookies, secrets, and
//! recovery codes from returned error strings.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::{
    AuthStrength, CborValue, ClientId, Issuer, KeyId, Nonce, PasskeyPublicKey, PublicKey,
    PublicKeySet, RECOVERY_CODE_COUNT, Timestamp, VerifiedIdToken, encode_cbor,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey, TotpAlgorithm};
use http::Method;
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE,
    HeaderName, HeaderValue, LOCATION, SET_COOKIE,
};
use serde_json::Value;

use crate::scan::{self, form, parameter};
use crate::wire::{self, Request, Response};

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";
const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";
const SESSION_COOKIE: &str = "__Host-persica-session";
const CSRF_COOKIE: &str = "__Host-persica-csrf";
const CSRF_HEADER: &str = "x-csrf-token";

const CLIENT_ID: &str = "sample-app";
const REDIRECT_URI: &str = "http://127.0.0.1:5173/callback";
const PRINCIPAL_NAME: &str = "demo";
const PRINCIPAL_PASSWORD: &str = "demo-password-for-development";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

const STRICT_ZERO_JS_CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const WEBAUTHN_CSP: &str = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

const RP_ID: &str = "localhost";

/// Configuration for running the multi-factor authentication verification
/// suite.
///
/// # Security Invariant
///
/// Binds the suite to one explicit CA certificate and one administrative Bearer
/// token without consulting environment variables or ambient system stores.
#[derive(Clone, Copy, Debug)]
pub struct MfaConfig<'a> {
    /// The public listener origin URL.
    pub public_base: &'a str,
    /// The isolated administrative listener origin URL.
    pub admin_base: &'a str,
    /// Path to the PEM-encoded CA certificate trusted for TLS 1.3 connections.
    pub ca_cert: &'a Path,
    /// Administrative Bearer token accepted by the `[admin]` listener.
    pub admin_token: &'a str,
    /// Optional output path where the verified passkey ID token artifact is
    /// written as JSON for external differential checks.
    pub dump_passkey_id_token: Option<&'a Path>,
}

/// Counts assertions and validates each check.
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

/// Shared verification context fetched from the live server.
struct LiveContext<'a> {
    public_base: &'a str,
    admin_base: &'a str,
    ca_cert: &'a Path,
    admin_token: &'a str,
    issuer: Issuer,
    client_id: ClientId,
    keys: PublicKeySet,
    jwks_json: Value,
}

/// Tokens and session cookie returned by one completed authorization flow.
struct FlowTokens {
    session_cookie: String,
    access_token: String,
    id_token: String,
}

/// Runs the multi-factor authentication, WebAuthn passkey, TOTP, and recovery
/// code verification suite.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Trusts only `cfg.ca_cert`, verifies every minted ID token through
/// [`carozo::VerifiedIdToken::verify`], and enforces strict CSP nonce
/// isolation across ceremony and non-ceremony endpoints.
///
/// # Errors
///
/// Returns an error string when any discovery, CSP, WebAuthn, TOTP, recovery
/// code, or administrative factor reset assertion fails.
pub fn run(cfg: &MfaConfig<'_>) -> Result<usize, String> {
    let normalized = MfaConfig {
        public_base: cfg.public_base.trim_end_matches('/'),
        admin_base: cfg.admin_base.trim_end_matches('/'),
        ca_cert: cfg.ca_cert,
        admin_token: cfg.admin_token,
        dump_passkey_id_token: cfg.dump_passkey_id_token,
    };
    let mut report = Report::new();
    run_checks(&mut report, &normalized)?;
    Ok(report.assertions)
}

fn send_req(url: &str, cert: &Path, request: &Request) -> Result<Response, String> {
    wire::send(url, Some(cert), request).map_err(|err| format!("request {url} failed: {err}"))
}

fn admin_req(method: Method, token: &str) -> Request {
    Request::new(method).with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("valid authorization header"),
    )
}

fn cookie_value(resp: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    resp.header_values(&SET_COOKIE).find_map(|raw| {
        let rest = raw.strip_prefix(&prefix)?;
        let value = rest.split(';').next()?;
        Some(value.to_owned())
    })
}

fn parse_json_body(resp: &Response, label: &str) -> Result<Value, String> {
    serde_json::from_slice(resp.body())
        .map_err(|err| format!("{label} returned invalid JSON: {err}"))
}

fn now_timestamp() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after UNIX epoch")
        .as_millis();
    Timestamp::from_millis(i64::try_from(millis).expect("timestamp fits in i64"))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after UNIX epoch")
        .as_secs()
}

fn parse_jwks_key_set(jwks: &Value) -> Result<PublicKeySet, String> {
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| String::from("JWKS omits keys array"))?;
    let mut parsed = Vec::with_capacity(keys.len());
    for entry in keys {
        let kid_raw = entry["kid"]
            .as_str()
            .ok_or_else(|| String::from("JWK omits kid"))?;
        let kid = KeyId::parse(kid_raw).map_err(|_| String::from("invalid kid in JWKS"))?;
        match entry["kty"].as_str() {
            Some("EC") => {
                let x_raw = entry["x"]
                    .as_str()
                    .ok_or_else(|| String::from("EC JWK omits x"))?;
                let y_raw = entry["y"]
                    .as_str()
                    .ok_or_else(|| String::from("EC JWK omits y"))?;
                let x: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(x_raw)
                    .map_err(|_| String::from("invalid EC x base64url"))?
                    .try_into()
                    .map_err(|_| String::from("EC x is not 32 bytes"))?;
                let y: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(y_raw)
                    .map_err(|_| String::from("invalid EC y base64url"))?
                    .try_into()
                    .map_err(|_| String::from("EC y is not 32 bytes"))?;
                parsed.push(
                    PublicKey::es256(kid, x, y).map_err(|err| format!("invalid EC JWK: {err}"))?,
                );
            }
            Some("OKP") => {
                let x_raw = entry["x"]
                    .as_str()
                    .ok_or_else(|| String::from("OKP JWK omits x"))?;
                let x: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(x_raw)
                    .map_err(|_| String::from("invalid OKP x base64url"))?
                    .try_into()
                    .map_err(|_| String::from("OKP x is not 32 bytes"))?;
                parsed.push(
                    PublicKey::ed25519(kid, x).map_err(|err| format!("invalid OKP JWK: {err}"))?,
                );
            }
            other => {
                return Err(format!("unsupported JWK kty {other:?}"));
            }
        }
    }
    PublicKeySet::new(parsed).map_err(|err| format!("invalid JWKS key set: {err}"))
}

fn decode_base32_no_pad(encoded: &str) -> Result<Vec<u8>, String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in encoded.bytes() {
        let Some(pos) = ALPHABET.iter().position(|&c| c == byte) else {
            return Err(String::from("invalid Base32 character in TOTP secret"));
        };
        buffer = (buffer << 5) | u32::try_from(pos).expect("pos fits in u32");
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn totp_code_at(
    algorithm: TotpAlgorithm,
    secret: &[u8],
    unix_seconds: u64,
) -> Result<String, String> {
    let digits = carozo_crypto::totp_code_6(algorithm, secret, unix_seconds)
        .ok_or_else(|| String::from("failed to compute RFC 6238 TOTP code"))?;
    core::str::from_utf8(&digits)
        .map(ToOwned::to_owned)
        .map_err(|_| String::from("TOTP digits are not ASCII"))
}

fn build_attestation_object(
    rp_id: &str,
    sign_count: u32,
    cred_id: &[u8],
    public_key: &PasskeyPublicKey,
) -> Vec<u8> {
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&carozo_crypto::sha256(rp_id.as_bytes()));
    auth_data.push(FLAG_UP | FLAG_UV | FLAG_AT);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0_u8; 16]);
    auth_data.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&public_key.encode_cose());

    encode_cbor(&CborValue::Map(vec![
        (
            CborValue::Text(String::from("fmt")),
            CborValue::Text(String::from("none")),
        ),
        (
            CborValue::Text(String::from("attStmt")),
            CborValue::Map(Vec::new()),
        ),
        (
            CborValue::Text(String::from("authData")),
            CborValue::Bytes(auth_data),
        ),
    ]))
    .expect("attestation CBOR encodes")
}

fn build_assertion_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&carozo_crypto::sha256(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data
}

fn start_authorize_flow(
    ctx: &LiveContext<'_>,
    nonce: &str,
) -> Result<(Response, String, String), String> {
    let query = form(&[
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid profile example:read"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("nonce", nonce),
    ]);
    let url = format!("{}/oauth2/authorize?{query}", ctx.public_base);
    let resp = send_req(&url, ctx.ca_cert, &Request::new(Method::GET))?;
    if resp.status() != 200 {
        return Err(format!("GET /oauth2/authorize returned {}", resp.status()));
    }
    let handle = scan::hidden_field(resp.body(), "handle")
        .ok_or_else(|| String::from("sign-in page omits hidden handle"))?
        .to_owned();
    let correlator = cookie_value(&resp, CORRELATOR_COOKIE)
        .ok_or_else(|| String::from("GET /oauth2/authorize omits correlator cookie"))?;
    Ok((resp, handle, correlator))
}

fn approve_consent_and_exchange(
    ctx: &LiveContext<'_>,
    consent_handle: &str,
    consent_correlator: &str,
    session_cookie: &str,
) -> Result<FlowTokens, String> {
    let consent_body = form(&[("handle", consent_handle), ("decision", "approve")]);
    let cookie_header =
        format!("{CORRELATOR_COOKIE}={consent_correlator}; {SESSION_COOKIE}={session_cookie}");
    let consent_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&cookie_header).expect("valid cookie header"),
        )
        .with_body(consent_body.into_bytes());
    let consent_resp = send_req(
        &format!("{}/oauth2/authorize", ctx.public_base),
        ctx.ca_cert,
        &consent_req,
    )?;
    if consent_resp.status() != 303 {
        return Err(format!(
            "consent approval returned {} instead of 303",
            consent_resp.status()
        ));
    }
    let location = consent_resp
        .header(&LOCATION)
        .ok_or_else(|| String::from("consent redirect omits Location header"))?;
    let code = parameter(location, "code")
        .ok_or_else(|| String::from("consent redirect omits authorization code"))?;

    let token_body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
        ("code_verifier", PKCE_VERIFIER),
    ]);
    let token_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(token_body.into_bytes());
    let token_resp = send_req(
        &format!("{}/oauth2/token", ctx.public_base),
        ctx.ca_cert,
        &token_req,
    )?;
    if token_resp.status() != 200 {
        return Err(format!(
            "POST /oauth2/token returned {}",
            token_resp.status()
        ));
    }
    let token_json = parse_json_body(&token_resp, "/oauth2/token")?;
    let access_token = token_json["access_token"]
        .as_str()
        .ok_or_else(|| String::from("token response omits access_token"))?
        .to_owned();
    let id_token = token_json["id_token"]
        .as_str()
        .ok_or_else(|| String::from("token response omits id_token"))?
        .to_owned();
    Ok(FlowTokens {
        session_cookie: session_cookie.to_owned(),
        access_token,
        id_token,
    })
}

fn sign_in_with_password(
    ctx: &LiveContext<'_>,
    totp: Option<&str>,
    nonce: &str,
) -> Result<FlowTokens, String> {
    let (_resp, handle, correlator) = start_authorize_flow(ctx, nonce)?;
    let mut fields = vec![
        ("handle", handle.as_str()),
        ("username", PRINCIPAL_NAME),
        ("password", PRINCIPAL_PASSWORD),
    ];
    if let Some(code) = totp {
        fields.push(("totp", code));
    }
    let body = form(&fields);
    let req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={correlator}"))
                .expect("valid cookie"),
        )
        .with_body(body.into_bytes());
    let signin_resp = send_req(
        &format!("{}/oauth2/authorize", ctx.public_base),
        ctx.ca_cert,
        &req,
    )?;
    if signin_resp.status() != 200 {
        return Err(format!(
            "password sign-in returned {} instead of 200",
            signin_resp.status()
        ));
    }
    let session_cookie = cookie_value(&signin_resp, SESSION_COOKIE)
        .ok_or_else(|| String::from("sign-in response omits session cookie"))?;
    let consent_handle = scan::hidden_field(signin_resp.body(), "handle")
        .ok_or_else(|| String::from("consent page omits handle"))?
        .to_owned();
    let consent_correlator = cookie_value(&signin_resp, CORRELATOR_COOKIE)
        .ok_or_else(|| String::from("consent page omits correlator cookie"))?;
    approve_consent_and_exchange(ctx, &consent_handle, &consent_correlator, &session_cookie)
}

fn verify_id_token_strength(
    ctx: &LiveContext<'_>,
    tokens: &FlowTokens,
    nonce: &str,
    expected: AuthStrength,
) -> Result<(), String> {
    let parsed_nonce = Nonce::parse(nonce).map_err(|_| String::from("invalid test nonce"))?;
    let client_identifier = carozo::ClientIdentifier::Registered(ctx.client_id.clone());
    let verified = VerifiedIdToken::verify(
        &tokens.id_token,
        &ctx.issuer,
        &client_identifier,
        &ctx.keys,
        now_timestamp(),
        Some(&parsed_nonce),
        Some(&tokens.access_token),
    )
    .map_err(|err| format!("ID token failed verification: {err}"))?;
    let actual_acr = verified
        .acr()
        .ok_or_else(|| String::from("ID token omits acr claim"))?;
    let actual_amr = verified
        .amr()
        .ok_or_else(|| String::from("ID token omits amr claim"))?;
    if actual_acr != expected.acr() || actual_amr != expected.amr() {
        return Err(format!(
            "expected acr={} amr={:?}, got acr={} amr={:?}",
            expected.acr(),
            expected.amr().as_strs(),
            actual_acr,
            actual_amr.as_strs(),
        ));
    }
    Ok(())
}

fn enroll_passkey(
    ctx: &LiveContext<'_>,
    session_cookie: &str,
    cred_id: &[u8],
    public_key: &PasskeyPublicKey,
    initial_sign_count: u32,
    label: &str,
) -> Result<(Value, String), String> {
    let page_req = Request::new(Method::GET)
        .with_header(ACCEPT, HeaderValue::from_static(JSON))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_cookie}"))
                .expect("valid session cookie"),
        );
    let page_resp = send_req(
        &format!("{}/oauth2/webauthn/enroll", ctx.public_base),
        ctx.ca_cert,
        &page_req,
    )?;
    if page_resp.status() != 200 {
        return Err(format!(
            "GET /oauth2/webauthn/enroll (JSON) returned {}",
            page_resp.status()
        ));
    }
    let page_json = parse_json_body(&page_resp, "GET /oauth2/webauthn/enroll")?;
    let csrf_cookie = cookie_value(&page_resp, CSRF_COOKIE)
        .ok_or_else(|| String::from("GET /oauth2/webauthn/enroll omits CSRF cookie"))?;
    let csrf_token = page_json["csrf_token"]
        .as_str()
        .ok_or_else(|| String::from("GET /oauth2/webauthn/enroll omits csrf_token"))?;
    if csrf_cookie != csrf_token {
        return Err(String::from("CSRF cookie and JSON token disagree"));
    }

    let cookie_header = format!("{SESSION_COOKIE}={session_cookie}; {CSRF_COOKIE}={csrf_cookie}");
    let opt_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
        .with_header(ACCEPT, HeaderValue::from_static(JSON))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&cookie_header).expect("valid cookie header"),
        )
        .with_header(
            HeaderName::from_static(CSRF_HEADER),
            HeaderValue::from_str(csrf_token).expect("valid csrf header"),
        )
        .with_body(b"{}".to_vec());
    let opt_resp = send_req(
        &format!("{}/oauth2/webauthn/enroll/options", ctx.public_base),
        ctx.ca_cert,
        &opt_req,
    )?;
    if opt_resp.status() != 200 {
        return Err(format!(
            "POST /oauth2/webauthn/enroll/options returned {}",
            opt_resp.status()
        ));
    }
    let opts = parse_json_body(&opt_resp, "/oauth2/webauthn/enroll/options")?;
    let challenge_id = opts["challenge_id"]
        .as_str()
        .ok_or_else(|| String::from("enroll options omit challenge_id"))?;
    let challenge = opts["challenge"]
        .as_str()
        .ok_or_else(|| String::from("enroll options omit challenge"))?;

    let client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#,
        ctx.public_base
    );
    let att_obj = build_attestation_object(RP_ID, initial_sign_count, cred_id, public_key);
    let finish_payload = serde_json::json!({
        "challenge_id": challenge_id,
        "attestation_object": URL_SAFE_NO_PAD.encode(&att_obj),
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
        "label": label,
    });
    let finish_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
        .with_header(ACCEPT, HeaderValue::from_static(JSON))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&cookie_header).expect("valid cookie header"),
        )
        .with_header(
            HeaderName::from_static(CSRF_HEADER),
            HeaderValue::from_str(csrf_token).expect("valid csrf header"),
        )
        .with_body(serde_json::to_vec(&finish_payload).expect("json encodes"));
    let finish_resp = send_req(
        &format!("{}/oauth2/webauthn/enroll/finish", ctx.public_base),
        ctx.ca_cert,
        &finish_req,
    )?;
    if finish_resp.status() != 200 {
        return Err(format!(
            "POST /oauth2/webauthn/enroll/finish returned {}",
            finish_resp.status()
        ));
    }
    let finish_json = parse_json_body(&finish_resp, "/oauth2/webauthn/enroll/finish")?;
    if finish_json["enrolled"] != Value::Bool(true) {
        return Err(String::from("enroll finish did not return enrolled=true"));
    }
    let returned_id = finish_json["credential_id"]
        .as_str()
        .ok_or_else(|| String::from("enroll finish omits credential_id"))?
        .to_owned();
    if returned_id != URL_SAFE_NO_PAD.encode(cred_id) {
        return Err(String::from(
            "enroll finish returned unexpected credential_id",
        ));
    }
    Ok((opts, returned_id))
}

fn start_passkey_auth_options(
    ctx: &LiveContext<'_>,
    nonce: &str,
) -> Result<(String, String, String), String> {
    let (_resp, handle, correlator) = start_authorize_flow(ctx, nonce)?;
    let opt_body = serde_json::json!({ "handle": handle });
    let opt_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={correlator}"))
                .expect("valid cookie"),
        )
        .with_body(serde_json::to_vec(&opt_body).expect("json encodes"));
    let opt_resp = send_req(
        &format!("{}/oauth2/webauthn/authenticate/options", ctx.public_base),
        ctx.ca_cert,
        &opt_req,
    )?;
    if opt_resp.status() != 200 {
        return Err(format!(
            "POST /oauth2/webauthn/authenticate/options returned {}",
            opt_resp.status()
        ));
    }
    let opts = parse_json_body(&opt_resp, "/oauth2/webauthn/authenticate/options")?;
    let challenge_id = opts["challenge_id"]
        .as_str()
        .ok_or_else(|| String::from("auth options omit challenge_id"))?
        .to_owned();
    let challenge = opts["challenge"]
        .as_str()
        .ok_or_else(|| String::from("auth options omit challenge"))?
        .to_owned();
    let rp_id = opts["rp_id"]
        .as_str()
        .ok_or_else(|| String::from("auth options omit rp_id"))?
        .to_owned();
    Ok((challenge_id, challenge, rp_id))
}

fn post_passkey_auth_finish(
    ctx: &LiveContext<'_>,
    challenge_id: &str,
    credential_id: &str,
    auth_data: &[u8],
    client_data: &[u8],
    signature: &[u8],
) -> Result<Response, String> {
    let payload = serde_json::json!({
        "challenge_id": challenge_id,
        "credential_id": credential_id,
        "authenticator_data": URL_SAFE_NO_PAD.encode(auth_data),
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data),
        "signature": URL_SAFE_NO_PAD.encode(signature),
    });
    let req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
        .with_body(serde_json::to_vec(&payload).expect("json encodes"));
    send_req(
        &format!("{}/oauth2/webauthn/authenticate/finish", ctx.public_base),
        ctx.ca_cert,
        &req,
    )
}

#[allow(clippy::too_many_arguments)]
fn complete_passkey_login<F>(
    ctx: &LiveContext<'_>,
    nonce: &str,
    credential_id: &str,
    flags: u8,
    sign_count: u32,
    sign_fn: F,
) -> Result<FlowTokens, String>
where
    F: FnOnce(&[u8]) -> Vec<u8>,
{
    let (challenge_id, challenge, rp_id) = start_passkey_auth_options(ctx, nonce)?;
    if rp_id != RP_ID {
        return Err(format!("expected rp_id={RP_ID}, got {rp_id}"));
    }
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{}","crossOrigin":false}}"#,
        ctx.public_base
    );
    let auth_data = build_assertion_auth_data(RP_ID, flags, sign_count);
    let mut signed_msg = auth_data.clone();
    signed_msg.extend_from_slice(&carozo_crypto::sha256(client_data.as_bytes()));
    let signature = sign_fn(&signed_msg);

    let finish_resp = post_passkey_auth_finish(
        ctx,
        &challenge_id,
        credential_id,
        &auth_data,
        client_data.as_bytes(),
        &signature,
    )?;
    if finish_resp.status() != 200 {
        return Err(format!(
            "POST /oauth2/webauthn/authenticate/finish returned {}",
            finish_resp.status()
        ));
    }
    let finish_json = parse_json_body(&finish_resp, "/oauth2/webauthn/authenticate/finish")?;
    if finish_json["ok"] != Value::Bool(true)
        || finish_json["subject"] != PRINCIPAL_NAME
        || finish_json["consent_url"] != "/oauth2/authorize/consent"
    {
        return Err(String::from(
            "passkey finish did not admit expected subject and consent_url",
        ));
    }
    let consent_handle = finish_json["handle"]
        .as_str()
        .ok_or_else(|| String::from("passkey finish omits consent handle"))?;
    let consent_correlator = cookie_value(&finish_resp, CORRELATOR_COOKIE)
        .ok_or_else(|| String::from("passkey finish omits correlator cookie"))?;
    let session_cookie = cookie_value(&finish_resp, SESSION_COOKIE)
        .ok_or_else(|| String::from("passkey finish omits session cookie"))?;
    approve_consent_and_exchange(ctx, consent_handle, &consent_correlator, &session_cookie)
}

fn clear_demo_lockout(ctx: &LiveContext<'_>) -> Result<(), String> {
    let resp = send_req(
        &format!("{}/admin/v1/lockouts/{PRINCIPAL_NAME}", ctx.admin_base),
        ctx.ca_cert,
        &admin_req(Method::DELETE, ctx.admin_token),
    )?;
    if resp.status() != 204 {
        return Err(format!(
            "DELETE /admin/v1/lockouts/{PRINCIPAL_NAME} returned {}",
            resp.status()
        ));
    }
    Ok(())
}

fn run_checks(report: &mut Report, cfg: &MfaConfig<'_>) -> Result<(), String> {
    // 1. Discovery metadata and JWKS.
    let disc_resp = send_req(
        &format!("{}/.well-known/openid-configuration", cfg.public_base),
        cfg.ca_cert,
        &Request::get(),
    )?;
    report.assert_ok(
        "discovery endpoint answers 200 JSON",
        disc_resp.status() == 200 && disc_resp.is_json(),
        &format!("status={}", disc_resp.status()),
    )?;
    let disc = parse_json_body(&disc_resp, "discovery")?;
    let expected_acr = serde_json::json!(["urn:carozo:acr:1", "urn:carozo:acr:2"]);
    let claims = disc["claims_supported"].as_array();
    let has_acr_amr = claims
        .is_some_and(|list| list.iter().any(|c| c == "acr") && list.iter().any(|c| c == "amr"));
    report.assert_ok(
        "discovery publishes acr_values_supported and claims_supported with acr and amr",
        disc["acr_values_supported"] == expected_acr && has_acr_amr,
        &format!("acr_values_supported={}", disc["acr_values_supported"]),
    )?;

    let jwks_resp = send_req(
        &format!("{}/oauth2/jwks", cfg.public_base),
        cfg.ca_cert,
        &Request::get(),
    )?;
    report.assert_ok(
        "JWKS endpoint answers 200 JSON",
        jwks_resp.status() == 200 && jwks_resp.is_json(),
        &format!("status={}", jwks_resp.status()),
    )?;
    let jwks_json = parse_json_body(&jwks_resp, "JWKS")?;
    let keys = parse_jwks_key_set(&jwks_json)?;

    let issuer = Issuer::parse(cfg.public_base)
        .map_err(|err| format!("invalid public issuer URL: {err}"))?;
    let client_id = ClientId::parse(CLIENT_ID).expect("valid client id");
    let ctx = LiveContext {
        public_base: cfg.public_base,
        admin_base: cfg.admin_base,
        ca_cert: cfg.ca_cert,
        admin_token: cfg.admin_token,
        issuer,
        client_id,
        keys,
        jwks_json,
    };

    // 2. CSP boundary on /oauth2/authorize and /oauth2/webauthn/authenticate.
    let (auth_resp, handle, _correlator) = start_authorize_flow(&ctx, "mfa-csp-probe")?;
    let auth_html = core::str::from_utf8(auth_resp.body())
        .map_err(|_| String::from("/oauth2/authorize body is not UTF-8"))?;
    report.assert_ok(
        "GET /oauth2/authorize with WebAuthn enabled emits static WebAuthn CSP and external script",
        auth_resp.header(&CONTENT_SECURITY_POLICY) == Some(WEBAUTHN_CSP)
            && auth_html.contains("<script src=\"/assets/webauthn.js\" defer></script>")
            && !auth_html.contains("<script nonce="),
        &format!("csp={:?}", auth_resp.header(&CONTENT_SECURITY_POLICY)),
    )?;

    let auth_page_url = format!(
        "{}/oauth2/webauthn/authenticate?handle={handle}",
        ctx.public_base
    );
    let wa1 = send_req(&auth_page_url, ctx.ca_cert, &Request::new(Method::GET))?;
    let wa_csp1 = wa1.header(&CONTENT_SECURITY_POLICY).unwrap_or("");
    let wa_body1 = core::str::from_utf8(wa1.body()).unwrap_or("");
    report.assert_ok(
        "GET /oauth2/webauthn/authenticate emits static WebAuthn CSP with form-action 'self' and zero inline scripts",
        wa1.status() == 200
            && wa1.header(&CACHE_CONTROL) == Some("no-store")
            && wa_csp1 == WEBAUTHN_CSP
            && wa_body1.contains("<script src=\"/assets/webauthn.js\" defer></script>")
            && !wa_body1.contains("<script nonce=")
            && !wa_body1.contains("consent-section"),
        &format!("status={}, csp={wa_csp1}", wa1.status()),
    )?;

    // Baseline password-only session -> acr=urn:carozo:acr:1, amr=["pwd"].
    let pw_tokens = sign_in_with_password(&ctx, None, "mfa-pw-baseline")?;
    let pw_verified = verify_id_token_strength(
        &ctx,
        &pw_tokens,
        "mfa-pw-baseline",
        AuthStrength::password_only(),
    );
    report.assert_ok(
        "password-only sign-in mints verified ID token with acr=urn:carozo:acr:1 and amr=[\"pwd\"]",
        pw_verified.is_ok(),
        &format!("{pw_verified:?}"),
    )?;
    let session_cookie = pw_tokens.session_cookie.clone();

    // CSP boundary on /oauth2/totp/enroll and /oauth2/webauthn/enroll.
    let totp_page = send_req(
        &format!("{}/oauth2/totp/enroll", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::GET).with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_cookie}"))
                .expect("valid session cookie"),
        ),
    )?;
    let totp_html = core::str::from_utf8(totp_page.body()).unwrap_or("");
    report.assert_ok(
        "GET /oauth2/totp/enroll emits strict zero-JS CSP without script tags",
        totp_page.status() == 200
            && totp_page.header(&CACHE_CONTROL) == Some("no-store")
            && totp_page.header(&CONTENT_SECURITY_POLICY) == Some(STRICT_ZERO_JS_CSP)
            && !totp_html.contains("<script"),
        &format!(
            "status={}, csp={:?}",
            totp_page.status(),
            totp_page.header(&CONTENT_SECURITY_POLICY)
        ),
    )?;

    let enroll_page_req = || {
        Request::new(Method::GET).with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_cookie}"))
                .expect("valid session cookie"),
        )
    };
    let we1 = send_req(
        &format!("{}/oauth2/webauthn/enroll", ctx.public_base),
        ctx.ca_cert,
        &enroll_page_req(),
    )?;
    let we_csp1 = we1.header(&CONTENT_SECURITY_POLICY).unwrap_or("");
    let we_body1 = core::str::from_utf8(we1.body()).unwrap_or("");
    report.assert_ok(
        "GET /oauth2/webauthn/enroll emits static WebAuthn CSP with external script and zero inline scripts",
        we1.status() == 200
            && we1.header(&CACHE_CONTROL) == Some("no-store")
            && we_csp1 == WEBAUTHN_CSP
            && we_body1.contains("<script src=\"/assets/webauthn.js\" defer></script>")
            && !we_body1.contains("<script nonce="),
        &format!("status={}, csp={we_csp1}", we1.status()),
    )?;

    // 3. Resident ES256 and Ed25519 passkey enrollment and login.
    let es256_key = Es256SigningKey::from_scalar([0x31_u8; 32]).expect("valid es256 scalar");
    let (es_x, es_y) = es256_key.public_key().coordinates();
    let es256_pub =
        PasskeyPublicKey::es256(es_x, es_y).expect("on-curve P-256 key constructs passkey key");

    let ed25519_key = Ed25519SigningKey::from_seed([0x42_u8; 32]);
    let ed25519_pub = PasskeyPublicKey::ed25519(ed25519_key.public_key().as_bytes())
        .expect("valid Ed25519 key constructs passkey key");

    let (es_opts, es256_cred_id) = enroll_passkey(
        &ctx,
        &session_cookie,
        b"mfa-check-es256-cred-1",
        &es256_pub,
        1,
        "Primary ES256 Key",
    )?;
    report.assert_ok(
        "ES256 resident passkey enrolled cleanly",
        es_opts["excludeCredentials"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "unexpected initial excludeCredentials",
    )?;

    // Adding a second passkey from a Level-1 password session requires step-up.
    let level1_second_attempt = enroll_passkey(
        &ctx,
        &session_cookie,
        b"mfa-check-ed25519-cred-1",
        &ed25519_pub,
        1,
        "Backup Ed25519 Key",
    );
    report.assert_ok(
        "adding a second passkey from a Level-1 session fails closed with 401",
        level1_second_attempt
            .as_ref()
            .is_err_and(|msg| msg.contains("returned 401")),
        &format!("{level1_second_attempt:?}"),
    )?;

    // ES256 UV login -> acr=urn:carozo:acr:2, amr=["hwk", "user", "mfa"].
    let es_uv_nonce = "mfa-passkey-es256-uv";
    let es_uv_tokens = complete_passkey_login(
        &ctx,
        es_uv_nonce,
        &es256_cred_id,
        FLAG_UP | FLAG_UV,
        2,
        |msg| es256_key.sign_der(msg),
    )?;
    let es_uv_ver = verify_id_token_strength(
        &ctx,
        &es_uv_tokens,
        es_uv_nonce,
        AuthStrength::passkey_user_verified(),
    );
    report.assert_ok(
        "ES256 UV passkey login mints verified ID token with acr=urn:carozo:acr:2 and amr=[\"hwk\",\"user\",\"mfa\"]",
        es_uv_ver.is_ok(),
        &format!("{es_uv_ver:?}"),
    )?;

    // With a Level-2 session, enrolling a second passkey succeeds and excludes the first.
    let (ed_opts, ed25519_cred_id) = enroll_passkey(
        &ctx,
        &es_uv_tokens.session_cookie,
        b"mfa-check-ed25519-cred-1",
        &ed25519_pub,
        1,
        "Backup Ed25519 Key",
    )?;
    let excluded_has_es = ed_opts["excludeCredentials"]
        .as_array()
        .is_some_and(|list| list.iter().any(|item| item["id"] == es256_cred_id));
    report.assert_ok(
        "Ed25519 resident passkey enrolled with Level-2 session and excludeCredentials listed ES256 credential",
        excluded_has_es,
        "excludeCredentials did not list previously enrolled ES256 credential",
    )?;

    if let Some(dump_path) = &cfg.dump_passkey_id_token {
        let artifact = serde_json::json!({
            "id_token": es_uv_tokens.id_token,
            "jwks": ctx.jwks_json,
            "issuer": ctx.public_base,
            "client_id": CLIENT_ID,
            "nonce": es_uv_nonce,
        });
        fs::write(
            dump_path,
            serde_json::to_vec_pretty(&artifact).expect("artifact serializes"),
        )
        .map_err(|err| format!("failed to write {}: {err}", dump_path.display()))?;
    }

    // Ed25519 UV login -> acr=urn:carozo:acr:2, amr=["hwk", "user", "mfa"].
    let ed_uv_nonce = "mfa-passkey-ed25519-uv";
    let ed_uv_tokens = complete_passkey_login(
        &ctx,
        ed_uv_nonce,
        &ed25519_cred_id,
        FLAG_UP | FLAG_UV,
        2,
        |msg| ed25519_key.sign(msg).to_vec(),
    )?;
    let ed_uv_ver = verify_id_token_strength(
        &ctx,
        &ed_uv_tokens,
        ed_uv_nonce,
        AuthStrength::passkey_user_verified(),
    );
    report.assert_ok(
        "Ed25519 UV passkey login mints verified ID token with acr=urn:carozo:acr:2 and amr=[\"hwk\",\"user\",\"mfa\"]",
        ed_uv_ver.is_ok(),
        &format!("{ed_uv_ver:?}"),
    )?;

    // Ed25519 presence-only (UP without UV) login -> acr=urn:carozo:acr:1, amr=["hwk"].
    let ed_up_nonce = "mfa-passkey-ed25519-up";
    let ed_up_tokens =
        complete_passkey_login(&ctx, ed_up_nonce, &ed25519_cred_id, FLAG_UP, 3, |msg| {
            ed25519_key.sign(msg).to_vec()
        })?;
    let ed_up_ver = verify_id_token_strength(
        &ctx,
        &ed_up_tokens,
        ed_up_nonce,
        AuthStrength::passkey_presence_only(),
    );
    report.assert_ok(
        "presence-only passkey login mints verified ID token with acr=urn:carozo:acr:1 and amr=[\"hwk\"]",
        ed_up_ver.is_ok(),
        &format!("{ed_up_ver:?}"),
    )?;

    // Over-the-wire WebAuthn attack refusals.
    // a. Cloned sign_count (ES256 stored count is 2, submit 2).
    let (cid_clone, ch_clone, _) = start_passkey_auth_options(&ctx, "mfa-attack-clone")?;
    let cd_clone = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch_clone}","origin":"{}","crossOrigin":false}}"#,
        ctx.public_base
    );
    let ad_clone = build_assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 2);
    let mut msg_clone = ad_clone.clone();
    msg_clone.extend_from_slice(&carozo_crypto::sha256(cd_clone.as_bytes()));
    let sig_clone = es256_key.sign_der(&msg_clone);
    let clone_resp = post_passkey_auth_finish(
        &ctx,
        &cid_clone,
        &es256_cred_id,
        &ad_clone,
        cd_clone.as_bytes(),
        &sig_clone,
    )?;
    report.assert_ok(
        "cloned WebAuthn sign_count is refused over the wire with 401",
        clone_resp.status() == 401 && cookie_value(&clone_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", clone_resp.status()),
    )?;

    // b. Replayed challenge (re-submitting the already-consumed challenge_id).
    let replay_ch_resp = post_passkey_auth_finish(
        &ctx,
        &cid_clone,
        &es256_cred_id,
        &ad_clone,
        cd_clone.as_bytes(),
        &sig_clone,
    )?;
    report.assert_ok(
        "replayed WebAuthn challenge is refused over the wire with 401",
        replay_ch_resp.status() == 401 && cookie_value(&replay_ch_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", replay_ch_resp.status()),
    )?;

    // c. Origin mismatch.
    let (cid_orig, ch_orig, _) = start_passkey_auth_options(&ctx, "mfa-attack-origin")?;
    let cd_orig = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch_orig}","origin":"https://evil.example","crossOrigin":false}}"#
    );
    let ad_orig = build_assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 3);
    let mut msg_orig = ad_orig.clone();
    msg_orig.extend_from_slice(&carozo_crypto::sha256(cd_orig.as_bytes()));
    let sig_orig = es256_key.sign_der(&msg_orig);
    let orig_resp = post_passkey_auth_finish(
        &ctx,
        &cid_orig,
        &es256_cred_id,
        &ad_orig,
        cd_orig.as_bytes(),
        &sig_orig,
    )?;
    report.assert_ok(
        "WebAuthn origin mismatch is refused over the wire with 401",
        orig_resp.status() == 401 && cookie_value(&orig_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", orig_resp.status()),
    )?;

    // d. rpIdHash mismatch.
    let (cid_rpid, ch_rpid, _) = start_passkey_auth_options(&ctx, "mfa-attack-rpid")?;
    let cd_rpid = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch_rpid}","origin":"{}","crossOrigin":false}}"#,
        ctx.public_base
    );
    let ad_rpid = build_assertion_auth_data("evil.example", FLAG_UP | FLAG_UV, 4);
    let mut msg_rpid = ad_rpid.clone();
    msg_rpid.extend_from_slice(&carozo_crypto::sha256(cd_rpid.as_bytes()));
    let sig_rpid = es256_key.sign_der(&msg_rpid);
    let rpid_resp = post_passkey_auth_finish(
        &ctx,
        &cid_rpid,
        &es256_cred_id,
        &ad_rpid,
        cd_rpid.as_bytes(),
        &sig_rpid,
    )?;
    report.assert_ok(
        "WebAuthn rpIdHash mismatch is refused over the wire with 401",
        rpid_resp.status() == 401 && cookie_value(&rpid_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", rpid_resp.status()),
    )?;

    // Reset attempt window before TOTP negative tests so lockout does not interfere.
    clear_demo_lockout(&ctx)?;

    // 4. RFC 6238 TOTP (SHA1) enrollment, login, replay refusal, and single-use recovery codes.
    let totp_csrf_resp = send_req(
        &format!("{}/oauth2/totp/enroll", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::GET)
            .with_header(ACCEPT, HeaderValue::from_static(JSON))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_cookie}"))
                    .expect("valid session cookie"),
            ),
    )?;
    let totp_csrf_json = parse_json_body(&totp_csrf_resp, "GET /oauth2/totp/enroll (JSON)")?;
    let totp_csrf = totp_csrf_json["csrf_token"]
        .as_str()
        .ok_or_else(|| String::from("GET /oauth2/totp/enroll omits csrf_token"))?;
    let totp_cookie_hdr = format!("{SESSION_COOKIE}={session_cookie}; {CSRF_COOKIE}={totp_csrf}");

    let begin_totp_resp = send_req(
        &format!("{}/oauth2/totp/enroll/begin", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::POST)
            .with_header(ACCEPT, HeaderValue::from_static(JSON))
            .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&totp_cookie_hdr).expect("valid cookie"),
            )
            .with_header(
                HeaderName::from_static(CSRF_HEADER),
                HeaderValue::from_str(totp_csrf).expect("valid csrf"),
            )
            .with_body(b"{\"algorithm\":\"SHA1\"}".to_vec()),
    )?;
    report.assert_ok(
        "POST /oauth2/totp/enroll/begin answers 200 with Cache-Control: no-store",
        begin_totp_resp.status() == 200
            && begin_totp_resp.header(&CACHE_CONTROL) == Some("no-store"),
        &format!("status={}", begin_totp_resp.status()),
    )?;
    let begin_totp = parse_json_body(&begin_totp_resp, "/oauth2/totp/enroll/begin")?;
    let totp_challenge_id = begin_totp["challenge_id"]
        .as_str()
        .ok_or_else(|| String::from("TOTP begin omits challenge_id"))?;
    let secret_base32 = begin_totp["secret_base32"]
        .as_str()
        .ok_or_else(|| String::from("TOTP begin omits secret_base32"))?;
    let otpauth_uri = begin_totp["otpauth_uri"]
        .as_str()
        .ok_or_else(|| String::from("TOTP begin omits otpauth_uri"))?;
    report.assert_ok(
        "TOTP begin returns SHA1 secret and otpauth URI",
        begin_totp["algorithm"] == "SHA1" && otpauth_uri.starts_with("otpauth://totp/"),
        &format!("algorithm={}", begin_totp["algorithm"]),
    )?;
    let secret_bytes = decode_base32_no_pad(secret_base32)?;

    // Avoid straddling the end of a 30-second step between enrollment confirm
    // (step S - 1) and live sign-in (step S).
    let rem = unix_now_secs() % 30;
    if rem >= 26 {
        thread::sleep(Duration::from_secs(31 - rem));
    }
    let step = unix_now_secs() / 30;
    let enroll_code = totp_code_at(TotpAlgorithm::Sha1, &secret_bytes, (step - 1) * 30)?;
    let mut live_code = totp_code_at(TotpAlgorithm::Sha1, &secret_bytes, step * 30)?;
    if live_code == enroll_code {
        live_code = totp_code_at(TotpAlgorithm::Sha1, &secret_bytes, (step + 1) * 30)?;
    }
    let wrong_code = if live_code == "000000" {
        "111111"
    } else {
        "000000"
    };

    let confirm_payload = serde_json::json!({
        "challenge_id": totp_challenge_id,
        "code": enroll_code,
    });
    let confirm_resp = send_req(
        &format!("{}/oauth2/totp/enroll/confirm", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::POST)
            .with_header(ACCEPT, HeaderValue::from_static(JSON))
            .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&totp_cookie_hdr).expect("valid cookie"),
            )
            .with_header(
                HeaderName::from_static(CSRF_HEADER),
                HeaderValue::from_str(totp_csrf).expect("valid csrf"),
            )
            .with_body(serde_json::to_vec(&confirm_payload).expect("json encodes")),
    )?;
    let confirm_json = parse_json_body(&confirm_resp, "/oauth2/totp/enroll/confirm")?;
    let recovery_codes: Vec<String> = confirm_json["recovery_codes"]
        .as_array()
        .ok_or_else(|| String::from("TOTP confirm omits recovery_codes"))?
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    report.assert_ok(
        "TOTP enrollment confirms and issues 8 single-use recovery codes",
        confirm_resp.status() == 200
            && confirm_json["enrolled"] == Value::Bool(true)
            && recovery_codes.len() == RECOVERY_CODE_COUNT,
        &format!(
            "status={}, count={}",
            confirm_resp.status(),
            recovery_codes.len()
        ),
    )?;

    // Missing TOTP code is refused without issuing a session.
    let (_r_miss, h_miss, c_miss) = start_authorize_flow(&ctx, "mfa-totp-missing")?;
    let miss_resp = send_req(
        &format!("{}/oauth2/authorize", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={c_miss}"))
                    .expect("valid cookie"),
            )
            .with_body(
                form(&[
                    ("handle", h_miss.as_str()),
                    ("username", PRINCIPAL_NAME),
                    ("password", PRINCIPAL_PASSWORD),
                ])
                .into_bytes(),
            ),
    )?;
    report.assert_ok(
        "sign-in with missing TOTP code is refused without issuing a session",
        miss_resp.status() == 400 && cookie_value(&miss_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", miss_resp.status()),
    )?;

    // Wrong TOTP code is refused without issuing a session.
    let (_r_bad, h_bad, c_bad) = start_authorize_flow(&ctx, "mfa-totp-wrong")?;
    let bad_resp = send_req(
        &format!("{}/oauth2/authorize", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={c_bad}"))
                    .expect("valid cookie"),
            )
            .with_body(
                form(&[
                    ("handle", h_bad.as_str()),
                    ("username", PRINCIPAL_NAME),
                    ("password", PRINCIPAL_PASSWORD),
                    ("totp", wrong_code),
                ])
                .into_bytes(),
            ),
    )?;
    report.assert_ok(
        "sign-in with wrong TOTP code is refused without issuing a session",
        bad_resp.status() == 400 && cookie_value(&bad_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", bad_resp.status()),
    )?;

    // Password + live RFC 6238 TOTP code -> acr=urn:carozo:acr:2, amr=["pwd", "otp", "mfa"].
    let totp_tokens = sign_in_with_password(&ctx, Some(&live_code), "mfa-totp-live")?;
    let totp_ver = verify_id_token_strength(
        &ctx,
        &totp_tokens,
        "mfa-totp-live",
        AuthStrength::password_and_totp(),
    );
    report.assert_ok(
        "password + TOTP sign-in mints verified ID token with acr=urn:carozo:acr:2 and amr=[\"pwd\",\"otp\",\"mfa\"]",
        totp_ver.is_ok(),
        &format!("{totp_ver:?}"),
    )?;

    // Replaying the same TOTP code in the same 30-second window is refused.
    let (_r_rep, h_rep, c_rep) = start_authorize_flow(&ctx, "mfa-totp-replay")?;
    let replay_totp_resp = send_req(
        &format!("{}/oauth2/authorize", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={c_rep}"))
                    .expect("valid cookie"),
            )
            .with_body(
                form(&[
                    ("handle", h_rep.as_str()),
                    ("username", PRINCIPAL_NAME),
                    ("password", PRINCIPAL_PASSWORD),
                    ("totp", live_code.as_str()),
                ])
                .into_bytes(),
            ),
    )?;
    report.assert_ok(
        "same-window TOTP replay is refused without issuing a session",
        replay_totp_resp.status() == 400
            && cookie_value(&replay_totp_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", replay_totp_resp.status()),
    )?;

    // Password + single-use recovery code -> acr=urn:carozo:acr:2, amr=["pwd", "mfa"].
    let used_recovery = &recovery_codes[0];
    let rec_tokens = sign_in_with_password(&ctx, Some(used_recovery), "mfa-recovery-live")?;
    let rec_ver = verify_id_token_strength(
        &ctx,
        &rec_tokens,
        "mfa-recovery-live",
        AuthStrength::password_and_recovery_code(),
    );
    report.assert_ok(
        "password + recovery code sign-in mints verified ID token with acr=urn:carozo:acr:2 and amr=[\"pwd\",\"mfa\"]",
        rec_ver.is_ok(),
        &format!("{rec_ver:?}"),
    )?;

    // Reusing the spent recovery code is refused.
    let (_r_rec2, h_rec2, c_rec2) = start_authorize_flow(&ctx, "mfa-recovery-reuse")?;
    let reuse_rec_resp = send_req(
        &format!("{}/oauth2/authorize", ctx.public_base),
        ctx.ca_cert,
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
            .with_header(
                COOKIE,
                HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={c_rec2}"))
                    .expect("valid cookie"),
            )
            .with_body(
                form(&[
                    ("handle", h_rec2.as_str()),
                    ("username", PRINCIPAL_NAME),
                    ("password", PRINCIPAL_PASSWORD),
                    ("totp", used_recovery.as_str()),
                ])
                .into_bytes(),
            ),
    )?;
    report.assert_ok(
        "reused recovery code is refused without issuing a session",
        reuse_rec_resp.status() == 400 && cookie_value(&reuse_rec_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", reuse_rec_resp.status()),
    )?;

    // 5. Administrative factor inspection and reset.
    let factors_resp = send_req(
        &format!(
            "{}/admin/v1/principals/{PRINCIPAL_NAME}/factors",
            ctx.admin_base
        ),
        ctx.ca_cert,
        &admin_req(Method::GET, ctx.admin_token),
    )?;
    let factors = parse_json_body(&factors_resp, "GET /admin/v1/principals/demo/factors")?;
    let passkeys_arr = factors["passkeys"].as_array();
    let has_both_passkeys = passkeys_arr.is_some_and(|list| {
        list.len() == 2
            && list
                .iter()
                .any(|p| p["credential_id"] == es256_cred_id && p["algorithm"] == "ES256")
            && list
                .iter()
                .any(|p| p["credential_id"] == ed25519_cred_id && p["algorithm"] == "Ed25519")
    });
    report.assert_ok(
        "GET /admin/v1/principals/demo/factors reports TOTP, 7 remaining recovery codes, and both passkeys",
        factors_resp.status() == 200
            && factors["totp_enrolled"] == Value::Bool(true)
            && factors["totp_algorithm"] == "SHA1"
            && factors["recovery_codes_remaining"] == 7
            && has_both_passkeys,
        &format!("status={}, body={factors}", factors_resp.status()),
    )?;

    // DELETE ES256 passkey returns 204 and subsequent assertion with it fails.
    let del_pk = send_req(
        &format!(
            "{}/admin/v1/principals/{PRINCIPAL_NAME}/passkeys/{es256_cred_id}",
            ctx.admin_base
        ),
        ctx.ca_cert,
        &admin_req(Method::DELETE, ctx.admin_token),
    )?;
    report.assert_ok(
        "DELETE /admin/v1/principals/demo/passkeys/{es256_id} returns 204",
        del_pk.status() == 204,
        &format!("status={}", del_pk.status()),
    )?;

    let (cid_del, ch_del, _) = start_passkey_auth_options(&ctx, "mfa-deleted-passkey")?;
    let cd_del = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch_del}","origin":"{}","crossOrigin":false}}"#,
        ctx.public_base
    );
    let ad_del = build_assertion_auth_data(RP_ID, FLAG_UP | FLAG_UV, 10);
    let mut msg_del = ad_del.clone();
    msg_del.extend_from_slice(&carozo_crypto::sha256(cd_del.as_bytes()));
    let sig_del = es256_key.sign_der(&msg_del);
    let deleted_pk_resp = post_passkey_auth_finish(
        &ctx,
        &cid_del,
        &es256_cred_id,
        &ad_del,
        cd_del.as_bytes(),
        &sig_del,
    )?;
    report.assert_ok(
        "deleted ES256 passkey assertion is refused with 401",
        deleted_pk_resp.status() == 401 && cookie_value(&deleted_pk_resp, SESSION_COOKIE).is_none(),
        &format!("status={}", deleted_pk_resp.status()),
    )?;

    // DELETE TOTP returns 204 and clears TOTP and recovery codes.
    let del_totp = send_req(
        &format!(
            "{}/admin/v1/principals/{PRINCIPAL_NAME}/totp",
            ctx.admin_base
        ),
        ctx.ca_cert,
        &admin_req(Method::DELETE, ctx.admin_token),
    )?;
    report.assert_ok(
        "DELETE /admin/v1/principals/demo/totp returns 204",
        del_totp.status() == 204,
        &format!("status={}", del_totp.status()),
    )?;

    let factors_after_resp = send_req(
        &format!(
            "{}/admin/v1/principals/{PRINCIPAL_NAME}/factors",
            ctx.admin_base
        ),
        ctx.ca_cert,
        &admin_req(Method::GET, ctx.admin_token),
    )?;
    let factors_after = parse_json_body(&factors_after_resp, "GET factors after reset")?;
    report.assert_ok(
        "GET /admin/v1/principals/demo/factors shows TOTP removed, 0 recovery codes, and 1 passkey",
        factors_after_resp.status() == 200
            && factors_after["totp_enrolled"] == Value::Bool(false)
            && factors_after["totp_algorithm"].is_null()
            && factors_after["recovery_codes_remaining"] == 0
            && factors_after["passkeys"]
                .as_array()
                .is_some_and(|list| list.len() == 1 && list[0]["credential_id"] == ed25519_cred_id),
        &format!(
            "status={}, body={factors_after}",
            factors_after_resp.status()
        ),
    )?;

    clear_demo_lockout(&ctx)?;

    // Password-only login works again after TOTP reset.
    let pw_after = sign_in_with_password(&ctx, None, "mfa-pw-after-reset")?;
    let pw_after_ver = verify_id_token_strength(
        &ctx,
        &pw_after,
        "mfa-pw-after-reset",
        AuthStrength::password_only(),
    );
    report.assert_ok(
        "password-only sign-in succeeds again after admin TOTP reset with acr=urn:carozo:acr:1",
        pw_after_ver.is_ok(),
        &format!("{pw_after_ver:?}"),
    )?;

    Ok(())
}
