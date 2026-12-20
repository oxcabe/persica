//! Operational administration, key rotation, lockout, and metrics verification
//! suite.
//!
//! This module exercises the isolated `[admin]` listener, Bearer
//! authentication, zero-CORS enforcement, runtime client and principal
//! registration without redeploying, dynamic discovery scope updates, failed
//! and successful authentication audit records via `/admin/v1/audit`, live key
//! staging, promotion, and retention refusal via `/admin/v1/keys/*`, lockout
//! triggering and administrative unlock via `/admin/v1/lockouts/{name}`, and
//! strict Prometheus `0.0.4` `/metrics` exposition parsing.
//!
//! # Security Invariant
//!
//! Trusts only the explicit certificate path passed by the caller, follows no
//! redirects, and omits tokens, cookies, and secrets from returned errors.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
use http::Method;
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderValue,
    LOCATION, ORIGIN, SET_COOKIE, WWW_AUTHENTICATE,
};
use serde_json::Value;

use crate::scan::{self, form, parameter};
use crate::wire::{self, Request, Response};

/// Configuration for running the operational verification suite.
///
/// # Security Invariant
///
/// Carries the explicit CA trust anchor and administrative Bearer token used
/// exclusively against the configured `[admin]` listener.
#[derive(Clone, Copy, Debug)]
pub struct OperationsConfig<'a> {
    /// The public listener origin URL.
    pub public_base: &'a str,
    /// The isolated administrative listener origin URL.
    pub admin_base: &'a str,
    /// Path to the PEM-encoded CA certificate trusted for TLS 1.3 connections.
    pub trust_cert: &'a Path,
    /// Administrative Bearer token accepted by the `[admin]` listener.
    pub admin_token: &'a str,
    /// Optional replacement signing key identifier to stage and promote live.
    pub rotate_kid: Option<&'a str>,
    /// Number of failed password attempts that trigger principal lockout.
    pub lockout_max: u32,
    /// Whether temporary runtime entities stay registered after verification.
    pub keep_entities: bool,
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";
const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";
const SESSION_COOKIE: &str = "__Host-persica-session";

/// Committed development fixture PHC verifier for `"demo-password-for-development"`.
const OPS_PRINCIPAL_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";
const OPS_PRINCIPAL_PASSWORD: &str = "demo-password-for-development";

const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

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

/// Runs the operational verification suite against a running server.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Sends the administrative Bearer token exclusively to `cfg.admin_base` while
/// trusting only `cfg.trust_cert`.
///
/// # Errors
///
/// Returns an error string when any administrative, audit, key-rotation,
/// lockout, or Prometheus metrics assertion fails.
pub fn run(cfg: &OperationsConfig<'_>) -> Result<usize, String> {
    let public_base = cfg.public_base.trim_end_matches('/');
    let admin_base = cfg.admin_base.trim_end_matches('/');
    let mut report = Report::new();
    run_operations(
        &mut report,
        public_base,
        admin_base,
        cfg.trust_cert,
        cfg.admin_token,
        cfg.rotate_kid,
        cfg.lockout_max,
        cfg.keep_entities,
    )?;
    Ok(report.assertions)
}

/// Mints deterministic mode-`0600` ES256 (`es256-ops-1.pem`) and Ed25519
/// (`ed25519-ops-2.pem`) PKCS#8 keys in `dir` for operational rotation tests.
///
/// # Security Invariant
///
/// Writes test-only signing keys with `0600` permissions on Unix platforms so
/// that server key-file permission guards accept them.
///
/// # Errors
///
/// Returns an error string when directory creation, key encoding, file writing,
/// or permission updates fail.
pub fn mint_keys(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create dir: {e}"))?;
    let es256 = Es256SigningKey::from_scalar([0x51u8; 32])
        .map_err(|e| format!("es256: {e}"))?
        .to_pkcs8_pem()
        .map_err(|e| format!("es256 pem: {e}"))?;
    let ed25519 = Ed25519SigningKey::from_seed([0x62u8; 32])
        .to_pkcs8_pem()
        .map_err(|e| format!("ed25519 pem: {e}"))?;

    for (name, pem) in [
        ("es256-ops-1.pem", es256.as_str()),
        ("ed25519-ops-2.pem", ed25519.as_str()),
    ] {
        let path = dir.join(name);
        fs::write(&path, pem).map_err(|e| format!("write {name}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {name}: {e}"))?;
        }
    }
    Ok(())
}

fn send_req(url_str: &str, cert: &Path, request: &Request) -> Result<Response, String> {
    wire::send(url_str, Some(cert), request).map_err(|e| format!("request {url_str} failed: {e}"))
}

fn admin_req(method: Method, token: &str) -> Request {
    Request::new(method).with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("valid auth header"),
    )
}

fn admin_json_req(method: Method, token: &str, body: &Value) -> Request {
    admin_req(method, token)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
        .with_body(serde_json::to_vec(body).expect("json body"))
}

fn cookie_value(resp: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    resp.header_values(&SET_COOKIE).find_map(|raw| {
        let rest = raw.strip_prefix(&prefix)?;
        let value = rest.split(';').next()?;
        Some(value.to_owned())
    })
}

fn decode_jwt_header(jwt: &str) -> Result<Value, String> {
    let part = jwt.split('.').next().ok_or("jwt missing header")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|e| format!("jwt header b64: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("jwt header json: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn run_operations(
    report: &mut Report,
    public_base: &str,
    admin_base: &str,
    cert: &Path,
    admin_token: &str,
    rotate_kid: Option<&str>,
    lockout_max: u32,
    keep_entities: bool,
) -> Result<(), String> {
    // 1. Surface isolation: public listener refuses /admin/v1/* and /metrics with 404.
    for hidden in ["/admin/v1/clients", "/admin/v1/audit", "/metrics"] {
        let resp = send_req(&format!("{public_base}{hidden}"), cert, &Request::get())?;
        report.assert_ok(
            &format!("public listener returns 404 for {hidden}"),
            resp.status() == 404,
            &format!("got {}", resp.status()),
        )?;
    }

    // 2. Admin auth, zero CORS, traversal refusal, unknown field refusal.
    let unauth = send_req(
        &format!("{admin_base}/admin/v1/clients"),
        cert,
        &Request::new(Method::GET)
            .with_header(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173")),
    )?;
    report.assert_ok(
        "admin listener returns 401 with WWW-Authenticate and zero CORS when unauthenticated",
        unauth.status() == 401
            && unauth.header(&WWW_AUTHENTICATE).is_some()
            && unauth.header(&ACCESS_CONTROL_ALLOW_ORIGIN).is_none()
            && unauth.header(&CACHE_CONTROL) == Some("no-store"),
        &format!("status={}", unauth.status()),
    )?;

    let wrong = send_req(
        &format!("{admin_base}/admin/v1/clients"),
        cert,
        &admin_req(Method::GET, "wrong-admin-token"),
    )?;
    report.assert_ok(
        "admin listener refuses invalid Bearer token with 401",
        wrong.status() == 401,
        &format!("status={}", wrong.status()),
    )?;

    for traversal in [
        "/admin/v1/clients/..",
        "/admin/v1/clients/a%2fb",
        "/admin/v1/principals/..",
        "/admin/v1/lockouts/..",
    ] {
        let resp = send_req(
            &format!("{admin_base}{traversal}"),
            cert,
            &admin_req(Method::GET, admin_token),
        )?;
        report.assert_ok(
            &format!("admin router rejects traversal path {traversal} with 404"),
            resp.status() == 404,
            &format!("status={}", resp.status()),
        )?;
    }

    let bad_json = send_req(
        &format!("{admin_base}/admin/v1/clients"),
        cert,
        &admin_json_req(
            Method::POST,
            admin_token,
            &serde_json::json!({"identifier": "bad", "extra_field": 1}),
        ),
    )?;
    report.assert_ok(
        "admin API rejects unknown JSON fields with 400",
        bad_json.status() == 400,
        &format!("status={}", bad_json.status()),
    )?;

    // 3. Register a new runtime client and verify dynamic discovery scope refresh.
    let client_id = "ops-runtime-client";
    let redirect_uri = "http://127.0.0.1:5198/callback";
    let client_payload = serde_json::json!({
        "identifier": client_id,
        "client_type": "native",
        "redirect_uris": [redirect_uri],
        "scopes": ["openid", "profile", "ops:check"],
        "audience": ["https://api.example.test"]
    });
    let created_client = send_req(
        &format!("{admin_base}/admin/v1/clients"),
        cert,
        &admin_json_req(Method::POST, admin_token, &client_payload),
    )?;
    report.assert_ok(
        "POST /admin/v1/clients creates runtime client (201)",
        created_client.status() == 201,
        &format!("status={}", created_client.status()),
    )?;

    let dup_client = send_req(
        &format!("{admin_base}/admin/v1/clients"),
        cert,
        &admin_json_req(Method::POST, admin_token, &client_payload),
    )?;
    report.assert_ok(
        "duplicate POST /admin/v1/clients returns 409 Conflict",
        dup_client.status() == 409,
        &format!("status={}", dup_client.status()),
    )?;

    let disc = send_req(
        &format!("{public_base}/.well-known/openid-configuration"),
        cert,
        &Request::get(),
    )?;
    let disc_json: Value = serde_json::from_slice(disc.body()).map_err(|e| format!("disc: {e}"))?;
    let has_ops_scope = disc_json["scopes_supported"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("ops:check")));
    report.assert_ok(
        "discovery scopes_supported refreshes dynamically with ops:check without restart",
        disc.status() == 200 && has_ops_scope,
        &format!("scopes={}", disc_json["scopes_supported"]),
    )?;

    // 4. Register a new runtime principal and verify verifier is never echoed.
    let principal_sub = "ops-runtime-sub";
    let principal_name = "ops-runtime-user";
    let principal_payload = serde_json::json!({
        "subject": principal_sub,
        "name": principal_name,
        "verifier": OPS_PRINCIPAL_PHC,
        "display_name": "Ops Runtime User",
        "email": "ops@example.test",
        "email_verified": true
    });
    let created_principal = send_req(
        &format!("{admin_base}/admin/v1/principals"),
        cert,
        &admin_json_req(Method::POST, admin_token, &principal_payload),
    )?;
    let principal_text = std::str::from_utf8(created_principal.body()).unwrap_or("");
    report.assert_ok(
        "POST /admin/v1/principals creates runtime principal without echoing verifier",
        created_principal.status() == 201 && !principal_text.contains("$argon2id"),
        &format!("status={}", created_principal.status()),
    )?;

    // 5. Run one failed sign-in and one successful OIDC PKCE login with the runtime entities.
    let auth_url = format!(
        "{public_base}/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5198%2Fcallback\
         &scope=openid%20profile%20ops%3Acheck&state=ops-1\
         &code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256"
    );

    // Failed sign-in.
    let fail_resp = submit_signin(
        public_base,
        &auth_url,
        cert,
        principal_name,
        "wrong-password",
    )?;
    report.assert_ok(
        "failed sign-in against runtime principal returns 400",
        fail_resp.status() == 400,
        &format!("status={}", fail_resp.status()),
    )?;

    // Successful sign-in + consent + token exchange.
    let (access_token, id_token) = complete_oidc_flow(
        public_base,
        &auth_url,
        cert,
        client_id,
        redirect_uri,
        principal_name,
    )?;
    report.assert_ok(
        "runtime client and principal complete full OIDC PKCE flow without redeploying",
        !access_token.is_empty() && !id_token.is_empty(),
        "empty token",
    )?;

    // 6. Query /admin/v1/audit for failed and successful authentication records.
    let audit_refused = send_req(
        &format!("{admin_base}/admin/v1/audit?event=signin_refused&limit=50"),
        cert,
        &admin_req(Method::GET, admin_token),
    )?;
    let refused_json: Value =
        serde_json::from_slice(audit_refused.body()).map_err(|e| format!("audit refused: {e}"))?;
    let refused_records = refused_json["records"].as_array().ok_or("records array")?;
    let refused_ok = refused_records.iter().any(|r| {
        r["event"] == "signin_refused"
            && r["fields"]["reason"] == "credential_refused"
            && !r.to_string().contains("wrong-password")
            && !r.to_string().contains(principal_name)
    });
    report.assert_ok(
        "GET /admin/v1/audit?event=signin_refused returns credential_refused without secret text",
        audit_refused.status() == 200 && refused_ok,
        &format!("count={}", refused_records.len()),
    )?;

    let audit_succeeded = send_req(
        &format!("{admin_base}/admin/v1/audit?event=signin_succeeded&limit=50"),
        cert,
        &admin_req(Method::GET, admin_token),
    )?;
    let succeeded_json: Value = serde_json::from_slice(audit_succeeded.body())
        .map_err(|e| format!("audit succeeded: {e}"))?;
    let succeeded_ok = succeeded_json["records"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|r| r["event"] == "signin_succeeded" && r["fields"]["principal"] == principal_sub)
    });
    report.assert_ok(
        "GET /admin/v1/audit?event=signin_succeeded returns runtime principal audit record",
        audit_succeeded.status() == 200 && succeeded_ok,
        &format!("status={}", audit_succeeded.status()),
    )?;

    // 7. Optional live key rotation over /admin/v1/keys/{stage,promote,retire}.
    if let Some(next_kid) = rotate_kid {
        let initial_keys = send_req(
            &format!("{admin_base}/admin/v1/keys"),
            cert,
            &admin_req(Method::GET, admin_token),
        )?;
        let initial_json: Value =
            serde_json::from_slice(initial_keys.body()).map_err(|e| format!("keys: {e}"))?;
        let prev_kid = initial_json["active_kid"]
            .as_str()
            .ok_or("active_kid")?
            .to_owned();
        report.assert_ok(
            "GET /admin/v1/keys lists initial active signing key",
            initial_keys.status() == 200 && !prev_kid.is_empty(),
            &format!("active_kid={prev_kid}"),
        )?;

        let staged = send_req(
            &format!("{admin_base}/admin/v1/keys/stage"),
            cert,
            &admin_json_req(
                Method::POST,
                admin_token,
                &serde_json::json!({"kid": next_kid}),
            ),
        )?;
        report.assert_ok(
            "POST /admin/v1/keys/stage pre-publishes replacement key",
            staged.status() == 200,
            &format!("status={}", staged.status()),
        )?;

        let jwks = send_req(&format!("{public_base}/oauth2/jwks"), cert, &Request::get())?;
        let jwks_json: Value =
            serde_json::from_slice(jwks.body()).map_err(|e| format!("jwks: {e}"))?;
        let has_both = jwks_json["keys"].as_array().is_some_and(|arr| {
            arr.iter().any(|k| k["kid"] == prev_kid) && arr.iter().any(|k| k["kid"] == next_kid)
        });
        report.assert_ok(
            "/oauth2/jwks publishes both previous and staged keys after stage",
            jwks.status() == 200 && has_both,
            &format!("jwks={jwks_json}"),
        )?;

        let promoted = send_req(
            &format!("{admin_base}/admin/v1/keys/promote"),
            cert,
            &admin_json_req(
                Method::POST,
                admin_token,
                &serde_json::json!({"kid": next_kid}),
            ),
        )?;
        let promoted_json: Value =
            serde_json::from_slice(promoted.body()).map_err(|e| format!("promote: {e}"))?;
        report.assert_ok(
            "POST /admin/v1/keys/promote switches active_kid atomically without redeploy",
            promoted.status() == 200 && promoted_json["active_kid"] == next_kid,
            &format!("status={}", promoted.status()),
        )?;

        let early_retire = send_req(
            &format!("{admin_base}/admin/v1/keys/retire"),
            cert,
            &admin_json_req(
                Method::POST,
                admin_token,
                &serde_json::json!({"kid": prev_kid}),
            ),
        )?;
        report.assert_ok(
            "POST /admin/v1/keys/retire refuses premature retirement with 409",
            early_retire.status() == 409,
            &format!("status={}", early_retire.status()),
        )?;

        let (rotated_access, _) = complete_oidc_flow(
            public_base,
            &auth_url,
            cert,
            client_id,
            redirect_uri,
            principal_name,
        )?;
        let hdr = decode_jwt_header(&rotated_access)?;
        report.assert_ok(
            "freshly issued access token carries rotated kid header",
            hdr["kid"] == next_kid,
            &format!("header={hdr}"),
        )?;
    }

    // 8. Lockout policy enforcement and administrative lockout clearance.
    for _ in 0..lockout_max {
        let resp = submit_signin(public_base, &auth_url, cert, principal_name, "wrong-again")?;
        report.assert_ok(
            "wrong password before lockout returns 400",
            resp.status() == 400,
            &format!("status={}", resp.status()),
        )?;
    }
    let locked = submit_signin(
        public_base,
        &auth_url,
        cert,
        principal_name,
        OPS_PRINCIPAL_PASSWORD,
    )?;
    report.assert_ok(
        "locked principal receives 429 even with valid password",
        locked.status() == 429,
        &format!("status={}", locked.status()),
    )?;

    let cleared = send_req(
        &format!("{admin_base}/admin/v1/lockouts/{principal_name}"),
        cert,
        &admin_req(Method::DELETE, admin_token),
    )?;
    report.assert_ok(
        "DELETE /admin/v1/lockouts/{name} clears lockout with 204",
        cleared.status() == 204,
        &format!("status={}", cleared.status()),
    )?;

    let unlocked = submit_signin(
        public_base,
        &auth_url,
        cert,
        principal_name,
        OPS_PRINCIPAL_PASSWORD,
    )?;
    report.assert_ok(
        "cleared principal signs in immediately with 200",
        unlocked.status() == 200,
        &format!("status={}", unlocked.status()),
    )?;

    // 9. Scrape and validate Prometheus 0.0.4 /metrics exposition.
    let metrics_resp = send_req(
        &format!("{admin_base}/metrics"),
        cert,
        &admin_req(Method::GET, admin_token),
    )?;
    let metrics_text =
        std::str::from_utf8(metrics_resp.body()).map_err(|e| format!("metrics utf8: {e}"))?;
    report.assert_ok(
        "GET /metrics returns 200 with Prometheus 0.0.4 Content-Type",
        metrics_resp.status() == 200
            && metrics_resp.content_type() == Some("text/plain; version=0.0.4; charset=utf-8"),
        &format!(
            "status={} ct={:?}",
            metrics_resp.status(),
            metrics_resp.content_type()
        ),
    )?;
    let parsed_metrics = validate_prometheus_004(metrics_text)?;
    report.assert_ok(
        "Prometheus 0.0.4 exposition passes strict grammar, histogram, and bounded-label validation",
        parsed_metrics.get("persica_ready").copied() == Some(1.0)
            && parsed_metrics
                .get("persica_auth_attempts_total{outcome=\"succeeded\"}")
                .copied()
                .unwrap_or(0.0)
                >= 1.0
            && parsed_metrics
                .get("persica_auth_attempts_total{outcome=\"refused\"}")
                .copied()
                .unwrap_or(0.0)
                >= 1.0
            && parsed_metrics
                .get("persica_auth_attempts_total{outcome=\"locked\"}")
                .copied()
                .unwrap_or(0.0)
                >= 1.0
            && parsed_metrics
                .get("persica_tokens_issued_total{kind=\"access\"}")
                .copied()
                .unwrap_or(0.0)
                >= 1.0,
        "missing expected live metric increments",
    )?;

    // 10. Optional cleanup of temporary runtime entities.
    if !keep_entities {
        let del_client = send_req(
            &format!("{admin_base}/admin/v1/clients/{client_id}"),
            cert,
            &admin_req(Method::DELETE, admin_token),
        )?;
        let del_principal = send_req(
            &format!("{admin_base}/admin/v1/principals/{principal_sub}"),
            cert,
            &admin_req(Method::DELETE, admin_token),
        )?;
        report.assert_ok(
            "cleanup deletes temporary runtime client and principal (204)",
            del_client.status() == 204 && del_principal.status() == 204,
            &format!(
                "client={} principal={}",
                del_client.status(),
                del_principal.status()
            ),
        )?;
    }

    Ok(())
}

fn submit_signin(
    public_base: &str,
    auth_url: &str,
    cert: &Path,
    username: &str,
    password: &str,
) -> Result<Response, String> {
    let page = send_req(auth_url, cert, &Request::new(Method::GET))?;
    if page.status() != 200 {
        return Err(format!("authorize GET returned {}", page.status()));
    }
    let handle = scan::hidden_field(page.body(), "handle")
        .ok_or("missing handle field")?
        .to_owned();
    let correlator = cookie_value(&page, CORRELATOR_COOKIE).ok_or("missing correlator cookie")?;
    let body = form(&[
        ("handle", &handle),
        ("username", username),
        ("password", password),
    ]);
    let req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={correlator}"))
                .map_err(|e| format!("cookie header: {e}"))?,
        )
        .with_body(body.into_bytes());
    send_req(&format!("{public_base}/oauth2/authorize"), cert, &req)
}

fn complete_oidc_flow(
    public_base: &str,
    auth_url: &str,
    cert: &Path,
    client_id: &str,
    redirect_uri: &str,
    username: &str,
) -> Result<(String, String), String> {
    let consent_page = submit_signin(
        public_base,
        auth_url,
        cert,
        username,
        OPS_PRINCIPAL_PASSWORD,
    )?;
    if consent_page.status() != 200 {
        return Err(format!("sign-in POST returned {}", consent_page.status()));
    }
    let consent_handle = scan::hidden_field(consent_page.body(), "handle")
        .ok_or("missing consent handle")?
        .to_owned();
    let correlator =
        cookie_value(&consent_page, CORRELATOR_COOKIE).ok_or("missing consent correlator")?;
    let session = cookie_value(&consent_page, SESSION_COOKIE).ok_or("missing session cookie")?;
    let approve_body = form(&[("handle", &consent_handle), ("decision", "approve")]);
    let approve_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!(
                "{CORRELATOR_COOKIE}={correlator}; {SESSION_COOKIE}={session}"
            ))
            .map_err(|e| format!("consent cookie header: {e}"))?,
        )
        .with_body(approve_body.into_bytes());
    let approved = send_req(
        &format!("{public_base}/oauth2/authorize"),
        cert,
        &approve_req,
    )?;
    if approved.status() != 303 {
        return Err(format!("consent POST returned {}", approved.status()));
    }
    let location = approved.header(&LOCATION).ok_or("missing Location")?;
    let code = parameter(location, "code").ok_or("missing code parameter")?;

    let token_body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_verifier", PKCE_VERIFIER),
    ]);
    let token_req = Request::new(Method::POST)
        .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
        .with_body(token_body.into_bytes());
    let token_resp = send_req(&format!("{public_base}/oauth2/token"), cert, &token_req)?;
    if token_resp.status() != 200 {
        return Err(format!("token POST returned {}", token_resp.status()));
    }
    let json: Value =
        serde_json::from_slice(token_resp.body()).map_err(|e| format!("token json: {e}"))?;
    let access = json["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_owned();
    let id = json["id_token"]
        .as_str()
        .ok_or("missing id_token")?
        .to_owned();
    Ok((access, id))
}

/// Strict Prometheus `0.0.4` text format validator used on all hosts (and as
/// fallback when `prometheus`/`promtool` are not installed).
fn validate_prometheus_004(text: &str) -> Result<BTreeMap<String, f64>, String> {
    let mut helps = BTreeSet::new();
    let mut types = BTreeSet::new();
    let mut samples = BTreeMap::new();
    let mut prev_bucket: Option<(String, f64)> = None;

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest
                .split_whitespace()
                .next()
                .ok_or_else(|| format!("line {}: empty HELP", line_no + 1))?;
            if !helps.insert(name.to_owned()) {
                return Err(format!("duplicate HELP for {name}"));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts
                .next()
                .ok_or_else(|| format!("line {}: empty TYPE", line_no + 1))?;
            let kind = parts
                .next()
                .ok_or_else(|| format!("line {}: missing TYPE kind", line_no + 1))?;
            if !matches!(kind, "counter" | "gauge" | "histogram" | "summary") {
                return Err(format!("line {}: invalid TYPE {kind}", line_no + 1));
            }
            if !types.insert(name.to_owned()) {
                return Err(format!("duplicate TYPE for {name}"));
            }
            continue;
        }
        if line.starts_with('#') {
            return Err(format!("line {}: unexpected comment {line}", line_no + 1));
        }

        for forbidden in ["client_id=", "principal=", "ip=", "kid=", "path="] {
            if line.contains(forbidden) {
                return Err(format!("line {}: unbounded label {forbidden}", line_no + 1));
            }
        }

        let (series, val_str) = line
            .rsplit_once(' ')
            .ok_or_else(|| format!("line {}: missing sample value", line_no + 1))?;
        let val: f64 = val_str
            .parse()
            .map_err(|_| format!("line {}: invalid float {val_str}", line_no + 1))?;
        if !val.is_finite() {
            return Err(format!("line {}: non-finite metric value", line_no + 1));
        }
        if samples.insert(series.to_owned(), val).is_some() {
            return Err(format!("duplicate metric sample {series}"));
        }

        // Check cumulative histogram monotonicity per surface.
        if let Some(rest) = series.strip_prefix("persica_http_request_duration_seconds_bucket{")
            && let Some((surface_part, _)) = rest.split_once(",le=\"")
        {
            if let Some((prev_surface, prev_val)) = &prev_bucket
                && prev_surface == surface_part
                && val < *prev_val
            {
                return Err(format!(
                    "non-monotonic histogram bucket on line {}",
                    line_no + 1
                ));
            }
            prev_bucket = Some((surface_part.to_owned(), val));
        }
    }

    if helps != types || helps.is_empty() {
        return Err("HELP and TYPE family declarations must match".to_owned());
    }
    Ok(samples)
}
