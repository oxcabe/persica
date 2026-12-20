//! End-to-end HTTP integration tests for RFC 6238 TOTP enrollment,
//! password+TOTP sign-in, same-step replay rejection, TOTP-before-Argon2id
//! gating, single-use recovery codes, and `acr`/`amr` claims on ID tokens.

mod support;

use core::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::path::Path;
use std::sync::Arc;

use carozo::{
    Acr, AuditQuery, AuditSink, AuthStrength, ClientId, CredentialCheck, CredentialVerifier,
    Issuer, KeyDirectory, Nonce, PortFuture, PublicKeySet, RECOVERY_CODE_COUNT, Secret, Timestamp,
    Verdict, VerifiedIdToken,
};
use http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE,
};
use http::{HeaderMap, Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::cookie::{CORRELATOR_COOKIE, CSRF_COOKIE, SESSION_COOKIE};
use persica_server::keys::FileKeys;
use persica_server::pages::CONTENT_SECURITY_POLICY as EXPECTED_CSP;
use persica_server::service::Routes;
use persica_server::totp::{
    CSRF_HEADER, TOTP_ENROLL_BEGIN_PATH, TOTP_ENROLL_CONFIRM_PATH, TOTP_ENROLL_PATH,
};
use support::{ask_with, headers};

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PASSWORD: &str = "demo-password-for-development";

/// Steppable global test clock for this binary. Tests acquire `CLOCK_LOCK` so
/// concurrent tests never race on `TEST_CLOCK_MS`.
static CLOCK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static TEST_CLOCK_MS: AtomicI64 = AtomicI64::new(1_700_000_000_000);

fn test_clock() -> Timestamp {
    Timestamp::from_millis(TEST_CLOCK_MS.load(Ordering::SeqCst))
}

fn set_clock_ms(ms: i64) {
    TEST_CLOCK_MS.store(ms, Ordering::SeqCst);
}

/// Counting wrapper around a real [`CredentialCheck`] adapter so tests prove
/// zero Argon2id work happens when TOTP pre-checks fail.
struct CountingCredentialCheck {
    inner: Arc<dyn CredentialCheck>,
    calls: AtomicUsize,
}

impl CountingCredentialCheck {
    fn new(inner: Arc<dyn CredentialCheck>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CredentialCheck for CountingCredentialCheck {
    fn check(
        &self,
        verifier: CredentialVerifier,
        password: Secret<String>,
    ) -> PortFuture<'_, Verdict> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.check(verifier, password)
    }
}

fn test_config() -> Config {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/keys");
    let tls = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/tls");
    let cred = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/credentials/demo.phc"
    );
    let doc = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{tls}/dev-certificate.pem"
key = "{tls}/dev-key.pem"
accept_fixture_key = true

[[clients]]
identifier = "sample-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["openid", "profile", "email"]
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{cred}"
"#
    );
    Config::parse(Path::new("totp-test.toml"), &doc).expect("valid test config")
}

struct TestRig {
    routes: Routes,
    keys: PublicKeySet,
    issuer: Issuer,
    client_id: carozo::ClientIdentifier,
    cred_checks: Arc<CountingCredentialCheck>,
    audit: Arc<dyn AuditSink>,
}

async fn setup() -> TestRig {
    let config = test_config();
    let file_keys = Arc::new(FileKeys::load(config.keys()).expect("load fixture key"));
    let public_keys = file_keys.keys().await.expect("public keys");
    let base = Adapters::from_config(&config, test_clock).expect("build adapters");
    let cred_checks = CountingCredentialCheck::new(Arc::clone(base.credentials()));
    let audit = Arc::clone(base.audit());
    let adapters = base
        .with_credentials(Arc::clone(&cred_checks) as Arc<dyn CredentialCheck>)
        .with_audit_sink(Arc::clone(&audit));
    let routes = Routes::new(&config, file_keys.clone(), file_keys, adapters)
        .await
        .expect("build routes");
    TestRig {
        routes,
        keys: public_keys,
        issuer: config.issuer().clone(),
        client_id: carozo::ClientIdentifier::from(
            ClientId::parse("sample-app").expect("valid client id"),
        ),
        cred_checks,
        audit,
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    headers.get_all(SET_COOKIE).iter().find_map(|raw| {
        let text = raw.to_str().ok()?;
        let rest = text.strip_prefix(&prefix)?;
        let value = rest.split(';').next()?;
        Some(value.to_owned())
    })
}

fn extract_hidden(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let (_, after) = html.split_once(&needle).expect("hidden field present");
    let (val, _) = after.split_once('"').expect("closing quote");
    val.to_owned()
}

fn decode_base32_no_pad(encoded: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in encoded.bytes() {
        let val = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .expect("valid base32 char") as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    out
}

fn totp_now(algorithm: carozo_crypto::TotpAlgorithm, secret: &[u8], now_ms: i64) -> String {
    let code =
        carozo_crypto::totp_code_6(algorithm, secret, u64::try_from(now_ms / 1_000).unwrap())
            .expect("compute totp");
    core::str::from_utf8(&code)
        .expect("ASCII digits")
        .to_owned()
}

fn percent_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Starts `/oauth2/authorize` (without session cookie) and returns `(handle, correlator)`.
async fn start_authorize(routes: &Routes, nonce: &str) -> (String, String) {
    let target = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=openid%20profile&code_challenge={CHALLENGE}&code_challenge_method=S256&nonce={nonce}"
    );
    let get = ask_with(routes, Method::GET, &target, HeaderMap::new(), b"").await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(
        get.headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CSP)
    );
    assert!(
        get.body.contains("name=\"totp\""),
        "sign-in page offers optional totp input"
    );
    assert!(!get.body.contains("<script"), "sign-in page has zero JS");
    let handle = extract_hidden(&get.body, "handle");
    let correlator = extract_cookie(&get.headers, CORRELATOR_COOKIE).expect("correlator cookie");
    (handle, correlator)
}

/// Runs sign-in + consent + token exchange and returns
/// `(session_cookie, access_token, id_token, refresh_token)`.
async fn complete_flow(
    routes: &Routes,
    password: &str,
    totp_opt: Option<&str>,
    nonce: &str,
) -> (String, String, String, String) {
    let (handle, correlator) = start_authorize(routes, nonce).await;
    let mut signin_body = format!(
        "handle={handle}&username=demo&password={}",
        percent_encode(password)
    );
    if let Some(totp) = totp_opt {
        signin_body.push_str("&totp=");
        signin_body.push_str(&percent_encode(totp));
    }
    let signin = ask_with(
        routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (
                COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={correlator}"),
            ),
        ]),
        signin_body.as_bytes(),
    )
    .await;
    assert_eq!(
        signin.status,
        StatusCode::OK,
        "sign-in should succeed: {}",
        signin.body
    );
    let session = extract_cookie(&signin.headers, SESSION_COOKIE).expect("session cookie");
    let next_handle = extract_hidden(&signin.body, "handle");
    let next_correlator =
        extract_cookie(&signin.headers, CORRELATOR_COOKIE).expect("consent correlator");

    let consent_body = format!("handle={next_handle}&decision=approve");
    let consent = ask_with(
        routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (
                COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={next_correlator}; {SESSION_COOKIE}={session}"),
            ),
        ]),
        consent_body.as_bytes(),
    )
    .await;
    assert_eq!(consent.status, StatusCode::SEE_OTHER);
    let loc = consent.headers.get(LOCATION).unwrap().to_str().unwrap();
    let code = loc
        .split_once("code=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap();

    let token_body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&client_id=sample-app&code_verifier={VERIFIER}"
    );
    let tok = ask_with(
        routes,
        Method::POST,
        "/oauth2/token",
        headers(&[(CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")]),
        token_body.as_bytes(),
    )
    .await;
    assert_eq!(tok.status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&tok.body).unwrap();
    (
        session,
        json["access_token"].as_str().unwrap().to_owned(),
        json["id_token"].as_str().unwrap().to_owned(),
        json["refresh_token"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn totp_full_lifecycle_enrollment_signin_replay_gating_and_recovery_codes() {
    let _clock_guard = CLOCK_LOCK.lock().await;
    let base_ms: i64 = 1_700_000_000_000;
    set_clock_ms(base_ms);
    let rig = setup().await;

    // 1. Discovery metadata advertises acr, amr, and acr_values_supported.
    let disc = ask_with(
        &rig.routes,
        Method::GET,
        "/.well-known/openid-configuration",
        HeaderMap::new(),
        b"",
    )
    .await;
    assert_eq!(disc.status, StatusCode::OK);
    let disc_json: serde_json::Value = serde_json::from_str(&disc.body).unwrap();
    assert_eq!(
        disc_json["acr_values_supported"],
        serde_json::json!(["urn:carozo:acr:1", "urn:carozo:acr:2"])
    );
    let claims = disc_json["claims_supported"].as_array().unwrap();
    assert!(claims.iter().any(|c| c == "acr"));
    assert!(claims.iter().any(|c| c == "amr"));

    // 2. Unauthenticated TOTP enrollment endpoints reject with 401.
    let unauth_get = ask_with(
        &rig.routes,
        Method::GET,
        TOTP_ENROLL_PATH,
        HeaderMap::new(),
        b"",
    )
    .await;
    assert_eq!(unauth_get.status, StatusCode::UNAUTHORIZED);
    let unauth_begin = ask_with(
        &rig.routes,
        Method::POST,
        TOTP_ENROLL_BEGIN_PATH,
        headers(&[(ACCEPT.as_str(), "application/json")]),
        b"",
    )
    .await;
    assert_eq!(unauth_begin.status, StatusCode::UNAUTHORIZED);

    // 3. Password-only backwards compatibility: emits acr=urn:carozo:acr:1, amr=["pwd"].
    let (session, access_pw, id_pw, refresh_pw) =
        complete_flow(&rig.routes, PASSWORD, None, "nonce-pw").await;
    let verified_pw = VerifiedIdToken::verify(
        &id_pw,
        &rig.issuer,
        &rig.client_id,
        &rig.keys,
        test_clock(),
        Some(&Nonce::parse("nonce-pw").unwrap()),
        Some(&access_pw),
    )
    .expect("password-only ID token verifies");
    assert_eq!(verified_pw.acr(), Some(Acr::Level1));
    assert_eq!(verified_pw.amr(), Some(AuthStrength::password_only().amr()));

    // Refreshed ID token preserves password-only acr and amr.
    let refresh_resp = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/token",
        headers(&[(CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")]),
        format!("grant_type=refresh_token&refresh_token={refresh_pw}&client_id=sample-app")
            .as_bytes(),
    )
    .await;
    assert_eq!(refresh_resp.status, StatusCode::OK);
    let refresh_json: serde_json::Value = serde_json::from_str(&refresh_resp.body).unwrap();
    let refreshed_id_pw = VerifiedIdToken::verify(
        refresh_json["id_token"].as_str().unwrap(),
        &rig.issuer,
        &rig.client_id,
        &rig.keys,
        test_clock(),
        None,
        Some(refresh_json["access_token"].as_str().unwrap()),
    )
    .expect("refreshed password-only ID token verifies");
    assert_eq!(refreshed_id_pw.acr(), Some(Acr::Level1));
    assert_eq!(
        refreshed_id_pw.amr(),
        Some(AuthStrength::password_only().amr())
    );

    // 4. GET /oauth2/totp/enroll serves zero-JS HTML and sets __Host-persica-csrf + X-CSRF-Token.
    let enroll_page = ask_with(
        &rig.routes,
        Method::GET,
        TOTP_ENROLL_PATH,
        headers(&[(COOKIE.as_str(), &format!("{SESSION_COOKIE}={session}"))]),
        b"",
    )
    .await;
    assert_eq!(enroll_page.status, StatusCode::OK);
    assert_eq!(
        enroll_page
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        enroll_page
            .headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CSP)
    );
    assert!(!enroll_page.body.contains("<script"));
    let csrf_cookie = extract_cookie(&enroll_page.headers, CSRF_COOKIE).expect("csrf cookie");
    let csrf_header = enroll_page
        .headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("csrf header")
        .to_owned();
    assert_eq!(csrf_cookie, csrf_header);
    assert_eq!(extract_hidden(&enroll_page.body, "csrf"), csrf_cookie);

    // 5. Missing or mismatched CSRF token on POST begin returns 403.
    let bad_csrf = ask_with(
        &rig.routes,
        Method::POST,
        TOTP_ENROLL_BEGIN_PATH,
        headers(&[
            (ACCEPT.as_str(), "application/json"),
            (CONTENT_TYPE.as_str(), "application/json"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf_cookie}"),
            ),
            (CSRF_HEADER, "wrong-csrf-token"),
        ]),
        b"{}",
    )
    .await;
    assert_eq!(bad_csrf.status, StatusCode::FORBIDDEN);

    // 6. POST /oauth2/totp/enroll/begin (JSON) issues secret and otpauth URI with no-store.
    let begin_resp = ask_with(
        &rig.routes,
        Method::POST,
        TOTP_ENROLL_BEGIN_PATH,
        headers(&[
            (ACCEPT.as_str(), "application/json"),
            (CONTENT_TYPE.as_str(), "application/json"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf_cookie}"),
            ),
            (CSRF_HEADER, &csrf_cookie),
        ]),
        b"{\"algorithm\":\"SHA256\"}",
    )
    .await;
    assert_eq!(begin_resp.status, StatusCode::OK);
    assert_eq!(
        begin_resp
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let begin_json: serde_json::Value = serde_json::from_str(&begin_resp.body).unwrap();
    let challenge_id = begin_json["challenge_id"].as_str().unwrap().to_owned();
    let secret_base32 = begin_json["secret_base32"].as_str().unwrap().to_owned();
    let otpauth_uri = begin_json["otpauth_uri"].as_str().unwrap().to_owned();
    assert_eq!(begin_json["algorithm"], "SHA256");
    assert!(otpauth_uri.starts_with("otpauth://totp/"));
    assert!(otpauth_uri.contains(&secret_base32));

    let secret_bytes = decode_base32_no_pad(&secret_base32);
    assert_eq!(secret_bytes.len(), 32);
    let enroll_code = totp_now(carozo_crypto::TotpAlgorithm::Sha256, &secret_bytes, base_ms);

    // 7. POST /oauth2/totp/enroll/confirm commits factor and returns 8 recovery codes once.
    let confirm_body = serde_json::json!({
        "challenge_id": challenge_id,
        "code": enroll_code,
    })
    .to_string();
    let confirm_resp = ask_with(
        &rig.routes,
        Method::POST,
        TOTP_ENROLL_CONFIRM_PATH,
        headers(&[
            (ACCEPT.as_str(), "application/json"),
            (CONTENT_TYPE.as_str(), "application/json"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf_cookie}"),
            ),
            (CSRF_HEADER, &csrf_cookie),
        ]),
        confirm_body.as_bytes(),
    )
    .await;
    assert_eq!(confirm_resp.status, StatusCode::OK);
    assert_eq!(
        confirm_resp
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let confirm_json: serde_json::Value = serde_json::from_str(&confirm_resp.body).unwrap();
    assert_eq!(confirm_json["enrolled"], true);
    let recovery_codes: Vec<String> = confirm_json["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(recovery_codes.len(), RECOVERY_CODE_COUNT);

    // 8. TOTP-before-Argon2id: password stuffing with missing or wrong TOTP
    //    refuses without invoking CredentialCheck.
    let checks_before = rig.cred_checks.calls();
    let (h_stuff, c_stuff) = start_authorize(&rig.routes, "nonce-stuff").await;
    let missing_totp = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &format!("{CORRELATOR_COOKIE}={c_stuff}")),
        ]),
        format!("handle={h_stuff}&username=demo&password={PASSWORD}").as_bytes(),
    )
    .await;
    assert_eq!(missing_totp.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        rig.cred_checks.calls(),
        checks_before,
        "missing TOTP must not invoke Argon2id"
    );

    let wrong_totp = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &format!("{CORRELATOR_COOKIE}={c_stuff}")),
        ]),
        format!("handle={h_stuff}&username=demo&password={PASSWORD}&totp=000000").as_bytes(),
    )
    .await;
    assert_eq!(wrong_totp.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        rig.cred_checks.calls(),
        checks_before,
        "wrong TOTP must not invoke Argon2id"
    );

    // Replaying the enrollment code in the same 30-second step is refused without Argon2id.
    let replay_enroll = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &format!("{CORRELATOR_COOKIE}={c_stuff}")),
        ]),
        format!("handle={h_stuff}&username=demo&password={PASSWORD}&totp={enroll_code}").as_bytes(),
    )
    .await;
    assert_eq!(replay_enroll.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        rig.cred_checks.calls(),
        checks_before,
        "replayed enrollment TOTP step must not invoke Argon2id"
    );

    // 9. Advance clock by +60s (two steps so skew window clears enrollment step):
    //    password + TOTP sign-in succeeds and emits acr=urn:carozo:acr:2, amr=["pwd","otp","mfa"].
    let step2_ms = base_ms + 60_000;
    set_clock_ms(step2_ms);
    let live_code = totp_now(
        carozo_crypto::TotpAlgorithm::Sha256,
        &secret_bytes,
        step2_ms,
    );
    let (_session_mfa, access_mfa, id_mfa, refresh_mfa) =
        complete_flow(&rig.routes, PASSWORD, Some(&live_code), "nonce-mfa").await;
    assert_eq!(rig.cred_checks.calls(), checks_before + 1);
    let verified_mfa = VerifiedIdToken::verify(
        &id_mfa,
        &rig.issuer,
        &rig.client_id,
        &rig.keys,
        test_clock(),
        Some(&Nonce::parse("nonce-mfa").unwrap()),
        Some(&access_mfa),
    )
    .expect("TOTP ID token verifies");
    assert_eq!(verified_mfa.acr(), Some(Acr::Level2));
    assert_eq!(
        verified_mfa.amr(),
        Some(AuthStrength::password_and_totp().amr())
    );
    assert_eq!(
        verified_mfa.amr().unwrap().as_strs(),
        vec!["pwd", "otp", "mfa"]
    );

    // Refreshed ID token preserves Level2 and ["pwd", "otp", "mfa"].
    let refresh_mfa_resp = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/token",
        headers(&[(CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")]),
        format!("grant_type=refresh_token&refresh_token={refresh_mfa}&client_id=sample-app")
            .as_bytes(),
    )
    .await;
    assert_eq!(refresh_mfa_resp.status, StatusCode::OK);
    let refresh_mfa_json: serde_json::Value = serde_json::from_str(&refresh_mfa_resp.body).unwrap();
    let refreshed_id_mfa = VerifiedIdToken::verify(
        refresh_mfa_json["id_token"].as_str().unwrap(),
        &rig.issuer,
        &rig.client_id,
        &rig.keys,
        test_clock(),
        None,
        Some(refresh_mfa_json["access_token"].as_str().unwrap()),
    )
    .expect("refreshed TOTP ID token verifies");
    assert_eq!(refreshed_id_mfa.acr(), Some(Acr::Level2));
    assert_eq!(
        refreshed_id_mfa.amr(),
        Some(AuthStrength::password_and_totp().amr())
    );

    // 10. Same-step replay of `live_code` is rejected with zero Argon2id calls.
    let checks_after_mfa = rig.cred_checks.calls();
    let (h_rep, c_rep) = start_authorize(&rig.routes, "nonce-rep").await;
    let replay_live = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &format!("{CORRELATOR_COOKIE}={c_rep}")),
        ]),
        format!("handle={h_rep}&username=demo&password={PASSWORD}&totp={live_code}").as_bytes(),
    )
    .await;
    assert_eq!(replay_live.status, StatusCode::BAD_REQUEST);
    assert_eq!(rig.cred_checks.calls(), checks_after_mfa);

    // 11. Recovery code: wrong password does NOT consume the recovery code;
    //     right password consumes it once and emits acr=urn:carozo:acr:2, amr=["pwd","mfa"].
    let recovery = &recovery_codes[0];
    let bad_pw_rec = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &format!("{CORRELATOR_COOKIE}={c_rep}")),
        ]),
        format!(
            "handle={h_rep}&username=demo&password=wrong-password&totp={}",
            percent_encode(recovery)
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(bad_pw_rec.status, StatusCode::BAD_REQUEST);
    assert_eq!(rig.cred_checks.calls(), checks_after_mfa + 1);

    let (_session_rec, access_rec, id_rec, _refresh_rec) =
        complete_flow(&rig.routes, PASSWORD, Some(recovery), "nonce-rec").await;
    let verified_rec = VerifiedIdToken::verify(
        &id_rec,
        &rig.issuer,
        &rig.client_id,
        &rig.keys,
        test_clock(),
        Some(&Nonce::parse("nonce-rec").unwrap()),
        Some(&access_rec),
    )
    .expect("recovery-code ID token verifies");
    assert_eq!(verified_rec.acr(), Some(Acr::Level2));
    assert_eq!(
        verified_rec.amr(),
        Some(AuthStrength::password_and_recovery_code().amr())
    );
    assert_eq!(verified_rec.amr().unwrap().as_strs(), vec!["pwd", "mfa"]);

    // Reusing the spent recovery code fails before Argon2id.
    let checks_after_rec = rig.cred_checks.calls();
    let (h_rec2, c_rec2) = start_authorize(&rig.routes, "nonce-rec2").await;
    let reuse_rec = ask_with(
        &rig.routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &format!("{CORRELATOR_COOKIE}={c_rec2}")),
        ]),
        format!(
            "handle={h_rec2}&username=demo&password={PASSWORD}&totp={}",
            percent_encode(recovery)
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(reuse_rec.status, StatusCode::BAD_REQUEST);
    assert_eq!(rig.cred_checks.calls(), checks_after_rec);

    // 12. Verify audit trail recorded every MFA security event.
    let audit_page = rig
        .audit
        .query(AuditQuery::new(None, None, None, None, 200).unwrap())
        .await
        .expect("query audit");
    let kinds: Vec<&str> = audit_page.records.iter().map(|r| r.event).collect();
    for expected in [
        "totp_enrolled",
        "totp_refused",
        "totp_replayed",
        "totp_verified",
        "recovery_code_used",
    ] {
        assert!(
            kinds.contains(&expected),
            "expected audit event {expected} in {kinds:?}"
        );
    }
}

#[tokio::test]
async fn totp_enrollment_works_end_to_end_via_zero_js_html_forms() {
    let _clock_guard = CLOCK_LOCK.lock().await;
    let base_ms: i64 = 1_700_010_000_000;
    set_clock_ms(base_ms);
    let rig = setup().await;

    let (session, _access, _id, _refresh) =
        complete_flow(&rig.routes, PASSWORD, None, "nonce-html").await;

    let get_page = ask_with(
        &rig.routes,
        Method::GET,
        TOTP_ENROLL_PATH,
        headers(&[(COOKIE.as_str(), &format!("{SESSION_COOKIE}={session}"))]),
        b"",
    )
    .await;
    assert_eq!(get_page.status, StatusCode::OK);
    assert_eq!(
        get_page
            .headers
            .get(http::header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(persica_server::pages::REFERRER_POLICY)
    );
    assert!(!get_page.body.contains("Base32 secret:"));
    assert!(!get_page.body.contains("<pre>"));
    let csrf = extract_cookie(&get_page.headers, CSRF_COOKIE).expect("csrf cookie");

    // Submit HTML form to begin enrollment.
    let begin_page = ask_with(
        &rig.routes,
        Method::POST,
        TOTP_ENROLL_BEGIN_PATH,
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf}"),
            ),
        ]),
        format!("csrf={csrf}&algorithm=SHA1").as_bytes(),
    )
    .await;
    assert_eq!(begin_page.status, StatusCode::OK);
    assert_eq!(
        begin_page
            .headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_CSP)
    );
    assert!(!begin_page.body.contains("<script"));
    let challenge_id = extract_hidden(&begin_page.body, "challenge_id");
    let (_, after_secret) = begin_page
        .body
        .split_once("Base32 secret: <code>")
        .expect("secret rendered");
    let (secret_base32, _) = after_secret
        .split_once("</code>")
        .expect("closing code tag");
    let secret_bytes = decode_base32_no_pad(secret_base32);
    let code = totp_now(carozo_crypto::TotpAlgorithm::Sha1, &secret_bytes, base_ms);

    // Submit HTML form to confirm enrollment.
    let confirm_page = ask_with(
        &rig.routes,
        Method::POST,
        TOTP_ENROLL_CONFIRM_PATH,
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf}"),
            ),
        ]),
        format!("csrf={csrf}&challenge_id={challenge_id}&code={code}").as_bytes(),
    )
    .await;
    assert_eq!(confirm_page.status, StatusCode::OK);
    assert_eq!(
        confirm_page
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(
        confirm_page
            .body
            .contains("Authenticator enrollment is complete.")
    );
    let (_, after_pre) = confirm_page
        .body
        .split_once("<pre>")
        .expect("recovery codes rendered");
    let (codes_block, _) = after_pre.split_once("</pre>").expect("closing pre tag");
    let lines: Vec<&str> = codes_block.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), RECOVERY_CODE_COUNT);
}
