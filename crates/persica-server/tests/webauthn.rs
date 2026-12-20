//! End-to-end HTTP integration tests for WebAuthn resident passkey enrollment,
//! authentication (`ES256` UV and `Ed25519` presence-only), `acr`/`amr` claims
//! on ID tokens, cloned counter detection, challenge replay rejection, origin
//! and `rpIdHash` verification, static-asset CSP isolation, Conditional UI,
//! post-passkey consent navigation, and unified lockout enforcement.

mod support;

use core::sync::atomic::{AtomicI64, Ordering};
use std::path::Path;
use std::sync::Arc;

use carozo::{
    Acr, AuditEventKind, AuditQuery, AuthStrength, CborValue, ClientId, Issuer, KeyDirectory,
    Nonce, PasskeyPublicKey, PublicKeySet, Timestamp, VerifiedIdToken, encode_cbor,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
use http::header::{
    ACCEPT, ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HeaderName,
    LOCATION, REFERRER_POLICY as REFERRER_POLICY_HEADER, RETRY_AFTER, SET_COOKIE,
};
use http::{HeaderMap, Method, StatusCode};
use persica_server::authorize::AUTHORIZE_CONSENT_PATH;
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::cookie::{CORRELATOR_COOKIE, CSRF_COOKIE, SESSION_COOKIE};
use persica_server::keys::FileKeys;
use persica_server::pages::{
    CONTENT_SECURITY_POLICY as STRICT_ZERO_JS_CSP, REDIRECTING_CONTENT_SECURITY_POLICY,
    REFERRER_POLICY, WEBAUTHN_CONTENT_SECURITY_POLICY, WEBAUTHN_JS_PATH,
};
use persica_server::service::Routes;
use persica_server::totp::CSRF_HEADER;
use persica_server::webauthn::{
    WEBAUTHN_AUTH_FINISH_PATH, WEBAUTHN_AUTH_OPTIONS_PATH, WEBAUTHN_AUTH_PATH,
    WEBAUTHN_ENROLL_FINISH_PATH, WEBAUTHN_ENROLL_OPTIONS_PATH, WEBAUTHN_ENROLL_PATH,
};
use support::headers;

async fn ask_with(
    routes: &Routes,
    method: Method,
    target: &str,
    pairs: &[(HeaderName, &str)],
    body: &str,
) -> (StatusCode, HeaderMap, String) {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            name.clone(),
            http::HeaderValue::from_str(value).expect("valid header value"),
        );
    }
    let answer = support::ask_with(routes, method, target, map, body.as_bytes()).await;
    (answer.status, answer.headers, answer.body)
}

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PASSWORD: &str = "demo-password-for-development";

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

static CLOCK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static TEST_CLOCK_MS: AtomicI64 = AtomicI64::new(1_700_000_000_000);

fn test_clock() -> Timestamp {
    Timestamp::from_millis(TEST_CLOCK_MS.load(Ordering::SeqCst))
}

fn reset_clock() {
    TEST_CLOCK_MS.store(1_700_000_000_000, Ordering::SeqCst);
}

fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(n & 0x3f) as usize]));
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
    } else if rem == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
    }
    out
}

fn build_config(with_webauthn: bool, lockout_max: Option<u32>) -> Config {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/keys");
    let tls = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/tls");
    let cred = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/credentials/demo.phc"
    );
    let webauthn_block = if with_webauthn {
        r#"
[webauthn]
rp_id = "localhost"
rp_name = "Local IAM Test"
allowed_origins = ["https://localhost:8080"]
"#
    } else {
        ""
    };
    let lockout_block = lockout_max.map_or_else(String::new, |max| {
        format!("\n[lockout]\nmax_attempts = {max}\nwindow_seconds = 300\nlockout_seconds = 60\n")
    });
    let doc = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://localhost:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
{webauthn_block}
{lockout_block}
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
display_name = "Demo User"
email = "demo@example.test"
email_verified = true
"#
    );
    Config::parse(Path::new("webauthn-test.toml"), &doc).expect("valid webauthn test config")
}

async fn setup(with_webauthn: bool, lockout_max: Option<u32>) -> (Routes, Adapters, PublicKeySet) {
    let cfg = build_config(with_webauthn, lockout_max);
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys load"));
    let key_set = file_keys.keys().await.expect("key set loads");
    let adapters = Adapters::from_config(&cfg, test_clock).expect("adapters build");
    let routes = Routes::new(&cfg, file_keys.clone(), file_keys, adapters.clone())
        .await
        .expect("routes build");
    (routes, adapters, key_set)
}

fn extract_cookie(response_headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for value in response_headers.get_all(SET_COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        if let Some(rest) = raw.strip_prefix(&prefix)
            && let Some((cookie_val, _)) = rest.split_once(';')
        {
            return Some(cookie_val.to_owned());
        }
    }
    None
}

fn extract_input_value(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let (_, after) = html.split_once(&needle).expect("hidden field present");
    let (value, _) = after.split_once('"').expect("closing quote present");
    value.to_owned()
}

fn extract_query_param(location: &str, name: &str) -> Option<String> {
    let (_, query) = location.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(v.to_owned());
        }
    }
    None
}

async fn establish_password_session(routes: &Routes) -> String {
    let auth_url = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, resp_headers, body) = ask_with(routes, Method::GET, &auth_url, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    let handle = extract_input_value(&body, "handle");
    let correlator = extract_cookie(&resp_headers, CORRELATOR_COOKIE).expect("correlator");

    let signin_body = format!("handle={handle}&username=demo&password={PASSWORD}");
    let (status, signin_headers, _) = ask_with(
        routes,
        Method::POST,
        "/oauth2/authorize",
        &[
            (CONTENT_TYPE, "application/x-www-form-urlencoded"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={correlator}")),
        ],
        &signin_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    extract_cookie(&signin_headers, SESSION_COOKIE).expect("session cookie")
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

async fn enroll_passkey(
    routes: &Routes,
    session_cookie: &str,
    cred_id: &[u8],
    public_key: &PasskeyPublicKey,
    initial_sign_count: u32,
    label: &str,
) -> (serde_json::Value, String) {
    let (status, page_headers, page_body) = ask_with(
        routes,
        Method::GET,
        WEBAUTHN_ENROLL_PATH,
        &[
            (ACCEPT, "application/json"),
            (COOKIE, &format!("{SESSION_COOKIE}={session_cookie}")),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page_json: serde_json::Value = serde_json::from_str(&page_body).unwrap();
    let csrf_cookie = extract_cookie(&page_headers, CSRF_COOKIE).expect("csrf cookie");
    let csrf_token = page_json["csrf_token"].as_str().unwrap().to_owned();
    assert_eq!(csrf_cookie, csrf_token);

    let cookie_header = format!("{SESSION_COOKIE}={session_cookie}; {CSRF_COOKIE}={csrf_cookie}");
    let (status, _, opt_body) = ask_with(
        routes,
        Method::POST,
        WEBAUTHN_ENROLL_OPTIONS_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (ACCEPT, "application/json"),
            (COOKIE, &cookie_header),
            (
                http::header::HeaderName::from_static(CSRF_HEADER),
                &csrf_token,
            ),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let opts: serde_json::Value = serde_json::from_str(&opt_body).unwrap();
    let challenge_id = opts["challenge_id"].as_str().unwrap();
    let challenge = opts["challenge"].as_str().unwrap();

    let client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"https://localhost:8080","crossOrigin":false}}"#
    );
    let att_obj = build_attestation_object("localhost", initial_sign_count, cred_id, public_key);

    let finish_payload = serde_json::json!({
        "challenge_id": challenge_id,
        "attestation_object": encode_base64url(&att_obj),
        "client_data_json": encode_base64url(client_data.as_bytes()),
        "label": label,
    });
    let (status, _, finish_body) = ask_with(
        routes,
        Method::POST,
        WEBAUTHN_ENROLL_FINISH_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (ACCEPT, "application/json"),
            (COOKIE, &cookie_header),
            (
                http::header::HeaderName::from_static(CSRF_HEADER),
                &csrf_token,
            ),
        ],
        &finish_payload.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "enroll finish body: {finish_body}");
    let finish_json: serde_json::Value = serde_json::from_str(&finish_body).unwrap();
    assert_eq!(finish_json["enrolled"], true);
    let returned_id = finish_json["credential_id"].as_str().unwrap().to_owned();
    assert_eq!(returned_id, encode_base64url(cred_id));
    (opts, returned_id)
}

#[tokio::test]
async fn es256_uv_and_ed25519_presence_only_passkeys_complete_full_oidc_flow() {
    let _guard = CLOCK_LOCK.lock().await;
    reset_clock();
    let (routes, _adapters, key_set) = setup(true, None).await;
    let session_cookie = establish_password_session(&routes).await;

    let es_key = Es256SigningKey::from_scalar([0x15_u8; 32]).unwrap();
    let (x, y) = es_key.public_key().coordinates();
    let es_pub = PasskeyPublicKey::es256(x, y).expect("valid P-256 key");

    let ed_key = Ed25519SigningKey::from_seed([0x26_u8; 32]);
    let ed_pub =
        PasskeyPublicKey::ed25519(ed_key.public_key().as_bytes()).expect("valid Ed25519 key");

    // Enroll ES256 passkey.
    let (opts1, es_cred_id) = enroll_passkey(
        &routes,
        &session_cookie,
        b"es256-resident-1",
        &es_pub,
        1,
        "Work key",
    )
    .await;
    assert_eq!(opts1["excludeCredentials"].as_array().unwrap().len(), 0);

    // 1. Full discoverable ES256 passkey sign-in with UV -> acr:2, amr:["hwk","user","mfa"].
    let nonce_uv = "passkey-uv-nonce-1";
    let auth_url = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&nonce={nonce_uv}&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, auth_headers, signin_html) =
        ask_with(&routes, Method::GET, &auth_url, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(signin_html.contains("data-webauthn-mode=\"signin\""));
    assert!(signin_html.contains("id=\"passkey-signin-button\""));
    assert!(signin_html.contains("<script src=\"/assets/webauthn.js\" defer></script>"));
    let handle = extract_input_value(&signin_html, "handle");
    let correlator = extract_cookie(&auth_headers, CORRELATOR_COOKIE).expect("correlator");

    let (status, _, opt_body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={correlator}")),
        ],
        &serde_json::json!({ "handle": handle }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_opts: serde_json::Value = serde_json::from_str(&opt_body).unwrap();
    let challenge_id = auth_opts["challenge_id"].as_str().unwrap();
    let challenge = auth_opts["challenge"].as_str().unwrap();
    assert_eq!(auth_opts["rp_id"], "localhost");

    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://localhost:8080"}}"#
    );
    let auth_data = build_assertion_auth_data("localhost", FLAG_UP | FLAG_UV, 2);
    let mut signed_msg = auth_data.clone();
    signed_msg.extend_from_slice(&carozo_crypto::sha256(client_data.as_bytes()));
    let sig_es = es_key.sign_der(&signed_msg);

    let (status, finish_headers, finish_body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": challenge_id,
            "credential_id": es_cred_id,
            "authenticator_data": encode_base64url(&auth_data),
            "client_data_json": encode_base64url(client_data.as_bytes()),
            "signature": encode_base64url(&sig_es),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "finish body: {finish_body}");
    let finish_json: serde_json::Value = serde_json::from_str(&finish_body).unwrap();
    assert_eq!(finish_json["ok"], true);
    assert_eq!(finish_json["subject"], "demo");
    assert_eq!(finish_json["client"], "sample-app");
    assert_eq!(finish_json["consent_url"], AUTHORIZE_CONSENT_PATH);
    let consent_handle = finish_json["handle"].as_str().unwrap();
    let new_correlator = extract_cookie(&finish_headers, CORRELATOR_COOKIE).expect("correlator");
    let level2_session = extract_cookie(&finish_headers, SESSION_COOKIE).expect("session");
    assert_eq!(new_correlator, consent_handle);

    // Follow consent_url to inspect the server-rendered consent prompt before approving.
    let (consent_page_status, consent_page_headers, consent_page_html) = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        &[(
            COOKIE,
            &format!("{SESSION_COOKIE}={level2_session}; {CORRELATOR_COOKIE}={new_correlator}"),
        )],
        "",
    )
    .await;
    assert_eq!(consent_page_status, StatusCode::OK);
    assert_eq!(
        consent_page_headers
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        REDIRECTING_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        consent_page_headers
            .get(REFERRER_POLICY_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        REFERRER_POLICY
    );
    assert!(consent_page_html.contains("sample-app"));
    assert!(consent_page_html.contains("demo"));
    assert_eq!(
        extract_input_value(&consent_page_html, "handle"),
        consent_handle
    );

    // Approve consent and exchange code for ID token.
    let (status, consent_headers, _) = ask_with(
        &routes,
        Method::POST,
        "/oauth2/authorize",
        &[
            (CONTENT_TYPE, "application/x-www-form-urlencoded"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={new_correlator}")),
        ],
        &format!("handle={consent_handle}&decision=approve"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = consent_headers.get(LOCATION).unwrap().to_str().unwrap();
    let code = extract_query_param(location, "code").expect("authorization code");

    let token_body = format!(
        "grant_type=authorization_code&code={code}&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&code_verifier={VERIFIER}"
    );
    let (status, _, token_resp) = ask_with(
        &routes,
        Method::POST,
        "/oauth2/token",
        &[(CONTENT_TYPE, "application/x-www-form-urlencoded")],
        &token_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tokens: serde_json::Value = serde_json::from_str(&token_resp).unwrap();
    let id_token = tokens["id_token"].as_str().expect("id_token");
    let access_token = tokens["access_token"].as_str().expect("access_token");
    let verified = VerifiedIdToken::verify(
        id_token,
        &Issuer::parse("https://localhost:8080").unwrap(),
        &carozo::ClientIdentifier::from(ClientId::parse("sample-app").unwrap()),
        &key_set,
        test_clock(),
        Some(&Nonce::parse(nonce_uv).unwrap()),
        Some(access_token),
    )
    .expect("ID token verifies");
    assert_eq!(verified.acr(), Some(Acr::Level2));
    assert_eq!(
        verified.amr().expect("amr claim present").as_strs(),
        vec!["hwk", "user", "mfa"]
    );
    assert_eq!(
        AuthStrength::try_from_parts(
            verified.acr().expect("acr claim present"),
            verified.amr().expect("amr claim present"),
        ),
        Some(AuthStrength::passkey_user_verified())
    );

    // Enroll Ed25519 backup passkey using the Level-2 UV session and confirm
    // excludeCredentials contains the first passkey.
    let (opts2, ed_cred_id) = enroll_passkey(
        &routes,
        &level2_session,
        b"ed25519-resident-1",
        &ed_pub,
        0,
        "Backup key",
    )
    .await;
    let excluded = opts2["excludeCredentials"].as_array().unwrap();
    assert_eq!(excluded.len(), 1);
    assert_eq!(excluded[0]["id"], es_cred_id);

    // 2. Full discoverable Ed25519 presence-only (UP, no UV) sign-in -> acr:1, amr:["hwk"].
    let nonce_up = "passkey-up-nonce-2";
    let auth_url2 = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&nonce={nonce_up}&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, auth_headers2, signin_html2) =
        ask_with(&routes, Method::GET, &auth_url2, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    let handle2 = extract_input_value(&signin_html2, "handle");
    let correlator2 = extract_cookie(&auth_headers2, CORRELATOR_COOKIE).expect("correlator");

    let (status, _, opt_body2) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={correlator2}")),
        ],
        &serde_json::json!({ "handle": handle2 }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_opts2: serde_json::Value = serde_json::from_str(&opt_body2).unwrap();
    let challenge_id2 = auth_opts2["challenge_id"].as_str().unwrap();
    let challenge2 = auth_opts2["challenge"].as_str().unwrap();

    let client_data2 = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge2}","origin":"https://localhost:8080"}}"#
    );
    let auth_data2 = build_assertion_auth_data("localhost", FLAG_UP, 0);
    let mut signed_msg2 = auth_data2.clone();
    signed_msg2.extend_from_slice(&carozo_crypto::sha256(client_data2.as_bytes()));
    let sig_ed = ed_key.sign(&signed_msg2);

    let (status, finish_headers2, finish_body2) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": challenge_id2,
            "credential_id": ed_cred_id,
            "authenticator_data": encode_base64url(&auth_data2),
            "client_data_json": encode_base64url(client_data2.as_bytes()),
            "signature": encode_base64url(&sig_ed),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let finish_json2: serde_json::Value = serde_json::from_str(&finish_body2).unwrap();
    let consent_handle2 = finish_json2["handle"].as_str().unwrap();
    let correlator_consent2 =
        extract_cookie(&finish_headers2, CORRELATOR_COOKIE).expect("correlator");

    let (status, consent_headers2, _) = ask_with(
        &routes,
        Method::POST,
        "/oauth2/authorize",
        &[
            (CONTENT_TYPE, "application/x-www-form-urlencoded"),
            (
                COOKIE,
                &format!("{CORRELATOR_COOKIE}={correlator_consent2}"),
            ),
        ],
        &format!("handle={consent_handle2}&decision=approve"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let code2 = extract_query_param(
        consent_headers2.get(LOCATION).unwrap().to_str().unwrap(),
        "code",
    )
    .expect("code2");

    let token_body2 = format!(
        "grant_type=authorization_code&code={code2}&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&code_verifier={VERIFIER}"
    );
    let (status, _, token_resp2) = ask_with(
        &routes,
        Method::POST,
        "/oauth2/token",
        &[(CONTENT_TYPE, "application/x-www-form-urlencoded")],
        &token_body2,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tokens2: serde_json::Value = serde_json::from_str(&token_resp2).unwrap();
    let verified2 = VerifiedIdToken::verify(
        tokens2["id_token"].as_str().unwrap(),
        &Issuer::parse("https://localhost:8080").unwrap(),
        &carozo::ClientIdentifier::from(ClientId::parse("sample-app").unwrap()),
        &key_set,
        test_clock(),
        Some(&Nonce::parse(nonce_up).unwrap()),
        tokens2["access_token"].as_str(),
    )
    .expect("presence-only ID token verifies");
    assert_eq!(verified2.acr(), Some(Acr::Level1));
    assert_eq!(
        verified2.amr().expect("amr claim present").as_strs(),
        vec!["hwk"]
    );
}

#[tokio::test]
async fn cloned_counter_replay_origin_mismatch_rpid_mismatch_and_lockout_are_enforced() {
    let _guard = CLOCK_LOCK.lock().await;
    reset_clock();
    let (routes, adapters, _) = setup(true, Some(3)).await;
    let session_cookie = establish_password_session(&routes).await;

    let es_key = Es256SigningKey::from_scalar([0x55_u8; 32]).unwrap();
    let (x, y) = es_key.public_key().coordinates();
    let es_pub = PasskeyPublicKey::es256(x, y).expect("valid P-256 key");
    let (_, cred_id) = enroll_passkey(
        &routes,
        &session_cookie,
        b"cloned-test-cred",
        &es_pub,
        10,
        "Key",
    )
    .await;

    // Helper to park a fresh authorization request and start WebAuthn auth options.
    let start_auth = || async {
        let auth_url = format!(
            "/oauth2/authorize?response_type=code&client_id=sample-app\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
             &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let (_, auth_headers, html) = ask_with(&routes, Method::GET, &auth_url, &[], "").await;
        let handle = extract_input_value(&html, "handle");
        let correlator = extract_cookie(&auth_headers, CORRELATOR_COOKIE).expect("correlator");
        let (status, _, body) = ask_with(
            &routes,
            Method::POST,
            WEBAUTHN_AUTH_OPTIONS_PATH,
            &[
                (CONTENT_TYPE, "application/json"),
                (COOKIE, &format!("{CORRELATOR_COOKIE}={correlator}")),
            ],
            &serde_json::json!({ "handle": handle }).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let opts: serde_json::Value = serde_json::from_str(&body).unwrap();
        (
            opts["challenge_id"].as_str().unwrap().to_owned(),
            opts["challenge"].as_str().unwrap().to_owned(),
        )
    };

    // 1. Cloned sign_count (equal to stored 10) is refused and emits passkey_cloned.
    let (cid1, ch1) = start_auth().await;
    let cd1 = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch1}","origin":"https://localhost:8080"}}"#
    );
    let ad1 = build_assertion_auth_data("localhost", FLAG_UP | FLAG_UV, 10);
    let mut m1 = ad1.clone();
    m1.extend_from_slice(&carozo_crypto::sha256(cd1.as_bytes()));
    let sig1 = es_key.sign_der(&m1);
    let (status, _, _) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": cid1,
            "credential_id": cred_id,
            "authenticator_data": encode_base64url(&ad1),
            "client_data_json": encode_base64url(cd1.as_bytes()),
            "signature": encode_base64url(&sig1),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let cloned_page = adapters
        .audit()
        .query(AuditQuery::new(None, Some(AuditEventKind::PasskeyCloned), None, None, 10).unwrap())
        .await
        .unwrap();
    assert_eq!(cloned_page.records.len(), 1);

    // Replaying the consumed challenge fails cleanly without consuming another attempt.
    let (status, _, _) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": cid1,
            "credential_id": cred_id,
            "authenticator_data": encode_base64url(&ad1),
            "client_data_json": encode_base64url(cd1.as_bytes()),
            "signature": encode_base64url(&sig1),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Origin mismatch fails (attempt 2 of 3).
    let (cid2, ch2) = start_auth().await;
    let cd2 =
        format!(r#"{{"type":"webauthn.get","challenge":"{ch2}","origin":"https://evil.example"}}"#);
    let ad2 = build_assertion_auth_data("localhost", FLAG_UP | FLAG_UV, 11);
    let mut m2 = ad2.clone();
    m2.extend_from_slice(&carozo_crypto::sha256(cd2.as_bytes()));
    let sig2 = es_key.sign_der(&m2);
    let (status, _, _) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": cid2,
            "credential_id": cred_id,
            "authenticator_data": encode_base64url(&ad2),
            "client_data_json": encode_base64url(cd2.as_bytes()),
            "signature": encode_base64url(&sig2),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. rpIdHash mismatch fails (attempt 3 of 3).
    let (cid3, ch3) = start_auth().await;
    let cd3 = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch3}","origin":"https://localhost:8080"}}"#
    );
    let ad3 = build_assertion_auth_data("evil.example", FLAG_UP | FLAG_UV, 12);
    let mut m3 = ad3.clone();
    m3.extend_from_slice(&carozo_crypto::sha256(cd3.as_bytes()));
    let sig3 = es_key.sign_der(&m3);
    let (status, _, _) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": cid3,
            "credential_id": cred_id,
            "authenticator_data": encode_base64url(&ad3),
            "client_data_json": encode_base64url(cd3.as_bytes()),
            "signature": encode_base64url(&sig3),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4. Fourth attempt triggers unified lockout (429 + Retry-After + attempt_limited audit).
    let (cid4, ch4) = start_auth().await;
    let cd4 = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch4}","origin":"https://localhost:8080"}}"#
    );
    let ad4 = build_assertion_auth_data("localhost", FLAG_UP | FLAG_UV, 13);
    let mut m4 = ad4.clone();
    m4.extend_from_slice(&carozo_crypto::sha256(cd4.as_bytes()));
    let sig4 = es_key.sign_der(&m4);
    let (status, resp_headers4, _) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "challenge_id": cid4,
            "credential_id": cred_id,
            "authenticator_data": encode_base64url(&ad4),
            "client_data_json": encode_base64url(cd4.as_bytes()),
            "signature": encode_base64url(&sig4),
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(resp_headers4.contains_key(RETRY_AFTER));
    let limited_page = adapters
        .audit()
        .query(AuditQuery::new(None, Some(AuditEventKind::AttemptLimited), None, None, 10).unwrap())
        .await
        .unwrap();
    assert_eq!(limited_page.records.len(), 1);
}

#[tokio::test]
async fn static_webauthn_csp_conditional_ui_and_zero_js_isolation_are_enforced() {
    let _guard = CLOCK_LOCK.lock().await;
    reset_clock();
    let (routes, _, _) = setup(true, None).await;
    let session_cookie = establish_password_session(&routes).await;

    // 1. /oauth2/authorize with [webauthn] enabled emits static WEBAUTHN_CONTENT_SECURITY_POLICY
    //    and Conditional UI markup with zero inline scripts.
    let auth_url = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, auth_headers, auth_html) =
        ask_with(&routes, Method::GET, &auth_url, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        auth_headers
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        WEBAUTHN_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        auth_headers
            .get(REFERRER_POLICY_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        REFERRER_POLICY
    );
    assert!(auth_html.contains("data-webauthn-mode=\"signin\""));
    assert!(auth_html.contains("autocomplete=\"username webauthn\""));
    assert!(auth_html.contains("id=\"passkey-section\""));
    assert!(auth_html.contains("id=\"passkey-signin-button\""));
    assert!(auth_html.contains("<script src=\"/assets/webauthn.js\" defer></script>"));
    assert!(!auth_html.contains("<script nonce="));
    let handle = extract_input_value(&auth_html, "handle");

    // 2. /oauth2/totp/enroll retains strictly zero-JS CSP.
    let (status, totp_headers, totp_html) = ask_with(
        &routes,
        Method::GET,
        "/oauth2/totp/enroll",
        &[(COOKIE, &format!("{SESSION_COOKIE}={session_cookie}"))],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        totp_headers
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        STRICT_ZERO_JS_CSP
    );
    assert_eq!(
        totp_headers
            .get(REFERRER_POLICY_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        REFERRER_POLICY
    );
    assert!(!totp_html.contains("<script"));

    // 3. /oauth2/webauthn/authenticate uses static WEBAUTHN_CONTENT_SECURITY_POLICY with
    //    form-action 'self', external /assets/webauthn.js, and zero duplicated consent form.
    let target = format!("{WEBAUTHN_AUTH_PATH}?handle={handle}");
    let (s1, h1, b1) = ask_with(&routes, Method::GET, &target, &[], "").await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(h1.get(CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(
        h1.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap(),
        WEBAUTHN_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        h1.get(REFERRER_POLICY_HEADER).unwrap().to_str().unwrap(),
        REFERRER_POLICY
    );
    assert!(b1.contains("data-webauthn-mode=\"passkey-only\""));
    assert!(b1.contains("<script src=\"/assets/webauthn.js\" defer></script>"));
    assert!(!b1.contains("consent-section"));
    assert!(!b1.contains("<script nonce="));

    // 4. /oauth2/webauthn/enroll uses static WEBAUTHN_CONTENT_SECURITY_POLICY and external script.
    let (e1, eh1, eb1) = ask_with(
        &routes,
        Method::GET,
        WEBAUTHN_ENROLL_PATH,
        &[(COOKIE, &format!("{SESSION_COOKIE}={session_cookie}"))],
        "",
    )
    .await;
    assert_eq!(e1, StatusCode::OK);
    assert_eq!(
        eh1.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap(),
        WEBAUTHN_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        eh1.get(REFERRER_POLICY_HEADER).unwrap().to_str().unwrap(),
        REFERRER_POLICY
    );
    assert!(eb1.contains("data-webauthn-mode=\"enroll\""));
    assert!(eb1.contains("<script src=\"/assets/webauthn.js\" defer></script>"));
    assert!(!eb1.contains("<script nonce="));

    // 5. /assets/webauthn.js serves on GET and returns 405 Allow: GET on POST when enabled.
    let (js_status, js_headers, js_body) =
        ask_with(&routes, Method::GET, WEBAUTHN_JS_PATH, &[], "").await;
    assert_eq!(js_status, StatusCode::OK);
    assert!(js_body.contains("isConditionalMediationAvailable"));
    assert_eq!(
        js_headers
            .get(REFERRER_POLICY_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        REFERRER_POLICY
    );
    let (js_post_status, js_post_headers, _) =
        ask_with(&routes, Method::POST, WEBAUTHN_JS_PATH, &[], "").await;
    assert_eq!(js_post_status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(js_post_headers.get(ALLOW).unwrap(), "GET");

    // 6. When [webauthn] is absent, /oauth2/authorize stays zero-JS with no passkey markup,
    //    and all /oauth2/webauthn/* routes plus /assets/webauthn.js return 404.
    let (disabled_routes, _, _) = setup(false, None).await;
    let (dis_status, dis_headers, dis_html) =
        ask_with(&disabled_routes, Method::GET, &auth_url, &[], "").await;
    assert_eq!(dis_status, StatusCode::OK);
    assert_eq!(
        dis_headers
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap(),
        STRICT_ZERO_JS_CSP
    );
    assert!(!dis_html.contains("<script"));
    assert!(!dis_html.contains("passkey"));
    assert!(dis_html.contains("autocomplete=\"username\""));
    assert!(!dis_html.contains("username webauthn"));

    for (method, path) in [
        (Method::GET, WEBAUTHN_AUTH_PATH),
        (Method::POST, WEBAUTHN_AUTH_OPTIONS_PATH),
        (Method::POST, WEBAUTHN_AUTH_FINISH_PATH),
        (Method::GET, WEBAUTHN_ENROLL_PATH),
        (Method::POST, WEBAUTHN_ENROLL_OPTIONS_PATH),
        (Method::POST, WEBAUTHN_ENROLL_FINISH_PATH),
        (Method::GET, WEBAUTHN_JS_PATH),
        (Method::POST, WEBAUTHN_JS_PATH),
    ] {
        let resp = disabled_routes
            .answer_with(method, path, headers(&[]), bytes::Bytes::new())
            .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn auth_options_requires_correlator_cookie_and_refuses_unknown_or_expired_handle_without_storing_challenges()
 {
    let _guard = CLOCK_LOCK.lock().await;
    reset_clock();
    let cfg = build_config(true, None);
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys load"));
    let challenges = Arc::new(persica_server::memory::MemoryChallengeStore::new());
    let adapters = Adapters::from_config(&cfg, test_clock)
        .expect("adapters build")
        .with_challenges(challenges.clone())
        .with_dpop_nonce_key(carozo::DpopNonceKey::from_bytes([0x42_u8; 32]));
    let routes = Routes::new(&cfg, file_keys.clone(), file_keys, adapters)
        .await
        .expect("routes build");

    // Park a live sign-in request to obtain a valid handle and correlator.
    let auth_url = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, auth_headers, signin_html) =
        ask_with(&routes, Method::GET, &auth_url, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    let handle = extract_input_value(&signin_html, "handle");
    let correlator = extract_cookie(&auth_headers, CORRELATOR_COOKIE).expect("correlator");

    // 1. Missing __Host-persica-correlator returns 400 invalid_request and stores zero challenges.
    let (status, resp_headers, body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({ "handle": handle }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp_headers.get(CACHE_CONTROL).unwrap(), "no-store");
    let err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"], "invalid_request");
    assert_eq!(challenges.len(), 0);

    // 2. Unknown handle with matching __Host-persica-correlator returns 400 (WebAuthnAuthBeginOutcome::Refused)
    //    and stores zero challenges.
    let unknown_handle = carozo::ParkedHandle::from_bytes([0xAB_u8; 16]).encode();
    let (status, resp_headers, body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={unknown_handle}")),
        ],
        &serde_json::json!({ "handle": unknown_handle }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp_headers.get(CACHE_CONTROL).unwrap(), "no-store");
    let err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"], "invalid_request");
    assert_eq!(challenges.len(), 0);

    // 3. Advance clock past parked-request lifetime so the parked handle expires;
    //    matching correlator returns 400 without storing any challenge.
    TEST_CLOCK_MS.fetch_add(600_000, Ordering::SeqCst);
    let (status, resp_headers, body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={correlator}")),
        ],
        &serde_json::json!({ "handle": handle }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp_headers.get(CACHE_CONTROL).unwrap(), "no-store");
    let err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"], "invalid_request");
    assert_eq!(challenges.len(), 0);
}

#[tokio::test]
async fn auth_finish_validates_correlator_cookie_and_optional_handle_without_burning_challenge() {
    let _guard = CLOCK_LOCK.lock().await;
    reset_clock();
    let cfg = build_config(true, None);
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys load"));
    let challenges = Arc::new(persica_server::memory::MemoryChallengeStore::new());
    let adapters = Adapters::from_config(&cfg, test_clock)
        .expect("adapters build")
        .with_challenges(challenges.clone())
        .with_dpop_nonce_key(carozo::DpopNonceKey::from_bytes([0x42_u8; 32]));
    let routes = Routes::new(&cfg, file_keys.clone(), file_keys, adapters)
        .await
        .expect("routes build");

    let auth_url = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let (status, auth_headers, signin_html) =
        ask_with(&routes, Method::GET, &auth_url, &[], "").await;
    assert_eq!(status, StatusCode::OK);
    let handle = extract_input_value(&signin_html, "handle");
    let correlator = extract_cookie(&auth_headers, CORRELATOR_COOKIE).expect("correlator");

    let (status, _, opt_body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={correlator}")),
        ],
        &serde_json::json!({ "handle": handle }).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_opts: serde_json::Value = serde_json::from_str(&opt_body).unwrap();
    let challenge_id = auth_opts["challenge_id"].as_str().unwrap();
    assert_eq!(challenges.len(), 1);

    // 1. Supplying `handle` without matching __Host-persica-correlator fails closed before consuming challenge.
    let (status, _, body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[(CONTENT_TYPE, "application/json")],
        &serde_json::json!({
            "handle": handle,
            "challenge_id": challenge_id,
            "credential_id": "AAAA",
            "authenticator_data": "AAAA",
            "client_data_json": "AAAA",
            "signature": "AAAA",
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"], "invalid_request");
    assert_eq!(challenges.len(), 1);

    // 2. Supplying an unknown __Host-persica-correlator cookie fails closed before consuming challenge.
    let unknown_handle = carozo::ParkedHandle::from_bytes([0xCD_u8; 16]).encode();
    let (status, _, body) = ask_with(
        &routes,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[
            (CONTENT_TYPE, "application/json"),
            (COOKIE, &format!("{CORRELATOR_COOKIE}={unknown_handle}")),
        ],
        &serde_json::json!({
            "challenge_id": challenge_id,
            "credential_id": "AAAA",
            "authenticator_data": "AAAA",
            "client_data_json": "AAAA",
            "signature": "AAAA",
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"], "invalid_request");
    assert_eq!(challenges.len(), 1);
}
