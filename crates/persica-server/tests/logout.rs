//! Integration tests for OpenID Connect RP-Initiated Logout
//! (`GET` and `POST /oauth2/session/end`).

mod support;

use std::path::Path;
use std::sync::Arc;

use carozo::{Recognized, SessionHash, Sessions};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
};
use http::{HeaderMap, Method, StatusCode};
use persica_server::composition::{Adapters, system_clock};
use persica_server::config::Config;
use persica_server::cookie::{CORRELATOR_COOKIE, LOGOUT_COOKIE, SESSION_COOKIE};
use persica_server::keys::FileKeys;
use persica_server::service::Routes;
use support::{ask_with, headers};

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PASSWORD: &str = "demo-password-for-development";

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
post_logout_redirect_uris = ["http://127.0.0.1:5173/signed-out"]
scopes = ["openid", "profile", "email"]
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{cred}"

[cors]
origins = ["http://127.0.0.1:5173"]
"#
    );
    Config::parse(Path::new("logout-test.toml"), &doc).expect("valid test config")
}

async fn setup() -> (Routes, Arc<dyn Sessions>) {
    let config = test_config();
    let keys = Arc::new(FileKeys::load(config.keys()).expect("load fixture key"));
    let adapters = Adapters::from_config(&config, system_clock).expect("build adapters");
    let sessions = Arc::clone(adapters.sessions());
    let routes = Routes::new(&config, keys.clone(), keys, adapters)
        .await
        .expect("build routes");
    (routes, sessions)
}

fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 63) as usize]));
        }
    }
    out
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

/// Runs full auth-code flow and returns `(session_cookie_value, access_token, id_token)`.
async fn login_and_issue_tokens(routes: &Routes) -> (String, String, String) {
    let auth_target = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=openid%20profile&code_challenge={CHALLENGE}&code_challenge_method=S256&nonce=logout-nonce"
    );
    let get = ask_with(routes, Method::GET, &auth_target, HeaderMap::new(), b"").await;
    assert_eq!(get.status, StatusCode::OK);
    let handle = extract_hidden(&get.body, "handle");
    let correlator = extract_cookie(&get.headers, CORRELATOR_COOKIE).expect("correlator cookie");

    let signin_body = format!("handle={handle}&username=demo&password={PASSWORD}");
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
    assert_eq!(signin.status, StatusCode::OK);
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
    )
}

#[tokio::test]
async fn matching_id_token_hint_auto_logouts_clears_cookie_and_redirects_with_state() {
    let (routes, sessions) = setup().await;
    let (session, _at, id_token) = login_and_issue_tokens(&routes).await;
    let session_hash = SessionHash::from_encoded_id(&session).unwrap();
    let now = system_clock();
    assert!(matches!(
        sessions.touch(session_hash, now, now).await.unwrap(),
        Recognized::Live(_)
    ));

    let target = format!(
        "/oauth2/session/end?id_token_hint={id_token}&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fsigned-out&state=bye-123"
    );
    let resp = ask_with(
        &routes,
        Method::GET,
        &target,
        headers(&[
            (COOKIE.as_str(), &format!("{SESSION_COOKIE}={session}")),
            (ORIGIN.as_str(), "http://127.0.0.1:5173"),
        ]),
        b"",
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers.get(LOCATION).unwrap().to_str().unwrap(),
        "http://127.0.0.1:5173/signed-out?state=bye-123"
    );
    assert!(
        resp.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
        "end-session endpoint must never emit CORS headers"
    );
    let set_cookies: Vec<&str> = resp
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("__Host-persica-session=; Max-Age=0")),
        "expected session cookie clearing header, got {set_cookies:?}"
    );
    assert!(matches!(
        sessions.touch(session_hash, now, now).await.unwrap(),
        Recognized::Unknown
    ));
}

#[tokio::test]
async fn missing_hint_with_live_session_requires_double_submit_confirmation() {
    let (routes, sessions) = setup().await;
    let (session, _at, _id_token) = login_and_issue_tokens(&routes).await;
    let session_hash = SessionHash::from_encoded_id(&session).unwrap();
    let now = system_clock();

    let resp = ask_with(
        &routes,
        Method::GET,
        "/oauth2/session/end?client_id=sample-app&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fsigned-out&state=confirm-1",
        headers(&[(COOKIE.as_str(), &format!("{SESSION_COOKIE}={session}"))]),
        b"",
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK);
    let csrf_cookie = extract_cookie(&resp.headers, LOGOUT_COOKIE).expect("logout CSRF cookie");
    let csrf_form = extract_hidden(&resp.body, "token");
    assert_eq!(csrf_cookie, csrf_form);

    // Mismatched CSRF cookie is refused without destroying the session.
    let bad_post = format!(
        "token={csrf_form}&client_id=sample-app&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fsigned-out&state=confirm-1&decision=approve"
    );
    let denied = ask_with(
        &routes,
        Method::POST,
        "/oauth2/session/end",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {LOGOUT_COOKIE}=wrong-token"),
            ),
        ]),
        bad_post.as_bytes(),
    )
    .await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST);
    assert!(denied.headers.get(LOCATION).is_none());
    assert!(matches!(
        sessions.touch(session_hash, now, now).await.unwrap(),
        Recognized::Live(_)
    ));

    // Matching CSRF cookie destroys the session and redirects.
    let ok = ask_with(
        &routes,
        Method::POST,
        "/oauth2/session/end",
        headers(&[
            (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            (
                COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={session}; {LOGOUT_COOKIE}={csrf_cookie}"),
            ),
        ]),
        bad_post.as_bytes(),
    )
    .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    assert_eq!(
        ok.headers.get(LOCATION).unwrap().to_str().unwrap(),
        "http://127.0.0.1:5173/signed-out?state=confirm-1"
    );
    assert!(matches!(
        sessions.touch(session_hash, now, now).await.unwrap(),
        Recognized::Unknown
    ));
}

#[tokio::test]
async fn unregistered_redirect_and_access_token_as_hint_refuse_without_redirect() {
    let (routes, _adapters) = setup().await;
    let (_session, access_token, _id_token) = login_and_issue_tokens(&routes).await;

    let bad_uri = ask_with(
        &routes,
        Method::GET,
        "/oauth2/session/end?client_id=sample-app&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2Fphish",
        HeaderMap::new(),
        b"",
    )
    .await;
    assert_eq!(bad_uri.status, StatusCode::BAD_REQUEST);
    assert!(bad_uri.headers.get(LOCATION).is_none());

    let at_hint = ask_with(
        &routes,
        Method::GET,
        &format!("/oauth2/session/end?id_token_hint={access_token}"),
        HeaderMap::new(),
        b"",
    )
    .await;
    assert_eq!(at_hint.status, StatusCode::BAD_REQUEST);
    assert!(at_hint.headers.get(LOCATION).is_none());
}

#[tokio::test]
async fn expired_id_token_hint_is_accepted_for_logout() {
    let (routes, sessions) = setup().await;

    // Sign an already-expired ID token directly using the fixture key.
    let pem = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/keys/es256-fixture.pem"
    ))
    .unwrap();
    let signing = carozo_crypto::Es256SigningKey::from_pkcs8_pem(&pem).unwrap();
    let header = b64url(br#"{"alg":"ES256","typ":"JWT","kid":"es256-fixture"}"#);
    let payload = b64url(
        br#"{"iss":"https://127.0.0.1:8080","sub":"demo","aud":"sample-app","iat":1700000000,"exp":1700000300}"#,
    );
    let input = format!("{header}.{payload}");
    let sig = b64url(&signing.sign(input.as_bytes()));
    let expired_hint = format!("{input}.{sig}");

    let (session, _at, _id_token) = login_and_issue_tokens(&routes).await;
    let session_hash = SessionHash::from_encoded_id(&session).unwrap();
    let now = system_clock();

    let resp = ask_with(
        &routes,
        Method::GET,
        &format!(
            "/oauth2/session/end?id_token_hint={expired_hint}&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fsigned-out"
        ),
        headers(&[(COOKIE.as_str(), &format!("{SESSION_COOKIE}={session}"))]),
        b"",
    )
    .await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers.get(LOCATION).unwrap().to_str().unwrap(),
        "http://127.0.0.1:5173/signed-out"
    );
    assert!(matches!(
        sessions.touch(session_hash, now, now).await.unwrap(),
        Recognized::Unknown
    ));
}
