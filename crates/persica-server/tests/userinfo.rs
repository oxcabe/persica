//! HTTP integration tests for `GET` and `POST /oauth2/userinfo`.

mod support;

use std::path::Path;
use std::sync::Arc;

use carozo::Timestamp;
use carozo_crypto::Es256SigningKey;
use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, WWW_AUTHENTICATE};
use http::{Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::service::Routes;
use support::{
    CHALLENGE, DEMO_PASSWORD, DEMO_SALT, ISSUER, SAMPLE_CLIENT, SAMPLE_ORIGIN, SAMPLE_REDIRECT,
    TempDir, VERIFIER, ask, ask_with, fixture_certificate, fixture_key, handle_field, headers,
    location_parameter, submit_consent,
};

fn epoch() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn oidc_config(keys_dir: &Path, verifier: &Path) -> Config {
    let document = format!(
        "[server]\n\
         listen = \"127.0.0.1:0\"\n\
         issuer = \"{ISSUER}\"\n\
         \n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\
         \n\
         [keys]\n\
         directory = \"{keys_dir}\"\n\
         active = \"es256-u1\"\n\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"{cert}\"\n\
         key = \"{tls_key}\"\n\
         accept_fixture_key = true\n\
         \n\
         [[clients]]\n\
         identifier = \"{SAMPLE_CLIENT}\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"{SAMPLE_REDIRECT}\"]\n\
         scopes = [\"openid\", \"profile\", \"email\", \"example:read\"]\n\
         audience = [\"https://api.example.test\"]\n\
         \n\
         [principals]\n\
         accept_fixture_credential = false\n\
         \n\
         [[principals.accounts]]\n\
         subject = \"demo\"\n\
         name = \"demo\"\n\
         verifier = \"{verifier}\"\n\
         display_name = \"Demo Person\"\n\
         email = \"demo@example.test\"\n\
         email_verified = true\n\
         \n\
         [cors]\n\
         origins = [\"{SAMPLE_ORIGIN}\"]\n",
        keys_dir = keys_dir.display(),
        cert = fixture_certificate().display(),
        tls_key = fixture_key().display(),
        verifier = verifier.display(),
    );
    Config::parse(Path::new("userinfo-test.toml"), &document).expect("config parses")
}

async fn mint_tokens(routes: &Routes, scope: &str) -> serde_json::Value {
    let target = format!(
        "/oauth2/authorize?response_type=code&client_id={SAMPLE_CLIENT}\
         &redirect_uri={SAMPLE_REDIRECT}&scope={scope}&state=s1&nonce=n-1\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let form = ask(routes, Method::GET, &target).await;
    assert_eq!(form.status, StatusCode::OK);
    let handle = handle_field(&form);
    let body = format!("handle={handle}&username=demo&password={DEMO_PASSWORD}");
    let prompt = ask_with(
        routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &format!("__Host-persica-correlator={handle}")),
        ]),
        body.as_bytes(),
    )
    .await;
    assert_eq!(prompt.status, StatusCode::OK);
    let redirect = submit_consent(routes, &prompt, "approve").await;
    assert_eq!(redirect.status, StatusCode::SEE_OTHER);
    let code = location_parameter(&redirect, "code").expect("code");
    let token_body = format!(
        "grant_type=authorization_code&code={code}&client_id={SAMPLE_CLIENT}\
         &redirect_uri={SAMPLE_REDIRECT}&code_verifier={VERIFIER}"
    );
    let answer = ask_with(
        routes,
        Method::POST,
        "/oauth2/token",
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        token_body.as_bytes(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    serde_json::from_str(&answer.body).expect("token JSON")
}

#[tokio::test]
async fn userinfo_serves_scope_filtered_claims_with_cors_and_enforces_bearer_errors() {
    let dir = TempDir::new("userinfo-http");
    let pem = Es256SigningKey::from_scalar([0x51u8; 32])
        .unwrap()
        .to_pkcs8_pem()
        .unwrap();
    dir.write("es256-u1.pem", pem.as_str(), 0o600);
    let phc = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), DEMO_SALT).unwrap();
    let verifier = dir.write("demo.phc", phc.as_str(), 0o600);

    let cfg = oidc_config(dir.path(), &verifier);
    let file_keys =
        Arc::new(FileKeys::load_at(cfg.keys(), epoch(), cfg.longest_token_lifetime()).unwrap());
    let adapters = Adapters::from_config(&cfg, epoch).unwrap();
    let routes = Routes::new(&cfg, file_keys.clone(), file_keys, adapters)
        .await
        .unwrap();

    // 1. Missing bearer token -> 401 with Bearer realm challenge.
    let unauth = ask(&routes, Method::GET, "/oauth2/userinfo").await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
    assert!(
        unauth
            .headers
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Bearer")
    );

    // 2. Full openid profile email -> GET with Authorization header + exact-origin CORS.
    let full = mint_tokens(&routes, "openid%20profile%20email").await;
    let at = full["access_token"].as_str().unwrap();
    let id_token = full["id_token"].as_str().unwrap();

    let get_resp = ask_with(
        &routes,
        Method::GET,
        "/oauth2/userinfo",
        headers(&[
            ("authorization", &format!("Bearer {at}")),
            ("origin", SAMPLE_ORIGIN),
        ]),
        b"",
    )
    .await;
    assert_eq!(get_resp.status, StatusCode::OK);
    assert_eq!(
        get_resp.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        SAMPLE_ORIGIN
    );
    assert_eq!(get_resp.headers.get(CACHE_CONTROL).unwrap(), "no-store");
    let claims: serde_json::Value = serde_json::from_str(&get_resp.body).unwrap();
    assert_eq!(claims["sub"], "demo");
    assert_eq!(claims["name"], "Demo Person");
    assert_eq!(claims["preferred_username"], "demo");
    assert_eq!(claims["email"], "demo@example.test");
    assert_eq!(claims["email_verified"], true);

    // 3. POST with form-body access_token succeeds.
    let post_resp = ask_with(
        &routes,
        Method::POST,
        "/oauth2/userinfo",
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        format!("access_token={at}").as_bytes(),
    )
    .await;
    assert_eq!(post_resp.status, StatusCode::OK);

    // 4. POST with BOTH Authorization header and form body access_token -> 400 invalid_request.
    let dual_resp = ask_with(
        &routes,
        Method::POST,
        "/oauth2/userinfo",
        headers(&[
            ("authorization", &format!("Bearer {at}")),
            ("content-type", "application/x-www-form-urlencoded"),
        ]),
        format!("access_token={at}").as_bytes(),
    )
    .await;
    assert_eq!(dual_resp.status, StatusCode::BAD_REQUEST);

    // 5. Presenting the ID token as Bearer -> 401 invalid_token.
    let id_resp = ask_with(
        &routes,
        Method::GET,
        "/oauth2/userinfo",
        headers(&[("authorization", &format!("Bearer {id_token}"))]),
        b"",
    )
    .await;
    assert_eq!(id_resp.status, StatusCode::UNAUTHORIZED);

    // 6. Revoking the token makes UserInfo immediately return 401 invalid_token.
    let rev = ask_with(
        &routes,
        Method::POST,
        "/oauth2/revoke",
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        format!("client_id={SAMPLE_CLIENT}&token={at}").as_bytes(),
    )
    .await;
    assert_eq!(rev.status, StatusCode::OK);
    let after_revoke = ask_with(
        &routes,
        Method::GET,
        "/oauth2/userinfo",
        headers(&[("authorization", &format!("Bearer {at}"))]),
        b"",
    )
    .await;
    assert_eq!(after_revoke.status, StatusCode::UNAUTHORIZED);

    // 7. Non-openid access token -> 403 insufficient_scope.
    let no_openid = mint_tokens(&routes, "example:read").await;
    assert!(no_openid.get("id_token").is_none());
    let forbidden = ask_with(
        &routes,
        Method::GET,
        "/oauth2/userinfo",
        headers(&[(
            "authorization",
            &format!("Bearer {}", no_openid["access_token"].as_str().unwrap()),
        )]),
        b"",
    )
    .await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert!(
        forbidden
            .headers
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
}
