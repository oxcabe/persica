//! End-to-end tests for the isolated `[admin]` listener, Bearer authentication,
//! dynamic client and principal CRUD, dynamic discovery scope refresh, and
//! administrative lockout clearance.

mod support;

use core::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{AdminTokenHash, AuditEventKind, AuditQuery, KeyDirectory, Signer, Timestamp};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, RETRY_AFTER, SET_COOKIE,
    WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::admin_auth::{self, FIXTURE_ADMIN_TOKEN_VERIFIER};
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::service::Routes;
use persica_server::tls::Tls;
use persica_testkit::scan;

const DEV_ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";
const DEMO_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";
const DEMO_PASSWORD: &str = "demo-password-for-development";

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn config_with_admin(extra_toml: &str) -> Config {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml is readable");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let adjusted = base
        .replace(
            "directory = \"fixtures/keys\"",
            &format!("directory = \"{root}/fixtures/keys\""),
        )
        .replace(
            "certificate = \"fixtures/tls/dev-certificate.pem\"",
            &format!("certificate = \"{root}/fixtures/tls/dev-certificate.pem\""),
        )
        .replace(
            "key = \"fixtures/tls/dev-key.pem\"",
            &format!("key = \"{root}/fixtures/tls/dev-key.pem\""),
        )
        .replace(
            "verifier = \"fixtures/credentials/demo.phc\"",
            &format!("verifier = \"{root}/fixtures/credentials/demo.phc\""),
        )
        .replace(
            "secret_verifier = \"fixtures/credentials/sample-confidential.sha256\"",
            &format!(
                "secret_verifier = \"{root}/fixtures/credentials/sample-confidential.sha256\""
            ),
        )
        .replace(
            "token_verifier = \"fixtures/credentials/admin-token.sha256\"",
            &format!("token_verifier = \"{root}/fixtures/credentials/admin-token.sha256\""),
        );
    let combined = format!("{adjusted}\n{extra_toml}\n");
    Config::parse(Path::new("admin-test.toml"), &combined).expect("valid admin config")
}

async fn setup(extra_toml: &str) -> (Arc<Routes>, AdminRoutes, Adapters) {
    let cfg = config_with_admin(extra_toml);
    let admin_cfg = cfg.admin().expect("admin table configured");
    let token_hash = admin_auth::load(admin_cfg).expect("fixture admin token loads");
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters");
    let public_routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .expect("routes"),
    );
    let tls = Tls::load(cfg.tls()).expect("fixture tls loads");
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters.clone(),
        Arc::clone(&public_routes),
        file_keys,
        tls,
        &cfg,
    );
    (public_routes, admin_routes, adapters)
}

fn auth_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("auth header"),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers
}

fn cookie_pairs(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn fixture_admin_token_verifier_matches_dev_token() {
    let hash = AdminTokenHash::parse_verifier(FIXTURE_ADMIN_TOKEN_VERIFIER)
        .expect("fixture admin verifier parses");
    assert!(hash.matches(&carozo::Secret::new(DEV_ADMIN_TOKEN.to_owned())));
    assert!(!hash.matches(&carozo::Secret::new("wrong-token".to_owned())));
}

#[tokio::test]
async fn admin_surface_enforces_auth_isolation_zero_cors_and_rate_limit() {
    let (public_routes, admin_routes, adapters) = setup(
        r#"
[rate_limit]
admin_requests_per_minute = 3
"#,
    )
    .await;

    // Public listener never exposes administrative paths.
    let public_resp = public_routes.answer(Method::GET, "/admin/v1/clients").await;
    assert_eq!(public_resp.status(), StatusCode::NOT_FOUND);

    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));

    // Missing Bearer token -> 401 + WWW-Authenticate + admin_auth_failed audit.
    let mut origin_headers = HeaderMap::new();
    origin_headers.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let unauth = admin_routes
        .answer_from(
            Method::GET,
            "/admin/v1/clients",
            origin_headers,
            Bytes::new(),
            peer,
        )
        .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth.headers().contains_key(WWW_AUTHENTICATE));
    assert!(!unauth.headers().contains_key("access-control-allow-origin"));
    assert_eq!(
        unauth
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Wrong Bearer token -> 401.
    let wrong = admin_routes
        .answer_from(
            Method::GET,
            "/admin/v1/clients",
            auth_headers("wrong-admin-token"),
            Bytes::new(),
            peer,
        )
        .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // Valid Bearer token -> 200 (consumes 3rd permit in minute).
    let mut authed = auth_headers(DEV_ADMIN_TOKEN);
    authed.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let ok = admin_routes
        .answer_from(
            Method::GET,
            "/admin/v1/clients",
            authed.clone(),
            Bytes::new(),
            peer,
        )
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(!ok.headers().contains_key("access-control-allow-origin"));

    // 4th request from same peer -> 429 with Retry-After.
    let limited = admin_routes
        .answer_from(Method::GET, "/admin/v1/clients", authed, Bytes::new(), peer)
        .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(RETRY_AFTER));

    // Audit sink recorded both admin_auth_failed and rate_limited.
    let page = adapters
        .audit()
        .query(AuditQuery::default())
        .await
        .expect("audit query");
    assert!(
        page.records
            .iter()
            .any(|r| r.event == AuditEventKind::AdminAuthFailed.as_str())
    );
    assert!(
        page.records
            .iter()
            .any(|r| r.event == AuditEventKind::RateLimited.as_str())
    );
}

#[tokio::test]
async fn runtime_added_client_and_principal_complete_oidc_login_and_refresh_discovery() {
    let (public_routes, admin_routes, adapters) = setup("").await;

    // Reject unknown JSON fields cleanly with 400.
    let bad_json = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/clients",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"identifier":"x","unknown_field":true}"#),
        )
        .await;
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);

    // Reject non-JSON Content-Type with 415.
    let mut bad_ct = HeaderMap::new();
    bad_ct.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {DEV_ADMIN_TOKEN}")).unwrap(),
    );
    bad_ct.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let unsupported = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/clients",
            bad_ct,
            Bytes::from_static(b"{}"),
        )
        .await;
    assert_eq!(unsupported.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 1. Add a new client with a distinct scope `ops:runtime`.
    let client_payload = serde_json::json!({
        "identifier": "runtime-app",
        "client_type": "native",
        "redirect_uris": ["http://127.0.0.1:5199/callback"],
        "scopes": ["openid", "profile", "ops:runtime"],
        "audience": ["https://api.example.test"]
    });
    let created_client = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/clients",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(serde_json::to_vec(&client_payload).unwrap()),
        )
        .await;
    assert_eq!(created_client.status(), StatusCode::CREATED);
    let client_json: serde_json::Value = serde_json::from_slice(
        &created_client
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(client_json["identifier"], "runtime-app");
    assert_eq!(client_json["confidential"], false);

    // Duplicate registration returns 409 Conflict.
    let dup_client = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/clients",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(serde_json::to_vec(&client_payload).unwrap()),
        )
        .await;
    assert_eq!(dup_client.status(), StatusCode::CONFLICT);

    // Discovery document immediately reflects `ops:runtime` without restart.
    let disc = public_routes
        .answer(Method::GET, "/.well-known/openid-configuration")
        .await;
    assert_eq!(disc.status(), StatusCode::OK);
    let disc_json: serde_json::Value =
        serde_json::from_slice(&disc.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let scopes: Vec<&str> = disc_json["scopes_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        scopes.contains(&"ops:runtime"),
        "discovery scopes_supported must include newly registered scope: {scopes:?}"
    );

    // 2. Add a new principal at runtime.
    let principal_payload = serde_json::json!({
        "subject": "alice-sub",
        "name": "alice",
        "verifier": DEMO_PHC,
        "display_name": "Alice Operator",
        "email": "alice@example.test",
        "email_verified": true
    });
    let created_principal = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/principals",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(serde_json::to_vec(&principal_payload).unwrap()),
        )
        .await;
    assert_eq!(created_principal.status(), StatusCode::CREATED);
    let principal_bytes = created_principal
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let principal_text = std::str::from_utf8(&principal_bytes).unwrap();
    assert!(
        !principal_text.contains("$argon2id"),
        "principal view must never echo verifier hash"
    );

    // 3. Complete full authorization code + PKCE + OIDC flow with runtime client & principal.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let auth_query = format!(
        "/oauth2/authorize?response_type=code&client_id=runtime-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5199%2Fcallback\
         &scope=openid%20ops%3Aruntime&state=rt-1\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let sign_in_page = public_routes.answer(Method::GET, &auth_query).await;
    assert_eq!(sign_in_page.status(), StatusCode::OK);
    let cookies = cookie_pairs(sign_in_page.headers());
    let html = sign_in_page.into_body().collect().await.unwrap().to_bytes();
    let handle = scan::hidden_field(&html, "handle")
        .expect("handle")
        .to_owned();

    let mut form_headers = HeaderMap::new();
    form_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    form_headers.insert(COOKIE, HeaderValue::from_str(&cookies.join("; ")).unwrap());
    let consent_page = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            form_headers,
            Bytes::from(format!(
                "handle={handle}&username=alice&password={DEMO_PASSWORD}"
            )),
        )
        .await;
    assert_eq!(consent_page.status(), StatusCode::OK);
    let consent_cookies = cookie_pairs(consent_page.headers());
    let consent_html = consent_page.into_body().collect().await.unwrap().to_bytes();
    let consent_handle = scan::hidden_field(&consent_html, "handle")
        .expect("consent handle")
        .to_owned();

    let mut approve_headers = HeaderMap::new();
    approve_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    approve_headers.insert(
        COOKIE,
        HeaderValue::from_str(&consent_cookies.join("; ")).unwrap(),
    );
    let approved = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            approve_headers,
            Bytes::from(format!("handle={consent_handle}&decision=approve")),
        )
        .await;
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    let location = approved.headers().get(LOCATION).unwrap().to_str().unwrap();
    let code = scan::parameter(location, "code").expect("code");

    let mut tok_headers = HeaderMap::new();
    tok_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let token_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/token",
            tok_headers,
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&client_id=runtime-app\
                 &redirect_uri=http%3A%2F%2F127.0.0.1%3A5199%2Fcallback\
                 &code_verifier={verifier}"
            )),
        )
        .await;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tok_json: serde_json::Value =
        serde_json::from_slice(&token_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert!(tok_json["access_token"].as_str().is_some());
    assert!(tok_json["id_token"].as_str().is_some());

    // 4. Deleting the runtime client removes `ops:runtime` from discovery.
    let deleted = admin_routes
        .answer_with(
            Method::DELETE,
            "/admin/v1/clients/runtime-app",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let disc_after = public_routes
        .answer(Method::GET, "/.well-known/openid-configuration")
        .await;
    let disc_after_json: serde_json::Value =
        serde_json::from_slice(&disc_after.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let scopes_after: Vec<&str> = disc_after_json["scopes_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(!scopes_after.contains(&"ops:runtime"));

    // Audit trail contains both client & principal registration and sign-in success.
    let audit = adapters
        .audit()
        .query(AuditQuery::default())
        .await
        .expect("audit");
    assert!(
        audit
            .records
            .iter()
            .any(|r| r.event == AuditEventKind::AdminClientRegistered.as_str())
    );
    assert!(
        audit
            .records
            .iter()
            .any(|r| r.event == AuditEventKind::AdminPrincipalRegistered.as_str())
    );
    assert!(
        audit
            .records
            .iter()
            .any(|r| r.event == AuditEventKind::SigninSucceeded.as_str())
    );
    assert!(
        audit
            .records
            .iter()
            .any(|r| r.event == AuditEventKind::AdminClientDeleted.as_str())
    );
}

#[tokio::test]
async fn admin_lockout_clear_unblocks_locked_principal() {
    let (public_routes, admin_routes, adapters) = setup(
        r#"
[lockout]
max_attempts = 2
window_seconds = 60
lockout_seconds = 300
"#,
    )
    .await;

    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let auth_query = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&state=lock-1\
         &code_challenge={challenge}&code_challenge_method=S256"
    );

    // Exhaust 2 failed attempts to lock `demo`.
    for _ in 0..2 {
        let page = public_routes.answer(Method::GET, &auth_query).await;
        let cookies = cookie_pairs(page.headers());
        let html = page.into_body().collect().await.unwrap().to_bytes();
        let handle = scan::hidden_field(&html, "handle").unwrap().to_owned();
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        h.insert(COOKIE, HeaderValue::from_str(&cookies.join("; ")).unwrap());
        let resp = public_routes
            .answer_with(
                Method::POST,
                "/oauth2/authorize",
                h,
                Bytes::from(format!("handle={handle}&username=demo&password=wrong-pass")),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Even with the right password, `demo` is now locked out.
    let page = public_routes.answer(Method::GET, &auth_query).await;
    let cookies = cookie_pairs(page.headers());
    let html = page.into_body().collect().await.unwrap().to_bytes();
    let handle = scan::hidden_field(&html, "handle").unwrap().to_owned();
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    h.insert(COOKIE, HeaderValue::from_str(&cookies.join("; ")).unwrap());
    let locked = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            h,
            Bytes::from(format!(
                "handle={handle}&username=demo&password={DEMO_PASSWORD}"
            )),
        )
        .await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Administrator clears the lockout.
    let cleared = admin_routes
        .answer_with(
            Method::DELETE,
            "/admin/v1/lockouts/demo",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);

    // Sign-in now succeeds immediately.
    let page = public_routes.answer(Method::GET, &auth_query).await;
    let cookies = cookie_pairs(page.headers());
    let html = page.into_body().collect().await.unwrap().to_bytes();
    let handle = scan::hidden_field(&html, "handle").unwrap().to_owned();
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    h.insert(COOKIE, HeaderValue::from_str(&cookies.join("; ")).unwrap());
    let unlocked = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            h,
            Bytes::from(format!(
                "handle={handle}&username=demo&password={DEMO_PASSWORD}"
            )),
        )
        .await;
    assert_eq!(unlocked.status(), StatusCode::OK);

    let audit = adapters
        .audit()
        .query(AuditQuery::default())
        .await
        .expect("audit");
    assert!(
        audit
            .records
            .iter()
            .any(|r| r.event == AuditEventKind::AdminLockoutCleared.as_str())
    );
}

#[tokio::test]
async fn admin_key_rotation_api_stages_promotes_enforces_retention_and_retires_over_http() {
    use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
    use core::sync::atomic::{AtomicI64, Ordering};

    static CLOCK_MS: AtomicI64 = AtomicI64::new(1_700_000_000_000);
    fn stepped_clock() -> Timestamp {
        Timestamp::from_millis(CLOCK_MS.load(Ordering::SeqCst))
    }

    let dir = support::TempDir::new("admin-key-rotation");
    let es256 = Es256SigningKey::from_scalar([0x21u8; 32])
        .expect("valid p256")
        .to_pkcs8_pem()
        .expect("es256 pem");
    let ed25519 = Ed25519SigningKey::from_seed([0x42u8; 32])
        .to_pkcs8_pem()
        .expect("ed25519 pem");
    dir.write("es256-1.pem", es256.as_str(), 0o600);
    dir.write("ed25519-2.pem", ed25519.as_str(), 0o600);

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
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
active = "es256-1"
accept_fixture_key = false

[tls]
certificate = "{root}/fixtures/tls/dev-certificate.pem"
key = "{root}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#,
        dir = dir.path().display(),
    );
    let cfg = Config::parse(Path::new("admin-keys.toml"), &doc).expect("valid config");
    let token_hash = admin_auth::load(cfg.admin().unwrap()).expect("token hash");
    let file_keys = Arc::new(
        FileKeys::load_at(cfg.keys(), stepped_clock(), cfg.longest_token_lifetime())
            .expect("keys load"),
    );
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, stepped_clock).expect("adapters");
    let public_routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .expect("routes"),
    );
    let tls = Tls::load(cfg.tls()).expect("fixture tls loads");
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters.clone(),
        Arc::clone(&public_routes),
        file_keys,
        tls,
        &cfg,
    );

    // 1. Initial GET /admin/v1/keys reports es256-1 as active.
    let list = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/keys",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(list.status(), StatusCode::OK);
    let list_json: serde_json::Value =
        serde_json::from_slice(&list.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(list_json["active_kid"], "es256-1");
    assert_eq!(list_json["keys"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["keys"][0]["status"], "active");

    // 2. Stage ed25519-2 -> published in JWKS alongside es256-1 while es256-1 stays active.
    let staged = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/keys/stage",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"kid":"ed25519-2"}"#),
        )
        .await;
    assert_eq!(staged.status(), StatusCode::OK);
    let staged_json: serde_json::Value =
        serde_json::from_slice(&staged.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(staged_json["active_kid"], "es256-1");
    assert_eq!(staged_json["keys"].as_array().unwrap().len(), 2);

    let jwks = public_routes.answer(Method::GET, "/oauth2/jwks").await;
    let jwks_json: serde_json::Value =
        serde_json::from_slice(&jwks.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(jwks_json["keys"].as_array().unwrap().len(), 2);

    // 3. Promote ed25519-2 -> active switches to ed25519-2, es256-1 enters verify_only.
    let promoted = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/keys/promote",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"kid":"ed25519-2"}"#),
        )
        .await;
    assert_eq!(promoted.status(), StatusCode::OK);
    let promoted_json: serde_json::Value =
        serde_json::from_slice(&promoted.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(promoted_json["active_kid"], "ed25519-2");
    let es256_view = promoted_json["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == "es256-1")
        .unwrap();
    assert_eq!(es256_view["status"], "verify_only");
    let retire_at_ms = es256_view["retire_at_ms"].as_i64().unwrap();
    assert!(retire_at_ms > 1_700_000_000_000);

    // 4. Retiring active key or retiring before retention elapses returns 409 Conflict.
    let retire_active = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/keys/retire",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"kid":"ed25519-2"}"#),
        )
        .await;
    assert_eq!(retire_active.status(), StatusCode::CONFLICT);

    let retire_early = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/keys/retire",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"kid":"es256-1"}"#),
        )
        .await;
    assert_eq!(retire_early.status(), StatusCode::CONFLICT);
    let early_json: serde_json::Value =
        serde_json::from_slice(&retire_early.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(early_json["error"], "retention_not_elapsed");

    // 5. Advance clock to retire_at_ms and retire es256-1 -> JWKS drops es256-1.
    CLOCK_MS.store(retire_at_ms, Ordering::SeqCst);
    let retired = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/keys/retire",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"kid":"es256-1"}"#),
        )
        .await;
    assert_eq!(retired.status(), StatusCode::OK);
    let jwks_after = public_routes.answer(Method::GET, "/oauth2/jwks").await;
    let jwks_after_json: serde_json::Value =
        serde_json::from_slice(&jwks_after.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(jwks_after_json["keys"].as_array().unwrap().len(), 1);
    assert_eq!(jwks_after_json["keys"][0]["kid"], "ed25519-2");

    // 6. Re-staging the retired kid is refused with 409.
    let restage = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/keys/stage",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from_static(br#"{"kid":"es256-1"}"#),
        )
        .await;
    assert_eq!(restage.status(), StatusCode::CONFLICT);

    // 7. Audit endpoint exposes all three key rotation events.
    let audit_resp = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json: serde_json::Value =
        serde_json::from_slice(&audit_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let events: Vec<&str> = audit_json["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["event"].as_str())
        .collect();
    assert!(events.contains(&"admin_key_staged"), "{events:?}");
    assert!(events.contains(&"admin_key_promoted"), "{events:?}");
    assert!(events.contains(&"admin_key_retired"), "{events:?}");
}

#[tokio::test]
async fn admin_audit_endpoint_filters_and_paginates_signin_and_admin_events() {
    let (public_routes, admin_routes, _adapters) = setup("").await;

    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let auth_query = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=openid&state=audit-1\
         &code_challenge={challenge}&code_challenge_method=S256"
    );

    // Trigger one failed sign-in and one successful sign-in.
    for (password, expected_status) in [
        ("wrong-password", StatusCode::BAD_REQUEST),
        (DEMO_PASSWORD, StatusCode::OK),
    ] {
        let page = public_routes.answer(Method::GET, &auth_query).await;
        let cookies = cookie_pairs(page.headers());
        let html = page.into_body().collect().await.unwrap().to_bytes();
        let handle = scan::hidden_field(&html, "handle").unwrap().to_owned();
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        h.insert(COOKIE, HeaderValue::from_str(&cookies.join("; ")).unwrap());
        let resp = public_routes
            .answer_with(
                Method::POST,
                "/oauth2/authorize",
                h,
                Bytes::from(format!("handle={handle}&username=demo&password={password}")),
            )
            .await;
        assert_eq!(resp.status(), expected_status);
    }

    // Filter by signin_refused.
    let refused = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit?event=signin_refused",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(refused.status(), StatusCode::OK);
    let refused_json: serde_json::Value =
        serde_json::from_slice(&refused.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(refused_json["records"].as_array().unwrap().len(), 1);
    assert_eq!(refused_json["records"][0]["event"], "signin_refused");

    // Filter by signin_succeeded.
    let succeeded = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit?event=signin_succeeded",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(succeeded.status(), StatusCode::OK);
    let succeeded_json: serde_json::Value =
        serde_json::from_slice(&succeeded.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(succeeded_json["records"].as_array().unwrap().len(), 1);
    assert_eq!(succeeded_json["records"][0]["event"], "signin_succeeded");

    // Paginate with limit=1 and after_seq.
    let page1 = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit?limit=1",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(page1.status(), StatusCode::OK);
    let page1_json: serde_json::Value =
        serde_json::from_slice(&page1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let cursor = page1_json["next_cursor"].as_u64().expect("next_cursor");
    let page2 = admin_routes
        .answer_with(
            Method::GET,
            &format!("/admin/v1/audit?limit=1&after_seq={cursor}"),
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(page2.status(), StatusCode::OK);
    let page2_json: serde_json::Value =
        serde_json::from_slice(&page2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        page2_json["records"][0]["seq"].as_u64().unwrap() > cursor,
        "after_seq must advance strictly forward"
    );

    // Invalid query parameters return 400.
    for bad in [
        "/admin/v1/audit?event=not_a_real_event",
        "/admin/v1/audit?limit=0",
        "/admin/v1/audit?limit=201",
        "/admin/v1/audit?since_ms=200&until_ms=100",
        "/admin/v1/audit?unknown=1",
    ] {
        let resp = admin_routes
            .answer_with(
                Method::GET,
                bad,
                auth_headers(DEV_ADMIN_TOKEN),
                Bytes::new(),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn admin_factor_inspection_and_reset_routes_manage_totp_and_passkeys_with_audit() {
    let (public_routes, admin_routes, adapters) = setup(
        r#"
[webauthn]
rp_id = "localhost"
rp_name = "Admin Factor Test"
allowed_origins = ["https://localhost:8080"]
"#,
    )
    .await;

    // Unknown principal returns 404 on factors inspection.
    let missing = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/principals/no-such-user/factors",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Seed a TOTP factor + recovery codes and an Ed25519 passkey for `demo`.
    let demo_id = carozo::PrincipalId::parse("demo").unwrap();
    let totp_secret = carozo::TotpSecret::from_bytes(vec![0x33_u8; 20]).unwrap();
    let totp_factor =
        carozo::TotpFactor::new(carozo::TotpHash::Sha1, totp_secret, None, fixed_clock());
    let recovery_hashes = vec![
        carozo::RecoveryCodeHash::from_bytes([0x01; 32]),
        carozo::RecoveryCodeHash::from_bytes([0x02; 32]),
    ];
    adapters
        .totp_store()
        .set_totp(demo_id.clone(), totp_factor, recovery_hashes)
        .await
        .expect("set_totp");

    let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([0x77_u8; 32]);
    let passkey_id = carozo::PasskeyCredentialId::from_bytes(b"admin-passkey-1".to_vec()).unwrap();
    let passkey = carozo::PasskeyCredential::new(
        passkey_id.clone(),
        demo_id.clone(),
        carozo::PasskeyPublicKey::ed25519(ed_key.public_key().as_bytes())
            .expect("valid Ed25519 passkey"),
        4,
        fixed_clock(),
        None,
        "Laptop passkey",
    )
    .unwrap();
    adapters
        .passkey_store()
        .register_passkey(passkey)
        .await
        .expect("register_passkey");

    // 1. Inspect enrolled factors: verify metadata and zero secret leakage.
    let resp = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/principals/demo/factors",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body_text = std::str::from_utf8(&body_bytes).unwrap();
    assert!(
        !body_text.contains("secret"),
        "factors JSON must not leak secret fields"
    );
    let factors: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(factors["totp_enrolled"], true);
    assert_eq!(factors["totp_algorithm"], "SHA1");
    assert_eq!(factors["recovery_codes_remaining"], 2);
    let passkeys = factors["passkeys"].as_array().unwrap();
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0]["credential_id"], passkey_id.encode_base64url());
    assert_eq!(passkeys[0]["algorithm"], "Ed25519");
    assert_eq!(passkeys[0]["sign_count"], 4);
    assert_eq!(passkeys[0]["label"], "Laptop passkey");

    // 2. Delete the passkey via admin API -> 204, second delete -> 404, audit recorded.
    let passkey_path = format!(
        "/admin/v1/principals/demo/passkeys/{}",
        passkey_id.encode_base64url()
    );
    let del_pk = admin_routes
        .answer_with(
            Method::DELETE,
            &passkey_path,
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(del_pk.status(), StatusCode::NO_CONTENT);

    let del_pk_again = admin_routes
        .answer_with(
            Method::DELETE,
            &passkey_path,
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(del_pk_again.status(), StatusCode::NOT_FOUND);

    // Verify deleted passkey can no longer authenticate via WebAuthn finish.
    let auth_url = "/oauth2/authorize?response_type=code&client_id=sample-app\
        &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=openid\
        &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    let auth_resp = public_routes
        .answer_with(Method::GET, auth_url, HeaderMap::new(), Bytes::new())
        .await;
    let correlator_cookie = auth_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            raw.strip_prefix("__Host-persica-correlator=")
                .and_then(|rest| rest.split_once(';'))
                .map(|(val, _)| val.to_owned())
        })
        .expect("correlator cookie present");
    let auth_html = String::from_utf8(
        auth_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let handle = auth_html
        .split_once("name=\"handle\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(v, _)| v.to_owned())
        .unwrap();
    let mut json_headers = HeaderMap::new();
    json_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let mut opts_headers = json_headers.clone();
    opts_headers.insert(
        COOKIE,
        HeaderValue::from_str(&format!("__Host-persica-correlator={correlator_cookie}")).unwrap(),
    );
    let opts_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/webauthn/authenticate/options",
            opts_headers,
            Bytes::from(serde_json::json!({ "handle": handle }).to_string()),
        )
        .await;
    assert_eq!(opts_resp.status(), StatusCode::OK);
    let opts: serde_json::Value =
        serde_json::from_slice(&opts_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let finish_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/webauthn/authenticate/finish",
            json_headers,
            Bytes::from(
                serde_json::json!({
                    "challenge_id": opts["challenge_id"].as_str().unwrap(),
                    "credential_id": passkey_id.encode_base64url(),
                    "authenticator_data": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "client_data_json": "e30",
                    "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(finish_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Delete TOTP via admin API -> 204, second delete -> 404, audit recorded.
    let del_totp = admin_routes
        .answer_with(
            Method::DELETE,
            "/admin/v1/principals/demo/totp",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(del_totp.status(), StatusCode::NO_CONTENT);

    let del_totp_again = admin_routes
        .answer_with(
            Method::DELETE,
            "/admin/v1/principals/demo/totp",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(del_totp_again.status(), StatusCode::NOT_FOUND);

    // Factors endpoint now reflects zero enrolled factors.
    let after = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/principals/demo/factors",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(after.status(), StatusCode::OK);
    let after_json: serde_json::Value =
        serde_json::from_slice(&after.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(after_json["totp_enrolled"], false);
    assert!(after_json["totp_algorithm"].is_null());
    assert_eq!(after_json["recovery_codes_remaining"], 0);
    assert!(after_json["passkeys"].as_array().unwrap().is_empty());

    // Audit trail recorded both passkey_deleted and totp_deleted.
    let pk_audit = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit?event=passkey_deleted",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    let pk_json: serde_json::Value =
        serde_json::from_slice(&pk_audit.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(pk_json["records"].as_array().unwrap().len(), 1);

    let totp_audit = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit?event=totp_deleted",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    let totp_json: serde_json::Value =
        serde_json::from_slice(&totp_audit.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(totp_json["records"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn admin_token_ring_rotates_live_records_audit_and_fails_closed_on_invalid_file() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest as _, Sha256};
    use support::TempDir;

    let (_public_routes, admin_routes, adapters) = setup("").await;
    let ring = admin_routes.token_ring();

    // Initial token works.
    let initial = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/clients",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(initial.status(), StatusCode::OK);

    // Prepare a new mode-0600 verifier file.
    let dir = TempDir::new("admin-token-rotate");
    let new_token = "rotated-admin-token-with-sufficient-entropy-2026";
    let digest = Sha256::digest(new_token.as_bytes());
    let verifier = format!("sha256${}", URL_SAFE_NO_PAD.encode(digest));
    let verifier_path = dir.write("admin-token.sha256", &verifier, 0o600);

    let minimal_admin_cfg = |verifier_file: &Path| {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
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
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{root}/fixtures/tls/dev-certificate.pem"
key = "{root}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:0"
token_verifier = "{}"
"#,
            verifier_file.display()
        );
        Config::parse(Path::new("rotated-admin.toml"), &doc)
            .expect("valid rotated admin config")
            .admin()
            .cloned()
    };

    let admin_cfg = minimal_admin_cfg(&verifier_path);
    ring.reload_from_config(admin_cfg, adapters.audit().as_ref(), fixed_clock())
        .await
        .expect("valid rotated admin token verifier reloads");

    // Old token is rejected (401); new token is accepted (200).
    let old_resp = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/clients",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(old_resp.status(), StatusCode::UNAUTHORIZED);

    let new_resp = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/clients",
            auth_headers(new_token),
            Bytes::new(),
        )
        .await;
    assert_eq!(new_resp.status(), StatusCode::OK);

    // Audit trail contains admin_token_verifier_reloaded.
    let audit_resp = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/audit?event=admin_token_verifier_reloaded",
            auth_headers(new_token),
            Bytes::new(),
        )
        .await;
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json: serde_json::Value =
        serde_json::from_slice(&audit_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(audit_json["records"].as_array().unwrap().len(), 1);

    // Malformed verifier file fails closed and preserves rotated token.
    let bad_path = dir.write("bad.sha256", "not-a-valid-verifier", 0o600);
    assert!(
        ring.reload_from_config(
            minimal_admin_cfg(&bad_path),
            adapters.audit().as_ref(),
            fixed_clock()
        )
        .await
        .is_err()
    );

    // Shared-mode verifier file (0644) fails closed and preserves rotated token.
    let shared_path = dir.write("shared.sha256", &verifier, 0o644);
    assert!(
        ring.reload_from_config(
            minimal_admin_cfg(&shared_path),
            adapters.audit().as_ref(),
            fixed_clock()
        )
        .await
        .is_err()
    );

    // Omitting [admin] fails closed and preserves rotated token.
    assert!(
        ring.reload_from_config(None, adapters.audit().as_ref(), fixed_clock())
            .await
            .is_err()
    );

    let still_ok = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/clients",
            auth_headers(new_token),
            Bytes::new(),
        )
        .await;
    assert_eq!(still_ok.status(), StatusCode::OK);
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_rotates_admin_token_verifier_live_and_preserves_valid_token_on_error() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use persica_testkit::wire::{self, Request as WireRequest};
    use sha2::{Digest as _, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;
    use std::time::Duration;
    use support::{TempDir, TestServer};

    let bin = env!("CARGO_BIN_EXE_persica");
    let work = TempDir::new("admin-sighup-e2e");
    let deploy_dir = work.path().join("deploy");
    let init_out = Command::new(bin)
        .args([
            "init",
            "--dir",
            deploy_dir.to_str().expect("utf8"),
            "--issuer",
            "https://127.0.0.1:8080",
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run persica init");
    assert!(
        init_out.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("init emits JSON");
    let initial_token = init_json["admin"]["token"]
        .as_str()
        .expect("admin.token present")
        .to_owned();
    let cfg_path = deploy_dir.join("persica.toml");
    let cfg_text = fs::read_to_string(&cfg_path)
        .expect("read persica.toml")
        .replace("127.0.0.1:8443", "127.0.0.1:0");
    fs::write(&cfg_path, &cfg_text).expect("write persica.toml");

    let server = TestServer::builder().config(&cfg_path).spawn();
    let admin_addr = server.admin_addr().expect("server emitted admin_address");
    let ca_cert_path = server
        .ca_certificate()
        .expect("server emitted ca_certificate")
        .to_path_buf();

    let bearer = |token: &str| {
        HeaderValue::from_str(&format!("Bearer {token}")).expect("valid authorization header")
    };

    // 1. Initial token returns 200.
    let initial_resp = wire::send_async(
        &format!("https://{admin_addr}/admin/v1/clients"),
        Some(&ca_cert_path),
        &WireRequest::get().with_header(AUTHORIZATION, bearer(&initial_token)),
    )
    .await
    .expect("initial admin request");
    assert_eq!(initial_resp.status(), StatusCode::OK);

    // 2. Replace verifier file atomically (mode 0600) and send SIGHUP.
    let rotated_token = "sighup-rotated-admin-token-2026-entropy";
    let rotated_verifier = format!(
        "sha256${}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(rotated_token.as_bytes()))
    );
    let verifier_path = deploy_dir.join("secrets/admin-token.sha256");
    let staging_path = deploy_dir.join("secrets/admin-token.sha256.new");
    fs::write(&staging_path, format!("{rotated_verifier}\n")).expect("write staging verifier");
    fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    fs::rename(&staging_path, &verifier_path).expect("atomic rename verifier");

    server.send_sighup().expect("send SIGHUP");

    // Poll until SIGHUP reload completes (old token -> 401, new token -> 200).
    let mut rotated_ok = false;
    for _ in 0..40 {
        let resp = wire::send_async(
            &format!("https://{admin_addr}/admin/v1/clients"),
            Some(&ca_cert_path),
            &WireRequest::get().with_header(AUTHORIZATION, bearer(rotated_token)),
        )
        .await
        .expect("rotated admin request");
        if resp.status() == StatusCode::OK {
            rotated_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        rotated_ok,
        "rotated admin token must be accepted after SIGHUP"
    );

    let old_resp = wire::send_async(
        &format!("https://{admin_addr}/admin/v1/clients"),
        Some(&ca_cert_path),
        &WireRequest::get().with_header(AUTHORIZATION, bearer(&initial_token)),
    )
    .await
    .expect("old admin request");
    assert_eq!(old_resp.status(), StatusCode::UNAUTHORIZED);

    // Audit endpoint records admin_token_verifier_reloaded.
    let audit_resp = wire::send_async(
        &format!("https://{admin_addr}/admin/v1/audit?event=admin_token_verifier_reloaded"),
        Some(&ca_cert_path),
        &WireRequest::get().with_header(AUTHORIZATION, bearer(rotated_token)),
    )
    .await
    .expect("audit query");
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json: serde_json::Value =
        serde_json::from_slice(audit_resp.body()).expect("valid JSON");
    assert_eq!(audit_json["records"].as_array().unwrap().len(), 1);

    // 3. Corrupt verifier file and send SIGHUP -> previous valid token stays active.
    fs::write(&verifier_path, "corrupted-verifier\n").expect("corrupt verifier");
    server.send_sighup().expect("send second SIGHUP");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let still_valid = wire::send_async(
        &format!("https://{admin_addr}/admin/v1/clients"),
        Some(&ca_cert_path),
        &WireRequest::get().with_header(AUTHORIZATION, bearer(rotated_token)),
    )
    .await
    .expect("admin request after failed SIGHUP reload");
    assert_eq!(still_valid.status(), StatusCode::OK);

    drop(server);
}

#[tokio::test]
async fn admin_put_client_and_principal_are_idempotent_preserve_verifiers_and_validate_path_ids() {
    let (public_routes, admin_routes, _adapters) = setup("").await;

    // 1. PUT client without body identifier -> 201 Created, updates discovery scopes.
    let put_create = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/clients/put-cli",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "client_type": "native",
                    "redirect_uris": ["http://127.0.0.1:5173/cb"],
                    "scopes": ["openid", "put:v1"],
                    "audience": ["https://api.example.test"]
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(put_create.status(), StatusCode::CREATED);
    let created_json: serde_json::Value =
        serde_json::from_slice(&put_create.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(created_json["identifier"], "put-cli");

    let disc = public_routes
        .answer(Method::GET, "/.well-known/oauth-authorization-server")
        .await;
    let disc_text = String::from_utf8(
        disc.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(disc_text.contains("put:v1"), "{disc_text}");

    // 2. PUT client with mismatched body identifier -> 400 invalid_client_id.
    let mismatch = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/clients/put-cli",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "identifier": "other-cli",
                    "client_type": "native",
                    "redirect_uris": ["http://127.0.0.1:5173/cb"],
                    "scopes": ["openid"],
                    "audience": ["https://api.example.test"]
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    let mismatch_json: serde_json::Value =
        serde_json::from_slice(&mismatch.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(mismatch_json["error"], "invalid_client_id");

    // 3. PUT client with matching identifier -> 200 OK and updated scopes.
    let put_update = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/clients/put-cli",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "identifier": "put-cli",
                    "client_type": "native",
                    "redirect_uris": ["http://127.0.0.1:5173/cb"],
                    "scopes": ["openid", "put:v2"],
                    "audience": ["https://api.example.test"]
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(put_update.status(), StatusCode::OK);
    let updated_json: serde_json::Value =
        serde_json::from_slice(&put_update.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        updated_json["scopes"],
        serde_json::json!(["openid", "put:v2"])
    );

    // 4. PUT principal without verifier on create -> 400 verifier_required.
    let missing_verifier = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/principals/put-sub",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "name": "put-alice",
                    "display_name": "Alice"
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(missing_verifier.status(), StatusCode::BAD_REQUEST);
    let mv_json: serde_json::Value = serde_json::from_slice(
        &missing_verifier
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(mv_json["error"], "verifier_required");

    // 5. PUT principal with mismatched body subject -> 400 invalid_subject.
    let bad_sub = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/principals/put-sub",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "subject": "wrong-sub",
                    "name": "put-alice",
                    "verifier": DEMO_PHC
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(bad_sub.status(), StatusCode::BAD_REQUEST);
    let bs_json: serde_json::Value =
        serde_json::from_slice(&bad_sub.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(bs_json["error"], "invalid_subject");

    // 6. PUT principal create with verifier -> 201 Created, never echoes verifier.
    let p_create = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/principals/put-sub",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "name": "put-alice",
                    "verifier": DEMO_PHC,
                    "display_name": "Alice V1",
                    "email": "alice@example.test",
                    "email_verified": true
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(p_create.status(), StatusCode::CREATED);
    let p_create_bytes = p_create.into_body().collect().await.unwrap().to_bytes();
    assert!(
        !String::from_utf8_lossy(&p_create_bytes).contains("$argon2id$"),
        "PUT principal response must never echo verifier"
    );

    // 7. PUT principal update omitting verifier -> 200 OK, preserves password.
    let p_update = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/principals/put-sub",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "subject": "put-sub",
                    "name": "put-alice",
                    "display_name": "Alice V2",
                    "email": "alice@example.test",
                    "email_verified": true
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(p_update.status(), StatusCode::OK);
    let p_update_json: serde_json::Value =
        serde_json::from_slice(&p_update.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(p_update_json["display_name"], "Alice V2");

    // 8. PUT principal with conflicting sign-in name -> 409 already_exists.
    let p_conflict = admin_routes
        .answer_with(
            Method::PUT,
            "/admin/v1/principals/put-sub-2",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(
                serde_json::json!({
                    "name": "put-alice",
                    "verifier": DEMO_PHC
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(p_conflict.status(), StatusCode::CONFLICT);

    // 9. Audit trail records admin_client_updated and admin_principal_updated.
    for event in ["admin_client_updated", "admin_principal_updated"] {
        let audit_resp = admin_routes
            .answer_with(
                Method::GET,
                &format!("/admin/v1/audit?event={event}"),
                auth_headers(DEV_ADMIN_TOKEN),
                Bytes::new(),
            )
            .await;
        assert_eq!(audit_resp.status(), StatusCode::OK);
        let audit_json: serde_json::Value =
            serde_json::from_slice(&audit_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            audit_json["records"].as_array().unwrap().len(),
            1,
            "expected one {event} audit record"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn reconcile_cli_applies_idempotently_and_prunes_unlisted_entries() {
    use std::fs;
    use std::process::Command;
    use support::{TempDir, TestServer};

    let bin = env!("CARGO_BIN_EXE_persica");
    let work = TempDir::new("admin-reconcile-e2e");
    let deploy_dir = work.path().join("deploy");
    let init_out = Command::new(bin)
        .args([
            "init",
            "--dir",
            deploy_dir.to_str().expect("utf8"),
            "--issuer",
            "https://127.0.0.1:8080",
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run persica init");
    assert!(init_out.status.success());
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).expect("init JSON");
    let admin_token = init_json["admin"]["token"].as_str().expect("token");
    let token_file = work.write("admin.token", admin_token, 0o400);
    let bad_mode_token = work.write("admin-bad.token", admin_token, 0o644);
    let alice_phc = work.write("alice.phc", DEMO_PHC, 0o400);

    let cfg_path = deploy_dir.join("persica.toml");
    let cfg_text = fs::read_to_string(&cfg_path)
        .expect("read persica.toml")
        .replace("127.0.0.1:8443", "127.0.0.1:0");
    fs::write(&cfg_path, &cfg_text).expect("write persica.toml");

    let server = TestServer::builder().config(&cfg_path).spawn();
    let admin_url = server.admin_url().expect("server emitted admin_address");
    let ca_cert_path = server
        .ca_certificate()
        .expect("server emitted ca_certificate")
        .to_path_buf();

    let state_v1 = format!(
        r#"
[[clients]]
identifier = "portal-web"
client_type = "web"
redirect_uris = ["https://portal.example.com/callback"]
post_logout_redirect_uris = ["https://portal.example.com/signed-out"]
scopes = ["openid", "profile", "email"]
audience = ["https://api.example.com"]
grant_types = ["authorization_code", "refresh_token"]
require_pushed_authorization_requests = true
dpop_bound_access_tokens = true

[[clients]]
identifier = "mobile-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1/callback"]
scopes = ["openid", "profile"]
audience = ["https://api.example.com"]
grant_types = ["authorization_code", "refresh_token"]

[[principals]]
subject = "operator-alice"
name = "alice"
verifier_file = "{}"
display_name = "Alice Example"
email = "alice@example.com"
email_verified = true
"#,
        alice_phc.display()
    );
    let state_path = work.write("reconcile-state.toml", &state_v1, 0o444);

    // 1. Shared-mode --admin-token-file is refused without leaking secret bytes.
    let bad_run = Command::new(bin)
        .args([
            "reconcile",
            "--file",
            state_path.to_str().unwrap(),
            "--admin-url",
            &admin_url,
            "--admin-token-file",
            bad_mode_token.to_str().unwrap(),
            "--ca-bundle",
            ca_cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("run reconcile with bad mode");
    assert!(!bad_run.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_run.stderr);
    assert!(bad_stderr.contains("0644"), "{bad_stderr}");
    assert!(!bad_stderr.contains(admin_token), "must not leak token");

    // 2. First reconcile creates 2 clients and 1 principal.
    let run1 = Command::new(bin)
        .args([
            "reconcile",
            "--file",
            state_path.to_str().unwrap(),
            "--admin-url",
            &admin_url,
            "--admin-token-file",
            token_file.to_str().unwrap(),
            "--ca-bundle",
            ca_cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("run reconcile 1");
    assert!(
        run1.status.success(),
        "reconcile 1 stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let out1_text = String::from_utf8_lossy(&run1.stdout);
    assert!(!out1_text.contains(admin_token) && !out1_text.contains("$argon2id$"));
    let sum1: serde_json::Value = serde_json::from_slice(&run1.stdout).expect("JSON summary 1");
    assert_eq!(sum1["clients_created"], 2);
    assert_eq!(sum1["clients_updated"], 0);
    assert_eq!(sum1["clients_deleted"], 0);
    assert_eq!(sum1["principals_created"], 1);
    assert_eq!(sum1["principals_updated"], 0);
    assert_eq!(sum1["principals_deleted"], 0);

    // 3. Second reconcile is idempotent (updates existing entries, creates 0).
    let run2 = Command::new(bin)
        .args([
            "reconcile",
            "--file",
            state_path.to_str().unwrap(),
            "--admin-url",
            &admin_url,
            "--admin-token-file",
            token_file.to_str().unwrap(),
            "--ca-bundle",
            ca_cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("run reconcile 2");
    assert!(
        run2.status.success(),
        "reconcile 2 stderr: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let sum2: serde_json::Value = serde_json::from_slice(&run2.stdout).expect("JSON summary 2");
    assert_eq!(sum2["clients_created"], 0);
    assert_eq!(sum2["clients_updated"], 2);
    assert_eq!(sum2["principals_created"], 0);
    assert_eq!(sum2["principals_updated"], 1);

    // 4. Remove mobile-app and omit verifier_file on alice, then run with --prune.
    let state_v2 = r#"
[[clients]]
identifier = "portal-web"
client_type = "web"
redirect_uris = ["https://portal.example.com/callback"]
scopes = ["openid", "profile", "email"]
audience = ["https://api.example.com"]
grant_types = ["authorization_code", "refresh_token"]

[[principals]]
subject = "operator-alice"
name = "alice"
display_name = "Alice Updated"
email = "alice@example.com"
email_verified = true
"#;
    let state_v2_path = work.write("reconcile-state-v2.toml", state_v2, 0o444);
    let run3 = Command::new(bin)
        .args([
            "reconcile",
            "--file",
            state_v2_path.to_str().unwrap(),
            "--admin-url",
            &admin_url,
            "--admin-token-file",
            token_file.to_str().unwrap(),
            "--ca-bundle",
            ca_cert_path.to_str().unwrap(),
            "--prune",
        ])
        .output()
        .expect("run reconcile 3 with --prune");
    assert!(
        run3.status.success(),
        "reconcile 3 stderr: {}",
        String::from_utf8_lossy(&run3.stderr)
    );
    let sum3: serde_json::Value = serde_json::from_slice(&run3.stdout).expect("JSON summary 3");
    assert_eq!(sum3["clients_created"], 0);
    assert_eq!(sum3["clients_updated"], 1);
    assert_eq!(sum3["clients_deleted"], 1);
    assert_eq!(sum3["principals_created"], 0);
    assert_eq!(sum3["principals_updated"], 1);
    assert_eq!(sum3["principals_deleted"], 0);

    drop(server);
}

#[tokio::test]
async fn deleting_client_via_admin_api_immediately_revokes_active_grants() {
    use base64::Engine as _;

    let secret_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/credentials/sample-confidential.sha256"
    );
    let extra = format!(
        r#"
[[clients]]
identifier = "auditor-introspect"
client_type = "web"
scopes = ["api:read"]
audience = ["https://api.example.test"]
secret_verifier = "{secret_path}"
accept_fixture_secret = true
grant_types = ["client_credentials"]
introspect_audiences = ["https://api.example.test"]
"#
    );
    let (public_routes, admin_routes, _adapters) = setup(&extra).await;

    let confidential_secret = "sample-confidential-secret-for-development";
    let secret_hash = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/credentials/sample-confidential.sha256"
    ))
    .expect("fixture client secret verifier")
    .trim()
    .to_owned();

    // 1. Register a confidential client via Admin API.
    let create_payload = serde_json::json!({
        "identifier": "ephemeral-svc",
        "client_type": "web",
        "scopes": ["Api:Read", "OpenID"],
        "audience": ["https://api.example.test"],
        "secret_verifier": secret_hash,
        "grant_types": ["client_credentials"],
    });
    let create_resp = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/clients",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(create_payload.to_string()),
        )
        .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // 2. Mint a live client_credentials access token.
    let svc_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("ephemeral-svc:{confidential_secret}"))
    );
    let mut tok_headers = HeaderMap::new();
    tok_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    tok_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&svc_basic).expect("basic header"),
    );
    let tok_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/token",
            tok_headers,
            Bytes::from_static(b"grant_type=client_credentials&scope=OpenID+Api:Read"),
        )
        .await;
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_json: serde_json::Value =
        serde_json::from_slice(&tok_resp.into_body().collect().await.unwrap().to_bytes())
            .expect("token json");
    assert_eq!(tok_json["scope"], "Api:Read OpenID");
    let access_token = tok_json["access_token"].as_str().expect("access token");

    // 3. Introspect before deletion -> active: true.
    let auditor_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("auditor-introspect:{confidential_secret}"))
    );
    let mut intr_headers = HeaderMap::new();
    intr_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    intr_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auditor_basic).expect("auditor basic header"),
    );
    let before_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/introspect",
            intr_headers.clone(),
            Bytes::from(format!("token={access_token}")),
        )
        .await;
    assert_eq!(before_resp.status(), StatusCode::OK);
    let before_json: serde_json::Value =
        serde_json::from_slice(&before_resp.into_body().collect().await.unwrap().to_bytes())
            .expect("introspect json");
    assert_eq!(before_json["active"], true);
    assert_eq!(before_json["scope"], "Api:Read OpenID");

    // 4. Delete the client via Admin API.
    let del_resp = admin_routes
        .answer_with(
            Method::DELETE,
            "/admin/v1/clients/ephemeral-svc",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    // 5. Introspect immediately after deletion -> active: false.
    let after_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/introspect",
            intr_headers,
            Bytes::from(format!("token={access_token}")),
        )
        .await;
    assert_eq!(after_resp.status(), StatusCode::OK);
    let after_json: serde_json::Value =
        serde_json::from_slice(&after_resp.into_body().collect().await.unwrap().to_bytes())
            .expect("introspect json");
    assert_eq!(
        after_json["active"], false,
        "deleting a client via Admin API must immediately revoke its active grants"
    );
}

#[tokio::test]
async fn deleting_principal_via_admin_api_destroys_sessions_and_revokes_grants() {
    use base64::Engine as _;

    let secret_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/credentials/sample-confidential.sha256"
    );
    let extra = format!(
        r#"
[[clients]]
identifier = "auditor-principal-del"
client_type = "web"
scopes = ["example:read"]
audience = ["https://api.example.test"]
secret_verifier = "{secret_path}"
accept_fixture_secret = true
grant_types = ["client_credentials"]
introspect_audiences = ["https://api.example.test"]
"#
    );
    let (public_routes, admin_routes, _adapters) = setup(&extra).await;

    // 1. Register a fresh principal via Admin API using the fixture verifier.
    let create_principal = serde_json::json!({
        "subject": "transient-user-1",
        "name": "transient",
        "verifier": DEMO_PHC,
        "display_name": "Transient User",
        "email": "transient@example.test",
        "email_verified": true,
    });
    let created = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/principals",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::from(create_principal.to_string()),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    // 2. Complete interactive OAuth 2.1 authorization_code flow to establish
    //    both a live browser session cookie and active access + refresh tokens.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let auth_query = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=example%3Aread&state=del-principal-state\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let auth_resp = public_routes.answer(Method::GET, &auth_query).await;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let sign_in_cookies = cookie_pairs(auth_resp.headers());
    let sign_in_html = String::from_utf8(
        auth_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 html");
    let handle = scan::hidden_field(sign_in_html.as_bytes(), "handle")
        .expect("handle")
        .to_owned();

    let mut sign_in_headers = HeaderMap::new();
    sign_in_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    sign_in_headers.insert(
        COOKIE,
        HeaderValue::from_str(&sign_in_cookies.join("; ")).expect("cookie"),
    );
    let consent_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            sign_in_headers,
            Bytes::from(format!(
                "handle={handle}&username=transient&password={DEMO_PASSWORD}"
            )),
        )
        .await;
    assert_eq!(consent_resp.status(), StatusCode::OK);
    let session_cookies = cookie_pairs(consent_resp.headers());
    let session_prefix = format!("{}=", persica_server::cookie::SESSION_COOKIE);
    assert!(
        session_cookies
            .iter()
            .any(|pair| pair.starts_with(&session_prefix)),
        "expected live session cookie after sign-in"
    );
    let consent_html = String::from_utf8(
        consent_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 html");
    let consent_handle = scan::hidden_field(consent_html.as_bytes(), "handle")
        .expect("consent handle")
        .to_owned();

    let mut consent_headers = HeaderMap::new();
    consent_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    consent_headers.insert(
        COOKIE,
        HeaderValue::from_str(&session_cookies.join("; ")).expect("cookie"),
    );
    let approve_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            consent_headers,
            Bytes::from(format!("handle={consent_handle}&decision=approve")),
        )
        .await;
    assert_eq!(approve_resp.status(), StatusCode::SEE_OTHER);
    let location = approve_resp
        .headers()
        .get(LOCATION)
        .expect("location")
        .to_str()
        .unwrap();
    let code = scan::parameter(location, "code").expect("code");

    let mut form_headers = HeaderMap::new();
    form_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let token_resp = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers.clone(),
            Bytes::from(format!(
                "grant_type=authorization_code&code={code}&client_id=sample-app\
                 &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
                 &code_verifier={verifier}"
            )),
        )
        .await;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let tok_json: serde_json::Value =
        serde_json::from_slice(&token_resp.into_body().collect().await.unwrap().to_bytes())
            .expect("token json");
    let access_token = tok_json["access_token"].as_str().expect("access token");
    let refresh_token = tok_json["refresh_token"].as_str().expect("refresh token");

    // 3. Verify the browser session resumes before deletion (renders consent,
    //    not sign-in) and the access token introspects as active: true.
    let session_only: Vec<String> = session_cookies
        .into_iter()
        .filter(|pair| pair.starts_with(&session_prefix))
        .collect();
    let mut resume_headers = HeaderMap::new();
    resume_headers.insert(
        COOKIE,
        HeaderValue::from_str(&session_only.join("; ")).expect("session cookie"),
    );
    let resume_before = public_routes
        .answer_with(
            Method::GET,
            &auth_query,
            resume_headers.clone(),
            Bytes::new(),
        )
        .await;
    assert_eq!(resume_before.status(), StatusCode::OK);
    let resume_before_html = String::from_utf8(
        resume_before
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 html");
    assert!(
        resume_before_html.contains("name=\"decision\""),
        "live session cookie must resume directly to consent before principal deletion"
    );

    let confidential_secret = "sample-confidential-secret-for-development";
    let auditor_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("auditor-principal-del:{confidential_secret}"))
    );
    let mut intr_headers = HeaderMap::new();
    intr_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    intr_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auditor_basic).expect("auditor basic"),
    );
    let intr_before = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/introspect",
            intr_headers.clone(),
            Bytes::from(format!("token={access_token}")),
        )
        .await;
    assert_eq!(intr_before.status(), StatusCode::OK);
    let intr_before_json: serde_json::Value =
        serde_json::from_slice(&intr_before.into_body().collect().await.unwrap().to_bytes())
            .expect("introspect json");
    assert_eq!(intr_before_json["active"], true);

    // 4. Delete the principal via Admin API.
    let delete_resp = admin_routes
        .answer_with(
            Method::DELETE,
            "/admin/v1/principals/transient-user-1",
            auth_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);

    // 5. Verify immediate revocation across all three surfaces:
    //    (a) /oauth2/introspect returns active: false.
    let intr_after = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/introspect",
            intr_headers,
            Bytes::from(format!("token={access_token}")),
        )
        .await;
    assert_eq!(intr_after.status(), StatusCode::OK);
    let intr_after_json: serde_json::Value =
        serde_json::from_slice(&intr_after.into_body().collect().await.unwrap().to_bytes())
            .expect("introspect json");
    assert_eq!(
        intr_after_json["active"], false,
        "deleting a principal must immediately revoke active access tokens"
    );

    //    (b) Refresh token rotation fails with invalid_grant.
    let rotate_after = public_routes
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers,
            Bytes::from(format!(
                "grant_type=refresh_token&refresh_token={refresh_token}&client_id=sample-app"
            )),
        )
        .await;
    assert_eq!(rotate_after.status(), StatusCode::BAD_REQUEST);
    let rotate_json: serde_json::Value =
        serde_json::from_slice(&rotate_after.into_body().collect().await.unwrap().to_bytes())
            .expect("denial json");
    assert_eq!(rotate_json["error"], "invalid_grant");

    //    (c) The previously live session cookie no longer resumes a session
    //        (authorize falls back to the sign-in form instead of consent).
    let resume_after = public_routes
        .answer_with(Method::GET, &auth_query, resume_headers, Bytes::new())
        .await;
    assert_eq!(resume_after.status(), StatusCode::OK);
    let resume_after_html = String::from_utf8(
        resume_after
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 html");
    assert!(
        resume_after_html.contains("name=\"username\""),
        "deleted principal session cookie must not resume; expected sign-in form"
    );
    assert!(
        !resume_after_html.contains("name=\"decision\""),
        "deleted principal session cookie must not reach consent"
    );
}
