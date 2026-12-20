//! End-to-end tests for `private_key_jwt` client
//! authentication (RFC 7523 and RFC 10070), `client_credentials` token
//! issuance (RFC 6749 section 4.4), single-use `jti` replay protection, live
//! client JWKS rotation via the administrative API, `private_key_jwt` across
//! `/oauth2/introspect` and `/oauth2/revoke`, `/oauth2/userinfo` refusal, and
//! TOML `jwks_file` loading.

use core::net::{IpAddr, Ipv4Addr};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use carozo::{
    AuditEventKind, AuditQuery, CLIENT_ASSERTION_TYPE_JWT_BEARER, Issuer, KeyDirectory, Signer,
    Timestamp, VerifiedAccessToken,
};
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::admin_auth;
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::service::Routes;
use persica_server::tls::Tls;
use serde_json::Value;

const DEV_ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";
const SAMPLE_CONFIDENTIAL_SECRET: &str = "sample-confidential-secret-for-development";
const NOW_MS: i64 = 1_700_000_000_000;
const EXP_SECS: i64 = 1_700_000_120;

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(NOW_MS)
}

fn config_with_extra(extra_toml: &str) -> Config {
    let base = fs::read_to_string(concat!(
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
    Config::parse(Path::new("cc-test.toml"), &combined).expect("valid test config")
}

async fn setup(extra_toml: &str) -> (Arc<Routes>, AdminRoutes, Adapters, Arc<FileKeys>, Issuer) {
    let cfg = config_with_extra(extra_toml);
    let issuer = cfg.issuer().clone();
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
        Arc::clone(&file_keys),
        tls,
        &cfg,
    );
    (public_routes, admin_routes, adapters, file_keys, issuer)
}

fn admin_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {DEV_ADMIN_TOKEN}")).expect("auth header"),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers
}

fn form_headers(auth: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    if let Some(value) = auth {
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(value).expect("valid auth header"),
        );
    }
    headers
}

async fn read_json<B>(response: http::Response<B>) -> (StatusCode, Value)
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: core::fmt::Debug,
{
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    let json = serde_json::from_slice(&bytes).expect("valid JSON response");
    (status, json)
}

fn b64_encode(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(alphabet[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(alphabet[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(alphabet[((triple >> 6) & 0x3f) as usize]));
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(alphabet[(triple & 0x3f) as usize]));
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn b64_standard(bytes: &[u8]) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b64_encode(bytes, STD, true)
}

fn b64_url_no_pad(bytes: &[u8]) -> String {
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    b64_encode(bytes, URL, false)
}

fn es256_public_jwk(kid: &str, key: &carozo_crypto::Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": b64_url_no_pad(&x),
        "y": b64_url_no_pad(&y),
    })
}

fn ed25519_public_jwk(kid: &str, key: &carozo_crypto::Ed25519SigningKey) -> Value {
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "Ed25519",
        "kid": kid,
        "x": b64_url_no_pad(&key.public_key().as_bytes()),
    })
}

fn sign_es256_assertion(
    key: &carozo_crypto::Es256SigningKey,
    kid: &str,
    typ: &str,
    client_id: &str,
    aud: Value,
    jti: &str,
) -> String {
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": typ,
        "kid": kid,
    });
    let payload = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "jti": jti,
        "iat": NOW_MS / 1_000,
        "exp": EXP_SECS,
    });
    let input = format!(
        "{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );
    let sig = b64_url_no_pad(&key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_ed25519_assertion(
    key: &carozo_crypto::Ed25519SigningKey,
    kid: &str,
    client_id: &str,
    aud: &str,
    jti: &str,
) -> String {
    let header = serde_json::json!({
        "alg": "Ed25519",
        "typ": "client-authentication+jwt",
        "kid": kid,
    });
    let payload = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "jti": jti,
        "iat": NOW_MS / 1_000,
        "exp": EXP_SECS,
    });
    let input = format!(
        "{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );
    let sig = b64_url_no_pad(&key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

struct TempJwksFile {
    path: PathBuf,
}

impl TempJwksFile {
    fn write(prefix: &str, content: &str) -> TempJwksFile {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "persica-cc-test-{prefix}-{}-{n}.json",
            std::process::id()
        ));
        fs::write(&path, content).expect("temp JWKS writes");
        TempJwksFile { path }
    }
}

impl Drop for TempJwksFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[tokio::test]
async fn private_key_jwt_client_credentials_rotation_introspect_revoke_and_userinfo_refusal() {
    let (public, admin, adapters, file_keys, issuer) = setup("").await;
    let peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    let es_key_1 = carozo_crypto::Es256SigningKey::from_scalar([41u8; 32]).unwrap();
    let ed_key_1 = carozo_crypto::Ed25519SigningKey::from_seed([42u8; 32]);
    let es_key_2 = carozo_crypto::Es256SigningKey::from_scalar([43u8; 32]).unwrap();

    // 1. Register a pure `client_credentials` confidential service account with ES256 + Ed25519 JWKS
    //    and NO redirect_uris through `POST /admin/v1/clients`.
    let register_body = serde_json::json!({
        "identifier": "billing-worker",
        "client_type": "web",
        "scopes": ["billing:read", "billing:write"],
        "audience": ["https://billing.example.test"],
        "grant_types": ["client_credentials"],
        "jwks": {
            "keys": [
                es256_public_jwk("svc-es-1", &es_key_1),
                ed25519_public_jwk("svc-ed-1", &ed_key_1),
            ]
        }
    });
    let resp = admin
        .answer_from(
            Method::POST,
            "/admin/v1/clients",
            admin_headers(),
            Bytes::from(serde_json::to_vec(&register_body).unwrap()),
            peer,
        )
        .await;
    let (status, created) = read_json(resp).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["identifier"], "billing-worker");
    assert_eq!(created["auth_method"], "private_key_jwt");
    assert_eq!(created["confidential"], true);
    assert_eq!(
        created["grant_types"],
        serde_json::json!(["client_credentials"])
    );
    assert_eq!(created["redirect_uris"], serde_json::json!([]));
    assert_eq!(created["issue_refresh_tokens"], false);
    assert_eq!(created["jwks"]["keys"].as_array().unwrap().len(), 2);

    // 2. Exchange `grant_type=client_credentials` with ES256 assertion and omitted `client_id`.
    let es_assertion = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-es-001",
    );
    let token_body = format!(
        "grant_type=client_credentials&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={es_assertion}"
    );
    let resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(None),
            Bytes::from(token_body.clone()),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(resp.headers().get(PRAGMA).unwrap(), "no-cache");
    let (_, token_json) = read_json(resp).await;
    assert_eq!(token_json["token_type"], "Bearer");
    assert_eq!(token_json["scope"], "billing:read billing:write");
    assert!(token_json.get("refresh_token").is_none());
    assert!(token_json.get("id_token").is_none());

    let access_token = token_json["access_token"].as_str().unwrap().to_owned();
    let published_keys = file_keys.keys().await.unwrap();
    let verified = VerifiedAccessToken::verify(
        &access_token,
        &issuer,
        &published_keys,
        Timestamp::from_millis(NOW_MS + 1_000),
    )
    .expect("issued access token verifies against published JWKS");
    assert_eq!(verified.subject(), "billing-worker");
    assert_eq!(verified.client_id().as_str(), "billing-worker");
    assert_eq!(verified.scope().to_string(), "billing:read billing:write");

    // 3. Replaying the exact same `jti` returns 400 invalid_client (no Authorization header,
    //    so no WWW-Authenticate per RFC 6749 section 5.2) and records ClientAssertionReplayed.
    let replay_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(None),
            Bytes::from(token_body),
        )
        .await;
    assert!(replay_resp.headers().get(WWW_AUTHENTICATE).is_none());
    let (status, err_json) = read_json(replay_resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err_json["error"], "invalid_client");

    let replay_audit = adapters
        .audit()
        .query(
            AuditQuery::new(
                None,
                Some(AuditEventKind::ClientAssertionReplayed),
                None,
                None,
                10,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_audit.records.len(), 1);
    assert_eq!(replay_audit.records[0].fields["client"], "billing-worker");

    // 4. Exchange with Ed25519 assertion, matching form `client_id`, and narrowed scope.
    let ed_assertion = sign_ed25519_assertion(
        &ed_key_1,
        "svc-ed-1",
        "billing-worker",
        issuer.as_str(),
        "jti-ed-001",
    );
    let narrowed_body = format!(
        "grant_type=client_credentials&client_id=billing-worker&scope=billing:read&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={ed_assertion}"
    );
    let resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(None),
            Bytes::from(narrowed_body),
        )
        .await;
    let (status, narrowed_json) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{narrowed_json}");
    assert_eq!(narrowed_json["scope"], "billing:read");

    // 5. RFC 10070 rejects token endpoint URL and multi-element aud arrays, plus cross-purpose typ.
    let bad_aud_endpoint = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(format!("{}/oauth2/token", issuer.as_str())),
        "jti-bad-aud-1",
    );
    let bad_aud_multi = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        serde_json::json!([issuer.as_str(), "https://other.example"]),
        "jti-bad-aud-2",
    );
    let bad_typ = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "at+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-bad-typ-1",
    );
    for assertion in [bad_aud_endpoint, bad_aud_multi, bad_typ] {
        let body = format!(
            "grant_type=client_credentials&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={assertion}"
        );
        let resp = public
            .answer_with(
                Method::POST,
                "/oauth2/token",
                form_headers(None),
                Bytes::from(body),
            )
            .await;
        assert!(resp.headers().get(WWW_AUTHENTICATE).is_none());
        let (status, err) = read_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"], "invalid_client");
    }

    // 6. Dual auth (Basic + client_assertion) and bad Basic secret return 401 + WWW-Authenticate: Basic.
    let dual_assertion = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-dual-1",
    );
    let basic_sample = format!(
        "Basic {}",
        b64_standard(format!("sample-confidential:{SAMPLE_CONFIDENTIAL_SECRET}").as_bytes())
    );
    let dual_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(Some(&basic_sample)),
            Bytes::from(format!(
                "grant_type=client_credentials&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={dual_assertion}"
            )),
        )
        .await;
    assert_eq!(dual_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        dual_resp.headers().get(WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"persica\""
    );

    let bad_basic = format!(
        "Basic {}",
        b64_standard(b"sample-confidential:wrong-secret-value")
    );
    let bad_basic_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(Some(&bad_basic)),
            Bytes::from("grant_type=client_credentials"),
        )
        .await;
    assert_eq!(
        bad_basic_resp.headers().get(WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"persica\""
    );
    let (status, err) = read_json(bad_basic_resp).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"], "invalid_client");

    // 7. Interactive confidential client without `client_credentials` grant gets `unauthorized_client`.
    let unauth_grant = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(Some(&basic_sample)),
            Bytes::from("grant_type=client_credentials"),
        )
        .await;
    let (status, err) = read_json(unauth_grant).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "unauthorized_client");

    // 8. `/oauth2/userinfo` refuses `client_credentials` access token with 401 `invalid_token`.
    let mut bearer_headers = HeaderMap::new();
    bearer_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {access_token}")).unwrap(),
    );
    let ui_resp = public
        .answer_with(
            Method::GET,
            "/oauth2/userinfo",
            bearer_headers,
            Bytes::new(),
        )
        .await;
    assert_eq!(ui_resp.status(), StatusCode::UNAUTHORIZED);
    let www = ui_resp
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(www.contains("invalid_token"), "unexpected challenge: {www}");

    // 9. `POST /oauth2/introspect` with `private_key_jwt` reports active=true for service token.
    let introspect_assertion = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-introspect-1",
    );
    let introspect_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/introspect",
            form_headers(None),
            Bytes::from(format!(
                "token={access_token}&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={introspect_assertion}"
            )),
        )
        .await;
    let (status, info) = read_json(introspect_resp).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["active"], true);
    assert_eq!(info["sub"], "billing-worker");
    assert_eq!(info["client_id"], "billing-worker");

    // 10. `POST /oauth2/revoke` with `private_key_jwt` revokes the service token immediately.
    let revoke_assertion = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-revoke-1",
    );
    let revoke_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/revoke",
            form_headers(None),
            Bytes::from(format!(
                "token={access_token}&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={revoke_assertion}"
            )),
        )
        .await;
    assert_eq!(revoke_resp.status(), StatusCode::OK);

    let introspect_after_assertion = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-introspect-2",
    );
    let after_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/introspect",
            form_headers(None),
            Bytes::from(format!(
                "token={access_token}&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={introspect_after_assertion}"
            )),
        )
        .await;
    let (status, after_json) = read_json(after_resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after_json, serde_json::json!({"active": false}));

    // 11. Rotate client JWKS live via `PUT /admin/v1/clients/billing-worker/jwks`.
    let rotated_jwks = serde_json::json!({
        "keys": [es256_public_jwk("svc-es-2", &es_key_2)]
    });
    let put_resp = admin
        .answer_from(
            Method::PUT,
            "/admin/v1/clients/billing-worker/jwks",
            admin_headers(),
            Bytes::from(serde_json::to_vec(&rotated_jwks).unwrap()),
            peer,
        )
        .await;
    let (status, updated) = read_json(put_resp).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["jwks"]["keys"][0]["kid"], "svc-es-2");

    // Old key fails immediately; new key succeeds immediately.
    let old_key_assertion = sign_es256_assertion(
        &es_key_1,
        "svc-es-1",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-after-rot-old",
    );
    let old_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(None),
            Bytes::from(format!(
                "grant_type=client_credentials&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={old_key_assertion}"
            )),
        )
        .await;
    assert_eq!(old_resp.status(), StatusCode::BAD_REQUEST);
    assert!(old_resp.headers().get(WWW_AUTHENTICATE).is_none());

    let new_key_assertion = sign_es256_assertion(
        &es_key_2,
        "svc-es-2",
        "client-authentication+jwt",
        "billing-worker",
        Value::String(issuer.as_str().to_owned()),
        "jti-after-rot-new",
    );
    let new_resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(None),
            Bytes::from(format!(
                "grant_type=client_credentials&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={new_key_assertion}"
            )),
        )
        .await;
    assert_eq!(new_resp.status(), StatusCode::OK);

    // 12. Admin JWKS validation guards: non-private_key_jwt -> 409, private member -> 400, unknown -> 404.
    let conflict_resp = admin
        .answer_from(
            Method::PUT,
            "/admin/v1/clients/sample-confidential/jwks",
            admin_headers(),
            Bytes::from(serde_json::to_vec(&rotated_jwks).unwrap()),
            peer,
        )
        .await;
    let (status, conflict_json) = read_json(conflict_resp).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict_json["error"], "not_private_key_jwt");

    let mut private_jwk = es256_public_jwk("svc-bad", &es_key_2);
    private_jwk
        .as_object_mut()
        .unwrap()
        .insert(String::from("d"), Value::String(String::from("secret")));
    let bad_jwks = serde_json::json!({"keys": [private_jwk]});
    let bad_resp = admin
        .answer_from(
            Method::PUT,
            "/admin/v1/clients/billing-worker/jwks",
            admin_headers(),
            Bytes::from(serde_json::to_vec(&bad_jwks).unwrap()),
            peer,
        )
        .await;
    let (status, bad_json) = read_json(bad_resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_json["error"], "invalid_jwks");

    let unknown_resp = admin
        .answer_from(
            Method::PUT,
            "/admin/v1/clients/no-such-client/jwks",
            admin_headers(),
            Bytes::from(serde_json::to_vec(&rotated_jwks).unwrap()),
            peer,
        )
        .await;
    assert_eq!(unknown_resp.status(), StatusCode::NOT_FOUND);

    // Verify Prometheus metrics count client_credentials access tokens and new audit events.
    let prom = adapters.metrics().render_prometheus(1);
    assert!(prom.contains("persica_tokens_issued_total{kind=\"access\"} 3\n"));
    assert!(prom.contains("persica_audit_events_total{event=\"client_credentials_issued\"} 3\n"));
    assert!(prom.contains("persica_audit_events_total{event=\"admin_client_jwks_updated\"} 1\n"));
}

#[tokio::test]
async fn toml_jwks_file_loads_service_client_and_rejects_invalid_configurations() {
    let key = carozo_crypto::Es256SigningKey::from_scalar([55u8; 32]).unwrap();
    let jwks_doc = serde_json::json!({
        "keys": [es256_public_jwk("toml-svc-k1", &key)]
    });
    let jwks_file = TempJwksFile::write("valid", &serde_json::to_string(&jwks_doc).unwrap());

    let extra = format!(
        r#"
[[clients]]
identifier = "toml-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
jwks_file = "{}"
"#,
        jwks_file.path.display()
    );
    let (public, _admin, _adapters, _file_keys, issuer) = setup(&extra).await;

    let assertion = sign_es256_assertion(
        &key,
        "toml-svc-k1",
        "client-authentication+jwt",
        "toml-service",
        Value::String(issuer.as_str().to_owned()),
        "jti-toml-1",
    );
    let resp = public
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers(None),
            Bytes::from(format!(
                "grant_type=client_credentials&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={assertion}"
            )),
        )
        .await;
    let (status, json) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["scope"], "jobs:run");

    // Private key member in jwks_file is rejected at composition startup.
    let mut bad_jwk = es256_public_jwk("bad-k1", &key);
    bad_jwk
        .as_object_mut()
        .unwrap()
        .insert(String::from("d"), Value::String(String::from("private")));
    let bad_file = TempJwksFile::write(
        "private",
        &serde_json::to_string(&serde_json::json!({"keys": [bad_jwk]})).unwrap(),
    );
    let bad_cfg = config_with_extra(&format!(
        r#"
[[clients]]
identifier = "bad-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
jwks_file = "{}"
"#,
        bad_file.path.display()
    ));
    assert!(
        Adapters::from_config(&bad_cfg, fixed_clock).is_err(),
        "private JWK member in jwks_file must fail startup"
    );

    // Public client with client_credentials fails Config::parse.
    let base = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .unwrap();
    let public_cc = format!(
        r#"{base}
[[clients]]
identifier = "public-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
"#
    );
    assert!(
        Config::parse(Path::new("bad.toml"), &public_cc).is_err(),
        "public client with client_credentials must fail parsing"
    );

    // Dual secret_verifier + jwks_file fails Config::parse.
    let dual_auth = format!(
        r#"{base}
[[clients]]
identifier = "dual-auth-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier = "fixtures/credentials/sample-confidential.sha256"
jwks_file = "{}"
"#,
        jwks_file.path.display()
    );
    assert!(
        Config::parse(Path::new("bad.toml"), &dual_auth).is_err(),
        "conflicting secret_verifier and jwks_file must fail parsing"
    );
}
