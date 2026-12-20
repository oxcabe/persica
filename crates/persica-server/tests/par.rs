//! End-to-end TLS 1.3 and HTTP/2 integration tests for
//! Pushed Authorization Requests (`POST /oauth2/par`, RFC 9126 and RFC 10070
//! section 5), single-use client-bound `request_uri` consumption at
//! `GET /oauth2/authorize`, full authorization-code completion, and per-client
//! and server-wide PAR enforcement.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use bytes::Bytes;
use carozo::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, Challenge, CodeVerifier, KeyDirectory,
    PAR_REQUEST_URI_PREFIX, Signer, Timestamp, VerifiedAccessToken,
};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE,
    LOCATION, ORIGIN, PRAGMA, SET_COOKIE, VARY, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::server::Server;
use persica_server::service::{MAX_BODY_BYTES, Routes};
use persica_server::tls::Tls;
use serde_json::Value;
use tokio::sync::oneshot;

const SAMPLE_CONFIDENTIAL_SECRET: &str = "sample-confidential-secret-for-development";
const DEMO_PASSWORD: &str = "demo-password-for-development";
const BASE_NOW_MS: i64 = 1_700_000_000_000;
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

static TEST_CLOCK_MS: AtomicI64 = AtomicI64::new(BASE_NOW_MS);

fn test_clock() -> Timestamp {
    Timestamp::from_millis(TEST_CLOCK_MS.load(Ordering::SeqCst))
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

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[usize::from(byte >> 4)]));
                out.push(char::from(b"0123456789ABCDEF"[usize::from(byte & 0x0f)]));
            }
        }
    }
    out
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
    client_id: &str,
    aud: &str,
    jti: &str,
    now_ms: i64,
) -> String {
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "client-authentication+jwt",
        "kid": kid,
    });
    let payload = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "jti": jti,
        "iat": now_ms / 1_000,
        "exp": now_ms / 1_000 + 120,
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
    now_ms: i64,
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
        "iat": now_ms / 1_000,
        "exp": now_ms / 1_000 + 120,
    });
    let input = format!(
        "{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );
    let sig = b64_url_no_pad(&key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn build_config(policy_extra: &str, clients_extra: &str) -> Config {
    let base = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml is readable");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let adjusted = base
        .replace("listen = \"127.0.0.1:8080\"", "listen = \"127.0.0.1:0\"")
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
        )
        .replace(
            "id_token_lifetime_seconds = 300",
            &format!("id_token_lifetime_seconds = 300\n{policy_extra}"),
        );
    let combined = format!("{adjusted}\n{clients_extra}\n");
    Config::parse(Path::new("par-test.toml"), &combined).expect("valid PAR test config")
}

async fn start_tls_h2_server(
    config: &Config,
    clock: fn() -> Timestamp,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
    SocketAddr,
    Arc<FileKeys>,
) {
    let file_keys = Arc::new(FileKeys::load(config.keys()).expect("fixture keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(config, clock).expect("adapters build");
    let routes = Routes::new(config, directory, signer, adapters)
        .await
        .expect("routes build");
    let tls = Tls::load(config.tls()).expect("fixture tls loads");
    let server = Server::bind(config, tls, routes)
        .await
        .expect("loopback server binds");
    let addr = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stopped.await;
            })
            .await;
    });
    (stop, task, addr, file_keys)
}

async fn h2_send(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut sender = support::connect(addr).await;
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("https://{addr}{path}"));
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let request = builder.body(()).expect("h2 request builds");
    let (response_fut, mut stream) = sender
        .send_request(request, body.is_empty())
        .expect("h2 request sends");
    if !body.is_empty() {
        stream.send_data(body, true).expect("h2 body sends cleanly");
    }
    let response = response_fut.await.expect("h2 response arrives");
    let status = response.status();
    let resp_headers = response.headers().clone();
    let mut resp_body = Vec::new();
    let mut incoming = response.into_body();
    while let Some(Ok(frame)) = incoming.data().await {
        let _ = incoming.flow_control().release_capacity(frame.len());
        resp_body.extend_from_slice(&frame);
    }
    (status, resp_headers, Bytes::from(resp_body))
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

fn extract_hidden_handle(html: &str) -> String {
    let needle = "name=\"handle\" value=\"";
    let start = html.find(needle).expect("hidden handle input present") + needle.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote for handle");
    rest[..end].to_owned()
}

fn extract_cookies(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|raw| raw.split(';').next().unwrap_or("").to_owned())
        .collect()
}

fn extract_query_param(location: &str, name: &str) -> Option<String> {
    let query = location.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(v.to_owned());
        }
    }
    None
}

#[tokio::test]
async fn par_end_to_end_tls_h2_flow_security_controls_and_enforcement() {
    TEST_CLOCK_MS.store(BASE_NOW_MS, Ordering::SeqCst);

    let dir = support::TempDir::new("par-jwks");
    let es_key = carozo_crypto::Es256SigningKey::from_scalar([61u8; 32]).unwrap();
    let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([62u8; 32]);
    let jwks_doc = serde_json::json!({
        "keys": [
            es256_public_jwk("par-es-1", &es_key),
            ed25519_public_jwk("par-ed-1", &ed_key),
        ]
    });
    let jwks_path = dir.path().join("par-jwt-client.json");
    fs::write(&jwks_path, serde_json::to_string(&jwks_doc).unwrap()).unwrap();

    let extra_clients = format!(
        r#"
[[clients]]
identifier = "par-jwt-app"
client_type = "web"
redirect_uris = ["https://par.example/cb"]
scopes = ["openid", "example:read"]
audience = ["https://api.example.test"]
jwks_file = "{}"
require_pushed_authorization_requests = true
"#,
        jwks_path.display()
    );
    let cfg = build_config("", &extra_clients);
    let issuer = cfg.issuer().clone();
    let (stop, task, addr, file_keys) = start_tls_h2_server(&cfg, test_clock).await;

    let verifier = CodeVerifier::parse(VERIFIER).unwrap();
    let challenge = Challenge::from_verifier(&verifier);
    let challenge_str = challenge.as_str();

    // 1. Per-client `require_pushed_authorization_requests = true` rejects direct GET /oauth2/authorize.
    let direct_path = format!(
        "/oauth2/authorize?client_id=par-jwt-app&response_type=code\
         &redirect_uri={}&scope=openid%20example%3Aread\
         &code_challenge={challenge_str}&code_challenge_method=S256&state=direct-1",
        percent_encode("https://par.example/cb")
    );
    let (status, resp_headers, _) = h2_send(
        addr,
        Method::GET,
        &direct_path,
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(resp_headers.get(LOCATION).is_none());

    // 2. RFC 10070 §5: rejecting PAR endpoint URL and token endpoint URL as `aud` in private_key_jwt.
    for bad_aud in [
        format!("{}/oauth2/par", issuer.as_str()),
        format!("{}/oauth2/token", issuer.as_str()),
    ] {
        let bad_jwt = sign_es256_assertion(
            &es_key,
            "par-es-1",
            "par-jwt-app",
            &bad_aud,
            "jti-bad-aud-par",
            BASE_NOW_MS,
        );
        let body = format!(
            "response_type=code&redirect_uri={}&scope=openid+example%3Aread\
             &code_challenge={challenge_str}&code_challenge_method=S256\
             &client_assertion_type={}&client_assertion={bad_jwt}",
            percent_encode("https://par.example/cb"),
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        );
        let (st, hdrs, raw) = h2_send(
            addr,
            Method::POST,
            "/oauth2/par",
            form_headers(None),
            Bytes::from(body),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(hdrs.get(WWW_AUTHENTICATE).is_none());
        let json: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(json["error"], "invalid_client");
    }

    // 3. Reject `request_uri` inside PAR body (RFC 9126 §2.1).
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None),
        Bytes::from(format!(
            "client_id=sample-app&response_type=code&request_uri=urn%3Aexample%3A1\
             &code_challenge={challenge_str}&code_challenge_method=S256"
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_request"
    );

    // 4. Reject non-POST methods with 405 Allow: POST, and verify zero CORS headers even with registered Origin.
    for method in [Method::GET, Method::PUT, Method::OPTIONS] {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
        let (st, resp_hdrs, _) = h2_send(addr, method, "/oauth2/par", hdrs, Bytes::new()).await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp_hdrs.get(ALLOW).unwrap(), "POST");
        assert!(resp_hdrs.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        assert!(resp_hdrs.get(VARY).is_none());
    }

    // 5. Reject oversized body (> 65,536 bytes) with 413 Payload Too Large.
    let huge = vec![b'a'; MAX_BODY_BYTES + 1];
    let (st, _, _) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None),
        Bytes::from(huge),
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // 6. POST /oauth2/par with `client_secret_basic` (bad secret -> 401 WWW-Authenticate, good secret -> 201).
    let bad_basic = format!("Basic {}", b64_standard(b"sample-confidential:wrong"));
    let (st, hdrs, _) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(Some(&bad_basic)),
        Bytes::from(format!(
            "response_type=code&redirect_uri={}&code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("https://127.0.0.1:5174/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"persica\""
    );

    let good_basic = format!(
        "Basic {}",
        b64_standard(format!("sample-confidential:{SAMPLE_CONFIDENTIAL_SECRET}").as_bytes())
    );
    let mut basic_hdrs = form_headers(Some(&good_basic));
    basic_hdrs.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let (st, hdrs, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        basic_hdrs,
        Bytes::from(format!(
            "response_type=code&redirect_uri={}&code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("https://127.0.0.1:5174/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(hdrs.get(CACHE_CONTROL).unwrap(), "no-cache, no-store");
    assert_eq!(hdrs.get(PRAGMA).unwrap(), "no-cache");
    assert_eq!(hdrs.get(X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert!(hdrs.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    let basic_par: Value = serde_json::from_slice(&raw).unwrap();
    assert!(
        basic_par["request_uri"]
            .as_str()
            .unwrap()
            .starts_with(PAR_REQUEST_URI_PREFIX)
    );
    assert_eq!(basic_par["expires_in"], 60);

    // 7. POST /oauth2/par with public client (`sample-app`) -> 201 Created.
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None),
        Bytes::from(format!(
            "client_id=sample-app&response_type=code&redirect_uri={}&scope=example%3Aread\
             &code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let public_uri = serde_json::from_slice::<Value>(&raw).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(public_uri.starts_with(PAR_REQUEST_URI_PREFIX));

    // 8. POST /oauth2/par with Ed25519 `private_key_jwt` -> 201 Created, then verify expiry.
    let ed_jwt = sign_ed25519_assertion(
        &ed_key,
        "par-ed-1",
        "par-jwt-app",
        issuer.as_str(),
        "jti-ed-par-1",
        BASE_NOW_MS,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None),
        Bytes::from(format!(
            "response_type=code&redirect_uri={}&scope=openid+example%3Aread\
             &code_challenge={challenge_str}&code_challenge_method=S256\
             &client_assertion_type={}&client_assertion={ed_jwt}",
            percent_encode("https://par.example/cb"),
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let expiring_uri = serde_json::from_slice::<Value>(&raw).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();

    // Advance clock 61 seconds past 60s TTL -> expired request_uri fails closed.
    TEST_CLOCK_MS.store(BASE_NOW_MS + 61_000, Ordering::SeqCst);
    let (st, hdrs, _) = h2_send(
        addr,
        Method::GET,
        &format!(
            "/oauth2/authorize?client_id=par-jwt-app&request_uri={}",
            percent_encode(&expiring_uri)
        ),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(hdrs.get(LOCATION).is_none());

    // 9. Complete end-to-end PAR flow with ES256 `private_key_jwt` -> /oauth2/authorize -> sign-in -> consent -> /oauth2/token!
    let now_ms = BASE_NOW_MS + 61_000;
    let es_jwt = sign_es256_assertion(
        &es_key,
        "par-es-1",
        "par-jwt-app",
        issuer.as_str(),
        "jti-es-par-flow",
        now_ms,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None),
        Bytes::from(format!(
            "response_type=code&redirect_uri={}&scope=openid+example%3Aread\
             &code_challenge={challenge_str}&code_challenge_method=S256&state=par-flow-state&nonce=n-par\
             &client_assertion_type={}&client_assertion={es_jwt}",
            percent_encode("https://par.example/cb"),
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let flow_uri = serde_json::from_slice::<Value>(&raw).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();

    // Extra query parameter alongside request_uri is refused WITHOUT consuming the handle.
    let (st, hdrs, _) = h2_send(
        addr,
        Method::GET,
        &format!(
            "/oauth2/authorize?client_id=par-jwt-app&request_uri={}&scope=example:read",
            percent_encode(&flow_uri)
        ),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(hdrs.get(LOCATION).is_none());

    // Wrong client_id is refused WITHOUT consuming the rightful client's handle.
    let (st, hdrs, _) = h2_send(
        addr,
        Method::GET,
        &format!(
            "/oauth2/authorize?client_id=sample-app&request_uri={}",
            percent_encode(&flow_uri)
        ),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(hdrs.get(LOCATION).is_none());

    // Rightful client consumes the handle and receives the sign-in page.
    let authorize_par_path = format!(
        "/oauth2/authorize?client_id=par-jwt-app&request_uri={}",
        percent_encode(&flow_uri)
    );
    let (st, auth_hdrs, auth_html) = h2_send(
        addr,
        Method::GET,
        &authorize_par_path,
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let signin_handle = extract_hidden_handle(std::str::from_utf8(&auth_html).unwrap());
    let signin_cookies = extract_cookies(&auth_hdrs).join("; ");

    // Second GET with the same request_uri fails closed (strict single-use).
    let (st, hdrs, _) = h2_send(
        addr,
        Method::GET,
        &authorize_par_path,
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(hdrs.get(LOCATION).is_none());

    // Submit sign-in form.
    let mut signin_hdrs = form_headers(None);
    signin_hdrs.insert(COOKIE, HeaderValue::from_str(&signin_cookies).unwrap());
    let (st, consent_hdrs, consent_html) = h2_send(
        addr,
        Method::POST,
        "/oauth2/authorize",
        signin_hdrs,
        Bytes::from(format!(
            "handle={signin_handle}&username=demo&password={DEMO_PASSWORD}"
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let consent_handle = extract_hidden_handle(std::str::from_utf8(&consent_html).unwrap());
    let consent_cookies = extract_cookies(&consent_hdrs).join("; ");

    // Approve consent -> 303 redirect to https://par.example/cb with code, state, and iss.
    let mut approve_hdrs = form_headers(None);
    approve_hdrs.insert(COOKIE, HeaderValue::from_str(&consent_cookies).unwrap());
    let (st, redirect_hdrs, _) = h2_send(
        addr,
        Method::POST,
        "/oauth2/authorize",
        approve_hdrs,
        Bytes::from(format!("handle={consent_handle}&decision=approve")),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let location = redirect_hdrs.get(LOCATION).unwrap().to_str().unwrap();
    assert!(location.starts_with("https://par.example/cb?"));
    let code = extract_query_param(location, "code").expect("code in redirect");
    assert_eq!(
        extract_query_param(location, "state").as_deref(),
        Some("par-flow-state")
    );

    // Exchange authorization code at /oauth2/token with private_key_jwt + PKCE verifier!
    let token_jwt = sign_es256_assertion(
        &es_key,
        "par-es-1",
        "par-jwt-app",
        issuer.as_str(),
        "jti-es-token-exchange",
        now_ms,
    );
    let (st, _, token_raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}\
             &code_verifier={VERIFIER}&client_assertion_type={}&client_assertion={token_jwt}",
            percent_encode("https://par.example/cb"),
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token_json: Value = serde_json::from_slice(&token_raw).unwrap();
    let access_token = token_json["access_token"].as_str().unwrap();
    let pub_keys = file_keys.keys().await.unwrap();
    let verified = VerifiedAccessToken::verify(
        access_token,
        &issuer,
        &pub_keys,
        Timestamp::from_millis(now_ms),
    )
    .expect("access token verifies");
    assert_eq!(verified.client_id().as_str(), "par-jwt-app");
    assert_eq!(verified.subject(), "demo");
    assert!(token_json["id_token"].is_string());

    let _ = stop.send(());
    task.await.unwrap();
}

#[tokio::test]
async fn server_wide_par_enforcement_and_custom_par_lifetime_config() {
    let cfg = build_config(
        "par_request_lifetime_seconds = 120\nrequire_pushed_authorization_requests = true",
        "",
    );
    assert_eq!(cfg.policy().par_request_lifetime().as_secs(), 120);
    assert!(cfg.policy().require_pushed_authorization_requests());

    let (stop, task, addr, _) =
        start_tls_h2_server(&cfg, || Timestamp::from_millis(BASE_NOW_MS)).await;

    let verifier = CodeVerifier::parse(VERIFIER).unwrap();
    let challenge = Challenge::from_verifier(&verifier);
    let challenge_str = challenge.as_str();

    // Direct GET /oauth2/authorize for public client `sample-app` is rejected when server policy requires PAR.
    let direct = format!(
        "/oauth2/authorize?client_id=sample-app&response_type=code\
         &redirect_uri={}&scope=example%3Aread\
         &code_challenge={challenge_str}&code_challenge_method=S256",
        percent_encode("http://127.0.0.1:5173/callback")
    );
    let (st, hdrs, _) = h2_send(addr, Method::GET, &direct, HeaderMap::new(), Bytes::new()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(hdrs.get(LOCATION).is_none());

    // PAR push succeeds with custom 120s expires_in and GET /oauth2/authorize?client_id=...&request_uri=... succeeds.
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None),
        Bytes::from(format!(
            "client_id=sample-app&response_type=code&redirect_uri={}&scope=example%3Aread\
             &code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let json: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(json["expires_in"], 120);
    let uri = json["request_uri"].as_str().unwrap();

    let (st, _, _) = h2_send(
        addr,
        Method::GET,
        &format!(
            "/oauth2/authorize?client_id=sample-app&request_uri={}",
            percent_encode(uri)
        ),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let _ = stop.send(());
    task.await.unwrap();
}

#[test]
fn config_rejects_out_of_range_par_request_lifetime_seconds() {
    for bad in [0, 4, 601, 3600] {
        let base = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config/example.toml"
        ))
        .expect("example.toml is readable");
        let doc = base.replace(
            "id_token_lifetime_seconds = 300",
            &format!("id_token_lifetime_seconds = 300\npar_request_lifetime_seconds = {bad}"),
        );
        assert!(
            Config::parse(Path::new("bad-par.toml"), &doc).is_err(),
            "par_request_lifetime_seconds = {bad} must fail config validation"
        );
    }
}
