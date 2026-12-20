//! End-to-end TLS 1.3 and HTTP/2 integration tests for
//! DPoP sender binding (RFC 9449), stateless HMAC-SHA256 `DPoP-Nonce`
//! rotation and AS/RS surface separation, PAR + `dpop_jkt` binding,
//! public-client refresh token key binding vs confidential-client key
//! rotation, 27-member discovery metadata, CORS `Access-Control-Expose-Headers`,
//! and negative proof/downgrade attack refusals.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use bytes::Bytes;
use carozo::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, Challenge, CodeVerifier, KeyDirectory, Signer, Timestamp,
    VerifiedAccessToken, compute_ath,
};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, AUTHORIZATION, CONTENT_TYPE,
    COOKIE, LOCATION, ORIGIN, SET_COOKIE, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::dpop::{DPOP_HEADER, DPOP_NONCE_HEADER};
use persica_server::keys::FileKeys;
use persica_server::server::Server;
use persica_server::service::Routes;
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

fn es256_dpop_jwk(key: &carozo_crypto::Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": b64_url_no_pad(&x),
        "y": b64_url_no_pad(&y),
    })
}

fn ed25519_dpop_jwk(key: &carozo_crypto::Ed25519SigningKey) -> Value {
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64_url_no_pad(&key.public_key().as_bytes()),
    })
}

fn es256_jkt(key: &carozo_crypto::Es256SigningKey) -> String {
    let (x, y) = key.public_key().coordinates();
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        b64_url_no_pad(&x),
        b64_url_no_pad(&y),
    );
    b64_url_no_pad(&carozo_crypto::sha256(canonical.as_bytes()))
}

fn ed25519_jkt(key: &carozo_crypto::Ed25519SigningKey) -> String {
    let canonical = format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
        b64_url_no_pad(&key.public_key().as_bytes()),
    );
    b64_url_no_pad(&carozo_crypto::sha256(canonical.as_bytes()))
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

fn sign_es256_dpop(
    key: &carozo_crypto::Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_ms: i64,
    nonce: Option<&str>,
    access_token: Option<&str>,
) -> String {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": es256_dpop_jwk(key),
    });
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_ms / 1_000,
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    if let Some(tok) = access_token {
        payload["ath"] = Value::String(compute_ath(tok));
    }
    let input = format!(
        "{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );
    let sig = b64_url_no_pad(&key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_ed25519_dpop(
    key: &carozo_crypto::Ed25519SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_ms: i64,
    nonce: Option<&str>,
    access_token: Option<&str>,
) -> String {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "Ed25519",
        "jwk": ed25519_dpop_jwk(key),
    });
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_ms / 1_000,
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    if let Some(tok) = access_token {
        payload["ath"] = Value::String(compute_ath(tok));
    }
    let input = format!(
        "{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );
    let sig = b64_url_no_pad(&key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn build_config(dpop_table: &str, clients_extra: &str) -> Config {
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
        );
    let combined = format!("{adjusted}\n{dpop_table}\n{clients_extra}\n");
    Config::parse(Path::new("dpop-test.toml"), &combined).expect("valid DPoP test config")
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

fn form_headers(auth: Option<&str>, dpop: Option<&str>) -> HeaderMap {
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
    if let Some(proof) = dpop {
        headers.insert(
            DPOP_HEADER,
            HeaderValue::from_str(proof).expect("valid DPoP header"),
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

/// Runs GET /oauth2/authorize -> sign-in -> consent -> redirect and returns the
/// issued authorization code.
async fn complete_interactive_authorize(addr: SocketAddr, authorize_path: &str) -> String {
    let (st, auth_hdrs, auth_html) = h2_send(
        addr,
        Method::GET,
        authorize_path,
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let signin_handle = extract_hidden_handle(std::str::from_utf8(&auth_html).unwrap());
    let signin_cookies = extract_cookies(&auth_hdrs).join("; ");

    let mut signin_hdrs = form_headers(None, None);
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

    let mut approve_hdrs = form_headers(None, None);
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
    extract_query_param(location, "code").expect("authorization code in redirect")
}

#[tokio::test]
async fn dpop_client_credentials_with_private_key_jwt_nonce_rotation_and_introspect() {
    TEST_CLOCK_MS.store(BASE_NOW_MS, Ordering::SeqCst);

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let dir = support::TempDir::new("dpop-svc");
    let client_auth_key = carozo_crypto::Es256SigningKey::from_scalar([71u8; 32]).unwrap();
    let jwks_doc = serde_json::json!({
        "keys": [es256_public_jwk("svc-es-1", &client_auth_key)]
    });
    let jwks_path = dir.path().join("dpop-svc.json");
    fs::write(&jwks_path, serde_json::to_string(&jwks_doc).unwrap()).unwrap();

    let dpop_table = format!(
        r#"
[dpop]
require_nonce = true
nonce_lifetime_seconds = 120
nonce_secret = "{root}/fixtures/credentials/dpop-nonce.key"
accept_fixture_nonce_secret = true
"#
    );
    let extra_clients = format!(
        r#"
[[clients]]
identifier = "dpop-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["example:read"]
audience = ["https://api.example.test"]
jwks_file = "{}"
dpop_bound_access_tokens = true
"#,
        jwks_path.display()
    );
    let cfg = build_config(&dpop_table, &extra_clients);
    let issuer = cfg.issuer().clone();
    let token_htu = format!("{}/oauth2/token", issuer.as_str());
    let (stop, task, addr, file_keys) = start_tls_h2_server(&cfg, test_clock).await;

    // 1. Verify 27-member discovery metadata advertises DPoP, PAR, and private_key_jwt.
    let (st, _, disc_raw) = h2_send(
        addr,
        Method::GET,
        "/.well-known/openid-configuration",
        HeaderMap::new(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let disc: Value = serde_json::from_slice(&disc_raw).unwrap();
    assert_eq!(disc.as_object().unwrap().len(), 27);
    assert_eq!(
        disc["dpop_signing_alg_values_supported"],
        serde_json::json!([
            "ES256",
            "Ed25519",
            "ES384",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87"
        ])
    );
    assert_eq!(
        disc["pushed_authorization_request_endpoint"],
        format!("{}/oauth2/par", issuer.as_str())
    );
    assert_eq!(disc["require_pushed_authorization_requests"], false);

    // 2. Client with `dpop_bound_access_tokens = true` fails without DPoP header.
    let assertion_0 = sign_es256_assertion(
        &client_auth_key,
        "svc-es-1",
        "dpop-worker",
        issuer.as_str(),
        "svc-assert-0",
        BASE_NOW_MS,
    );
    let body_0 = format!(
        "grant_type=client_credentials&scope=example%3Aread\
         &client_assertion_type={}&client_assertion={assertion_0}",
        percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER)
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, None),
        Bytes::from(body_0),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    // 3. First DPoP request without nonce receives 400 use_dpop_nonce + AS DPoP-Nonce + CORS expose header.
    let dpop_es_key = carozo_crypto::Es256SigningKey::from_scalar([72u8; 32]).unwrap();
    let dpop_es_jkt = es256_jkt(&dpop_es_key);
    let proof_no_nonce = sign_es256_dpop(
        &dpop_es_key,
        "POST",
        &token_htu,
        "dpop-svc-1",
        BASE_NOW_MS,
        None,
        None,
    );
    let assertion_1 = sign_es256_assertion(
        &client_auth_key,
        "svc-es-1",
        "dpop-worker",
        issuer.as_str(),
        "svc-assert-1",
        BASE_NOW_MS,
    );
    let mut hdrs = form_headers(None, Some(&proof_no_nonce));
    hdrs.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let (st, resp_hdrs, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        hdrs,
        Bytes::from(format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={assertion_1}",
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER)
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "use_dpop_nonce"
    );
    let as_nonce = resp_hdrs
        .get(DPOP_NONCE_HEADER)
        .expect("DPoP-Nonce header returned on use_dpop_nonce")
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(as_nonce.len(), 34);
    assert_eq!(
        resp_hdrs.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "http://127.0.0.1:5173"
    );
    assert_eq!(
        resp_hdrs.get(ACCESS_CONTROL_EXPOSE_HEADERS).unwrap(),
        "DPoP-Nonce, WWW-Authenticate"
    );

    // 4. Retry with returned AS DPoP-Nonce -> 200 OK with token_type = "DPoP", cnf.jkt, and proactive DPoP-Nonce.
    let proof_with_nonce = sign_es256_dpop(
        &dpop_es_key,
        "POST",
        &token_htu,
        "dpop-svc-2",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let assertion_2 = sign_es256_assertion(
        &client_auth_key,
        "svc-es-1",
        "dpop-worker",
        issuer.as_str(),
        "svc-assert-2",
        BASE_NOW_MS,
    );
    let (st, resp_hdrs, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&proof_with_nonce)),
        Bytes::from(format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={assertion_2}",
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER)
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rotated_nonce = resp_hdrs
        .get(DPOP_NONCE_HEADER)
        .expect("proactive DPoP-Nonce header on 200 OK")
        .to_str()
        .unwrap()
        .to_owned();
    let tok_json: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(tok_json["token_type"], "DPoP");
    let access_token = tok_json["access_token"].as_str().unwrap();

    let pub_keys = file_keys.keys().await.unwrap();
    let verified = VerifiedAccessToken::verify(
        access_token,
        &issuer,
        &pub_keys,
        Timestamp::from_millis(BASE_NOW_MS),
    )
    .expect("DPoP access token verifies");
    assert_eq!(
        verified.cnf_jkt().map(|j| j.as_str()),
        Some(dpop_es_jkt.as_str())
    );

    // 5. Introspect DPoP access token -> active: true, token_type: "DPoP", cnf.jkt matches!
    let conf_basic = format!(
        "Basic {}",
        b64_standard(format!("sample-confidential:{SAMPLE_CONFIDENTIAL_SECRET}").as_bytes())
    );
    let (st, _, introspect_raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/introspect",
        form_headers(Some(&conf_basic), None),
        Bytes::from(format!("token={access_token}")),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let introspect_json: Value = serde_json::from_slice(&introspect_raw).unwrap();
    assert_eq!(introspect_json["active"], true);
    assert_eq!(introspect_json["token_type"], "DPoP");
    assert_eq!(introspect_json["cnf"]["jkt"], dpop_es_jkt);

    // 6. Second request using Ed25519 DPoP proof and the proactively rotated nonce succeeds on first attempt!
    let dpop_ed_key = carozo_crypto::Ed25519SigningKey::from_seed([73u8; 32]);
    let dpop_ed_jkt = ed25519_jkt(&dpop_ed_key);
    let ed_proof = sign_ed25519_dpop(
        &dpop_ed_key,
        "POST",
        &token_htu,
        "dpop-svc-ed-1",
        BASE_NOW_MS,
        Some(&rotated_nonce),
        None,
    );
    let assertion_3 = sign_es256_assertion(
        &client_auth_key,
        "svc-es-1",
        "dpop-worker",
        issuer.as_str(),
        "svc-assert-3",
        BASE_NOW_MS,
    );
    let (st, _, ed_raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&ed_proof)),
        Bytes::from(format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={}&client_assertion={assertion_3}",
            percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER)
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ed_tok_json: Value = serde_json::from_slice(&ed_raw).unwrap();
    assert_eq!(ed_tok_json["token_type"], "DPoP");
    let ed_verified = VerifiedAccessToken::verify(
        ed_tok_json["access_token"].as_str().unwrap(),
        &issuer,
        &pub_keys,
        Timestamp::from_millis(BASE_NOW_MS),
    )
    .unwrap();
    assert_eq!(
        ed_verified.cnf_jkt().map(|j| j.as_str()),
        Some(dpop_ed_jkt.as_str())
    );

    let _ = stop.send(());
    task.await.unwrap();
}

#[tokio::test]
async fn dpop_par_authorization_code_userinfo_and_rs_nonce_separation() {
    TEST_CLOCK_MS.store(BASE_NOW_MS, Ordering::SeqCst);

    let cfg = build_config("", "");
    let issuer = cfg.issuer().clone();
    let par_htu = format!("{}/oauth2/par", issuer.as_str());
    let token_htu = format!("{}/oauth2/token", issuer.as_str());
    let userinfo_htu = format!("{}/oauth2/userinfo", issuer.as_str());
    let (stop, task, addr, _) = start_tls_h2_server(&cfg, test_clock).await;

    let verifier = CodeVerifier::parse(VERIFIER).unwrap();
    let challenge = Challenge::from_verifier(&verifier);
    let challenge_str = challenge.as_str();

    let key_a = carozo_crypto::Es256SigningKey::from_scalar([81u8; 32]).unwrap();
    let key_b = carozo_crypto::Es256SigningKey::from_scalar([82u8; 32]).unwrap();
    let jkt_a = es256_jkt(&key_a);
    let jkt_b = es256_jkt(&key_b);

    // 1. PAR with DPoP header without nonce -> 400 use_dpop_nonce + AS DPoP-Nonce.
    let par_body_match = format!(
        "client_id=sample-app&response_type=code&redirect_uri={}\
         &scope=openid+profile+email&code_challenge={challenge_str}&code_challenge_method=S256\
         &dpop_jkt={jkt_a}",
        percent_encode("http://127.0.0.1:5173/callback")
    );
    let par_proof_0 = sign_es256_dpop(
        &key_a,
        "POST",
        &par_htu,
        "par-jti-0",
        BASE_NOW_MS,
        None,
        None,
    );
    let (st, hdrs, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None, Some(&par_proof_0)),
        Bytes::from(par_body_match.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "use_dpop_nonce"
    );
    let as_nonce = hdrs
        .get(DPOP_NONCE_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 2. PAR with mismatched `dpop_jkt` (key_b) vs DPoP header (key_a) -> 400 invalid_dpop_proof.
    let par_proof_mismatch = sign_es256_dpop(
        &key_a,
        "POST",
        &par_htu,
        "par-jti-mismatch",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None, Some(&par_proof_mismatch)),
        Bytes::from(format!(
            "client_id=sample-app&response_type=code&redirect_uri={}\
             &scope=openid+profile+email&code_challenge={challenge_str}&code_challenge_method=S256\
             &dpop_jkt={jkt_b}",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    // 3. PAR with matching DPoP proof + AS nonce -> 201 Created + proactive AS DPoP-Nonce.
    let par_proof_ok = sign_es256_dpop(
        &key_a,
        "POST",
        &par_htu,
        "par-jti-ok",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, par_hdrs, par_raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None, Some(&par_proof_ok)),
        Bytes::from(par_body_match),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(par_hdrs.get(DPOP_NONCE_HEADER).is_some());
    let request_uri = serde_json::from_slice::<Value>(&par_raw).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Complete /oauth2/authorize with PAR request_uri -> authorization code bound to jkt_a.
    let code = complete_interactive_authorize(
        addr,
        &format!(
            "/oauth2/authorize?client_id=sample-app&request_uri={}",
            percent_encode(&request_uri)
        ),
    )
    .await;

    // 5. First /oauth2/token attempt omits nonce -> 400 use_dpop_nonce WITHOUT burning the code!
    let tok_proof_no_nonce = sign_es256_dpop(
        &key_a,
        "POST",
        &token_htu,
        "tok-jti-no-nonce",
        BASE_NOW_MS,
        None,
        None,
    );
    let token_body = format!(
        "grant_type=authorization_code&client_id=sample-app&code={code}&redirect_uri={}\
         &code_verifier={VERIFIER}",
        percent_encode("http://127.0.0.1:5173/callback")
    );
    let (st, tok_hdrs, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&tok_proof_no_nonce)),
        Bytes::from(token_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "use_dpop_nonce"
    );
    let fresh_as_nonce = tok_hdrs
        .get(DPOP_NONCE_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 6. Retry /oauth2/token with matching key_a and fresh AS nonce -> 200 OK with DPoP access token!
    let tok_proof_ok = sign_es256_dpop(
        &key_a,
        "POST",
        &token_htu,
        "tok-jti-ok",
        BASE_NOW_MS,
        Some(&fresh_as_nonce),
        None,
    );
    let (st, _, tok_raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&tok_proof_ok)),
        Bytes::from(token_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tok_json: Value = serde_json::from_slice(&tok_raw).unwrap();
    assert_eq!(tok_json["token_type"], "DPoP");
    let access_token = tok_json["access_token"].as_str().unwrap().to_owned();

    // 7. Call GET /oauth2/userinfo with AS nonce -> MUST be rejected with 401 use_dpop_nonce and return RS nonce!
    let ui_proof_with_as_nonce = sign_es256_dpop(
        &key_a,
        "GET",
        &userinfo_htu,
        "ui-jti-as-nonce",
        BASE_NOW_MS,
        Some(&fresh_as_nonce),
        Some(&access_token),
    );
    let mut ui_hdrs = HeaderMap::new();
    ui_hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    ui_hdrs.insert(
        DPOP_HEADER,
        HeaderValue::from_str(&ui_proof_with_as_nonce).unwrap(),
    );
    ui_hdrs.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let (st, resp_hdrs, _) =
        h2_send(addr, Method::GET, "/oauth2/userinfo", ui_hdrs, Bytes::new()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "DPoP error=\"use_dpop_nonce\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
    );
    assert_eq!(
        resp_hdrs.get(ACCESS_CONTROL_EXPOSE_HEADERS).unwrap(),
        "DPoP-Nonce, WWW-Authenticate"
    );
    let rs_nonce = resp_hdrs
        .get(DPOP_NONCE_HEADER)
        .expect("RS DPoP-Nonce header")
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(rs_nonce, fresh_as_nonce);

    // 8. Present the RS nonce back to /oauth2/token -> MUST be rejected with 400 use_dpop_nonce!
    let tok_proof_with_rs_nonce = sign_es256_dpop(
        &key_a,
        "POST",
        &token_htu,
        "tok-jti-rs-nonce",
        BASE_NOW_MS,
        Some(&rs_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&tok_proof_with_rs_nonce)),
        Bytes::from(format!(
            "grant_type=refresh_token&client_id=sample-app&refresh_token={}",
            tok_json["refresh_token"].as_str().unwrap()
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "use_dpop_nonce"
    );

    // 9. Retry GET /oauth2/userinfo with RS nonce -> 200 OK with claims + proactive RS DPoP-Nonce!
    let ui_proof_ok = sign_es256_dpop(
        &key_a,
        "GET",
        &userinfo_htu,
        "ui-jti-ok",
        BASE_NOW_MS,
        Some(&rs_nonce),
        Some(&access_token),
    );
    let mut ui_hdrs = HeaderMap::new();
    ui_hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    ui_hdrs.insert(DPOP_HEADER, HeaderValue::from_str(&ui_proof_ok).unwrap());
    let (st, resp_hdrs, ui_raw) =
        h2_send(addr, Method::GET, "/oauth2/userinfo", ui_hdrs, Bytes::new()).await;
    assert_eq!(st, StatusCode::OK);
    let rotated_rs_nonce = resp_hdrs
        .get(DPOP_NONCE_HEADER)
        .expect("proactive RS DPoP-Nonce on 200 OK")
        .to_str()
        .unwrap()
        .to_owned();
    let claims: Value = serde_json::from_slice(&ui_raw).unwrap();
    assert_eq!(claims["sub"], "demo");

    // 10. POST /oauth2/userinfo with DPoP (`htm = POST`) using rotated RS nonce -> 200 OK.
    let ui_post_proof = sign_es256_dpop(
        &key_a,
        "POST",
        &userinfo_htu,
        "ui-jti-post-ok",
        BASE_NOW_MS,
        Some(&rotated_rs_nonce),
        Some(&access_token),
    );
    let mut ui_post_hdrs = HeaderMap::new();
    ui_post_hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    ui_post_hdrs.insert(DPOP_HEADER, HeaderValue::from_str(&ui_post_proof).unwrap());
    let (st, _, post_raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/userinfo",
        ui_post_hdrs,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&post_raw).unwrap()["sub"],
        "demo"
    );

    let _ = stop.send(());
    task.await.unwrap();
}

#[tokio::test]
async fn dpop_public_refresh_key_binding_vs_confidential_refresh_key_rotation() {
    TEST_CLOCK_MS.store(BASE_NOW_MS, Ordering::SeqCst);

    let cfg = build_config("", "");
    let issuer = cfg.issuer().clone();
    let token_htu = format!("{}/oauth2/token", issuer.as_str());
    let (stop, task, addr, file_keys) = start_tls_h2_server(&cfg, test_clock).await;
    let pub_keys = file_keys.keys().await.unwrap();

    let verifier = CodeVerifier::parse(VERIFIER).unwrap();
    let challenge = Challenge::from_verifier(&verifier);
    let challenge_str = challenge.as_str();

    let key_1 = carozo_crypto::Es256SigningKey::from_scalar([91u8; 32]).unwrap();
    let key_2 = carozo_crypto::Es256SigningKey::from_scalar([92u8; 32]).unwrap();
    let jkt_1 = es256_jkt(&key_1);
    let jkt_2 = es256_jkt(&key_2);

    // Helper: fetch a fresh AS nonce via an unchallenged token request.
    let probe_proof = sign_es256_dpop(
        &key_1,
        "POST",
        &token_htu,
        "probe-nonce-0",
        BASE_NOW_MS,
        None,
        None,
    );
    let (st, hdrs, _) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&probe_proof)),
        Bytes::from("grant_type=authorization_code&client_id=sample-app&code=x&redirect_uri=http://127.0.0.1:5173/callback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let as_nonce = hdrs
        .get(DPOP_NONCE_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // --- PART A: Public client (`sample-app`) binds refresh token to key_1 ---
    let pub_code = complete_interactive_authorize(
        addr,
        &format!(
            "/oauth2/authorize?client_id=sample-app&response_type=code&redirect_uri={}\
             &scope=example%3Aread&code_challenge={challenge_str}&code_challenge_method=S256\
             &dpop_jkt={jkt_1}",
            percent_encode("http://127.0.0.1:5173/callback")
        ),
    )
    .await;

    // Code exchange with key_2 (wrong key vs dpop_jkt) -> 400 invalid_dpop_proof!
    let wrong_code_proof = sign_es256_dpop(
        &key_2,
        "POST",
        &token_htu,
        "pub-code-wrong",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&wrong_code_proof)),
        Bytes::from(format!(
            "grant_type=authorization_code&client_id=sample-app&code={pub_code}&redirect_uri={}\
             &code_verifier={VERIFIER}",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    // Fresh public code exchanged with matching key_1 -> succeeds and binds refresh token to key_1.
    let pub_code_2 = complete_interactive_authorize(
        addr,
        &format!(
            "/oauth2/authorize?client_id=sample-app&response_type=code&redirect_uri={}\
             &scope=example%3Aread&code_challenge={challenge_str}&code_challenge_method=S256\
             &dpop_jkt={jkt_1}",
            percent_encode("http://127.0.0.1:5173/callback")
        ),
    )
    .await;
    let pub_ok_proof = sign_es256_dpop(
        &key_1,
        "POST",
        &token_htu,
        "pub-code-ok",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&pub_ok_proof)),
        Bytes::from(format!(
            "grant_type=authorization_code&client_id=sample-app&code={pub_code_2}&redirect_uri={}\
             &code_verifier={VERIFIER}",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pub_rt = serde_json::from_slice::<Value>(&raw).unwrap()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Public refresh with key_2 -> 400 invalid_dpop_proof WITHOUT burning pub_rt!
    let pub_refresh_wrong = sign_es256_dpop(
        &key_2,
        "POST",
        &token_htu,
        "pub-rt-wrong",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&pub_refresh_wrong)),
        Bytes::from(format!(
            "grant_type=refresh_token&client_id=sample-app&refresh_token={pub_rt}"
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    // Public refresh with bound key_1 -> 200 OK, access token stays bound to jkt_1!
    let pub_refresh_ok = sign_es256_dpop(
        &key_1,
        "POST",
        &token_htu,
        "pub-rt-ok",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&pub_refresh_ok)),
        Bytes::from(format!(
            "grant_type=refresh_token&client_id=sample-app&refresh_token={pub_rt}"
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let refreshed_pub_at = serde_json::from_slice::<Value>(&raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let verified_pub = VerifiedAccessToken::verify(
        &refreshed_pub_at,
        &issuer,
        &pub_keys,
        Timestamp::from_millis(BASE_NOW_MS),
    )
    .unwrap();
    assert_eq!(
        verified_pub.cnf_jkt().map(|j| j.as_str()),
        Some(jkt_1.as_str())
    );

    // --- PART B: Confidential client (`sample-confidential`) can rotate DPoP keys on refresh ---
    let conf_basic = format!(
        "Basic {}",
        b64_standard(format!("sample-confidential:{SAMPLE_CONFIDENTIAL_SECRET}").as_bytes())
    );
    let conf_code = complete_interactive_authorize(
        addr,
        &format!(
            "/oauth2/authorize?client_id=sample-confidential&response_type=code&redirect_uri={}\
             &scope=example%3Aread&code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("https://127.0.0.1:5174/callback")
        ),
    )
    .await;
    let conf_code_proof = sign_es256_dpop(
        &key_1,
        "POST",
        &token_htu,
        "conf-code-ok",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(Some(&conf_basic), Some(&conf_code_proof)),
        Bytes::from(format!(
            "grant_type=authorization_code&code={conf_code}&redirect_uri={}\
             &code_verifier={VERIFIER}",
            percent_encode("https://127.0.0.1:5174/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let conf_rt = serde_json::from_slice::<Value>(&raw).unwrap()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Confidential refresh with NEW key_2 -> 200 OK, new access token re-bound to jkt_2!
    let conf_refresh_rot = sign_es256_dpop(
        &key_2,
        "POST",
        &token_htu,
        "conf-rt-rot",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(Some(&conf_basic), Some(&conf_refresh_rot)),
        Bytes::from(format!("grant_type=refresh_token&refresh_token={conf_rt}")),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let conf_new_json: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(conf_new_json["token_type"], "DPoP");
    let verified_conf = VerifiedAccessToken::verify(
        conf_new_json["access_token"].as_str().unwrap(),
        &issuer,
        &pub_keys,
        Timestamp::from_millis(BASE_NOW_MS),
    )
    .unwrap();
    assert_eq!(
        verified_conf.cnf_jkt().map(|j| j.as_str()),
        Some(jkt_2.as_str())
    );

    let _ = stop.send(());
    task.await.unwrap();
}

#[tokio::test]
async fn dpop_negative_attacks_and_downgrade_refusals() {
    TEST_CLOCK_MS.store(BASE_NOW_MS, Ordering::SeqCst);

    let cfg = build_config("", "");
    let issuer = cfg.issuer().clone();
    let par_htu = format!("{}/oauth2/par", issuer.as_str());
    let token_htu = format!("{}/oauth2/token", issuer.as_str());
    let userinfo_htu = format!("{}/oauth2/userinfo", issuer.as_str());
    let (stop, task, addr, _) = start_tls_h2_server(&cfg, test_clock).await;

    let verifier = CodeVerifier::parse(VERIFIER).unwrap();
    let challenge = Challenge::from_verifier(&verifier);
    let challenge_str = challenge.as_str();

    let key_a = carozo_crypto::Es256SigningKey::from_scalar([101u8; 32]).unwrap();
    let key_b = carozo_crypto::Es256SigningKey::from_scalar([102u8; 32]).unwrap();

    // Acquire valid AS nonce and a DPoP-bound OIDC access token.
    let probe = sign_es256_dpop(
        &key_a,
        "POST",
        &par_htu,
        "neg-probe",
        BASE_NOW_MS,
        None,
        None,
    );
    let (st, hdrs, _) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        form_headers(None, Some(&probe)),
        Bytes::from(format!(
            "client_id=sample-app&response_type=code&redirect_uri={}\
             &scope=openid&code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let as_nonce = hdrs
        .get(DPOP_NONCE_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let code = complete_interactive_authorize(
        addr,
        &format!(
            "/oauth2/authorize?client_id=sample-app&response_type=code&redirect_uri={}\
             &scope=openid&code_challenge={challenge_str}&code_challenge_method=S256",
            percent_encode("http://127.0.0.1:5173/callback")
        ),
    )
    .await;
    let tok_proof = sign_es256_dpop(
        &key_a,
        "POST",
        &token_htu,
        "neg-tok-replayed-jti",
        BASE_NOW_MS,
        Some(&as_nonce),
        None,
    );
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&tok_proof)),
        Bytes::from(format!(
            "grant_type=authorization_code&client_id=sample-app&code={code}&redirect_uri={}\
             &code_verifier={VERIFIER}",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let access_token = serde_json::from_slice::<Value>(&raw).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Replay exact same DPoP jti at /oauth2/token -> 400 invalid_dpop_proof.
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        form_headers(None, Some(&tok_proof)),
        Bytes::from(format!(
            "grant_type=authorization_code&client_id=sample-app&code={code}&redirect_uri={}\
             &code_verifier={VERIFIER}",
            percent_encode("http://127.0.0.1:5173/callback")
        )),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    // 2. Duplicate DPoP headers on /oauth2/token, /oauth2/par, and /oauth2/userinfo -> rejected.
    let mut dup_hdrs = form_headers(None, Some(&tok_proof));
    dup_hdrs.append(DPOP_HEADER, HeaderValue::from_str(&tok_proof).unwrap());
    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/token",
        dup_hdrs.clone(),
        Bytes::from("grant_type=authorization_code"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    let (st, _, raw) = h2_send(
        addr,
        Method::POST,
        "/oauth2/par",
        dup_hdrs,
        Bytes::from("client_id=sample-app"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["error"],
        "invalid_dpop_proof"
    );

    let mut dup_ui = HeaderMap::new();
    dup_ui.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    dup_ui.append(DPOP_HEADER, HeaderValue::from_static("a.b.c"));
    dup_ui.append(DPOP_HEADER, HeaderValue::from_static("d.e.f"));
    let (st, resp_hdrs, _) =
        h2_send(addr, Method::GET, "/oauth2/userinfo", dup_ui, Bytes::new()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
    );

    // 3. Stolen DPoP token presented with `Authorization: Bearer` -> 401 DPoP invalid_token (downgrade refused!).
    let mut bearer_hdrs = HeaderMap::new();
    bearer_hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {access_token}")).unwrap(),
    );
    let (st, resp_hdrs, _) = h2_send(
        addr,
        Method::GET,
        "/oauth2/userinfo",
        bearer_hdrs,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "DPoP error=\"invalid_token\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
    );

    // 4. `Authorization: DPoP` without `DPoP` header -> 401 DPoP invalid_dpop_proof.
    let mut missing_proof = HeaderMap::new();
    missing_proof.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    let (st, resp_hdrs, _) = h2_send(
        addr,
        Method::GET,
        "/oauth2/userinfo",
        missing_proof,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
    );

    // Fetch a valid RS nonce for the remaining UserInfo negative tests.
    let rs_probe = sign_es256_dpop(
        &key_a,
        "GET",
        &userinfo_htu,
        "neg-rs-probe",
        BASE_NOW_MS,
        None,
        Some(&access_token),
    );
    let mut rs_probe_hdrs = HeaderMap::new();
    rs_probe_hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    rs_probe_hdrs.insert(DPOP_HEADER, HeaderValue::from_str(&rs_probe).unwrap());
    let (st, rs_hdrs, _) = h2_send(
        addr,
        Method::GET,
        "/oauth2/userinfo",
        rs_probe_hdrs,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let rs_nonce = rs_hdrs
        .get(DPOP_NONCE_HEADER)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // 5. Wrong DPoP key (key_b) on UserInfo -> 401 DPoP invalid_dpop_proof.
    let wrong_key_proof = sign_es256_dpop(
        &key_b,
        "GET",
        &userinfo_htu,
        "neg-ui-wrong-key",
        BASE_NOW_MS,
        Some(&rs_nonce),
        Some(&access_token),
    );
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    hdrs.insert(
        DPOP_HEADER,
        HeaderValue::from_str(&wrong_key_proof).unwrap(),
    );
    let (st, resp_hdrs, _) =
        h2_send(addr, Method::GET, "/oauth2/userinfo", hdrs, Bytes::new()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
    );

    // 6. Wrong `ath`, wrong `htm`, and `htu` with query on UserInfo -> 401 DPoP invalid_dpop_proof.
    for (jti, htm, htu, tok_for_ath) in [
        ("neg-bad-ath", "GET", userinfo_htu.as_str(), "other-token"),
        (
            "neg-bad-htm",
            "POST",
            userinfo_htu.as_str(),
            access_token.as_str(),
        ),
        (
            "neg-bad-htu-query",
            "GET",
            &format!("{userinfo_htu}?x=1"),
            access_token.as_str(),
        ),
    ] {
        let bad_proof = sign_es256_dpop(
            &key_a,
            htm,
            htu,
            jti,
            BASE_NOW_MS,
            Some(&rs_nonce),
            Some(tok_for_ath),
        );
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
        );
        hdrs.insert(DPOP_HEADER, HeaderValue::from_str(&bad_proof).unwrap());
        let (st, resp_hdrs, _) =
            h2_send(addr, Method::GET, "/oauth2/userinfo", hdrs, Bytes::new()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "failed case {jti}");
        assert_eq!(
            resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
            "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
        );
    }

    // 7. Replayed jti on UserInfo: first succeeds (200), second fails (401 invalid_dpop_proof).
    let ui_replay_proof = sign_es256_dpop(
        &key_a,
        "GET",
        &userinfo_htu,
        "neg-ui-replay-1",
        BASE_NOW_MS,
        Some(&rs_nonce),
        Some(&access_token),
    );
    let mut replay_hdrs = HeaderMap::new();
    replay_hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("DPoP {access_token}")).unwrap(),
    );
    replay_hdrs.insert(
        DPOP_HEADER,
        HeaderValue::from_str(&ui_replay_proof).unwrap(),
    );
    let (st, _, _) = h2_send(
        addr,
        Method::GET,
        "/oauth2/userinfo",
        replay_hdrs.clone(),
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, resp_hdrs, _) = h2_send(
        addr,
        Method::GET,
        "/oauth2/userinfo",
        replay_hdrs,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_hdrs.get(WWW_AUTHENTICATE).unwrap(),
        "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\""
    );

    // 8. Embedded private JWK member (`d`), `alg: none`, and `alg: HS256` -> 400 invalid_dpop_proof.
    let (x, y) = key_a.public_key().coordinates();
    let private_jwk_header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": b64_url_no_pad(&x),
            "y": b64_url_no_pad(&y),
            "d": b64_url_no_pad(&[101u8; 32]),
        }
    });
    let payload = serde_json::json!({
        "jti": "neg-priv-jwk",
        "htm": "POST",
        "htu": token_htu,
        "iat": BASE_NOW_MS / 1_000,
        "nonce": as_nonce,
    });
    let priv_input = format!(
        "{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&private_jwk_header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );
    let priv_proof = format!(
        "{priv_input}.{}",
        b64_url_no_pad(&key_a.sign(priv_input.as_bytes()))
    );

    let alg_none_header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "none",
        "jwk": es256_dpop_jwk(&key_a),
    });
    let alg_none_proof = format!(
        "{}.{}.",
        b64_url_no_pad(&serde_json::to_vec(&alg_none_header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
    );

    let hs256_header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "HS256",
        "jwk": { "kty": "oct", "k": "c2VjcmV0" },
    });
    let hs256_proof = format!(
        "{}.{}.{}",
        b64_url_no_pad(&serde_json::to_vec(&hs256_header).unwrap()),
        b64_url_no_pad(&serde_json::to_vec(&payload).unwrap()),
        b64_url_no_pad(&[0u8; 32]),
    );

    for (label, bad_proof) in [
        ("private-jwk", priv_proof),
        ("alg-none", alg_none_proof),
        ("alg-hs256", hs256_proof),
    ] {
        let (st, _, raw) = h2_send(
            addr,
            Method::POST,
            "/oauth2/token",
            form_headers(None, Some(&bad_proof)),
            Bytes::from("grant_type=authorization_code&client_id=sample-app&code=x&redirect_uri=http://127.0.0.1:5173/callback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "attack {label}");
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap()["error"],
            "invalid_dpop_proof",
            "attack {label}"
        );
    }

    let _ = stop.send(());
    task.await.unwrap();
}
