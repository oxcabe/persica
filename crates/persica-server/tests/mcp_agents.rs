//! End-to-end live TLS 1.3 HTTP/2 integration tests for AI agent
//! and MCP authorization capabilities:
//!
//! - Client ID Metadata Documents (CIMD), including disabled-by-default
//!   refusal, allowlist enforcement, `none` and `private_key_jwt` inline JWKS
//!   interactive flows with PAR, PKCE, and DPoP, `client_secret` refusal,
//!   redirect refusal, and loopback SSRF blocking.
//! - Two-leg Identity Assertion JWT Authorization Grant (ID-JAG) cross-domain
//!   federation from an Identity Provider to a Resource Authorization Server,
//!   plus single-use `jti` replay, `client_id` mismatch, and `token-exchange`
//!   misuse refusals.
//! - RFC 9470 step-up authentication (`acr_values`, `max_age`, `prompt=none`,
//!   passkey `user_verification: "required"`, UP-only rejection redirect, and
//!   `acr`/`amr`/`auth_time` claims on access tokens and `/oauth2/introspect`).
//! - RFC 9396 Rich Authorization Requests (`authorization_details` with and
//!   without `scope`, escaped HTML inside zero-JS `default-src 'none'` CSP
//!   sign-in and consent pages, refresh-token downscoping and broadening
//!   refusal, and `/oauth2/introspect` emission).
//! - Administrative REST, gRPC, declarative `reconcile`, and dynamic discovery
//!   `authorization_details_types_supported` parity.

mod support;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::{CborValue, Timestamp, encode_cbor};
use carozo_crypto::{Es256SigningKey, sha256};
use http::header::{
    AUTHORIZATION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, LOCATION, SET_COOKIE, TE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use persica_server::admin_auth;
use persica_server::admin_grpc::{GRPC_CONTENT_TYPE_PROTO, decode_unary_frame, encode_unary_frame};
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::{Adapters, Clock, system_clock};
use persica_server::config::Config;
use persica_server::cookie::{CORRELATOR_COOKIE, CSRF_COOKIE, SESSION_COOKIE};
use persica_server::keys::FileKeys;
use persica_server::pages::CONTENT_SECURITY_POLICY as STRICT_ZERO_JS_CSP;
use persica_server::proto_wire::{ProtoReader, ProtoWriter, WireType};
use persica_server::reconcile::{self, ReconcileOptions};
use persica_server::server::{AdminServer, Server};
use persica_server::service::Routes;
use persica_server::tls::{Tls, crypto_provider};
use persica_server::totp::CSRF_HEADER;
use persica_server::webauthn::{
    WEBAUTHN_AUTH_FINISH_PATH, WEBAUTHN_AUTH_OPTIONS_PATH, WEBAUTHN_ENROLL_FINISH_PATH,
    WEBAUTHN_ENROLL_OPTIONS_PATH, WEBAUTHN_ENROLL_PATH,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use support::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

const DEV_ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";
const DEV_CONFIDENTIAL_SECRET: &str = "sample-confidential-secret-for-development";
const DEMO_PASSWORD: &str = "demo-password-for-development";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

static STEPUP_CLOCK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static STEPUP_CLOCK_MS: AtomicI64 = AtomicI64::new(1_700_000_000_000);

fn stepup_clock() -> Timestamp {
    Timestamp::from_millis(STEPUP_CLOCK_MS.load(Ordering::SeqCst))
}

// ---------------------------------------------------------------------------
// TLS 1.3 + HTTP/2 client and stack helpers
// ---------------------------------------------------------------------------

fn dev_root_store() -> RootCertStore {
    let pem = std::fs::read(format!("{REPO_ROOT}/fixtures/tls/dev-certificate.pem"))
        .expect("dev server cert");
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(&pem) {
        roots.add(item.expect("valid cert")).expect("root adds");
    }
    roots
}

fn h2_client_tls() -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(dev_root_store())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

async fn send_h2(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = TlsConnector::from(h2_client_tls());
    let sni = ServerName::try_from("127.0.0.1").expect("valid IP SNI");
    let tls_stream = connector.connect(sni, tcp).await.expect("TLS handshake");
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
        .await
        .expect("h2 handshake");
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = format!("127.0.0.1:{}", addr.port());
    let mut req = Request::builder()
        .method(method)
        .uri(format!("https://{authority}{path}"))
        .header(HOST, authority);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let request = req
        .body(Full::new(Bytes::copy_from_slice(body)))
        .expect("request builds");
    let resp = sender.send_request(request).await.expect("h2 response");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let resp_body = resp
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes()
        .to_vec();
    driver.abort();
    (status, resp_headers, resp_body)
}

async fn send_h2_grpc(
    addr: SocketAddr,
    method_path: &str,
    payload: &[u8],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = TlsConnector::from(h2_client_tls());
    let sni = ServerName::try_from("127.0.0.1").expect("valid IP SNI");
    let tls_stream = connector.connect(sni, tcp).await.expect("TLS handshake");
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
        .await
        .expect("h2 handshake");
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = format!("127.0.0.1:{}", addr.port());
    let framed = encode_unary_frame(payload);
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{method_path}"))
        .header(HOST, authority)
        .header(CONTENT_TYPE, GRPC_CONTENT_TYPE_PROTO)
        .header(TE, "trailers")
        .header(AUTHORIZATION, format!("Bearer {DEV_ADMIN_TOKEN}"))
        .body(Full::new(framed))
        .expect("grpc request builds");

    let resp = sender.send_request(request).await.expect("grpc response");
    let status = resp.status();
    let mut resp_headers = resp.headers().clone();
    let mut resp_body = Vec::new();
    let mut incoming = resp.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.expect("grpc frame");
        if let Some(chunk) = frame.data_ref() {
            resp_body.extend_from_slice(chunk);
        }
        if let Some(trailers) = frame.trailers_ref() {
            for (k, v) in trailers {
                resp_headers.append(k.clone(), v.clone());
            }
        }
    }
    driver.abort();
    (status, resp_headers, resp_body)
}

fn skip_proto_field(reader: &mut ProtoReader<'_>, wire: WireType) {
    match wire {
        WireType::Varint => {
            let _ = reader.read_varint().expect("skip varint");
        }
        WireType::LengthDelimited => {
            let _ = reader.read_bytes().expect("skip bytes");
        }
        WireType::Fixed64 | WireType::Fixed32 => {
            panic!("unexpected fixed wire type {wire:?} in admin proto");
        }
    }
}

fn base_config_toml(issuer: &str, extra: &str) -> String {
    format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "{issuer}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{REPO_ROOT}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{REPO_ROOT}/fixtures/tls/dev-certificate.pem"
key = "{REPO_ROOT}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:0"
token_verifier = "{REPO_ROOT}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
grpc_enabled = true

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{REPO_ROOT}/fixtures/credentials/demo.phc"
display_name = "Demo User"
email = "demo@example.test"
email_verified = true

{extra}
"#
    )
}

struct RunningStack {
    public_addr: SocketAddr,
    admin_addr: SocketAddr,
    stop_public: oneshot::Sender<()>,
    stop_admin: oneshot::Sender<()>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningStack {
    async fn start_with_clock(config: &Config, clock: Clock) -> RunningStack {
        let file_keys = Arc::new(FileKeys::load(config.keys()).expect("keys load"));
        let directory: Arc<dyn carozo::KeyDirectory> = file_keys.clone();
        let signer: Arc<dyn carozo::Signer> = file_keys.clone();
        let adapters = Adapters::from_config(config, clock).expect("adapters build");
        let routes = Routes::new(config, directory, signer, adapters.clone())
            .await
            .expect("routes build");
        let tls = Tls::load(config.tls()).expect("TLS loads");

        let public_server = Server::bind(config, tls.clone(), routes)
            .await
            .expect("public server binds");
        let public_addr = public_server.local_addr();
        let shared_routes = public_server.routes();

        let (stop_public, stop_public_rx) = oneshot::channel();
        let mut tasks = Vec::new();
        tasks.push(tokio::spawn(async move {
            public_server
                .run(async move {
                    let _ = stop_public_rx.await;
                })
                .await;
        }));

        let admin_cfg = config.admin().expect("admin configured");
        let token_hash = admin_auth::load(admin_cfg).expect("admin token loads");
        let admin_routes = AdminRoutes::new(
            token_hash,
            adapters,
            Arc::clone(&shared_routes),
            file_keys,
            tls.clone(),
            config,
        );
        let admin_server = AdminServer::bind(admin_cfg.listen(), tls, admin_routes)
            .await
            .expect("admin server binds");
        let admin_addr = admin_server.local_addr();
        let (stop_admin, stop_admin_rx) = oneshot::channel();
        tasks.push(tokio::spawn(async move {
            admin_server
                .run(async move {
                    let _ = stop_admin_rx.await;
                })
                .await;
        }));

        RunningStack {
            public_addr,
            admin_addr,
            stop_public,
            stop_admin,
            tasks,
        }
    }

    async fn start(config: &Config) -> RunningStack {
        Self::start_with_clock(config, system_clock).await
    }

    async fn stop(self) {
        let _ = self.stop_public.send(());
        let _ = self.stop_admin.send(());
        for task in self.tasks {
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("server stops")
                .expect("server task clean");
        }
    }
}

// ---------------------------------------------------------------------------
// Cryptographic, form, cookie, and JWT helpers
// ---------------------------------------------------------------------------

fn decode_jwt_part(jwt: &str, index: usize) -> Value {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "expected compact JWS");
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[index])
        .expect("base64url JWT part");
    serde_json::from_slice(&bytes).expect("JSON JWT part")
}

fn es256_public_jwk(key: &Es256SigningKey, kid: &str) -> Value {
    let (x, y) = key.public_key().coordinates();
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

fn sign_es256_client_assertion(
    key: &Es256SigningKey,
    kid: &str,
    client_id: &str,
    audience: &str,
    jti: &str,
    now_secs: i64,
) -> String {
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": kid,
    });
    let claims = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": jti,
        "iat": now_secs,
        "exp": now_secs + 60,
    });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims"));
    let input = format!("{h}.{p}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn sign_es256_dpop_proof(
    key: &Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    iat: i64,
    nonce: Option<&str>,
) -> String {
    let (x, y) = key.public_key().coordinates();
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        }
    });
    let mut claims = serde_json::json!({
        "htm": htm,
        "htu": htu,
        "jti": jti,
        "iat": iat,
    });
    if let Some(n) = nonce {
        claims["nonce"] = Value::String(n.to_owned());
    }
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("dpop header"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("dpop claims"));
    let input = format!("{h}.{p}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    let creds = base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {creds}")
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for raw in headers.get_all(SET_COOKIE) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        if let Some(rest) = text.strip_prefix(&prefix) {
            let value = rest.split(';').next().unwrap_or_default();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn hidden_input(html: &str, name: &str) -> Option<String> {
    persica_testkit::scan::hidden_field(html.as_bytes(), name).map(ToOwned::to_owned)
}

fn query_param(url: &str, name: &str) -> Option<String> {
    persica_testkit::scan::parameter(url, name)
}

fn percent_encode(input: &str) -> String {
    let mut out = String::new();
    persica_testkit::scan::push_pair(&mut out, "k", input, '&');
    out.strip_prefix("k=").unwrap_or(&out).to_owned()
}

/// Runs a complete live browser sign-in and consent approval against `addr`,
/// returning `(authorization_code, session_cookie, signin_html, consent_html)`.
async fn complete_password_authorize(
    addr: SocketAddr,
    authorize_path: &str,
) -> (String, String, String, String) {
    let (status, headers, body) = send_h2(addr, Method::GET, authorize_path, &[], &[]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "GET authorize returns sign-in page: {}",
        String::from_utf8_lossy(&body)
    );
    let signin_html = String::from_utf8(body).expect("utf8 sign-in html");
    let correlator = cookie_value(&headers, CORRELATOR_COOKIE).expect("correlator cookie");
    let handle = hidden_input(&signin_html, "handle").expect("sign-in handle");

    let cookie_hdr = format!("{CORRELATOR_COOKIE}={correlator}");
    let signin_form = format!(
        "handle={}&username=demo&password={}",
        percent_encode(&handle),
        percent_encode(DEMO_PASSWORD)
    );
    let (status, headers, body) = send_h2(
        addr,
        Method::POST,
        "/oauth2/authorize",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie_hdr),
        ],
        signin_form.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POST sign-in returns consent page: {}",
        String::from_utf8_lossy(&body)
    );
    let consent_html = String::from_utf8(body).expect("utf8 consent html");
    let session = cookie_value(&headers, SESSION_COOKIE).expect("session cookie");
    let consent_correlator =
        cookie_value(&headers, CORRELATOR_COOKIE).unwrap_or_else(|| correlator.clone());
    let consent_handle = hidden_input(&consent_html, "handle").expect("consent handle");

    let cookie_hdr =
        format!("{CORRELATOR_COOKIE}={consent_correlator}; {SESSION_COOKIE}={session}");
    let consent_form = format!(
        "handle={}&decision=approve",
        percent_encode(&consent_handle)
    );
    let (status, headers, _body) = send_h2(
        addr,
        Method::POST,
        "/oauth2/authorize",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie_hdr),
        ],
        consent_form.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "POST consent redirects");
    let location = headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header");
    let code = query_param(location, "code").expect("authorization code in Location");
    (code, session, signin_html, consent_html)
}

// ---------------------------------------------------------------------------
// Test 1: CIMD disabled by default, live h2 allowlist PKCE + PAR + DPoP +
//         private_key_jwt, client_secret refusal, redirect refusal, and SSRF
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cimd_disabled_by_default_and_live_h2_allowlist_par_pkce_dpop_and_private_key_jwt() {
    // 1. Disabled by default: [cimd] omitted.
    let disabled_cfg = Config::parse(
        Path::new("disabled.toml"),
        &base_config_toml("https://127.0.0.1:8080", ""),
    )
    .expect("disabled config parses");
    let disabled_stack = RunningStack::start(&disabled_cfg).await;
    let (status, _, body) = send_h2(
        disabled_stack.public_addr,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meta: Value = serde_json::from_slice(&body).expect("discovery JSON");
    assert!(
        meta.get("client_id_metadata_document_supported").is_none(),
        "disabled CIMD omits discovery flag: {meta}"
    );
    let (status, _, _) = send_h2(
        disabled_stack.public_addr,
        Method::GET,
        &format!(
            "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=mcp%3Aread&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
            percent_encode("https://agent.example.test/client.json"),
            percent_encode("http://127.0.0.1:5173/callback")
        ),
        &[],
        &[],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "disabled CIMD refuses URL client_id cleanly"
    );
    disabled_stack.stop().await;

    // 2. Start a live TLS 1.3 h2 CIMD metadata server.
    let pkjwt_key = Es256SigningKey::from_scalar([0x31_u8; 32]).expect("ES256 key");
    let dpop_key = Es256SigningKey::from_scalar([0x55_u8; 32]).expect("DPoP ES256 key");
    let dpop_key_2 = Es256SigningKey::from_scalar([0x66_u8; 32]).expect("DPoP ES256 key 2");

    let cfg_tls = support::config_with_keys(&support::fixture_directory(), support::ACTIVE, true);
    let tls = Tls::load(cfg_tls.tls()).expect("fixture TLS loads");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("CIMD listener binds");
    let cimd_addr = listener.local_addr().expect("CIMD addr");

    let public_client_id = format!("https://127.0.0.1:{}/public/client.json", cimd_addr.port());
    let pkjwt_client_id = format!("https://127.0.0.1:{}/pkjwt/client.json", cimd_addr.port());
    let secret_client_id = format!("https://127.0.0.1:{}/secret/client.json", cimd_addr.port());
    let redirect_client_id = format!(
        "https://127.0.0.1:{}/redirect/client.json",
        cimd_addr.port()
    );

    let mut routes_map = BTreeMap::new();
    routes_map.insert(
        "/public/client.json".to_owned(),
        (
            StatusCode::OK,
            None,
            serde_json::json!({
                "client_id": public_client_id,
                "client_name": "MCP Agent Public",
                "redirect_uris": ["http://127.0.0.1:5173/callback"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "mcp:read"
            })
            .to_string(),
        ),
    );
    routes_map.insert(
        "/pkjwt/client.json".to_owned(),
        (
            StatusCode::OK,
            None,
            serde_json::json!({
                "client_id": pkjwt_client_id,
                "client_name": "MCP Agent PrivateKeyJwt",
                "redirect_uris": ["http://127.0.0.1:5173/callback"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "private_key_jwt",
                "scope": "mcp:read",
                "jwks": {
                    "keys": [es256_public_jwk(&pkjwt_key, "cimd-pkjwt-1")]
                }
            })
            .to_string(),
        ),
    );
    routes_map.insert(
        "/secret/client.json".to_owned(),
        (
            StatusCode::OK,
            None,
            serde_json::json!({
                "client_id": secret_client_id,
                "client_name": "Forbidden Secret Agent",
                "redirect_uris": ["http://127.0.0.1:5173/callback"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_basic",
                "client_secret": "must-never-be-accepted",
                "scope": "mcp:read"
            })
            .to_string(),
        ),
    );
    routes_map.insert(
        "/redirect/client.json".to_owned(),
        (
            StatusCode::FOUND,
            Some(public_client_id.clone()),
            String::new(),
        ),
    );
    let routes_map = Arc::new(routes_map);
    let cimd_hits = Arc::new(AtomicUsize::new(0));
    let cimd_hits_task = Arc::clone(&cimd_hits);
    let (stop_cimd, mut stop_cimd_rx) = oneshot::channel();
    let cimd_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_cimd_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let acceptor = tls.acceptor();
                    let routes_map = Arc::clone(&routes_map);
                    let hits = Arc::clone(&cimd_hits_task);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else { return; };
                        let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let routes_map = Arc::clone(&routes_map);
                            let hits = Arc::clone(&hits);
                            async move {
                                hits.fetch_add(1, Ordering::SeqCst);
                                let path = req.uri().path().to_owned();
                                let response = match routes_map.get(&path) {
                                    Some((status, loc, body)) => {
                                        let mut b = Response::builder()
                                            .status(*status)
                                            .header(CONTENT_TYPE, "application/json");
                                        if let Some(l) = loc {
                                            b = b.header(LOCATION, l.as_str());
                                        }
                                        b.body(Full::new(Bytes::from(body.clone()))).expect("resp")
                                    }
                                    None => Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .expect("404"),
                                };
                                Ok::<_, core::convert::Infallible>(response)
                            }
                        });
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls_stream), service)
                            .await;
                    });
                }
            }
        }
    });

    // 3. Start IAM server with CIMD enabled in allowlist mode.
    let issuer = "https://127.0.0.1:8080";
    let cimd_toml = format!(
        r#"
[cimd]
enabled = true
mode = "allowlist"
allowed_hosts = ["127.0.0.1"]
allowed_audiences = ["https://mcp.example.test"]
allowed_scopes = ["openid", "mcp:read", "mcp:write"]
authorization_details_types = ["mcp_tool_call"]
require_par = false
dpop_bound_access_tokens = true
allow_public = true
allow_private_key_jwt = true
ca_bundle = "{REPO_ROOT}/fixtures/tls/dev-certificate.pem"
allow_loopback_for_tests = true
"#
    );
    let cimd_cfg = Config::parse(
        Path::new("cimd.toml"),
        &base_config_toml(issuer, &cimd_toml),
    )
    .expect("CIMD config parses");
    let stack = RunningStack::start(&cimd_cfg).await;

    // Verify discovery advertises CIMD and RAR types.
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meta: Value = serde_json::from_slice(&body).expect("discovery JSON");
    assert_eq!(
        meta["client_id_metadata_document_supported"],
        Value::Bool(true)
    );
    assert_eq!(
        meta["authorization_details_types_supported"],
        serde_json::json!(["mcp_tool_call"])
    );

    // 4. Flow A: Public (`none`) CIMD client with PKCE + DPoP.
    let auth_path = format!(
        "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=mcp%3Aread&resource={}&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(&public_client_id),
        percent_encode("http://127.0.0.1:5173/callback"),
        percent_encode("https://mcp.example.test"),
    );
    let (code, _, _, _) = complete_password_authorize(stack.public_addr, &auth_path).await;
    let now_secs = system_clock().as_millis() / 1000;
    let token_url = format!("{issuer}/oauth2/token");
    let dpop_proof = sign_es256_dpop_proof(&dpop_key, "POST", &token_url, "dpop-1", now_secs, None);
    let token_body = format!(
        "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
        percent_encode(&code),
        percent_encode(&public_client_id),
        percent_encode("http://127.0.0.1:5173/callback"),
    );
    let (status, resp_hdrs, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &dpop_proof),
        ],
        token_body.as_bytes(),
    )
    .await;
    let (status, body) = if status == StatusCode::BAD_REQUEST
        && serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .as_deref()
            == Some("use_dpop_nonce")
    {
        let nonce = resp_hdrs
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("DPoP-Nonce header");
        let retry_proof = sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            &token_url,
            "dpop-1-nonce",
            now_secs,
            Some(nonce),
        );
        let (st, _, retry_body) = send_h2(
            stack.public_addr,
            Method::POST,
            "/oauth2/token",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &retry_proof),
            ],
            token_body.as_bytes(),
        )
        .await;
        (st, retry_body)
    } else {
        (status, body)
    };
    assert_eq!(
        status,
        StatusCode::OK,
        "CIMD public token exchange succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let tok_json: Value = serde_json::from_slice(&body).expect("token JSON");
    assert_eq!(tok_json["token_type"], "DPoP");
    let at_payload = decode_jwt_part(tok_json["access_token"].as_str().expect("at"), 1);
    assert_eq!(at_payload["client_id"], public_client_id);
    assert_eq!(at_payload["aud"], "https://mcp.example.test");
    assert!(at_payload["cnf"]["jkt"].is_string(), "DPoP cnf.jkt present");

    // 5. Flow B: `private_key_jwt` CIMD client with inline JWKS + PAR + PKCE + DPoP.
    let assertion_par = sign_es256_client_assertion(
        &pkjwt_key,
        "cimd-pkjwt-1",
        &pkjwt_client_id,
        issuer,
        "par-assert-1",
        now_secs,
    );
    let par_body = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope=mcp%3Aread&resource={}&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256&client_assertion_type={}&client_assertion={}",
        percent_encode(&pkjwt_client_id),
        percent_encode("http://127.0.0.1:5173/callback"),
        percent_encode("https://mcp.example.test"),
        percent_encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        percent_encode(&assertion_par),
    );
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/par",
        &[("content-type", "application/x-www-form-urlencoded")],
        par_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "CIMD private_key_jwt PAR succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let par_json: Value = serde_json::from_slice(&body).expect("PAR JSON");
    let request_uri = par_json["request_uri"].as_str().expect("request_uri");

    let par_auth_path = format!(
        "/oauth2/authorize?client_id={}&request_uri={}",
        percent_encode(&pkjwt_client_id),
        percent_encode(request_uri),
    );
    let (code_2, _, _, _) = complete_password_authorize(stack.public_addr, &par_auth_path).await;
    let assertion_tok = sign_es256_client_assertion(
        &pkjwt_key,
        "cimd-pkjwt-1",
        &pkjwt_client_id,
        issuer,
        "tok-assert-1",
        now_secs,
    );
    let dpop_proof_2 =
        sign_es256_dpop_proof(&dpop_key_2, "POST", &token_url, "dpop-2", now_secs, None);
    let token_body_2 = format!(
        "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}&client_assertion_type={}&client_assertion={}",
        percent_encode(&code_2),
        percent_encode(&pkjwt_client_id),
        percent_encode("http://127.0.0.1:5173/callback"),
        percent_encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        percent_encode(&assertion_tok),
    );
    let (status, resp_hdrs_2, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &dpop_proof_2),
        ],
        token_body_2.as_bytes(),
    )
    .await;
    let (status, body) = if status == StatusCode::BAD_REQUEST
        && serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .as_deref()
            == Some("use_dpop_nonce")
    {
        let nonce = resp_hdrs_2
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("DPoP-Nonce header 2");
        let assertion_tok_retry = sign_es256_client_assertion(
            &pkjwt_key,
            "cimd-pkjwt-1",
            &pkjwt_client_id,
            issuer,
            "tok-assert-1-retry",
            now_secs,
        );
        let token_body_2_retry = format!(
            "grant_type=authorization_code&code={}&client_id={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}&client_assertion_type={}&client_assertion={}",
            percent_encode(&code_2),
            percent_encode(&pkjwt_client_id),
            percent_encode("http://127.0.0.1:5173/callback"),
            percent_encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            percent_encode(&assertion_tok_retry),
        );
        let retry_proof_2 = sign_es256_dpop_proof(
            &dpop_key_2,
            "POST",
            &token_url,
            "dpop-2-nonce",
            now_secs,
            Some(nonce),
        );
        let (st, _, retry_body) = send_h2(
            stack.public_addr,
            Method::POST,
            "/oauth2/token",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &retry_proof_2),
            ],
            token_body_2_retry.as_bytes(),
        )
        .await;
        (st, retry_body)
    } else {
        (status, body)
    };
    assert_eq!(
        status,
        StatusCode::OK,
        "CIMD private_key_jwt token exchange succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let tok_2: Value = serde_json::from_slice(&body).expect("token 2 JSON");
    let at_2_payload = decode_jwt_part(tok_2["access_token"].as_str().expect("at2"), 1);
    assert_eq!(at_2_payload["client_id"], pkjwt_client_id);

    // 6. Refusals: client_secret metadata and 3xx redirect metadata fail cleanly (400).
    for bad_client in [&secret_client_id, &redirect_client_id] {
        let bad_path = format!(
            "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=mcp%3Aread&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
            percent_encode(bad_client),
            percent_encode("http://127.0.0.1:5173/callback"),
        );
        let (status, _, _) = send_h2(stack.public_addr, Method::GET, &bad_path, &[], &[]).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "hostile CIMD document {bad_client} is refused with 400"
        );
    }

    stack.stop().await;

    // 7. SSRF loopback refusal when allow_loopback_for_tests = false.
    let ssrf_hits_before = cimd_hits.load(Ordering::SeqCst);
    let ssrf_toml = format!(
        r#"
[cimd]
enabled = true
mode = "allowlist"
allowed_hosts = ["127.0.0.1"]
allowed_audiences = ["https://mcp.example.test"]
allowed_scopes = ["mcp:read"]
ca_bundle = "{REPO_ROOT}/fixtures/tls/dev-certificate.pem"
allow_loopback_for_tests = false
"#
    );
    let ssrf_cfg = Config::parse(
        Path::new("ssrf.toml"),
        &base_config_toml(issuer, &ssrf_toml),
    )
    .expect("SSRF config parses");
    let ssrf_stack = RunningStack::start(&ssrf_cfg).await;
    let ssrf_path = format!(
        "/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=mcp%3Aread&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(&public_client_id),
        percent_encode("http://127.0.0.1:5173/callback"),
    );
    let (status, _, _) = send_h2(ssrf_stack.public_addr, Method::GET, &ssrf_path, &[], &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        cimd_hits.load(Ordering::SeqCst),
        ssrf_hits_before,
        "SSRF guard blocks loopback before connecting"
    );
    ssrf_stack.stop().await;

    let _ = stop_cimd.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), cimd_task).await;
}

// ---------------------------------------------------------------------------
// Test 2: Two-leg ID-JAG cross-domain federation, replay, and misuse refusals
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn id_jag_two_leg_federation_flow_replay_and_misuse_refusals() {
    let dir = TempDir::new("mcp-id-jag");
    let idp_issuer = "https://idp.example.test";
    let rs_issuer = "https://resource-as.example.test";
    let mcp_resource = "https://mcp.example.test";

    let idp_extra = format!(
        r#"
[[clients]]
identifier = "agent-idp-client"
client_type = "web"
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
redirect_uris = ["https://app.example.test/callback"]
scopes = ["openid", "mcp:read"]
audience = ["https://idp-api.example.test"]
grant_types = ["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"]

[clients.delegation_policy]
allow_local_subject_tokens = true
max_actor_depth = 2
[[clients.delegation_policy.id_jag_targets]]
target_issuer = "{rs_issuer}"
allowed_resources = ["{mcp_resource}"]
target_client_id = "agent-rs-client"
allowed_scopes = ["mcp:read"]
max_lifetime_seconds = 120
"#
    );
    let idp_cfg = Config::parse(
        Path::new("idp.toml"),
        &base_config_toml(idp_issuer, &idp_extra),
    )
    .expect("IdP config parses");
    let idp_stack = RunningStack::start(&idp_cfg).await;

    // Fetch live JWKS from the IdP to wire into the Resource AS trusted issuer.
    let (status, _, jwks_bytes) =
        send_h2(idp_stack.public_addr, Method::GET, "/oauth2/jwks", &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let idp_jwks = String::from_utf8(jwks_bytes).expect("utf8 jwks");
    let jwks_path = dir.write("idp-jwks.json", &idp_jwks, 0o644);

    let rs_extra = format!(
        r#"
[[trusted_issuers]]
id = "corp-idp"
issuer_url = "{idp_issuer}"
static_jwks_file = "{jwks_file}"
allowed_algorithms = ["ES256"]
accepted_audiences = ["{rs_issuer}"]
allowed_grants = ["id_jag"]
allowed_scopes = ["mcp:read"]
subject_rules = [{{ kind = "any" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[clients]]
identifier = "agent-rs-client"
client_type = "web"
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
scopes = ["mcp:read"]
audience = ["{mcp_resource}"]
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:token-exchange"]

[clients.delegation_policy]
allow_local_subject_tokens = false
allowed_subject_issuers = ["corp-idp"]
max_actor_depth = 2

[[clients]]
identifier = "other-rs-client"
client_type = "web"
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
scopes = ["mcp:read"]
audience = ["{mcp_resource}"]
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
"#,
        jwks_file = jwks_path.display()
    );
    let rs_cfg = Config::parse(
        Path::new("rs.toml"),
        &base_config_toml(rs_issuer, &rs_extra),
    )
    .expect("Resource AS config parses");
    let rs_stack = RunningStack::start(&rs_cfg).await;

    // 1. Obtain a subject access token for principal `demo` on the IdP.
    let auth_path = format!(
        "/oauth2/authorize?response_type=code&client_id=agent-idp-client&redirect_uri={}&scope=mcp%3Aread&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode("https://app.example.test/callback")
    );
    let (code, _, _, _) = complete_password_authorize(idp_stack.public_addr, &auth_path).await;
    let idp_auth = basic_auth("agent-idp-client", DEV_CONFIDENTIAL_SECRET);
    let tok_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
        percent_encode(&code),
        percent_encode("https://app.example.test/callback"),
    );
    let (status, _, body) = send_h2(
        idp_stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &idp_auth),
        ],
        tok_body.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "IdP code exchange succeeds");
    let tok_json: Value = serde_json::from_slice(&body).expect("IdP token JSON");
    let subject_token = tok_json["access_token"].as_str().expect("subject_token");

    // 2. Leg 1: Exchange subject_token on IdP for an ID-JAG assertion.
    let leg1_body = format!(
        "grant_type={}&requested_token_type={}&audience={}&resource={}&scope=mcp%3Aread&subject_token={}&subject_token_type={}",
        percent_encode("urn:ietf:params:oauth:grant-type:token-exchange"),
        percent_encode("urn:ietf:params:oauth:token-type:id-jag"),
        percent_encode(rs_issuer),
        percent_encode(mcp_resource),
        percent_encode(subject_token),
        percent_encode("urn:ietf:params:oauth:token-type:access_token"),
    );
    let (status, _, body) = send_h2(
        idp_stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &idp_auth),
        ],
        leg1_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Leg 1 ID-JAG issuance succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let leg1_json: Value = serde_json::from_slice(&body).expect("Leg 1 JSON");
    assert_eq!(leg1_json["token_type"], "N_A");
    assert_eq!(
        leg1_json["issued_token_type"],
        "urn:ietf:params:oauth:token-type:id-jag"
    );
    let id_jag = leg1_json["access_token"].as_str().expect("id_jag");
    let id_jag_hdr = decode_jwt_part(id_jag, 0);
    let id_jag_claims = decode_jwt_part(id_jag, 1);
    assert_eq!(id_jag_hdr["typ"], "oauth-id-jag+jwt");
    assert_eq!(id_jag_claims["iss"], idp_issuer);
    assert_eq!(id_jag_claims["sub"], "demo");
    assert_eq!(id_jag_claims["aud"], rs_issuer);
    assert_eq!(id_jag_claims["resource"], mcp_resource);
    assert_eq!(id_jag_claims["client_id"], "agent-rs-client");
    assert_eq!(id_jag_claims["scope"], "mcp:read");
    assert!(id_jag_claims["jti"].is_string());

    // 3. Misuse refusal: submitting ID-JAG to token-exchange is rejected.
    let rs_auth = basic_auth("agent-rs-client", DEV_CONFIDENTIAL_SECRET);
    let misuse_te_body = format!(
        "grant_type={}&subject_token={}&subject_token_type={}&resource={}",
        percent_encode("urn:ietf:params:oauth:grant-type:token-exchange"),
        percent_encode(id_jag),
        percent_encode("urn:ietf:params:oauth:token-type:id-jag"),
        percent_encode(mcp_resource),
    );
    let (status, _, _) = send_h2(
        rs_stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &rs_auth),
        ],
        misuse_te_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ID-JAG is rejected at token-exchange"
    );

    // 4. Misuse refusal: submitting ID-JAG authenticated as wrong client_id is rejected.
    let other_auth = basic_auth("other-rs-client", DEV_CONFIDENTIAL_SECRET);
    let leg2_body = format!(
        "grant_type={}&assertion={}&resource={}&scope=mcp%3Aread",
        percent_encode("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        percent_encode(id_jag),
        percent_encode(mcp_resource),
    );
    let (status, _, body) = send_h2(
        rs_stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &other_auth),
        ],
        leg2_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ID-JAG client_id mismatch is rejected: {}",
        String::from_utf8_lossy(&body)
    );

    // 5. Leg 2: Exchange ID-JAG on Resource AS jwt-bearer for local at+jwt.
    let (status, _, body) = send_h2(
        rs_stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &rs_auth),
        ],
        leg2_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Leg 2 ID-JAG jwt-bearer exchange succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let leg2_json: Value = serde_json::from_slice(&body).expect("Leg 2 JSON");
    assert_eq!(leg2_json["token_type"], "Bearer");
    let local_at = leg2_json["access_token"].as_str().expect("local_at");
    let local_hdr = decode_jwt_part(local_at, 0);
    let local_claims = decode_jwt_part(local_at, 1);
    assert_eq!(local_hdr["typ"], "at+jwt");
    assert_eq!(local_claims["iss"], rs_issuer);
    assert_eq!(local_claims["sub"], "demo");
    assert_eq!(local_claims["aud"], mcp_resource);
    assert_eq!(local_claims["scope"], "mcp:read");
    assert_eq!(local_claims["client_id"], "agent-rs-client");

    // 6. Single-use jti replay refusal on Resource AS.
    let (status, _, body) = send_h2(
        rs_stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &rs_auth),
        ],
        leg2_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ID-JAG single-use replay is rejected: {}",
        String::from_utf8_lossy(&body)
    );
    let err_json: Value = serde_json::from_slice(&body).expect("replay error JSON");
    assert_eq!(err_json["error"], "invalid_grant");

    rs_stack.stop().await;
    idp_stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 3: RFC 9470 step-up auth, passkey UV, max_age, and introspect claims
// ---------------------------------------------------------------------------

fn encode_cose_es256(key: &Es256SigningKey) -> Vec<u8> {
    let (x, y) = key.public_key().coordinates();
    carozo::PasskeyPublicKey::es256(x, y)
        .expect("valid P-256 public key")
        .encode_cose()
}

fn build_attestation_object(
    rp_id: &str,
    credential_id: &[u8],
    cose_key: &[u8],
    flags: u8,
) -> Vec<u8> {
    let rp_hash = sha256(rp_id.as_bytes());
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(flags | FLAG_AT);
    auth_data.extend_from_slice(&1_u32.to_be_bytes());
    auth_data.extend_from_slice(&[0_u8; 16]);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(credential_id);
    auth_data.extend_from_slice(cose_key);
    encode_cbor(&CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_owned()),
            CborValue::Text("none".to_owned()),
        ),
        (
            CborValue::Text("authData".to_owned()),
            CborValue::Bytes(auth_data),
        ),
        (
            CborValue::Text("attStmt".to_owned()),
            CborValue::Map(Vec::new()),
        ),
    ]))
    .expect("attestation CBOR encodes")
}

struct PasskeyAssertionInput<'a> {
    key: &'a Es256SigningKey,
    rp_id: &'a str,
    origin: &'a str,
    challenge_id: &'a str,
    challenge: &'a str,
    credential_id: &'a [u8],
    flags: u8,
    sign_count: u32,
}

fn build_assertion_payload(input: &PasskeyAssertionInput<'_>) -> String {
    let client_data = serde_json::json!({
        "type": "webauthn.get",
        "challenge": input.challenge,
        "origin": input.origin,
    })
    .to_string();
    let client_data_hash = sha256(client_data.as_bytes());
    let rp_hash = sha256(input.rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(input.flags);
    auth_data.extend_from_slice(&input.sign_count.to_be_bytes());

    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_data_hash);
    let raw_sig = input.key.sign(&signed);
    let der_sig = p256::ecdsa::Signature::from_slice(&raw_sig)
        .expect("P-256 sig")
        .to_der();

    serde_json::json!({
        "challenge_id": input.challenge_id,
        "credential_id": URL_SAFE_NO_PAD.encode(input.credential_id),
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(der_sig.as_bytes()),
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc9470_step_up_acr_max_age_passkey_uv_and_introspect_claims() {
    let _clock_guard = STEPUP_CLOCK_LOCK.lock().await;
    STEPUP_CLOCK_MS.store(1_700_000_000_000, Ordering::SeqCst);

    let issuer = "https://localhost:8080";
    let redirect = "https://app.example.test/callback";
    let extra = format!(
        r#"
[webauthn]
rp_id = "localhost"
rp_name = "Local IAM Test"
allowed_origins = ["{issuer}"]

[[clients]]
identifier = "stepup-app"
client_type = "web"
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
redirect_uris = ["{redirect}"]
scopes = ["openid", "profile", "mcp:read"]
audience = ["https://mcp.example.test"]
introspect_audiences = ["https://mcp.example.test"]
grant_types = ["authorization_code"]
"#
    );
    let cfg = Config::parse(Path::new("stepup.toml"), &base_config_toml(issuer, &extra))
        .expect("step-up config parses");
    let stack = RunningStack::start_with_clock(&cfg, stepup_clock).await;

    // 1. Unsupported ACR redirects immediately with unmet_authentication_requirements.
    let unsupported_path = format!(
        "/oauth2/authorize?response_type=code&client_id=stepup-app&redirect_uri={}&scope=openid%20mcp%3Aread&state=st-unsup&acr_values=urn%3Aexample%3Aunsupported&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(redirect)
    );
    let (status, headers, _) =
        send_h2(stack.public_addr, Method::GET, &unsupported_path, &[], &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = headers.get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        query_param(loc, "error").as_deref(),
        Some("unmet_authentication_requirements")
    );
    assert_eq!(query_param(loc, "state").as_deref(), Some("st-unsup"));

    // 2. Password sign-in when acr_values=urn:carozo:acr:2 redirects with unmet_authentication_requirements.
    let acr2_path = format!(
        "/oauth2/authorize?response_type=code&client_id=stepup-app&redirect_uri={}&scope=openid%20mcp%3Aread&state=st-pwd&acr_values=urn%3Acarozo%3Aacr%3A2&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(redirect)
    );
    let (status, headers, body) =
        send_h2(stack.public_addr, Method::GET, &acr2_path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(body).unwrap();
    let correlator = cookie_value(&headers, CORRELATOR_COOKIE).unwrap();
    let handle = hidden_input(&html, "handle").unwrap();
    let form = format!(
        "handle={}&username=demo&password={}",
        percent_encode(&handle),
        percent_encode(DEMO_PASSWORD)
    );
    let (status, headers, _) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/authorize",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &format!("{CORRELATOR_COOKIE}={correlator}")),
        ],
        form.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = headers.get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        query_param(loc, "error").as_deref(),
        Some("unmet_authentication_requirements")
    );
    assert_eq!(query_param(loc, "state").as_deref(), Some("st-pwd"));
    assert!(
        cookie_value(&headers, SESSION_COOKIE).is_none(),
        "insufficient ACR sign-in creates no session cookie"
    );

    // 3. Establish an acr:1 password session, verify prompt=none + acr:2 fails, and verify max_age forces re-auth.
    let acr1_path = format!(
        "/oauth2/authorize?response_type=code&client_id=stepup-app&redirect_uri={}&scope=openid%20mcp%3Aread&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(redirect)
    );
    let (_, session_cookie, _, _) =
        complete_password_authorize(stack.public_addr, &acr1_path).await;

    let prompt_none_acr2 = format!(
        "/oauth2/authorize?response_type=code&client_id=stepup-app&redirect_uri={}&scope=openid%20mcp%3Aread&prompt=none&acr_values=urn%3Acarozo%3Aacr%3A2&state=st-pnone&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(redirect)
    );
    let (status, headers, _) = send_h2(
        stack.public_addr,
        Method::GET,
        &prompt_none_acr2,
        &[("cookie", &format!("{SESSION_COOKIE}={session_cookie}"))],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = headers.get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        query_param(loc, "error").as_deref(),
        Some("unmet_authentication_requirements")
    );

    // Advance clock 30 seconds and request max_age=10; server renders sign-in form instead of consent.
    STEPUP_CLOCK_MS.fetch_add(30_000, Ordering::SeqCst);
    let max_age_path = format!(
        "/oauth2/authorize?response_type=code&client_id=stepup-app&redirect_uri={}&scope=openid%20mcp%3Aread&max_age=10&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(redirect)
    );
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::GET,
        &max_age_path,
        &[("cookie", &format!("{SESSION_COOKIE}={session_cookie}"))],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(body).unwrap();
    assert!(
        html.contains("name=\"password\""),
        "expired max_age forces fresh sign-in form"
    );

    // 4. Enroll an ES256 passkey using the existing password session.
    let passkey_key = Es256SigningKey::from_scalar([0x77_u8; 32]).expect("passkey ES256");
    let cred_id = b"stepup-passkey-cred-1";
    let (status, headers, _) = send_h2(
        stack.public_addr,
        Method::GET,
        WEBAUTHN_ENROLL_PATH,
        &[
            ("accept", "application/json"),
            ("cookie", &format!("{SESSION_COOKIE}={session_cookie}")),
        ],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "enroll page mints CSRF cookie");
    let csrf = cookie_value(&headers, CSRF_COOKIE).expect("csrf cookie");

    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        WEBAUTHN_ENROLL_OPTIONS_PATH,
        &[
            ("content-type", "application/json"),
            (
                "cookie",
                &format!("{SESSION_COOKIE}={session_cookie}; {CSRF_COOKIE}={csrf}"),
            ),
            (CSRF_HEADER, &csrf),
        ],
        b"{}",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "enroll options succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let enroll_opts: Value = serde_json::from_slice(&body).unwrap();
    let enroll_challenge_id = enroll_opts["challenge_id"].as_str().unwrap();
    let enroll_challenge = enroll_opts["challenge"].as_str().unwrap();
    let client_data_create = serde_json::json!({
        "type": "webauthn.create",
        "challenge": enroll_challenge,
        "origin": issuer,
    })
    .to_string();
    let att_obj = build_attestation_object(
        "localhost",
        cred_id,
        &encode_cose_es256(&passkey_key),
        FLAG_UP | FLAG_UV,
    );
    let enroll_finish = serde_json::json!({
        "challenge_id": enroll_challenge_id,
        "label": "Agent Step-Up Key",
        "client_data_json": URL_SAFE_NO_PAD.encode(client_data_create.as_bytes()),
        "attestation_object": URL_SAFE_NO_PAD.encode(&att_obj),
    })
    .to_string();
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        WEBAUTHN_ENROLL_FINISH_PATH,
        &[
            ("content-type", "application/json"),
            (
                "cookie",
                &format!("{SESSION_COOKIE}={session_cookie}; {CSRF_COOKIE}={csrf}"),
            ),
            (CSRF_HEADER, &csrf),
        ],
        enroll_finish.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "passkey enrollment succeeds: {}",
        String::from_utf8_lossy(&body)
    );

    // 5. Request acr_values=urn:carozo:acr:2 -> passkey options advertises user_verification="required".
    let (status, headers, body) =
        send_h2(stack.public_addr, Method::GET, &acr2_path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(body).unwrap();
    let correlator_up = cookie_value(&headers, CORRELATOR_COOKIE).unwrap();
    let handle_up = hidden_input(&html, "handle").unwrap();

    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            ("content-type", "application/json"),
            ("cookie", &format!("{CORRELATOR_COOKIE}={correlator_up}")),
        ],
        serde_json::json!({ "handle": handle_up })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "auth options succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let auth_opts_up: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        auth_opts_up["user_verification"], "required",
        "acr:2 step-up requests user_verification=required"
    );
    let challenge_id_up = auth_opts_up["challenge_id"].as_str().unwrap();
    let challenge_up = auth_opts_up["challenge"].as_str().unwrap();

    // 6. Submitting a UP-only passkey assertion returns JSON with redirect_to unmet_authentication_requirements.
    let up_assertion = build_assertion_payload(&PasskeyAssertionInput {
        key: &passkey_key,
        rp_id: "localhost",
        origin: issuer,
        challenge_id: challenge_id_up,
        challenge: challenge_up,
        credential_id: cred_id,
        flags: FLAG_UP,
        sign_count: 2,
    });
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[
            ("content-type", "application/json"),
            ("cookie", &format!("{CORRELATOR_COOKIE}={correlator_up}")),
        ],
        up_assertion.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "UP-only finish responds with redirect JSON: {}",
        String::from_utf8_lossy(&body)
    );
    let up_finish: Value = serde_json::from_slice(&body).unwrap();
    let redirect_to = up_finish["redirect_to"]
        .as_str()
        .expect("UP-only passkey returns redirect_to");
    assert_eq!(
        query_param(redirect_to, "error").as_deref(),
        Some("unmet_authentication_requirements")
    );

    // 7. Submitting a UV passkey assertion succeeds, mints acr:2 at+jwt, and surfaces claims on /oauth2/introspect.
    let (status, headers, body) =
        send_h2(stack.public_addr, Method::GET, &acr2_path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(body).unwrap();
    let correlator_uv = cookie_value(&headers, CORRELATOR_COOKIE).unwrap();
    let handle_uv = hidden_input(&html, "handle").unwrap();

    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        WEBAUTHN_AUTH_OPTIONS_PATH,
        &[
            ("content-type", "application/json"),
            ("cookie", &format!("{CORRELATOR_COOKIE}={correlator_uv}")),
        ],
        serde_json::json!({ "handle": handle_uv })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_opts_uv: Value = serde_json::from_slice(&body).unwrap();
    let challenge_id_uv = auth_opts_uv["challenge_id"].as_str().unwrap();
    let challenge_uv = auth_opts_uv["challenge"].as_str().unwrap();

    let uv_assertion = build_assertion_payload(&PasskeyAssertionInput {
        key: &passkey_key,
        rp_id: "localhost",
        origin: issuer,
        challenge_id: challenge_id_uv,
        challenge: challenge_uv,
        credential_id: cred_id,
        flags: FLAG_UP | FLAG_UV,
        sign_count: 3,
    });
    let (status, headers, body) = send_h2(
        stack.public_addr,
        Method::POST,
        WEBAUTHN_AUTH_FINISH_PATH,
        &[
            ("content-type", "application/json"),
            ("cookie", &format!("{CORRELATOR_COOKIE}={correlator_uv}")),
        ],
        uv_assertion.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "UV passkey finish succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let uv_session = cookie_value(&headers, SESSION_COOKIE).expect("UV session cookie");
    let consent_correlator =
        cookie_value(&headers, CORRELATOR_COOKIE).unwrap_or_else(|| correlator_uv.clone());
    let uv_finish: Value = serde_json::from_slice(&body).unwrap();
    let consent_handle = uv_finish["handle"].as_str().expect("consent handle");

    let consent_form = format!("handle={}&decision=approve", percent_encode(consent_handle));
    let (status, headers, _) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/authorize",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            (
                "cookie",
                &format!("{CORRELATOR_COOKIE}={consent_correlator}; {SESSION_COOKIE}={uv_session}"),
            ),
        ],
        consent_form.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = headers.get(LOCATION).unwrap().to_str().unwrap();
    let code = query_param(loc, "code").expect("code");

    let client_auth = basic_auth("stepup-app", DEV_CONFIDENTIAL_SECRET);
    let token_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
        percent_encode(&code),
        percent_encode(redirect),
    );
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &client_auth),
        ],
        token_body.as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tok: Value = serde_json::from_slice(&body).unwrap();
    let at = tok["access_token"].as_str().unwrap();
    let at_claims = decode_jwt_part(at, 1);
    assert_eq!(at_claims["acr"], "urn:carozo:acr:2");
    assert!(at_claims["auth_time"].is_i64());
    let amr = at_claims["amr"].as_array().expect("amr array");
    assert!(amr.iter().any(|v| v == "hwk"), "amr includes hwk: {amr:?}");

    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &client_auth),
        ],
        format!("token={}", percent_encode(at)).as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let intro: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(intro["active"], true);
    assert_eq!(intro["acr"], "urn:carozo:acr:2");
    assert_eq!(intro["auth_time"], at_claims["auth_time"]);
    assert_eq!(intro["amr"], at_claims["amr"]);

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 4: RFC 9396 RAR, HTML escaping in zero-JS CSP UI, downscope, introspect
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc9396_rar_html_escaping_zero_js_csp_refresh_downscope_and_introspect() {
    let issuer = "https://127.0.0.1:8080";
    let redirect = "https://app.example.test/callback";
    let extra = format!(
        r#"
[[clients]]
identifier = "rar-agent"
client_type = "web"
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
redirect_uris = ["{redirect}"]
scopes = ["mcp:read"]
audience = ["https://mcp.example.test"]
introspect_audiences = ["https://mcp.example.test"]
authorization_details_types = ["mcp_tool_call"]
issue_refresh_tokens = true
grant_types = ["authorization_code", "refresh_token"]
"#
    );
    let cfg = Config::parse(Path::new("rar.toml"), &base_config_toml(issuer, &extra))
        .expect("RAR config parses");
    let stack = RunningStack::start(&cfg).await;

    // 1. Request RAR without any `scope` parameter and with an XSS payload in identifier.
    let rar_json = serde_json::json!([{
        "type": "mcp_tool_call",
        "locations": ["https://mcp.example.test"],
        "actions": ["read", "write"],
        "identifier": "<script>alert(1)</script>"
    }])
    .to_string();
    let auth_path = format!(
        "/oauth2/authorize?response_type=code&client_id=rar-agent&redirect_uri={}&authorization_details={}&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
        percent_encode(redirect),
        percent_encode(&rar_json),
    );
    let (status, headers, body) =
        send_h2(stack.public_addr, Method::GET, &auth_path, &[], &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(STRICT_ZERO_JS_CSP),
        "sign-in page preserves zero-JS CSP"
    );
    assert_eq!(
        headers
            .get(http::header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(persica_server::pages::REFERRER_POLICY),
        "sign-in page emits Referrer-Policy: no-referrer"
    );
    let signin_html = String::from_utf8(body).unwrap();
    assert!(
        signin_html.contains("<dl class=\"rar-dl\">"),
        "sign-in page renders structured RAR description list"
    );
    assert!(
        signin_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "sign-in page escapes RAR identifier"
    );
    assert!(
        !signin_html.contains("<script>alert(1)</script>"),
        "sign-in page never renders unescaped HTML"
    );

    // Complete sign-in and consent, verifying HTML escaping on consent page too.
    let (code, _, _, consent_html) =
        complete_password_authorize(stack.public_addr, &auth_path).await;
    assert!(
        consent_html.contains("<dl class=\"rar-dl\">"),
        "consent page renders structured RAR description list"
    );
    assert!(
        consent_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "consent page escapes RAR identifier"
    );
    assert!(
        !consent_html.contains("<script>alert(1)</script>"),
        "consent page never renders unescaped HTML"
    );

    // Exchange code -> response JSON, at+jwt, and /oauth2/introspect all emit authorization_details.
    let client_auth = basic_auth("rar-agent", DEV_CONFIDENTIAL_SECRET);
    let tok_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
        percent_encode(&code),
        percent_encode(redirect),
    );
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &client_auth),
        ],
        tok_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "RAR-only code exchange succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let tok_json: Value = serde_json::from_slice(&body).unwrap();
    let at = tok_json["access_token"].as_str().unwrap();
    let rt = tok_json["refresh_token"].as_str().unwrap();
    assert_eq!(
        tok_json["authorization_details"][0]["type"],
        "mcp_tool_call"
    );
    assert_eq!(
        tok_json["authorization_details"][0]["identifier"],
        "<script>alert(1)</script>"
    );

    let at_claims = decode_jwt_part(at, 1);
    assert_eq!(
        at_claims["authorization_details"][0]["type"],
        "mcp_tool_call"
    );

    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &client_auth),
        ],
        format!("token={}", percent_encode(at)).as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let intro: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(intro["active"], true);
    assert_eq!(intro["authorization_details"][0]["type"], "mcp_tool_call");

    // 2. Refresh token downscoping succeeds.
    let narrow_rar = serde_json::json!([{
        "type": "mcp_tool_call",
        "locations": ["https://mcp.example.test"],
        "actions": ["read"],
        "identifier": "<script>alert(1)</script>"
    }])
    .to_string();
    let refresh_narrow_body = format!(
        "grant_type=refresh_token&refresh_token={}&authorization_details={}",
        percent_encode(rt),
        percent_encode(&narrow_rar),
    );
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &client_auth),
        ],
        refresh_narrow_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "RAR refresh downscope succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let narrowed_tok: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        narrowed_tok["authorization_details"][0]["actions"],
        serde_json::json!(["read"])
    );
    let rt_2 = narrowed_tok["refresh_token"].as_str().unwrap();

    // 3. Refresh token broadening attempt is refused.
    let broad_rar = serde_json::json!([{
        "type": "mcp_tool_call",
        "locations": ["https://mcp.example.test"],
        "actions": ["read", "write", "delete"],
        "identifier": "<script>alert(1)</script>"
    }])
    .to_string();
    let refresh_broad_body = format!(
        "grant_type=refresh_token&refresh_token={}&authorization_details={}",
        percent_encode(rt_2),
        percent_encode(&broad_rar),
    );
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &client_auth),
        ],
        refresh_broad_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "RAR broadening on refresh is refused"
    );
    let broad_err: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(broad_err["error"], "invalid_authorization_details");

    // 4. Unknown RAR type and unauthorized location redirect with invalid_authorization_details.
    for bad_rar in [
        serde_json::json!([{"type": "unknown_type", "locations": ["https://mcp.example.test"]}]),
        serde_json::json!([{"type": "mcp_tool_call", "locations": ["https://other.example.test"]}]),
    ] {
        let bad_path = format!(
            "/oauth2/authorize?response_type=code&client_id=rar-agent&redirect_uri={}&authorization_details={}&state=st-bad&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256",
            percent_encode(redirect),
            percent_encode(&bad_rar.to_string()),
        );
        let (status, headers, _) =
            send_h2(stack.public_addr, Method::GET, &bad_path, &[], &[]).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let loc = headers.get(LOCATION).unwrap().to_str().unwrap();
        assert_eq!(
            query_param(loc, "error").as_deref(),
            Some("invalid_authorization_details")
        );
    }

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 5: Admin REST, gRPC, reconcile, and dynamic discovery parity
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rest_grpc_reconcile_and_discovery_parity() {
    let issuer = "https://127.0.0.1:8080";
    let cfg = Config::parse(Path::new("admin.toml"), &base_config_toml(issuer, ""))
        .expect("admin config parses");
    let stack = RunningStack::start(&cfg).await;

    // 1. Initially discovery omits authorization_details_types_supported.
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meta: Value = serde_json::from_slice(&body).unwrap();
    assert!(meta.get("authorization_details_types_supported").is_none());

    // 2. REST POST /admin/v1/clients with authorization_details_types and delegation_policy.id_jag_targets.
    let admin_bearer = format!("Bearer {DEV_ADMIN_TOKEN}");
    let secret_verifier = std::fs::read_to_string(format!(
        "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
    ))
    .expect("verifier")
    .trim()
    .to_owned();
    let create_client_body = serde_json::json!({
        "identifier": "admin-agent",
        "client_type": "web",
        "secret_verifier": secret_verifier,
        "redirect_uris": ["https://app.example.test/callback"],
        "scopes": ["mcp:read"],
        "audience": ["https://mcp.example.test"],
        "grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"],
        "authorization_details_types": ["mcp_tool_call", "payment_initiation"],
        "delegation_policy": {
            "allow_local_subject_tokens": true,
            "max_actor_depth": 2,
            "id_jag_targets": [{
                "target_issuer": "https://resource-as.example.test",
                "allowed_resources": ["https://mcp.example.test"],
                "target_client_id": "rs-agent",
                "allowed_scopes": ["mcp:read"],
                "max_lifetime_seconds": 90
            }]
        }
    })
    .to_string();
    let (status, _, body) = send_h2(
        stack.admin_addr,
        Method::POST,
        "/admin/v1/clients",
        &[
            ("authorization", &admin_bearer),
            ("content-type", "application/json"),
        ],
        create_client_body.as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "REST create client succeeds: {}",
        String::from_utf8_lossy(&body)
    );
    let created: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        created["authorization_details_types"],
        serde_json::json!(["mcp_tool_call", "payment_initiation"])
    );
    assert_eq!(
        created["delegation_policy"]["id_jag_targets"][0]["target_issuer"],
        "https://resource-as.example.test"
    );

    // 3. Discovery refreshes immediately to advertise authorization_details_types_supported.
    let (status, _, body) = send_h2(
        stack.public_addr,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        &[],
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let meta_after: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        meta_after["authorization_details_types_supported"],
        serde_json::json!(["mcp_tool_call", "payment_initiation"])
    );

    // 4. gRPC GetClient decodes field 31 (authorization_details_types) and delegation_policy.id_jag_targets.
    let mut get_req = ProtoWriter::new();
    get_req.write_string(1, "admin-agent");
    let (status, grpc_hdrs, grpc_body) = send_h2_grpc(
        stack.admin_addr,
        "/persica.admin.v1.AdminService/GetClient",
        &get_req.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        grpc_hdrs.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let msg_bytes = decode_unary_frame(&grpc_body).expect("gRPC unary frame");
    let mut envelope = ProtoReader::new(msg_bytes).expect("envelope reader");
    let mut rar_types = Vec::new();
    let mut saw_id_jag_target = false;
    while let Some((env_field, env_wire)) = envelope.next_tag().expect("env tag") {
        if env_field == 1 && env_wire == WireType::LengthDelimited {
            let mut reader = envelope.read_nested().expect("client nested");
            while let Some((field, wire)) = reader.next_tag().expect("tag") {
                match (field, wire) {
                    (31, WireType::LengthDelimited) => {
                        rar_types.push(reader.read_str().expect("rar type").to_owned());
                    }
                    (30, WireType::LengthDelimited) => {
                        let mut pol = reader.read_nested().expect("policy nested");
                        while let Some((pf, pw)) = pol.next_tag().expect("policy tag") {
                            if pf == 6 && pw == WireType::LengthDelimited {
                                let mut tgt = pol.read_nested().expect("target nested");
                                while let Some((tf, tw)) = tgt.next_tag().expect("target tag") {
                                    if tf == 1 && tw == WireType::LengthDelimited {
                                        assert_eq!(
                                            tgt.read_str().expect("target_issuer"),
                                            "https://resource-as.example.test"
                                        );
                                        saw_id_jag_target = true;
                                    } else {
                                        skip_proto_field(&mut tgt, tw);
                                    }
                                }
                            } else {
                                skip_proto_field(&mut pol, pw);
                            }
                        }
                    }
                    (_, w) => skip_proto_field(&mut reader, w),
                }
            }
        } else {
            skip_proto_field(&mut envelope, env_wire);
        }
    }
    assert_eq!(rar_types, vec!["mcp_tool_call", "payment_initiation"]);
    assert!(saw_id_jag_target, "gRPC GetClient returns id_jag_targets");

    // 5. gRPC CreateTrustedIssuer with GRANT_TYPE_ID_JAG (6) round-trips cleanly.
    let idp_key = Es256SigningKey::from_scalar([0x44_u8; 32]).expect("key");
    let static_jwks = serde_json::json!({
        "keys": [es256_public_jwk(&idp_key, "grpc-idp-1")]
    })
    .to_string();
    let mut create_ti = ProtoWriter::new();
    create_ti.write_string(1, "grpc-id-jag-idp");
    create_ti.write_string(2, "https://grpc-idp.example.test");
    create_ti.write_string(4, &static_jwks);
    create_ti.write_string(5, "ES256");
    create_ti.write_string(6, issuer);
    create_ti.write_i32(7, 6); // GRANT_TYPE_ID_JAG
    create_ti.write_string(8, "mcp:read");
    create_ti.write_message(9, |w| {
        w.write_i32(1, 3); // SUBJECT_MATCH_KIND_ANY
    });
    create_ti.write_i32(10, 1); // EXTERNAL_REPLAY_POLICY_REQUIRE_UNIQUE_JTI
    create_ti.write_u64(11, 300);
    create_ti.write_bool(12, true);
    let (status, grpc_hdrs, grpc_body) = send_h2_grpc(
        stack.admin_addr,
        "/persica.admin.v1.AdminService/CreateTrustedIssuer",
        &create_ti.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        grpc_hdrs.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0"),
        "CreateTrustedIssuer succeeds: {grpc_hdrs:?}"
    );
    let ti_bytes = decode_unary_frame(&grpc_body).expect("trusted issuer frame");
    let mut ti_env = ProtoReader::new(ti_bytes).expect("ti env reader");
    let mut grants = Vec::new();
    while let Some((env_field, env_wire)) = ti_env.next_tag().expect("ti env tag") {
        if env_field == 1 && env_wire == WireType::LengthDelimited {
            let mut ti_reader = ti_env.read_nested().expect("ti nested");
            while let Some((field, wire)) = ti_reader.next_tag().expect("ti tag") {
                if field == 7 && wire == WireType::Varint {
                    grants.push(ti_reader.read_varint().expect("grant varint"));
                } else if field == 7 && wire == WireType::LengthDelimited {
                    grants.extend(ti_reader.read_packed_varints().expect("packed grants"));
                } else {
                    skip_proto_field(&mut ti_reader, wire);
                }
            }
        } else {
            skip_proto_field(&mut ti_env, env_wire);
        }
    }
    assert_eq!(
        grants,
        vec![6],
        "gRPC TrustedIssuer preserves GRANT_TYPE_ID_JAG"
    );

    // 6. Declarative reconcile syncs authorization_details_types, id_jag_targets, and id_jag grant.
    let dir = TempDir::new("mcp-reconcile");
    let token_path = dir.write("admin.token", DEV_ADMIN_TOKEN, 0o600);
    let jwks_path = dir.write("reconcile-jwks.json", &static_jwks, 0o644);
    let secret_path = dir.write("client-secret.sha256", &secret_verifier, 0o600);
    let state_toml = format!(
        r#"
[[trusted_issuers]]
id = "reconciled-idp"
issuer_url = "https://reconciled-idp.example.test"
static_jwks_file = "{jwks}"
allowed_algorithms = ["ES256"]
accepted_audiences = ["{issuer}"]
allowed_grants = ["id_jag"]
allowed_scopes = ["mcp:read"]
subject_rules = [{{ kind = "any" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[clients]]
identifier = "reconciled-agent"
client_type = "web"
secret_verifier_file = "{secret}"
redirect_uris = ["https://app.example.test/callback"]
scopes = ["mcp:read"]
audience = ["https://mcp.example.test"]
authorization_details_types = ["mcp_tool_call"]
grant_types = ["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"]

[clients.delegation_policy]
allow_local_subject_tokens = true
max_actor_depth = 2
[[clients.delegation_policy.id_jag_targets]]
target_issuer = "https://resource-as.example.test"
allowed_resources = ["https://mcp.example.test"]
allowed_scopes = ["mcp:read"]
max_lifetime_seconds = 120
"#,
        jwks = jwks_path.display(),
        secret = secret_path.display()
    );
    let state_path = dir.write("state.toml", &state_toml, 0o600);
    let ca_bundle = Path::new(REPO_ROOT).join("fixtures/tls/dev-certificate.pem");
    let admin_url = format!("https://127.0.0.1:{}", stack.admin_addr.port());

    let opts = ReconcileOptions {
        file: state_path,
        admin_url,
        admin_token_file: token_path,
        ca_bundle: Some(ca_bundle),
        prune: false,
    };
    let s1 = reconcile::run(&opts)
        .await
        .expect("first reconcile succeeds");
    assert_eq!(s1.trusted_issuers_created, 1);
    assert_eq!(s1.clients_created, 1);

    let s2 = reconcile::run(&opts)
        .await
        .expect("second reconcile succeeds");
    assert_eq!(s2.trusted_issuers_updated, 1);
    assert_eq!(s2.clients_updated, 1);

    stack.stop().await;
}
