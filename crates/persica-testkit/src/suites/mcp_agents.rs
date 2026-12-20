//! AI agent and Model Context Protocol (MCP) authorization verification suite.
//!
//! Provides four entry points over TLS 1.3 and HTTP/2:
//! - [`serve_cimd`]: serves a local TLS 1.3 `h2` Client ID Metadata Document
//!   (`/agent/client.json`) for interactive walkthroughs.
//! - [`verify_disabled`]: verifies that a `persica-server` instance without
//!   `[cimd]` omits `client_id_metadata_document_supported` and rejects URL
//!   `client_id` requests with HTTP `400`.
//! - [`verify_ssrf`]: launches a local TLS 1.3 `h2` CIMD host and proves that
//!   `persica-server` with `allow_loopback_for_tests = false` blocks loopback
//!   CIMD fetches before opening an outbound connection.
//! - [`verify`]: launches an in-process TLS 1.3 `h2` CIMD metadata host and an
//!   in-process TLS 1.3 `h2` RFC 9728 Protected MCP Resource Server verifying
//!   live `at+jwt` signatures against `/oauth2/jwks`, then drives all seven
//!   agent and MCP evidence suites against live `persica-server` processes.
//!
//! # Security Invariant
//!
//! Trusts only the CA certificate bundle supplied by the caller, follows zero
//! redirects automatically, verifies issued access tokens with
//! [`carozo::VerifiedAccessToken::verify`] and DPoP proofs with
//! [`carozo::VerifiedDpopProof::verify_for_resource`], and omits raw tokens,
//! cookies, private keys, and secrets from returned error strings.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use carozo::{
    Acr, CLIENT_ASSERTION_TYPE_HEADER, CLIENT_ASSERTION_TYPE_JWT_BEARER, DpopHttpMethod,
    DpopNonceKey, DpopVerificationContext, GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE,
    ID_JAG_TYPE_HEADER, Issuer, KeyId, Lifetime, PublicKey, PublicKeySet, TOKEN_TYPE_ACCESS_TOKEN,
    TOKEN_TYPE_ID_JAG, Timestamp, VerifiedAccessToken, VerifiedDpopProof,
};
use carozo_crypto::{Es256SigningKey, TotpAlgorithm, sha256, totp_code_6};
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE,
    HeaderName, LOCATION, SET_COOKIE, WWW_AUTHENTICATE,
};
use http::{Method, StatusCode};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::scan;
use crate::url::Url;

const FORM_CT: &str = "application/x-www-form-urlencoded";
const JSON_CT: &str = "application/json";
const DEMO_USER: &str = "demo";
const DEMO_PASS: &str = "demo-password-for-development";
const CONF_SECRET: &str = "sample-confidential-secret-for-development";
const REDIRECT_URI: &str = "http://127.0.0.1:5173/callback";
const WEB_REDIRECT_URI: &str = "https://127.0.0.1:5174/callback";
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const MAX_BODY_BYTES: usize = 1_048_576;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const STEPUP_MAX_AGE_SECS: i64 = 60;

/// Configuration for running the end-to-end AI agent and MCP verification
/// suite.
///
/// # Security Invariant
///
/// Supplies explicit listener URLs, TLS key material, administrative Bearer
/// token, and Argon2id verifier paths without consulting ambient environment
/// variables or system trust stores.
#[derive(Clone, Debug)]
pub struct McpVerifyConfig {
    /// The public listener origin URL of the primary authorization server.
    pub public_url: String,
    /// The isolated administrative listener origin URL of the primary server.
    pub admin_url: String,
    /// The public listener origin URL of the external Identity Provider server.
    pub idp_url: String,
    /// Path to the PEM-encoded CA certificate trusted for TLS 1.3 connections.
    pub ca_cert: PathBuf,
    /// Path to the PEM-encoded TLS leaf certificate for the in-process CIMD
    /// and protected MCP resource servers.
    pub cert_path: PathBuf,
    /// Path to the PEM-encoded TLS private key for the in-process CIMD and
    /// protected MCP resource servers.
    pub key_path: PathBuf,
    /// Administrative Bearer token accepted by the `[admin]` listener.
    pub admin_token: String,
    /// Path to the Argon2id PHC verifier file for the `demo` principal.
    pub demo_verifier_path: PathBuf,
    /// Path to the Argon2id PHC verifier file for the confidential client.
    pub conf_verifier_path: PathBuf,
    /// Loopback socket address bound by the in-process CIMD metadata host.
    pub cimd_listen: SocketAddr,
    /// Loopback socket address bound by the in-process RFC 9728 protected MCP
    /// resource server.
    pub mcp_rs_listen: SocketAddr,
}

/// Assertion counter and verdict printer.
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
            eprintln!("FAIL: {description}");
            eprintln!("  {detail}");
            Err(format!("{description}: {detail}"))
        }
    }
}

/// One HTTP/2 response read over TLS 1.3.
struct H2Response {
    status: StatusCode,
    headers: Vec<(HeaderName, String)>,
    body: Vec<u8>,
}

impl H2Response {
    fn header(&self, name: &HeaderName) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn header_str(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.as_str().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn header_values<'a>(&'a self, name: &'a HeaderName) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid JSON body: {e}"))
    }

    fn body_utf8(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Minimal cookie jar preserving cookie name-value pairs across interactive redirects.
#[derive(Default)]
struct CookieJar {
    pairs: BTreeMap<String, String>,
}

impl CookieJar {
    fn ingest(&mut self, resp: &H2Response) {
        for raw in resp.header_values(&SET_COOKIE) {
            if let Some(pair) = raw.split(';').next()
                && let Some((name, value)) = pair.trim().split_once('=')
            {
                let name = name.trim();
                let value = value.trim();
                if value.is_empty() {
                    self.pairs.remove(name);
                } else {
                    self.pairs.insert(name.to_owned(), value.to_owned());
                }
            }
        }
    }

    fn header_value(&self) -> String {
        self.pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// TLS 1.3 + HTTP/2 (`h2`) client.
#[derive(Clone)]
struct H2Client {
    connector: TlsConnector,
}

impl H2Client {
    fn new(ca_cert_path: &Path) -> Result<Self, String> {
        let roots = load_root_store(ca_cert_path)?;
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(persica_tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("TLS 1.3 client config: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Self {
            connector: TlsConnector::from(Arc::new(cfg)),
        })
    }

    async fn send(
        &self,
        base_url: &str,
        method: Method,
        path: &str,
        headers: &[(HeaderName, String)],
        body: Vec<u8>,
    ) -> Result<H2Response, String> {
        let parsed = Url::parse(base_url).ok_or_else(|| format!("invalid URL {base_url}"))?;
        let host = parsed.host();
        let port: u16 = parsed
            .port()
            .unwrap_or("443")
            .parse()
            .map_err(|_| format!("invalid port in {base_url}"))?;
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| format!("parse addr {host}:{port}: {e}"))?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("server name {host}: {e}"))?;

        let tcp = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("connect timeout to {addr}"))?
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let tls = tokio::time::timeout(IO_TIMEOUT, self.connector.connect(server_name, tcp))
            .await
            .map_err(|_| format!("TLS handshake timeout to {addr}"))?
            .map_err(|e| format!("TLS handshake {addr}: {e}"))?;

        let (mut sender, conn) = tokio::time::timeout(IO_TIMEOUT, h2::client::handshake(tls))
            .await
            .map_err(|_| format!("h2 handshake timeout to {addr}"))?
            .map_err(|e| format!("h2 handshake {addr}: {e}"))?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let authority = format!("{host}:{port}");
        let uri = format!("https://{authority}{path}");
        let mut builder = http::Request::builder().method(method).uri(uri);
        for (name, val) in headers {
            builder = builder.header(name.clone(), val.as_str());
        }
        let req = builder
            .body(())
            .map_err(|e| format!("build request {path}: {e}"))?;

        let end_of_stream = body.is_empty();
        let (resp_fut, mut send_stream) = sender
            .send_request(req, end_of_stream)
            .map_err(|e| format!("send_request {path}: {e}"))?;
        if !end_of_stream {
            send_stream
                .send_data(Bytes::from(body), true)
                .map_err(|e| format!("send_data {path}: {e}"))?;
        }

        let resp = tokio::time::timeout(IO_TIMEOUT, resp_fut)
            .await
            .map_err(|_| format!("response timeout on {path}"))?
            .map_err(|e| format!("response error on {path}: {e}"))?;
        let status = resp.status();
        let mut resp_headers = Vec::new();
        for (name, value) in resp.headers() {
            if let Ok(text) = value.to_str() {
                resp_headers.push((name.clone(), text.to_owned()));
            }
        }
        let mut stream = resp.into_body();
        let mut resp_body = Vec::new();
        while let Some(chunk) = tokio::time::timeout(IO_TIMEOUT, stream.data())
            .await
            .map_err(|_| format!("body timeout on {path}"))?
        {
            let bytes = chunk.map_err(|e| format!("body chunk on {path}: {e}"))?;
            if resp_body.len() + bytes.len() > MAX_BODY_BYTES {
                driver.abort();
                return Err(format!("response body on {path} exceeded {MAX_BODY_BYTES}"));
            }
            resp_body.extend_from_slice(&bytes);
            let _ = stream.flow_control().release_capacity(bytes.len());
        }
        driver.abort();
        Ok(H2Response {
            status,
            headers: resp_headers,
            body: resp_body,
        })
    }

    async fn get(
        &self,
        base_url: &str,
        path: &str,
        headers: &[(HeaderName, String)],
    ) -> Result<H2Response, String> {
        self.send(base_url, Method::GET, path, headers, Vec::new())
            .await
    }

    async fn post_form(
        &self,
        base_url: &str,
        path: &str,
        form_body: &str,
        extra_headers: &[(HeaderName, String)],
    ) -> Result<H2Response, String> {
        let mut headers = Vec::with_capacity(extra_headers.len() + 1);
        headers.push((CONTENT_TYPE, FORM_CT.to_owned()));
        headers.extend_from_slice(extra_headers);
        self.send(
            base_url,
            Method::POST,
            path,
            &headers,
            form_body.as_bytes().to_vec(),
        )
        .await
    }

    async fn admin_json(
        &self,
        admin_url: &str,
        method: Method,
        path: &str,
        admin_token: &str,
        payload: Option<&Value>,
    ) -> Result<H2Response, String> {
        let mut headers = vec![(AUTHORIZATION, format!("Bearer {admin_token}"))];
        let body = if let Some(val) = payload {
            headers.push((CONTENT_TYPE, JSON_CT.to_owned()));
            serde_json::to_vec(val).map_err(|e| format!("encode JSON: {e}"))?
        } else {
            Vec::new()
        };
        self.send(admin_url, method, path, &headers, body).await
    }
}

// ---------------------------------------------------------------------------
// TLS, cryptographic, JOSE, and TOTP helpers
// ---------------------------------------------------------------------------

fn load_root_store(ca_cert_path: &Path) -> Result<RootCertStore, String> {
    let pem =
        fs::read(ca_cert_path).map_err(|e| format!("read {}: {e}", ca_cert_path.display()))?;
    let mut store = RootCertStore::empty();
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem) {
        let cert = item.map_err(|e| format!("parse {}: {e}", ca_cert_path.display()))?;
        store
            .add(cert)
            .map_err(|e| format!("add root cert {}: {e}", ca_cert_path.display()))?;
        count += 1;
    }
    if count == 0 {
        return Err(format!(
            "no certificates found in {}",
            ca_cert_path.display()
        ));
    }
    Ok(store)
}

fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, String> {
    let cert_pem = fs::read(cert_path).map_err(|e| format!("read {}: {e}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse {}: {e}", cert_path.display()))?;
    let key_pem = fs::read(key_path).map_err(|e| format!("read {}: {e}", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| format!("parse {}: {e}", key_path.display()))?;

    let mut tls_cfg = ServerConfig::builder_with_provider(Arc::new(persica_tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 server config: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert/key: {e}"))?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
}

fn now_epoch_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs(),
    )
    .expect("timestamp fits in i64")
}

fn now_timestamp() -> Timestamp {
    Timestamp::from_millis(now_epoch_secs() * 1_000)
}

fn es256_public_jwk(key: &Es256SigningKey, kid: Option<&str>) -> Value {
    let (x, y) = key.public_key().coordinates();
    let mut obj = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    });
    if let Some(id) = kid {
        obj["kid"] = Value::String(id.to_owned());
        obj["use"] = Value::String("sig".to_owned());
        obj["alg"] = Value::String("ES256".to_owned());
    }
    obj
}

fn es256_jwk_thumbprint(key: &Es256SigningKey) -> String {
    let (x, y) = key.public_key().coordinates();
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(x),
        URL_SAFE_NO_PAD.encode(y)
    );
    URL_SAFE_NO_PAD.encode(sha256(canonical.as_bytes()))
}

fn sign_es256_jwt(key: &Es256SigningKey, header: &Value, payload: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
    let input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_dpop_proof(
    key: &Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    nonce: Option<&str>,
    access_token: Option<&str>,
) -> String {
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": es256_public_jwk(key, None),
    });
    let mut payload = json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_epoch_secs(),
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    if let Some(at) = access_token {
        payload["ath"] = Value::String(carozo::compute_ath(at));
    }
    sign_es256_jwt(key, &header, &payload)
}

fn sign_client_assertion(
    key: &Es256SigningKey,
    kid: &str,
    client_id: &str,
    audience: &str,
    jti: &str,
) -> String {
    let now = now_epoch_secs();
    let header = json!({
        "typ": CLIENT_ASSERTION_TYPE_HEADER,
        "alg": "ES256",
        "kid": kid,
    });
    let payload = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": jti,
        "iat": now,
        "exp": now + 60,
    });
    sign_es256_jwt(key, &header, &payload)
}

fn decode_jwt_part(compact: &str, index: usize) -> Result<Value, String> {
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 3 {
        return Err("compact JWT does not carry 3 segments".to_owned());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[index])
        .map_err(|e| format!("decode JWT segment {index}: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse JWT segment {index} JSON: {e}"))
}

fn basic_auth(client_id: &str, secret: &str) -> (HeaderName, String) {
    let encoded = STANDARD.encode(format!("{client_id}:{secret}"));
    (AUTHORIZATION, format!("Basic {encoded}"))
}

fn parse_server_jwks(jwks_json: &Value) -> Result<PublicKeySet, String> {
    let entries = jwks_json["keys"]
        .as_array()
        .ok_or("JWKS missing keys array")?;
    let mut keys = Vec::new();
    for entry in entries {
        let kid = KeyId::parse(entry["kid"].as_str().ok_or("missing kid")?)
            .map_err(|e| format!("invalid kid: {e}"))?;
        let kty = entry["kty"].as_str().ok_or("missing kty")?;
        if kty == "EC" && entry["crv"].as_str() == Some("P-256") {
            let x: [u8; 32] = URL_SAFE_NO_PAD
                .decode(entry["x"].as_str().ok_or("missing x")?)
                .map_err(|e| format!("bad x: {e}"))?
                .try_into()
                .map_err(|_| "x not 32 bytes")?;
            let y: [u8; 32] = URL_SAFE_NO_PAD
                .decode(entry["y"].as_str().ok_or("missing y")?)
                .map_err(|e| format!("bad y: {e}"))?
                .try_into()
                .map_err(|_| "y not 32 bytes")?;
            keys.push(PublicKey::es256(kid, x, y).map_err(|e| format!("bad P-256 key: {e}"))?);
        } else if kty == "OKP" && entry["crv"].as_str() == Some("Ed25519") {
            let x: [u8; 32] = URL_SAFE_NO_PAD
                .decode(entry["x"].as_str().ok_or("missing x")?)
                .map_err(|e| format!("bad x: {e}"))?
                .try_into()
                .map_err(|_| "x not 32 bytes")?;
            keys.push(PublicKey::ed25519(kid, x).map_err(|e| format!("bad Ed25519 key: {e}"))?);
        }
    }
    PublicKeySet::new(keys).map_err(|e| format!("build PublicKeySet: {e}"))
}

fn decode_base32_rfc4648(input: &str) -> Result<Vec<u8>, String> {
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            b'=' | b' ' => continue,
            _ => return Err(format!("invalid base32 byte {ch}")),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1_u32 << bits) - 1;
        }
    }
    Ok(out)
}

fn totp_code_with_step_offset(secret_b32: &str, step_offset: i64) -> Result<String, String> {
    let secret_bytes = decode_base32_rfc4648(secret_b32)?;
    let shifted = now_epoch_secs() + (step_offset * 30);
    let unix_secs = u64::try_from(shifted).map_err(|_| "negative epoch".to_owned())?;
    let digits = totp_code_6(TotpAlgorithm::Sha1, &secret_bytes, unix_secs)
        .ok_or_else(|| "totp_code_6 returned None".to_owned())?;
    String::from_utf8(digits.to_vec()).map_err(|e| format!("invalid TOTP digits: {e}"))
}

// ---------------------------------------------------------------------------
// Embedded TLS 1.3 h2 CIMD Metadata Host
// ---------------------------------------------------------------------------

struct CimdRoute {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

struct CimdServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    routes: Arc<BTreeMap<String, CimdRoute>>,
    hits: Arc<AtomicUsize>,
}

impl CimdServer {
    // Bind before the verification suites start their first request.
    async fn bind(
        listen: SocketAddr,
        cert: &Path,
        key: &Path,
        pkjwt_key: &Es256SigningKey,
    ) -> Result<Self, String> {
        let acceptor = load_tls_acceptor(cert, key)?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| format!("bind CIMD server {listen}: {e}"))?;
        Ok(Self {
            listener,
            acceptor,
            routes: Arc::new(build_cimd_routes(listen, pkjwt_key)),
            hits: Arc::new(AtomicUsize::new(0)),
        })
    }

    // Dropping this future closes the listener and aborts unfinished connections.
    async fn serve(self) -> Result<(), String> {
        const MAX_CONNECTIONS: usize = 32;
        let mut connections = JoinSet::new();
        loop {
            let (stream, _) = tokio::select! {
                _ = connections.join_next(), if !connections.is_empty() => continue,
                result = self.listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    result.map_err(|e| format!("accept CIMD connection: {e}"))?
                }
            };
            let acc = self.acceptor.clone();
            let routes = Arc::clone(&self.routes);
            let hits = Arc::clone(&self.hits);
            connections.spawn(async move {
                let Ok(Ok(tls)) = timeout(IO_TIMEOUT, acc.accept(stream)).await else {
                    return;
                };
                let Ok(Ok(mut conn)) = timeout(IO_TIMEOUT, h2::server::handshake(tls)).await else {
                    return;
                };
                while let Ok(Some(Ok((req, mut respond)))) =
                    timeout(IO_TIMEOUT, conn.accept()).await
                {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let path = req.uri().path();
                    if let Some(route) = routes.get(path) {
                        let mut builder = http::Response::builder()
                            .status(route.status)
                            .header(CONTENT_TYPE, JSON_CT)
                            .header(CACHE_CONTROL, "max-age=60");
                        if let Some(ref loc) = route.location {
                            builder = builder.header(LOCATION, loc.as_str());
                        }
                        let resp = builder.body(()).expect("valid CIMD response");
                        let empty = route.body.is_empty();
                        if let Ok(mut send) = respond.send_response(resp, empty)
                            && !empty
                        {
                            let _ = send.send_data(Bytes::from(route.body.clone()), true);
                        }
                    } else {
                        let resp = http::Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(())
                            .expect("valid 404 response");
                        let _ = respond.send_response(resp, true);
                    }
                }
            });
        }
    }
}

fn build_cimd_routes(
    listen_addr: SocketAddr,
    pkjwt_key: &Es256SigningKey,
) -> BTreeMap<String, CimdRoute> {
    let base = format!("https://{listen_addr}");
    let public_id = format!("{base}/public/client.json");
    let pkjwt_id = format!("{base}/pkjwt/client.json");
    let secret_id = format!("{base}/secret/client.json");
    let agent_id = format!("{base}/agent/client.json");

    let mut routes = BTreeMap::new();
    routes.insert(
        "/agent/client.json".to_owned(),
        CimdRoute {
            status: StatusCode::OK,
            location: None,
            body: json!({
                "client_id": agent_id,
                "client_name": "Sample MCP Agent Client",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "openid mcp:read mcp:delete"
            })
            .to_string(),
        },
    );
    routes.insert(
        "/public/client.json".to_owned(),
        CimdRoute {
            status: StatusCode::OK,
            location: None,
            body: json!({
                "client_id": public_id,
                "client_name": "MCP Agent Public",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "openid mcp:read mcp:delete"
            })
            .to_string(),
        },
    );
    routes.insert(
        "/pkjwt/client.json".to_owned(),
        CimdRoute {
            status: StatusCode::OK,
            location: None,
            body: json!({
                "client_id": pkjwt_id,
                "client_name": "MCP Agent PrivateKeyJwt",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "private_key_jwt",
                "scope": "openid mcp:read mcp:delete",
                "jwks": {
                    "keys": [es256_public_jwk(pkjwt_key, Some("cimd-pkjwt-1"))]
                }
            })
            .to_string(),
        },
    );
    routes.insert(
        "/secret/client.json".to_owned(),
        CimdRoute {
            status: StatusCode::OK,
            location: None,
            body: json!({
                "client_id": secret_id,
                "client_name": "Forbidden Secret CIMD Client",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_basic",
                "client_secret": "must-never-be-accepted",
                "scope": "mcp:read"
            })
            .to_string(),
        },
    );
    routes.insert(
        "/mismatch/client.json".to_owned(),
        CimdRoute {
            status: StatusCode::OK,
            location: None,
            body: json!({
                "client_id": public_id,
                "client_name": "Mismatched Client ID Document",
                "redirect_uris": [REDIRECT_URI],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "mcp:read"
            })
            .to_string(),
        },
    );
    routes.insert(
        "/redirect/client.json".to_owned(),
        CimdRoute {
            status: StatusCode::FOUND,
            location: Some(public_id),
            body: String::new(),
        },
    );
    routes
}

// ---------------------------------------------------------------------------
// Embedded TLS 1.3 h2 RFC 9728 Protected MCP Resource Server
// ---------------------------------------------------------------------------

struct McpRsState {
    resource: String,
    metadata_url: String,
    issuer: Issuer,
    keys: PublicKeySet,
    nonce_key: DpopNonceKey,
}

impl McpRsState {
    fn bearer_challenge(&self, error: Option<&str>) -> String {
        match error {
            Some(err) => format!(
                r#"Bearer error="{err}", resource_metadata="{}""#,
                self.metadata_url
            ),
            None => format!(r#"Bearer resource_metadata="{}""#, self.metadata_url),
        }
    }

    fn step_up_challenge(&self) -> String {
        format!(
            r#"Bearer error="insufficient_user_authentication", acr_values="urn:carozo:acr:2", max_age={STEPUP_MAX_AGE_SECS}, resource_metadata="{}""#,
            self.metadata_url
        )
    }

    fn verify_request_token(
        &self,
        auth_header: Option<&str>,
        dpop_header: Option<&str>,
        path: &str,
    ) -> Result<VerifiedAccessToken, (StatusCode, String, &'static str)> {
        let Some(auth) = auth_header else {
            return Err((
                StatusCode::UNAUTHORIZED,
                self.bearer_challenge(None),
                "missing_authorization",
            ));
        };
        let Some((scheme, token)) = auth.split_once(' ') else {
            return Err((
                StatusCode::UNAUTHORIZED,
                self.bearer_challenge(Some("invalid_token")),
                "malformed_authorization",
            ));
        };
        let token = token.trim();
        if (scheme != "Bearer" && scheme != "DPoP") || token.is_empty() {
            return Err((
                StatusCode::UNAUTHORIZED,
                self.bearer_challenge(Some("invalid_token")),
                "unsupported_scheme",
            ));
        }

        let now = now_timestamp();
        let verified =
            VerifiedAccessToken::verify(token, &self.issuer, &self.keys, now).map_err(|_| {
                (
                    StatusCode::UNAUTHORIZED,
                    self.bearer_challenge(Some("invalid_token")),
                    "invalid_access_token",
                )
            })?;

        if !verified.audience().entries().any(|a| a == self.resource) {
            return Err((
                StatusCode::UNAUTHORIZED,
                self.bearer_challenge(Some("invalid_token")),
                "audience_mismatch",
            ));
        }

        if let Some(expected_jkt) = verified.cnf_jkt() {
            let Some(proof) = dpop_header else {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    self.bearer_challenge(Some("invalid_token")),
                    "missing_dpop_proof",
                ));
            };
            if scheme != "DPoP" {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    self.bearer_challenge(Some("invalid_token")),
                    "dpop_scheme_required",
                ));
            }
            let htu = format!("{}{}", self.resource, path);
            let ctx = DpopVerificationContext {
                issuer: &self.issuer,
                nonce_key: &self.nonce_key,
                require_nonce: false,
                nonce_lifetime: Lifetime::from_millis(120_000),
                now,
            };
            VerifiedDpopProof::verify_for_resource(
                proof,
                DpopHttpMethod::Post,
                &htu,
                token,
                expected_jkt,
                &ctx,
            )
            .map_err(|_| {
                (
                    StatusCode::UNAUTHORIZED,
                    self.bearer_challenge(Some("invalid_token")),
                    "invalid_dpop_proof",
                )
            })?;
        } else if scheme == "DPoP" {
            return Err((
                StatusCode::UNAUTHORIZED,
                self.bearer_challenge(Some("invalid_token")),
                "unexpected_dpop_scheme",
            ));
        }

        Ok(verified)
    }

    fn has_mcp_tool_action(&self, token: &VerifiedAccessToken, action: &str) -> bool {
        let Some(details) = token.authorization_details() else {
            return false;
        };
        details.items().iter().any(|item| {
            item.detail_type().as_str() == "mcp_tool"
                && item.actions().iter().any(|a| a == action)
                && (item.locations().is_empty()
                    || item
                        .locations()
                        .iter()
                        .any(|loc| loc.as_str() == self.resource))
        })
    }
}

async fn spawn_mcp_rs_server(
    listen_addr: SocketAddr,
    cert_path: &Path,
    key_path: &Path,
    issuer: Issuer,
    keys: PublicKeySet,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let acceptor = load_tls_acceptor(cert_path, key_path)?;
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("bind MCP RS {listen_addr}: {e}"))?;
    let resource = format!("https://{listen_addr}");
    let metadata_url = format!("{resource}/.well-known/oauth-protected-resource");
    let nonce_key = DpopNonceKey::parse_base64url(&URL_SAFE_NO_PAD.encode([0x42_u8; 32]))
        .map_err(|e| format!("build RS DPoP nonce key: {e}"))?;
    let state = Arc::new(McpRsState {
        resource,
        metadata_url,
        issuer,
        keys,
        nonce_key,
    });

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(stream).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let method = req.method().clone();
                    let path = req.uri().path().to_owned();
                    let auth = req
                        .headers()
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let dpop = req
                        .headers()
                        .get("dpop")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    let (status, www_auth, body) = match (method, path.as_str()) {
                        (Method::GET, "/.well-known/oauth-protected-resource") => (
                            StatusCode::OK,
                            None,
                            json!({
                                "resource": st.resource,
                                "authorization_servers": [st.issuer.as_str()],
                                "scopes_supported": ["mcp:read", "mcp:delete"],
                                "bearer_methods_supported": ["header"],
                                "authorization_details_types_supported": ["mcp_tool"],
                            })
                            .to_string(),
                        ),
                        (Method::POST, "/mcp/tools/read") => {
                            match st.verify_request_token(auth.as_deref(), dpop.as_deref(), &path) {
                                Err((code, challenge, err)) => {
                                    (code, Some(challenge), json!({"error": err}).to_string())
                                }
                                Ok(verified) => {
                                    if !st.has_mcp_tool_action(&verified, "read") {
                                        (
                                            StatusCode::UNAUTHORIZED,
                                            Some(st.bearer_challenge(Some("invalid_token"))),
                                            json!({"error": "missing_mcp_tool_read"}).to_string(),
                                        )
                                    } else {
                                        (
                                            StatusCode::OK,
                                            None,
                                            json!({
                                                "tool": "read",
                                                "status": "ok",
                                                "subject": verified.subject(),
                                                "client_id": verified.client_id().as_str(),
                                                "acr": verified.acr().map(Acr::as_str),
                                                "has_act": verified.act().is_some(),
                                            })
                                            .to_string(),
                                        )
                                    }
                                }
                            }
                        }
                        (Method::POST, "/mcp/tools/delete") => {
                            match st.verify_request_token(auth.as_deref(), dpop.as_deref(), &path) {
                                Err((code, challenge, err)) => {
                                    (code, Some(challenge), json!({"error": err}).to_string())
                                }
                                Ok(verified) => {
                                    if !st.has_mcp_tool_action(&verified, "delete") {
                                        (
                                            StatusCode::FORBIDDEN,
                                            Some(st.bearer_challenge(Some("insufficient_scope"))),
                                            json!({"error": "insufficient_scope"}).to_string(),
                                        )
                                    } else {
                                        let now = now_epoch_secs();
                                        let fresh_mfa = verified.acr() == Some(Acr::Level2)
                                            && verified.auth_time().is_some_and(|at| {
                                                let auth_secs = at.as_millis() / 1_000;
                                                auth_secs <= now + 5
                                                    && (now - auth_secs) <= STEPUP_MAX_AGE_SECS
                                            });
                                        if !fresh_mfa {
                                            (
                                                StatusCode::UNAUTHORIZED,
                                                Some(st.step_up_challenge()),
                                                json!({"error": "insufficient_user_authentication"})
                                                    .to_string(),
                                            )
                                        } else {
                                            (
                                                StatusCode::OK,
                                                None,
                                                json!({
                                                    "tool": "delete",
                                                    "status": "ok",
                                                    "subject": verified.subject(),
                                                    "acr": "urn:carozo:acr:2",
                                                })
                                                .to_string(),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                        _ => (
                            StatusCode::NOT_FOUND,
                            None,
                            json!({"error": "not_found"}).to_string(),
                        ),
                    };

                    let mut builder = http::Response::builder()
                        .status(status)
                        .header(CONTENT_TYPE, JSON_CT)
                        .header(CACHE_CONTROL, "no-store");
                    if let Some(ref challenge) = www_auth {
                        builder = builder.header(WWW_AUTHENTICATE, challenge.as_str());
                    }
                    let resp = builder.body(()).expect("valid MCP RS response");
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(Bytes::from(body), true);
                    }
                }
            });
        }
    });

    Ok(handle)
}

// ---------------------------------------------------------------------------
// Interactive OAuth 2.1 flow helpers
// ---------------------------------------------------------------------------

struct InteractiveOutcome {
    code: String,
    signin_html: String,
    signin_csp: Option<String>,
    consent_html: String,
    consent_csp: Option<String>,
}

struct InteractiveAuth<'a> {
    base_url: &'a str,
    expected_issuer: &'a str,
    auth_path: &'a str,
    username: &'a str,
    password: &'a str,
    totp: Option<&'a str>,
    expected_state: &'a str,
}

async fn complete_interactive_authorize(
    client: &H2Client,
    jar: &mut CookieJar,
    req: &InteractiveAuth<'_>,
) -> Result<InteractiveOutcome, String> {
    let base_url = req.base_url;
    let expected_issuer = req.expected_issuer;
    let auth_path = req.auth_path;
    let username = req.username;
    let password = req.password;
    let totp = req.totp;
    let expected_state = req.expected_state;
    let mut headers = Vec::new();
    let cookie_hdr = jar.header_value();
    if !cookie_hdr.is_empty() {
        headers.push((COOKIE, cookie_hdr));
    }
    let resp = client.get(base_url, auth_path, &headers).await?;
    jar.ingest(&resp);
    if resp.status != StatusCode::OK {
        return Err(format!(
            "GET {auth_path} expected 200, got {} ({})",
            resp.status,
            resp.body_utf8()
        ));
    }
    let signin_csp = resp.header(&CONTENT_SECURITY_POLICY).map(str::to_owned);
    let signin_html = resp.body_utf8();
    let mut handle = scan::hidden_field(&resp.body, "handle")
        .ok_or_else(|| format!("missing handle in GET {auth_path}"))?
        .to_owned();

    let (consent_html, consent_csp) = if signin_html.contains(r#"name="password""#) {
        let mut fields = vec![
            ("handle", handle.as_str()),
            ("username", username),
            ("password", password),
        ];
        if let Some(code) = totp {
            fields.push(("totp", code));
        }
        let form = scan::form(&fields);
        let resp = client
            .post_form(
                base_url,
                "/oauth2/authorize",
                &form,
                &[(COOKIE, jar.header_value())],
            )
            .await?;
        jar.ingest(&resp);
        if resp.status != StatusCode::OK {
            return Err(format!(
                "sign-in POST expected 200, got {} ({})",
                resp.status,
                resp.body_utf8()
            ));
        }
        handle = scan::hidden_field(&resp.body, "handle")
            .ok_or("missing consent handle after sign-in")?
            .to_owned();
        (
            resp.body_utf8(),
            resp.header(&CONTENT_SECURITY_POLICY).map(str::to_owned),
        )
    } else {
        (signin_html.clone(), signin_csp.clone())
    };

    let approve_form = scan::form(&[("handle", handle.as_str()), ("decision", "approve")]);
    let resp = client
        .post_form(
            base_url,
            "/oauth2/authorize",
            &approve_form,
            &[(COOKIE, jar.header_value())],
        )
        .await?;
    jar.ingest(&resp);
    if resp.status != StatusCode::SEE_OTHER {
        return Err(format!(
            "consent approval expected 303, got {} ({})",
            resp.status,
            resp.body_utf8()
        ));
    }
    let loc = resp
        .header(&LOCATION)
        .ok_or("consent approval missing Location header")?;
    let got_state = scan::parameter(loc, "state");
    if got_state.as_deref() != Some(expected_state) {
        return Err(format!(
            "callback state mismatch: expected {expected_state}, got {got_state:?}"
        ));
    }
    let got_iss = scan::parameter(loc, "iss");
    if got_iss.as_deref() != Some(expected_issuer) {
        return Err(format!(
            "RFC 9207 iss mismatch: expected {expected_issuer}, got {got_iss:?}"
        ));
    }
    let code = scan::parameter(loc, "code")
        .ok_or_else(|| format!("callback Location missing code: {loc}"))?;

    Ok(InteractiveOutcome {
        code,
        signin_html,
        signin_csp,
        consent_html,
        consent_csp,
    })
}

async fn exchange_token_with_dpop(
    client: &H2Client,
    base_url: &str,
    token_url: &str,
    form_fn: impl Fn(usize) -> String,
    dpop_key: &Es256SigningKey,
    jti_prefix: &str,
) -> Result<H2Response, String> {
    let proof1 = sign_dpop_proof(
        dpop_key,
        "POST",
        token_url,
        &format!("{jti_prefix}-1"),
        None,
        None,
    );
    let resp = client
        .post_form(
            base_url,
            "/oauth2/token",
            &form_fn(1),
            &[(HeaderName::from_static("dpop"), proof1)],
        )
        .await?;
    if resp.status == StatusCode::BAD_REQUEST
        && resp
            .json()
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .as_deref()
            == Some("use_dpop_nonce")
    {
        let nonce = resp
            .header_str("dpop-nonce")
            .ok_or("use_dpop_nonce response missing DPoP-Nonce header")?;
        let proof2 = sign_dpop_proof(
            dpop_key,
            "POST",
            token_url,
            &format!("{jti_prefix}-2"),
            Some(nonce),
            None,
        );
        return client
            .post_form(
                base_url,
                "/oauth2/token",
                &form_fn(2),
                &[(HeaderName::from_static("dpop"), proof2)],
            )
            .await;
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

/// Serves local Client ID Metadata Documents at `listen` on the caller's
/// Tokio runtime. Dropping this future closes the listener and cancels
/// pending connections. The caller handles shutdown signals.
///
/// # Security Invariant
///
/// Serves only TLS 1.3 with ALPN `h2` using the caller-provided certificate
/// and private key and exposes only static test CIMD JSON documents.
///
/// # Errors
///
/// Returns an error if the fixture key or TLS configuration is invalid,
/// binding `listen` fails, or the listener cannot accept a connection.
pub async fn serve_cimd(listen: SocketAddr, cert: &Path, key: &Path) -> Result<(), String> {
    let pkjwt_key =
        Es256SigningKey::from_scalar([0x31_u8; 32]).map_err(|e| format!("init ES256 key: {e}"))?;
    let server = CimdServer::bind(listen, cert, key, &pkjwt_key).await?;
    println!("check-mcp-agents serve-cimd listening on https://{listen}/agent/client.json");
    server.serve().await
}

/// Verifies that a server with CIMD disabled omits
/// `client_id_metadata_document_supported` and rejects URL `client_id`
/// authorization requests with HTTP `400`.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Trusts only `ca_cert` and follows zero redirects automatically.
///
/// # Errors
///
/// Returns an error string when any disabled-CIMD assertion fails.
pub fn verify_disabled(public_url: &str, ca_cert: &Path) -> Result<usize, String> {
    let url = public_url.to_owned();
    let cert = ca_cert.to_path_buf();
    super::run_async(async move { run_verify_disabled(&url, &cert).await })
}

/// Verifies that a server with `allow_loopback_for_tests = false` blocks
/// loopback CIMD fetches before opening any outbound connection.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Binds an isolated loopback TLS 1.3 listener and asserts zero received
/// connections on that listener after the server rejects the request.
///
/// # Errors
///
/// Returns an error string when binding fails or when any SSRF guard assertion
/// fails.
pub fn verify_ssrf(
    public_url: &str,
    ca_cert: &Path,
    cimd_listen: SocketAddr,
    cert: &Path,
    key: &Path,
) -> Result<usize, String> {
    let url = public_url.to_owned();
    let ca = ca_cert.to_path_buf();
    let cert_path = cert.to_path_buf();
    let key_path = key.to_path_buf();
    super::run_async(
        async move { run_verify_ssrf(&url, &ca, cimd_listen, &cert_path, &key_path).await },
    )
}

/// Runs all end-to-end CIMD, RFC 9728, two-leg ID-JAG, RFC 9470 step-up, and
/// RFC 9396 Rich Authorization Request (RAR) verification suites.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Trusts only `cfg.ca_cert`, runs isolated in-process TLS 1.3 CIMD and
/// protected MCP resource servers, and verifies issued tokens and DPoP proofs
/// with `carozo` verifiers.
///
/// # Errors
///
/// Returns an error string when any setup step or protocol assertion fails.
pub fn verify(cfg: &McpVerifyConfig) -> Result<usize, String> {
    let owned = cfg.clone();
    super::run_async(run_verify(owned))
}

async fn run_verify_disabled(public_url: &str, ca_cert: &Path) -> Result<usize, String> {
    let client = H2Client::new(ca_cert)?;
    let mut report = Report::new();

    let disc = client
        .get(public_url, "/.well-known/oauth-authorization-server", &[])
        .await?;
    report.assert_ok(
        "disabled CIMD discovery returns 200",
        disc.status == StatusCode::OK,
        &format!("got {}", disc.status),
    )?;
    let meta = disc.json()?;
    report.assert_ok(
        "disabled CIMD omits client_id_metadata_document_supported",
        meta.get("client_id_metadata_document_supported").is_none(),
        &format!("meta={meta}"),
    )?;

    let query = scan::form(&[
        ("response_type", "code"),
        ("client_id", "https://agent.example.test/client.json"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "mcp:read"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = client
        .get(public_url, &format!("/oauth2/authorize?{query}"), &[])
        .await?;
    report.assert_ok(
        "disabled CIMD refuses URL client_id with HTTP 400",
        resp.status == StatusCode::BAD_REQUEST,
        &format!("got {} ({})", resp.status, resp.body_utf8()),
    )?;

    Ok(report.assertions)
}

async fn run_verify_ssrf(
    public_url: &str,
    ca_cert: &Path,
    cimd_listen: SocketAddr,
    cert_path: &Path,
    key_path: &Path,
) -> Result<usize, String> {
    let client = H2Client::new(ca_cert)?;
    let mut report = Report::new();
    let pkjwt_key =
        Es256SigningKey::from_scalar([0x31_u8; 32]).map_err(|e| format!("init ES256 key: {e}"))?;
    let server = CimdServer::bind(cimd_listen, cert_path, key_path, &pkjwt_key).await?;
    let hits = Arc::clone(&server.hits);
    let cimd_handle = tokio::spawn(server.serve());

    let loopback_client_id = format!("https://{cimd_listen}/public/client.json");
    let query = scan::form(&[
        ("response_type", "code"),
        ("client_id", &loopback_client_id),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "mcp:read"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resp = client
        .get(public_url, &format!("/oauth2/authorize?{query}"), &[])
        .await?;
    let hit_count = hits.load(Ordering::SeqCst);
    cimd_handle.abort();

    report.assert_ok(
        "private-IP SSRF guard refuses loopback CIMD URL with HTTP 400",
        resp.status == StatusCode::BAD_REQUEST,
        &format!("got {} ({})", resp.status, resp.body_utf8()),
    )?;
    report.assert_ok(
        "private-IP SSRF guard blocks loopback before opening any connection",
        hit_count == 0,
        &format!("expected 0 CIMD hits, saw {hit_count}"),
    )?;

    Ok(report.assertions)
}

#[allow(clippy::too_many_lines)]
async fn run_verify(cfg: McpVerifyConfig) -> Result<usize, String> {
    let client = H2Client::new(&cfg.ca_cert)?;
    let mut report = Report::new();

    let pkjwt_key =
        Es256SigningKey::from_scalar([0x31_u8; 32]).map_err(|e| format!("init pkjwt key: {e}"))?;
    let dpop_key_1 =
        Es256SigningKey::from_scalar([0x55_u8; 32]).map_err(|e| format!("init dpop key 1: {e}"))?;
    let dpop_key_2 =
        Es256SigningKey::from_scalar([0x66_u8; 32]).map_err(|e| format!("init dpop key 2: {e}"))?;

    // Fetch live /oauth2/jwks from the Resource AS so the embedded MCP RS verifies real signatures.
    let jwks_resp = client.get(&cfg.public_url, "/oauth2/jwks", &[]).await?;
    report.assert_ok(
        "Resource AS publishes /oauth2/jwks",
        jwks_resp.status == StatusCode::OK,
        &format!("got {}", jwks_resp.status),
    )?;
    let as_keys = parse_server_jwks(&jwks_resp.json()?)?;
    let as_issuer =
        Issuer::parse(&cfg.public_url).map_err(|e| format!("invalid public_url issuer: {e}"))?;

    // Spawn embedded CIMD metadata host and RFC 9728 Protected MCP Resource Server.
    let cimd = CimdServer::bind(cfg.cimd_listen, &cfg.cert_path, &cfg.key_path, &pkjwt_key).await?;
    let cimd_handle = tokio::spawn(cimd.serve());
    let mcp_rs_handle = spawn_mcp_rs_server(
        cfg.mcp_rs_listen,
        &cfg.cert_path,
        &cfg.key_path,
        as_issuer.clone(),
        as_keys.clone(),
    )
    .await?;

    let mcp_resource = format!("https://{}", cfg.mcp_rs_listen);
    let cimd_base = format!("https://{}", cfg.cimd_listen);
    let public_client_id = format!("{cimd_base}/public/client.json");
    let pkjwt_client_id = format!("{cimd_base}/pkjwt/client.json");
    let secret_client_id = format!("{cimd_base}/secret/client.json");
    let mismatch_client_id = format!("{cimd_base}/mismatch/client.json");
    let redirect_client_id = format!("{cimd_base}/redirect/client.json");
    let token_url = format!("{}/oauth2/token", cfg.public_url);

    // -----------------------------------------------------------------------
    // 1. Discovery (RFC 9728 Protected Resource + RFC 8414 Authorization Server)
    // -----------------------------------------------------------------------
    let pr_resp = client
        .get(&mcp_resource, "/.well-known/oauth-protected-resource", &[])
        .await?;
    report.assert_ok(
        "RFC 9728 /.well-known/oauth-protected-resource returns 200",
        pr_resp.status == StatusCode::OK,
        &format!("got {}", pr_resp.status),
    )?;
    let pr_meta = pr_resp.json()?;
    report.assert_ok(
        "RFC 9728 metadata advertises resource, authorization_servers, and mcp_tool RAR type",
        pr_meta["resource"] == mcp_resource
            && pr_meta["authorization_servers"][0] == cfg.public_url
            && pr_meta["authorization_details_types_supported"] == json!(["mcp_tool"]),
        &format!("pr_meta={pr_meta}"),
    )?;

    let as_disc = client
        .get(
            &cfg.public_url,
            "/.well-known/oauth-authorization-server",
            &[],
        )
        .await?;
    report.assert_ok(
        "AS /.well-known/oauth-authorization-server returns 200",
        as_disc.status == StatusCode::OK,
        &format!("got {}", as_disc.status),
    )?;
    let as_meta = as_disc.json()?;
    report.assert_ok(
        "AS discovery advertises client_id_metadata_document_supported=true and mcp_tool",
        as_meta["client_id_metadata_document_supported"] == Value::Bool(true)
            && as_meta["authorization_details_types_supported"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v == "mcp_tool")),
        &format!("as_meta={as_meta}"),
    )?;

    // Unauthenticated call to MCP RS triggers RFC 9728 401 challenge.
    let unauth_rs = client
        .send(
            &mcp_resource,
            Method::POST,
            "/mcp/tools/read",
            &[],
            Vec::new(),
        )
        .await?;
    report.assert_ok(
        "unauthenticated MCP /mcp/tools/read returns 401 with RFC 9728 resource_metadata",
        unauth_rs.status == StatusCode::UNAUTHORIZED
            && unauth_rs
                .header(&WWW_AUTHENTICATE)
                .is_some_and(|h| h.contains("resource_metadata=")),
        &format!(
            "status={} hdr={:?}",
            unauth_rs.status,
            unauth_rs.header(&WWW_AUTHENTICATE)
        ),
    )?;

    // -----------------------------------------------------------------------
    // 2. Interactive MCP 2026-07-28 with CIMD (`none` and `private_key_jwt`)
    // -----------------------------------------------------------------------
    let rar_xss = json!([{
        "type": "mcp_tool",
        "locations": [mcp_resource],
        "actions": ["read", "delete"],
        "identifier": "<script>alert(1)</script>"
    }])
    .to_string();
    let dpop_jkt_1 = es256_jwk_thumbprint(&dpop_key_1);
    let par_form_1 = scan::form(&[
        ("response_type", "code"),
        ("client_id", &public_client_id),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "mcp:read mcp:delete"),
        ("resource", &mcp_resource),
        ("authorization_details", &rar_xss),
        ("state", "mcp-cimd-none"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("dpop_jkt", &dpop_jkt_1),
    ]);
    let par_1 = client
        .post_form(&cfg.public_url, "/oauth2/par", &par_form_1, &[])
        .await?;
    report.assert_ok(
        "CIMD public (none) PAR with RAR + resource + dpop_jkt returns 201",
        par_1.status == StatusCode::CREATED,
        &format!("got {} ({})", par_1.status, par_1.body_utf8()),
    )?;
    let par_1_uri = par_1.json()?["request_uri"]
        .as_str()
        .ok_or("PAR 1 missing request_uri")?
        .to_owned();

    let mut jar_1 = CookieJar::default();
    let auth_path_1 = format!(
        "/oauth2/authorize?{}",
        scan::form(&[
            ("client_id", &public_client_id),
            ("request_uri", &par_1_uri)
        ])
    );
    let flow_1 = complete_interactive_authorize(
        &client,
        &mut jar_1,
        &InteractiveAuth {
            base_url: &cfg.public_url,
            expected_issuer: &cfg.public_url,
            auth_path: &auth_path_1,
            username: DEMO_USER,
            password: DEMO_PASS,
            totp: None,
            expected_state: "mcp-cimd-none",
        },
    )
    .await?;

    report.assert_ok(
        "sign-in and consent pages enforce zero-JS default-src 'none'; style-src 'self' CSP",
        flow_1.signin_csp.as_deref().is_some_and(|c| {
            c.contains("default-src 'none'; style-src 'self'") && !c.contains("script-src")
        }) && flow_1.consent_csp.as_deref().is_some_and(|c| {
            c.contains("default-src 'none'; style-src 'self'") && !c.contains("script-src")
        }),
        &format!(
            "signin_csp={:?} consent_csp={:?}",
            flow_1.signin_csp, flow_1.consent_csp
        ),
    )?;
    report.assert_ok(
        "sign-in and consent pages HTML-escape authorization_details XSS payload",
        flow_1
            .signin_html
            .contains("&lt;script&gt;alert(1)&lt;/script&gt;")
            && !flow_1.signin_html.contains("<script>alert(1)</script>")
            && flow_1
                .consent_html
                .contains("&lt;script&gt;alert(1)&lt;/script&gt;")
            && !flow_1.consent_html.contains("<script>alert(1)</script>"),
        "unescaped script payload detected or escaped payload absent",
    )?;

    let tok_1_resp = exchange_token_with_dpop(
        &client,
        &cfg.public_url,
        &token_url,
        |_| {
            scan::form(&[
                ("grant_type", "authorization_code"),
                ("code", &flow_1.code),
                ("client_id", &public_client_id),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ])
        },
        &dpop_key_1,
        "cimd-none-tok",
    )
    .await?;
    report.assert_ok(
        "CIMD public (none) DPoP token exchange succeeds",
        tok_1_resp.status == StatusCode::OK,
        &format!("got {} ({})", tok_1_resp.status, tok_1_resp.body_utf8()),
    )?;
    let tok_1_json = tok_1_resp.json()?;
    let level1_at = tok_1_json["access_token"]
        .as_str()
        .ok_or("tok 1 missing access_token")?
        .to_owned();
    let verified_1 = VerifiedAccessToken::verify(&level1_at, &as_issuer, &as_keys, now_timestamp())
        .map_err(|e| format!("verify CIMD none access token: {e}"))?;
    report.assert_ok(
        "CIMD public (none) at+jwt carries DPoP cnf.jkt, RAR, aud=MCP RS, and acr:1",
        tok_1_json["token_type"] == "DPoP"
            && verified_1.client_id().as_str() == public_client_id
            && verified_1.cnf_jkt().is_some()
            && verified_1.acr() == Some(Acr::Level1)
            && verified_1.authorization_details().is_some(),
        &format!("tok_1_json={tok_1_json}"),
    )?;

    let read_htu = format!("{mcp_resource}/mcp/tools/read");
    let read_dpop_1 = sign_dpop_proof(
        &dpop_key_1,
        "POST",
        &read_htu,
        "rs-read-1",
        None,
        Some(&level1_at),
    );
    let rs_read_1 = client
        .send(
            &mcp_resource,
            Method::POST,
            "/mcp/tools/read",
            &[
                (AUTHORIZATION, format!("DPoP {level1_at}")),
                (HeaderName::from_static("dpop"), read_dpop_1),
            ],
            Vec::new(),
        )
        .await?;
    report.assert_ok(
        "MCP RS /mcp/tools/read succeeds with verified CIMD none DPoP + RAR access token",
        rs_read_1.status == StatusCode::OK,
        &format!("got {} ({})", rs_read_1.status, rs_read_1.body_utf8()),
    )?;

    // Flow B: CIMD `private_key_jwt` inline `jwks` + PAR + omitted `scope` (RAR-only!) + DPoP.
    let rar_only = json!([{
        "type": "mcp_tool",
        "locations": [mcp_resource],
        "actions": ["read"]
    }])
    .to_string();
    let dpop_jkt_2 = es256_jwk_thumbprint(&dpop_key_2);
    let par_assert = sign_client_assertion(
        &pkjwt_key,
        "cimd-pkjwt-1",
        &pkjwt_client_id,
        &cfg.public_url,
        "cimd-par-assert-1",
    );
    let par_form_2 = scan::form(&[
        ("response_type", "code"),
        ("client_id", &pkjwt_client_id),
        ("redirect_uri", REDIRECT_URI),
        ("resource", &mcp_resource),
        ("authorization_details", &rar_only),
        ("state", "mcp-cimd-pkjwt"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("dpop_jkt", &dpop_jkt_2),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ("client_assertion", &par_assert),
    ]);
    let par_2 = client
        .post_form(&cfg.public_url, "/oauth2/par", &par_form_2, &[])
        .await?;
    report.assert_ok(
        "CIMD private_key_jwt PAR with omitted scope + RAR returns 201",
        par_2.status == StatusCode::CREATED,
        &format!("got {} ({})", par_2.status, par_2.body_utf8()),
    )?;
    let par_2_uri = par_2.json()?["request_uri"]
        .as_str()
        .ok_or("PAR 2 missing request_uri")?
        .to_owned();

    let mut jar_2 = CookieJar::default();
    let auth_path_2 = format!(
        "/oauth2/authorize?{}",
        scan::form(&[("client_id", &pkjwt_client_id), ("request_uri", &par_2_uri)])
    );
    let flow_2 = complete_interactive_authorize(
        &client,
        &mut jar_2,
        &InteractiveAuth {
            base_url: &cfg.public_url,
            expected_issuer: &cfg.public_url,
            auth_path: &auth_path_2,
            username: DEMO_USER,
            password: DEMO_PASS,
            totp: None,
            expected_state: "mcp-cimd-pkjwt",
        },
    )
    .await?;

    let tok_2_resp = exchange_token_with_dpop(
        &client,
        &cfg.public_url,
        &token_url,
        |attempt| {
            let assertion = sign_client_assertion(
                &pkjwt_key,
                "cimd-pkjwt-1",
                &pkjwt_client_id,
                &cfg.public_url,
                &format!("cimd-tok-assert-{attempt}"),
            );
            scan::form(&[
                ("grant_type", "authorization_code"),
                ("code", &flow_2.code),
                ("client_id", &pkjwt_client_id),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
                ("client_assertion", &assertion),
            ])
        },
        &dpop_key_2,
        "cimd-pkjwt-tok",
    )
    .await?;
    report.assert_ok(
        "CIMD private_key_jwt RAR-only (omitted scope) DPoP token exchange succeeds",
        tok_2_resp.status == StatusCode::OK,
        &format!("got {} ({})", tok_2_resp.status, tok_2_resp.body_utf8()),
    )?;
    let tok_2_json = tok_2_resp.json()?;
    let pkjwt_at = tok_2_json["access_token"]
        .as_str()
        .ok_or("tok 2 missing access_token")?
        .to_owned();
    report.assert_ok(
        "RAR-only token response omits empty scope and emits authorization_details",
        tok_2_json.get("scope").is_none()
            && tok_2_json["authorization_details"][0]["type"] == "mcp_tool",
        &format!("tok_2_json={tok_2_json}"),
    )?;

    let read_dpop_2 = sign_dpop_proof(
        &dpop_key_2,
        "POST",
        &read_htu,
        "rs-read-2",
        None,
        Some(&pkjwt_at),
    );
    let rs_read_2 = client
        .send(
            &mcp_resource,
            Method::POST,
            "/mcp/tools/read",
            &[
                (AUTHORIZATION, format!("DPoP {pkjwt_at}")),
                (HeaderName::from_static("dpop"), read_dpop_2),
            ],
            Vec::new(),
        )
        .await?;
    report.assert_ok(
        "MCP RS /mcp/tools/read succeeds with CIMD private_key_jwt RAR-only token",
        rs_read_2.status == StatusCode::OK,
        &format!("got {} ({})", rs_read_2.status, rs_read_2.body_utf8()),
    )?;

    // -----------------------------------------------------------------------
    // 3. CIMD negative security checks
    // -----------------------------------------------------------------------
    for (label, bad_id) in [
        ("client_secret CIMD document", secret_client_id.as_str()),
        (
            "mismatched client_id CIMD document",
            mismatch_client_id.as_str(),
        ),
        ("3xx redirect CIMD document", redirect_client_id.as_str()),
        (
            "disallowed origin CIMD URL",
            "https://disallowed.example.test/client.json",
        ),
    ] {
        let q = scan::form(&[
            ("response_type", "code"),
            ("client_id", bad_id),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "mcp:read"),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
        ]);
        let resp = client
            .get(&cfg.public_url, &format!("/oauth2/authorize?{q}"), &[])
            .await?;
        report.assert_ok(
            &format!("CIMD refuses {label} with HTTP 400"),
            resp.status == StatusCode::BAD_REQUEST,
            &format!("got {} ({})", resp.status, resp.body_utf8()),
        )?;
    }

    // -----------------------------------------------------------------------
    // 4. Two-leg ID-JAG (IdP role on --idp-url + Resource AS role on --public-url)
    // -----------------------------------------------------------------------
    let mut idp_jar = CookieJar::default();
    let idp_auth_path = format!(
        "/oauth2/authorize?{}",
        scan::form(&[
            ("response_type", "code"),
            ("client_id", "id-jag-idp-agent"),
            ("redirect_uri", WEB_REDIRECT_URI),
            ("scope", "mcp:read"),
            ("resource", &mcp_resource),
            ("authorization_details", &rar_only),
            ("state", "id-jag-sub"),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
    );
    let idp_flow = complete_interactive_authorize(
        &client,
        &mut idp_jar,
        &InteractiveAuth {
            base_url: &cfg.idp_url,
            expected_issuer: &cfg.idp_url,
            auth_path: &idp_auth_path,
            username: DEMO_USER,
            password: DEMO_PASS,
            totp: None,
            expected_state: "id-jag-sub",
        },
    )
    .await?;

    let idp_auth_hdr = basic_auth("id-jag-idp-agent", CONF_SECRET);
    let idp_tok_resp = client
        .post_form(
            &cfg.idp_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", "authorization_code"),
                ("code", &idp_flow.code),
                ("redirect_uri", WEB_REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ]),
            std::slice::from_ref(&idp_auth_hdr),
        )
        .await?;
    report.assert_ok(
        "IdP code exchange mints subject access token for ID-JAG",
        idp_tok_resp.status == StatusCode::OK,
        &format!("got {} ({})", idp_tok_resp.status, idp_tok_resp.body_utf8()),
    )?;
    let subject_token = idp_tok_resp.json()?["access_token"]
        .as_str()
        .ok_or("IdP subject token missing")?
        .to_owned();

    // Mint local actor_token so ID-JAG and Resource AS at+jwt preserve `act`.
    let actor_tok_resp = client
        .post_form(
            &cfg.idp_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", "client_credentials"),
                ("scope", "mcp:read"),
                ("resource", &mcp_resource),
            ]),
            std::slice::from_ref(&idp_auth_hdr),
        )
        .await?;
    report.assert_ok(
        "IdP client_credentials mints actor token for ID-JAG delegation lineage",
        actor_tok_resp.status == StatusCode::OK,
        &format!("got {}", actor_tok_resp.status),
    )?;
    let actor_token = actor_tok_resp.json()?["access_token"]
        .as_str()
        .ok_or("IdP actor token missing")?
        .to_owned();

    // Leg 1: token-exchange -> oauth-id-jag+jwt.
    let leg1_resp = client
        .post_form(
            &cfg.idp_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("requested_token_type", TOKEN_TYPE_ID_JAG),
                ("audience", &cfg.public_url),
                ("resource", &mcp_resource),
                ("scope", "mcp:read"),
                ("authorization_details", &rar_only),
                ("subject_token", &subject_token),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
                ("actor_token", &actor_token),
                ("actor_token_type", TOKEN_TYPE_ACCESS_TOKEN),
            ]),
            std::slice::from_ref(&idp_auth_hdr),
        )
        .await?;
    report.assert_ok(
        "ID-JAG Leg 1 (IdP token-exchange) succeeds",
        leg1_resp.status == StatusCode::OK,
        &format!("got {} ({})", leg1_resp.status, leg1_resp.body_utf8()),
    )?;
    let leg1_json = leg1_resp.json()?;
    let id_jag = leg1_json["access_token"]
        .as_str()
        .ok_or("Leg 1 missing access_token")?
        .to_owned();
    let id_jag_hdr = decode_jwt_part(&id_jag, 0)?;
    let id_jag_claims = decode_jwt_part(&id_jag, 1)?;
    report.assert_ok(
        "ID-JAG Leg 1 returns token_type=N_A and signed oauth-id-jag+jwt with act",
        leg1_json["token_type"] == "N_A"
            && leg1_json["issued_token_type"] == TOKEN_TYPE_ID_JAG
            && id_jag_hdr["typ"] == ID_JAG_TYPE_HEADER
            && id_jag_claims["iss"] == cfg.idp_url
            && id_jag_claims["sub"] == DEMO_USER
            && id_jag_claims["aud"] == cfg.public_url
            && id_jag_claims["resource"] == mcp_resource
            && id_jag_claims["client_id"] == "id-jag-rs-agent"
            && id_jag_claims["scope"] == "mcp:read"
            && id_jag_claims["jti"].is_string()
            && id_jag_claims["iat"].is_i64()
            && id_jag_claims["exp"].is_i64()
            && id_jag_claims["act"]["sub"].is_string(),
        &format!("hdr={id_jag_hdr} claims={id_jag_claims}"),
    )?;

    let rs_auth_hdr = basic_auth("id-jag-rs-agent", CONF_SECRET);
    let other_rs_auth_hdr = basic_auth("other-rs-agent", CONF_SECRET);

    // ID-JAG misuse A: submitting ID-JAG to token-exchange is refused.
    let misuse_te = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", &id_jag),
                ("subject_token_type", TOKEN_TYPE_ID_JAG),
                ("resource", &mcp_resource),
            ]),
            std::slice::from_ref(&rs_auth_hdr),
        )
        .await?;
    report.assert_ok(
        "ID-JAG submitted to token-exchange is refused with HTTP 400",
        misuse_te.status == StatusCode::BAD_REQUEST,
        &format!("got {}", misuse_te.status),
    )?;

    // ID-JAG misuse B: wrong client_id on Leg 2 jwt-bearer is refused.
    let leg2_form = scan::form(&[
        ("grant_type", GRANT_TYPE_JWT_BEARER),
        ("assertion", &id_jag),
        ("resource", &mcp_resource),
        ("scope", "mcp:read"),
        ("authorization_details", &rar_only),
    ]);
    let misuse_client = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &leg2_form,
            &[other_rs_auth_hdr],
        )
        .await?;
    report.assert_ok(
        "ID-JAG client_id mismatch on Leg 2 jwt-bearer is refused with HTTP 400",
        misuse_client.status == StatusCode::BAD_REQUEST,
        &format!(
            "got {} ({})",
            misuse_client.status,
            misuse_client.body_utf8()
        ),
    )?;

    // ID-JAG misuse C: cross-audience substitution (ID-JAG minted for another AS) is refused.
    let wrong_aud_leg1 = client
        .post_form(
            &cfg.idp_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("requested_token_type", TOKEN_TYPE_ID_JAG),
                ("audience", "https://other-resource-as.example.test"),
                ("resource", &mcp_resource),
                ("scope", "mcp:read"),
                ("subject_token", &subject_token),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
            ]),
            &[idp_auth_hdr],
        )
        .await?;
    report.assert_ok(
        "IdP mints second ID-JAG targeting a different Resource AS audience",
        wrong_aud_leg1.status == StatusCode::OK,
        &format!("got {}", wrong_aud_leg1.status),
    )?;
    let wrong_aud_jag = wrong_aud_leg1.json()?["access_token"]
        .as_str()
        .ok_or("wrong aud jag missing")?
        .to_owned();
    let misuse_aud = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", GRANT_TYPE_JWT_BEARER),
                ("assertion", &wrong_aud_jag),
                ("resource", &mcp_resource),
                ("scope", "mcp:read"),
            ]),
            std::slice::from_ref(&rs_auth_hdr),
        )
        .await?;
    report.assert_ok(
        "ID-JAG cross-audience substitution is refused with HTTP 400",
        misuse_aud.status == StatusCode::BAD_REQUEST,
        &format!("got {} ({})", misuse_aud.status, misuse_aud.body_utf8()),
    )?;

    // Leg 2: jwt-bearer at Resource AS -> resource-bound at+jwt preserving sub and act.
    let leg2_resp = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &leg2_form,
            std::slice::from_ref(&rs_auth_hdr),
        )
        .await?;
    report.assert_ok(
        "ID-JAG Leg 2 (Resource AS jwt-bearer) succeeds",
        leg2_resp.status == StatusCode::OK,
        &format!("got {} ({})", leg2_resp.status, leg2_resp.body_utf8()),
    )?;
    let leg2_at = leg2_resp.json()?["access_token"]
        .as_str()
        .ok_or("Leg 2 missing access_token")?
        .to_owned();
    let verified_leg2 =
        VerifiedAccessToken::verify(&leg2_at, &as_issuer, &as_keys, now_timestamp())
            .map_err(|e| format!("verify Leg 2 at+jwt: {e}"))?;
    report.assert_ok(
        "ID-JAG Leg 2 at+jwt verifies cryptographically and preserves sub, aud, and act",
        verified_leg2.subject() == DEMO_USER
            && verified_leg2.client_id().as_str() == "id-jag-rs-agent"
            && verified_leg2
                .audience()
                .entries()
                .any(|a| a == mcp_resource)
            && verified_leg2.act().is_some(),
        "Leg 2 verified token claims did not match expected delegation lineage",
    )?;

    let rs_read_jag = client
        .send(
            &mcp_resource,
            Method::POST,
            "/mcp/tools/read",
            &[(AUTHORIZATION, format!("Bearer {leg2_at}"))],
            Vec::new(),
        )
        .await?;
    report.assert_ok(
        "MCP RS /mcp/tools/read accepts ID-JAG-derived at+jwt with preserved act",
        rs_read_jag.status == StatusCode::OK && rs_read_jag.json()?["has_act"] == Value::Bool(true),
        &format!("got {} ({})", rs_read_jag.status, rs_read_jag.body_utf8()),
    )?;

    // ID-JAG misuse D: single-use jti replay refusal.
    let replay_resp = client
        .post_form(&cfg.public_url, "/oauth2/token", &leg2_form, &[rs_auth_hdr])
        .await?;
    report.assert_ok(
        "ID-JAG single-use jti replay is refused with 400 invalid_grant",
        replay_resp.status == StatusCode::BAD_REQUEST
            && replay_resp.json()?["error"] == "invalid_grant",
        &format!("got {} ({})", replay_resp.status, replay_resp.body_utf8()),
    )?;

    // -----------------------------------------------------------------------
    // 5. RFC 9470 Step-Up Authentication
    // -----------------------------------------------------------------------
    let delete_htu = format!("{mcp_resource}/mcp/tools/delete");
    let del_dpop_1 = sign_dpop_proof(
        &dpop_key_1,
        "POST",
        &delete_htu,
        "rs-del-1",
        None,
        Some(&level1_at),
    );
    let del_reject = client
        .send(
            &mcp_resource,
            Method::POST,
            "/mcp/tools/delete",
            &[
                (AUTHORIZATION, format!("DPoP {level1_at}")),
                (HeaderName::from_static("dpop"), del_dpop_1),
            ],
            Vec::new(),
        )
        .await?;
    let www_auth = del_reject.header(&WWW_AUTHENTICATE).unwrap_or("");
    report.assert_ok(
        "MCP RS /mcp/tools/delete rejects Level1 token with 401 RFC 9470 step-up challenge",
        del_reject.status == StatusCode::UNAUTHORIZED
            && www_auth.contains(r#"error="insufficient_user_authentication""#)
            && www_auth.contains(r#"acr_values="urn:carozo:acr:2""#)
            && www_auth.contains("max_age=60"),
        &format!("status={} www-authenticate={www_auth}", del_reject.status),
    )?;

    // Negative A: unsupported acr_values -> unmet_authentication_requirements.
    let unsup_q = scan::form(&[
        ("response_type", "code"),
        ("client_id", "rar-refresh-agent"),
        ("redirect_uri", WEB_REDIRECT_URI),
        ("scope", "openid mcp:read"),
        ("state", "stepup-unsup"),
        ("acr_values", "urn:example:unsupported"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let unsup_resp = client
        .get(
            &cfg.public_url,
            &format!("/oauth2/authorize?{unsup_q}"),
            &[],
        )
        .await?;
    report.assert_ok(
        "unsupported acr_values redirects with error=unmet_authentication_requirements",
        unsup_resp.status == StatusCode::SEE_OTHER
            && unsup_resp
                .header(&LOCATION)
                .and_then(|l| scan::parameter(l, "error"))
                .as_deref()
                == Some("unmet_authentication_requirements"),
        &format!(
            "status={} loc={:?}",
            unsup_resp.status,
            unsup_resp.header(&LOCATION)
        ),
    )?;

    // Negative B: password-only principal on acr_values=urn:carozo:acr:2 -> unmet_authentication_requirements.
    let acr2_q = scan::form(&[
        ("response_type", "code"),
        ("client_id", "rar-refresh-agent"),
        ("redirect_uri", WEB_REDIRECT_URI),
        ("scope", "openid mcp:read mcp:delete"),
        ("resource", &mcp_resource),
        ("authorization_details", &rar_xss),
        ("state", "stepup-pwd-only"),
        ("acr_values", "urn:carozo:acr:2"),
        ("max_age", "60"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let mut pwd_only_jar = CookieJar::default();
    let pwd_get = client
        .get(&cfg.public_url, &format!("/oauth2/authorize?{acr2_q}"), &[])
        .await?;
    pwd_only_jar.ingest(&pwd_get);
    let pwd_handle = scan::hidden_field(&pwd_get.body, "handle")
        .ok_or("missing handle for password-only acr2 test")?;
    let pwd_post = client
        .post_form(
            &cfg.public_url,
            "/oauth2/authorize",
            &scan::form(&[
                ("handle", pwd_handle),
                ("username", DEMO_USER),
                ("password", DEMO_PASS),
            ]),
            &[(COOKIE, pwd_only_jar.header_value())],
        )
        .await?;
    report.assert_ok(
        "password-only sign-in for acr_values=urn:carozo:acr:2 redirects with unmet_authentication_requirements",
        pwd_post.status == StatusCode::SEE_OTHER
            && pwd_post
                .header(&LOCATION)
                .and_then(|l| scan::parameter(l, "error"))
                .as_deref()
                == Some("unmet_authentication_requirements"),
        &format!("status={} loc={:?}", pwd_post.status, pwd_post.header(&LOCATION)),
    )?;

    // Negative C: prompt=none with existing Level1 session cookie -> unmet_authentication_requirements.
    let pnone_q = scan::form(&[
        ("response_type", "code"),
        ("client_id", "rar-refresh-agent"),
        ("redirect_uri", WEB_REDIRECT_URI),
        ("scope", "openid mcp:read"),
        ("prompt", "none"),
        ("acr_values", "urn:carozo:acr:2"),
        ("state", "stepup-pnone"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let pnone_resp = client
        .get(
            &cfg.public_url,
            &format!("/oauth2/authorize?{pnone_q}"),
            &[(COOKIE, jar_1.header_value())],
        )
        .await?;
    report.assert_ok(
        "prompt=none with Level1 session on acr_values=urn:carozo:acr:2 fails closed with unmet_authentication_requirements",
        pnone_resp.status == StatusCode::SEE_OTHER
            && pnone_resp
                .header(&LOCATION)
                .and_then(|l| scan::parameter(l, "error"))
                .as_deref()
                == Some("unmet_authentication_requirements"),
        &format!("status={} loc={:?}", pnone_resp.status, pnone_resp.header(&LOCATION)),
    )?;

    // Positive step-up: register dedicated principal, enroll TOTP, complete acr:2 + max_age=60.
    let demo_phc = fs::read_to_string(&cfg.demo_verifier_path)
        .map_err(|e| format!("read demo verifier: {e}"))?
        .trim()
        .to_owned();
    let create_p = client
        .admin_json(
            &cfg.admin_url,
            Method::POST,
            "/admin/v1/principals",
            &cfg.admin_token,
            Some(&json!({
                "subject": "mcp-stepup-sub",
                "name": "mcp-stepup",
                "verifier": demo_phc,
                "display_name": "MCP Step-Up Principal"
            })),
        )
        .await?;
    report.assert_ok(
        "admin creates dedicated principal for RFC 9470 TOTP step-up",
        create_p.status == StatusCode::CREATED,
        &format!("got {} ({})", create_p.status, create_p.body_utf8()),
    )?;

    // Sign in once at Level1 to enroll TOTP.
    let mut stepup_jar = CookieJar::default();
    let enroll_seed_q = scan::form(&[
        ("response_type", "code"),
        ("client_id", "rar-refresh-agent"),
        ("redirect_uri", WEB_REDIRECT_URI),
        ("scope", "openid mcp:read"),
        ("state", "enroll-seed"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let _ = complete_interactive_authorize(
        &client,
        &mut stepup_jar,
        &InteractiveAuth {
            base_url: &cfg.public_url,
            expected_issuer: &cfg.public_url,
            auth_path: &format!("/oauth2/authorize?{enroll_seed_q}"),
            username: "mcp-stepup",
            password: DEMO_PASS,
            totp: None,
            expected_state: "enroll-seed",
        },
    )
    .await?;

    let totp_page = client
        .get(
            &cfg.public_url,
            "/oauth2/totp/enroll",
            &[
                (ACCEPT, JSON_CT.to_owned()),
                (COOKIE, stepup_jar.header_value()),
            ],
        )
        .await?;
    stepup_jar.ingest(&totp_page);
    let totp_csrf = totp_page.json()?["csrf_token"]
        .as_str()
        .ok_or("missing totp csrf_token")?
        .to_owned();
    let totp_begin = client
        .send(
            &cfg.public_url,
            Method::POST,
            "/oauth2/totp/enroll/begin",
            &[
                (ACCEPT, JSON_CT.to_owned()),
                (CONTENT_TYPE, JSON_CT.to_owned()),
                (COOKIE, stepup_jar.header_value()),
                (HeaderName::from_static("x-csrf-token"), totp_csrf.clone()),
            ],
            br#"{"algorithm":"SHA1"}"#.to_vec(),
        )
        .await?;
    let totp_begin_json = totp_begin.json()?;
    let totp_secret = totp_begin_json["secret_base32"]
        .as_str()
        .ok_or("missing secret_base32")?
        .to_owned();
    let totp_challenge_id = totp_begin_json["challenge_id"]
        .as_str()
        .ok_or("missing challenge_id")?
        .to_owned();
    let totp_confirm_body = json!({
        "challenge_id": totp_challenge_id,
        "code": totp_code_with_step_offset(&totp_secret, -1)?,
    })
    .to_string();
    let totp_confirm = client
        .send(
            &cfg.public_url,
            Method::POST,
            "/oauth2/totp/enroll/confirm",
            &[
                (ACCEPT, JSON_CT.to_owned()),
                (CONTENT_TYPE, JSON_CT.to_owned()),
                (COOKIE, stepup_jar.header_value()),
                (HeaderName::from_static("x-csrf-token"), totp_csrf),
            ],
            totp_confirm_body.into_bytes(),
        )
        .await?;
    report.assert_ok(
        "dedicated step-up principal enrolls TOTP factor",
        totp_confirm.status == StatusCode::OK,
        &format!("got {} ({})", totp_confirm.status, totp_confirm.body_utf8()),
    )?;

    // Complete interactive step-up with acr_values=urn:carozo:acr:2&max_age=60 on confidential client.
    let stepup_q = scan::form(&[
        ("response_type", "code"),
        ("client_id", "rar-refresh-agent"),
        ("redirect_uri", WEB_REDIRECT_URI),
        ("scope", "openid mcp:read mcp:delete"),
        ("resource", &mcp_resource),
        ("authorization_details", &rar_xss),
        ("acr_values", "urn:carozo:acr:2"),
        ("max_age", "60"),
        ("state", "stepup-mfa-ok"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let stepup_totp = totp_code_with_step_offset(&totp_secret, 0)?;
    let stepup_flow = complete_interactive_authorize(
        &client,
        &mut stepup_jar,
        &InteractiveAuth {
            base_url: &cfg.public_url,
            expected_issuer: &cfg.public_url,
            auth_path: &format!("/oauth2/authorize?{stepup_q}"),
            username: "mcp-stepup",
            password: DEMO_PASS,
            totp: Some(&stepup_totp),
            expected_state: "stepup-mfa-ok",
        },
    )
    .await?;

    let rar_client_auth = basic_auth("rar-refresh-agent", CONF_SECRET);
    let stepup_tok = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", "authorization_code"),
                ("code", &stepup_flow.code),
                ("redirect_uri", WEB_REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ]),
            std::slice::from_ref(&rar_client_auth),
        )
        .await?;
    report.assert_ok(
        "RFC 9470 TOTP step-up token exchange succeeds",
        stepup_tok.status == StatusCode::OK,
        &format!("got {} ({})", stepup_tok.status, stepup_tok.body_utf8()),
    )?;
    let level2_at = stepup_tok.json()?["access_token"]
        .as_str()
        .ok_or("stepup access_token missing")?
        .to_owned();
    let verified_l2 =
        VerifiedAccessToken::verify(&level2_at, &as_issuer, &as_keys, now_timestamp())
            .map_err(|e| format!("verify Level2 at+jwt: {e}"))?;
    report.assert_ok(
        "upgraded at+jwt carries acr=urn:carozo:acr:2 and fresh auth_time",
        verified_l2.acr() == Some(Acr::Level2) && verified_l2.auth_time().is_some(),
        "missing acr:2 or auth_time on upgraded at+jwt",
    )?;

    let intro_l2 = client
        .post_form(
            &cfg.public_url,
            "/oauth2/introspect",
            &scan::form(&[("token", &level2_at)]),
            std::slice::from_ref(&rar_client_auth),
        )
        .await?;
    let intro_l2_json = intro_l2.json()?;
    report.assert_ok(
        "/oauth2/introspect emits active=true, acr=urn:carozo:acr:2, amr, auth_time, and authorization_details",
        intro_l2.status == StatusCode::OK
            && intro_l2_json["active"] == Value::Bool(true)
            && intro_l2_json["acr"] == "urn:carozo:acr:2"
            && intro_l2_json["amr"].is_array()
            && intro_l2_json["auth_time"].is_i64()
            && intro_l2_json["authorization_details"][0]["type"] == "mcp_tool",
        &format!("intro_l2={intro_l2_json}"),
    )?;

    let del_ok = client
        .send(
            &mcp_resource,
            Method::POST,
            "/mcp/tools/delete",
            &[(AUTHORIZATION, format!("Bearer {level2_at}"))],
            Vec::new(),
        )
        .await?;
    report.assert_ok(
        "MCP RS /mcp/tools/delete succeeds with upgraded acr=urn:carozo:acr:2 access token",
        del_ok.status == StatusCode::OK && del_ok.json()?["acr"] == "urn:carozo:acr:2",
        &format!("got {} ({})", del_ok.status, del_ok.body_utf8()),
    )?;

    // -----------------------------------------------------------------------
    // 6. RFC 9396 RAR negative & refresh downscoping checks
    // -----------------------------------------------------------------------
    for (label, bad_rar) in [
        (
            "unknown authorization_details type",
            json!([{"type": "unknown_tool", "locations": [mcp_resource]}]).to_string(),
        ),
        (
            "unauthorized authorization_details location",
            json!([{"type": "mcp_tool", "locations": ["https://unlisted.example.test"]}])
                .to_string(),
        ),
    ] {
        let bad_q = scan::form(&[
            ("response_type", "code"),
            ("client_id", "rar-refresh-agent"),
            ("redirect_uri", WEB_REDIRECT_URI),
            ("authorization_details", &bad_rar),
            ("state", "rar-bad"),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
        ]);
        let resp = client
            .get(&cfg.public_url, &format!("/oauth2/authorize?{bad_q}"), &[])
            .await?;
        report.assert_ok(
            &format!("RAR refuses {label} with error=invalid_authorization_details"),
            resp.status == StatusCode::SEE_OTHER
                && resp
                    .header(&LOCATION)
                    .and_then(|l| scan::parameter(l, "error"))
                    .as_deref()
                    == Some("invalid_authorization_details"),
            &format!("status={} loc={:?}", resp.status, resp.header(&LOCATION)),
        )?;
    }

    // Refresh narrowing succeeds, broadening fails with invalid_authorization_details.
    let rar_rw = json!([{
        "type": "mcp_tool",
        "locations": [mcp_resource],
        "actions": ["read", "write"]
    }])
    .to_string();
    let mut rar_jar = CookieJar::default();
    let rar_q = scan::form(&[
        ("response_type", "code"),
        ("client_id", "rar-refresh-agent"),
        ("redirect_uri", WEB_REDIRECT_URI),
        ("authorization_details", &rar_rw),
        ("state", "rar-refresh"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let rar_flow = complete_interactive_authorize(
        &client,
        &mut rar_jar,
        &InteractiveAuth {
            base_url: &cfg.public_url,
            expected_issuer: &cfg.public_url,
            auth_path: &format!("/oauth2/authorize?{rar_q}"),
            username: DEMO_USER,
            password: DEMO_PASS,
            totp: None,
            expected_state: "rar-refresh",
        },
    )
    .await?;
    let rar_tok = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", "authorization_code"),
                ("code", &rar_flow.code),
                ("redirect_uri", WEB_REDIRECT_URI),
                ("code_verifier", PKCE_VERIFIER),
            ]),
            std::slice::from_ref(&rar_client_auth),
        )
        .await?;
    report.assert_ok(
        "RAR-only authorization_code grant issues refresh_token",
        rar_tok.status == StatusCode::OK,
        &format!("got {} ({})", rar_tok.status, rar_tok.body_utf8()),
    )?;
    let rt_1 = rar_tok.json()?["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token")?
        .to_owned();

    let narrow_resp = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt_1),
                ("authorization_details", &rar_only),
            ]),
            std::slice::from_ref(&rar_client_auth),
        )
        .await?;
    report.assert_ok(
        "RAR refresh downscoping succeeds and narrows actions to [read]",
        narrow_resp.status == StatusCode::OK
            && narrow_resp.json()?["authorization_details"][0]["actions"] == json!(["read"]),
        &format!("got {} ({})", narrow_resp.status, narrow_resp.body_utf8()),
    )?;
    let rt_2 = narrow_resp.json()?["refresh_token"]
        .as_str()
        .ok_or("missing rotated refresh_token")?
        .to_owned();

    let broad_rar = json!([{
        "type": "mcp_tool",
        "locations": [mcp_resource],
        "actions": ["read", "write", "delete"]
    }])
    .to_string();
    let broad_resp = client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &scan::form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt_2),
                ("authorization_details", &broad_rar),
            ]),
            &[rar_client_auth],
        )
        .await?;
    report.assert_ok(
        "RAR refresh broadening is refused with 400 invalid_authorization_details",
        broad_resp.status == StatusCode::BAD_REQUEST
            && broad_resp.json()?["error"] == "invalid_authorization_details",
        &format!("got {} ({})", broad_resp.status, broad_resp.body_utf8()),
    )?;

    // -----------------------------------------------------------------------
    // 7. Admin REST API parity (clients RAR/id_jag_targets + trusted-issuers id_jag)
    // -----------------------------------------------------------------------
    let conf_verifier = fs::read_to_string(&cfg.conf_verifier_path)
        .map_err(|e| format!("read confidential verifier: {e}"))?
        .trim()
        .to_owned();
    let admin_client_resp = client
        .admin_json(
            &cfg.admin_url,
            Method::POST,
            "/admin/v1/clients",
            &cfg.admin_token,
            Some(&json!({
                "identifier": "admin-mcp-agent",
                "client_type": "web",
                "secret_verifier": conf_verifier,
                "redirect_uris": [WEB_REDIRECT_URI],
                "scopes": ["mcp:read"],
                "audience": [mcp_resource],
                "grant_types": ["authorization_code", GRANT_TYPE_TOKEN_EXCHANGE],
                "authorization_details_types": ["mcp_tool", "payment_initiation"],
                "delegation_policy": {
                    "allow_local_subject_tokens": true,
                    "max_actor_depth": 2,
                    "id_jag_targets": [{
                        "target_issuer": "https://downstream-as.example.test",
                        "allowed_resources": [mcp_resource],
                        "target_client_id": "downstream-agent",
                        "allowed_scopes": ["mcp:read"],
                        "max_lifetime_seconds": 90
                    }]
                }
            })),
        )
        .await?;
    report.assert_ok(
        "POST /admin/v1/clients creates client with authorization_details_types and id_jag_targets",
        admin_client_resp.status == StatusCode::CREATED
            && admin_client_resp.json()?["authorization_details_types"]
                == json!(["mcp_tool", "payment_initiation"])
            && admin_client_resp.json()?["delegation_policy"]["id_jag_targets"][0]["target_issuer"]
                == "https://downstream-as.example.test",
        &format!(
            "got {} ({})",
            admin_client_resp.status,
            admin_client_resp.body_utf8()
        ),
    )?;

    let disc_after = client
        .get(
            &cfg.public_url,
            "/.well-known/oauth-authorization-server",
            &[],
        )
        .await?;
    report.assert_ok(
        "discovery dynamically advertises newly registered authorization_details_types",
        disc_after.status == StatusCode::OK
            && disc_after.json()?["authorization_details_types_supported"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v == "payment_initiation")),
        &format!("disc_after={}", disc_after.body_utf8()),
    )?;

    let ti_key = Es256SigningKey::from_scalar([0x71_u8; 32])
        .map_err(|e| format!("init trusted issuer key: {e}"))?;
    let static_jwks = json!({
        "keys": [es256_public_jwk(&ti_key, Some("admin-idjag-1"))]
    });
    let admin_ti_resp = client
        .admin_json(
            &cfg.admin_url,
            Method::POST,
            "/admin/v1/trusted-issuers",
            &cfg.admin_token,
            Some(&json!({
                "id": "admin-id-jag-idp",
                "issuer_url": "https://admin-idp.example.test",
                "static_jwks": static_jwks,
                "allowed_algorithms": ["ES256"],
                "accepted_audiences": [cfg.public_url],
                "allowed_grants": ["id_jag"],
                "allowed_scopes": ["mcp:read"],
                "subject_rules": [{"kind": "any"}],
                "replay_policy": "require_unique_jti",
                "max_token_age_seconds": 300,
                "enabled": true
            })),
        )
        .await?;
    report.assert_ok(
        "POST /admin/v1/trusted-issuers creates trusted issuer with allowed_grants=[id_jag]",
        admin_ti_resp.status == StatusCode::CREATED
            && admin_ti_resp.json()?["allowed_grants"] == json!([TOKEN_TYPE_ID_JAG]),
        &format!(
            "got {} ({})",
            admin_ti_resp.status,
            admin_ti_resp.body_utf8()
        ),
    )?;

    mcp_rs_handle.abort();
    cimd_handle.abort();

    Ok(report.assertions)
}
