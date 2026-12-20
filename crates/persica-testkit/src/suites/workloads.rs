//! Cloud workload federation, mutual TLS (RFC 8705), resource indicator
//! narrowing (RFC 8707), token exchange delegation (RFC 8693), JWT bearer
//! grants (RFC 7523 section 2.1), and non-human identity lifecycle governance
//! verification suite.
//!
//! Provides pure-Rust fixture minting ([`mint_fixtures`]), ephemeral RSA-2048
//! `RS256` and `PS256` external assertion minting ([`mint_rsa2048_assertions`]),
//! and end-to-end verification ([`verify`]) against live `[server]`, `[mtls]`,
//! and `[admin]` listeners over TLS 1.3 and HTTP/2.
//!
//! # Security Invariant
//!
//! Trusts only the CA certificate bundle generated for this verification run,
//! follows zero redirects automatically, verifies issued first-party access
//! tokens with [`carozo::VerifiedAccessToken::verify`], and omits raw tokens,
//! cookies, private keys, and secrets from returned error strings.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use carozo::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE, Issuer, KeyId,
    PAR_REQUEST_URI_PREFIX, PublicKey, PublicKeySet, TOKEN_TYPE_ACCESS_TOKEN, Timestamp,
    VerifiedAccessToken,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey, sha256};
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, LOCATION, RETRY_AFTER, SET_COOKIE,
};
use http::{Method, StatusCode};
use rsa::PrivateKey;
use rsa::pkcs1v15::SigningKey as Pkcs1v15SigningKey;
use rsa::pss::SigningKey as PssSigningKey;
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};
use rsa::traits::PublicKeyParts as _;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::cert::{MintedCa, mint_self_signed_client_cert};
use crate::scan;
use crate::url::Url;

const FORM_CT: &str = "application/x-www-form-urlencoded";
const JSON_CT: &str = "application/json";
const GRANT_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DEMO_USER: &str = "demo";
const DEMO_PASS: &str = "demo-password-for-development";
const CONF_SECRET: &str = "sample-confidential-secret-for-development";
const CERT_NOT_BEFORE: &str = "2026-01-01T00:00:00Z";
const CERT_NOT_AFTER: &str = "2036-01-01T00:00:00Z";
const MAX_BODY_BYTES: usize = 1_048_576;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Certificate thumbprints returned by [`mint_fixtures`].
///
/// # Security Invariant
///
/// Contains only RFC 8705 SHA-256 public certificate thumbprints and zero
/// private key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadsFixtures {
    /// RFC 8705 `x5t#S256` thumbprint of the PKI client leaf certificate.
    pub pki_thumbprint: String,
    /// RFC 8705 `x5t#S256` thumbprint of the `prod.example` SPIFFE leaf
    /// certificate.
    pub spiffe_prod_thumbprint: String,
    /// RFC 8705 `x5t#S256` thumbprint of the pinned self-signed client
    /// certificate.
    pub self_signed_thumbprint: String,
    /// RFC 8705 `x5t#S256` thumbprint of the unpinned self-signed client
    /// certificate used for negative tests.
    pub wrong_self_signed_thumbprint: String,
}

/// Ephemeral RSA-2048 static JWKS and signed `RS256` and `PS256` JWT
/// assertions returned by [`mint_rsa2048_assertions`].
///
/// # Security Invariant
///
/// Discards the ephemeral RSA-2048 private key before returning and exposes
/// only the public JWKS document and the two signed test assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaAssertions {
    /// Compact JSON Web Key Set containing the ephemeral RSA-2048 public key
    /// with `kid = "k8s-rsa-1"`.
    pub static_jwks_json: String,
    /// Compact JWT assertion signed with `RS256` (`jti = "rsa-rs256-1"`).
    pub rs256_assertion: String,
    /// Compact JWT assertion signed with `PS256` using a 32-byte salt
    /// (`jti = "rsa-ps256-1"`).
    pub ps256_assertion: String,
}

/// Configuration for running the end-to-end workloads verification suite.
///
/// # Security Invariant
///
/// Supplies explicit listener URLs, fixture directory, administrative token,
/// and external assertions so the verifier reads no ambient configuration or
/// system trust stores.
#[derive(Clone, Debug)]
pub struct WorkloadsVerifyConfig {
    /// The public `[server]` listener origin URL.
    pub public_url: String,
    /// The mutual TLS `[mtls]` listener origin URL.
    pub mtls_url: String,
    /// The isolated `[admin]` listener origin URL.
    pub admin_url: String,
    /// The expected issuer identifier published by the server.
    pub issuer: String,
    /// Directory containing the PKI, SPIFFE, self-signed, and mock JWKS
    /// certificates produced by [`mint_fixtures`].
    pub fixtures_dir: PathBuf,
    /// Administrative Bearer token accepted by the `[admin]` listener.
    pub admin_token: String,
    /// Loopback socket address bound by the in-process mock external JWKS
    /// server.
    pub mock_jwks_listen: SocketAddr,
    /// Path to the PKCS#8 PEM ES256 signing key used for `private_key_jwt`
    /// client assertions.
    pub es256_key_path: PathBuf,
    /// Signed `RS256` external JWT assertion verified against the static RSA
    /// JWKS trusted issuer.
    pub rs256_assertion: String,
    /// Signed `PS256` external JWT assertion verified against the static RSA
    /// JWKS trusted issuer.
    pub ps256_assertion: String,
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

    fn header_values<'a>(&'a self, name: &'a HeaderName) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid JSON body: {e}"))
    }
}

/// TLS 1.3 + HTTP/2 (`h2`) client supporting optional mutual TLS client
/// certificates.
#[derive(Clone)]
struct H2Client {
    connector: TlsConnector,
}

impl H2Client {
    fn server_auth_only(ca_cert_path: &Path) -> Result<Self, String> {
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

    fn with_mtls_cert(
        ca_cert_path: &Path,
        client_cert_path: &Path,
        client_key_path: &Path,
    ) -> Result<Self, String> {
        let roots = load_root_store(ca_cert_path)?;
        let cert_pem = fs::read(client_cert_path)
            .map_err(|e| format!("read {}: {e}", client_cert_path.display()))?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse {}: {e}", client_cert_path.display()))?;
        let key_pem = fs::read(client_key_path)
            .map_err(|e| format!("read {}: {e}", client_key_path.display()))?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|e| format!("parse {}: {e}", client_key_path.display()))?;

        let mut cfg = ClientConfig::builder_with_provider(Arc::new(persica_tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("TLS 1.3 mTLS client config: {e}"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("attach client cert: {e}"))?;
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

/// Custom `rustls` client certificate resolver that records whether the server
/// sent a TLS 1.3 `CertificateRequest` handshake message.
#[derive(Debug)]
struct CertRequestSpy {
    saw_request: Arc<AtomicBool>,
}

impl ResolvesClientCert for CertRequestSpy {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.saw_request.store(true, Ordering::SeqCst);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Connects to `base_url` over TLS 1.3 and reports whether the server sent a
/// TLS 1.3 `CertificateRequest` handshake frame.
async fn probe_certificate_request(base_url: &str, ca_cert_path: &Path) -> Result<bool, String> {
    let saw_request = Arc::new(AtomicBool::new(false));
    let spy = Arc::new(CertRequestSpy {
        saw_request: Arc::clone(&saw_request),
    });
    let roots = load_root_store(ca_cert_path)?;
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(persica_tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("probe TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_client_cert_resolver(spy);
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    let parsed = Url::parse(base_url).ok_or_else(|| format!("invalid URL {base_url}"))?;
    let host = parsed.host();
    let port: u16 = parsed
        .port()
        .unwrap_or("443")
        .parse()
        .map_err(|_| format!("invalid port in {base_url}"))?;
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|e| format!("parse addr: {e}"))?;
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|e| format!("server name: {e}"))?;

    let tcp = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("probe connect timeout to {addr}"))?
        .map_err(|e| format!("probe connect {addr}: {e}"))?;
    let connector = TlsConnector::from(Arc::new(cfg));
    // On an mTLS listener that requires a client cert, returning `None` from
    // `CertRequestSpy::resolve` may cause the server to send a post-handshake
    // alert, after `saw_request` has already been set to `true`.
    let _ = tokio::time::timeout(IO_TIMEOUT, connector.connect(server_name, tcp)).await;
    Ok(saw_request.load(Ordering::SeqCst))
}

/// Shared state for the in-process TLS 1.3 `h2` mock external JWKS server.
struct MockJwksState {
    jwks_json: RwLock<String>,
    jwks_hits: AtomicUsize,
    redirect_hits: AtomicUsize,
    redirect_target: String,
}

/// Spawns a local TLS 1.3 `h2` server serving `/openid/v1/jwks` and
/// `/redirect-jwks` (`302 Found`).
async fn spawn_mock_jwks_server(
    listen_addr: SocketAddr,
    cert_path: &Path,
    key_path: &Path,
    initial_jwks: String,
) -> Result<(Arc<MockJwksState>, tokio::task::JoinHandle<()>), String> {
    let cert_pem = fs::read(cert_path).map_err(|e| format!("read {}: {e}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse {}: {e}", cert_path.display()))?;
    let key_pem = fs::read(key_path).map_err(|e| format!("read {}: {e}", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| format!("parse {}: {e}", key_path.display()))?;

    let mut tls_cfg = ServerConfig::builder_with_provider(Arc::new(persica_tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("mock JWKS TLS 1.3 config: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("mock JWKS cert/key: {e}"))?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("bind mock JWKS server {listen_addr}: {e}"))?;
    let state = Arc::new(MockJwksState {
        jwks_json: RwLock::new(initial_jwks),
        jwks_hits: AtomicUsize::new(0),
        redirect_hits: AtomicUsize::new(0),
        redirect_target: format!("https://{listen_addr}/openid/v1/jwks"),
    });
    let loop_state = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let acc = acceptor.clone();
            let st = Arc::clone(&loop_state);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(stream).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path();
                    if path == "/openid/v1/jwks" {
                        st.jwks_hits.fetch_add(1, Ordering::SeqCst);
                        let body = st
                            .jwks_json
                            .read()
                            .expect("mock JWKS lock")
                            .as_bytes()
                            .to_vec();
                        let resp = http::Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, JSON_CT)
                            .body(())
                            .expect("valid response");
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(Bytes::from(body), true);
                        }
                    } else if path == "/redirect-jwks" {
                        st.redirect_hits.fetch_add(1, Ordering::SeqCst);
                        let resp = http::Response::builder()
                            .status(StatusCode::FOUND)
                            .header(LOCATION, st.redirect_target.as_str())
                            .body(())
                            .expect("valid redirect response");
                        let _ = respond.send_response(resp, true);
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
    });

    Ok((state, handle))
}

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

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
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

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn basic_auth(client_id: &str, secret: &str) -> (HeaderName, String) {
    let encoded = STANDARD.encode(format!("{client_id}:{secret}"));
    (AUTHORIZATION, format!("Basic {encoded}"))
}

fn sign_es256_jwt(key: &Es256SigningKey, header: &Value, payload: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
    let input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_ed25519_jwt(key: &Ed25519SigningKey, header: &Value, payload: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
    let input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn decode_jwt_payload(compact: &str) -> Result<Value, String> {
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 3 {
        return Err("compact JWT does not carry 3 segments".to_owned());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| format!("decode JWT payload: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse JWT payload JSON: {e}"))
}

fn cookies_from(resp: &H2Response) -> Vec<String> {
    resp.header_values(&SET_COOKIE)
        .filter_map(|raw| raw.split(';').next())
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .map(ToOwned::to_owned)
        .collect()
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

fn write_mode_file(path: &Path, content: &str, private: bool) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)
            .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Generates ephemeral pure-Rust PKI, isolated SPIFFE trust-domain,
/// self-signed client, and local mock JWKS server TLS certificates plus an
/// expired-JWK client JWKS file into `out_dir`, writes `fixtures.json`, and
/// returns the minted client certificate thumbprints.
///
/// # Security Invariant
///
/// Generates fresh ephemeral keypairs for every run, writes private key files
/// with mode `0600` on Unix platforms, and isolates `prod.example` and
/// `staging.example` SPIFFE trust domains under distinct CAs.
///
/// # Errors
///
/// Returns an error string when directory creation, certificate generation,
/// file writing, or permission updates fail.
pub fn mint_fixtures(out_dir: &Path) -> Result<WorkloadsFixtures, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create directory {}: {e}", out_dir.display()))?;

    let server_ca = MintedCa::generate(
        "CN=iam-workloads-server-ca",
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;
    let server_leaf = server_ca.sign_server_cert(
        "CN=127.0.0.1",
        &["localhost"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;

    let pki_ca = MintedCa::generate("CN=iam-workloads-pki-ca", CERT_NOT_BEFORE, CERT_NOT_AFTER)?;
    let pki_client = pki_ca.sign_client_cert(
        "CN=pki-workload",
        &["pki-workload.example.test"],
        &["https://workloads.example.test/pki-1"],
        &[],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;

    let spiffe_prod_ca =
        MintedCa::generate("CN=spiffe-prod-example-ca", CERT_NOT_BEFORE, CERT_NOT_AFTER)?;
    let spiffe_prod_leaf = spiffe_prod_ca.sign_client_cert(
        "CN=checkout-prod",
        &[],
        &["spiffe://prod.example/ns/payments/sa/checkout"],
        &[],
        &[],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;

    let spiffe_staging_ca = MintedCa::generate(
        "CN=spiffe-staging-example-ca",
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;
    // Rogue leaf signed by `staging.example` CA claiming `prod.example` SPIFFE ID.
    let spiffe_staging_rogue = spiffe_staging_ca.sign_client_cert(
        "CN=rogue-staging",
        &[],
        &["spiffe://prod.example/ns/payments/sa/checkout"],
        &[],
        &[],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;

    let self_signed = mint_self_signed_client_cert(
        "CN=self-signed-workload",
        &[],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;
    let wrong_self_signed = mint_self_signed_client_cert(
        "CN=wrong-self-signed-workload",
        &[],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;

    let jwks_ca = MintedCa::generate("CN=mock-jwks-server-ca", CERT_NOT_BEFORE, CERT_NOT_AFTER)?;
    let jwks_leaf = jwks_ca.sign_server_cert(
        "CN=127.0.0.1",
        &["localhost"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        CERT_NOT_BEFORE,
        CERT_NOT_AFTER,
    )?;

    write_mode_file(&out_dir.join("server-ca.pem"), server_ca.cert_pem(), false)?;
    write_mode_file(
        &out_dir.join("server-leaf.pem"),
        server_leaf.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("server-leaf.key"),
        server_leaf.key_pem(),
        true,
    )?;

    write_mode_file(&out_dir.join("pki-ca.pem"), pki_ca.cert_pem(), false)?;
    write_mode_file(
        &out_dir.join("pki-client.pem"),
        pki_client.cert_pem(),
        false,
    )?;
    write_mode_file(&out_dir.join("pki-client.key"), pki_client.key_pem(), true)?;

    write_mode_file(
        &out_dir.join("spiffe-prod-ca.pem"),
        spiffe_prod_ca.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("spiffe-prod-leaf.pem"),
        spiffe_prod_leaf.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("spiffe-prod-leaf.key"),
        spiffe_prod_leaf.key_pem(),
        true,
    )?;

    write_mode_file(
        &out_dir.join("spiffe-staging-ca.pem"),
        spiffe_staging_ca.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("spiffe-staging-rogue.pem"),
        spiffe_staging_rogue.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("spiffe-staging-rogue.key"),
        spiffe_staging_rogue.key_pem(),
        true,
    )?;

    write_mode_file(
        &out_dir.join("self-signed-client.pem"),
        self_signed.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("self-signed-client.key"),
        self_signed.key_pem(),
        true,
    )?;
    write_mode_file(
        &out_dir.join("wrong-self-signed-client.pem"),
        wrong_self_signed.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("wrong-self-signed-client.key"),
        wrong_self_signed.key_pem(),
        true,
    )?;

    write_mode_file(
        &out_dir.join("jwks-server-ca.pem"),
        jwks_ca.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("jwks-server-leaf.pem"),
        jwks_leaf.cert_pem(),
        false,
    )?;
    write_mode_file(
        &out_dir.join("jwks-server-leaf.key"),
        jwks_leaf.key_pem(),
        true,
    )?;

    // Expired client JWK (exp in the past) for per-JWK validity enforcement.
    let expired_sk = Es256SigningKey::from_scalar([0x77; 32]).expect("valid scalar");
    let (ex, ey) = expired_sk.public_key().coordinates();
    let expired_jwks = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(ex),
            "y": URL_SAFE_NO_PAD.encode(ey),
            "use": "sig",
            "alg": "ES256",
            "kid": "expired-jwk-1",
            "nbf": 1_690_000_000_i64,
            "exp": 1_700_000_000_i64,
        }]
    });
    write_mode_file(
        &out_dir.join("expired-jwk-client-jwks.json"),
        &serde_json::to_string_pretty(&expired_jwks).expect("serialize expired JWKS"),
        false,
    )?;

    let fixtures = WorkloadsFixtures {
        pki_thumbprint: pki_client.thumbprint().encode(),
        spiffe_prod_thumbprint: spiffe_prod_leaf.thumbprint().encode(),
        self_signed_thumbprint: self_signed.thumbprint().encode(),
        wrong_self_signed_thumbprint: wrong_self_signed.thumbprint().encode(),
    };
    let manifest = json!({
        "pki_thumbprint": fixtures.pki_thumbprint,
        "spiffe_prod_thumbprint": fixtures.spiffe_prod_thumbprint,
        "self_signed_thumbprint": fixtures.self_signed_thumbprint,
        "wrong_self_signed_thumbprint": fixtures.wrong_self_signed_thumbprint,
    });
    write_mode_file(
        &out_dir.join("fixtures.json"),
        &serde_json::to_string_pretty(&manifest).expect("serialize manifest"),
        false,
    )?;
    Ok(fixtures)
}

/// Generates an ephemeral pure-Rust RSA-2048 keypair and signs one `RS256`
/// assertion and one `PS256` assertion (with a 32-byte salt) alongside the
/// matching static public JWKS JSON document.
///
/// # Security Invariant
///
/// Uses operating-system entropy through `getrandom` for both key generation
/// and `RSASSA-PSS` signing, strips any leading zero bytes from public RSA
/// modulus and exponent components per RFC 7518 section 6.3.1, and drops the
/// ephemeral private key before returning.
///
/// # Errors
///
/// Returns an error string when RSA-2048 key generation, timestamp conversion,
/// or JWT signing fails.
pub fn mint_rsa2048_assertions(
    issuer: &str,
    audience: &str,
    subject: &str,
    now_epoch: u64,
) -> Result<RsaAssertions, String> {
    let mut try_rng = getrandom::SysRng;
    let private_key = PrivateKey::new(&mut try_rng, 2048)
        .map_err(|error| format!("generate ephemeral RSA-2048 key: {error}"))?;
    let public_key = private_key.to_public_key();

    let n_be = public_key.n().to_be_bytes();
    let n_trimmed = strip_leading_zeros(&n_be);
    let e_be = public_key.e().to_be_bytes();
    let e_trimmed = strip_leading_zeros(&e_be);

    let static_jwks_json = json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "kid": "k8s-rsa-1",
            "n": URL_SAFE_NO_PAD.encode(n_trimmed),
            "e": URL_SAFE_NO_PAD.encode(e_trimmed),
        }]
    })
    .to_string();

    let now_i64 = i64::try_from(now_epoch).map_err(|_| String::from("now_epoch overflows i64"))?;
    let iat = now_i64.saturating_sub(5);
    let exp = now_i64.saturating_add(300);

    let rs256_header = json!({"alg": "RS256", "kid": "k8s-rsa-1", "typ": "JWT"});
    let rs256_payload = json!({
        "aud": audience,
        "exp": exp,
        "iat": iat,
        "iss": issuer,
        "jti": "rsa-rs256-1",
        "sub": subject,
    });
    let rs256_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&rs256_header).expect("RS256 header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&rs256_payload).expect("RS256 payload encodes")),
    );
    let pkcs1_signer = Pkcs1v15SigningKey::<Sha256>::new(private_key.clone());
    let rs256_sig = pkcs1_signer.sign(rs256_input.as_bytes()).to_bytes();
    let rs256_assertion = format!("{rs256_input}.{}", URL_SAFE_NO_PAD.encode(&rs256_sig));

    let ps256_header = json!({"alg": "PS256", "kid": "k8s-rsa-1", "typ": "JWT"});
    let ps256_payload = json!({
        "aud": audience,
        "exp": exp,
        "iat": iat,
        "iss": issuer,
        "jti": "rsa-ps256-1",
        "sub": subject,
    });
    let ps256_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&ps256_header).expect("PS256 header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&ps256_payload).expect("PS256 payload encodes")),
    );
    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    let pss_signer = PssSigningKey::<Sha256>::new(private_key);
    let ps256_sig = pss_signer
        .sign_with_rng(&mut rng, ps256_input.as_bytes())
        .to_bytes();
    let ps256_assertion = format!("{ps256_input}.{}", URL_SAFE_NO_PAD.encode(&ps256_sig));

    Ok(RsaAssertions {
        static_jwks_json,
        rs256_assertion,
        ps256_assertion,
    })
}

/// Strips leading zero bytes from an unsigned big-endian integer encoding per
/// RFC 7518 section 6.3.1.
fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}

/// Completes an interactive authorization-code sign-in and consent flow on
/// `public_url`, returning the issued authorization code.
async fn complete_authorize_flow(
    client: &H2Client,
    public_url: &str,
    path: &str,
) -> Result<String, String> {
    let page = client.get(public_url, path, &[]).await?;
    if page.status != StatusCode::OK {
        return Err(format!("GET {path} returned {}", page.status));
    }
    let mut cookies = cookies_from(&page);
    let mut handle = scan::hidden_field(&page.body, "handle")
        .ok_or("missing hidden handle on authorize page")?
        .to_owned();

    if String::from_utf8_lossy(&page.body).contains("name=\"username\"") {
        let signin = client
            .post_form(
                public_url,
                "/oauth2/authorize",
                &form_encode(&[
                    ("handle", &handle),
                    ("username", DEMO_USER),
                    ("password", DEMO_PASS),
                ]),
                &[(COOKIE, cookies.join("; "))],
            )
            .await?;
        if signin.status != StatusCode::OK {
            return Err(format!("sign-in POST returned {}", signin.status));
        }
        cookies = cookies_from(&signin);
        handle = scan::hidden_field(&signin.body, "handle")
            .ok_or("missing hidden handle on consent page")?
            .to_owned();
    }

    let approved = client
        .post_form(
            public_url,
            "/oauth2/authorize",
            &form_encode(&[("handle", &handle), ("decision", "approve")]),
            &[(COOKIE, cookies.join("; "))],
        )
        .await?;
    if approved.status != StatusCode::SEE_OTHER {
        return Err(format!("consent POST returned {}", approved.status));
    }
    let location = approved
        .header(&LOCATION)
        .ok_or("missing Location header after consent")?;
    scan::parameter(location, "code")
        .ok_or_else(|| format!("missing authorization code in redirect {location}"))
}

/// Runs the end-to-end cloud workload federation, mutual TLS, resource
/// indicator, token exchange, JWT bearer, and non-human identity governance
/// verification suite.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Trusts only the CA bundle in `cfg.fixtures_dir`, launches an isolated
/// loopback TLS 1.3 mock external JWKS server, and verifies every issued access
/// token against the live server JWKS.
///
/// # Errors
///
/// Returns an error string when fixtures cannot be loaded, when the mock JWKS
/// listener fails to bind, or when any verification assertion fails.
pub fn verify(cfg: &WorkloadsVerifyConfig) -> Result<usize, String> {
    let owned = cfg.clone();
    super::run_async(run_verify(owned))
}

async fn run_verify(cfg: WorkloadsVerifyConfig) -> Result<usize, String> {
    let mut report = Report::new();
    let ca_cert = cfg.fixtures_dir.join("server-ca.pem");
    let manifest_text = fs::read_to_string(cfg.fixtures_dir.join("fixtures.json"))
        .map_err(|e| format!("read fixtures.json: {e}"))?;
    let manifest: Value =
        serde_json::from_str(&manifest_text).map_err(|e| format!("parse fixtures.json: {e}"))?;
    let pki_tp = manifest["pki_thumbprint"]
        .as_str()
        .ok_or("missing pki_thumbprint")?
        .to_owned();
    let spiffe_prod_tp = manifest["spiffe_prod_thumbprint"]
        .as_str()
        .ok_or("missing spiffe_prod_thumbprint")?
        .to_owned();
    let self_signed_tp = manifest["self_signed_thumbprint"]
        .as_str()
        .ok_or("missing self_signed_thumbprint")?
        .to_owned();

    let public_client = H2Client::server_auth_only(&ca_cert)?;
    let pki_mtls = H2Client::with_mtls_cert(
        &ca_cert,
        &cfg.fixtures_dir.join("pki-client.pem"),
        &cfg.fixtures_dir.join("pki-client.key"),
    )?;
    let spiffe_prod_mtls = H2Client::with_mtls_cert(
        &ca_cert,
        &cfg.fixtures_dir.join("spiffe-prod-leaf.pem"),
        &cfg.fixtures_dir.join("spiffe-prod-leaf.key"),
    )?;
    let spiffe_rogue_mtls = H2Client::with_mtls_cert(
        &ca_cert,
        &cfg.fixtures_dir.join("spiffe-staging-rogue.pem"),
        &cfg.fixtures_dir.join("spiffe-staging-rogue.key"),
    )?;
    let self_signed_mtls = H2Client::with_mtls_cert(
        &ca_cert,
        &cfg.fixtures_dir.join("self-signed-client.pem"),
        &cfg.fixtures_dir.join("self-signed-client.key"),
    )?;
    let wrong_self_signed_mtls = H2Client::with_mtls_cert(
        &ca_cert,
        &cfg.fixtures_dir.join("wrong-self-signed-client.pem"),
        &cfg.fixtures_dir.join("wrong-self-signed-client.key"),
    )?;

    // Prepare in-process TLS 1.3 h2 mock external OIDC JWKS server with k1 (ES256)
    // and rotation target k2 (Ed25519).
    let ext_k1 = Es256SigningKey::from_scalar([0x51; 32]).expect("valid scalar");
    let (k1_x, k1_y) = ext_k1.public_key().coordinates();
    let jwks_v1 = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(k1_x),
            "y": URL_SAFE_NO_PAD.encode(k1_y),
            "use": "sig",
            "alg": "ES256",
            "kid": "ext-rot-k1",
        }]
    })
    .to_string();

    let ext_k2 = Ed25519SigningKey::from_seed([0x52; 32]);
    let jwks_v2 = json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(ext_k2.public_key().as_bytes()),
            "use": "sig",
            "alg": "Ed25519",
            "kid": "ext-rot-k2",
        }]
    })
    .to_string();

    let (mock_state, mock_handle) = spawn_mock_jwks_server(
        cfg.mock_jwks_listen,
        &cfg.fixtures_dir.join("jwks-server-leaf.pem"),
        &cfg.fixtures_dir.join("jwks-server-leaf.key"),
        jwks_v1,
    )
    .await?;

    let issuer = Issuer::parse(&cfg.issuer).map_err(|e| format!("parse issuer: {e}"))?;

    // -------------------------------------------------------------------------
    // Phase 1: Discovery metadata and browser TLS handshake isolation
    // -------------------------------------------------------------------------
    let disc_resp = public_client
        .get(&cfg.public_url, "/.well-known/openid-configuration", &[])
        .await?;
    report.assert_ok(
        "discovery endpoint answers 200 OK",
        disc_resp.status == StatusCode::OK,
        &format!("status={}", disc_resp.status),
    )?;
    let disc = disc_resp.json()?;
    let aliases = &disc["mtls_endpoint_aliases"];
    let expected_mtls_token = format!("{}/oauth2/token", cfg.mtls_url);
    let expected_mtls_userinfo = format!("{}/oauth2/userinfo", cfg.mtls_url);
    report.assert_ok(
        "discovery publishes mtls_endpoint_aliases for back-channel + userinfo without authorization_endpoint",
        aliases["token_endpoint"].as_str() == Some(expected_mtls_token.as_str())
            && aliases["userinfo_endpoint"].as_str() == Some(expected_mtls_userinfo.as_str())
            && aliases.get("pushed_authorization_request_endpoint").is_some()
            && aliases.get("revocation_endpoint").is_some()
            && aliases.get("introspection_endpoint").is_some()
            && aliases.get("authorization_endpoint").is_none()
            && aliases.get("end_session_endpoint").is_none(),
        &format!("mtls_endpoint_aliases={aliases}"),
    )?;

    let browser_saw_cert_req = probe_certificate_request(&cfg.public_url, &ca_cert).await?;
    report.assert_ok(
        "browser TLS 1.3 handshake on [server].listen receives zero CertificateRequest frames",
        !browser_saw_cert_req,
        "server requested a client certificate on the browser-facing [server] listener",
    )?;
    let mtls_saw_cert_req = probe_certificate_request(&cfg.mtls_url, &ca_cert).await?;
    report.assert_ok(
        "dedicated [mtls].listen sends TLS 1.3 CertificateRequest handshake frame",
        mtls_saw_cert_req,
        "mtls listener did not request a client certificate",
    )?;

    let jwks_resp = public_client
        .get(&cfg.public_url, "/oauth2/jwks", &[])
        .await?;
    let server_keys = parse_server_jwks(&jwks_resp.json()?)?;

    // -------------------------------------------------------------------------
    // Phase 2: RFC 8707 Resource Indicators narrowing across PAR, authorize, token
    // -------------------------------------------------------------------------
    let cc_single = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
                ("resource", "https://orders.example.test"),
            ]),
            &[basic_auth("resource-service", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8707 client_credentials single resource narrows aud cleanly",
        cc_single.status == StatusCode::OK,
        &format!("status={}", cc_single.status),
    )?;
    let cc_single_at = cc_single.json()?["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_owned();
    let cc_verified =
        VerifiedAccessToken::verify(&cc_single_at, &issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify narrowed at+jwt: {e}"))?;
    let cc_auds: Vec<&str> = cc_verified.audience().entries().collect();
    report.assert_ok(
        "RFC 8707 narrowed access token carries exact single target audience",
        cc_auds == vec!["https://orders.example.test"],
        &format!("aud={cc_auds:?}"),
    )?;

    let cc_multi = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
                ("resource", "https://orders.example.test"),
                ("resource", "https://billing.example.test"),
            ]),
            &[basic_auth("resource-service", CONF_SECRET)],
        )
        .await?;
    let cc_multi_at = cc_multi.json()?["access_token"]
        .as_str()
        .ok_or("missing multi-resource access_token")?
        .to_owned();
    let cc_multi_verified =
        VerifiedAccessToken::verify(&cc_multi_at, &issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify multi-resource at+jwt: {e}"))?;
    let mut multi_auds: Vec<&str> = cc_multi_verified.audience().entries().collect();
    multi_auds.sort_unstable();
    report.assert_ok(
        "RFC 8707 repeated resource parameters include both narrowed audiences",
        multi_auds
            == vec![
                "https://billing.example.test",
                "https://orders.example.test",
            ],
        &format!("aud={multi_auds:?}"),
    )?;

    for (label, bad_body) in [
        (
            "unregistered resource",
            form_encode(&[
                ("grant_type", "client_credentials"),
                ("resource", "https://evil.example.test"),
            ]),
        ),
        (
            "fragment resource",
            form_encode(&[
                ("grant_type", "client_credentials"),
                ("resource", "https://orders.example.test#frag"),
            ]),
        ),
        (
            "empty repeated resource",
            String::from(
                "grant_type=client_credentials&resource=https%3A%2F%2Forders.example.test&resource=",
            ),
        ),
    ] {
        let bad = public_client
            .post_form(
                &cfg.public_url,
                "/oauth2/token",
                &bad_body,
                &[basic_auth("resource-service", CONF_SECRET)],
            )
            .await?;
        let err_code = bad
            .json()
            .ok()
            .and_then(|v| v["error"].as_str().map(ToOwned::to_owned));
        report.assert_ok(
            &format!("RFC 8707 refuses {label} with invalid_target"),
            bad.status == StatusCode::BAD_REQUEST && err_code.as_deref() == Some("invalid_target"),
            &format!("status={} error={err_code:?}", bad.status),
        )?;
    }

    // PAR + authorization_code with narrowed resource.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    let par_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/par",
            &form_encode(&[
                ("response_type", "code"),
                ("client_id", "resource-interactive"),
                ("redirect_uri", "https://127.0.0.1:5174/callback"),
                ("scope", "openid profile email orders:read orders:write"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("resource", "https://orders.example.test"),
            ]),
            &[basic_auth("resource-interactive", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8707 PAR accepts narrowed resource indicator",
        par_resp.status == StatusCode::CREATED,
        &format!("status={}", par_resp.status),
    )?;
    let par_uri = par_resp.json()?["request_uri"]
        .as_str()
        .ok_or("missing request_uri")?
        .to_owned();
    report.assert_ok(
        "PAR returned canonical urn:ietf:params:oauth:request_uri handle",
        par_uri.starts_with(PAR_REQUEST_URI_PREFIX),
        &format!("request_uri={par_uri}"),
    )?;
    let par_code = complete_authorize_flow(
        &public_client,
        &cfg.public_url,
        &format!(
            "/oauth2/authorize?client_id=resource-interactive&request_uri={}",
            percent_encode(&par_uri)
        ),
    )
    .await?;
    let par_tok = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "authorization_code"),
                ("code", &par_code),
                ("redirect_uri", "https://127.0.0.1:5174/callback"),
                ("code_verifier", verifier),
            ]),
            &[basic_auth("resource-interactive", CONF_SECRET)],
        )
        .await?;
    let par_tok_json = par_tok.json()?;
    let par_at = par_tok_json["access_token"]
        .as_str()
        .ok_or("missing PAR access_token")?
        .to_owned();
    let par_verified = VerifiedAccessToken::verify(&par_at, &issuer, &server_keys, now_timestamp())
        .map_err(|e| format!("verify PAR at+jwt: {e}"))?;
    let par_auds: Vec<&str> = par_verified.audience().entries().collect();
    report.assert_ok(
        "RFC 8707 resource indicator persists through PAR and ParkedRequest into access token aud",
        par_auds == vec!["https://orders.example.test"],
        &format!("aud={par_auds:?}"),
    )?;

    // Direct GET /oauth2/authorize with resource narrowing (also produces human
    // access token for Phase 5 RFC 8693 token exchange!).
    let direct_code = complete_authorize_flow(
        &public_client,
        &cfg.public_url,
        &format!(
            "/oauth2/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", "resource-direct"),
                ("redirect_uri", "https://127.0.0.1:5174/callback"),
                ("scope", "openid profile email orders:read orders:write"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("resource", "https://orders.example.test"),
            ])
        ),
    )
    .await?;
    let direct_tok = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "authorization_code"),
                ("code", &direct_code),
                ("redirect_uri", "https://127.0.0.1:5174/callback"),
                ("code_verifier", verifier),
            ]),
            &[basic_auth("resource-direct", CONF_SECRET)],
        )
        .await?;
    let human_access_token = direct_tok.json()?["access_token"]
        .as_str()
        .ok_or("missing direct access_token")?
        .to_owned();
    let direct_verified =
        VerifiedAccessToken::verify(&human_access_token, &issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify direct at+jwt: {e}"))?;
    let direct_auds: Vec<&str> = direct_verified.audience().entries().collect();
    report.assert_ok(
        "RFC 8707 direct /oauth2/authorize resource indicator narrows access token aud",
        direct_auds == vec!["https://orders.example.test"],
        &format!("aud={direct_auds:?}"),
    )?;

    // -------------------------------------------------------------------------
    // Phase 3: RFC 8705 mTLS (PKI, SPIFFE isolation, self-signed, cnf.x5t#S256)
    // -------------------------------------------------------------------------
    let pki_tok = pki_mtls
        .post_form(
            &cfg.mtls_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("client_id", "mtls-pki-worker"),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "RFC 8705 PKI tls_client_auth authenticates on [mtls] listener",
        pki_tok.status == StatusCode::OK,
        &format!("status={}", pki_tok.status),
    )?;
    let pki_at = pki_tok.json()?["access_token"]
        .as_str()
        .ok_or("missing PKI access_token")?
        .to_owned();
    let pki_payload = decode_jwt_payload(&pki_at)?;
    report.assert_ok(
        "RFC 8705 PKI mTLS access token carries cnf.x5t#S256 matching leaf certificate",
        pki_payload["cnf"]["x5t#S256"].as_str() == Some(pki_tp.as_str()),
        &format!("cnf={}", pki_payload["cnf"]),
    )?;

    let introspect_pki = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/introspect",
            &form_encode(&[("token", &pki_at), ("token_type_hint", "access_token")]),
            &[basic_auth("resource-service", CONF_SECRET)],
        )
        .await?;
    let introspect_pki_json = introspect_pki.json()?;
    report.assert_ok(
        "RFC 8705 /oauth2/introspect reports active=true and exact cnf.x5t#S256",
        introspect_pki_json["active"].as_bool() == Some(true)
            && introspect_pki_json["cnf"]["x5t#S256"].as_str() == Some(pki_tp.as_str()),
        &format!("introspect={introspect_pki_json}"),
    )?;

    // SPIFFE prod.example trust domain authentication succeeds.
    let spiffe_tok = spiffe_prod_mtls
        .post_form(
            &cfg.mtls_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("client_id", "mtls-spiffe-worker"),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "RFC 8705 SPIFFE tls_client_auth succeeds for matching prod.example trust-domain bundle",
        spiffe_tok.status == StatusCode::OK,
        &format!("status={}", spiffe_tok.status),
    )?;
    let spiffe_at = spiffe_tok.json()?["access_token"]
        .as_str()
        .ok_or("missing SPIFFE access_token")?
        .to_owned();
    let spiffe_payload = decode_jwt_payload(&spiffe_at)?;
    report.assert_ok(
        "SPIFFE mTLS access token carries exact cnf.x5t#S256 thumbprint",
        spiffe_payload["cnf"]["x5t#S256"].as_str() == Some(spiffe_prod_tp.as_str()),
        &format!("cnf={}", spiffe_payload["cnf"]),
    )?;

    // Cross-trust-domain SPIFFE spoofing (staging.example CA claiming prod.example) MUST fail!
    let rogue_res = spiffe_rogue_mtls
        .post_form(
            &cfg.mtls_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("client_id", "mtls-spiffe-worker"),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await;
    let rogue_refused = match &rogue_res {
        Err(_) => true,
        Ok(resp) => {
            resp.status == StatusCode::UNAUTHORIZED || resp.status == StatusCode::BAD_REQUEST
        }
    };
    report.assert_ok(
        "cross-trust-domain SPIFFE spoofing (staging.example CA claiming prod.example) fails closed",
        rogue_refused,
        &format!(
            "result={}",
            match &rogue_res {
                Ok(r) => format!("status={}", r.status),
                Err(e) => format!("tls_err={e}"),
            }
        ),
    )?;

    // Self-signed mTLS pinned thumbprint match + unpinned cert refusal.
    let ss_tok = self_signed_mtls
        .post_form(
            &cfg.mtls_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("client_id", "mtls-selfsigned-worker"),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "RFC 8705 self_signed_tls_client_auth succeeds with pinned thumbprint",
        ss_tok.status == StatusCode::OK,
        &format!("status={}", ss_tok.status),
    )?;
    let ss_payload = decode_jwt_payload(
        ss_tok.json()?["access_token"]
            .as_str()
            .ok_or("missing self-signed access_token")?,
    )?;
    report.assert_ok(
        "self-signed mTLS access token carries pinned cnf.x5t#S256",
        ss_payload["cnf"]["x5t#S256"].as_str() == Some(self_signed_tp.as_str()),
        &format!("cnf={}", ss_payload["cnf"]),
    )?;

    let wrong_ss = wrong_self_signed_mtls
        .post_form(
            &cfg.mtls_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("client_id", "mtls-selfsigned-worker"),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await;
    let wrong_ss_refused = match &wrong_ss {
        Err(_) => true,
        Ok(resp) => {
            resp.status == StatusCode::UNAUTHORIZED || resp.status == StatusCode::BAD_REQUEST
        }
    };
    report.assert_ok(
        "RFC 8705 self_signed_tls_client_auth refuses unpinned client certificate",
        wrong_ss_refused,
        "unpinned self-signed client certificate was accepted",
    )?;

    // Certificate-bound /oauth2/userinfo check: interactive code redeemed over mTLS.
    let mtls_code = complete_authorize_flow(
        &public_client,
        &cfg.public_url,
        &format!(
            "/oauth2/authorize?{}",
            form_encode(&[
                ("response_type", "code"),
                ("client_id", "mtls-oidc-client"),
                ("redirect_uri", "https://127.0.0.1:5174/callback"),
                ("scope", "openid profile email"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
        ),
    )
    .await?;
    let mtls_oidc_tok = pki_mtls
        .post_form(
            &cfg.mtls_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "authorization_code"),
                ("client_id", "mtls-oidc-client"),
                ("code", &mtls_code),
                ("redirect_uri", "https://127.0.0.1:5174/callback"),
                ("code_verifier", verifier),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "mTLS-bound interactive OIDC client redeems authorization code on [mtls] listener",
        mtls_oidc_tok.status == StatusCode::OK,
        &format!("status={}", mtls_oidc_tok.status),
    )?;
    let mtls_userinfo_at = mtls_oidc_tok.json()?["access_token"]
        .as_str()
        .ok_or("missing mTLS OIDC access_token")?
        .to_owned();
    let bearer_hdr = (AUTHORIZATION, format!("Bearer {mtls_userinfo_at}"));

    let ui_ok = pki_mtls
        .get(
            &cfg.mtls_url,
            "/oauth2/userinfo",
            std::slice::from_ref(&bearer_hdr),
        )
        .await?;
    report.assert_ok(
        "RFC 8705 /oauth2/userinfo succeeds with matching client certificate on [mtls]",
        ui_ok.status == StatusCode::OK && ui_ok.json()?["sub"].as_str() == Some("demo"),
        &format!("status={}", ui_ok.status),
    )?;
    let ui_no_cert = public_client
        .get(
            &cfg.public_url,
            "/oauth2/userinfo",
            std::slice::from_ref(&bearer_hdr),
        )
        .await?;
    report.assert_ok(
        "RFC 8705 /oauth2/userinfo refuses mTLS-bound token when client certificate is absent",
        ui_no_cert.status == StatusCode::UNAUTHORIZED,
        &format!("status={}", ui_no_cert.status),
    )?;
    let ui_wrong_cert = spiffe_prod_mtls
        .get(&cfg.mtls_url, "/oauth2/userinfo", &[bearer_hdr])
        .await?;
    report.assert_ok(
        "RFC 8705 /oauth2/userinfo refuses mTLS-bound token when client certificate mismatches cnf.x5t#S256",
        ui_wrong_cert.status == StatusCode::UNAUTHORIZED,
        &format!("status={}", ui_wrong_cert.status),
    )?;

    // -------------------------------------------------------------------------
    // Phase 4: RFC 7523 section 2.1 jwt-bearer (Static RSA, Live JWKS rotation,
    // cross-protocol typ confusion, and 3xx redirect refusal)
    // -------------------------------------------------------------------------
    let rsa_rs256_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_JWT_BEARER),
                ("assertion", &cfg.rs256_assertion),
                ("scope", "orders:read"),
                ("resource", "https://orders.example.test"),
            ]),
            &[basic_auth("jwt-bearer-conf", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 7523 jwt-bearer verifies static pinned RSA-2048 RS256 assertion for confidential client",
        rsa_rs256_resp.status == StatusCode::OK,
        &format!("status={}", rsa_rs256_resp.status),
    )?;
    let rsa_rs256_json = rsa_rs256_resp.json()?;
    let rsa_rs256_at = rsa_rs256_json["access_token"]
        .as_str()
        .ok_or("missing RS256 exchanged access_token")?;
    let rsa_rs256_verified =
        VerifiedAccessToken::verify(rsa_rs256_at, &issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify RS256 jwt-bearer at+jwt: {e}"))?;
    report.assert_ok(
        "RS256 jwt-bearer access token preserves external sub and omits refresh_token",
        rsa_rs256_verified.subject() == "system:serviceaccount:prod:rsa-worker"
            && rsa_rs256_json.get("refresh_token").is_none(),
        &format!("sub={}", rsa_rs256_verified.subject()),
    )?;

    // Secretless ClientAuth::FederatedJwt workload exchanging PS256 assertion.
    let ps256_body = form_encode(&[
        ("grant_type", GRANT_JWT_BEARER),
        ("client_id", "jwt-bearer-secretless"),
        ("assertion", &cfg.ps256_assertion),
        ("scope", "orders:read"),
        ("resource", "https://orders.example.test"),
    ]);
    let rsa_ps256_resp = public_client
        .post_form(&cfg.public_url, "/oauth2/token", &ps256_body, &[])
        .await?;
    report.assert_ok(
        "RFC 7523 secretless FederatedJwt workload verifies static pinned RSA-2048 PS256 assertion",
        rsa_ps256_resp.status == StatusCode::OK,
        &format!("status={}", rsa_ps256_resp.status),
    )?;
    let ps256_replay = public_client
        .post_form(&cfg.public_url, "/oauth2/token", &ps256_body, &[])
        .await?;
    report.assert_ok(
        "RFC 7523 jwt-bearer refuses replayed external assertion",
        ps256_replay.status == StatusCode::BAD_REQUEST,
        &format!("status={}", ps256_replay.status),
    )?;

    // Live TLS 1.3 h2 JWKS fetch + mid-flight key rotation.
    let live_iss = format!("https://{}", cfg.mock_jwks_listen);
    let now_s = now_epoch_secs();
    let live_k1_assertion = sign_es256_jwt(
        &ext_k1,
        &json!({"alg": "ES256", "kid": "ext-rot-k1", "typ": "JWT"}),
        &json!({
            "iss": live_iss,
            "sub": "system:serviceaccount:prod:live-worker",
            "aud": cfg.issuer,
            "jti": "live-rot-1",
            "iat": now_s - 5,
            "exp": now_s + 240,
        }),
    );
    let live_resp_1 = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_JWT_BEARER),
                ("client_id", "jwt-bearer-live"),
                ("assertion", &live_k1_assertion),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "live TLS 1.3 h2 JWKS fetch verifies initial ES256 key (ext-rot-k1)",
        live_resp_1.status == StatusCode::OK && mock_state.jwks_hits.load(Ordering::SeqCst) >= 1,
        &format!(
            "status={} jwks_hits={}",
            live_resp_1.status,
            mock_state.jwks_hits.load(Ordering::SeqCst)
        ),
    )?;

    // Rotate mock JWKS server to Ed25519 key (ext-rot-k2) and wait past cooldown.
    {
        let mut guard = mock_state.jwks_json.write().expect("mock JWKS lock");
        *guard = jwks_v2;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;

    let live_k2_assertion = sign_ed25519_jwt(
        &ext_k2,
        &json!({"alg": "Ed25519", "kid": "ext-rot-k2", "typ": "JWT"}),
        &json!({
            "iss": live_iss,
            "sub": "system:serviceaccount:prod:live-worker",
            "aud": cfg.issuer,
            "jti": "live-rot-2",
            "iat": now_s,
            "exp": now_s + 240,
        }),
    );
    let live_resp_2 = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_JWT_BEARER),
                ("client_id", "jwt-bearer-live"),
                ("assertion", &live_k2_assertion),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "mid-flight external JWKS rotation triggers RefreshOnUnknownKey and verifies Ed25519 key (ext-rot-k2)",
        live_resp_2.status == StatusCode::OK && mock_state.jwks_hits.load(Ordering::SeqCst) >= 2,
        &format!(
            "status={} jwks_hits={}",
            live_resp_2.status,
            mock_state.jwks_hits.load(Ordering::SeqCst)
        ),
    )?;

    // Cross-protocol JWT `typ` confusion refusal across all 4 forbidden types.
    for (idx, bad_typ) in [
        "at+jwt",
        "dpop+jwt",
        "client-authentication+jwt",
        "secevent+jwt",
    ]
    .iter()
    .enumerate()
    {
        let confused = sign_ed25519_jwt(
            &ext_k2,
            &json!({"alg": "Ed25519", "kid": "ext-rot-k2", "typ": bad_typ}),
            &json!({
                "iss": live_iss,
                "sub": "system:serviceaccount:prod:live-worker",
                "aud": cfg.issuer,
                "jti": format!("live-cross-typ-{idx}"),
                "iat": now_s,
                "exp": now_s + 240,
            }),
        );
        let res = public_client
            .post_form(
                &cfg.public_url,
                "/oauth2/token",
                &form_encode(&[
                    ("grant_type", GRANT_JWT_BEARER),
                    ("client_id", "jwt-bearer-live"),
                    ("assertion", &confused),
                    ("scope", "orders:read"),
                ]),
                &[],
            )
            .await?;
        report.assert_ok(
            &format!("cross-protocol typ={bad_typ} refused on jwt-bearer"),
            res.status == StatusCode::BAD_REQUEST,
            &format!("status={}", res.status),
        )?;
    }

    // 3xx redirect refusal on outbound JWKS fetch.
    let redirect_assertion = sign_ed25519_jwt(
        &ext_k2,
        &json!({"alg": "Ed25519", "kid": "ext-rot-k2", "typ": "JWT"}),
        &json!({
            "iss": "https://redirect.external.example",
            "sub": "system:serviceaccount:prod:redirect-worker",
            "aud": cfg.issuer,
            "jti": "live-redirect-1",
            "iat": now_s,
            "exp": now_s + 240,
        }),
    );
    let redirect_res = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_JWT_BEARER),
                ("assertion", &redirect_assertion),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("jwt-bearer-conf", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "outbound external JWKS fetch refuses 3xx redirect (SSRF guard)",
        redirect_res.status != StatusCode::OK
            && mock_state.redirect_hits.load(Ordering::SeqCst) >= 1,
        &format!(
            "status={} redirect_hits={}",
            redirect_res.status,
            mock_state.redirect_hits.load(Ordering::SeqCst)
        ),
    )?;

    // -------------------------------------------------------------------------
    // Phase 5: RFC 8693 Token Exchange (delegation-only)
    // -------------------------------------------------------------------------
    let ex1_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", &human_access_token),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
                ("scope", "orders:read"),
                ("resource", "https://orders.example.test"),
            ]),
            &[basic_auth("delegate-hop1", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8693 hop-1 token exchange succeeds for delegation workload",
        ex1_resp.status == StatusCode::OK,
        &format!("status={}", ex1_resp.status),
    )?;
    let ex1_json = ex1_resp.json()?;
    let ex1_at = ex1_json["access_token"]
        .as_str()
        .ok_or("missing hop-1 exchanged access_token")?
        .to_owned();
    let ex1_payload = decode_jwt_payload(&ex1_at)?;
    let ex1_ttl =
        ex1_payload["exp"].as_i64().unwrap_or(0) - ex1_payload["iat"].as_i64().unwrap_or(0);
    report.assert_ok(
        "RFC 8693 hop-1 preserves sub=demo, sets act.sub=delegate-hop1, narrows scope/aud, caps TTL <= 60s, and omits refresh_token",
        ex1_json["issued_token_type"].as_str() == Some(TOKEN_TYPE_ACCESS_TOKEN)
            && ex1_json.get("refresh_token").is_none()
            && ex1_payload["sub"].as_str() == Some("demo")
            && ex1_payload["act"]["sub"].as_str() == Some("delegate-hop1")
            && ex1_payload["scope"].as_str() == Some("orders:read")
            && ex1_payload["aud"].as_str() == Some("https://orders.example.test")
            && (1..=60).contains(&ex1_ttl),
        &format!("payload={ex1_payload}"),
    )?;

    // Scope escalation refusal on token exchange.
    let esc_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", &ex1_at),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
                ("scope", "orders:read orders:write"),
            ]),
            &[basic_auth("delegate-hop2", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8693 refuses scope escalation beyond subject_token scope",
        esc_resp.status == StatusCode::BAD_REQUEST
            && esc_resp
                .json()
                .ok()
                .and_then(|v| v["error"].as_str().map(ToOwned::to_owned))
                .as_deref()
                == Some("invalid_scope"),
        &format!("status={}", esc_resp.status),
    )?;

    // Hop-2 nested act chain.
    let ex2_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", &ex1_at),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("delegate-hop2", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8693 hop-2 nested delegation exchange succeeds",
        ex2_resp.status == StatusCode::OK,
        &format!("status={}", ex2_resp.status),
    )?;
    let ex2_at = ex2_resp.json()?["access_token"]
        .as_str()
        .ok_or("missing hop-2 access_token")?
        .to_owned();
    let ex2_payload = decode_jwt_payload(&ex2_at)?;
    report.assert_ok(
        "RFC 8693 hop-2 nests act chain (delegate-hop2 -> delegate-hop1) while preserving sub=demo",
        ex2_payload["sub"].as_str() == Some("demo")
            && ex2_payload["act"]["sub"].as_str() == Some("delegate-hop2")
            && ex2_payload["act"]["act"]["sub"].as_str() == Some("delegate-hop1"),
        &format!("act={}", ex2_payload["act"]),
    )?;

    // Exceeding max_actor_depth (policy cap = 2) fails closed.
    let ex3_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", &ex2_at),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("delegate-hop2", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8693 refuses delegation chain exceeding max_actor_depth",
        ex3_resp.status == StatusCode::BAD_REQUEST,
        &format!("status={}", ex3_resp.status),
    )?;

    // Revoke human access token, then confirm RFC 8693 refuses the revoked internal subject_token.
    let rev_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/revoke",
            &form_encode(&[
                ("token", &human_access_token),
                ("token_type_hint", "access_token"),
            ]),
            &[basic_auth("resource-direct", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "revoking original human access token returns 200 OK",
        rev_resp.status == StatusCode::OK,
        &format!("status={}", rev_resp.status),
    )?;
    let ex_revoked = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", &human_access_token),
                ("subject_token_type", TOKEN_TYPE_ACCESS_TOKEN),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("delegate-hop1", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "RFC 8693 refuses revoked internal access token as subject_token",
        ex_revoked.status == StatusCode::BAD_REQUEST,
        &format!("status={}", ex_revoked.status),
    )?;

    // -------------------------------------------------------------------------
    // Phase 6: NHI lifecycle governance (suspend + atomic revoke, ephemeral
    // expiry, expired JWK exp, and post-auth per-client quota)
    // -------------------------------------------------------------------------
    let susp_tok = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("suspendable-worker", CONF_SECRET)],
        )
        .await?;
    let susp_at = susp_tok.json()?["access_token"]
        .as_str()
        .ok_or("missing suspendable-worker access_token")?
        .to_owned();
    let susp_active_before = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/introspect",
            &form_encode(&[("token", &susp_at)]),
            &[basic_auth("resource-service", CONF_SECRET)],
        )
        .await?
        .json()?;
    report.assert_ok(
        "suspendable-worker token is active prior to suspension",
        susp_active_before["active"].as_bool() == Some(true),
        &format!("introspect={susp_active_before}"),
    )?;

    let suspend_resp = public_client
        .admin_json(
            &cfg.admin_url,
            Method::PUT,
            "/admin/v1/clients/suspendable-worker/status",
            &cfg.admin_token,
            Some(&json!({"status": "suspended"})),
        )
        .await?;
    let suspend_json = suspend_resp.json()?;
    report.assert_ok(
        "PUT /admin/v1/clients/{id}/status suspends client and revokes active grants atomically",
        suspend_resp.status == StatusCode::OK
            && suspend_json["status"].as_str() == Some("suspended")
            && suspend_json["revoked_grants"].as_u64().unwrap_or(0) >= 1,
        &format!("status={} body={suspend_json}", suspend_resp.status),
    )?;

    let susp_active_after = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/introspect",
            &form_encode(&[("token", &susp_at)]),
            &[basic_auth("resource-service", CONF_SECRET)],
        )
        .await?
        .json()?;
    report.assert_ok(
        "suspended client previously active token reports active=false immediately",
        susp_active_after["active"].as_bool() == Some(false),
        &format!("introspect={susp_active_after}"),
    )?;

    let susp_blocked = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("suspendable-worker", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "suspended client fails closed on new token requests",
        susp_blocked.status == StatusCode::UNAUTHORIZED
            || susp_blocked.status == StatusCode::BAD_REQUEST,
        &format!("status={}", susp_blocked.status),
    )?;

    let reactivate_resp = public_client
        .admin_json(
            &cfg.admin_url,
            Method::PUT,
            "/admin/v1/clients/suspendable-worker/status",
            &cfg.admin_token,
            Some(&json!({"status": "active"})),
        )
        .await?;
    report.assert_ok(
        "reactivating suspended client restores active status",
        reactivate_resp.status == StatusCode::OK,
        &format!("status={}", reactivate_resp.status),
    )?;

    // Expired ephemeral client fails closed.
    let expired_client_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("expired-ephemeral-worker", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "expired ephemeral client fails closed on token request",
        expired_client_resp.status == StatusCode::UNAUTHORIZED
            || expired_client_resp.status == StatusCode::BAD_REQUEST,
        &format!("status={}", expired_client_resp.status),
    )?;

    // Expired JWK `exp` fails closed on private_key_jwt.
    let expired_jwk_sk = Es256SigningKey::from_scalar([0x77; 32]).expect("valid scalar");
    let expired_jwk_assertion = sign_es256_jwt(
        &expired_jwk_sk,
        &json!({"alg": "ES256", "kid": "expired-jwk-1", "typ": "client-authentication+jwt"}),
        &json!({
            "iss": "expired-jwk-worker",
            "sub": "expired-jwk-worker",
            "aud": cfg.issuer,
            "jti": "expired-jwk-check-1",
            "iat": now_s,
            "exp": now_s + 120,
        }),
    );
    let expired_jwk_resp = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
                ("client_assertion", &expired_jwk_assertion),
                ("scope", "orders:read"),
            ]),
            &[],
        )
        .await?;
    report.assert_ok(
        "client JWK past its exp timestamp fails closed on private_key_jwt authentication",
        expired_jwk_resp.status == StatusCode::UNAUTHORIZED
            || expired_jwk_resp.status == StatusCode::BAD_REQUEST,
        &format!("status={}", expired_jwk_resp.status),
    )?;

    // Post-auth per-client quota resists spoofed unauthenticated client_id bursts.
    let mut spoof_non_429 = true;
    for _ in 0..5 {
        let spoof = public_client
            .post_form(
                &cfg.public_url,
                "/oauth2/token",
                &form_encode(&[
                    ("grant_type", "client_credentials"),
                    ("scope", "orders:read"),
                ]),
                &[basic_auth("quota-worker", "wrong-secret-spoof")],
            )
            .await?;
        if spoof.status == StatusCode::TOO_MANY_REQUESTS || spoof.status == StatusCode::OK {
            spoof_non_429 = false;
        }
    }
    report.assert_ok(
        "unauthenticated spoofed client_id burst does not exhaust per-workload quota",
        spoof_non_429,
        "spoofed request returned 429 or 200",
    )?;
    let q1 = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("quota-worker", CONF_SECRET)],
        )
        .await?;
    let q2 = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("quota-worker", CONF_SECRET)],
        )
        .await?;
    let q3 = public_client
        .post_form(
            &cfg.public_url,
            "/oauth2/token",
            &form_encode(&[
                ("grant_type", "client_credentials"),
                ("scope", "orders:read"),
            ]),
            &[basic_auth("quota-worker", CONF_SECRET)],
        )
        .await?;
    report.assert_ok(
        "post-auth per-client quota admits 2/min and rejects 3rd with HTTP 429 + Retry-After",
        q1.status == StatusCode::OK
            && q2.status == StatusCode::OK
            && q3.status == StatusCode::TOO_MANY_REQUESTS
            && q3.header(&RETRY_AFTER).is_some(),
        &format!(
            "q1={} q2={} q3={} retry_after={:?}",
            q1.status,
            q2.status,
            q3.status,
            q3.header(&RETRY_AFTER)
        ),
    )?;

    // -------------------------------------------------------------------------
    // Phase 7: /admin/v1/trusted-issuers CRUD
    // -------------------------------------------------------------------------
    let es256_pem = fs::read_to_string(&cfg.es256_key_path)
        .map_err(|e| format!("read {}: {e}", cfg.es256_key_path.display()))?;
    let sample_es256 =
        Es256SigningKey::from_pkcs8_pem(&es256_pem).map_err(|e| format!("parse es256 key: {e}"))?;
    let (sx, sy) = sample_es256.public_key().coordinates();
    let crud_jwks = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(sx),
            "y": URL_SAFE_NO_PAD.encode(sy),
            "use": "sig",
            "alg": "ES256",
            "kid": "crud-k1",
        }]
    });

    let create_issuer = public_client
        .admin_json(
            &cfg.admin_url,
            Method::POST,
            "/admin/v1/trusted-issuers",
            &cfg.admin_token,
            Some(&json!({
                "id": "crud-test-idp",
                "issuer_url": "https://crud.external.example",
                "static_jwks": crud_jwks,
                "allowed_algorithms": ["ES256"],
                "accepted_audiences": ["https://crud.audience.example"],
                "allowed_grants": ["jwt_bearer"],
                "allowed_scopes": ["orders:read"],
                "subject_rules": [{"kind": "prefix", "value": "system:serviceaccount:crud:"}],
                "replay_policy": "enforce_if_jti_present",
                "max_token_age_seconds": 300,
                "enabled": true,
            })),
        )
        .await?;
    report.assert_ok(
        "POST /admin/v1/trusted-issuers creates trusted issuer (201 Created)",
        create_issuer.status == StatusCode::CREATED,
        &format!("status={}", create_issuer.status),
    )?;

    let list_issuers = public_client
        .admin_json(
            &cfg.admin_url,
            Method::GET,
            "/admin/v1/trusted-issuers",
            &cfg.admin_token,
            None,
        )
        .await?;
    let list_text = String::from_utf8_lossy(&list_issuers.body);
    report.assert_ok(
        "GET /admin/v1/trusted-issuers lists newly created issuer",
        list_issuers.status == StatusCode::OK && list_text.contains("crud-test-idp"),
        &format!("status={}", list_issuers.status),
    )?;

    let get_issuer = public_client
        .admin_json(
            &cfg.admin_url,
            Method::GET,
            "/admin/v1/trusted-issuers/crud-test-idp",
            &cfg.admin_token,
            None,
        )
        .await?;
    report.assert_ok(
        "GET /admin/v1/trusted-issuers/{id} retrieves created issuer",
        get_issuer.status == StatusCode::OK
            && get_issuer.json()?["id"].as_str() == Some("crud-test-idp"),
        &format!("status={}", get_issuer.status),
    )?;

    let update_issuer = public_client
        .admin_json(
            &cfg.admin_url,
            Method::PUT,
            "/admin/v1/trusted-issuers/crud-test-idp",
            &cfg.admin_token,
            Some(&json!({
                "id": "crud-test-idp",
                "issuer_url": "https://crud.external.example",
                "static_jwks": crud_jwks,
                "allowed_algorithms": ["ES256"],
                "accepted_audiences": ["https://crud.audience.example"],
                "allowed_grants": ["jwt_bearer"],
                "allowed_scopes": ["orders:read"],
                "subject_rules": [{"kind": "exact", "value": "system:serviceaccount:crud:one"}],
                "replay_policy": "require_unique_jti",
                "max_token_age_seconds": 600,
                "enabled": false,
            })),
        )
        .await?;
    report.assert_ok(
        "PUT /admin/v1/trusted-issuers/{id} updates issuer policy",
        update_issuer.status == StatusCode::OK
            && update_issuer.json()?["enabled"].as_bool() == Some(false),
        &format!("status={}", update_issuer.status),
    )?;

    let delete_issuer = public_client
        .admin_json(
            &cfg.admin_url,
            Method::DELETE,
            "/admin/v1/trusted-issuers/crud-test-idp",
            &cfg.admin_token,
            None,
        )
        .await?;
    let get_deleted = public_client
        .admin_json(
            &cfg.admin_url,
            Method::GET,
            "/admin/v1/trusted-issuers/crud-test-idp",
            &cfg.admin_token,
            None,
        )
        .await?;
    report.assert_ok(
        "DELETE /admin/v1/trusted-issuers/{id} removes issuer cleanly (204 -> 404)",
        delete_issuer.status == StatusCode::NO_CONTENT
            && get_deleted.status == StatusCode::NOT_FOUND,
        &format!(
            "delete={} get_after={}",
            delete_issuer.status, get_deleted.status
        ),
    )?;

    mock_handle.abort();
    Ok(report.assertions)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use carozo_crypto::RsaVerifyingKey;
    use serde_json::Value;

    use super::mint_rsa2048_assertions;

    #[test]
    fn mint_rsa2048_assertions_produces_verifiable_rs256_and_ps256_tokens() {
        let minted = mint_rsa2048_assertions(
            "https://k8s-static.external.example",
            "https://127.0.0.1:8443",
            "system:serviceaccount:prod:rsa-worker",
            1_800_000_000,
        )
        .expect("ephemeral RSA-2048 assertions mint cleanly");

        let jwks: Value =
            serde_json::from_str(&minted.static_jwks_json).expect("static JWKS parses as JSON");
        let key_obj = &jwks["keys"][0];
        assert_eq!(key_obj["kty"], "RSA");
        assert_eq!(key_obj["kid"], "k8s-rsa-1");
        let n = URL_SAFE_NO_PAD
            .decode(key_obj["n"].as_str().expect("n string"))
            .expect("n decodes");
        let e = URL_SAFE_NO_PAD
            .decode(key_obj["e"].as_str().expect("e string"))
            .expect("e decodes");
        let verifying =
            RsaVerifyingKey::from_components_be(&n, &e).expect("RSA verifying key constructs");

        let (rs_input, rs_sig_b64) = minted
            .rs256_assertion
            .rsplit_once('.')
            .expect("RS256 compact JWT has signature");
        let rs_sig = URL_SAFE_NO_PAD
            .decode(rs_sig_b64)
            .expect("RS256 signature decodes");
        assert!(verifying.verify_rs256(rs_input.as_bytes(), &rs_sig));

        let (ps_input, ps_sig_b64) = minted
            .ps256_assertion
            .rsplit_once('.')
            .expect("PS256 compact JWT has signature");
        let ps_sig = URL_SAFE_NO_PAD
            .decode(ps_sig_b64)
            .expect("PS256 signature decodes");
        assert!(verifying.verify_ps256(ps_input.as_bytes(), &ps_sig));
    }
}
