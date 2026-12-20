//! Service-account `private_key_jwt`, Pushed Authorization Request (PAR), and
//! DPoP sender-binding verification suite.
//!
//! Provides two entry points:
//! - [`run_single`]: drives the positive and negative security suite against
//!   one `persica-server` instance (in-memory or PostgreSQL 18).
//! - [`run_replicas`]: drives two independent stateless `persica-server`
//!   replicas sharing one PostgreSQL 18 database and one `[dpop].nonce_secret`,
//!   proving cross-replica `DPoP-Nonce` verification, cross-replica
//!   `private_key_jwt` and DPoP `jti` replay rejection, cross-replica PAR
//!   parking and single-use consumption, cross-replica live client JWKS
//!   rotation, and timed HTTP/2 burst latency across both replicas.
//!
//! # Security Invariant
//!
//! Trusts only the CA certificate passed by the caller, follows zero redirects
//! automatically, verifies issued access tokens with
//! [`carozo::VerifiedAccessToken::verify`], and omits raw tokens, cookies, and
//! secrets from returned error strings.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, Issuer, KeyId, PAR_REQUEST_URI_PREFIX, PublicKey,
    PublicKeySet, Timestamp, VerifiedAccessToken, compute_ath,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey, sha256};
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, LOCATION, SET_COOKIE,
    WWW_AUTHENTICATE,
};
use http::{Method, StatusCode};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::scan;
use crate::url::Url;
use crate::wire::{self, Request, Response};

mod resource;

const PUBLIC_CLIENT: &str = "sample-app";
const PUBLIC_REDIRECT: &str = "http://127.0.0.1:5173/callback";
const CONF_CLIENT: &str = "sample-confidential";
const CONF_SECRET: &str = "sample-confidential-secret-for-development";
const SERVICE_CLIENT: &str = "sample-service";
const PAR_CLIENT: &str = "sample-par-client";
const PAR_REDIRECT: &str = "https://127.0.0.1:5174/callback";
const ES256_KID: &str = "sample-service-es256-1";
const ED25519_KID: &str = "sample-service-ed25519-1";
const DEMO_USER: &str = "demo";
const DEMO_PASS: &str = "demo-password-for-development";
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";
const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE_HEADER: HeaderName = HeaderName::from_static("dpop-nonce");

/// Configuration for verifying service-account authentication, PAR, and DPoP
/// against a single `persica-server` instance.
///
/// # Security Invariant
///
/// Supplies explicit CA trust, administrative token, and client signing keys so
/// the suite reads no ambient credentials or system trust stores.
#[derive(Clone, Copy, Debug)]
pub struct SingleConfig<'a> {
    /// The public listener origin URL.
    pub public_base: &'a str,
    /// The isolated administrative listener origin URL.
    pub admin_base: &'a str,
    /// The expected issuer identifier published by the server.
    pub issuer: &'a str,
    /// Path to the PEM-encoded CA certificate trusted for TLS 1.3 connections.
    pub ca_cert: &'a Path,
    /// Administrative Bearer token accepted by the `[admin]` listener.
    pub admin_token: &'a str,
    /// Path to the PKCS#8 PEM ES256 signing key of the service client.
    pub es256_key: &'a Path,
    /// Path to the PKCS#8 PEM Ed25519 signing key of the service client.
    pub ed25519_key: &'a Path,
    /// Optional PAR request URI lifetime in seconds used to verify expiry.
    pub par_ttl_secs: Option<u64>,
}

/// Configuration for verifying cross-replica PAR, DPoP nonce, replay
/// protection, and JWKS rotation across two stateless `persica-server`
/// instances sharing PostgreSQL 18.
///
/// # Security Invariant
///
/// Binds both replicas to one explicit CA certificate, one shared issuer
/// identifier, and one administrative Bearer token.
#[derive(Clone, Copy, Debug)]
pub struct ReplicasConfig<'a> {
    /// The public listener origin URL of replica A.
    pub replica_a_public: &'a str,
    /// The administrative listener origin URL of replica A.
    pub replica_a_admin: &'a str,
    /// The public listener origin URL of replica B.
    pub replica_b_public: &'a str,
    /// The administrative listener origin URL of replica B.
    pub replica_b_admin: &'a str,
    /// The shared issuer identifier published by both replicas.
    pub issuer: &'a str,
    /// Path to the PEM-encoded CA certificate trusted for TLS 1.3 connections.
    pub ca_cert: &'a Path,
    /// Administrative Bearer token accepted by both `[admin]` listeners.
    pub admin_token: &'a str,
    /// Path to the PKCS#8 PEM ES256 signing key of the service client.
    pub es256_key: &'a Path,
    /// Path to the PKCS#8 PEM Ed25519 signing key of the service client.
    pub ed25519_key: &'a Path,
    /// Number of token-endpoint burst requests alternating across replicas.
    pub token_burst: usize,
    /// Number of PAR-endpoint burst requests alternating across replicas.
    pub par_burst: usize,
}

/// Runs the single-instance service-account, PAR, and DPoP verification suite.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Trusts only `cfg.ca_cert`, verifies issued access tokens with
/// [`carozo::VerifiedAccessToken::verify`], and checks every negative refusal
/// condition for `private_key_jwt`, PAR, and DPoP.
///
/// # Errors
///
/// Returns an error string when key loading fails or when any protocol,
/// replay, binding, or administrative assertion fails.
pub fn run_single(cfg: &SingleConfig<'_>) -> Result<usize, String> {
    let normalized = SingleConfig {
        public_base: cfg.public_base.trim_end_matches('/'),
        admin_base: cfg.admin_base.trim_end_matches('/'),
        issuer: cfg.issuer.trim_end_matches('/'),
        ca_cert: cfg.ca_cert,
        admin_token: cfg.admin_token,
        es256_key: cfg.es256_key,
        ed25519_key: cfg.ed25519_key,
        par_ttl_secs: cfg.par_ttl_secs,
    };
    let mut report = Report::new();
    run_single_inner(&mut report, &normalized)?;
    Ok(report.assertions)
}

/// Runs the two-replica stateless PostgreSQL 18 verification suite and burst
/// latency checks.
///
/// Returns the total number of passing assertions on success.
///
/// # Security Invariant
///
/// Verifies cross-replica `DPoP-Nonce` acceptance, cross-replica replay
/// refusal, cross-replica PAR single-use consumption, and live client JWKS
/// rotation while trusting only `cfg.ca_cert`.
///
/// # Errors
///
/// Returns an error string when key loading fails, when any cross-replica
/// invariant fails, or when any burst request returns an unexpected status.
pub fn run_replicas(cfg: &ReplicasConfig<'_>) -> Result<usize, String> {
    let normalized = ReplicasConfig {
        replica_a_public: cfg.replica_a_public.trim_end_matches('/'),
        replica_a_admin: cfg.replica_a_admin.trim_end_matches('/'),
        replica_b_public: cfg.replica_b_public.trim_end_matches('/'),
        replica_b_admin: cfg.replica_b_admin.trim_end_matches('/'),
        issuer: cfg.issuer.trim_end_matches('/'),
        ca_cert: cfg.ca_cert,
        admin_token: cfg.admin_token,
        es256_key: cfg.es256_key,
        ed25519_key: cfg.ed25519_key,
        token_burst: cfg.token_burst,
        par_burst: cfg.par_burst,
    };
    let mut report = Report::new();
    run_replicas_inner(&mut report, &normalized)?;
    Ok(report.assertions)
}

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

struct HttpEndpoint<'a> {
    base_url: &'a str,
    ca_cert: &'a Path,
}

impl<'a> HttpEndpoint<'a> {
    fn send(&self, path: &str, req: &Request) -> Result<Response, String> {
        let url = format!("{}{path}", self.base_url);
        wire::send(&url, Some(self.ca_cert), req).map_err(|e| format!("{url}: {e}"))
    }

    fn get(&self, path: &str, extra_headers: &[(HeaderName, String)]) -> Result<Response, String> {
        let mut req = Request::get();
        for (name, val) in extra_headers {
            req = req.with_header(
                name.clone(),
                HeaderValue::from_str(val).map_err(|e| format!("header {name}: {e}"))?,
            );
        }
        self.send(path, &req)
    }

    fn post_form(
        &self,
        path: &str,
        body: &str,
        extra_headers: &[(HeaderName, String)],
    ) -> Result<Response, String> {
        let mut req = Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM))
            .with_body(body.as_bytes().to_vec());
        for (name, val) in extra_headers {
            req = req.with_header(
                name.clone(),
                HeaderValue::from_str(val).map_err(|e| format!("header {name}: {e}"))?,
            );
        }
        self.send(path, &req)
    }

    fn admin_json(
        &self,
        method: Method,
        path: &str,
        admin_token: &str,
        body: Option<&Value>,
    ) -> Result<Response, String> {
        let mut req = Request::new(method).with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {admin_token}"))
                .map_err(|e| format!("admin token header: {e}"))?,
        );
        if let Some(payload) = body {
            req = req
                .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON))
                .with_body(serde_json::to_vec(payload).map_err(|e| format!("encode JSON: {e}"))?);
        }
        self.send(path, &req)
    }

    fn complete_authorize_path(
        &self,
        path: &str,
        session_cookie: Option<&str>,
    ) -> Result<(String, String, Vec<String>), String> {
        let mut headers = Vec::new();
        if let Some(sess) = session_cookie {
            headers.push((COOKIE, sess.to_owned()));
        }
        let page = self.get(path, &headers)?;
        if page.status() != StatusCode::OK {
            return Err(format!("GET {path} returned {}", page.status()));
        }
        let mut cookies = cookies_from(&page);
        let mut handle = scan::hidden_field(page.body(), "handle")
            .ok_or("missing hidden handle on authorize page")?
            .to_owned();

        if String::from_utf8_lossy(page.body()).contains("name=\"username\"") {
            let mut merged = cookies.clone();
            if let Some(sess) = session_cookie {
                merged.push(sess.to_owned());
            }
            let consent = self.post_form(
                "/oauth2/authorize",
                &format!("handle={handle}&username={DEMO_USER}&password={DEMO_PASS}"),
                &[(COOKIE, merged.join("; "))],
            )?;
            if consent.status() != StatusCode::OK {
                return Err(format!("sign-in POST returned {}", consent.status()));
            }
            cookies = cookies_from(&consent);
            handle = scan::hidden_field(consent.body(), "handle")
                .ok_or("missing hidden handle on consent page")?
                .to_owned();
        } else if let Some(sess) = session_cookie {
            cookies.push(sess.to_owned());
        }

        let approved = self.post_form(
            "/oauth2/authorize",
            &format!("handle={handle}&decision=approve"),
            &[(COOKIE, cookies.join("; "))],
        )?;
        if approved.status() != StatusCode::SEE_OTHER {
            return Err(format!("consent POST returned {}", approved.status()));
        }
        let location = approved
            .header(&LOCATION)
            .ok_or("missing Location after consent approval")?
            .to_owned();
        let code = scan::parameter(&location, "code")
            .ok_or_else(|| format!("missing code in redirect {location}"))?;
        Ok((code, location, cookies))
    }
}

struct PersistentH2 {
    authority: String,
    sender: h2::client::SendRequest<Bytes>,
}

impl PersistentH2 {
    async fn connect(base_url: &str, connector: &TlsConnector) -> Result<Self, String> {
        let parsed = Url::parse(base_url).ok_or_else(|| format!("invalid URL {base_url}"))?;
        let host = parsed.host();
        let port = parsed.port().unwrap_or("443");
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| format!("parse addr {host}:{port}: {e}"))?;
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        tcp.set_nodelay(true)
            .map_err(|e| format!("set_nodelay {addr}: {e}"))?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("server name {host}: {e}"))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake {addr}: {e}"))?;
        let (_, conn_state) = tls.get_ref();
        if conn_state.alpn_protocol() != Some(b"h2") {
            return Err(format!("{addr} did not negotiate ALPN h2"));
        }
        let (sender, connection) = h2::client::handshake(tls)
            .await
            .map_err(|e| format!("h2 handshake {addr}: {e}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            authority: format!("{host}:{port}"),
            sender,
        })
    }

    async fn post_form(
        &mut self,
        path: &str,
        body: &str,
        dpop_header: Option<&str>,
    ) -> Result<(StatusCode, Option<String>, Bytes), String> {
        let mut builder = http::Request::builder()
            .method(Method::POST)
            .uri(format!("https://{}{path}", self.authority))
            .header(CONTENT_TYPE, FORM);
        if let Some(proof) = dpop_header {
            builder = builder.header(DPOP_HEADER, proof);
        }
        let req = builder
            .body(())
            .map_err(|e| format!("build h2 request: {e}"))?;
        let payload = Bytes::copy_from_slice(body.as_bytes());
        let mut ready = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(|e| format!("h2 ready: {e}"))?;
        let (resp_fut, mut stream) = ready
            .send_request(req, payload.is_empty())
            .map_err(|e| format!("h2 send_request: {e}"))?;
        if !payload.is_empty() {
            stream
                .send_data(payload, true)
                .map_err(|e| format!("h2 send_data: {e}"))?;
        }
        let resp = resp_fut.await.map_err(|e| format!("h2 response: {e}"))?;
        let status = resp.status();
        let dpop_nonce = resp
            .headers()
            .get(&DPOP_NONCE_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut data = Vec::new();
        let mut incoming = resp.into_body();
        while let Some(chunk) = incoming.data().await {
            let frame = chunk.map_err(|e| format!("h2 body frame: {e}"))?;
            let _ = incoming.flow_control().release_capacity(frame.len());
            data.extend_from_slice(&frame);
        }
        Ok((status, dpop_nonce, Bytes::from(data)))
    }
}

fn build_tls_connector(cert_path: &Path) -> Result<TlsConnector, String> {
    let pem = fs::read(cert_path).map_err(|e| format!("read cert: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots
            .add(cert.map_err(|e| format!("decode cert: {e}"))?)
            .map_err(|e| format!("add cert: {e}"))?;
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(persica_tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn cookies_from(resp: &Response) -> Vec<String> {
    resp.header_values(&SET_COOKIE)
        .filter_map(|raw| raw.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn unix_now_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after UNIX epoch")
        .as_secs();
    i64::try_from(secs).expect("UNIX seconds fit in i64")
}

fn now_timestamp() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after UNIX epoch")
        .as_millis();
    Timestamp::from_millis(i64::try_from(millis).expect("timestamp fits in i64"))
}

fn json_body(resp: &Response, label: &str) -> Result<Value, String> {
    serde_json::from_slice(resp.body()).map_err(|e| {
        format!(
            "{label} returned invalid JSON (status {}): {e}",
            resp.status()
        )
    })
}

fn json_array_contains(value: &Value, expected: &str) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(expected)))
}

fn parse_jwks_key_set(jwks: &Value) -> Result<PublicKeySet, String> {
    let keys = jwks["keys"]
        .as_array()
        .ok_or_else(|| String::from("JWKS omits keys array"))?;
    let mut parsed = Vec::with_capacity(keys.len());
    for entry in keys {
        let kid_raw = entry["kid"]
            .as_str()
            .ok_or_else(|| String::from("JWK omits kid"))?;
        let kid = KeyId::parse(kid_raw).map_err(|_| String::from("invalid kid in JWKS"))?;
        match entry["kty"].as_str() {
            Some("EC") => {
                let x: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(entry["x"].as_str().ok_or("EC JWK omits x")?)
                    .map_err(|_| "invalid EC x base64url")?
                    .try_into()
                    .map_err(|_| "EC x is not 32 bytes")?;
                let y: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(entry["y"].as_str().ok_or("EC JWK omits y")?)
                    .map_err(|_| "invalid EC y base64url")?
                    .try_into()
                    .map_err(|_| "EC y is not 32 bytes")?;
                parsed
                    .push(PublicKey::es256(kid, x, y).map_err(|e| format!("invalid EC JWK: {e}"))?);
            }
            Some("OKP") => {
                let x: [u8; 32] = URL_SAFE_NO_PAD
                    .decode(entry["x"].as_str().ok_or("OKP JWK omits x")?)
                    .map_err(|_| "invalid OKP x base64url")?
                    .try_into()
                    .map_err(|_| "OKP x is not 32 bytes")?;
                parsed
                    .push(PublicKey::ed25519(kid, x).map_err(|e| format!("invalid OKP JWK: {e}"))?);
            }
            other => return Err(format!("unsupported JWK kty {other:?}")),
        }
    }
    PublicKeySet::new(parsed).map_err(|e| format!("invalid JWKS key set: {e}"))
}

fn es256_public_jwk(kid: &str, key: &Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

fn ed25519_public_jwk(kid: &str, key: &Ed25519SigningKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "Ed25519",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(key.public_key().as_bytes()),
    })
}

fn es256_dpop_jwk(key: &Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

fn ed25519_dpop_jwk(key: &Ed25519SigningKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(key.public_key().as_bytes()),
    })
}

fn sign_es256_assertion(
    key: &Es256SigningKey,
    kid: &str,
    client_id: &str,
    aud: &str,
    jti: &str,
    now_secs: i64,
) -> String {
    let header = json!({
        "alg": "ES256",
        "typ": "client-authentication+jwt",
        "kid": kid,
    });
    let payload = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "jti": jti,
        "iat": now_secs,
        "exp": now_secs + 120,
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_ed25519_assertion(
    key: &Ed25519SigningKey,
    kid: &str,
    client_id: &str,
    aud: &str,
    jti: &str,
    now_secs: i64,
) -> String {
    let header = json!({
        "alg": "Ed25519",
        "typ": "client-authentication+jwt",
        "kid": kid,
    });
    let payload = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "jti": jti,
        "iat": now_secs,
        "exp": now_secs + 120,
    });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_es256_dpop(
    key: &Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_secs: i64,
    nonce: Option<&str>,
    ath: Option<&str>,
) -> String {
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": es256_dpop_jwk(key),
    });
    let mut payload = json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_secs,
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    if let Some(hash) = ath {
        payload["ath"] = Value::String(hash.to_owned());
    }
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn sign_ed25519_dpop(
    key: &Ed25519SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_secs: i64,
    nonce: Option<&str>,
    ath: Option<&str>,
) -> String {
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "Ed25519",
        "jwk": ed25519_dpop_jwk(key),
    });
    let mut payload = json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_secs,
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    if let Some(hash) = ath {
        payload["ath"] = Value::String(hash.to_owned());
    }
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn load_keys(
    es256_path: &Path,
    ed25519_path: &Path,
) -> Result<(Es256SigningKey, Ed25519SigningKey), String> {
    let es_pem = fs::read_to_string(es256_path)
        .map_err(|e| format!("read {}: {e}", es256_path.display()))?;
    let ed_pem = fs::read_to_string(ed25519_path)
        .map_err(|e| format!("read {}: {e}", ed25519_path.display()))?;
    let es = Es256SigningKey::from_pkcs8_pem(&es_pem)
        .map_err(|e| format!("parse {}: {e}", es256_path.display()))?;
    let ed = Ed25519SigningKey::from_pkcs8_pem(&ed_pem)
        .map_err(|e| format!("parse {}: {e}", ed25519_path.display()))?;
    Ok((es, ed))
}

fn check_discovery_27(
    report: &mut Report,
    endpoint: &HttpEndpoint<'_>,
    issuer: &str,
    label: &str,
) -> Result<(), String> {
    let oidc = endpoint.get("/.well-known/openid-configuration", &[])?;
    let oauth = endpoint.get("/.well-known/oauth-authorization-server", &[])?;
    let disc = json_body(&oidc, "discovery")?;
    let expected_algs = json!([
        "ES256",
        "Ed25519",
        "ES384",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87"
    ]);
    let par_url = format!("{issuer}/oauth2/par");
    report.assert_ok(
        &format!("{label}: 27-member discovery advertises PAR, DPoP, client_credentials, and private_key_jwt"),
        oidc.status() == StatusCode::OK
            && oidc.body() == oauth.body()
            && disc.as_object().is_some_and(|o| o.len() == 27)
            && disc["issuer"].as_str() == Some(issuer)
            && disc["pushed_authorization_request_endpoint"].as_str() == Some(par_url.as_str())
            && disc["require_pushed_authorization_requests"] == Value::Bool(false)
            && disc["dpop_signing_alg_values_supported"] == expected_algs
            && disc["token_endpoint_auth_signing_alg_values_supported"] == expected_algs
            && disc["revocation_endpoint_auth_signing_alg_values_supported"] == expected_algs
            && disc["introspection_endpoint_auth_signing_alg_values_supported"] == expected_algs
            && json_array_contains(&disc["grant_types_supported"], "client_credentials")
            && json_array_contains(&disc["token_endpoint_auth_methods_supported"], "private_key_jwt")
            && json_array_contains(&disc["revocation_endpoint_auth_methods_supported"], "private_key_jwt")
            && json_array_contains(&disc["introspection_endpoint_auth_methods_supported"], "private_key_jwt"),
        "discovery document did not match 27-member service and DPoP profile",
    )
}

fn run_single_inner(report: &mut Report, cfg: &SingleConfig<'_>) -> Result<(), String> {
    let (svc_es256, svc_ed25519) = load_keys(cfg.es256_key, cfg.ed25519_key)?;
    let pub_ep = HttpEndpoint {
        base_url: cfg.public_base,
        ca_cert: cfg.ca_cert,
    };
    let adm_ep = HttpEndpoint {
        base_url: cfg.admin_base,
        ca_cert: cfg.ca_cert,
    };

    check_discovery_27(report, &pub_ep, cfg.issuer, "single")?;

    let jwks_resp = pub_ep.get("/oauth2/jwks", &[])?;
    let jwks_json = json_body(&jwks_resp, "/oauth2/jwks")?;
    let server_keys = parse_jwks_key_set(&jwks_json)?;
    let parsed_issuer = Issuer::parse(cfg.issuer).map_err(|e| format!("issuer: {e}"))?;

    let now = unix_now_secs();
    let token_htu = format!("{}/oauth2/token", cfg.issuer);
    let par_htu = format!("{}/oauth2/par", cfg.issuer);
    let userinfo_htu = format!("{}/oauth2/userinfo", cfg.issuer);
    let assertion_type = pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER);

    let dpop_es = Es256SigningKey::from_scalar([0x61_u8; 32]).map_err(|e| e.to_string())?;
    let dpop_es_alt = Es256SigningKey::from_scalar([0x62_u8; 32]).map_err(|e| e.to_string())?;
    let dpop_ed = Ed25519SigningKey::from_seed([0x63_u8; 32]);
    let jkt_es = dpop_es.public_key().thumbprint();
    let jkt_es_alt = dpop_es_alt.public_key().thumbprint();
    let jkt_ed = dpop_ed.public_key().thumbprint();

    // 1. Mandatory DPoP refusal when sample-service omits DPoP header.
    let no_dpop_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-nodpop-{now}"),
        now,
    );
    let no_dpop_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={no_dpop_assert}"
        ),
        &[],
    )?;
    let no_dpop_json = json_body(&no_dpop_resp, "no-dpop token")?;
    report.assert_ok(
        "dpop_bound_access_tokens service account refuses token request without DPoP header",
        no_dpop_resp.status() == StatusCode::BAD_REQUEST
            && no_dpop_json["error"].as_str() == Some("invalid_dpop_proof"),
        "expected 400 invalid_dpop_proof",
    )?;

    // 2. ES256 private_key_jwt + ES256 DPoP nonce challenge and retry.
    let es_chal_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &token_htu,
        &format!("svc-dpop-chal-{now}"),
        now,
        None,
        None,
    );
    let es_chal_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-assert-chal-{now}"),
        now,
    );
    let es_chal_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={es_chal_assert}"
        ),
        &[(DPOP_HEADER, es_chal_proof)],
    )?;
    let es_chal_json = json_body(&es_chal_resp, "dpop challenge")?;
    let as_nonce = es_chal_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();
    report.assert_ok(
        "first DPoP request without nonce receives 400 use_dpop_nonce and 34-char DPoP-Nonce",
        es_chal_resp.status() == StatusCode::BAD_REQUEST
            && es_chal_json["error"].as_str() == Some("use_dpop_nonce")
            && as_nonce.len() == 34,
        "expected 400 use_dpop_nonce with 34-char DPoP-Nonce header",
    )?;

    let es_ok_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &token_htu,
        &format!("svc-dpop-es-ok-{now}"),
        now,
        Some(&as_nonce),
        None,
    );
    let es_ok_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-assert-es-ok-{now}"),
        now,
    );
    let es_ok_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={es_ok_assert}"
        ),
        &[(DPOP_HEADER, es_ok_proof.clone())],
    )?;
    let es_ok_json = json_body(&es_ok_resp, "es256 cc token")?;
    let rotated_as_nonce = es_ok_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();
    let es_cc_token = es_ok_json["access_token"].as_str().unwrap_or("").to_owned();
    let es_verified =
        VerifiedAccessToken::verify(&es_cc_token, &parsed_issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify ES256 client_credentials token: {e}"))?;
    report.assert_ok(
        "ES256 private_key_jwt + ES256 DPoP issues verified cnf.jkt client_credentials token and proactive DPoP-Nonce",
        es_ok_resp.status() == StatusCode::OK
            && es_ok_json["token_type"].as_str() == Some("DPoP")
            && es_ok_json.get("refresh_token").is_none()
            && es_ok_json.get("id_token").is_none()
            && rotated_as_nonce.len() == 34
            && es_verified.subject() == SERVICE_CLIENT
            && es_verified.cnf_jkt().map(|j| j.as_str()) == Some(jkt_es.as_str()),
        "ES256 client_credentials DPoP token verification failed",
    )?;

    resource::check(report, &parsed_issuer, &server_keys, &es_cc_token, &dpop_es)?;

    // 3. Ed25519 private_key_jwt + Ed25519 DPoP using proactively rotated nonce.
    let ed_ok_proof = sign_ed25519_dpop(
        &dpop_ed,
        "POST",
        &token_htu,
        &format!("svc-dpop-ed-ok-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let ed_ok_assert = sign_ed25519_assertion(
        &svc_ed25519,
        ED25519_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-assert-ed-ok-{now}"),
        now,
    );
    let ed_ok_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={ed_ok_assert}"
        ),
        &[(DPOP_HEADER, ed_ok_proof)],
    )?;
    let ed_ok_json = json_body(&ed_ok_resp, "ed25519 cc token")?;
    let ed_cc_token = ed_ok_json["access_token"].as_str().unwrap_or("").to_owned();
    let ed_verified =
        VerifiedAccessToken::verify(&ed_cc_token, &parsed_issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify Ed25519 client_credentials token: {e}"))?;
    report.assert_ok(
        "Ed25519 private_key_jwt + Ed25519 DPoP issues verified cnf.jkt client_credentials token",
        ed_ok_resp.status() == StatusCode::OK
            && ed_ok_json["token_type"].as_str() == Some("DPoP")
            && ed_verified.cnf_jkt().map(|j| j.as_str()) == Some(jkt_ed.as_str()),
        "Ed25519 client_credentials DPoP token verification failed",
    )?;

    // 4. Introspect via private_key_jwt, refuse at /oauth2/userinfo, revoke via private_key_jwt.
    let introspect_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-introspect-{now}"),
        now,
    );
    let introspect_resp = pub_ep.post_form(
        "/oauth2/introspect",
        &format!(
            "token={es_cc_token}&client_assertion_type={assertion_type}&client_assertion={introspect_assert}"
        ),
        &[],
    )?;
    let introspect_json = json_body(&introspect_resp, "/oauth2/introspect")?;
    report.assert_ok(
        "/oauth2/introspect with private_key_jwt reports active=true, token_type=DPoP, and matching cnf.jkt",
        introspect_resp.status() == StatusCode::OK
            && introspect_json["active"] == Value::Bool(true)
            && introspect_json["token_type"].as_str() == Some("DPoP")
            && introspect_json["cnf"]["jkt"].as_str() == Some(jkt_es.as_str()),
        "introspection did not report expected DPoP cnf.jkt",
    )?;

    // UserInfo refuses client_credentials tokens (both Bearer and DPoP).
    let ui_cc_bearer = pub_ep.get(
        "/oauth2/userinfo",
        &[(AUTHORIZATION, format!("Bearer {es_cc_token}"))],
    )?;
    let ui_cc_chal_proof = sign_es256_dpop(
        &dpop_es,
        "GET",
        &userinfo_htu,
        &format!("svc-ui-cc-chal-{now}"),
        now,
        None,
        Some(&compute_ath(&es_cc_token)),
    );
    let ui_cc_chal = pub_ep.get(
        "/oauth2/userinfo",
        &[
            (AUTHORIZATION, format!("DPoP {es_cc_token}")),
            (DPOP_HEADER, ui_cc_chal_proof),
        ],
    )?;
    let rs_nonce_initial = ui_cc_chal
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();
    let ui_cc_dpop_proof = sign_es256_dpop(
        &dpop_es,
        "GET",
        &userinfo_htu,
        &format!("svc-ui-cc-dpop-{now}"),
        now,
        (!rs_nonce_initial.is_empty()).then_some(rs_nonce_initial.as_str()),
        Some(&compute_ath(&es_cc_token)),
    );
    let ui_cc_dpop = pub_ep.get(
        "/oauth2/userinfo",
        &[
            (AUTHORIZATION, format!("DPoP {es_cc_token}")),
            (DPOP_HEADER, ui_cc_dpop_proof),
        ],
    )?;
    report.assert_ok(
        "/oauth2/userinfo refuses client_credentials tokens per RFC 9700 section 4.15.1",
        ui_cc_bearer.status() == StatusCode::UNAUTHORIZED
            && ui_cc_dpop.status() == StatusCode::UNAUTHORIZED,
        "expected 401 for client_credentials token at /oauth2/userinfo",
    )?;

    let revoke_assert = sign_ed25519_assertion(
        &svc_ed25519,
        ED25519_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-revoke-{now}"),
        now,
    );
    let revoke_resp = pub_ep.post_form(
        "/oauth2/revoke",
        &format!(
            "token={es_cc_token}&client_assertion_type={assertion_type}&client_assertion={revoke_assert}"
        ),
        &[],
    )?;
    let introspect_after_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("svc-introspect-after-{now}"),
        now,
    );
    let introspect_after = pub_ep.post_form(
        "/oauth2/introspect",
        &format!(
            "token={es_cc_token}&client_assertion_type={assertion_type}&client_assertion={introspect_after_assert}"
        ),
        &[],
    )?;
    let introspect_after_json = json_body(&introspect_after, "/oauth2/introspect after revoke")?;
    report.assert_ok(
        "/oauth2/revoke with private_key_jwt invalidates client_credentials token immediately",
        revoke_resp.status() == StatusCode::OK
            && introspect_after.status() == StatusCode::OK
            && introspect_after_json["active"] == Value::Bool(false),
        "expected active=false immediately after revocation",
    )?;

    // 5. Live client JWKS rotation via PUT /admin/v1/clients/{client_id}/jwks (overlap + cutover).
    let rot_client_id = format!("svc-rot-{now}");
    let rot_key_v1 = Es256SigningKey::from_scalar([0x71_u8; 32]).map_err(|e| e.to_string())?;
    let rot_key_v2 = Ed25519SigningKey::from_seed([0x72_u8; 32]);
    let create_rot = adm_ep.admin_json(
        Method::POST,
        "/admin/v1/clients",
        cfg.admin_token,
        Some(&json!({
            "identifier": rot_client_id,
            "client_type": "web",
            "grant_types": ["client_credentials"],
            "scopes": ["example:read"],
            "audience": ["https://api.example.test"],
            "jwks": { "keys": [es256_public_jwk("rot-v1", &rot_key_v1)] }
        })),
    )?;
    let v1_before = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &rot_key_v1,
                "rot-v1",
                &rot_client_id,
                cfg.issuer,
                &format!("rot-v1-a-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let put_overlap = adm_ep.admin_json(
        Method::PUT,
        &format!("/admin/v1/clients/{rot_client_id}/jwks"),
        cfg.admin_token,
        Some(&json!({
            "keys": [
                es256_public_jwk("rot-v1", &rot_key_v1),
                ed25519_public_jwk("rot-v2", &rot_key_v2),
            ]
        })),
    )?;
    let v1_overlap = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &rot_key_v1,
                "rot-v1",
                &rot_client_id,
                cfg.issuer,
                &format!("rot-v1-b-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let v2_overlap = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_ed25519_assertion(
                &rot_key_v2,
                "rot-v2",
                &rot_client_id,
                cfg.issuer,
                &format!("rot-v2-a-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let put_cutover = adm_ep.admin_json(
        Method::PUT,
        &format!("/admin/v1/clients/{rot_client_id}/jwks"),
        cfg.admin_token,
        Some(&json!({ "keys": [ed25519_public_jwk("rot-v2", &rot_key_v2)] })),
    )?;
    let v1_after = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &rot_key_v1,
                "rot-v1",
                &rot_client_id,
                cfg.issuer,
                &format!("rot-v1-c-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let v2_after = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_ed25519_assertion(
                &rot_key_v2,
                "rot-v2",
                &rot_client_id,
                cfg.issuer,
                &format!("rot-v2-b-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let del_rot = adm_ep.admin_json(
        Method::DELETE,
        &format!("/admin/v1/clients/{rot_client_id}"),
        cfg.admin_token,
        None,
    )?;
    report.assert_ok(
        "live client JWKS rotation via PUT /admin/v1/clients/{id}/jwks supports zero-downtime overlap and cutover",
        create_rot.status() == StatusCode::CREATED
            && v1_before.status() == StatusCode::OK
            && put_overlap.status() == StatusCode::OK
            && v1_overlap.status() == StatusCode::OK
            && v2_overlap.status() == StatusCode::OK
            && put_cutover.status() == StatusCode::OK
            && v1_after.status() == StatusCode::BAD_REQUEST
            && v1_after.header(&WWW_AUTHENTICATE).is_none()
            && v2_after.status() == StatusCode::OK
            && del_rot.status() == StatusCode::NO_CONTENT,
        "live client JWKS rotation check failed",
    )?;

    // 6. PAR enforcement, dpop_jkt + DPoP header parity, authorize, token, UserInfo, and AS/RS nonce separation.
    let pub_verifier = "services-dpop-public-verifier-0123456789abcdefghijk";
    let pub_challenge = URL_SAFE_NO_PAD.encode(sha256(pub_verifier.as_bytes()));

    let direct_par_required = pub_ep.get(
        &format!(
            "/oauth2/authorize?response_type=code&client_id={PAR_CLIENT}&redirect_uri={}\
             &scope=openid&code_challenge={pub_challenge}&code_challenge_method=S256",
            pct_encode(PAR_REDIRECT)
        ),
        &[],
    )?;
    report.assert_ok(
        "client with require_pushed_authorization_requests rejects direct GET /oauth2/authorize with 400 and no Location",
        direct_par_required.status() == StatusCode::BAD_REQUEST
            && direct_par_required.header(&LOCATION).is_none(),
        "expected 400 and zero Location header",
    )?;

    let par_mismatch_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &par_htu,
        &format!("par-mismatch-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let par_mismatch = pub_ep.post_form(
        "/oauth2/par",
        &format!(
            "client_id={PUBLIC_CLIENT}&response_type=code&redirect_uri={}\
             &scope=openid%20profile%20email&code_challenge={pub_challenge}&code_challenge_method=S256\
             &dpop_jkt={jkt_es_alt}",
            pct_encode(PUBLIC_REDIRECT),
        ),
        &[(DPOP_HEADER, par_mismatch_proof)],
    )?;
    let par_mismatch_json = json_body(&par_mismatch, "par dpop_jkt mismatch")?;
    report.assert_ok(
        "POST /oauth2/par rejects mismatched dpop_jkt and DPoP header with 400 invalid_dpop_proof",
        par_mismatch.status() == StatusCode::BAD_REQUEST
            && par_mismatch_json["error"].as_str() == Some("invalid_dpop_proof"),
        "expected 400 invalid_dpop_proof on PAR jkt mismatch",
    )?;

    let par_match_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &par_htu,
        &format!("par-match-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let par_ok = pub_ep.post_form(
        "/oauth2/par",
        &format!(
            "client_id={PUBLIC_CLIENT}&response_type=code&redirect_uri={}\
             &scope=openid%20profile%20email&state=svc-par-1\
             &code_challenge={pub_challenge}&code_challenge_method=S256\
             &dpop_jkt={jkt_es}",
            pct_encode(PUBLIC_REDIRECT),
        ),
        &[(DPOP_HEADER, par_match_proof)],
    )?;
    let par_ok_json = json_body(&par_ok, "par match")?;
    let par_uri = par_ok_json["request_uri"].as_str().unwrap_or("").to_owned();
    let (pub_code, _, pub_cookies) = pub_ep.complete_authorize_path(
        &format!(
            "/oauth2/authorize?client_id={PUBLIC_CLIENT}&request_uri={}",
            pct_encode(&par_uri)
        ),
        None,
    )?;
    let session_cookie = pub_cookies
        .iter()
        .find(|c| c.starts_with("__Host-persica-session="))
        .cloned();
    let pub_tok_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &token_htu,
        &format!("pub-tok-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let pub_tok_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&client_id={PUBLIC_CLIENT}&code={pub_code}\
             &redirect_uri={}&code_verifier={pub_verifier}",
            pct_encode(PUBLIC_REDIRECT),
        ),
        &[(DPOP_HEADER, pub_tok_proof)],
    )?;
    let pub_tok_json = json_body(&pub_tok_resp, "public dpop token")?;
    let pub_access = pub_tok_json["access_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let pub_refresh = pub_tok_json["refresh_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let pub_verified =
        VerifiedAccessToken::verify(&pub_access, &parsed_issuer, &server_keys, now_timestamp())
            .map_err(|e| format!("verify public DPoP token: {e}"))?;
    report.assert_ok(
        "PAR (dpop_jkt + DPoP header) -> /oauth2/authorize -> /oauth2/token issues verified DPoP access token",
        par_ok.status() == StatusCode::CREATED
            && par_uri.starts_with(PAR_REQUEST_URI_PREFIX)
            && pub_tok_resp.status() == StatusCode::OK
            && pub_tok_json["token_type"].as_str() == Some("DPoP")
            && pub_verified.cnf_jkt().map(|j| j.as_str()) == Some(jkt_es.as_str())
            && !pub_refresh.is_empty(),
        "public PAR + DPoP authorization code flow failed",
    )?;

    // AS nonce presented to RS -> 401 use_dpop_nonce + RS DPoP-Nonce; RS nonce presented to AS -> 400 use_dpop_nonce.
    let ui_with_as_nonce_proof = sign_es256_dpop(
        &dpop_es,
        "GET",
        &userinfo_htu,
        &format!("ui-as-nonce-{now}"),
        now,
        Some(&rotated_as_nonce),
        Some(&compute_ath(&pub_access)),
    );
    let ui_with_as_nonce = pub_ep.get(
        "/oauth2/userinfo",
        &[
            (AUTHORIZATION, format!("DPoP {pub_access}")),
            (DPOP_HEADER, ui_with_as_nonce_proof),
        ],
    )?;
    let rs_nonce = ui_with_as_nonce
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();
    let as_with_rs_nonce_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &token_htu,
        &format!("as-rs-nonce-{now}"),
        now,
        Some(&rs_nonce),
        None,
    );
    let as_with_rs_nonce = pub_ep.post_form(
        "/oauth2/token",
        &format!("grant_type=refresh_token&client_id={PUBLIC_CLIENT}&refresh_token={pub_refresh}"),
        &[(DPOP_HEADER, as_with_rs_nonce_proof)],
    )?;
    let as_with_rs_nonce_json = json_body(&as_with_rs_nonce, "as with rs nonce")?;
    report.assert_ok(
        "AS and RS DPoP-Nonce surfaces are strictly isolated in both directions",
        ui_with_as_nonce.status() == StatusCode::UNAUTHORIZED
            && ui_with_as_nonce
                .header(&WWW_AUTHENTICATE)
                .is_some_and(|w| w.contains("use_dpop_nonce"))
            && rs_nonce.len() == 34
            && rs_nonce != rotated_as_nonce
            && as_with_rs_nonce.status() == StatusCode::BAD_REQUEST
            && as_with_rs_nonce_json["error"].as_str() == Some("use_dpop_nonce"),
        "AS/RS DPoP-Nonce isolation check failed",
    )?;

    // UserInfo GET and POST with RS DPoP-Nonce + ath.
    let ui_get_proof = sign_es256_dpop(
        &dpop_es,
        "GET",
        &userinfo_htu,
        &format!("ui-get-ok-{now}"),
        now,
        Some(&rs_nonce),
        Some(&compute_ath(&pub_access)),
    );
    let ui_get = pub_ep.get(
        "/oauth2/userinfo",
        &[
            (AUTHORIZATION, format!("DPoP {pub_access}")),
            (DPOP_HEADER, ui_get_proof),
        ],
    )?;
    let ui_get_json = json_body(&ui_get, "GET /oauth2/userinfo")?;
    let rotated_rs_nonce = ui_get.header(&DPOP_NONCE_HEADER).unwrap_or("").to_owned();
    let ui_post_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &userinfo_htu,
        &format!("ui-post-ok-{now}"),
        now,
        Some(&rotated_rs_nonce),
        Some(&compute_ath(&pub_access)),
    );
    let ui_post = pub_ep.post_form(
        "/oauth2/userinfo",
        "",
        &[
            (AUTHORIZATION, format!("DPoP {pub_access}")),
            (DPOP_HEADER, ui_post_proof),
        ],
    )?;
    report.assert_ok(
        "GET and POST /oauth2/userinfo succeed with Authorization: DPoP, RS DPoP-Nonce, and ath",
        ui_get.status() == StatusCode::OK
            && ui_get_json["sub"].as_str() == Some(DEMO_USER)
            && rotated_rs_nonce.len() == 34
            && ui_post.status() == StatusCode::OK
            && ui_post.body() == ui_get.body(),
        "DPoP /oauth2/userinfo GET/POST check failed",
    )?;

    // 7. Public-client refresh key binding (RFC 9449 section 5).
    let pub_ref_wrong_proof = sign_es256_dpop(
        &dpop_es_alt,
        "POST",
        &token_htu,
        &format!("pub-ref-wrong-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let pub_ref_wrong = pub_ep.post_form(
        "/oauth2/token",
        &format!("grant_type=refresh_token&client_id={PUBLIC_CLIENT}&refresh_token={pub_refresh}"),
        &[(DPOP_HEADER, pub_ref_wrong_proof)],
    )?;
    let pub_ref_wrong_json = json_body(&pub_ref_wrong, "public refresh wrong key")?;
    let pub_ref_ok_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &token_htu,
        &format!("pub-ref-ok-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let pub_ref_ok = pub_ep.post_form(
        "/oauth2/token",
        &format!("grant_type=refresh_token&client_id={PUBLIC_CLIENT}&refresh_token={pub_refresh}"),
        &[(DPOP_HEADER, pub_ref_ok_proof)],
    )?;
    let pub_ref_ok_json = json_body(&pub_ref_ok, "public refresh bound key")?;
    let pub_ref_verified = VerifiedAccessToken::verify(
        pub_ref_ok_json["access_token"].as_str().unwrap_or(""),
        &parsed_issuer,
        &server_keys,
        now_timestamp(),
    )
    .map_err(|e| format!("verify refreshed public token: {e}"))?;
    report.assert_ok(
        "public client refresh token enforces original DPoP key binding",
        pub_ref_wrong.status() == StatusCode::BAD_REQUEST
            && pub_ref_wrong_json["error"].as_str() == Some("invalid_dpop_proof")
            && pub_ref_ok.status() == StatusCode::OK
            && pub_ref_ok_json["token_type"].as_str() == Some("DPoP")
            && pub_ref_verified.cnf_jkt().map(|j| j.as_str()) == Some(jkt_es.as_str()),
        "public client refresh DPoP binding check failed",
    )?;

    // 8. Confidential-client refresh key rotation (RFC 9449 section 5).
    let conf_verifier = "services-dpop-conf-verifier-0123456789abcdefghijklm";
    let conf_challenge = URL_SAFE_NO_PAD.encode(sha256(conf_verifier.as_bytes()));
    let conf_par_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        PAR_CLIENT,
        cfg.issuer,
        &format!("conf-par-{now}"),
        now,
    );
    let conf_par = pub_ep.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid%20example%3Aread\
             &code_challenge={conf_challenge}&code_challenge_method=S256\
             &client_assertion_type={assertion_type}&client_assertion={conf_par_assert}",
            pct_encode(PAR_REDIRECT),
        ),
        &[],
    )?;
    let conf_par_uri = json_body(&conf_par, "conf par")?["request_uri"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let (conf_code, _, _) = pub_ep.complete_authorize_path(
        &format!(
            "/oauth2/authorize?client_id={PAR_CLIENT}&request_uri={}",
            pct_encode(&conf_par_uri)
        ),
        session_cookie.as_deref(),
    )?;
    let conf_tok_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        PAR_CLIENT,
        cfg.issuer,
        &format!("conf-tok-{now}"),
        now,
    );
    let conf_tok_proof = sign_es256_dpop(
        &dpop_es,
        "POST",
        &token_htu,
        &format!("conf-tok-dpop-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let conf_tok = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={conf_code}&redirect_uri={}\
             &code_verifier={conf_verifier}\
             &client_assertion_type={assertion_type}&client_assertion={conf_tok_assert}",
            pct_encode(PAR_REDIRECT),
        ),
        &[(DPOP_HEADER, conf_tok_proof)],
    )?;
    let conf_refresh = json_body(&conf_tok, "conf tok")?["refresh_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let conf_ref_assert = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        PAR_CLIENT,
        cfg.issuer,
        &format!("conf-ref-{now}"),
        now,
    );
    let conf_ref_proof_new_key = sign_es256_dpop(
        &dpop_es_alt,
        "POST",
        &token_htu,
        &format!("conf-ref-dpop-new-{now}"),
        now,
        Some(&rotated_as_nonce),
        None,
    );
    let conf_ref = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=refresh_token&refresh_token={conf_refresh}\
             &client_assertion_type={assertion_type}&client_assertion={conf_ref_assert}"
        ),
        &[(DPOP_HEADER, conf_ref_proof_new_key)],
    )?;
    let conf_ref_json = json_body(&conf_ref, "conf refresh new key")?;
    let conf_ref_verified = VerifiedAccessToken::verify(
        conf_ref_json["access_token"].as_str().unwrap_or(""),
        &parsed_issuer,
        &server_keys,
        now_timestamp(),
    )
    .map_err(|e| format!("verify confidential rotated DPoP token: {e}"))?;
    report.assert_ok(
        "confidential client refresh token rotates cleanly to a new DPoP sender key",
        conf_ref.status() == StatusCode::OK
            && conf_ref_json["token_type"].as_str() == Some("DPoP")
            && conf_ref_verified.cnf_jkt().map(|j| j.as_str()) == Some(jkt_es_alt.as_str()),
        "confidential client refresh DPoP key rotation failed",
    )?;

    // 9. Negative security suite.
    let replay_assert = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={es_ok_assert}"
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_es,
                "POST",
                &token_htu,
                &format!("neg-replay-assert-dpop-{now}"),
                now,
                Some(&rotated_as_nonce),
                None,
            ),
        )],
    )?;
    let bad_aud_tok = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                &token_htu,
                &format!("neg-badaud-tok-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let bad_aud_par = pub_ep.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid\
             &code_challenge={conf_challenge}&code_challenge_method=S256\
             &client_assertion_type={assertion_type}&client_assertion={}",
            pct_encode(PAR_REDIRECT),
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                PAR_CLIENT,
                &par_htu,
                &format!("neg-badaud-par-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let secret_post = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&client_id={CONF_CLIENT}&client_secret={CONF_SECRET}"
        ),
        &[],
    )?;
    report.assert_ok(
        "negative client auth: replayed jti, RFC 10070 token/PAR aud, and client_secret_post fail closed with 400 invalid_client and no WWW-Authenticate",
        replay_assert.status() == StatusCode::BAD_REQUEST
            && replay_assert.header(&WWW_AUTHENTICATE).is_none()
            && json_body(&replay_assert, "replay assert")?["error"].as_str()
                == Some("invalid_client")
            && bad_aud_tok.status() == StatusCode::BAD_REQUEST
            && bad_aud_tok.header(&WWW_AUTHENTICATE).is_none()
            && json_body(&bad_aud_tok, "bad aud tok")?["error"].as_str() == Some("invalid_client")
            && bad_aud_par.status() == StatusCode::BAD_REQUEST
            && bad_aud_par.header(&WWW_AUTHENTICATE).is_none()
            && json_body(&bad_aud_par, "bad aud par")?["error"].as_str() == Some("invalid_client")
            && secret_post.status() == StatusCode::BAD_REQUEST
            && secret_post.header(&WWW_AUTHENTICATE).is_none()
            && json_body(&secret_post, "secret_post")?["error"].as_str() == Some("invalid_client"),
        "one or more negative client authentication checks did not fail closed",
    )?;

    let replay_dpop_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("neg-dpop-replay-assert-{now}"),
                now,
            )
        ),
        &[(DPOP_HEADER, es_ok_proof)],
    )?;
    let bad_htm_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("neg-badhtm-assert-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_es,
                "GET",
                &token_htu,
                &format!("neg-badhtm-dpop-{now}"),
                now,
                Some(&rotated_as_nonce),
                None,
            ),
        )],
    )?;
    let bad_htu_resp = pub_ep.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("neg-badhtu-assert-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_es,
                "POST",
                &par_htu,
                &format!("neg-badhtu-dpop-{now}"),
                now,
                Some(&rotated_as_nonce),
                None,
            ),
        )],
    )?;
    let bad_ath_resp = pub_ep.get(
        "/oauth2/userinfo",
        &[
            (AUTHORIZATION, format!("DPoP {pub_access}")),
            (
                DPOP_HEADER,
                sign_es256_dpop(
                    &dpop_es,
                    "GET",
                    &userinfo_htu,
                    &format!("neg-badath-dpop-{now}"),
                    now,
                    Some(&rotated_rs_nonce),
                    Some(&compute_ath("different-access-token-value")),
                ),
            ),
        ],
    )?;
    let stolen_bearer = pub_ep.get(
        "/oauth2/userinfo",
        &[(AUTHORIZATION, format!("Bearer {pub_access}"))],
    )?;
    let stolen_wrong_key = pub_ep.get(
        "/oauth2/userinfo",
        &[
            (AUTHORIZATION, format!("DPoP {pub_access}")),
            (
                DPOP_HEADER,
                sign_es256_dpop(
                    &dpop_es_alt,
                    "GET",
                    &userinfo_htu,
                    &format!("neg-wrongkey-dpop-{now}"),
                    now,
                    Some(&rotated_rs_nonce),
                    Some(&compute_ath(&pub_access)),
                ),
            ),
        ],
    )?;
    report.assert_ok(
        "negative DPoP: replayed jti, htm/htu/ath mismatch, Bearer downgrade, and wrong proof key fail closed",
        replay_dpop_resp.status() == StatusCode::BAD_REQUEST
            && json_body(&replay_dpop_resp, "replay dpop")?["error"].as_str()
                == Some("invalid_dpop_proof")
            && bad_htm_resp.status() == StatusCode::BAD_REQUEST
            && json_body(&bad_htm_resp, "bad htm")?["error"].as_str() == Some("invalid_dpop_proof")
            && bad_htu_resp.status() == StatusCode::BAD_REQUEST
            && json_body(&bad_htu_resp, "bad htu")?["error"].as_str() == Some("invalid_dpop_proof")
            && bad_ath_resp.status() == StatusCode::UNAUTHORIZED
            && stolen_bearer.status() == StatusCode::UNAUTHORIZED
            && stolen_wrong_key.status() == StatusCode::UNAUTHORIZED,
        "one or more negative DPoP checks did not fail closed",
    )?;

    // 10. Optional live PAR handle expiration check when configured with short TTL.
    if let Some(ttl) = cfg.par_ttl_secs {
        let exp_par = pub_ep.post_form(
            "/oauth2/par",
            &format!(
                "client_id={PUBLIC_CLIENT}&response_type=code&redirect_uri={}\
                 &scope=openid&code_challenge={pub_challenge}&code_challenge_method=S256",
                pct_encode(PUBLIC_REDIRECT),
            ),
            &[],
        )?;
        let exp_uri = json_body(&exp_par, "expiring par")?["request_uri"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        thread::sleep(Duration::from_secs(ttl + 1));
        let after_exp = pub_ep.get(
            &format!(
                "/oauth2/authorize?client_id={PUBLIC_CLIENT}&request_uri={}",
                pct_encode(&exp_uri)
            ),
            &[],
        )?;
        report.assert_ok(
            &format!(
                "expired PAR request_uri fails closed after {ttl}s TTL with 400 and zero Location"
            ),
            exp_par.status() == StatusCode::CREATED
                && after_exp.status() == StatusCode::BAD_REQUEST
                && after_exp.header(&LOCATION).is_none(),
            "expired PAR handle was not rejected with 400 and zero Location",
        )?;
    }

    Ok(())
}

fn percentile(sorted_ms: &[f64], p: f64) -> f64 {
    if sorted_ms.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_ms.len() as f64 - 1.0) * p).round() as usize;
    sorted_ms[idx.min(sorted_ms.len() - 1)]
}

fn run_replicas_inner(report: &mut Report, cfg: &ReplicasConfig<'_>) -> Result<(), String> {
    let (svc_es256, _svc_ed25519) = load_keys(cfg.es256_key, cfg.ed25519_key)?;
    let rep_a = HttpEndpoint {
        base_url: cfg.replica_a_public,
        ca_cert: cfg.ca_cert,
    };
    let rep_a_adm = HttpEndpoint {
        base_url: cfg.replica_a_admin,
        ca_cert: cfg.ca_cert,
    };
    let rep_b = HttpEndpoint {
        base_url: cfg.replica_b_public,
        ca_cert: cfg.ca_cert,
    };
    let rep_b_adm = HttpEndpoint {
        base_url: cfg.replica_b_admin,
        ca_cert: cfg.ca_cert,
    };

    // 1. Both replicas report ready (store=ok) and serve identical 27-member discovery.
    let ready_a = rep_a.get("/readyz", &[])?;
    let ready_b = rep_b.get("/readyz", &[])?;
    report.assert_ok(
        "Replica A and Replica B both answer /readyz with store=ok",
        ready_a.status() == StatusCode::OK
            && ready_b.status() == StatusCode::OK
            && json_body(&ready_a, "replica A readyz")?["checks"]["store"].as_str() == Some("ok")
            && json_body(&ready_b, "replica B readyz")?["checks"]["store"].as_str() == Some("ok"),
        "one or both replicas failed /readyz",
    )?;
    check_discovery_27(report, &rep_a, cfg.issuer, "Replica A")?;
    check_discovery_27(report, &rep_b, cfg.issuer, "Replica B")?;

    let jwks_json = json_body(&rep_a.get("/oauth2/jwks", &[])?, "replica A jwks")?;
    let server_keys = parse_jwks_key_set(&jwks_json)?;
    let parsed_issuer = Issuer::parse(cfg.issuer).map_err(|e| format!("issuer: {e}"))?;

    let now = unix_now_secs();
    let token_htu = format!("{}/oauth2/token", cfg.issuer);
    let par_htu = format!("{}/oauth2/par", cfg.issuer);
    let assertion_type = pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER);
    let dpop_key = Es256SigningKey::from_scalar([0x81_u8; 32]).map_err(|e| e.to_string())?;
    let dpop_jkt = dpop_key.public_key().thumbprint();

    // 2. Cross-replica DPoP-Nonce: challenge on Replica A -> redeem on Replica B -> reverse to Replica A.
    let chal_resp = rep_a.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("rep-chal-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu,
                &format!("rep-chal-dpop-{now}"),
                now,
                None,
                None,
            ),
        )],
    )?;
    let nonce_from_a = chal_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();

    let cross_b_resp = rep_b.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("rep-cross-b-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu,
                &format!("rep-cross-b-dpop-{now}"),
                now,
                Some(&nonce_from_a),
                None,
            ),
        )],
    )?;
    let cross_b_json = json_body(&cross_b_resp, "cross replica B token")?;
    let nonce_from_b = cross_b_resp
        .header(&DPOP_NONCE_HEADER)
        .unwrap_or("")
        .to_owned();
    let verified_b = VerifiedAccessToken::verify(
        cross_b_json["access_token"].as_str().unwrap_or(""),
        &parsed_issuer,
        &server_keys,
        now_timestamp(),
    )
    .map_err(|e| format!("verify cross-replica B token: {e}"))?;

    let cross_a_resp = rep_a.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("rep-cross-a-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu,
                &format!("rep-cross-a-dpop-{now}"),
                now,
                Some(&nonce_from_b),
                None,
            ),
        )],
    )?;
    report.assert_ok(
        "cross-replica stateless DPoP-Nonce: Replica A challenge accepted by Replica B and Replica B proactive nonce accepted by Replica A",
        chal_resp.status() == StatusCode::BAD_REQUEST
            && nonce_from_a.len() == 34
            && cross_b_resp.status() == StatusCode::OK
            && cross_b_json["token_type"].as_str() == Some("DPoP")
            && verified_b.cnf_jkt().map(|j| j.as_str()) == Some(dpop_jkt.as_str())
            && nonce_from_b.len() == 34
            && cross_a_resp.status() == StatusCode::OK,
        "cross-replica DPoP-Nonce check failed",
    )?;

    // 3. Cross-replica private_key_jwt jti replay rejection.
    let shared_pkj_assertion = sign_es256_assertion(
        &svc_es256,
        ES256_KID,
        SERVICE_CLIENT,
        cfg.issuer,
        &format!("rep-pkj-replay-{now}"),
        now,
    );
    let pkj_on_a = rep_a.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={shared_pkj_assertion}"
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu,
                &format!("rep-pkj-a-dpop-{now}"),
                now,
                Some(&nonce_from_b),
                None,
            ),
        )],
    )?;
    let pkj_replay_on_b = rep_b.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={shared_pkj_assertion}"
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu,
                &format!("rep-pkj-b-dpop-{now}"),
                now,
                Some(&nonce_from_b),
                None,
            ),
        )],
    )?;
    report.assert_ok(
        "cross-replica private_key_jwt jti replay: Replica A consumes jti and Replica B rejects replay with 400 invalid_client",
        pkj_on_a.status() == StatusCode::OK
            && pkj_replay_on_b.status() == StatusCode::BAD_REQUEST
            && pkj_replay_on_b.header(&WWW_AUTHENTICATE).is_none()
            && json_body(&pkj_replay_on_b, "pkj replay B")?["error"].as_str()
                == Some("invalid_client"),
        "cross-replica private_key_jwt jti replay was not rejected",
    )?;

    // 4. Cross-replica DPoP jti replay rejection.
    let shared_dpop_proof = sign_es256_dpop(
        &dpop_key,
        "POST",
        &token_htu,
        &format!("rep-dpop-replay-{now}"),
        now,
        Some(&nonce_from_b),
        None,
    );
    let dpop_on_a = rep_a.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("rep-dpop-a-assert-{now}"),
                now,
            )
        ),
        &[(DPOP_HEADER, shared_dpop_proof.clone())],
    )?;
    let dpop_replay_on_b = rep_b.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                cfg.issuer,
                &format!("rep-dpop-b-assert-{now}"),
                now,
            )
        ),
        &[(DPOP_HEADER, shared_dpop_proof)],
    )?;
    report.assert_ok(
        "cross-replica DPoP jti replay: Replica A consumes proof jti and Replica B rejects replay with invalid_dpop_proof",
        dpop_on_a.status() == StatusCode::OK
            && dpop_replay_on_b.status() == StatusCode::BAD_REQUEST
            && json_body(&dpop_replay_on_b, "dpop replay B")?["error"].as_str()
                == Some("invalid_dpop_proof"),
        "cross-replica DPoP jti replay was not rejected",
    )?;

    // 5. Cross-replica PAR parking & single-use: push on Replica A -> authorize on Replica B -> exchange on Replica A -> replay on Replica A fails.
    let par_verifier = "replica-par-verifier-0123456789abcdefghijklmnopqrst";
    let par_challenge = URL_SAFE_NO_PAD.encode(sha256(par_verifier.as_bytes()));
    let par_push_a = rep_a.post_form(
        "/oauth2/par",
        &format!(
            "response_type=code&redirect_uri={}&scope=openid%20example%3Aread&state=rep-par-1\
             &code_challenge={par_challenge}&code_challenge_method=S256\
             &client_assertion_type={assertion_type}&client_assertion={}",
            pct_encode(PAR_REDIRECT),
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                PAR_CLIENT,
                cfg.issuer,
                &format!("rep-par-push-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &par_htu,
                &format!("rep-par-push-dpop-{now}"),
                now,
                Some(&nonce_from_b),
                None,
            ),
        )],
    )?;
    let par_uri = json_body(&par_push_a, "replica A par push")?["request_uri"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let (par_code_b, _, _) = rep_b.complete_authorize_path(
        &format!(
            "/oauth2/authorize?client_id={PAR_CLIENT}&request_uri={}",
            pct_encode(&par_uri)
        ),
        None,
    )?;
    let par_exchange_a = rep_a.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=authorization_code&code={par_code_b}&redirect_uri={}\
             &code_verifier={par_verifier}\
             &client_assertion_type={assertion_type}&client_assertion={}",
            pct_encode(PAR_REDIRECT),
            sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                PAR_CLIENT,
                cfg.issuer,
                &format!("rep-par-exch-{now}"),
                now,
            )
        ),
        &[(
            DPOP_HEADER,
            sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu,
                &format!("rep-par-exch-dpop-{now}"),
                now,
                Some(&nonce_from_b),
                None,
            ),
        )],
    )?;
    let par_replay_a = rep_a.get(
        &format!(
            "/oauth2/authorize?client_id={PAR_CLIENT}&request_uri={}",
            pct_encode(&par_uri)
        ),
        &[],
    )?;
    report.assert_ok(
        "cross-replica PAR parking: push on Replica A, authorize on Replica B, exchange on Replica A, and replay fails closed with 400",
        par_push_a.status() == StatusCode::CREATED
            && par_exchange_a.status() == StatusCode::OK
            && par_replay_a.status() == StatusCode::BAD_REQUEST
            && par_replay_a.header(&LOCATION).is_none(),
        "cross-replica PAR flow or single-use replay check failed",
    )?;

    // 6. Cross-replica live client JWKS rotation: mutate on Replica A -> authenticate on Replica B.
    let rep_rot_id = format!("svc-rep-rot-{now}");
    let rep_v1 = Es256SigningKey::from_scalar([0x91_u8; 32]).map_err(|e| e.to_string())?;
    let rep_v2 = Ed25519SigningKey::from_seed([0x92_u8; 32]);
    let create_a = rep_a_adm.admin_json(
        Method::POST,
        "/admin/v1/clients",
        cfg.admin_token,
        Some(&json!({
            "identifier": rep_rot_id,
            "client_type": "web",
            "grant_types": ["client_credentials"],
            "scopes": ["example:read"],
            "audience": ["https://api.example.test"],
            "jwks": { "keys": [es256_public_jwk("rep-v1", &rep_v1)] }
        })),
    )?;
    let auth_v1_b = rep_b.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &rep_v1,
                "rep-v1",
                &rep_rot_id,
                cfg.issuer,
                &format!("rep-rot-v1-a-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let rotate_a = rep_a_adm.admin_json(
        Method::PUT,
        &format!("/admin/v1/clients/{rep_rot_id}/jwks"),
        cfg.admin_token,
        Some(&json!({ "keys": [ed25519_public_jwk("rep-v2", &rep_v2)] })),
    )?;
    let old_v1_b = rep_b.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_es256_assertion(
                &rep_v1,
                "rep-v1",
                &rep_rot_id,
                cfg.issuer,
                &format!("rep-rot-v1-b-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let new_v2_b = rep_b.post_form(
        "/oauth2/token",
        &format!(
            "grant_type=client_credentials&scope=example%3Aread\
             &client_assertion_type={assertion_type}&client_assertion={}",
            sign_ed25519_assertion(
                &rep_v2,
                "rep-v2",
                &rep_rot_id,
                cfg.issuer,
                &format!("rep-rot-v2-b-{now}"),
                now,
            )
        ),
        &[],
    )?;
    let delete_b = rep_b_adm.admin_json(
        Method::DELETE,
        &format!("/admin/v1/clients/{rep_rot_id}"),
        cfg.admin_token,
        None,
    )?;
    report.assert_ok(
        "cross-replica live client JWKS rotation: update on Replica A takes effect immediately on Replica B",
        create_a.status() == StatusCode::CREATED
            && auth_v1_b.status() == StatusCode::OK
            && rotate_a.status() == StatusCode::OK
            && old_v1_b.status() == StatusCode::BAD_REQUEST
            && old_v1_b.header(&WWW_AUTHENTICATE).is_none()
            && new_v2_b.status() == StatusCode::OK
            && delete_b.status() == StatusCode::NO_CONTENT,
        "cross-replica JWKS rotation check failed",
    )?;

    // 7. Timed burst latency measurement across Replica A and Replica B over
    // persistent TLS 1.3 + HTTP/2 connections against live PostgreSQL 18.
    let connector = build_tls_connector(cfg.ca_cert)?;
    let rep_a_public = cfg.replica_a_public.to_owned();
    let rep_b_public = cfg.replica_b_public.to_owned();
    let issuer_owned = cfg.issuer.to_owned();
    let token_burst = cfg.token_burst;
    let par_burst = cfg.par_burst;
    let nonce_init = nonce_from_b.clone();
    let token_htu_owned = token_htu.clone();
    let par_htu_owned = par_htu.clone();
    let assertion_type_owned = assertion_type.clone();
    let par_challenge_owned = par_challenge.clone();

    let (token_latencies, par_latencies) = super::run_async(async move {
        let mut conn_a = PersistentH2::connect(&rep_a_public, &connector).await?;
        let mut conn_b = PersistentH2::connect(&rep_b_public, &connector).await?;

        let mut active_nonce = nonce_init;
        let mut tok_ms = Vec::with_capacity(token_burst);
        for i in 0..token_burst {
            let assertion = sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                SERVICE_CLIENT,
                &issuer_owned,
                &format!("burst-tok-a-{now}-{i}"),
                unix_now_secs(),
            );
            let proof = sign_es256_dpop(
                &dpop_key,
                "POST",
                &token_htu_owned,
                &format!("burst-tok-dpop-{now}-{i}"),
                unix_now_secs(),
                Some(&active_nonce),
                None,
            );
            let body = format!(
                "grant_type=client_credentials&scope=example%3Aread\
                 &client_assertion_type={assertion_type_owned}&client_assertion={assertion}"
            );
            let conn = if i % 2 == 0 { &mut conn_a } else { &mut conn_b };
            let started = Instant::now();
            let (status, next_nonce, _) =
                conn.post_form("/oauth2/token", &body, Some(&proof)).await?;
            let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
            if status != StatusCode::OK {
                return Err(format!("token burst request {i} returned {status}"));
            }
            if let Some(n) = next_nonce {
                active_nonce = n;
            }
            tok_ms.push(elapsed_ms);
        }

        let mut par_ms = Vec::with_capacity(par_burst);
        for i in 0..par_burst {
            let assertion = sign_es256_assertion(
                &svc_es256,
                ES256_KID,
                PAR_CLIENT,
                &issuer_owned,
                &format!("burst-par-a-{now}-{i}"),
                unix_now_secs(),
            );
            let proof = sign_es256_dpop(
                &dpop_key,
                "POST",
                &par_htu_owned,
                &format!("burst-par-dpop-{now}-{i}"),
                unix_now_secs(),
                Some(&active_nonce),
                None,
            );
            let body = format!(
                "response_type=code&redirect_uri={}&scope=openid%20example%3Aread&state=b-{i}\
                 &code_challenge={par_challenge_owned}&code_challenge_method=S256\
                 &client_assertion_type={assertion_type_owned}&client_assertion={assertion}",
                pct_encode(PAR_REDIRECT),
            );
            let conn = if i % 2 == 0 { &mut conn_a } else { &mut conn_b };
            let started = Instant::now();
            let (status, next_nonce, _) =
                conn.post_form("/oauth2/par", &body, Some(&proof)).await?;
            let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
            if status != StatusCode::CREATED {
                return Err(format!("PAR burst request {i} returned {status}"));
            }
            if let Some(n) = next_nonce {
                active_nonce = n;
            }
            par_ms.push(elapsed_ms);
        }

        Ok::<(Vec<f64>, Vec<f64>), String>((tok_ms, par_ms))
    })?;

    let mut tok_sorted = token_latencies;
    tok_sorted.sort_by(f64::total_cmp);
    let tok_p50 = percentile(&tok_sorted, 0.50);
    let tok_p95 = percentile(&tok_sorted, 0.95);
    let tok_p99 = percentile(&tok_sorted, 0.99);
    let tok_max = tok_sorted.last().copied().unwrap_or(0.0);

    let mut par_sorted = par_latencies;
    par_sorted.sort_by(f64::total_cmp);
    let par_p50 = percentile(&par_sorted, 0.50);
    let par_p95 = percentile(&par_sorted, 0.95);
    let par_p99 = percentile(&par_sorted, 0.99);
    let par_max = par_sorted.last().copied().unwrap_or(0.0);

    report.assert_ok(
        &format!(
            "two-replica PostgreSQL 18 token burst ({} private_key_jwt + DPoP requests): p50={tok_p50:.2} ms, p95={tok_p95:.2} ms, p99={tok_p99:.2} ms, max={tok_max:.2} ms",
            cfg.token_burst
        ),
        tok_sorted.len() == cfg.token_burst,
        "token burst did not complete all requests",
    )?;
    report.assert_ok(
        &format!(
            "two-replica PostgreSQL 18 PAR burst ({} private_key_jwt + DPoP pushes): p50={par_p50:.2} ms, p95={par_p95:.2} ms, p99={par_p99:.2} ms, max={par_max:.2} ms",
            cfg.par_burst
        ),
        par_sorted.len() == cfg.par_burst,
        "PAR burst did not complete all requests",
    )?;

    Ok(())
}
