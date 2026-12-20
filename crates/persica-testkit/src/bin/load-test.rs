//! Release-mode performance benchmark and TLS 1.3 / HTTP/2 load-test harness.
//!
//! Measures every row of the `docs/architecture/architecture.md` quality-target table using
//! zero external load-testing dependencies:
//! 1. Isolated ES256 and Ed25519 verification throughput (`carozo-crypto`).
//! 2. Cold startup-to-ready latency against a release `persica-server` binary.
//! 3. Resident memory (RSS) at rest.
//! 4. Warm-cache `GET /oauth2/jwks` latency under concurrent HTTP/2 load.
//! 5. Real `POST /oauth2/token` ES256 issuance latency (p50, p95, p99) under
//!    sustained concurrent HTTP/2 load using rotating refresh-token families.
//! 6. Incremental resident memory per idle keep-alive TLS 1.3 / HTTP/2
//!    connection.
//! 7. Concurrent rate-limiter contention and unverified `X-Forwarded-For`
//!    refusal under a tight per-socket-IP ceiling.
//! 8. Optional PostgreSQL 18 release benchmarks (`--postgres-url`): cold
//!    startup and idle RSS, concurrent refresh-token rotation, concurrent PAR
//!    (`private_key_jwt` + DPoP + `ReplayStore`), concurrent
//!    `client_credentials` (`private_key_jwt` + DPoP), `AuditSink` query and
//!    `persica_audit_sink_errors_total` verification, and loaded RSS.
//!
//! # Security invariant
//!
//! Connects only to loopback listeners minted for this run, trusts only the
//! specified development CA certificate, writes database URL files at mode
//! `0600`, and prints only aggregate latency, throughput, count, and memory
//! metrics (never tokens, cookies, database URIs, or secrets).

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::CLIENT_ASSERTION_TYPE_JWT_BEARER;
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey, sha256};
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, LOCATION, RETRY_AFTER, SET_COOKIE,
};
use http::{HeaderMap, Method, StatusCode};
use persica_testkit::scan;
use persica_testkit::wire::{self, Request};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{Barrier, Mutex};
use tokio_rustls::TlsConnector;

const DEMO_PASSWORD: &str = "demo-password-for-development";
const ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const PG_SERVICE_CLIENT: &str = "pg-service-client";
const PG_SERVICE_KID: &str = "pg-load-es256-1";
const PG_SERVICE_REDIRECT: &str = "https://127.0.0.1:5174/callback";
const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE_HEADER: HeaderName = HeaderName::from_static("dpop-nonce");
const X_FORWARDED_FOR_HEADER: HeaderName = HeaderName::from_static("x-forwarded-for");

struct Args {
    server_bin: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    fixture_keys_dir: PathBuf,
    fixture_verifier: PathBuf,
    token_target_rps: usize,
    token_duration_secs: u64,
    jwks_requests: usize,
    idle_connections: usize,
    postgres_url: Option<String>,
    pg_target_rps: usize,
    pg_duration_secs: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut iter = env::args().skip(1);
    let server_bin = PathBuf::from(iter.next().ok_or(
        "usage: load-test <persica-bin> <cert> <key> <keys-dir> <demo-phc> \
         [--token-rps N] [--token-secs S] [--jwks-reqs N] [--idle N] \
         [--postgres-url URI] [--pg-rps N] [--pg-secs S]",
    )?);
    let cert_path = PathBuf::from(iter.next().ok_or("missing cert path")?);
    let key_path = PathBuf::from(iter.next().ok_or("missing key path")?);
    let fixture_keys_dir = PathBuf::from(iter.next().ok_or("missing keys dir")?);
    let fixture_verifier = PathBuf::from(iter.next().ok_or("missing verifier path")?);

    let mut token_target_rps: usize = 1_000;
    let mut token_duration_secs: u64 = 3;
    let mut jwks_requests: usize = 20_000;
    let mut idle_connections: usize = 1_000;
    let mut postgres_url: Option<String> = None;
    let mut pg_target_rps: usize = 250;
    let mut pg_duration_secs: u64 = 3;

    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--token-rps" => {
                let v = iter.next().ok_or("missing --token-rps value")?;
                token_target_rps = v.parse().map_err(|_| "invalid --token-rps")?;
            }
            "--token-secs" => {
                let v = iter.next().ok_or("missing --token-secs value")?;
                token_duration_secs = v.parse().map_err(|_| "invalid --token-secs")?;
            }
            "--jwks-reqs" => {
                let v = iter.next().ok_or("missing --jwks-reqs value")?;
                jwks_requests = v.parse().map_err(|_| "invalid --jwks-reqs")?;
            }
            "--idle" => {
                let v = iter.next().ok_or("missing --idle value")?;
                idle_connections = v.parse().map_err(|_| "invalid --idle")?;
            }
            "--postgres-url" => {
                let v = iter.next().ok_or("missing --postgres-url value")?;
                if v.trim().is_empty() {
                    return Err("--postgres-url must not be empty".into());
                }
                postgres_url = Some(v);
            }
            "--pg-rps" => {
                let v = iter.next().ok_or("missing --pg-rps value")?;
                pg_target_rps = v.parse().map_err(|_| "invalid --pg-rps")?;
            }
            "--pg-secs" => {
                let v = iter.next().ok_or("missing --pg-secs value")?;
                pg_duration_secs = v.parse().map_err(|_| "invalid --pg-secs")?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    if pg_target_rps == 0 {
        return Err("--pg-rps must be greater than zero".into());
    }
    if pg_duration_secs == 0 {
        return Err("--pg-secs must be greater than zero".into());
    }

    Ok(Args {
        server_bin,
        cert_path,
        key_path,
        fixture_keys_dir,
        fixture_verifier,
        token_target_rps,
        token_duration_secs,
        jwks_requests,
        idle_connections,
        postgres_url,
        pg_target_rps,
        pg_duration_secs,
    })
}

/// Owns a spawned `persica-server` child process and terminates it on drop.
struct ManagedServer {
    child: Child,
}

impl ManagedServer {
    fn spawn(server_bin: &Path, cfg_path: &Path) -> Result<Self, String> {
        let child = Command::new(server_bin)
            .args(["serve", "--config"])
            .arg(cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn server: {e}"))?;
        Ok(Self { child })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn check_alive(&mut self, label: &str) -> Result<(), String> {
        if let Some(status) = self
            .child
            .try_wait()
            .map_err(|e| format!("poll {label} process: {e}"))?
        {
            return Err(format!("{label} exited prematurely with {status}"));
        }
        Ok(())
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ManagedServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
        .map_err(|e| format!("tls13: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn open_h2_client(
    addr: SocketAddr,
    connector: &TlsConnector,
) -> Result<(h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>), String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map_err(|e| format!("tls connect: {e}"))?;
    let (send, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((send, driver))
}

async fn h2_request_with_headers(
    send: &mut h2::client::SendRequest<Bytes>,
    method: Method,
    uri: &str,
    headers: &[(HeaderName, HeaderValue)],
    body: Bytes,
) -> Result<(StatusCode, HeaderMap, Bytes), String> {
    let mut ready = send
        .clone()
        .ready()
        .await
        .map_err(|e| format!("h2 ready: {e}"))?;
    let mut builder = http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let req = builder.body(()).map_err(|e| format!("build req: {e}"))?;
    let end_stream = body.is_empty();
    let (resp_fut, mut send_stream) = ready
        .send_request(req, end_stream)
        .map_err(|e| format!("send_request: {e}"))?;
    if !end_stream {
        send_stream
            .send_data(body, true)
            .map_err(|e| format!("send_data: {e}"))?;
    }
    let resp = resp_fut.await.map_err(|e| format!("resp: {e}"))?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let mut recv = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(|e| format!("body chunk: {e}"))?;
        let _ = recv.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    Ok((status, resp_headers, Bytes::from(out)))
}

async fn h2_request(
    send: &mut h2::client::SendRequest<Bytes>,
    method: Method,
    uri: &str,
    content_type: Option<&str>,
    body: Bytes,
) -> Result<(StatusCode, Bytes), String> {
    let mut headers = Vec::new();
    if let Some(ct) = content_type {
        headers.push((
            CONTENT_TYPE,
            HeaderValue::from_str(ct).map_err(|e| format!("content-type header: {e}"))?,
        ));
    }
    let (status, _, bytes) = h2_request_with_headers(send, method, uri, &headers, body).await?;
    Ok((status, bytes))
}

async fn wait_for_ready(
    server: &mut ManagedServer,
    label: &str,
    addr: SocketAddr,
    connector: &TlsConnector,
    ready_uri: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<f64, String> {
    let started = Instant::now();
    loop {
        server.check_alive(label)?;
        if let Ok((mut send, driver)) = open_h2_client(addr, connector).await
            && let Ok((status, _)) =
                h2_request(&mut send, Method::GET, ready_uri, None, Bytes::new()).await
            && status == StatusCode::OK
        {
            let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
            drop(send);
            driver.abort();
            return Ok(elapsed_ms);
        }
        if started.elapsed() > timeout {
            return Err(format!("{label} did not become ready within {:?}", timeout));
        }
        tokio::time::sleep(poll_interval).await;
    }
}

fn write_private_file(path: &Path, content: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("open private file {}: {e}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write private file {}: {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|e| format!("write private file {}: {e}", path.display()))
    }
}

fn generate_es256_key() -> Result<Es256SigningKey, String> {
    for _ in 0..16 {
        let mut scalar = [0u8; 32];
        getrandom::fill(&mut scalar).map_err(|e| format!("entropy failure: {e}"))?;
        if let Ok(key) = Es256SigningKey::from_scalar(scalar) {
            return Ok(key);
        }
    }
    Err("could not generate a valid P-256 scalar".into())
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

fn es256_dpop_jwk(key: &Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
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

fn sign_es256_dpop(
    key: &Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_secs: i64,
    nonce: Option<&str>,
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
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header encodes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload encodes")),
    );
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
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

fn process_rss_kib(pid: u32) -> Result<u64, String> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .map_err(|e| format!("ps failed: {e}"))?;
    if !output.status.success() {
        return Err(format!("ps exited with {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.trim()
        .parse::<u64>()
        .map_err(|e| format!("parse rss `{}`: {e}", text.trim()))
}

fn percentile_us(sorted_us: &[u64], pct: f64) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = ((sorted_us.len() as f64) * pct / 100.0).ceil() as usize;
    sorted_us[idx.saturating_sub(1).min(sorted_us.len() - 1)]
}

fn write_load_config(
    path: &Path,
    port: u16,
    admin_port: Option<u16>,
    max_connections: usize,
    args: &Args,
    admin_verifier: &Path,
) -> Result<(), String> {
    write_memory_config(
        path,
        port,
        admin_port,
        max_connections,
        100_000,
        args,
        admin_verifier,
    )
}

fn write_memory_config(
    path: &Path,
    port: u16,
    admin_port: Option<u16>,
    max_connections: usize,
    public_rpm: u32,
    args: &Args,
    admin_verifier: &Path,
) -> Result<(), String> {
    let admin_block = match admin_port {
        Some(ap) => format!(
            r#"
[admin]
listen = "127.0.0.1:{ap}"
token_verifier = "{av}"
accept_fixture_token = true
"#,
            av = admin_verifier.display(),
        ),
        None => String::new(),
    };
    let cfg = format!(
        r#"[server]
listen = "127.0.0.1:{port}"
issuer = "https://127.0.0.1:{port}"
max_connections = {max_connections}

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[rate_limit]
public_requests_per_minute = {public_rpm}
admin_requests_per_minute = 100000

[keys]
directory = "{keys}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = true
{admin_block}
[[clients]]
identifier = "load-client"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["openid", "example:read"]
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{verifier}"
"#,
        keys = args.fixture_keys_dir.display(),
        cert = args.cert_path.display(),
        key = args.key_path.display(),
        verifier = args.fixture_verifier.display(),
    );
    fs::write(path, cfg).map_err(|e| format!("write config: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn write_pg_load_config(
    path: &Path,
    port: u16,
    admin_port: u16,
    url_file: &Path,
    client_jwks_file: &Path,
    args: &Args,
    admin_verifier: &Path,
) -> Result<(), String> {
    let cfg = format!(
        r#"[server]
listen = "127.0.0.1:{port}"
issuer = "https://127.0.0.1:{port}"
max_connections = 1024

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
par_request_lifetime_seconds = 60
require_pushed_authorization_requests = false

[dpop]
require_nonce = true
nonce_lifetime_seconds = 120

[rate_limit]
public_requests_per_minute = 100000
admin_requests_per_minute = 100000

[store]
url_file = "{url_file}"
max_connections = 32
acquire_timeout_seconds = 5
idle_timeout_seconds = 300
statement_timeout_seconds = 5

[keys]
directory = "{keys}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:{admin_port}"
token_verifier = "{admin_verifier}"
accept_fixture_token = true

[[clients]]
identifier = "load-client"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["openid", "example:read"]
audience = ["https://api.example.test"]

[[clients]]
identifier = "{service_client}"
client_type = "web"
grant_types = ["authorization_code", "refresh_token", "client_credentials"]
redirect_uris = ["{service_redirect}"]
scopes = ["openid", "example:read"]
audience = ["https://api.example.test"]
jwks_file = "{client_jwks}"
dpop_bound_access_tokens = true

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{verifier}"
"#,
        url_file = url_file.display(),
        keys = args.fixture_keys_dir.display(),
        cert = args.cert_path.display(),
        key = args.key_path.display(),
        admin_verifier = admin_verifier.display(),
        service_client = PG_SERVICE_CLIENT,
        service_redirect = PG_SERVICE_REDIRECT,
        client_jwks = client_jwks_file.display(),
        verifier = args.fixture_verifier.display(),
    );
    fs::write(path, cfg).map_err(|e| format!("write pg config: {e}"))
}

struct WorkloadStats {
    reqs: usize,
    errors: usize,
    rps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
}

impl WorkloadStats {
    fn from_samples(mut latencies_us: Vec<u64>, errors: usize, elapsed_secs: f64) -> Self {
        latencies_us.sort_unstable();
        let reqs = latencies_us.len();
        let rps = if elapsed_secs > 0.0 {
            reqs as f64 / elapsed_secs
        } else {
            0.0
        };
        Self {
            reqs,
            errors,
            rps,
            p50_ms: percentile_us(&latencies_us, 50.0) as f64 / 1_000.0,
            p95_ms: percentile_us(&latencies_us, 95.0) as f64 / 1_000.0,
            p99_ms: percentile_us(&latencies_us, 99.0) as f64 / 1_000.0,
        }
    }
}

async fn run_refresh_rotation_workload(
    addr: SocketAddr,
    base_url: &str,
    cert_path: &Path,
    connector: &TlsConnector,
    target_rps: usize,
    duration_secs: u64,
) -> Result<WorkloadStats, String> {
    let workers: usize = 16;
    let mut seed_tokens = Vec::with_capacity(workers);
    for _ in 0..workers {
        seed_tokens.push(mint_refresh_token(base_url, cert_path).await?);
    }
    let token_uri = Arc::new(format!("{base_url}/oauth2/token"));
    let total_reqs = target_rps * (duration_secs as usize);
    let reqs_per_worker = (total_reqs / workers).max(1);
    let interval_us = (1_000_000.0 * (workers as f64) / (target_rps as f64)) as u64;
    let latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(
        reqs_per_worker * workers,
    )));
    let errors = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(workers);
    let started = Instant::now();
    for (idx, initial_refresh) in seed_tokens.into_iter().enumerate() {
        let conn = connector.clone();
        let uri = Arc::clone(&token_uri);
        let lats = Arc::clone(&latencies);
        let errs = Arc::clone(&errors);
        handles.push(tokio::spawn(async move {
            let (mut send, driver) = match open_h2_client(addr, &conn).await {
                Ok(pair) => pair,
                Err(_) => {
                    errs.fetch_add(reqs_per_worker, Ordering::Relaxed);
                    return;
                }
            };
            let mut current_refresh = initial_refresh;
            let mut local = Vec::with_capacity(reqs_per_worker);
            let stagger = Duration::from_micros((interval_us / workers as u64) * idx as u64);
            let worker_start = Instant::now() + stagger;
            for step in 0..reqs_per_worker {
                let target_time = worker_start + Duration::from_micros(interval_us * step as u64);
                let now = Instant::now();
                if target_time > now {
                    tokio::time::sleep(target_time - now).await;
                }
                let body = Bytes::from(format!(
                    "grant_type=refresh_token&refresh_token={current_refresh}&client_id=load-client"
                ));
                let t0 = Instant::now();
                match h2_request(&mut send, Method::POST, &uri, Some(FORM_CONTENT_TYPE), body).await
                {
                    Ok((StatusCode::OK, resp_bytes)) => {
                        local.push(t0.elapsed().as_micros() as u64);
                        if let Ok(json) = serde_json::from_slice::<Value>(&resp_bytes)
                            && let Some(next) = json["refresh_token"].as_str()
                        {
                            current_refresh = next.to_owned();
                        } else {
                            errs.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                    _ => {
                        errs.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            drop(send);
            driver.abort();
            lats.lock().await.extend_from_slice(&local);
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let err_count = errors.load(Ordering::Relaxed);
    let samples = latencies.lock().await.clone();
    Ok(WorkloadStats::from_samples(samples, err_count, elapsed))
}

async fn prime_dpop_nonce(
    addr: SocketAddr,
    connector: &TlsConnector,
    issuer: &str,
    endpoint_uri: &str,
    client_key: &Es256SigningKey,
    dpop_key: &Es256SigningKey,
) -> Result<String, String> {
    let (mut send, driver) = open_h2_client(addr, connector).await?;
    let now = unix_now_secs();
    let assertion = sign_es256_assertion(
        client_key,
        PG_SERVICE_KID,
        PG_SERVICE_CLIENT,
        issuer,
        &format!("pg-prime-assert-{now}"),
        now,
    );
    let proof = sign_es256_dpop(
        dpop_key,
        "POST",
        endpoint_uri,
        &format!("pg-prime-dpop-{now}"),
        now,
        None,
    );
    let body = format!(
        "grant_type=client_credentials&scope=example%3Aread\
         &client_assertion_type={}&client_assertion={assertion}",
        pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
    );
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static(FORM_CONTENT_TYPE)),
        (
            DPOP_HEADER,
            HeaderValue::from_str(&proof).map_err(|e| format!("dpop header: {e}"))?,
        ),
    ];
    let (status, resp_headers, resp_bytes) = h2_request_with_headers(
        &mut send,
        Method::POST,
        endpoint_uri,
        &headers,
        Bytes::from(body),
    )
    .await?;
    drop(send);
    driver.abort();

    let nonce = resp_headers
        .get(&DPOP_NONCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if status == StatusCode::BAD_REQUEST
        && serde_json::from_slice::<Value>(&resp_bytes)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_owned))
            .as_deref()
            == Some("use_dpop_nonce")
        && let Some(n) = nonce
    {
        return Ok(n);
    }
    Err(format!(
        "expected 400 use_dpop_nonce with DPoP-Nonce header while priming, got {status}"
    ))
}

#[derive(Clone, Copy)]
enum SignedWorkloadKind {
    Par,
    ClientCredentials,
}

#[allow(clippy::too_many_arguments)]
async fn run_signed_dpop_workload(
    kind: SignedWorkloadKind,
    addr: SocketAddr,
    connector: &TlsConnector,
    issuer: &str,
    endpoint_uri: &str,
    client_key: Arc<Es256SigningKey>,
    dpop_key: Arc<Es256SigningKey>,
    initial_nonce: String,
    target_rps: usize,
    duration_secs: u64,
) -> Result<(WorkloadStats, String), String> {
    let workers: usize = 16;
    let total_reqs = target_rps * (duration_secs as usize);
    let reqs_per_worker = (total_reqs / workers).max(1);
    let interval_us = (1_000_000.0 * (workers as f64) / (target_rps as f64)) as u64;
    let assertion_type = Arc::new(pct_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER));
    let par_redirect = Arc::new(pct_encode(PG_SERVICE_REDIRECT));
    let par_challenge = Arc::new(URL_SAFE_NO_PAD.encode(sha256(
        b"pg-load-par-pkce-verifier-0123456789abcdef0123456789",
    )));
    let issuer_arc = Arc::new(issuer.to_owned());
    let endpoint_arc = Arc::new(endpoint_uri.to_owned());
    let expected_status = match kind {
        SignedWorkloadKind::Par => StatusCode::CREATED,
        SignedWorkloadKind::ClientCredentials => StatusCode::OK,
    };
    let tag = match kind {
        SignedWorkloadKind::Par => "par",
        SignedWorkloadKind::ClientCredentials => "cc",
    };

    let latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(
        reqs_per_worker * workers,
    )));
    let errors = Arc::new(AtomicUsize::new(0));
    let latest_nonce = Arc::new(Mutex::new(initial_nonce.clone()));
    let mut handles = Vec::with_capacity(workers);
    let started = Instant::now();

    for idx in 0..workers {
        let conn = connector.clone();
        let uri = Arc::clone(&endpoint_arc);
        let iss = Arc::clone(&issuer_arc);
        let ckey = Arc::clone(&client_key);
        let dkey = Arc::clone(&dpop_key);
        let atype = Arc::clone(&assertion_type);
        let redir = Arc::clone(&par_redirect);
        let chal = Arc::clone(&par_challenge);
        let lats = Arc::clone(&latencies);
        let errs = Arc::clone(&errors);
        let shared_nonce = Arc::clone(&latest_nonce);
        let mut active_nonce = initial_nonce.clone();

        handles.push(tokio::spawn(async move {
            let (mut send, driver) = match open_h2_client(addr, &conn).await {
                Ok(pair) => pair,
                Err(_) => {
                    errs.fetch_add(reqs_per_worker, Ordering::Relaxed);
                    return;
                }
            };
            let mut local = Vec::with_capacity(reqs_per_worker);
            let stagger = Duration::from_micros((interval_us / workers as u64) * idx as u64);
            let worker_start = Instant::now() + stagger;
            for step in 0..reqs_per_worker {
                let target_time = worker_start + Duration::from_micros(interval_us * step as u64);
                let now_inst = Instant::now();
                if target_time > now_inst {
                    tokio::time::sleep(target_time - now_inst).await;
                }

                let mut succeeded = false;
                for attempt in 0..2u8 {
                    let now_secs = unix_now_secs();
                    let assertion = sign_es256_assertion(
                        &ckey,
                        PG_SERVICE_KID,
                        PG_SERVICE_CLIENT,
                        &iss,
                        &format!("pg-{tag}-a-{idx}-{step}-{attempt}-{now_secs}"),
                        now_secs,
                    );
                    let proof = sign_es256_dpop(
                        &dkey,
                        "POST",
                        &uri,
                        &format!("pg-{tag}-d-{idx}-{step}-{attempt}-{now_secs}"),
                        now_secs,
                        Some(&active_nonce),
                    );
                    let body = match kind {
                        SignedWorkloadKind::Par => format!(
                            "response_type=code&redirect_uri={redir}&scope=openid%20example%3Aread\
                             &state=pg-{idx}-{step}&code_challenge={chal}&code_challenge_method=S256\
                             &client_assertion_type={atype}&client_assertion={assertion}"
                        ),
                        SignedWorkloadKind::ClientCredentials => format!(
                            "grant_type=client_credentials&scope=example%3Aread\
                             &client_assertion_type={atype}&client_assertion={assertion}"
                        ),
                    };
                    let Ok(dpop_val) = HeaderValue::from_str(&proof) else {
                        break;
                    };
                    let headers = [
                        (CONTENT_TYPE, HeaderValue::from_static(FORM_CONTENT_TYPE)),
                        (DPOP_HEADER, dpop_val),
                    ];
                    let t0 = Instant::now();
                    match h2_request_with_headers(
                        &mut send,
                        Method::POST,
                        &uri,
                        &headers,
                        Bytes::from(body),
                    )
                    .await
                    {
                        Ok((status, resp_headers, resp_bytes)) => {
                            if let Some(next) = resp_headers
                                .get(&DPOP_NONCE_HEADER)
                                .and_then(|v| v.to_str().ok())
                            {
                                active_nonce = next.to_owned();
                            }
                            if status == expected_status {
                                local.push(t0.elapsed().as_micros() as u64);
                                succeeded = true;
                                break;
                            }
                            let rotated = status == StatusCode::BAD_REQUEST
                                && serde_json::from_slice::<Value>(&resp_bytes)
                                    .ok()
                                    .and_then(|v| v["error"].as_str().map(str::to_owned))
                                    .as_deref()
                                    == Some("use_dpop_nonce");
                            if !rotated {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !succeeded {
                    errs.fetch_add(1, Ordering::Relaxed);
                }
            }
            drop(send);
            driver.abort();
            lats.lock().await.extend_from_slice(&local);
            *shared_nonce.lock().await = active_nonce;
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let err_count = errors.load(Ordering::Relaxed);
    let samples = latencies.lock().await.clone();
    let next_nonce = latest_nonce.lock().await.clone();
    Ok((
        WorkloadStats::from_samples(samples, err_count, elapsed),
        next_nonce,
    ))
}

async fn query_admin_audit_records(
    admin_url: &str,
    cert_path: &Path,
    query: &str,
) -> Result<usize, String> {
    let req = Request::get().with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}"))
            .map_err(|e| format!("admin auth header: {e}"))?,
    );
    let resp = wire::send_async(
        &format!("{admin_url}/admin/v1/audit?{query}"),
        Some(cert_path),
        &req,
    )
    .await
    .map_err(|e| format!("query /admin/v1/audit?{query}: {e}"))?;
    if resp.status() != StatusCode::OK {
        return Err(format!(
            "/admin/v1/audit?{query} returned status {}",
            resp.status()
        ));
    }
    let page: Value = serde_json::from_slice(resp.body())
        .map_err(|e| format!("decode /admin/v1/audit?{query} JSON: {e}"))?;
    let count = page["records"]
        .as_array()
        .ok_or_else(|| format!("/admin/v1/audit?{query} omitted records array"))?
        .len();
    Ok(count)
}

async fn run_pg_benchmarks(
    args: &Args,
    work_dir: &Path,
    connector: &TlsConnector,
    admin_verifier: &Path,
    pg_url: &str,
) -> Result<(), String> {
    let pg_port = free_loopback_port()?;
    let pg_admin_port = free_loopback_port()?;
    let url_file = work_dir.join("pg-db.url");
    write_private_file(&url_file, &format!("{pg_url}\n"))?;

    let client_key = Arc::new(generate_es256_key()?);
    let dpop_key = Arc::new(generate_es256_key()?);
    let client_jwks_file = work_dir.join("pg-client-jwks.json");
    let jwks_doc = json!({
        "keys": [es256_public_jwk(PG_SERVICE_KID, &client_key)]
    });
    fs::write(
        &client_jwks_file,
        serde_json::to_vec_pretty(&jwks_doc).map_err(|e| format!("encode client JWKS: {e}"))?,
    )
    .map_err(|e| format!("write client JWKS: {e}"))?;

    let pg_cfg_path = work_dir.join("pg-load.toml");
    write_pg_load_config(
        &pg_cfg_path,
        pg_port,
        pg_admin_port,
        &url_file,
        &client_jwks_file,
        args,
        admin_verifier,
    )?;

    // Run schema migrations against PostgreSQL 18 before launching `serve`.
    let migrate_out = Command::new(&args.server_bin)
        .args(["migrate", "--config"])
        .arg(&pg_cfg_path)
        .output()
        .map_err(|e| format!("run persica migrate: {e}"))?;
    if !migrate_out.status.success() {
        let stderr = String::from_utf8_lossy(&migrate_out.stderr);
        let stdout = String::from_utf8_lossy(&migrate_out.stdout);
        return Err(format!(
            "persica migrate failed ({}): {stdout} {stderr}",
            migrate_out.status
        ));
    }

    let pg_addr: SocketAddr = format!("127.0.0.1:{pg_port}").parse().unwrap();
    let pg_base_url = format!("https://127.0.0.1:{pg_port}");
    let pg_admin_url = format!("https://127.0.0.1:{pg_admin_port}");
    let pg_ready_uri = format!("{pg_base_url}/readyz");

    let mut pg_server = ManagedServer::spawn(&args.server_bin, &pg_cfg_path)?;
    let pg_startup_ms = wait_for_ready(
        &mut pg_server,
        "postgres load server",
        pg_addr,
        connector,
        &pg_ready_uri,
        Duration::from_secs(15),
        Duration::from_millis(5),
    )
    .await?;
    let pg_idle_rss_kib = process_rss_kib(pg_server.pid())?;
    let pg_idle_rss_mb = pg_idle_rss_kib as f64 / 1024.0;
    println!("metric pg_startup_to_ready: ms={pg_startup_ms:.2}");
    println!("metric pg_rss_at_rest: rss_mb={pg_idle_rss_mb:.2} rss_kib={pg_idle_rss_kib}");

    // Workload A: PostgreSQL token refresh rotation + AuditSink
    let refresh_stats = run_refresh_rotation_workload(
        pg_addr,
        &pg_base_url,
        &args.cert_path,
        connector,
        args.pg_target_rps,
        args.pg_duration_secs,
    )
    .await?;
    println!(
        "metric pg_token_refresh_rotation: reqs={} errors={} rps={:.0} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",
        refresh_stats.reqs,
        refresh_stats.errors,
        refresh_stats.rps,
        refresh_stats.p50_ms,
        refresh_stats.p95_ms,
        refresh_stats.p99_ms,
    );
    if refresh_stats.errors > 0 || refresh_stats.reqs == 0 {
        return Err(format!(
            "PostgreSQL refresh rotation failed (reqs={}, errors={})",
            refresh_stats.reqs, refresh_stats.errors
        ));
    }

    // Prime an active DPoP-Nonce before driving concurrent PAR and client_credentials workloads.
    let token_uri = format!("{pg_base_url}/oauth2/token");
    let par_uri = format!("{pg_base_url}/oauth2/par");
    let initial_nonce = prime_dpop_nonce(
        pg_addr,
        connector,
        &pg_base_url,
        &token_uri,
        &client_key,
        &dpop_key,
    )
    .await?;

    // Workload B: PostgreSQL PAR + private_key_jwt + DPoP + ReplayStore + AuditSink
    let (par_stats, next_nonce) = run_signed_dpop_workload(
        SignedWorkloadKind::Par,
        pg_addr,
        connector,
        &pg_base_url,
        &par_uri,
        Arc::clone(&client_key),
        Arc::clone(&dpop_key),
        initial_nonce,
        args.pg_target_rps,
        args.pg_duration_secs,
    )
    .await?;
    println!(
        "metric pg_par_private_key_jwt_dpop: reqs={} errors={} rps={:.0} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",
        par_stats.reqs,
        par_stats.errors,
        par_stats.rps,
        par_stats.p50_ms,
        par_stats.p95_ms,
        par_stats.p99_ms,
    );
    if par_stats.errors > 0 || par_stats.reqs == 0 {
        return Err(format!(
            "PostgreSQL PAR workload failed (reqs={}, errors={})",
            par_stats.reqs, par_stats.errors
        ));
    }

    // Workload C: PostgreSQL client_credentials + private_key_jwt + DPoP + AuditSink
    let (cc_stats, _) = run_signed_dpop_workload(
        SignedWorkloadKind::ClientCredentials,
        pg_addr,
        connector,
        &pg_base_url,
        &token_uri,
        Arc::clone(&client_key),
        Arc::clone(&dpop_key),
        next_nonce,
        args.pg_target_rps,
        args.pg_duration_secs,
    )
    .await?;
    println!(
        "metric pg_client_credentials_dpop: reqs={} errors={} rps={:.0} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",
        cc_stats.reqs,
        cc_stats.errors,
        cc_stats.rps,
        cc_stats.p50_ms,
        cc_stats.p95_ms,
        cc_stats.p99_ms,
    );
    if cc_stats.errors > 0 || cc_stats.reqs == 0 {
        return Err(format!(
            "PostgreSQL client_credentials workload failed (reqs={}, errors={})",
            cc_stats.reqs, cc_stats.errors
        ));
    }

    // AuditSink verification + loaded RSS check
    let loaded_rss_kib = process_rss_kib(pg_server.pid())?;
    let loaded_rss_mb = loaded_rss_kib as f64 / 1024.0;
    let total_page = query_admin_audit_records(&pg_admin_url, &args.cert_path, "limit=200").await?;
    let refresh_audit = query_admin_audit_records(
        &pg_admin_url,
        &args.cert_path,
        "event=refresh_token_rotated&limit=200",
    )
    .await?;
    let par_audit = query_admin_audit_records(
        &pg_admin_url,
        &args.cert_path,
        "event=par_request_pushed&limit=200",
    )
    .await?;
    let cc_audit = query_admin_audit_records(
        &pg_admin_url,
        &args.cert_path,
        "event=client_credentials_issued&limit=200",
    )
    .await?;

    let metrics_req = Request::get().with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}"))
            .map_err(|e| format!("admin auth header: {e}"))?,
    );
    let metrics_resp = wire::send_async(
        &format!("{pg_admin_url}/metrics"),
        Some(&args.cert_path),
        &metrics_req,
    )
    .await
    .map_err(|e| format!("scrape postgres /metrics: {e}"))?;
    if metrics_resp.status() != StatusCode::OK {
        return Err(format!(
            "postgres /metrics returned status {}",
            metrics_resp.status()
        ));
    }
    let metrics_text = String::from_utf8_lossy(metrics_resp.body());
    let audit_sink_zero = metrics_text
        .lines()
        .any(|line| line.trim() == "persica_audit_sink_errors_total 0");
    println!(
        "metric pg_audit_sink_verification: page_records={total_page} refresh_token_rotated_sampled={refresh_audit} par_request_pushed_sampled={par_audit} client_credentials_issued_sampled={cc_audit} audit_sink_errors_zero={audit_sink_zero} loaded_rss_mb={loaded_rss_mb:.2} loaded_rss_kib={loaded_rss_kib}"
    );
    if total_page == 0 || refresh_audit == 0 || par_audit == 0 || cc_audit == 0 {
        return Err(format!(
            "expected non-zero persisted PostgreSQL audit records for all workloads \
             (page={total_page}, refresh_token_rotated={refresh_audit}, \
             par_request_pushed={par_audit}, client_credentials_issued={cc_audit})"
        ));
    }
    if !audit_sink_zero {
        return Err("expected persica_audit_sink_errors_total 0 in PostgreSQL /metrics".into());
    }

    pg_server.stop();
    Ok(())
}

async fn run_rate_limit_benchmark(
    args: &Args,
    work_dir: &Path,
    connector: &TlsConnector,
    admin_verifier: &Path,
) -> Result<(), String> {
    let ceiling: usize = 120;
    let workers: usize = 16;
    let reqs_per_worker: usize = 100;
    let total_expected = workers * reqs_per_worker;

    let rl_port = free_loopback_port()?;
    let rl_cfg_path = work_dir.join("rate-limit.toml");
    write_memory_config(
        &rl_cfg_path,
        rl_port,
        None,
        512,
        ceiling as u32,
        args,
        admin_verifier,
    )?;

    let rl_addr: SocketAddr = format!("127.0.0.1:{rl_port}").parse().unwrap();
    let rl_base_url = format!("https://127.0.0.1:{rl_port}");
    let rl_health_uri = format!("{rl_base_url}/healthz");
    let rl_target_uri = Arc::new(format!("{rl_base_url}/oauth2/userinfo"));

    let mut rl_server = ManagedServer::spawn(&args.server_bin, &rl_cfg_path)?;
    wait_for_ready(
        &mut rl_server,
        "rate-limit server",
        rl_addr,
        connector,
        &rl_health_uri,
        Duration::from_secs(10),
        Duration::from_millis(5),
    )
    .await?;

    let barrier = Arc::new(Barrier::new(workers));
    let permitted = Arc::new(AtomicUsize::new(0));
    let limited = Arc::new(AtomicUsize::new(0));
    let missing_retry_after = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(total_expected)));
    let mut handles = Vec::with_capacity(workers);

    let started = Instant::now();
    for worker_idx in 0..workers {
        let conn = connector.clone();
        let uri = Arc::clone(&rl_target_uri);
        let gate = Arc::clone(&barrier);
        let perm = Arc::clone(&permitted);
        let lim = Arc::clone(&limited);
        let miss_ra = Arc::clone(&missing_retry_after);
        let errs = Arc::clone(&errors);
        let lats = Arc::clone(&latencies);

        handles.push(tokio::spawn(async move {
            let (mut send, driver) = match open_h2_client(rl_addr, &conn).await {
                Ok(pair) => pair,
                Err(_) => {
                    gate.wait().await;
                    errs.fetch_add(reqs_per_worker, Ordering::Relaxed);
                    return;
                }
            };
            let mut local = Vec::with_capacity(reqs_per_worker);
            gate.wait().await;
            for step in 0..reqs_per_worker {
                let octet = ((worker_idx * reqs_per_worker + step) % 250) + 1;
                let spoofed_ip = format!("203.0.113.{octet}");
                let Ok(xff_val) = HeaderValue::from_str(&spoofed_ip) else {
                    errs.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let headers = [(X_FORWARDED_FOR_HEADER, xff_val)];
                let t0 = Instant::now();
                match h2_request_with_headers(&mut send, Method::GET, &uri, &headers, Bytes::new())
                    .await
                {
                    Ok((StatusCode::UNAUTHORIZED, _, _)) => {
                        local.push(t0.elapsed().as_micros() as u64);
                        perm.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok((StatusCode::TOO_MANY_REQUESTS, resp_headers, _)) => {
                        local.push(t0.elapsed().as_micros() as u64);
                        if resp_headers.get(&RETRY_AFTER).is_none() {
                            miss_ra.fetch_add(1, Ordering::Relaxed);
                        }
                        lim.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            drop(send);
            driver.abort();
            lats.lock().await.extend_from_slice(&local);
        }));
    }

    for h in handles {
        let _ = h.await;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let perm_count = permitted.load(Ordering::Relaxed);
    let lim_count = limited.load(Ordering::Relaxed);
    let miss_ra_count = missing_retry_after.load(Ordering::Relaxed);
    let err_count = errors.load(Ordering::Relaxed);
    let samples = latencies.lock().await.clone();
    let stats = WorkloadStats::from_samples(samples, err_count, elapsed);

    // Confirm server remains healthy and responsive after the concurrent burst.
    let (mut probe_send, probe_driver) = open_h2_client(rl_addr, connector).await?;
    let (health_status, _) = h2_request(
        &mut probe_send,
        Method::GET,
        &rl_health_uri,
        None,
        Bytes::new(),
    )
    .await?;
    drop(probe_send);
    probe_driver.abort();
    rl_server.stop();

    println!(
        "metric rate_limit_contention: reqs={} permitted={perm_count} limited={lim_count} ceiling={ceiling} errors={err_count} rps={:.0} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",
        stats.reqs, stats.rps, stats.p50_ms, stats.p95_ms, stats.p99_ms,
    );

    if health_status != StatusCode::OK {
        return Err(format!(
            "rate-limit server /healthz returned {health_status} after concurrent burst"
        ));
    }
    if err_count > 0 || miss_ra_count > 0 {
        return Err(format!(
            "rate-limit burst observed errors={err_count}, missing_retry_after={miss_ra_count}"
        ));
    }
    if perm_count != ceiling || lim_count != total_expected - ceiling {
        return Err(format!(
            "rate-limit ceiling violated under rotating X-Forwarded-For headers \
             (expected permitted={ceiling}, limited={}; got permitted={perm_count}, limited={lim_count})",
            total_expected - ceiling
        ));
    }

    Ok(())
}

/// Parses `persica_http_request_duration_seconds_{sum,count}{surface="public"}`
/// from Prometheus `/metrics` output to compute exact server-side mean handler
/// latency in microseconds.
fn scrape_public_handler_mean_us(metrics_text: &str) -> Option<(f64, u64)> {
    let mut sum_secs = None;
    let mut count = None;
    for line in metrics_text.lines() {
        if let Some(rest) =
            line.strip_prefix("persica_http_request_duration_seconds_sum{surface=\"public\"} ")
        {
            sum_secs = rest.trim().parse::<f64>().ok();
        } else if let Some(rest) =
            line.strip_prefix("persica_http_request_duration_seconds_count{surface=\"public\"} ")
        {
            count = rest.trim().parse::<u64>().ok();
        }
    }
    let (sum, cnt) = (sum_secs?, count?);
    if cnt == 0 {
        return None;
    }
    Some((sum * 1_000_000.0 / (cnt as f64), cnt))
}

fn free_loopback_port() -> Result<u16, String> {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind ephemeral: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

async fn mint_refresh_token(base_url: &str, cert_path: &Path) -> Result<String, String> {
    let verifier = "load-test-pkce-verifier-value-0123456789abcdef";
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    let auth_url = format!(
        "{base_url}/oauth2/authorize?response_type=code&client_id=load-client\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=example%3Aread&state=load1\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let page = wire::send_async(&auth_url, Some(cert_path), &Request::get())
        .await
        .map_err(|e| format!("authorize GET: {e}"))?;
    if page.status() != StatusCode::OK {
        return Err(format!("authorize GET status {}", page.status()));
    }
    let cookies = extract_cookies(&page);
    let handle = scan::hidden_field(page.body(), "handle")
        .ok_or("missing sign-in handle")?
        .to_owned();

    let signin_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_header(
            COOKIE,
            HeaderValue::from_str(&cookies.join("; "))
                .map_err(|e| format!("cookie header: {e}"))?,
        )
        .with_body(format!("handle={handle}&username=demo&password={DEMO_PASSWORD}").into_bytes());
    let consent_page = wire::send_async(
        &format!("{base_url}/oauth2/authorize"),
        Some(cert_path),
        &signin_req,
    )
    .await
    .map_err(|e| format!("signin POST: {e}"))?;
    if consent_page.status() != StatusCode::OK {
        return Err(format!("signin POST status {}", consent_page.status()));
    }
    let consent_cookies = extract_cookies(&consent_page);
    let consent_handle = scan::hidden_field(consent_page.body(), "handle")
        .ok_or("missing consent handle")?
        .to_owned();

    let approve_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_header(
            COOKIE,
            HeaderValue::from_str(&consent_cookies.join("; "))
                .map_err(|e| format!("cookie header: {e}"))?,
        )
        .with_body(format!("handle={consent_handle}&decision=approve").into_bytes());
    let redirect = wire::send_async(
        &format!("{base_url}/oauth2/authorize"),
        Some(cert_path),
        &approve_req,
    )
    .await
    .map_err(|e| format!("consent POST: {e}"))?;
    if redirect.status() != StatusCode::SEE_OTHER {
        return Err(format!("consent POST status {}", redirect.status()));
    }
    let location = redirect.header(&LOCATION).ok_or("missing Location")?;
    let code = scan::parameter(location, "code")
        .ok_or_else(|| format!("missing code in redirect: {location}"))?;

    let token_body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&client_id=load-client&code_verifier={verifier}"
    );
    let token_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_body(token_body.into_bytes());
    let token_resp = wire::send_async(
        &format!("{base_url}/oauth2/token"),
        Some(cert_path),
        &token_req,
    )
    .await
    .map_err(|e| format!("token POST: {e}"))?;
    if token_resp.status() != StatusCode::OK {
        return Err(format!("token POST status {}", token_resp.status()));
    }
    let json: serde_json::Value =
        serde_json::from_slice(token_resp.body()).map_err(|e| format!("token JSON: {e}"))?;
    let refresh = json["refresh_token"]
        .as_str()
        .ok_or("missing refresh_token")?
        .to_owned();
    Ok(refresh)
}

fn extract_cookies(resp: &wire::Response) -> Vec<String> {
    resp.header_values(&SET_COOKIE)
        .filter_map(|raw| raw.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn bench_crypto() {
    let payload =
        b"eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJpc3MiOiJodHRwczovLzEyNy4wLjAuMTo4MDgwIn0";

    // ES256 verification (single core, no IO)
    let es256 = Es256SigningKey::from_scalar([0x21u8; 32]).expect("valid p256");
    let es256_pub = es256.public_key();
    let es256_sig = es256.sign(payload);
    assert!(es256_pub.verify(payload, &es256_sig));
    let es256_iters: u64 = 2_000;
    let start = Instant::now();
    for _ in 0..es256_iters {
        assert!(es256_pub.verify(payload, &es256_sig));
    }
    let es256_elapsed = start.elapsed();
    let es256_mean_us = es256_elapsed.as_secs_f64() * 1_000_000.0 / es256_iters as f64;
    let es256_ops = es256_iters as f64 / es256_elapsed.as_secs_f64();
    println!(
        "metric es256_verify_per_core: mean_us={es256_mean_us:.2} ops_per_sec={es256_ops:.0} target_ops_per_sec=>1000"
    );
    assert!(
        es256_ops > 1_000.0,
        "ES256 verification throughput {es256_ops:.0} ops/s fell below 1000 ops/s target"
    );

    // Ed25519 verification (single core, no IO)
    let ed25519 = Ed25519SigningKey::from_seed([0x42u8; 32]);
    let ed25519_pub = ed25519.public_key();
    let ed25519_sig = ed25519.sign(payload);
    assert!(ed25519_pub.verify(payload, &ed25519_sig));
    let ed25519_iters: u64 = 10_000;
    let start = Instant::now();
    for _ in 0..ed25519_iters {
        assert!(ed25519_pub.verify(payload, &ed25519_sig));
    }
    let ed25519_elapsed = start.elapsed();
    let ed25519_mean_us = ed25519_elapsed.as_secs_f64() * 1_000_000.0 / ed25519_iters as f64;
    let ed25519_ops = ed25519_iters as f64 / ed25519_elapsed.as_secs_f64();
    println!(
        "metric ed25519_verify_per_core: mean_us={ed25519_mean_us:.2} ops_per_sec={ed25519_ops:.0} target_ops_per_sec=>5000"
    );
    assert!(
        ed25519_ops > 5_000.0,
        "Ed25519 verification throughput {ed25519_ops:.0} ops/s fell below 5000 ops/s target"
    );
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn create(path: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&path).map_err(|e| format!("mkdir: {e}"))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn run(args: Args) -> Result<(), String> {
    // 1. Pure-Rust isolated crypto verification throughput
    bench_crypto();

    let work_dir_guard =
        TempWorkDir::create(env::temp_dir().join(format!("iam-load-test-{}", std::process::id())))?;
    let work_dir = work_dir_guard.path();
    let connector = build_tls_connector(&args.cert_path)?;
    let admin_verifier = args
        .fixture_verifier
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("admin-token.sha256");

    // 2. Cold startup-to-ready latency (median of 3 cold launches)
    let mut startup_samples_ms = Vec::new();
    for run_idx in 0..3 {
        let port = free_loopback_port()?;
        let cfg_path = work_dir.join(format!("startup-{run_idx}.toml"));
        write_load_config(&cfg_path, port, None, 1024, &args, &admin_verifier)?;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let ready_uri = format!("https://127.0.0.1:{port}/readyz");

        let mut child = ManagedServer::spawn(&args.server_bin, &cfg_path)?;
        let ready_ms = wait_for_ready(
            &mut child,
            "cold-start server",
            addr,
            &connector,
            &ready_uri,
            Duration::from_secs(10),
            Duration::from_millis(5),
        )
        .await?;
        startup_samples_ms.push(ready_ms);
        child.stop();
    }
    startup_samples_ms.sort_by(|a, b| a.total_cmp(b));
    println!(
        "metric startup_to_ready: median_ms={:.2} max_ms={:.2} target_ms=<500",
        startup_samples_ms[1], startup_samples_ms[2]
    );

    // 3. Launch main load-test server instance
    let port = free_loopback_port()?;
    let admin_port = free_loopback_port()?;
    let cap = (args.idle_connections + 256).clamp(1_024, 16_384);
    let cfg_path = work_dir.join("load.toml");
    write_load_config(
        &cfg_path,
        port,
        Some(admin_port),
        cap,
        &args,
        &admin_verifier,
    )?;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let base_url = format!("https://127.0.0.1:{port}");
    let admin_url = format!("https://127.0.0.1:{admin_port}");

    let mut server = ManagedServer::spawn(&args.server_bin, &cfg_path)?;
    let pid = server.pid();
    wait_for_ready(
        &mut server,
        "in-memory load server",
        addr,
        &connector,
        &format!("{base_url}/readyz"),
        Duration::from_secs(10),
        Duration::from_millis(10),
    )
    .await?;

    // Measure idle RSS right after readiness
    let idle_rss_kib = process_rss_kib(pid)?;
    let idle_rss_mb = idle_rss_kib as f64 / 1024.0;
    println!("metric rss_at_rest: rss_mb={idle_rss_mb:.2} rss_kib={idle_rss_kib} target_mb=<50");

    // 4. Warm-cache GET /oauth2/jwks paced at 10,000 req/s (plus peak throughput)
    let jwks_uri = Arc::new(format!("{base_url}/oauth2/jwks"));
    let jwks_workers: usize = 8;
    let per_worker = args.jwks_requests / jwks_workers;
    let jwks_interval_us = (1_000_000.0 * (jwks_workers as f64) / 10_000.0) as u64;
    let jwks_latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(args.jwks_requests)));
    let jwks_errors = Arc::new(AtomicUsize::new(0));
    let mut jwks_handles = Vec::with_capacity(jwks_workers);
    let jwks_start = Instant::now();
    for idx in 0..jwks_workers {
        let conn = connector.clone();
        let uri = Arc::clone(&jwks_uri);
        let lats = Arc::clone(&jwks_latencies);
        let errs = Arc::clone(&jwks_errors);
        jwks_handles.push(tokio::spawn(async move {
            let (mut send, driver) = match open_h2_client(addr, &conn).await {
                Ok(pair) => pair,
                Err(_) => {
                    errs.fetch_add(per_worker, Ordering::Relaxed);
                    return;
                }
            };
            // Warm TLS/h2 connection with 16 requests before timing.
            for _ in 0..16 {
                let _ = h2_request(&mut send, Method::GET, &uri, None, Bytes::new()).await;
            }
            let mut local = Vec::with_capacity(per_worker);
            let stagger =
                Duration::from_micros((jwks_interval_us / jwks_workers as u64) * idx as u64);
            let worker_start = Instant::now() + stagger;
            for step in 0..per_worker {
                let target_time =
                    worker_start + Duration::from_micros(jwks_interval_us * step as u64);
                let now = Instant::now();
                if target_time > now {
                    tokio::time::sleep(target_time - now).await;
                }
                let t0 = Instant::now();
                match h2_request(&mut send, Method::GET, &uri, None, Bytes::new()).await {
                    Ok((StatusCode::OK, _)) => {
                        local.push(t0.elapsed().as_micros() as u64);
                    }
                    _ => {
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            drop(send);
            driver.abort();
            lats.lock().await.extend_from_slice(&local);
        }));
    }
    for h in jwks_handles {
        let _ = h.await;
    }
    let jwks_elapsed = jwks_start.elapsed().as_secs_f64();
    let jwks_err_count = jwks_errors.load(Ordering::Relaxed);
    let mut jwks_sorted = jwks_latencies.lock().await.clone();
    jwks_sorted.sort_unstable();
    let jwks_rps = jwks_sorted.len() as f64 / jwks_elapsed;
    let metrics_req = Request::get().with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}"))
            .map_err(|e| format!("admin auth header: {e}"))?,
    );
    let metrics_resp = wire::send_async(
        &format!("{admin_url}/metrics"),
        Some(&args.cert_path),
        &metrics_req,
    )
    .await
    .map_err(|e| format!("scrape metrics: {e}"))?;
    let server_handler_mean_us =
        scrape_public_handler_mean_us(&String::from_utf8_lossy(metrics_resp.body()))
            .map(|(mean, _)| mean)
            .unwrap_or(0.0);
    println!(
        "metric jwks_cache_hit: reqs={} errors={} rps={:.0} server_handler_mean_us={server_handler_mean_us:.2} client_rtt_p50_us={} client_rtt_p95_us={} client_rtt_p99_us={} target_handler_us=<100",
        jwks_sorted.len(),
        jwks_err_count,
        jwks_rps,
        percentile_us(&jwks_sorted, 50.0),
        percentile_us(&jwks_sorted, 95.0),
        percentile_us(&jwks_sorted, 99.0),
    );
    if jwks_err_count > 0 {
        return Err(format!("jwks load test observed {jwks_err_count} errors"));
    }

    // 5. Real ES256 token issuance at target RPS over TLS 1.3 / HTTP/2
    let token_stats = run_refresh_rotation_workload(
        addr,
        &base_url,
        &args.cert_path,
        &connector,
        args.token_target_rps,
        args.token_duration_secs,
    )
    .await?;
    println!(
        "metric token_issuance_es256: reqs={} errors={} rps={:.0} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} target_p50_ms=<3 target_p99_ms=<15",
        token_stats.reqs,
        token_stats.errors,
        token_stats.rps,
        token_stats.p50_ms,
        token_stats.p95_ms,
        token_stats.p99_ms,
    );
    if token_stats.errors > 0 {
        return Err(format!(
            "token load test observed {} errors",
            token_stats.errors
        ));
    }

    // 6. Resident memory per idle keep-alive TLS 1.3 / HTTP/2 connection
    // Launch a fresh idle server so RSS delta reflects idle connections cleanly.
    server.stop();

    let idle_port = free_loopback_port()?;
    let idle_cfg_path = work_dir.join("idle.toml");
    write_load_config(&idle_cfg_path, idle_port, None, cap, &args, &admin_verifier)?;
    let idle_addr: SocketAddr = format!("127.0.0.1:{idle_port}").parse().unwrap();
    let idle_ready_uri = format!("https://127.0.0.1:{idle_port}/healthz");
    let mut idle_server = ManagedServer::spawn(&args.server_bin, &idle_cfg_path)?;
    let idle_pid = idle_server.pid();
    wait_for_ready(
        &mut idle_server,
        "idle connection server",
        idle_addr,
        &connector,
        &idle_ready_uri,
        Duration::from_secs(10),
        Duration::from_millis(10),
    )
    .await?;

    let base_idle_rss_kib = process_rss_kib(idle_pid)?;
    let mut held = Vec::with_capacity(args.idle_connections);
    // Open connections in small concurrent batches so TLS handshakes finish quickly.
    let batch_size = 32usize;
    let mut failed_opens = 0usize;
    while held.len() < args.idle_connections && failed_opens == 0 {
        let remaining = (args.idle_connections - held.len()).min(batch_size);
        let mut futs = Vec::with_capacity(remaining);
        for _ in 0..remaining {
            let conn = connector.clone();
            let uri = idle_ready_uri.clone();
            futs.push(tokio::spawn(async move {
                let (mut send, driver) = open_h2_client(idle_addr, &conn).await?;
                let (status, _) =
                    h2_request(&mut send, Method::GET, &uri, None, Bytes::new()).await?;
                if status != StatusCode::OK {
                    return Err(format!("idle probe status {status}"));
                }
                Ok::<_, String>((send, driver))
            }));
        }
        for f in futs {
            match f.await {
                Ok(Ok(pair)) => held.push(pair),
                _ => failed_opens += 1,
            }
        }
    }
    let open_count = held.len();
    let loaded_rss_kib = process_rss_kib(idle_pid)?;
    let delta_kib = loaded_rss_kib.saturating_sub(base_idle_rss_kib);
    let kib_per_conn = if open_count > 0 {
        delta_kib as f64 / open_count as f64
    } else {
        0.0
    };
    println!(
        "metric rss_per_idle_connection: open_conns={open_count} base_kib={base_idle_rss_kib} loaded_kib={loaded_rss_kib} kib_per_conn={kib_per_conn:.2} target_kib=<64"
    );

    for (send, driver) in held {
        drop(send);
        driver.abort();
    }
    idle_server.stop();

    // 7. RateLimiter contention and unverified X-Forwarded-For refusal benchmark
    run_rate_limit_benchmark(&args, work_dir, &connector, &admin_verifier).await?;

    // 8. Optional PostgreSQL 18 release load benchmarks
    if let Some(pg_url) = args.postgres_url.as_deref() {
        run_pg_benchmarks(&args, work_dir, &connector, &admin_verifier, pg_url).await?;
    }

    if open_count < args.idle_connections {
        return Err(format!(
            "opened only {open_count} of {} requested idle connections",
            args.idle_connections
        ));
    }
    if startup_samples_ms[1] >= 500.0 {
        return Err(format!(
            "startup median {:.2} ms exceeded 500 ms target",
            startup_samples_ms[1]
        ));
    }
    if idle_rss_mb >= 50.0 {
        return Err(format!(
            "idle RSS {idle_rss_mb:.2} MB exceeded 50 MB target"
        ));
    }
    if server_handler_mean_us >= 100.0 {
        return Err(format!(
            "JWKS server handler mean {server_handler_mean_us:.2} us exceeded 100 us target"
        ));
    }
    if token_stats.p50_ms >= 3.0 || token_stats.p99_ms >= 15.0 {
        return Err(format!(
            "token issuance p50={:.3} ms p99={:.3} ms exceeded <3 ms / <15 ms targets",
            token_stats.p50_ms, token_stats.p99_ms
        ));
    }
    if kib_per_conn >= 64.0 {
        return Err(format!(
            "idle connection RSS {kib_per_conn:.2} KiB/conn exceeded 64 KiB target"
        ));
    }

    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("load-test: {err}");
            return ExitCode::from(2);
        }
    };
    match run(args).await {
        Ok(()) => {
            println!("load-test: ok: all release performance measurements completed");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("load-test: FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
