//! End-to-end post-quantum transport and signature integration tests.
//!
//! Proves live TCP, TLS 1.3, and HTTP/2 (`h2`) operation with:
//! 1. RFC 10024 hybrid post-quantum key exchange (`X25519MLKEM768` preferred and
//!    `SecP384r1MLKEM1024` secondary) alongside classical TLS 1.3 fallback.
//! 2. `P-384` TLS leaf certificates and live `P-256` to `P-384` certificate
//!    rotation without dropping active HTTP/2 connections.
//! 3. `ML-DSA-65` and `ES384` server signing keys, RFC 9964 `AKP` JWKS
//!    publication, `ML-DSA-65` `private_key_jwt` client authentication,
//!    `ML-DSA-87` DPoP proofs exceeding 8 KiB over HTTP/2, live `ML-DSA-65` to
//!    `ES384` key rotation, and OIDC `at_hash` (`SHAKE256` and `SHA-384`).

mod support;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use carozo::{
    Algorithm, CLIENT_ASSERTION_TYPE_JWT_BEARER, ClientId, Issuer, KeyDirectory, Signer, Timestamp,
    VerifiedAccessToken, VerifiedIdToken, compute_at_hash,
};
use carozo_crypto::{Es384SigningKey, MlDsaSigningKey, MlDsaVariant};
use http::{HeaderMap, Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::dpop::{DPOP_HEADER, DPOP_NONCE_HEADER};
use persica_server::keys::FileKeys;
use persica_server::server::Server;
use persica_server::service::Routes;
use persica_server::tls::{SECP384R1_MLKEM1024_GROUP, Tls, crypto_provider};
use persica_testkit::cert::{
    mint_ed25519_certificate, mint_p256_certificate, mint_p384_certificate,
};
use persica_testkit::token::{Expected, check_token};
use rustls::pki_types::pem::PemObject as _;
use rustls::{NamedGroup, ProtocolVersion};
use serde_json::Value;
use support::{
    DEMO_PASSWORD, DEMO_SALT, TempDir, VERIFIER, ask, ask_with, handle_field, headers,
    location_parameter, submit_consent,
};
use tokio::sync::oneshot;

/// Deterministic clock inside the minted certificate validity window
/// (`2026-11-27T00:00:00Z`).
const NOW_MS: i64 = 1_795_737_600_000;

fn pqc_clock() -> Timestamp {
    Timestamp::from_millis(NOW_MS)
}

fn b64_url_no_pad(bytes: &[u8]) -> String {
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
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
        out.push(char::from(URL[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(URL[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(URL[((triple >> 6) & 0x3f) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(URL[(triple & 0x3f) as usize]));
        }
    }
    out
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

fn mldsa_akp_jwk(kid: Option<&str>, key: &MlDsaSigningKey) -> Value {
    let alg = key.variant().jose_name();
    let pub_b64 = b64_url_no_pad(key.public_key().as_bytes());
    match kid {
        Some(kid) => serde_json::json!({
            "kty": "AKP",
            "alg": alg,
            "use": "sig",
            "kid": kid,
            "pub": pub_b64,
        }),
        None => serde_json::json!({
            "kty": "AKP",
            "alg": alg,
            "pub": pub_b64,
        }),
    }
}

fn sign_mldsa_jwt(key: &MlDsaSigningKey, header: &Value, payload: &Value) -> String {
    let h = b64_url_no_pad(serde_json::to_string(header).unwrap().as_bytes());
    let p = b64_url_no_pad(serde_json::to_string(payload).unwrap().as_bytes());
    let signing_input = format!("{h}.{p}");
    let sig = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64_url_no_pad(&sig))
}

fn sign_mldsa_client_assertion(
    key: &MlDsaSigningKey,
    kid: &str,
    client_id: &str,
    issuer: &str,
    jti: &str,
    now_secs: i64,
) -> String {
    let header = serde_json::json!({
        "alg": key.variant().jose_name(),
        "typ": "client-authentication+jwt",
        "kid": kid,
    });
    let payload = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": issuer,
        "jti": jti,
        "iat": now_secs,
        "exp": now_secs + 120,
    });
    sign_mldsa_jwt(key, &header, &payload)
}

fn sign_mldsa_dpop(
    key: &MlDsaSigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    now_secs: i64,
    nonce: Option<&str>,
) -> String {
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": key.variant().jose_name(),
        "jwk": mldsa_akp_jwk(None, key),
    });
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now_secs,
    });
    if let Some(nonce) = nonce {
        payload["nonce"] = Value::String(nonce.to_owned());
    }
    sign_mldsa_jwt(key, &header, &payload)
}

struct H2Client {
    send: h2::client::SendRequest<Bytes>,
    driver: tokio::task::JoinHandle<()>,
    negotiated_group: Option<NamedGroup>,
    protocol: Option<ProtocolVersion>,
    alpn: Option<Vec<u8>>,
}

impl H2Client {
    async fn connect(
        addr: SocketAddr,
        ca_pem: &str,
        provider: rustls::crypto::CryptoProvider,
    ) -> H2Client {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots
                .add(cert.expect("valid PEM certificate"))
                .expect("add root certificate");
        }
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("tcp connect");
        let tls_stream = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
                tcp,
            )
            .await
            .expect("TLS 1.3 handshake completes");

        let (_, conn) = tls_stream.get_ref();
        let negotiated_group = conn.negotiated_key_exchange_group().map(|g| g.name());
        let protocol = conn.protocol_version();
        let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);

        let (send, h2_conn) = h2::client::handshake(tls_stream)
            .await
            .expect("h2 handshake completes");
        let driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        H2Client {
            send,
            driver,
            negotiated_group,
            protocol,
            alpn,
        }
    }

    async fn request(
        &mut self,
        method: Method,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut builder = http::Request::builder().method(method).uri(uri);
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).expect("valid HTTP/2 request");
        let end_of_stream = body.is_empty();
        let (resp_fut, mut send_stream) = self
            .send
            .send_request(request, end_of_stream)
            .expect("send HTTP/2 request");
        if !end_of_stream {
            send_stream
                .send_data(Bytes::copy_from_slice(body), true)
                .expect("send HTTP/2 body");
        }
        let response = resp_fut.await.expect("HTTP/2 response arrives");
        let status = response.status();
        let resp_headers = response.headers().clone();
        let mut resp_body = response.into_body();
        let mut collected = Vec::new();
        while let Some(chunk) = resp_body.data().await {
            let bytes = chunk.expect("read HTTP/2 data frame");
            let _ = resp_body.flow_control().release_capacity(bytes.len());
            collected.extend_from_slice(&bytes);
        }
        (status, resp_headers, collected)
    }

    async fn close(self) {
        drop(self.send);
        let _ = self.driver.await;
    }
}

struct PqcFixturePaths<'a> {
    keys_dir: &'a Path,
    cert: &'a Path,
    key: &'a Path,
    client_jwks: &'a Path,
    nonce_secret: &'a Path,
}

fn build_pqc_config(
    listen: &str,
    issuer: &str,
    active_kid: &str,
    verify_only_kid: &str,
    paths: &PqcFixturePaths<'_>,
) -> Config {
    let doc = format!(
        r#"
[server]
listen = "{listen}"
issuer = "{issuer}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[dpop]
require_nonce = true
nonce_lifetime_seconds = 120
nonce_secret = "{nonce_secret}"
accept_fixture_nonce_secret = true

[keys]
directory = "{keys_dir}"
active = "{active_kid}"
verify_only = ["{verify_only_kid}"]
accept_fixture_key = false

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = false

[[clients]]
identifier = "pq-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["example:read"]
audience = ["https://api.example.test"]
jwks_file = "{jwks}"
dpop_bound_access_tokens = true
introspect_audiences = ["https://api.example.test"]
"#,
        keys_dir = paths.keys_dir.display(),
        cert = paths.cert.display(),
        key = paths.key.display(),
        jwks = paths.client_jwks.display(),
        nonce_secret = paths.nonce_secret.display(),
    );
    Config::parse(Path::new("pqc-test.toml"), &doc).expect("PQC config parses")
}

#[tokio::test]
async fn hybrid_mlkem_tls_p384_cert_mldsa_dpop_and_key_rotation_work_end_to_end() {
    let dir = TempDir::new("pqc-e2e");

    // 1. Mint a P-384 TLS leaf certificate.
    let (p384_cert_pem, p384_key_pem) =
        mint_p384_certificate("2026-01-01T00:00:00Z", "2029-01-01T00:00:00Z")
            .expect("P-384 certificate mints");
    let cert_path = dir.write("tls-p384.pem", &p384_cert_pem, 0o644);
    let tls_key_path = dir.write("tls-p384.key", &p384_key_pem, 0o600);

    // 2. Write ML-DSA-65 active key and ES384 verify-only key.
    let server_mldsa65 = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, [0x65; 32]);
    let server_es384 = Es384SigningKey::from_scalar([0x38; 48]).expect("valid P-384 scalar");
    let keys_dir = dir.path().join("keys");
    std::fs::create_dir_all(&keys_dir).expect("create keys dir");
    let mldsa_path = keys_dir.join("mldsa65-active.pem");
    let es384_path = keys_dir.join("es384-verify.pem");
    std::fs::write(&mldsa_path, server_mldsa65.to_pkcs8_pem().unwrap().as_str())
        .expect("write ML-DSA key");
    std::fs::write(&es384_path, server_es384.to_pkcs8_pem().unwrap().as_str())
        .expect("write ES384 key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mldsa_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&es384_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Write client JWKS containing an RFC 9964 ML-DSA-65 AKP key.
    let client_auth_key = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, [0x71; 32]);
    let client_dpop_key = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa87, [0x87; 32]);
    let client_jwks = serde_json::json!({
        "keys": [mldsa_akp_jwk(Some("pq-client-k1"), &client_auth_key)]
    });
    let client_jwks_path = dir.write(
        "client-jwks.json",
        &serde_json::to_string(&client_jwks).unwrap(),
        0o644,
    );
    let nonce_secret_path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("fixtures/credentials/dpop-nonce.key");

    // 4. Bind server with ephemeral port, then configure exact issuer URL.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve port");
    let reserved_addr = listener.local_addr().expect("reserved addr");
    drop(listener);
    let issuer_url = format!("https://{reserved_addr}");

    let paths = PqcFixturePaths {
        keys_dir: &keys_dir,
        cert: &cert_path,
        key: &tls_key_path,
        client_jwks: &client_jwks_path,
        nonce_secret: &nonce_secret_path,
    };
    let listen_str = reserved_addr.to_string();
    let cfg = build_pqc_config(
        &listen_str,
        &issuer_url,
        "mldsa65-active",
        "es384-verify",
        &paths,
    );
    let tls = Tls::load_at(cfg.tls(), pqc_clock()).expect("P-384 TLS pair loads");
    let file_keys = Arc::new(
        FileKeys::load_at(cfg.keys(), pqc_clock(), cfg.longest_token_lifetime())
            .expect("PQC keys load"),
    );
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, pqc_clock).expect("adapters build");
    let routes = Routes::new(&cfg, directory, signer, adapters)
        .await
        .expect("routes build");
    let server = Server::bind(&cfg, tls, routes).await.expect("server binds");
    let addr = server.local_addr();
    assert_eq!(addr, reserved_addr);
    let server_routes = server.routes();

    let (stop_tx, stop_rx) = oneshot::channel();
    let server_task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    // 5. Connection A: default pure-Rust provider negotiates X25519MLKEM768 over TLS 1.3 + h2.
    let mut pq_client = H2Client::connect(addr, &p384_cert_pem, crypto_provider()).await;
    assert_eq!(pq_client.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(pq_client.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(
        pq_client.negotiated_group,
        Some(NamedGroup::X25519MLKEM768),
        "default pure-Rust client and server must negotiate X25519MLKEM768"
    );

    // 6. Connection B: SecP384r1MLKEM1024-only client negotiates 0x11ED over TLS 1.3 + h2.
    let mut secp384_provider = crypto_provider();
    secp384_provider
        .kx_groups
        .retain(|g| g.name() == SECP384R1_MLKEM1024_GROUP);
    let mut pq_384_client = H2Client::connect(addr, &p384_cert_pem, secp384_provider).await;
    assert_eq!(pq_384_client.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(pq_384_client.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(
        pq_384_client.negotiated_group,
        Some(SECP384R1_MLKEM1024_GROUP),
        "server must negotiate SecP384r1MLKEM1024 when offered"
    );
    let (health_status, _, _) = pq_384_client
        .request(Method::GET, &format!("{issuer_url}/healthz"), &[], &[])
        .await;
    assert_eq!(health_status, StatusCode::OK);
    pq_384_client.close().await;

    // 7. Connection C: classical-only client falls back cleanly on the P-384 leaf certificate.
    let mut classical_client =
        H2Client::connect(addr, &p384_cert_pem, persica_tls::classical_provider()).await;
    assert_eq!(classical_client.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_ne!(
        classical_client.negotiated_group,
        Some(NamedGroup::X25519MLKEM768)
    );
    let (health_classical, _, _) = classical_client
        .request(Method::GET, &format!("{issuer_url}/healthz"), &[], &[])
        .await;
    assert_eq!(health_classical, StatusCode::OK);
    classical_client.close().await;

    // 8. Discovery metadata advertises active + verify_only signing algorithms and all 6 asymmetric verification algs.
    let (disc_status, _, disc_body) = pq_client
        .request(
            Method::GET,
            &format!("{issuer_url}/.well-known/oauth-authorization-server"),
            &[],
            &[],
        )
        .await;
    assert_eq!(disc_status, StatusCode::OK);
    let disc: Value = serde_json::from_slice(&disc_body).expect("discovery JSON");
    assert_eq!(
        disc["id_token_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-65", "ES384"])
    );
    let expected_all = serde_json::json!([
        "ES256",
        "Ed25519",
        "ES384",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87"
    ]);
    assert_eq!(disc["dpop_signing_alg_values_supported"], expected_all);
    assert_eq!(
        disc["token_endpoint_auth_signing_alg_values_supported"],
        expected_all
    );

    // 9. JWKS publishes RFC 9964 AKP key for ML-DSA-65 and EC P-384 key for ES384.
    let (jwks_status, _, jwks_body) = pq_client
        .request(Method::GET, &format!("{issuer_url}/oauth2/jwks"), &[], &[])
        .await;
    assert_eq!(jwks_status, StatusCode::OK);
    let jwks: Value = serde_json::from_slice(&jwks_body).expect("JWKS JSON");
    let keys = jwks["keys"].as_array().expect("keys array");
    assert_eq!(keys.len(), 2);
    let akp = keys
        .iter()
        .find(|k| k["kid"] == "mldsa65-active")
        .expect("mldsa65-active present");
    assert_eq!(akp["kty"], "AKP");
    assert_eq!(akp["alg"], "ML-DSA-65");
    assert_eq!(akp["use"], "sig");
    assert!(akp["pub"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(akp.get("crv").is_none());
    assert!(akp.get("x").is_none());
    assert!(akp.get("y").is_none());
    assert!(akp.get("priv").is_none());
    let es384_jwk = keys
        .iter()
        .find(|k| k["kid"] == "es384-verify")
        .expect("es384-verify present");
    assert_eq!(es384_jwk["kty"], "EC");
    assert_eq!(es384_jwk["crv"], "P-384");
    assert_eq!(es384_jwk["alg"], "ES384");

    // 10. client_credentials with ML-DSA-65 private_key_jwt + ML-DSA-87 DPoP (> 8 KiB header) over X25519MLKEM768 h2.
    let now_secs = NOW_MS / 1000;
    let token_url = format!("{issuer_url}/oauth2/token");
    let assertion_1 = sign_mldsa_client_assertion(
        &client_auth_key,
        "pq-client-k1",
        "pq-service",
        &issuer_url,
        "pq-jti-1",
        now_secs,
    );
    let dpop_1 = sign_mldsa_dpop(
        &client_dpop_key,
        "POST",
        &token_url,
        "dpop-jti-1",
        now_secs,
        None,
    );
    assert!(
        dpop_1.len() > 8_192,
        "ML-DSA-87 DPoP proof must exceed 8 KiB to exercise raised HTTP/2 header list limit (got {})",
        dpop_1.len()
    );
    let form_1 = format!(
        "grant_type=client_credentials&scope=example%3Aread&client_assertion_type={}&client_assertion={}",
        percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        percent_encode(&assertion_1),
    );
    let (challenge_status, challenge_headers, challenge_body) = pq_client
        .request(
            Method::POST,
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                (DPOP_HEADER.as_str(), &dpop_1),
            ],
            form_1.as_bytes(),
        )
        .await;
    assert_eq!(challenge_status, StatusCode::BAD_REQUEST);
    let challenge_json: Value = serde_json::from_slice(&challenge_body).unwrap();
    assert_eq!(challenge_json["error"], "use_dpop_nonce");
    let nonce = challenge_headers
        .get(DPOP_NONCE_HEADER)
        .expect("DPoP-Nonce header present")
        .to_str()
        .expect("ASCII nonce")
        .to_owned();

    // Retry with the issued DPoP-Nonce and fresh ML-DSA-65 assertion + ML-DSA-87 DPoP proof.
    let assertion_2 = sign_mldsa_client_assertion(
        &client_auth_key,
        "pq-client-k1",
        "pq-service",
        &issuer_url,
        "pq-jti-2",
        now_secs,
    );
    let dpop_2 = sign_mldsa_dpop(
        &client_dpop_key,
        "POST",
        &token_url,
        "dpop-jti-2",
        now_secs,
        Some(&nonce),
    );
    assert!(dpop_2.len() > 8_192);
    let form_2 = format!(
        "grant_type=client_credentials&scope=example%3Aread&client_assertion_type={}&client_assertion={}",
        percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        percent_encode(&assertion_2),
    );
    let (token_status, _, token_body) = pq_client
        .request(
            Method::POST,
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                (DPOP_HEADER.as_str(), &dpop_2),
            ],
            form_2.as_bytes(),
        )
        .await;
    assert_eq!(
        token_status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&token_body)
    );
    let token_json: Value = serde_json::from_slice(&token_body).unwrap();
    assert_eq!(token_json["token_type"], "DPoP");
    let mldsa_token = token_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    let issuer = Issuer::parse(&issuer_url).expect("valid issuer");
    let live_keys = file_keys.keys().await.expect("live keys");
    let verified_1 = VerifiedAccessToken::verify(&mldsa_token, &issuer, &live_keys, pqc_clock())
        .expect("ML-DSA-65 access token verifies");
    assert_eq!(verified_1.algorithm(), Algorithm::MlDsa65);
    assert_eq!(verified_1.key_id().as_str(), "mldsa65-active");
    let expected_jkt = client_dpop_key.public_key().thumbprint();
    assert_eq!(
        verified_1.cnf_jkt().map(|j| j.as_str()),
        Some(expected_jkt.as_str())
    );

    // 11. Introspect the ML-DSA-65 access token using ML-DSA-65 private_key_jwt.
    let introspect_url = format!("{issuer_url}/oauth2/introspect");
    let assertion_3 = sign_mldsa_client_assertion(
        &client_auth_key,
        "pq-client-k1",
        "pq-service",
        &issuer_url,
        "pq-jti-3",
        now_secs,
    );
    let introspect_form = format!(
        "token={}&client_assertion_type={}&client_assertion={}",
        percent_encode(&mldsa_token),
        percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        percent_encode(&assertion_3),
    );
    let (intro_status, _, intro_body) = pq_client
        .request(
            Method::POST,
            &introspect_url,
            &[("content-type", "application/x-www-form-urlencoded")],
            introspect_form.as_bytes(),
        )
        .await;
    assert_eq!(intro_status, StatusCode::OK);
    let intro_json: Value = serde_json::from_slice(&intro_body).unwrap();
    assert_eq!(intro_json["active"], true);
    assert_eq!(intro_json["token_type"], "DPoP");
    assert_eq!(intro_json["cnf"]["jkt"], expected_jkt);

    // 12. Live key rotation from ML-DSA-65 to ES384 while keeping mldsa65-active as verify_only.
    let rotated_cfg = build_pqc_config(
        &listen_str,
        &issuer_url,
        "es384-verify",
        "mldsa65-active",
        &paths,
    );
    let rotated_active = server_routes
        .reload_keys(
            &file_keys,
            rotated_cfg.keys(),
            Timestamp::from_millis(NOW_MS + 10_000),
            rotated_cfg.longest_token_lifetime(),
        )
        .await
        .expect("live rotation from ML-DSA-65 to ES384 succeeds");
    assert_eq!(rotated_active.key_id().as_str(), "es384-verify");

    // Issue a new token over the same X25519MLKEM768 HTTP/2 connection -> signed by ES384.
    let assertion_4 = sign_mldsa_client_assertion(
        &client_auth_key,
        "pq-client-k1",
        "pq-service",
        &issuer_url,
        "pq-jti-4",
        now_secs,
    );
    let dpop_4 = sign_mldsa_dpop(
        &client_dpop_key,
        "POST",
        &token_url,
        "dpop-jti-4",
        now_secs,
        Some(&nonce),
    );
    let form_4 = format!(
        "grant_type=client_credentials&scope=example%3Aread&client_assertion_type={}&client_assertion={}",
        percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        percent_encode(&assertion_4),
    );
    let (token2_status, _, token2_body) = pq_client
        .request(
            Method::POST,
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                (DPOP_HEADER.as_str(), &dpop_4),
            ],
            form_4.as_bytes(),
        )
        .await;
    assert_eq!(token2_status, StatusCode::OK);
    let token2_json: Value = serde_json::from_slice(&token2_body).unwrap();
    let es384_token = token2_json["access_token"].as_str().expect("access_token");
    let rotated_keys = file_keys.keys().await.expect("rotated keys");
    let verified_2 = VerifiedAccessToken::verify(es384_token, &issuer, &rotated_keys, pqc_clock())
        .expect("ES384 access token verifies");
    assert_eq!(verified_2.algorithm(), Algorithm::Es384);
    assert_eq!(verified_2.key_id().as_str(), "es384-verify");

    // Earlier ML-DSA-65 token still verifies and introspects active after rotation.
    let assertion_5 = sign_mldsa_client_assertion(
        &client_auth_key,
        "pq-client-k1",
        "pq-service",
        &issuer_url,
        "pq-jti-5",
        now_secs,
    );
    let introspect_form_5 = format!(
        "token={}&client_assertion_type={}&client_assertion={}",
        percent_encode(&mldsa_token),
        percent_encode(CLIENT_ASSERTION_TYPE_JWT_BEARER),
        percent_encode(&assertion_5),
    );
    let (intro5_status, _, intro5_body) = pq_client
        .request(
            Method::POST,
            &introspect_url,
            &[("content-type", "application/x-www-form-urlencoded")],
            introspect_form_5.as_bytes(),
        )
        .await;
    assert_eq!(intro5_status, StatusCode::OK);
    let intro5_json: Value = serde_json::from_slice(&intro5_body).unwrap();
    assert_eq!(intro5_json["active"], true);

    pq_client.close().await;
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server stops cleanly")
        .expect("server task finishes");
}

#[tokio::test]
async fn live_p256_to_p384_tls_rotation_and_oidc_shake256_sha384_at_hash() {
    let dir = TempDir::new("pqc-tls-rot-oidc");

    // 1. Live TLS rotation from P-256 leaf certificate to P-384 leaf certificate.
    let (p256_cert, p256_key) =
        mint_p256_certificate("2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z")
            .expect("P-256 cert mints");
    let (p384_cert, p384_key) =
        mint_p384_certificate("2026-01-01T00:00:00Z", "2029-01-01T00:00:00Z")
            .expect("P-384 cert mints");
    let cert_path = dir.write("tls.pem", &p256_cert, 0o644);
    let key_path = dir.write("tls.key", &p256_key, 0o600);

    // Write ML-DSA-65 and ES384 signing keys and a demo principal.
    let keys_dir = dir.path().join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let mldsa65 = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, [0x51; 32]);
    let es384 = Es384SigningKey::from_scalar([0x52; 48]).unwrap();
    let mldsa_path = keys_dir.join("mldsa65-oidc.pem");
    let es384_path = keys_dir.join("es384-oidc.pem");
    std::fs::write(&mldsa_path, mldsa65.to_pkcs8_pem().unwrap().as_str()).unwrap();
    std::fs::write(&es384_path, es384.to_pkcs8_pem().unwrap().as_str()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mldsa_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&es384_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let phc = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), DEMO_SALT).unwrap();
    let verifier = dir.write("demo.phc", phc.as_str(), 0o600);

    let make_cfg = |active: &str, verify_only: &str| {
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
directory = "{keys_dir}"
active = "{active}"
verify_only = ["{verify_only}"]
accept_fixture_key = false

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = false

[[clients]]
identifier = "sample-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["openid", "example:read"]
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = false

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{verifier}"
"#,
            keys_dir = keys_dir.display(),
            cert = cert_path.display(),
            key = key_path.display(),
            verifier = verifier.display(),
        );
        Config::parse(Path::new("oidc-pqc.toml"), &doc).expect("OIDC PQC config parses")
    };

    let cfg_mldsa = make_cfg("mldsa65-oidc", "es384-oidc");
    let tls = Tls::load_at(cfg_mldsa.tls(), pqc_clock()).expect("initial P-256 cert loads");
    let fp_p256 = tls
        .metadata()
        .expect("active cert")
        .fingerprint_sha256()
        .to_owned();

    // Rotate live on disk from P-256 to P-384 and reload.
    dir.write("tls.pem", &p384_cert, 0o644);
    dir.write("tls.key", &p384_key, 0o600);
    let meta_p384 = tls
        .reload_at(cfg_mldsa.tls(), pqc_clock())
        .expect("live reload from P-256 to P-384 succeeds");
    assert_ne!(fp_p256, meta_p384.fingerprint_sha256());

    // 2. OIDC authorization code flow signed with ML-DSA-65 emits SHAKE256 at_hash (32 B -> 43 base64url chars).
    let file_keys = Arc::new(
        FileKeys::load_at(
            cfg_mldsa.keys(),
            pqc_clock(),
            cfg_mldsa.longest_token_lifetime(),
        )
        .unwrap(),
    );
    let adapters = Adapters::from_config(&cfg_mldsa, pqc_clock).unwrap();
    let routes = Routes::new(&cfg_mldsa, file_keys.clone(), file_keys.clone(), adapters)
        .await
        .unwrap();

    async fn authorize_openid_code(routes: &Routes, state: &str) -> String {
        let query = format!(
            "/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=openid%20example%3Aread&state={state}&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
        );
        let form_page = ask(routes, Method::GET, &query).await;
        assert_eq!(form_page.status, StatusCode::OK);
        let handle = handle_field(&form_page);
        let csrf_cookie = form_page
            .headers
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .expect("sign-in form sets CSRF cookie");
        let prompt = ask_with(
            routes,
            Method::POST,
            "/oauth2/authorize",
            headers(&[
                ("content-type", "application/x-www-form-urlencoded"),
                ("cookie", csrf_cookie),
            ]),
            format!("handle={handle}&username=demo&password={DEMO_PASSWORD}").as_bytes(),
        )
        .await;
        assert_eq!(prompt.status, StatusCode::OK);
        let redirect = submit_consent(routes, &prompt, "approve").await;
        assert_eq!(redirect.status, StatusCode::SEE_OTHER);
        location_parameter(&redirect, "code").expect("authorization code")
    }

    let code_1 = authorize_openid_code(&routes, "pqc-oidc-1").await;
    let exchange_1 = ask_with(
        &routes,
        Method::POST,
        "/oauth2/token",
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        format!(
            "grant_type=authorization_code&code={code_1}&client_id=sample-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&code_verifier={VERIFIER}"
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(exchange_1.status, StatusCode::OK);
    let json_1: Value = serde_json::from_str(&exchange_1.body).unwrap();
    let at_1 = json_1["access_token"].as_str().unwrap();
    let idt_1 = json_1["id_token"].as_str().unwrap();
    let issuer = Issuer::parse("https://127.0.0.1:8080").unwrap();
    let client_id = carozo::ClientIdentifier::from(ClientId::parse("sample-app").unwrap());
    let ks_1 = file_keys.keys().await.unwrap();
    let verified_id_1 = VerifiedIdToken::verify(
        idt_1,
        &issuer,
        &client_id,
        &ks_1,
        pqc_clock(),
        None,
        Some(at_1),
    )
    .expect("ML-DSA-65 ID token verifies");
    assert_eq!(verified_id_1.algorithm(), Algorithm::MlDsa65);
    assert_eq!(
        verified_id_1.access_token_hash(),
        Some(compute_at_hash(Algorithm::MlDsa65, at_1).as_str())
    );
    assert_eq!(verified_id_1.access_token_hash().unwrap().len(), 43);

    // 3. Rotate to ES384 and confirm OIDC ID token emits SHA-384 at_hash (24 B -> 32 base64url chars).
    let cfg_es384 = make_cfg("es384-oidc", "mldsa65-oidc");
    routes
        .reload_keys(
            &file_keys,
            cfg_es384.keys(),
            Timestamp::from_millis(NOW_MS + 10_000),
            cfg_es384.longest_token_lifetime(),
        )
        .await
        .expect("rotation to ES384 succeeds");

    let code_2 = authorize_openid_code(&routes, "pqc-oidc-2").await;
    let exchange_2 = ask_with(
        &routes,
        Method::POST,
        "/oauth2/token",
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        format!(
            "grant_type=authorization_code&code={code_2}&client_id=sample-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&code_verifier={VERIFIER}"
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(exchange_2.status, StatusCode::OK);
    let json_2: Value = serde_json::from_str(&exchange_2.body).unwrap();
    let at_2 = json_2["access_token"].as_str().unwrap();
    let idt_2 = json_2["id_token"].as_str().unwrap();
    let ks_2 = file_keys.keys().await.unwrap();
    let verified_id_2 = VerifiedIdToken::verify(
        idt_2,
        &issuer,
        &client_id,
        &ks_2,
        pqc_clock(),
        None,
        Some(at_2),
    )
    .expect("ES384 ID token verifies");
    assert_eq!(verified_id_2.algorithm(), Algorithm::Es384);
    assert_eq!(
        verified_id_2.access_token_hash(),
        Some(compute_at_hash(Algorithm::Es384, at_2).as_str())
    );
    assert_eq!(verified_id_2.access_token_hash().unwrap().len(), 32);
}

#[tokio::test]
async fn ed25519_tls_leaf_and_peak_mldsa87_dpop_userinfo_work_over_hybrid_h2() {
    let dir = TempDir::new("pqc-ed25519-userinfo");

    // 1. Mint a live Ed25519 TLS leaf certificate.
    let (ed_cert_pem, ed_key_pem) =
        mint_ed25519_certificate("2026-01-01T00:00:00Z", "2029-01-01T00:00:00Z")
            .expect("Ed25519 certificate mints");
    let cert_path = dir.write("tls-ed25519.pem", &ed_cert_pem, 0o644);
    let tls_key_path = dir.write("tls-ed25519.key", &ed_key_pem, 0o600);

    // 2. Write an ML-DSA-87 active signing key (largest JWS signature: 4,627 B).
    let keys_dir = dir.path().join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let server_mldsa87 = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa87, [0x87; 32]);
    let mldsa87_path = keys_dir.join("mldsa87-peak.pem");
    std::fs::write(
        &mldsa87_path,
        server_mldsa87.to_pkcs8_pem().unwrap().as_str(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&mldsa87_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let phc = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), DEMO_SALT).unwrap();
    let verifier = dir.write("demo.phc", phc.as_str(), 0o600);
    let nonce_secret_path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join("fixtures/credentials/dpop-nonce.key");

    // Reserve an ephemeral port so issuer URL and live listener address match.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve port");
    let reserved_addr = listener.local_addr().expect("reserved addr");
    drop(listener);
    let issuer_url = format!("https://{reserved_addr}");

    let doc = format!(
        r#"
[server]
listen = "{reserved_addr}"
issuer = "{issuer_url}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[dpop]
require_nonce = false
nonce_lifetime_seconds = 120
nonce_secret = "{nonce_secret}"
accept_fixture_nonce_secret = true

[keys]
directory = "{keys_dir}"
active = "mldsa87-peak"
accept_fixture_key = false

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = false

[[clients]]
identifier = "pq-userinfo-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["openid", "profile"]
audience = ["https://api.example.test"]
dpop_bound_access_tokens = true

[principals]
accept_fixture_credential = false

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{verifier}"
"#,
        keys_dir = keys_dir.display(),
        cert = cert_path.display(),
        key = tls_key_path.display(),
        verifier = verifier.display(),
        nonce_secret = nonce_secret_path.display(),
    );
    let cfg = Config::parse(Path::new("pqc-ed25519.toml"), &doc).expect("config parses");
    let tls = Tls::load_at(cfg.tls(), pqc_clock()).expect("Ed25519 TLS leaf loads");
    let file_keys = Arc::new(
        FileKeys::load_at(cfg.keys(), pqc_clock(), cfg.longest_token_lifetime())
            .expect("ML-DSA-87 loads"),
    );
    let adapters = Adapters::from_config(&cfg, pqc_clock).expect("adapters build");
    let routes = Routes::new(&cfg, file_keys.clone(), file_keys.clone(), adapters)
        .await
        .expect("routes build");
    let server = Server::bind(&cfg, tls, routes).await.expect("server binds");
    let addr = server.local_addr();
    let server_routes = server.routes();

    let (stop_tx, stop_rx) = oneshot::channel();
    let server_task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    // 3. Connect over TLS 1.3 + X25519MLKEM768 + ALPN h2 against the Ed25519 leaf cert.
    let mut pq_client = H2Client::connect(addr, &ed_cert_pem, crypto_provider()).await;
    assert_eq!(pq_client.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(pq_client.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(pq_client.negotiated_group, Some(NamedGroup::X25519MLKEM768));

    let (health_status, _, _) = pq_client
        .request(Method::GET, &format!("{issuer_url}/healthz"), &[], &[])
        .await;
    assert_eq!(health_status, StatusCode::OK);

    // 4. Obtain an authorization code for `openid profile` via in-process routes
    //    (same live server state) and exchange it over live h2 with an ML-DSA-87 DPoP proof.
    let query = "/oauth2/authorize?response_type=code&client_id=pq-userinfo-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=openid%20profile&state=peak-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    let form_page = ask(&server_routes, Method::GET, query).await;
    assert_eq!(form_page.status, StatusCode::OK);
    let handle = handle_field(&form_page);
    let csrf_cookie = form_page
        .headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .expect("sign-in form sets CSRF cookie");
    let prompt = ask_with(
        &server_routes,
        Method::POST,
        "/oauth2/authorize",
        headers(&[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", csrf_cookie),
        ]),
        format!("handle={handle}&username=demo&password={DEMO_PASSWORD}").as_bytes(),
    )
    .await;
    assert_eq!(prompt.status, StatusCode::OK);
    let redirect = submit_consent(&server_routes, &prompt, "approve").await;
    assert_eq!(redirect.status, StatusCode::SEE_OTHER);
    let code = location_parameter(&redirect, "code").expect("authorization code");

    let client_dpop_key = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa87, [0x99; 32]);
    let now_secs = NOW_MS / 1000;
    let token_url = format!("{issuer_url}/oauth2/token");
    let token_dpop = sign_mldsa_dpop(
        &client_dpop_key,
        "POST",
        &token_url,
        "peak-token-jti-1",
        now_secs,
        None,
    );
    let token_form = format!(
        "grant_type=authorization_code&code={code}&client_id=pq-userinfo-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&code_verifier={VERIFIER}"
    );
    let (tok_status, _, tok_body) = pq_client
        .request(
            Method::POST,
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                (DPOP_HEADER.as_str(), &token_dpop),
            ],
            token_form.as_bytes(),
        )
        .await;
    assert_eq!(
        tok_status,
        StatusCode::OK,
        "token body: {}",
        String::from_utf8_lossy(&tok_body)
    );
    let tok_json: Value = serde_json::from_slice(&tok_body).expect("token JSON");
    assert_eq!(tok_json["token_type"], "DPoP");
    let access_token = tok_json["access_token"].as_str().expect("access_token");

    // 5. Cross-check the ML-DSA-87 access token with the independent testkit reader.
    let (jwks_status, _, jwks_body) = pq_client
        .request(Method::GET, &format!("{issuer_url}/oauth2/jwks"), &[], &[])
        .await;
    assert_eq!(jwks_status, StatusCode::OK);
    let jwks_json: Value = serde_json::from_slice(&jwks_body).expect("JWKS JSON");
    let expected = Expected {
        issuer: &issuer_url,
        audience: &["https://api.example.test"],
        scope: "openid profile",
        client_id: "pq-userinfo-app",
        lifetime_seconds: 300,
        now: Some(u64::try_from(now_secs).unwrap()),
        subject: Some("demo"),
    };
    let assertions = check_token(access_token, &expected, &jwks_json);
    assert!(
        assertions.iter().all(|a| a.failures().is_empty()),
        "independent testkit verifier must accept live ML-DSA-87 access token: {assertions:?}"
    );

    // 6. Send GET /oauth2/userinfo carrying BOTH an ML-DSA-87 Authorization header
    //    AND an ML-DSA-87 DPoP proof with `ath` (~16 KiB combined HTTP/2 headers).
    let userinfo_url = format!("{issuer_url}/oauth2/userinfo");
    let ath = b64_url_no_pad(&carozo_crypto::sha256(access_token.as_bytes()));
    let dpop_header_json = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ML-DSA-87",
        "jwk": mldsa_akp_jwk(None, &client_dpop_key),
    });
    let dpop_payload_json = serde_json::json!({
        "jti": "peak-userinfo-jti-1",
        "htm": "GET",
        "htu": &userinfo_url,
        "iat": now_secs,
        "ath": ath,
    });
    let userinfo_dpop = sign_mldsa_jwt(&client_dpop_key, &dpop_header_json, &dpop_payload_json);
    let auth_header = format!("DPoP {access_token}");
    let combined_header_bytes = auth_header.len() + userinfo_dpop.len();
    assert!(
        combined_header_bytes > 15_000,
        "peak ML-DSA-87 Authorization + DPoP headers must exceed 15 KiB (got {combined_header_bytes})"
    );

    let (ui_status, _, ui_body) = pq_client
        .request(
            Method::GET,
            &userinfo_url,
            &[
                ("authorization", &auth_header),
                (DPOP_HEADER.as_str(), &userinfo_dpop),
            ],
            &[],
        )
        .await;
    assert_eq!(
        ui_status,
        StatusCode::OK,
        "userinfo body: {}",
        String::from_utf8_lossy(&ui_body)
    );
    let ui_json: Value = serde_json::from_slice(&ui_body).expect("userinfo JSON");
    assert_eq!(ui_json["sub"], "demo");

    pq_client.close().await;
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server stops cleanly")
        .expect("server task finishes");
}
