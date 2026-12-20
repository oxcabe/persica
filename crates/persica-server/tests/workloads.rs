//! End-to-end live integration tests for cloud workload
//! federation, RFC 8705 mutual TLS, RFC 8707 resource indicators, RFC 8693
//! delegation-only token exchange, RFC 7523 JWT bearer grants, SSRF-hardened
//! external JWKS fetching, non-human identity lifecycle controls, and
//! administrative REST/gRPC/reconcile parity.

mod support;

use core::net::SocketAddr;
use core::str::FromStr as _;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::{
    CertThumbprint, ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl,
    ExternalKeyDirectory as _, ExternalKeySource, ExternalReplayPolicy, HttpsEndpointUrl,
    KeyDirectory, KeyFetchMode, Lifetime, Scope, Signer, SubjectMatchRule, Timestamp,
    TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey, sha256};
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, LOCATION, RETRY_AFTER,
    SET_COOKIE, TE,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
use persica_server::admin_auth;
use persica_server::admin_grpc::{GRPC_CONTENT_TYPE_PROTO, decode_unary_frame, encode_unary_frame};
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::{Adapters, system_clock};
use persica_server::config::Config;
use persica_server::external_keys::CachedExternalKeyDirectory;
use persica_server::keys::FileKeys;
use persica_server::mtls::{MtlsTrust, MtlsTrustSpec};
use persica_server::outbound_http::{OutboundHttpClient, OutboundHttpError};
use persica_server::proto_wire::{ProtoReader, ProtoWriter, WireType};
use persica_server::reconcile::{self, ReconcileOptions};
use persica_server::server::{AdminServer, MtlsServer, Server};
use persica_server::service::Routes;
use persica_server::tls::{Tls, crypto_provider};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use serde_json::Value;
use support::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH};
use x509_cert::der::{Encode as _, EncodePem as _};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

const DEV_ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";
const DEV_CONFIDENTIAL_SECRET: &str = "sample-confidential-secret-for-development";
const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

// ---------------------------------------------------------------------------
// X.509 test certificate builders (pure Rust, zero external binaries)
// ---------------------------------------------------------------------------

struct TestCa {
    key: P256SigningKey,
    subject: Name,
    ski: [u8; 20],
    cert_pem: String,
}

struct TestClientCert {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    thumbprint: CertThumbprint,
}

fn push_ext<E>(
    extensions: &mut Vec<Extension>,
    subject: &Name,
    extension: E,
) -> Result<(), BuilderError>
where
    E: ToExtension<Error = x509_cert::der::Error>,
{
    extensions.push(extension.to_extension(subject, extensions)?);
    Ok(())
}

fn test_validity() -> Validity {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let nb = UNIX_EPOCH + Duration::from_secs(now.saturating_sub(300));
    let na = UNIX_EPOCH + Duration::from_secs(now.saturating_add(86_400));
    Validity::new(
        Time::try_from(nb).expect("valid notBefore"),
        Time::try_from(na).expect("valid notAfter"),
    )
}

fn deterministic_p256(seed: u8) -> P256SigningKey {
    let mut scalar = [0_u8; 32];
    for (idx, byte) in scalar.iter_mut().enumerate() {
        *byte = seed
            .wrapping_mul(17)
            .wrapping_add(idx as u8)
            .wrapping_add(1);
    }
    P256SigningKey::from_slice(&scalar).expect("valid P-256 scalar")
}

fn compute_ski(spki: &SubjectPublicKeyInfoOwned) -> [u8; 20] {
    let digest = sha256(spki.subject_public_key.raw_bytes());
    let mut out = [0_u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

struct CaProfile {
    subject: Name,
    ski: [u8; 20],
}

impl BuilderProfile for CaProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.subject.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _ipk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut exts = Vec::new();
        push_ext(
            &mut exts,
            tbs.subject(),
            &BasicConstraints {
                ca: true,
                path_len_constraint: Some(0),
            },
        )?;
        push_ext(
            &mut exts,
            tbs.subject(),
            &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
        )?;
        push_ext(
            &mut exts,
            tbs.subject(),
            &SubjectKeyIdentifier(OctetString::new(self.ski.as_slice())?),
        )?;
        Ok(exts)
    }
}

struct LeafProfile {
    issuer: Name,
    subject: Name,
    ca_ski: Option<[u8; 20]>,
    san_uri: Option<String>,
    san_dns: Option<String>,
    server_auth: bool,
}

impl BuilderProfile for LeafProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _ipk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut exts = Vec::new();
        push_ext(
            &mut exts,
            tbs.subject(),
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        push_ext(
            &mut exts,
            tbs.subject(),
            &KeyUsage(KeyUsages::DigitalSignature.into()),
        )?;
        let eku = if self.server_auth {
            vec![ID_KP_SERVER_AUTH]
        } else {
            vec![ID_KP_CLIENT_AUTH]
        };
        push_ext(&mut exts, tbs.subject(), &ExtendedKeyUsage(eku))?;
        if let Some(ski) = self.ca_ski {
            push_ext(
                &mut exts,
                tbs.subject(),
                &AuthorityKeyIdentifier {
                    key_identifier: Some(OctetString::new(ski.as_slice())?),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                },
            )?;
        }
        let mut sans = Vec::new();
        if let Some(ref uri) = self.san_uri {
            sans.push(GeneralName::UniformResourceIdentifier(Ia5String::new(uri)?));
        }
        if let Some(ref dns) = self.san_dns {
            sans.push(GeneralName::DnsName(Ia5String::new(dns)?));
        }
        if !sans.is_empty() {
            push_ext(&mut exts, tbs.subject(), &SubjectAltName(sans))?;
        }
        Ok(exts)
    }
}

fn mint_ca(cn: &str, seed: u8) -> TestCa {
    let key = deterministic_p256(seed);
    let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).expect("spki");
    let ski = compute_ski(&spki);
    let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
    let serial = SerialNumber::new(&[seed.max(1), 0x10, 0x20]).expect("serial");
    let cert = CertificateBuilder::new(
        CaProfile {
            subject: subject.clone(),
            ski,
        },
        serial,
        test_validity(),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&key)
    .expect("build CA");
    let cert_pem = cert.to_pem(LineEnding::LF).expect("PEM");
    TestCa {
        key,
        subject,
        ski,
        cert_pem,
    }
}

fn mint_client_cert(
    ca: Option<&TestCa>,
    cn: &str,
    san_uri: Option<&str>,
    san_dns: Option<&str>,
    seed: u8,
) -> TestClientCert {
    let leaf_key = deterministic_p256(seed);
    let spki = SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("spki");
    let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
    let (issuer, signer, ca_ski) = match ca {
        Some(c) => (c.subject.clone(), &c.key, Some(c.ski)),
        None => (subject.clone(), &leaf_key, None),
    };
    let serial = SerialNumber::new(&[seed.max(1), 0x44, 0x55]).expect("serial");
    let cert = CertificateBuilder::new(
        LeafProfile {
            issuer,
            subject,
            ca_ski,
            san_uri: san_uri.map(ToOwned::to_owned),
            san_dns: san_dns.map(ToOwned::to_owned),
            server_auth: false,
        },
        serial,
        test_validity(),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(signer)
    .expect("build leaf");
    let cert_der = cert.to_der().expect("DER");
    let thumbprint = CertThumbprint::from_der(&cert_der);
    let key_doc = leaf_key.to_pkcs8_der().expect("PKCS8 DER");
    TestClientCert {
        cert_der,
        key_der: key_doc.as_bytes().to_vec(),
        thumbprint,
    }
}

// ---------------------------------------------------------------------------
// JWT signing helpers for external IdPs (Ed25519 + ES256)
// ---------------------------------------------------------------------------

fn sign_ed25519_jwt(key: &Ed25519SigningKey, kid: &str, claims: &Value) -> String {
    let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims json"));
    let input = format!("{h}.{p}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn sign_es256_jwt(key: &Es256SigningKey, kid: &str, claims: &Value) -> String {
    let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims json"));
    let input = format!("{h}.{p}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn ed25519_jwks_json(keys: &[(&str, &Ed25519SigningKey)]) -> String {
    let entries: Vec<Value> = keys
        .iter()
        .map(|(kid, key)| {
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(key.public_key().as_bytes()),
            })
        })
        .collect();
    serde_json::json!({ "keys": entries }).to_string()
}

fn es256_jwks_json(kid: &str, key: &Es256SigningKey) -> String {
    let (x, y) = key.public_key().coordinates();
    serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        }]
    })
    .to_string()
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "expected compact JWS");
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("base64url JWT payload");
    serde_json::from_slice(&bytes).expect("JSON JWT payload")
}

// ---------------------------------------------------------------------------
// TLS 1.3 + HTTP/2 wire client helpers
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

fn build_h2_client_tls(client_cert: Option<&TestClientCert>) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(dev_root_store());
    let mut cfg = match client_cert {
        Some(cc) => {
            let chain = vec![CertificateDer::from(cc.cert_der.clone())];
            let key = PrivateKeyDer::try_from(cc.key_der.clone()).expect("valid client key");
            builder
                .with_client_auth_cert(chain, key)
                .expect("client auth cert")
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

#[derive(Debug)]
struct ObservingClientCertResolver {
    requested: Arc<AtomicBool>,
}

impl ResolvesClientCert for ObservingClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.requested.store(true, Ordering::SeqCst);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

async fn send_h2(
    addr: SocketAddr,
    tls_cfg: Arc<ClientConfig>,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = TlsConnector::from(tls_cfg);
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
        .expect("request");
    let resp = sender.send_request(request).await.expect("h2 response");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let resp_body = resp
        .into_body()
        .collect()
        .await
        .expect("body")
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
    let tls_cfg = build_h2_client_tls(None);
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let connector = TlsConnector::from(tls_cfg);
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
        .expect("grpc request");

    let resp = sender.send_request(request).await.expect("grpc response");
    let status = resp.status();
    let mut headers = resp.headers().clone();
    let mut data = Vec::new();
    let mut incoming = resp.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.expect("grpc frame");
        if let Some(chunk) = frame.data_ref() {
            data.extend_from_slice(chunk);
        }
        if let Some(trailers) = frame.trailers_ref() {
            for (k, v) in trailers {
                headers.append(k.clone(), v.clone());
            }
        }
    }
    driver.abort();
    (status, headers, data)
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {encoded}")
}

fn base_config_toml(extra: &str) -> String {
    format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"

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
    mtls_addr: Option<SocketAddr>,
    admin_addr: SocketAddr,
    adapters: Adapters,
    stop_public: oneshot::Sender<()>,
    stop_mtls: Option<oneshot::Sender<()>>,
    stop_admin: oneshot::Sender<()>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningStack {
    async fn start(config: &Config) -> RunningStack {
        let file_keys = Arc::new(FileKeys::load(config.keys()).expect("keys load"));
        let directory: Arc<dyn KeyDirectory> = file_keys.clone();
        let signer: Arc<dyn Signer> = file_keys.clone();
        let adapters = Adapters::from_config(config, system_clock).expect("adapters build");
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

        let (mtls_addr, stop_mtls) = if let Some(mtls_cfg) = config.mtls() {
            let trust = MtlsTrust::load(tls.clone(), MtlsTrustSpec::from_config(mtls_cfg))
                .expect("mTLS trust loads");
            let mtls_server = MtlsServer::bind_with_cap(
                mtls_cfg.listen(),
                trust,
                Arc::clone(&shared_routes),
                mtls_cfg.max_connections(),
            )
            .await
            .expect("mTLS server binds");
            let addr = mtls_server.local_addr();
            let (tx, rx) = oneshot::channel();
            tasks.push(tokio::spawn(async move {
                mtls_server
                    .run(async move {
                        let _ = rx.await;
                    })
                    .await;
            }));
            (Some(addr), Some(tx))
        } else {
            (None, None)
        };

        let admin_cfg = config.admin().expect("admin configured");
        let token_hash = admin_auth::load(admin_cfg).expect("admin token loads");
        let admin_routes = AdminRoutes::new(
            token_hash,
            adapters.clone(),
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
            mtls_addr,
            admin_addr,
            adapters,
            stop_public,
            stop_mtls,
            stop_admin,
            tasks,
        }
    }

    async fn stop(self) {
        let _ = self.stop_public.send(());
        if let Some(tx) = self.stop_mtls {
            let _ = tx.send(());
        }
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
// Test 1: Dedicated [mtls] listener, SPIFFE isolation, self-signed, PoP,
//         browser zero-CertificateRequest, and reverse-proxy header refusal.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_listener_spiffe_isolation_cert_bound_tokens_and_header_refusal() {
    let dir = TempDir::new("workloads-mtls");
    let prod_ca = mint_ca("prod-spiffe-ca", 11);
    let staging_ca = mint_ca("staging-spiffe-ca", 22);
    let pki_ca = mint_ca("general-pki-ca", 33);

    dir.write("prod-ca.pem", &prod_ca.cert_pem, 0o644);
    dir.write("staging-ca.pem", &staging_ca.cert_pem, 0o644);
    dir.write("pki-ca.pem", &pki_ca.cert_pem, 0o644);

    let spiffe_uri = "spiffe://prod.example.org/ns/payments/sa/checkout";
    let valid_spiffe_cert =
        mint_client_cert(Some(&prod_ca), "checkout", Some(spiffe_uri), None, 41);
    let cross_domain_forged_cert = mint_client_cert(
        Some(&staging_ca),
        "checkout-spoof",
        Some(spiffe_uri),
        None,
        42,
    );
    let pki_forged_spiffe_cert = mint_client_cert(
        Some(&pki_ca),
        "checkout-pki-spoof",
        Some(spiffe_uri),
        None,
        43,
    );

    let self_signed_ok = mint_client_cert(None, "edge-worker", None, Some("edge.local"), 51);
    let self_signed_other = mint_client_cert(None, "edge-other", None, Some("other.local"), 52);

    let extra = format!(
        r#"
[mtls]
listen = "127.0.0.1:0"
public_url = "https://mtls.127.0.0.1:8444"
client_ca_certs = ["{pki}"]
allow_self_signed = true

[mtls.spiffe_trust_bundles]
"prod.example.org" = "{prod}"
"staging.example.org" = "{staging}"

[[clients]]
identifier = "spiffe-checkout"
client_type = "web"
scopes = ["payments:write", "payments:read"]
audience = ["https://ledger.example.test", "https://billing.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_uri = "{spiffe_uri}"
tls_client_certificate_bound_access_tokens = true
introspect_audiences = ["https://ledger.example.test"]

[[clients]]
identifier = "self-signed-edge"
client_type = "web"
scopes = ["edge:sync"]
audience = ["https://edge-api.example.test"]
grant_types = ["client_credentials"]
mtls_cert_thumbprints = ["{self_tp}"]
tls_client_certificate_bound_access_tokens = true
"#,
        pki = dir.path().join("pki-ca.pem").display(),
        prod = dir.path().join("prod-ca.pem").display(),
        staging = dir.path().join("staging-ca.pem").display(),
        self_tp = self_signed_ok.thumbprint,
    );

    let config = Config::parse(Path::new("workloads-mtls.toml"), &base_config_toml(&extra))
        .expect("mTLS config parses");
    let stack = RunningStack::start(&config).await;
    let mtls_addr = stack.mtls_addr.expect("mTLS listener active");

    // 1. Discovery document advertises mtls_endpoint_aliases excluding /oauth2/authorize.
    let (status, _, body) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::GET,
        "/.well-known/openid-configuration",
        &[],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).expect("discovery json");
    let aliases = doc["mtls_endpoint_aliases"]
        .as_object()
        .expect("mtls_endpoint_aliases advertised");
    assert_eq!(
        aliases["token_endpoint"],
        "https://mtls.127.0.0.1:8444/oauth2/token"
    );
    assert_eq!(
        aliases["revocation_endpoint"],
        "https://mtls.127.0.0.1:8444/oauth2/revoke"
    );
    assert_eq!(
        aliases["introspection_endpoint"],
        "https://mtls.127.0.0.1:8444/oauth2/introspect"
    );
    assert_eq!(
        aliases["pushed_authorization_request_endpoint"],
        "https://mtls.127.0.0.1:8444/oauth2/par"
    );
    assert_eq!(
        aliases["userinfo_endpoint"],
        "https://mtls.127.0.0.1:8444/oauth2/userinfo"
    );
    assert!(
        !aliases.contains_key("authorization_endpoint"),
        "authorization_endpoint must never appear in mtls_endpoint_aliases"
    );
    assert_eq!(doc["tls_client_certificate_bound_access_tokens"], true);

    // 2. Public listener NEVER sends TLS CertificateRequest to browsers.
    let cert_requested = Arc::new(AtomicBool::new(false));
    let mut browser_tls = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(dev_root_store())
        .with_client_cert_resolver(Arc::new(ObservingClientCertResolver {
            requested: Arc::clone(&cert_requested),
        }));
    browser_tls.alpn_protocols = vec![b"h2".to_vec()];
    let (health_status, _, _) = send_h2(
        stack.public_addr,
        Arc::new(browser_tls),
        Method::GET,
        "/healthz",
        &[],
        b"",
    )
    .await;
    assert_eq!(health_status, StatusCode::OK);
    assert!(
        !cert_requested.load(Ordering::SeqCst),
        "[server].listen must never send a TLS CertificateRequest"
    );

    // 3. Valid SPIFFE cert signed by prod.example.org CA succeeds and binds cnf.x5t#S256.
    let form = "grant_type=client_credentials&client_id=spiffe-checkout&scope=payments%3Awrite&resource=https%3A%2F%2Fledger.example.test";
    let (tok_status, _, tok_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&valid_spiffe_cert)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        form.as_bytes(),
    )
    .await;
    assert_eq!(
        tok_status,
        StatusCode::OK,
        "valid SPIFFE client must authenticate on [mtls]: {}",
        String::from_utf8_lossy(&tok_body)
    );
    let tok_json: Value = serde_json::from_slice(&tok_body).expect("token json");
    let access_token = tok_json["access_token"].as_str().expect("access_token");
    let jwt_claims = decode_jwt_payload(access_token);
    assert_eq!(
        jwt_claims["cnf"]["x5t#S256"],
        valid_spiffe_cert.thumbprint.to_string(),
        "mTLS-bound access token must carry cnf.x5t#S256"
    );
    assert_eq!(
        jwt_claims["aud"], "https://ledger.example.test",
        "RFC 8707 resource must narrow audience to ledger only"
    );

    // 4. Introspect returns active=true with cnf.x5t#S256 and narrowed aud.
    let introspect_body = format!("token={access_token}&client_id=spiffe-checkout");
    let (intr_status, _, intr_bytes) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&valid_spiffe_cert)),
        Method::POST,
        "/oauth2/introspect",
        &[("content-type", "application/x-www-form-urlencoded")],
        introspect_body.as_bytes(),
    )
    .await;
    assert_eq!(intr_status, StatusCode::OK);
    let intr_json: Value = serde_json::from_slice(&intr_bytes).expect("introspect json");
    assert_eq!(intr_json["active"], true);
    assert_eq!(
        intr_json["cnf"]["x5t#S256"],
        valid_spiffe_cert.thumbprint.to_string()
    );
    assert_eq!(intr_json["aud"], "https://ledger.example.test");

    // 5. Cross-trust-domain SPIFFE spoofing (staging CA signing prod.example.org SPIFFE ID)
    //    and general-PKI CA signing prod.example.org SPIFFE ID are BOTH rejected!
    for (label, forged) in [
        ("staging-ca", &cross_domain_forged_cert),
        ("general-pki-ca", &pki_forged_spiffe_cert),
    ] {
        let (st, _, b) = send_h2(
            mtls_addr,
            build_h2_client_tls(Some(forged)),
            Method::POST,
            "/oauth2/token",
            &[("content-type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "forged SPIFFE cert from {label} must be rejected with invalid_client: {}",
            String::from_utf8_lossy(&b)
        );
        let forged_err: Value = serde_json::from_slice(&b).expect("error json");
        assert_eq!(forged_err["error"], "invalid_client");
    }

    // 6. Reverse-proxy header injection on [server].listen NEVER authenticates mTLS clients.
    let forged_cert_b64 = URL_SAFE_NO_PAD.encode(&valid_spiffe_cert.cert_der);
    let (hdr_status, _, hdr_body) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-ssl-client-cert", &forged_cert_b64),
            ("x-client-cert", &forged_cert_b64),
            ("x-forwarded-client-cert", &forged_cert_b64),
        ],
        form.as_bytes(),
    )
    .await;
    assert_eq!(
        hdr_status,
        StatusCode::BAD_REQUEST,
        "reverse-proxy client cert headers must never be trusted"
    );
    let hdr_err: Value = serde_json::from_slice(&hdr_body).expect("error json");
    assert_eq!(hdr_err["error"], "invalid_client");

    // 7. self_signed_tls_client_auth accepts pinned thumbprint and rejects unpinned cert.
    let edge_form = "grant_type=client_credentials&client_id=self-signed-edge&scope=edge%3Async";
    let (edge_ok_status, _, edge_ok_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&self_signed_ok)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        edge_form.as_bytes(),
    )
    .await;
    assert_eq!(
        edge_ok_status,
        StatusCode::OK,
        "pinned self-signed client must authenticate: {}",
        String::from_utf8_lossy(&edge_ok_body)
    );
    let edge_json: Value = serde_json::from_slice(&edge_ok_body).expect("edge json");
    let edge_claims = decode_jwt_payload(edge_json["access_token"].as_str().expect("token"));
    assert_eq!(
        edge_claims["cnf"]["x5t#S256"],
        self_signed_ok.thumbprint.to_string()
    );

    let (edge_bad_status, _, edge_bad_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&self_signed_other)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        edge_form.as_bytes(),
    )
    .await;
    assert_eq!(edge_bad_status, StatusCode::BAD_REQUEST);
    let edge_bad_json: Value = serde_json::from_slice(&edge_bad_body).expect("error json");
    assert_eq!(edge_bad_json["error"], "invalid_client");

    // 8. Unregistered RFC 8707 resource is refused with 400 invalid_target.
    let bad_resource = "grant_type=client_credentials&client_id=spiffe-checkout&scope=payments%3Awrite&resource=https%3A%2F%2Funauthorized.example.test";
    let (bad_res_status, _, bad_res_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&valid_spiffe_cert)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        bad_resource.as_bytes(),
    )
    .await;
    assert_eq!(bad_res_status, StatusCode::BAD_REQUEST);
    let bad_res_json: Value = serde_json::from_slice(&bad_res_body).expect("error json");
    assert_eq!(bad_res_json["error"], "invalid_target");

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 2: SSRF defense, live TLS 1.3 h2 JWKS fetch, caching, mid-flight key
//         rotation, singleflight refresh cooldown, and RFC 7523 federated_jwt.
// ---------------------------------------------------------------------------

struct MockJwksState {
    body: RwLock<String>,
    status: RwLock<StatusCode>,
    requests: AtomicUsize,
}

async fn start_mock_jwks_server(
    state: Arc<MockJwksState>,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let cert_pem =
        std::fs::read(format!("{REPO_ROOT}/fixtures/tls/dev-certificate.pem")).expect("dev cert");
    let key_pem = std::fs::read(format!("{REPO_ROOT}/fixtures/tls/dev-key.pem")).expect("dev key");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|r| r.expect("cert"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("key");
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock jwks binds");
    let addr = listener.local_addr().expect("local addr");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else { return; };
                        let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                            let state = Arc::clone(&state);
                            async move {
                                state.requests.fetch_add(1, Ordering::SeqCst);
                                let status = *state.status.read().expect("status lock");
                                let body = state.body.read().expect("body lock").clone();
                                let mut builder = Response::builder()
                                    .status(status)
                                    .header(CONTENT_TYPE, "application/json")
                                    .header(CACHE_CONTROL, "public, max-age=300");
                                if status.is_redirection() {
                                    builder = builder.header("location", "https://127.0.0.1/redirected");
                                }
                                Ok::<_, core::convert::Infallible>(
                                    builder.body(Full::new(Bytes::from(body))).expect("resp"),
                                )
                            }
                        });
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls_stream), svc)
                            .await;
                    });
                }
            }
        }
    });
    (addr, stop_tx, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_guard_live_jwks_rotation_cooldown_and_secretless_jwt_bearer() {
    let key1 = Ed25519SigningKey::from_seed([0x11_u8; 32]);
    let key2 = Ed25519SigningKey::from_seed([0x22_u8; 32]);
    let unknown_key = Ed25519SigningKey::from_seed([0x33_u8; 32]);
    let mock_state = Arc::new(MockJwksState {
        body: RwLock::new(ed25519_jwks_json(&[("k1", &key1)])),
        status: RwLock::new(StatusCode::OK),
        requests: AtomicUsize::new(0),
    });
    let (jwks_addr, stop_jwks, jwks_task) = start_mock_jwks_server(Arc::clone(&mock_state)).await;
    let jwks_url = format!("https://127.0.0.1:{}/openid/v1/jwks", jwks_addr.port());
    let jwks_endpoint = HttpsEndpointUrl::parse(&jwks_url).expect("valid jwks endpoint URL");
    let ca_bundle = Path::new(REPO_ROOT).join("fixtures/tls/dev-certificate.pem");

    // 1. Default OutboundHttpClient (allow_private = false) blocks loopback BEFORE connecting!
    let strict_client =
        OutboundHttpClient::new(Some(&ca_bundle), false).expect("strict client builds");
    let err = strict_client
        .get_json(&jwks_endpoint)
        .await
        .expect_err("loopback must be blocked by default SSRF guard");
    assert!(
        matches!(err, OutboundHttpError::BlockedAddress),
        "expected BlockedAddress, got: {err:?}"
    );
    assert_eq!(
        mock_state.requests.load(Ordering::SeqCst),
        0,
        "SSRF guard must refuse loopback before opening a connection"
    );

    // 2. Redirects (302) fail closed even when allow_private = true.
    let test_client =
        OutboundHttpClient::new(Some(&ca_bundle), true).expect("test outbound client builds");
    *mock_state.status.write().expect("lock") = StatusCode::FOUND;
    let redir_err = test_client
        .get_json(&jwks_endpoint)
        .await
        .expect_err("302 redirect must fail closed");
    assert!(
        matches!(
            redir_err,
            OutboundHttpError::RedirectRefused(StatusCode::FOUND)
        ),
        "expected RedirectRefused(302), got: {redir_err:?}"
    );
    *mock_state.status.write().expect("lock") = StatusCode::OK;
    mock_state.requests.store(0, Ordering::SeqCst);

    // 3. Wire live server with [federation], [[trusted_issuers]], and secretless federated_jwt client.
    let extra = format!(
        r#"
[federation]
jwks_ca_bundle = "{ca}"
allow_private_jwks_for_tests = true
jwks_refresh_cooldown_seconds = 60

[[trusted_issuers]]
id = "k8s-prod"
issuer_url = "https://k8s-prod.example.test"
jwks_uri = "{jwks_url}"
allowed_algorithms = ["Ed25519"]
accepted_audiences = ["https://127.0.0.1:8080"]
allowed_grants = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
allowed_scopes = ["workloads:read", "workloads:write"]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[trusted_issuers.subject_rules]]
kind = "prefix"
value = "system:serviceaccount:payments:"

[[clients]]
identifier = "k8s-checkout-sa"
client_type = "web"
scopes = ["workloads:read", "workloads:write"]
audience = ["https://vault.example.test"]
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
federated_issuer_id = "k8s-prod"
federated_subject_match = {{ kind = "exact", value = "system:serviceaccount:payments:checkout" }}
"#,
        ca = ca_bundle.display(),
    );
    let config = Config::parse(Path::new("workloads-fed.toml"), &base_config_toml(&extra))
        .expect("federation config parses");
    let stack = RunningStack::start(&config).await;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    // 4. First secretless RFC 7523 jwt-bearer grant fetches JWKS once (count = 1).
    let assertion1 = sign_ed25519_jwt(
        &key1,
        "k1",
        &serde_json::json!({
            "iss": "https://k8s-prod.example.test",
            "sub": "system:serviceaccount:payments:checkout",
            "aud": "https://127.0.0.1:8080",
            "iat": now_secs,
            "exp": now_secs + 120,
            "jti": "jti-k8s-001"
        }),
    );
    let body1 = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&client_id=k8s-checkout-sa&assertion={assertion1}&scope=workloads%3Aread"
    );
    let (st1, _, resp1) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body1.as_bytes(),
    )
    .await;
    assert_eq!(
        st1,
        StatusCode::OK,
        "secretless federated_jwt client must succeed: {}",
        String::from_utf8_lossy(&resp1)
    );
    assert_eq!(mock_state.requests.load(Ordering::SeqCst), 1);
    let json1: Value = serde_json::from_slice(&resp1).expect("token json");
    let claims1 = decode_jwt_payload(json1["access_token"].as_str().expect("access_token"));
    assert_eq!(claims1["sub"], "system:serviceaccount:payments:checkout");
    assert_eq!(claims1["scope"], "workloads:read");
    assert!(json1.get("refresh_token").is_none());

    // 5. Replaying the same jti is refused!
    let (replay_st, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body1.as_bytes(),
    )
    .await;
    assert_eq!(replay_st, StatusCode::BAD_REQUEST);

    // 6. Second fresh assertion signed by cached k1 succeeds with ZERO additional JWKS fetch!
    let assertion2 = sign_ed25519_jwt(
        &key1,
        "k1",
        &serde_json::json!({
            "iss": "https://k8s-prod.example.test",
            "sub": "system:serviceaccount:payments:checkout",
            "aud": "https://127.0.0.1:8080",
            "iat": now_secs,
            "exp": now_secs + 120,
            "jti": "jti-k8s-002"
        }),
    );
    let body2 = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&client_id=k8s-checkout-sa&assertion={assertion2}&scope=workloads%3Aread"
    );
    let (st2, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body2.as_bytes(),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        mock_state.requests.load(Ordering::SeqCst),
        1,
        "second assertion must reuse cached JWKS"
    );

    // 7. Rotate external JWKS to k2 mid-flight -> RefreshOnUnknownKey triggers fetch #2 and succeeds!
    *mock_state.body.write().expect("lock") = ed25519_jwks_json(&[("k2", &key2)]);
    let assertion3 = sign_ed25519_jwt(
        &key2,
        "k2",
        &serde_json::json!({
            "iss": "https://k8s-prod.example.test",
            "sub": "system:serviceaccount:payments:checkout",
            "aud": "https://127.0.0.1:8080",
            "iat": now_secs,
            "exp": now_secs + 120,
            "jti": "jti-k8s-003"
        }),
    );
    let body3 = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&client_id=k8s-checkout-sa&assertion={assertion3}&scope=workloads%3Aread"
    );
    let (st3, _, resp3) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body3.as_bytes(),
    )
    .await;
    assert_eq!(
        st3,
        StatusCode::OK,
        "mid-flight JWKS rotation must refresh on unknown kid: {}",
        String::from_utf8_lossy(&resp3)
    );
    assert_eq!(mock_state.requests.load(Ordering::SeqCst), 2);

    // 8. Unknown kid immediately after refresh respects 60s cooldown (NO fetch #3!).
    let assertion_unknown = sign_ed25519_jwt(
        &unknown_key,
        "k-attacker",
        &serde_json::json!({
            "iss": "https://k8s-prod.example.test",
            "sub": "system:serviceaccount:payments:checkout",
            "aud": "https://127.0.0.1:8080",
            "iat": now_secs,
            "exp": now_secs + 120,
            "jti": "jti-k8s-004"
        }),
    );
    let body_unknown = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&client_id=k8s-checkout-sa&assertion={assertion_unknown}&scope=workloads%3Aread"
    );
    let (st_unknown, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        body_unknown.as_bytes(),
    )
    .await;
    assert_eq!(st_unknown, StatusCode::BAD_REQUEST);
    assert_eq!(
        mock_state.requests.load(Ordering::SeqCst),
        2,
        "refresh cooldown must prevent unknown-kid JWKS hammering"
    );

    // Also verify CachedExternalKeyDirectory directly with RefreshOnUnknownKey.
    let dir = CachedExternalKeyDirectory::new(test_client, Duration::from_secs(60));
    let issuer: TrustedIssuer = stack
        .adapters
        .trusted_issuers()
        .find_by_id(TrustedIssuerId::parse("k8s-prod").expect("valid id"))
        .await
        .expect("lookup")
        .expect("issuer exists");
    let ks = dir
        .keys_for_issuer(issuer, KeyFetchMode::Cached, system_clock())
        .await
        .expect("direct fetch");
    assert_eq!(ks.keys().len(), 1);

    stack.stop().await;
    let _ = stop_jwks.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), jwks_task).await;
}

// ---------------------------------------------------------------------------
// Test 3: RFC 8693 delegation-only token exchange (nested act, depth limit,
//         short lifetime, zero refresh tokens, revoked subject_token rejected)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc_8693_delegation_chains_actor_enforces_depth_and_rejects_revoked_subject() {
    let extra = format!(
        r#"
[[clients]]
identifier = "origin-svc"
client_type = "web"
scopes = ["orders:read", "orders:write"]
audience = ["https://gateway.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["client_credentials"]

[[clients]]
identifier = "hop-one"
client_type = "web"
scopes = ["orders:read", "orders:write"]
audience = ["https://gateway.example.test", "https://inventory.example.test", "https://shipping.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
delegation_policy = {{ allow_local_subject_tokens = true, allowed_subject_issuers = [], max_actor_depth = 2, max_token_lifetime_seconds = 60, allowed_target_audiences = ["https://inventory.example.test"] }}

[[clients]]
identifier = "hop-two"
client_type = "web"
scopes = ["orders:read"]
audience = ["https://inventory.example.test", "https://warehouse.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
delegation_policy = {{ allow_local_subject_tokens = true, allowed_subject_issuers = [], max_actor_depth = 2, max_token_lifetime_seconds = 45, allowed_target_audiences = ["https://warehouse.example.test"] }}

[[clients]]
identifier = "hop-three"
client_type = "web"
scopes = ["orders:read"]
audience = ["https://warehouse.example.test", "https://archive.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
delegation_policy = {{ allow_local_subject_tokens = true, allowed_subject_issuers = [], max_actor_depth = 2, max_token_lifetime_seconds = 30, allowed_target_audiences = ["https://archive.example.test"] }}
"#
    );
    let config = Config::parse(Path::new("workloads-te.toml"), &base_config_toml(&extra))
        .expect("token exchange config parses");
    let stack = RunningStack::start(&config).await;

    // 1. Mint initial access token via client_credentials for origin-svc.
    let origin_auth = basic_auth("origin-svc", DEV_CONFIDENTIAL_SECRET);
    let (st0, _, b0) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &origin_auth),
        ],
        b"grant_type=client_credentials&scope=orders%3Aread+orders%3Awrite",
    )
    .await;
    assert_eq!(st0, StatusCode::OK);
    let tok0 = serde_json::from_slice::<Value>(&b0).expect("json")["access_token"]
        .as_str()
        .expect("tok0")
        .to_owned();

    // 2. Hop 1: exchange tok0 -> preserves sub="origin-svc", adds act={"sub":"hop-one"}, caps exp <= 60s.
    let hop1_auth = basic_auth("hop-one", DEV_CONFIDENTIAL_SECRET);
    let form1 = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
         &subject_token={tok0}\
         &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
         &resource=https%3A%2F%2Finventory.example.test\
         &scope=orders%3Aread"
    );
    let (st1, _, b1) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &hop1_auth),
        ],
        form1.as_bytes(),
    )
    .await;
    assert_eq!(
        st1,
        StatusCode::OK,
        "hop 1 token exchange must succeed: {}",
        String::from_utf8_lossy(&b1)
    );
    let json1: Value = serde_json::from_slice(&b1).expect("hop1 json");
    assert_eq!(
        json1["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert!(json1.get("refresh_token").is_none());
    assert!(json1["expires_in"].as_u64().expect("expires_in") <= 60);
    let tok1 = json1["access_token"].as_str().expect("tok1").to_owned();
    let claims1 = decode_jwt_payload(&tok1);
    assert_eq!(claims1["sub"], "origin-svc");
    assert_eq!(claims1["aud"], "https://inventory.example.test");
    assert_eq!(
        claims1["act"],
        serde_json::json!({ "sub": "hop-one", "client_id": "hop-one" })
    );

    // 3. Hop 2: exchange tok1 -> nested act={"sub":"hop-two","act":{"sub":"hop-one"}} (depth 2).
    let hop2_auth = basic_auth("hop-two", DEV_CONFIDENTIAL_SECRET);
    let form2 = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
         &subject_token={tok1}\
         &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
         &resource=https%3A%2F%2Fwarehouse.example.test\
         &scope=orders%3Aread"
    );
    let (st2, _, b2) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &hop2_auth),
        ],
        form2.as_bytes(),
    )
    .await;
    assert_eq!(
        st2,
        StatusCode::OK,
        "hop 2 token exchange must succeed: {}",
        String::from_utf8_lossy(&b2)
    );
    let json2: Value = serde_json::from_slice(&b2).expect("hop2 json");
    let tok2 = json2["access_token"].as_str().expect("tok2").to_owned();
    let claims2 = decode_jwt_payload(&tok2);
    assert_eq!(claims2["sub"], "origin-svc");
    assert_eq!(
        claims2["act"],
        serde_json::json!({
            "sub": "hop-two",
            "client_id": "hop-two",
            "act": { "sub": "hop-one", "client_id": "hop-one" }
        })
    );

    // 4. Hop 3 exceeds max_actor_depth = 2 -> refused!
    let hop3_auth = basic_auth("hop-three", DEV_CONFIDENTIAL_SECRET);
    let form3 = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
         &subject_token={tok2}\
         &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
         &resource=https%3A%2F%2Farchive.example.test\
         &scope=orders%3Aread"
    );
    let (st3, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &hop3_auth),
        ],
        form3.as_bytes(),
    )
    .await;
    assert_eq!(st3, StatusCode::BAD_REQUEST);

    // 5. Revoking tok0 causes subsequent RFC 8693 exchange of tok0 to fail closed!
    let revoke_body = format!("token={tok0}");
    let (rev_st, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/revoke",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &origin_auth),
        ],
        revoke_body.as_bytes(),
    )
    .await;
    assert_eq!(rev_st, StatusCode::OK);

    let (post_rev_st, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &hop1_auth),
        ],
        form1.as_bytes(),
    )
    .await;
    assert_eq!(
        post_rev_st,
        StatusCode::BAD_REQUEST,
        "revoked local subject_token must be refused in RFC 8693 token exchange"
    );

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 4: NHI governance — instant suspension + atomic grant revocation,
//         ephemeral expires_at_ms, post-auth per-client quota (429 + Retry-After)
//         and immunity to unauthenticated spoofed client_id exhaustion.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nhi_suspension_expiry_and_post_auth_quota_resisting_spoofed_client_id() {
    let extra = format!(
        r#"
[[clients]]
identifier = "quota-bot"
client_type = "web"
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["client_credentials"]
introspect_audiences = ["https://jobs.example.test"]
owner_contact = "platform-oncall@example.test"
tokens_per_minute = 2

[[clients]]
identifier = "expired-bot"
client_type = "web"
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["client_credentials"]
expires_at_ms = 1000000000000
"#
    );
    let config = Config::parse(Path::new("workloads-nhi.toml"), &base_config_toml(&extra))
        .expect("NHI config parses");
    let stack = RunningStack::start(&config).await;

    // 1. Ephemeral expired client fails closed immediately.
    let expired_auth = basic_auth("expired-bot", DEV_CONFIDENTIAL_SECRET);
    let (exp_st, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &expired_auth),
        ],
        b"grant_type=client_credentials&scope=jobs%3Arun",
    )
    .await;
    assert_eq!(exp_st, StatusCode::UNAUTHORIZED);

    // 2. Send 6 unauthenticated/wrong-secret requests targeting quota-bot -> MUST NOT consume quota!
    let wrong_auth = basic_auth("quota-bot", "totally-wrong-secret");
    for _ in 0..6 {
        let (st, _, _) = send_h2(
            stack.public_addr,
            build_h2_client_tls(None),
            Method::POST,
            "/oauth2/token",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("authorization", &wrong_auth),
            ],
            b"grant_type=client_credentials&scope=jobs%3Arun",
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // 3. Legitimate quota-bot gets its full 2 tokens/minute, then 3rd returns 429 + Retry-After!
    let valid_auth = basic_auth("quota-bot", DEV_CONFIDENTIAL_SECRET);
    let mut issued_token = String::new();
    for call in 1..=2 {
        let (st, _, body) = send_h2(
            stack.public_addr,
            build_h2_client_tls(None),
            Method::POST,
            "/oauth2/token",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("authorization", &valid_auth),
            ],
            b"grant_type=client_credentials&scope=jobs%3Arun",
        )
        .await;
        assert_eq!(st, StatusCode::OK, "call {call} must succeed");
        let parsed: Value = serde_json::from_slice(&body).expect("token json");
        issued_token = parsed["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned();
    }

    let (st3, hdr3, body3) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &valid_auth),
        ],
        b"grant_type=client_credentials&scope=jobs%3Arun",
    )
    .await;
    assert_eq!(st3, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        hdr3.get(RETRY_AFTER).is_some(),
        "429 quota refusal must emit Retry-After header"
    );
    let err3: Value = serde_json::from_slice(&body3).expect("error json");
    assert_eq!(err3["error"], "temporarily_unavailable");

    // 4. Suspend quota-bot via REST admin API -> revokes active grants atomically!
    let admin_auth_hdr = format!("Bearer {DEV_ADMIN_TOKEN}");
    let (susp_st, _, susp_body) = send_h2(
        stack.admin_addr,
        build_h2_client_tls(None),
        Method::PUT,
        "/admin/v1/clients/quota-bot/status",
        &[
            ("authorization", &admin_auth_hdr),
            ("content-type", "application/json"),
        ],
        br#"{"status":"suspended"}"#,
    )
    .await;
    assert_eq!(susp_st, StatusCode::OK);
    let susp_json: Value = serde_json::from_slice(&susp_body).expect("status json");
    assert_eq!(susp_json["client_id"], "quota-bot");
    assert_eq!(susp_json["status"], "suspended");
    assert_eq!(susp_json["revoked_grants"], 2);

    // 5. Suspended client cannot authenticate anymore.
    let (after_susp_st, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &valid_auth),
        ],
        b"grant_type=client_credentials&scope=jobs%3Arun",
    )
    .await;
    assert_eq!(after_susp_st, StatusCode::UNAUTHORIZED);

    // 6. Reactivate quota-bot -> old issued_token MUST remain revoked (introspect active=false).
    let (react_st, _, _) = send_h2(
        stack.admin_addr,
        build_h2_client_tls(None),
        Method::PUT,
        "/admin/v1/clients/quota-bot/status",
        &[
            ("authorization", &admin_auth_hdr),
            ("content-type", "application/json"),
        ],
        br#"{"status":"active"}"#,
    )
    .await;
    assert_eq!(react_st, StatusCode::OK);

    let intr_body = format!("token={issued_token}");
    let (intr_st, _, intr_resp) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &valid_auth),
        ],
        intr_body.as_bytes(),
    )
    .await;
    assert_eq!(intr_st, StatusCode::OK);
    let intr_json: Value = serde_json::from_slice(&intr_resp).expect("introspect json");
    assert_eq!(
        intr_json["active"], false,
        "grants revoked during suspension must stay revoked after reactivation"
    );

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 5: Admin REST, unary gRPC, and declarative reconcile parity for
//         TrustedIssuer CRUD + SetClientStatus + --prune ordering.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_rest_grpc_and_reconcile_manage_trusted_issuers_and_client_status() {
    let dir = TempDir::new("workloads-admin-parity");
    let extra = format!(
        r#"
[[clients]]
identifier = "parity-bot"
client_type = "web"
scopes = ["api:read"]
audience = ["https://api.example.test"]
secret_verifier = "{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256"
accept_fixture_secret = true
grant_types = ["client_credentials"]
"#
    );
    let config = Config::parse(Path::new("workloads-admin.toml"), &base_config_toml(&extra))
        .expect("admin config parses");
    let stack = RunningStack::start(&config).await;

    let es256_key = Es256SigningKey::from_scalar([0x44_u8; 32]).expect("valid scalar");
    let static_jwks_text = es256_jwks_json("idp-es256-1", &es256_key);

    // 1. Create TrustedIssuer via unary gRPC CreateTrustedIssuer.
    let mut create_req = ProtoWriter::new();
    create_req.write_string(1, "grpc-idp");
    create_req.write_string(2, "https://grpc-idp.example.test");
    create_req.write_string(4, &static_jwks_text);
    create_req.write_string(5, "ES256");
    create_req.write_string(6, "https://127.0.0.1:8080");
    create_req.write_i32(7, 5); // GRANT_TYPE_JWT_BEARER
    create_req.write_string(8, "api:read");
    create_req.write_message(9, |w| {
        w.write_i32(1, 2); // SUBJECT_MATCH_KIND_PREFIX
        w.write_string(2, "repo:org/");
    });
    create_req.write_i32(10, 1); // REQUIRE_UNIQUE_JTI
    create_req.write_u64(11, 300);
    create_req.write_bool(12, true);

    let (grpc_st, grpc_hdrs, grpc_body) = send_h2_grpc(
        stack.admin_addr,
        "/persica.admin.v1.AdminService/CreateTrustedIssuer",
        &create_req.into_bytes(),
    )
    .await;
    assert_eq!(grpc_st, StatusCode::OK);
    assert_eq!(
        grpc_hdrs.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0"),
        "CreateTrustedIssuer must succeed: {grpc_hdrs:?}"
    );
    let framed = decode_unary_frame(&grpc_body).expect("unary frame");
    assert!(!framed.is_empty());

    // 2. Read the exact same TrustedIssuer over REST GET /admin/v1/trusted-issuers/grpc-idp.
    let admin_auth_hdr = format!("Bearer {DEV_ADMIN_TOKEN}");
    let (get_st, _, get_body) = send_h2(
        stack.admin_addr,
        build_h2_client_tls(None),
        Method::GET,
        "/admin/v1/trusted-issuers/grpc-idp",
        &[
            ("authorization", &admin_auth_hdr),
            (ACCEPT.as_str(), "application/json"),
        ],
        b"",
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
    let get_json: Value = serde_json::from_slice(&get_body).expect("trusted issuer json");
    assert_eq!(get_json["id"], "grpc-idp");
    assert_eq!(get_json["issuer_url"], "https://grpc-idp.example.test");
    assert_eq!(get_json["allowed_algorithms"], serde_json::json!(["ES256"]));
    assert_eq!(get_json["enabled"], true);

    // 3. Suspend parity-bot via unary gRPC SetClientStatus.
    let mut status_req = ProtoWriter::new();
    status_req.write_string(1, "parity-bot");
    status_req.write_i32(2, 2); // CLIENT_STATUS_SUSPENDED
    let (st_grpc, st_hdrs, st_body) = send_h2_grpc(
        stack.admin_addr,
        "/persica.admin.v1.AdminService/SetClientStatus",
        &status_req.into_bytes(),
    )
    .await;
    assert_eq!(st_grpc, StatusCode::OK);
    assert_eq!(
        st_hdrs.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let status_payload = decode_unary_frame(&st_body).expect("status frame");
    let mut reader = ProtoReader::new(status_payload).expect("proto");
    let mut decoded_status = 0_i32;
    while let Some((field, wire)) = reader.next_tag().expect("tag") {
        match field {
            1 => {
                assert_eq!(wire, WireType::LengthDelimited);
                assert_eq!(reader.read_str().expect("id"), "parity-bot");
            }
            2 => {
                assert_eq!(wire, WireType::Varint);
                decoded_status = reader.read_i32().expect("status");
            }
            3 => {
                assert_eq!(wire, WireType::Varint);
                let _ = reader.read_u64().expect("revoked");
            }
            other => panic!("unexpected field {other}"),
        }
    }
    assert_eq!(decoded_status, 2);

    // 4. Declarative reconcile creates trusted_issuers BEFORE clients, is idempotent,
    //    and --prune deletes clients BEFORE trusted_issuers!
    let token_path = dir.path().join("admin.token");
    dir.write("admin.token", DEV_ADMIN_TOKEN, 0o600);
    let jwks_path = dir.path().join("reconcile-jwks.json");
    dir.write("reconcile-jwks.json", &static_jwks_text, 0o644);
    let state_path = dir.path().join("state.toml");
    let state_toml = format!(
        r#"
[[trusted_issuers]]
id = "reconciled-idp"
issuer_url = "https://reconciled-idp.example.test"
static_jwks_file = "{jwks}"
allowed_algorithms = ["ES256"]
accepted_audiences = ["https://127.0.0.1:8080"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["api:read"]
subject_rules = [{{ kind = "exact", value = "svc-reconciled" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[clients]]
identifier = "reconciled-workload"
client_type = "web"
scopes = ["api:read"]
audience = ["https://api.example.test"]
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
federated_issuer_id = "reconciled-idp"
federated_subject_match = {{ kind = "exact", value = "svc-reconciled" }}
owner_contact = "sre@example.test"
tokens_per_minute = 30
"#,
        jwks = jwks_path.display()
    );
    dir.write("state.toml", &state_toml, 0o600);

    let ca_bundle = Path::new(REPO_ROOT).join("fixtures/tls/dev-certificate.pem");
    let admin_url = format!("https://127.0.0.1:{}", stack.admin_addr.port());

    let opts = ReconcileOptions {
        file: state_path.clone(),
        admin_url: admin_url.clone(),
        admin_token_file: token_path.clone(),
        ca_bundle: Some(ca_bundle.clone()),
        prune: false,
    };
    let s1 = reconcile::run(&opts).await.expect("first reconcile");
    assert_eq!(s1.trusted_issuers_created, 1);
    assert_eq!(s1.clients_created, 1);

    let s2 = reconcile::run(&opts).await.expect("idempotent reconcile");
    assert_eq!(s2.trusted_issuers_updated, 1);
    assert_eq!(s2.clients_updated, 1);

    // Now prune to empty state -> deletes reconciled-workload + parity-bot and both trusted issuers!
    let empty_state = dir.path().join("empty.toml");
    dir.write("empty.toml", "", 0o600);
    let prune_opts = ReconcileOptions {
        file: empty_state,
        admin_url,
        admin_token_file: token_path,
        ca_bundle: Some(ca_bundle),
        prune: true,
    };
    let s3 = reconcile::run(&prune_opts).await.expect("prune reconcile");
    assert_eq!(s3.clients_deleted, 2);
    assert_eq!(s3.trusted_issuers_deleted, 2);

    // Silence unused imports warning if BTreeMap was not needed directly.
    let _: BTreeMap<String, String> = BTreeMap::new();
    let _ = Timestamp::from_millis(0);
    let _ = HeaderValue::from_static("ok");
    let _ = sign_es256_jwt(
        &es256_key,
        "idp-es256-1",
        &serde_json::json!({"sub": "smoke"}),
    );

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 6: Certificate-bound UserInfo PoP, PAR RFC 8707 resource narrowing,
//         and mTLS refresh token rotation end-to-end.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_bound_par_userinfo_and_refresh_rotation_enforce_cert_thumbprint() {
    let dir = TempDir::new("workloads-mtls-pop");
    let ca = mint_ca("mtls-pop-ca", 71);
    dir.write("ca.pem", &ca.cert_pem, 0o644);

    let cert_a = mint_client_cert(
        Some(&ca),
        "mtls-web-a",
        None,
        Some("app-a.example.test"),
        72,
    );
    let cert_b = mint_client_cert(
        Some(&ca),
        "mtls-web-b",
        None,
        Some("app-b.example.test"),
        73,
    );

    let extra = format!(
        r#"
[mtls]
listen = "127.0.0.1:0"
public_url = "https://mtls.127.0.0.1:8444"
client_ca_certs = ["{ca_path}"]
allow_self_signed = false

[[clients]]
identifier = "mtls-oidc-app"
client_type = "web"
redirect_uris = ["https://app-a.example.test/callback"]
scopes = ["openid", "profile", "payments:read"]
audience = ["https://payments.example.test", "https://reports.example.test"]
grant_types = ["authorization_code", "refresh_token"]
issue_refresh_tokens = true
require_pushed_authorization_requests = true
tls_client_auth_san_dns = "app-a.example.test"
tls_client_certificate_bound_access_tokens = true
"#,
        ca_path = dir.path().join("ca.pem").display()
    );
    let config = Config::parse(Path::new("workloads-pop.toml"), &base_config_toml(&extra))
        .expect("mTLS PoP config parses");
    let stack = RunningStack::start(&config).await;
    let mtls_addr = stack.mtls_addr.expect("mTLS listener active");

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    // 1. Push PAR request over [mtls] narrowing RFC 8707 resource to payments only.
    let par_body = format!(
        "response_type=code&client_id=mtls-oidc-app\
         &redirect_uri=https%3A%2F%2Fapp-a.example.test%2Fcallback\
         &scope=openid+profile+payments%3Aread&state=mtls-pop-state\
         &code_challenge={challenge}&code_challenge_method=S256\
         &resource=https%3A%2F%2Fpayments.example.test"
    );
    let (par_st, _, par_resp) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&cert_a)),
        Method::POST,
        "/oauth2/par",
        &[("content-type", "application/x-www-form-urlencoded")],
        par_body.as_bytes(),
    )
    .await;
    assert_eq!(
        par_st,
        StatusCode::CREATED,
        "PAR on [mtls] must succeed: {}",
        String::from_utf8_lossy(&par_resp)
    );
    let par_json: Value = serde_json::from_slice(&par_resp).expect("PAR json");
    let request_uri = par_json["request_uri"].as_str().expect("request_uri");

    // 2. Browser completes /oauth2/authorize on public [server].listen (no client cert).
    let auth_path = format!(
        "/oauth2/authorize?client_id=mtls-oidc-app&request_uri={}",
        request_uri.replace(':', "%3A")
    );
    let (auth_st, auth_hdrs, auth_html) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::GET,
        &auth_path,
        &[],
        b"",
    )
    .await;
    assert_eq!(auth_st, StatusCode::OK);
    let sign_in_cookie = extract_cookie_header(&auth_hdrs);
    let handle = persica_testkit::scan::hidden_field(&auth_html, "handle")
        .expect("sign-in handle")
        .to_owned();

    let sign_in_body =
        format!("handle={handle}&username=demo&password=demo-password-for-development");
    let (consent_st, consent_hdrs, consent_html) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/authorize",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &sign_in_cookie),
        ],
        sign_in_body.as_bytes(),
    )
    .await;
    assert_eq!(consent_st, StatusCode::OK);
    let consent_cookie = extract_cookie_header(&consent_hdrs);
    let consent_handle = persica_testkit::scan::hidden_field(&consent_html, "handle")
        .expect("consent handle")
        .to_owned();

    let approve_body = format!("handle={consent_handle}&decision=approve");
    let (redir_st, redir_hdrs, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/authorize",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            (COOKIE.as_str(), &consent_cookie),
        ],
        approve_body.as_bytes(),
    )
    .await;
    assert_eq!(redir_st, StatusCode::SEE_OTHER);
    let location = redir_hdrs
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect Location");
    let code = persica_testkit::scan::parameter(location, "code").expect("authorization code");

    // 3. Exchange authorization code on [mtls] with cert_a.
    let code_body = format!(
        "grant_type=authorization_code&client_id=mtls-oidc-app&code={code}\
         &redirect_uri=https%3A%2F%2Fapp-a.example.test%2Fcallback&code_verifier={verifier}"
    );
    let (tok_st, _, tok_resp) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&cert_a)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        code_body.as_bytes(),
    )
    .await;
    assert_eq!(
        tok_st,
        StatusCode::OK,
        "code exchange on [mtls] must succeed: {}",
        String::from_utf8_lossy(&tok_resp)
    );
    let tok_json: Value = serde_json::from_slice(&tok_resp).expect("token json");
    let access_token = tok_json["access_token"].as_str().expect("access_token");
    let refresh_token = tok_json["refresh_token"].as_str().expect("refresh_token");
    let claims = decode_jwt_payload(access_token);
    assert_eq!(claims["cnf"]["x5t#S256"], cert_a.thumbprint.to_string());
    assert_eq!(claims["aud"], "https://payments.example.test");

    // 4. UserInfo PoP enforcement:
    //    - Matching cert_a on [mtls] -> 200 OK
    //    - Mismatched cert_b on [mtls] -> 401 Unauthorized
    //    - No cert on [server] (even with injected proxy header!) -> 401 Unauthorized
    let bearer = format!("Bearer {access_token}");
    let (ui_ok, _, ui_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&cert_a)),
        Method::GET,
        "/oauth2/userinfo",
        &[("authorization", &bearer)],
        b"",
    )
    .await;
    assert_eq!(
        ui_ok,
        StatusCode::OK,
        "matching cert on [mtls] must access userinfo: {}",
        String::from_utf8_lossy(&ui_body)
    );
    let ui_json: Value = serde_json::from_slice(&ui_body).expect("userinfo json");
    assert_eq!(ui_json["sub"], "demo");

    let (ui_wrong_cert, _, _) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&cert_b)),
        Method::GET,
        "/oauth2/userinfo",
        &[("authorization", &bearer)],
        b"",
    )
    .await;
    assert_eq!(
        ui_wrong_cert,
        StatusCode::UNAUTHORIZED,
        "mismatched client cert must be rejected at /oauth2/userinfo"
    );

    let forged_hdr = URL_SAFE_NO_PAD.encode(&cert_a.cert_der);
    let (ui_no_cert, _, _) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::GET,
        "/oauth2/userinfo",
        &[
            ("authorization", &bearer),
            ("x-ssl-client-cert", &forged_hdr),
        ],
        b"",
    )
    .await;
    assert_eq!(
        ui_no_cert,
        StatusCode::UNAUTHORIZED,
        "missing TLS client cert on [server] must be rejected even with X-SSL-Client-Cert"
    );

    // 5. Refresh token rotation requires cert_a and preserves cnf.x5t#S256 and narrowed aud.
    let refresh_body =
        format!("grant_type=refresh_token&client_id=mtls-oidc-app&refresh_token={refresh_token}");
    let (ref_wrong, _, _) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&cert_b)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        refresh_body.as_bytes(),
    )
    .await;
    assert_eq!(ref_wrong, StatusCode::BAD_REQUEST);

    let (ref_ok, _, ref_resp) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&cert_a)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        refresh_body.as_bytes(),
    )
    .await;
    assert_eq!(
        ref_ok,
        StatusCode::OK,
        "refresh with matching cert_a must succeed: {}",
        String::from_utf8_lossy(&ref_resp)
    );
    let ref_json: Value = serde_json::from_slice(&ref_resp).expect("refreshed json");
    let ref_claims = decode_jwt_payload(ref_json["access_token"].as_str().expect("access_token"));
    assert_eq!(ref_claims["cnf"]["x5t#S256"], cert_a.thumbprint.to_string());
    assert_eq!(ref_claims["aud"], "https://payments.example.test");

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 7: PUT /admin/v1/clients/{id} and `persica reconcile` transitioning
//         a client to `status = "suspended"` immediately revoke active grants.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_client_and_reconcile_suspension_immediately_revoke_active_grants() {
    let dir = TempDir::new("workloads-put-suspend");
    let secret_verifier_path =
        format!("{REPO_ROOT}/fixtures/credentials/sample-confidential.sha256");
    let secret_verifier = std::fs::read_to_string(&secret_verifier_path)
        .expect("fixture verifier")
        .trim()
        .to_owned();

    let extra = format!(
        r#"
[[clients]]
identifier = "auditor-svc"
client_type = "web"
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier = "{secret_verifier_path}"
accept_fixture_secret = true
grant_types = ["client_credentials"]
introspect_audiences = ["https://jobs.example.test"]

[[clients]]
identifier = "put-susp-bot"
client_type = "web"
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier = "{secret_verifier_path}"
accept_fixture_secret = true
grant_types = ["client_credentials"]

[[clients]]
identifier = "reconcile-susp-bot"
client_type = "web"
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier = "{secret_verifier_path}"
accept_fixture_secret = true
grant_types = ["client_credentials"]
"#
    );
    let config = Config::parse(
        Path::new("workloads-put-susp.toml"),
        &base_config_toml(&extra),
    )
    .expect("config parses");
    let stack = RunningStack::start(&config).await;

    let auditor_auth = basic_auth("auditor-svc", DEV_CONFIDENTIAL_SECRET);
    let put_bot_auth = basic_auth("put-susp-bot", DEV_CONFIDENTIAL_SECRET);
    let rec_bot_auth = basic_auth("reconcile-susp-bot", DEV_CONFIDENTIAL_SECRET);
    let admin_auth_hdr = format!("Bearer {DEV_ADMIN_TOKEN}");

    // 1. Mint active tokens for both bots and verify introspection reports active=true.
    let (st1, _, b1) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &put_bot_auth),
        ],
        b"grant_type=client_credentials&scope=jobs%3Arun",
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let tok_put = serde_json::from_slice::<Value>(&b1).expect("json")["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    let (st2, _, b2) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &rec_bot_auth),
        ],
        b"grant_type=client_credentials&scope=jobs%3Arun",
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let tok_rec = serde_json::from_slice::<Value>(&b2).expect("json")["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    for tok in [&tok_put, &tok_rec] {
        let body = format!("token={tok}");
        let (st, _, resp) = send_h2(
            stack.public_addr,
            build_h2_client_tls(None),
            Method::POST,
            "/oauth2/introspect",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("authorization", &auditor_auth),
            ],
            body.as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let json: Value = serde_json::from_slice(&resp).expect("introspect json");
        assert_eq!(json["active"], true);
    }

    // 2. Suspend `put-susp-bot` via PUT /admin/v1/clients/put-susp-bot.
    let put_payload = serde_json::json!({
        "client_type": "web",
        "scopes": ["jobs:run"],
        "audience": ["https://jobs.example.test"],
        "secret_verifier": secret_verifier,
        "grant_types": ["client_credentials"],
        "status": "suspended"
    })
    .to_string();
    let (put_st, _, put_resp) = send_h2(
        stack.admin_addr,
        build_h2_client_tls(None),
        Method::PUT,
        "/admin/v1/clients/put-susp-bot",
        &[
            ("authorization", &admin_auth_hdr),
            ("content-type", "application/json"),
        ],
        put_payload.as_bytes(),
    )
    .await;
    assert_eq!(
        put_st,
        StatusCode::OK,
        "PUT suspension must succeed: {}",
        String::from_utf8_lossy(&put_resp)
    );

    let (intr_put_st, _, intr_put_resp) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &auditor_auth),
        ],
        format!("token={tok_put}").as_bytes(),
    )
    .await;
    assert_eq!(intr_put_st, StatusCode::OK);
    let intr_put_json: Value = serde_json::from_slice(&intr_put_resp).expect("introspect json");
    assert_eq!(
        intr_put_json["active"], false,
        "PUT /admin/v1/clients/{{id}} with status=suspended must immediately revoke active grants"
    );

    // 3. Suspend `reconcile-susp-bot` via declarative `persica reconcile`.
    let token_path = dir.path().join("admin.token");
    dir.write("admin.token", DEV_ADMIN_TOKEN, 0o600);
    let verifier_0600_path = dir.path().join("client.sha256");
    dir.write("client.sha256", &secret_verifier, 0o600);
    let state_path = dir.path().join("suspend.toml");
    let state_toml = format!(
        r#"
[[clients]]
identifier = "reconcile-susp-bot"
client_type = "web"
scopes = ["jobs:run"]
audience = ["https://jobs.example.test"]
secret_verifier_file = "{}"
grant_types = ["client_credentials"]
status = "suspended"
"#,
        verifier_0600_path.display()
    );
    dir.write("suspend.toml", &state_toml, 0o600);
    let ca_bundle = Path::new(REPO_ROOT).join("fixtures/tls/dev-certificate.pem");
    let opts = ReconcileOptions {
        file: state_path,
        admin_url: format!("https://127.0.0.1:{}", stack.admin_addr.port()),
        admin_token_file: token_path,
        ca_bundle: Some(ca_bundle),
        prune: false,
    };
    let summary = reconcile::run(&opts)
        .await
        .expect("reconcile suspension succeeds");
    assert_eq!(summary.clients_updated, 1);

    let (intr_rec_st, _, intr_rec_resp) = send_h2(
        stack.public_addr,
        build_h2_client_tls(None),
        Method::POST,
        "/oauth2/introspect",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("authorization", &auditor_auth),
        ],
        format!("token={tok_rec}").as_bytes(),
    )
    .await;
    assert_eq!(intr_rec_st, StatusCode::OK);
    let intr_rec_json: Value = serde_json::from_slice(&intr_rec_resp).expect("introspect json");
    assert_eq!(
        intr_rec_json["active"], false,
        "reconcile transitioning status=suspended must immediately revoke active grants"
    );

    // Confirm AuditEvent::ClientStatusChanged was recorded for both suspensions.
    let (audit_st, _, audit_body) = send_h2(
        stack.admin_addr,
        build_h2_client_tls(None),
        Method::GET,
        "/admin/v1/audit?event=client_status_changed&limit=20",
        &[("authorization", &admin_auth_hdr)],
        b"",
    )
    .await;
    assert_eq!(audit_st, StatusCode::OK);
    let audit_json: Value = serde_json::from_slice(&audit_body).expect("audit json");
    let records = audit_json["records"].as_array().expect("records array");
    assert!(
        records.len() >= 2,
        "expected at least 2 client_status_changed audit events, got: {audit_json}"
    );

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 8: Rotating `jwks_uri` on the same `TrustedIssuerId` immediately
//         fetches from the new endpoint (bypassing cache + old cooldown) and
//         coalesces concurrent singleflight lookups cleanly.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotating_jwks_uri_on_same_issuer_fetches_immediately_and_coalesces() {
    let key_a = Ed25519SigningKey::from_seed([0x61_u8; 32]);
    let key_b = Ed25519SigningKey::from_seed([0x62_u8; 32]);

    let state_a = Arc::new(MockJwksState {
        body: RwLock::new(ed25519_jwks_json(&[("ka", &key_a)])),
        status: RwLock::new(StatusCode::OK),
        requests: AtomicUsize::new(0),
    });
    let state_b = Arc::new(MockJwksState {
        body: RwLock::new(ed25519_jwks_json(&[("kb", &key_b)])),
        status: RwLock::new(StatusCode::OK),
        requests: AtomicUsize::new(0),
    });

    let (addr_a, stop_a, task_a) = start_mock_jwks_server(Arc::clone(&state_a)).await;
    let (addr_b, stop_b, task_b) = start_mock_jwks_server(Arc::clone(&state_b)).await;

    let ca_bundle = Path::new(REPO_ROOT).join("fixtures/tls/dev-certificate.pem");
    let http_client =
        OutboundHttpClient::new(Some(&ca_bundle), true).expect("outbound client builds");
    let dir = Arc::new(CachedExternalKeyDirectory::new(
        http_client,
        Duration::from_secs(60),
    ));

    let make_issuer = |port: u16| {
        TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("rotating-idp").expect("valid id"),
            issuer_url: ExternalIssuerUrl::parse("https://rotating-idp.example.test")
                .expect("valid issuer url"),
            key_source: ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{port}/jwks"))
                    .expect("valid jwks uri"),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
            accepted_audiences: Vec::new(),
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("workloads:read").expect("valid scope"),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .expect("valid trusted issuer")
    };

    let issuer_a = make_issuer(addr_a.port());
    let issuer_b = make_issuer(addr_b.port());

    let now = Timestamp::from_millis(1_700_000_000_000);

    // 1. Concurrent lookups for issuer_a coalesce behind one fetch and never hang.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let dir = Arc::clone(&dir);
        let issuer = issuer_a.clone();
        handles.push(tokio::spawn(async move {
            dir.keys_for_issuer(issuer, KeyFetchMode::Cached, now)
                .await
                .expect("concurrent JWKS fetch succeeds")
        }));
    }
    for handle in handles {
        let ks = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("concurrent follower must not hang")
            .expect("task clean");
        assert_eq!(ks.keys()[0].key_id().expect("kid").as_str(), "ka");
    }
    assert!(
        state_a.requests.load(Ordering::SeqCst) <= 2,
        "concurrent lookups must coalesce (got {} requests)",
        state_a.requests.load(Ordering::SeqCst)
    );

    // 2. Arm the 60s unknown-kid refresh cooldown on issuer_a.
    let ks_refresh_a = dir
        .keys_for_issuer(issuer_a, KeyFetchMode::RefreshOnUnknownKey, now)
        .await
        .expect("refresh on old URI succeeds");
    assert_eq!(ks_refresh_a.keys()[0].key_id().expect("kid").as_str(), "ka");

    // 3. Rotate jwks_uri on the exact same TrustedIssuerId to server_b ->
    //    must miss cache immediately and fetch key_b from server_b!
    let ks_b = dir
        .keys_for_issuer(issuer_b.clone(), KeyFetchMode::Cached, now)
        .await
        .expect("rotated URI must fetch immediately");
    assert_eq!(ks_b.keys()[0].key_id().expect("kid").as_str(), "kb");
    assert_eq!(state_b.requests.load(Ordering::SeqCst), 1);

    // 4. RefreshOnUnknownKey on issuer_b must NOT be blocked by issuer_a's old cooldown!
    let ks_b_refresh = dir
        .keys_for_issuer(issuer_b, KeyFetchMode::RefreshOnUnknownKey, now)
        .await
        .expect("refresh on rotated URI bypasses old URI cooldown");
    assert_eq!(ks_b_refresh.keys()[0].key_id().expect("kid").as_str(), "kb");
    assert_eq!(state_b.requests.load(Ordering::SeqCst), 2);

    let _ = stop_a.send(());
    let _ = stop_b.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), task_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), task_b).await;
}

// ---------------------------------------------------------------------------
// Test 9: Live mTLS SPIFFE-only trust provenance isolation and multi-SPIFFE
//         URI SAN rejection.
// ---------------------------------------------------------------------------

struct CustomSanLeafProfile {
    issuer: Name,
    subject: Name,
    ca_ski: [u8; 20],
    sans: Vec<GeneralName>,
}

impl BuilderProfile for CustomSanLeafProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _ipk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut exts = Vec::new();
        push_ext(
            &mut exts,
            tbs.subject(),
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        push_ext(
            &mut exts,
            tbs.subject(),
            &KeyUsage(KeyUsages::DigitalSignature.into()),
        )?;
        push_ext(
            &mut exts,
            tbs.subject(),
            &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
        )?;
        push_ext(
            &mut exts,
            tbs.subject(),
            &AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(self.ca_ski.as_slice())?),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
        )?;
        if !self.sans.is_empty() {
            push_ext(&mut exts, tbs.subject(), &SubjectAltName(self.sans.clone()))?;
        }
        Ok(exts)
    }
}

fn mint_custom_client_cert(
    ca: &TestCa,
    cn: &str,
    sans: Vec<GeneralName>,
    seed: u8,
) -> TestClientCert {
    let leaf_key = deterministic_p256(seed);
    let spki = SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("spki");
    let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
    let serial = SerialNumber::new(&[seed.max(1), 0x66, 0x77]).expect("serial");
    let cert = CertificateBuilder::new(
        CustomSanLeafProfile {
            issuer: ca.subject.clone(),
            subject,
            ca_ski: ca.ski,
            sans,
        },
        serial,
        test_validity(),
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&ca.key)
    .expect("build leaf");
    let cert_der = cert.to_der().expect("DER");
    let thumbprint = CertThumbprint::from_der(&cert_der);
    let key_doc = leaf_key.to_pkcs8_der().expect("PKCS8 DER");
    TestClientCert {
        cert_der,
        key_der: key_doc.as_bytes().to_vec(),
        thumbprint,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_mtls_isolates_spiffe_only_trust_from_general_pki_and_rejects_dual_spiffe_svids() {
    let dir = TempDir::new("mtls-spiffe-isolation");
    let general_ca = mint_ca("General Client CA", 51);
    let spiffe_ca = mint_ca("SPIFFE Mesh CA", 52);

    let general_ca_path = dir.write("general-ca.pem", &general_ca.cert_pem, 0o644);
    let spiffe_ca_path = dir.write("spiffe-ca.pem", &spiffe_ca.cert_pem, 0o644);

    // Leaf signed ONLY by spiffe_ca carrying one valid SPIFFE ID plus forged
    // SubjectDN, SAN DNS, SAN Email, SAN IP, and non-SPIFFE SAN URI.
    let spiffe_forged_leaf = mint_custom_client_cert(
        &spiffe_ca,
        "general-victim-dn",
        vec![
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://mesh.example/ns/prod/sa/api").expect("spiffe uri"),
            ),
            GeneralName::DnsName(Ia5String::new("victim.general.example").expect("dns")),
            GeneralName::Rfc822Name(Ia5String::new("victim@general.example").expect("email")),
            GeneralName::from(core::net::IpAddr::V4(core::net::Ipv4Addr::new(
                192, 0, 2, 42,
            ))),
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("https://victim.general.example/service").expect("https uri"),
            ),
        ],
        53,
    );

    // Leaf signed by spiffe_ca carrying TWO spiffe:// URI SANs (invalid SVID).
    let dual_spiffe_leaf = mint_custom_client_cert(
        &spiffe_ca,
        "dual-svid",
        vec![
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://mesh.example/ns/prod/sa/api").expect("first spiffe"),
            ),
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://mesh.example/ns/prod/sa/other").expect("second spiffe"),
            ),
        ],
        54,
    );

    // Leaf signed by general_ca carrying TWO spiffe:// URI SANs (general CA
    // accepts TLS handshake, but multi-SPIFFE URI SANs must be stripped).
    let general_dual_spiffe_leaf = mint_custom_client_cert(
        &general_ca,
        "general-dual-svid",
        vec![
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://mesh.example/ns/prod/sa/api").expect("first spiffe"),
            ),
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("spiffe://mesh.example/ns/prod/sa/other").expect("second spiffe"),
            ),
        ],
        55,
    );

    let extra = format!(
        r#"
[mtls]
listen = "127.0.0.1:0"
public_url = "https://mtls.127.0.0.1.nip.io"
client_ca_certs = ["{}"]
allow_self_signed = false

[mtls.spiffe_trust_bundles]
"mesh.example" = "{}"

[[clients]]
identifier = "spiffe-api"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_uri = "spiffe://mesh.example/ns/prod/sa/api"

[[clients]]
identifier = "general-dn-client"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_subject_dn = "CN=general-victim-dn"

[[clients]]
identifier = "general-dns-client"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_dns = "victim.general.example"

[[clients]]
identifier = "general-email-client"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_email = "victim@general.example"

[[clients]]
identifier = "general-ip-client"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_ip = "192.0.2.42"

[[clients]]
identifier = "general-uri-client"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_uri = "https://victim.general.example/service"
"#,
        general_ca_path.display(),
        spiffe_ca_path.display(),
    );
    let config = Config::parse(
        Path::new("mtls-spiffe-isolation.toml"),
        &base_config_toml(&extra),
    )
    .expect("config parses");
    let stack = RunningStack::start(&config).await;
    let mtls_addr = stack.mtls_addr.expect("mtls listener running");

    // 1. The SPIFFE-only leaf authenticates its own matching SPIFFE client.
    let (ok_status, _, ok_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&spiffe_forged_leaf)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        b"grant_type=client_credentials&client_id=spiffe-api&scope=workloads:read",
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    let ok_json: Value = serde_json::from_slice(&ok_body).expect("token json");
    assert!(ok_json["access_token"].as_str().is_some());

    // 2. The exact same SPIFFE-only leaf MUST be rejected when attempting to
    //    impersonate every general-PKI tls_client_auth client.
    for victim_client in [
        "general-dn-client",
        "general-dns-client",
        "general-email-client",
        "general-ip-client",
        "general-uri-client",
    ] {
        let body =
            format!("grant_type=client_credentials&client_id={victim_client}&scope=workloads:read");
        let (st, _, resp) = send_h2(
            mtls_addr,
            build_h2_client_tls(Some(&spiffe_forged_leaf)),
            Method::POST,
            "/oauth2/token",
            &[("content-type", "application/x-www-form-urlencoded")],
            body.as_bytes(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "SPIFFE-only leaf must not authenticate general PKI client {victim_client}"
        );
        let err_json: Value = serde_json::from_slice(&resp).expect("error json");
        assert_eq!(err_json["error"], "invalid_client");
    }

    // 3. A leaf signed by spiffe_ca carrying two spiffe:// URI SANs must be
    //    rejected at TLS verification or client authentication.
    let dual_connect = async {
        let tcp = TcpStream::connect(mtls_addr).await?;
        let connector = TlsConnector::from(build_h2_client_tls(Some(&dual_spiffe_leaf)));
        let sni = ServerName::try_from("127.0.0.1").expect("IP SNI");
        let tls_stream = connector.connect(sni, tcp).await?;
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .map_err(std::io::Error::other)?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let authority = format!("127.0.0.1:{}", mtls_addr.port());
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{authority}/oauth2/token"))
            .header(HOST, authority)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"grant_type=client_credentials&client_id=spiffe-api&scope=workloads:read",
            )))
            .expect("request");
        let resp = sender
            .send_request(request)
            .await
            .map_err(std::io::Error::other)?;
        let status = resp.status();
        driver.abort();
        Ok::<StatusCode, std::io::Error>(status)
    }
    .await;
    assert!(
        match dual_connect {
            Err(_) => true,
            Ok(status) => status == StatusCode::BAD_REQUEST,
        },
        "dual-SPIFFE SVID must be rejected during TLS handshake or token auth, got {dual_connect:?}"
    );

    // 4. Even when signed by general_ca, a leaf with two spiffe:// URI SANs
    //    must not authenticate a SPIFFE client.
    let (dual_gen_st, _, dual_gen_resp) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&general_dual_spiffe_leaf)),
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        b"grant_type=client_credentials&client_id=spiffe-api&scope=workloads:read",
    )
    .await;
    assert_eq!(dual_gen_st, StatusCode::BAD_REQUEST);
    let dual_gen_json: Value = serde_json::from_slice(&dual_gen_resp).expect("error json");
    assert_eq!(dual_gen_json["error"], "invalid_client");

    stack.stop().await;
}

// ---------------------------------------------------------------------------
// Test 10: [mtls] back-channel route isolation, DPoP origin alias htu, and
//          PresentedClientCert not_after expiry enforcement.
// ---------------------------------------------------------------------------

fn sign_es256_dpop_proof(
    key: &Es256SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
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
    let iat = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": iat,
    });
    if let Some(n) = nonce {
        payload["nonce"] = Value::String(n.to_owned());
    }
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header json"));
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload json"));
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn mint_client_cert_with_validity(
    ca: &TestCa,
    cn: &str,
    san_dns: &str,
    seed: u8,
    validity: Validity,
) -> TestClientCert {
    let leaf_key = deterministic_p256(seed);
    let spki = SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("spki");
    let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
    let serial = SerialNumber::new(&[seed.max(1), 0x88, 0x99]).expect("serial");
    let cert = CertificateBuilder::new(
        LeafProfile {
            issuer: ca.subject.clone(),
            subject,
            ca_ski: Some(ca.ski),
            san_uri: None,
            san_dns: Some(san_dns.to_owned()),
            server_auth: false,
        },
        serial,
        validity,
        spki,
    )
    .expect("builder")
    .build::<_, p256::ecdsa::DerSignature>(&ca.key)
    .expect("build leaf");
    let cert_der = cert.to_der().expect("DER");
    let key_der = leaf_key
        .to_pkcs8_der()
        .expect("PKCS#8 DER")
        .as_bytes()
        .to_vec();
    let thumbprint = CertThumbprint::from_der(&cert_der);
    TestClientCert {
        cert_der,
        key_der,
        thumbprint,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_isolates_browser_routes_accepts_mtls_dpop_origin_and_enforces_cert_not_after() {
    let dir = TempDir::new("workloads-mtls-hardening");
    let ca = mint_ca("mtls-hardening-ca", 91);
    let ca_path = dir.write("ca.pem", &ca.cert_pem, 0o600);

    let dpop_cert = mint_client_cert(
        Some(&ca),
        "dpop-mtls-svc",
        None,
        Some("dpop-mtls.example.test"),
        92,
    );

    let extra = format!(
        r#"
[mtls]
listen = "127.0.0.1:0"
public_url = "https://mtls.127.0.0.1:8444"
client_ca_certs = ["{ca}"]
allow_self_signed = false

[[clients]]
identifier = "mtls-dpop-worker"
client_type = "web"
scopes = ["workloads:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_dns = "dpop-mtls.example.test"
dpop_bound_access_tokens = true
"#,
        ca = ca_path.display(),
    );
    let config = Config::parse(Path::new("mtls-hardening.toml"), &base_config_toml(&extra))
        .expect("valid config");
    let stack = RunningStack::start(&config).await;
    let mtls_addr = stack.mtls_addr.expect("mTLS listener active");

    // 1. Browser-facing and discovery routes must return 404 Not Found on [mtls].
    for blocked_path in [
        "/oauth2/authorize",
        "/oauth2/authorize/consent",
        "/oauth2/session/end",
        "/oauth2/totp/enroll",
        "/oauth2/webauthn/authenticate",
        "/assets/persica.css",
        "/assets/webauthn.js",
        "/assets/override.css",
        "/.well-known/oauth-authorization-server",
        "/oauth2/jwks",
    ] {
        let (st, _, _) = send_h2(
            mtls_addr,
            build_h2_client_tls(Some(&dpop_cert)),
            Method::GET,
            blocked_path,
            &[],
            b"",
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "route {blocked_path} must be isolated off [mtls] with 404 Not Found"
        );
    }

    // 2. tls_client_auth + dpop_bound_access_tokens succeeds on [mtls] when
    //    DPoP htu matches mtls.public_url, and rejects public issuer htu.
    let dpop_key = Es256SigningKey::from_scalar([0x5A_u8; 32]).expect("valid P-256 key");
    let wrong_htu_proof = sign_es256_dpop_proof(
        &dpop_key,
        "POST",
        "https://127.0.0.1:8080/oauth2/token",
        "dpop-wrong-htu-1",
        None,
    );
    let (wrong_st, _, wrong_body) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&dpop_cert)),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_htu_proof),
        ],
        b"grant_type=client_credentials&client_id=mtls-dpop-worker&scope=workloads:read",
    )
    .await;
    assert_eq!(wrong_st, StatusCode::BAD_REQUEST);
    let wrong_json: Value = serde_json::from_slice(&wrong_body).expect("error json");
    assert_eq!(wrong_json["error"], "invalid_dpop_proof");

    let mtls_htu = "https://mtls.127.0.0.1:8444/oauth2/token";
    let first_proof = sign_es256_dpop_proof(&dpop_key, "POST", mtls_htu, "dpop-mtls-1", None);
    let (st1, hdrs1, body1) = send_h2(
        mtls_addr,
        build_h2_client_tls(Some(&dpop_cert)),
        Method::POST,
        "/oauth2/token",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &first_proof),
        ],
        b"grant_type=client_credentials&client_id=mtls-dpop-worker&scope=workloads:read",
    )
    .await;
    let ok_body = if st1 == StatusCode::BAD_REQUEST {
        let err1: Value = serde_json::from_slice(&body1).expect("error json");
        assert_eq!(err1["error"], "use_dpop_nonce");
        let nonce = hdrs1
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .expect("dpop-nonce header");
        let second_proof =
            sign_es256_dpop_proof(&dpop_key, "POST", mtls_htu, "dpop-mtls-2", Some(nonce));
        let (st2, _, body2) = send_h2(
            mtls_addr,
            build_h2_client_tls(Some(&dpop_cert)),
            Method::POST,
            "/oauth2/token",
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &second_proof),
            ],
            b"grant_type=client_credentials&client_id=mtls-dpop-worker&scope=workloads:read",
        )
        .await;
        assert_eq!(
            st2,
            StatusCode::OK,
            "tls_client_auth + DPoP must succeed on [mtls] with mtls_issuer htu: {}",
            String::from_utf8_lossy(&body2)
        );
        body2
    } else {
        assert_eq!(
            st1,
            StatusCode::OK,
            "tls_client_auth + DPoP must succeed on [mtls]: {}",
            String::from_utf8_lossy(&body1)
        );
        body1
    };
    let tok_json: Value = serde_json::from_slice(&ok_body).expect("token json");
    assert_eq!(tok_json["token_type"], "DPoP");

    // 3. An expired PresentedClientCert (not_after <= now) is refused by token
    //    endpoints deterministically AND on a persistent live HTTP/2 stream.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let short_validity = Validity::new(
        Time::try_from(UNIX_EPOCH + Duration::from_secs(now_secs.saturating_sub(30)))
            .expect("notBefore"),
        Time::try_from(UNIX_EPOCH + Duration::from_secs(now_secs.saturating_add(2)))
            .expect("notAfter"),
    );
    let short_cert = mint_client_cert_with_validity(
        &ca,
        "short-lived-mtls",
        "dpop-mtls.example.test",
        93,
        short_validity,
    );

    // Open one persistent HTTP/2 connection with short_cert while it is valid.
    let tcp = TcpStream::connect(mtls_addr).await.expect("connect mtls");
    let connector = TlsConnector::from(build_h2_client_tls(Some(&short_cert)));
    let sni = ServerName::try_from("127.0.0.1").expect("IP SNI");
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .expect("handshake succeeds before cert not_after");
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
        .await
        .expect("h2 handshake");
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Wait until short_cert passes its notAfter boundary on the live connection.
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    let authority = format!("127.0.0.1:{}", mtls_addr.port());
    let expired_proof = sign_es256_dpop_proof(&dpop_key, "POST", mtls_htu, "dpop-expired-1", None);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}/oauth2/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("dpop", expired_proof)
        .body(Full::new(Bytes::from_static(
            b"grant_type=client_credentials&client_id=mtls-dpop-worker&scope=workloads:read",
        )))
        .expect("request");
    let resp = sender.send_request(req).await.expect("send stream");
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    driver.abort();
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "expired client certificate on persistent HTTP/2 connection must be refused: {}",
        String::from_utf8_lossy(&body)
    );
    let expired_json: Value = serde_json::from_slice(&body).expect("error json");
    assert_eq!(expired_json["error"], "invalid_client");

    stack.stop().await;
}

fn extract_cookie_header(headers: &HeaderMap) -> String {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}
