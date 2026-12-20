//! Live TLS 1.3 HTTP/2 integration tests for zero-downtime `[mtls]` client CA
//! and SPIFFE trust-bundle reloads across `MtlsServer`, the administrative
//! REST and gRPC API, file-fingerprint auto-reloading, and `SIGHUP`.

mod support;

use core::net::SocketAddr;
use core::str::FromStr as _;
use core::time::Duration;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::{CertThumbprint, KeyDirectory, Signer};
use carozo_crypto::sha256;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, TE};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
use persica_server::admin_auth;
use persica_server::admin_grpc::{GRPC_CONTENT_TYPE_PROTO, encode_unary_frame};
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::{Adapters, system_clock};
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::mtls::{MtlsTrust, MtlsTrustSpec};
use persica_server::server::{AdminServer, MtlsServer, Server};
use persica_server::service::Routes;
use persica_server::tls::{Tls, crypto_provider};
use persica_testkit::cert::mint_p256_certificate;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use serde_json::Value;
use support::TempDir;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::oid::db::rfc5280::ID_KP_CLIENT_AUTH;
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
const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

struct TestCa {
    key: P256SigningKey,
    subject: Name,
    ski: [u8; 20],
    cert_pem: String,
    subject_dn_der: Vec<u8>,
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
            .wrapping_mul(23)
            .wrapping_add(idx as u8)
            .wrapping_add(5);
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
    ca_ski: [u8; 20],
    san_uri: Option<String>,
    san_dns: Option<String>,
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
    let mut store = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        store.add(item.expect("valid cert")).expect("root adds");
    }
    let subject_dn_der = store
        .subjects()
        .into_iter()
        .next()
        .expect("single subject")
        .as_ref()
        .to_vec();
    TestCa {
        key,
        subject,
        ski,
        cert_pem,
        subject_dn_der,
    }
}

fn mint_client_cert(
    ca: &TestCa,
    cn: &str,
    san_uri: Option<&str>,
    san_dns: Option<&str>,
    seed: u8,
) -> TestClientCert {
    let leaf_key = deterministic_p256(seed);
    let spki = SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("spki");
    let subject = Name::from_str(&format!("CN={cn}")).expect("valid CN");
    let serial = SerialNumber::new(&[seed.max(1), 0x44, 0x55]).expect("serial");
    let cert = CertificateBuilder::new(
        LeafProfile {
            issuer: ca.subject.clone(),
            subject,
            ca_ski: ca.ski,
            san_uri: san_uri.map(ToOwned::to_owned),
            san_dns: san_dns.map(ToOwned::to_owned),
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

fn root_store_from_pem(pem: &str) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(item.expect("valid cert")).expect("root adds");
    }
    roots
}

fn dev_root_store() -> RootCertStore {
    let pem = std::fs::read_to_string(format!("{REPO_ROOT}/fixtures/tls/dev-certificate.pem"))
        .expect("dev server cert");
    root_store_from_pem(&pem)
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "expected compact JWS");
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .expect("base64url JWT payload");
    serde_json::from_slice(&bytes).expect("JSON JWT payload")
}

type ObservedHints = Arc<Mutex<Vec<Vec<Vec<u8>>>>>;

#[derive(Debug)]
struct RecordingClientCertResolver {
    cert: Arc<CertifiedKey>,
    observed_hints: ObservedHints,
}

impl RecordingClientCertResolver {
    fn new(cc: &TestClientCert) -> (Arc<Self>, ObservedHints) {
        let provider = crypto_provider();
        let key = PrivateKeyDer::try_from(cc.key_der.clone()).expect("valid client key");
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .expect("load signing key");
        let cert = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cc.cert_der.clone())],
            signing_key,
        ));
        let observed_hints = Arc::new(Mutex::new(Vec::new()));
        let resolver = Arc::new(RecordingClientCertResolver {
            cert,
            observed_hints: Arc::clone(&observed_hints),
        });
        (resolver, observed_hints)
    }
}

impl ResolvesClientCert for RecordingClientCertResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let captured: Vec<Vec<u8>> = root_hint_subjects.iter().map(|s| s.to_vec()).collect();
        self.observed_hints
            .lock()
            .expect("hint lock")
            .push(captured);
        Some(Arc::clone(&self.cert))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

fn build_h2_client_tls(
    roots: RootCertStore,
    client_cert: Option<&TestClientCert>,
) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots);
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

fn build_h2_client_tls_with_resolver(
    roots: RootCertStore,
    resolver: Arc<dyn ResolvesClientCert>,
) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_client_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

struct H2Response {
    status: StatusCode,
    headers: HeaderMap,
    trailers: Option<HeaderMap>,
    body: Vec<u8>,
}

async fn try_send_h2(
    addr: SocketAddr,
    sni_host: &'static str,
    tls_cfg: Arc<ClientConfig>,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<H2Response, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let connector = TlsConnector::from(tls_cfg);
    let sni = ServerName::try_from(sni_host).expect("valid SNI");
    let tls_stream = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("tls connect: {e}"))?;
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    let driver = tokio::spawn(conn);
    let resp = send_on_h2(&mut sender, addr, method, path, headers, body).await;
    drop(sender);
    let _ = driver.await;
    resp
}

async fn send_on_h2(
    sender: &mut http2::SendRequest<Full<Bytes>>,
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<H2Response, String> {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("https://{addr}{path}"))
        .header(HOST, addr.to_string());
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .expect("valid request");
    let response = sender
        .send_request(req)
        .await
        .map_err(|e| format!("h2 request: {e}"))?;
    let status = response.status();
    let resp_headers = response.headers().clone();
    let collected = response
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("h2 body: {e}"))?;
    let trailers = collected.trailers().cloned();
    let bytes = collected.to_bytes().to_vec();
    Ok(H2Response {
        status,
        headers: resp_headers,
        trailers,
        body: bytes,
    })
}

async fn request_mtls_token(
    addr: SocketAddr,
    sni_host: &'static str,
    tls_cfg: Arc<ClientConfig>,
    client_id: &str,
) -> Result<H2Response, String> {
    let form = format!("grant_type=client_credentials&client_id={client_id}&scope=api:read");
    try_send_h2(
        addr,
        sni_host,
        tls_cfg,
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        form.as_bytes(),
    )
    .await
}

struct RunningStack {
    mtls_addr: SocketAddr,
    admin_addr: SocketAddr,
    stop_public: oneshot::Sender<()>,
    stop_mtls: oneshot::Sender<()>,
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

        let mtls_cfg = config.mtls().expect("mtls configured");
        let mtls_trust = MtlsTrust::load(tls.clone(), MtlsTrustSpec::from_config(mtls_cfg))
            .expect("mTLS trust loads");
        let mtls_server = MtlsServer::bind_with_cap(
            mtls_cfg.listen(),
            mtls_trust.clone(),
            Arc::clone(&shared_routes),
            mtls_cfg.max_connections(),
        )
        .await
        .expect("mTLS server binds");
        let mtls_addr = mtls_server.local_addr();
        let (stop_mtls, stop_mtls_rx) = oneshot::channel();
        tasks.push(tokio::spawn(async move {
            mtls_server
                .run(async move {
                    let _ = stop_mtls_rx.await;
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
        )
        .with_mtls_trust(mtls_trust);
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
            mtls_addr,
            admin_addr,
            stop_public,
            stop_mtls,
            stop_admin,
            tasks,
        }
    }

    async fn shutdown(self) {
        let _ = self.stop_public.send(());
        let _ = self.stop_mtls.send(());
        let _ = self.stop_admin.send(());
        for task in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }
}

#[tokio::test]
async fn general_ca_rotation_keeps_active_h2_alive_rejects_old_ca_and_resumption_and_updates_hints()
{
    let dir = TempDir::new("mtls-live-general-ca-rot");
    let ca1 = mint_ca("Live General Root One", 1);
    let ca2 = mint_ca("Live General Root Two", 2);
    let leaf1 = mint_client_cert(&ca1, "svc-rot", None, Some("svc-rot.example"), 11);
    let leaf2 = mint_client_cert(&ca2, "svc-rot", None, Some("svc-rot.example"), 12);

    let ca_bundle = dir.write("general-ca.pem", &ca1.cert_pem, 0o644);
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
directory = "{REPO_ROOT}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{REPO_ROOT}/fixtures/tls/dev-certificate.pem"
key = "{REPO_ROOT}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[mtls]
listen = "127.0.0.1:0"
public_url = "https://127.0.0.1:9443"
client_ca_certs = ["{ca}"]

[admin]
listen = "127.0.0.1:0"
token_verifier = "{REPO_ROOT}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
grpc_enabled = true

[[clients]]
identifier = "svc-rot"
client_type = "web"
redirect_uris = ["https://svc-rot.example/cb"]
scopes = ["api:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_dns = "svc-rot.example"
tls_client_certificate_bound_access_tokens = true
"#,
        ca = ca_bundle.display(),
    );
    let config = Config::parse(Path::new("mtls-general-rot.toml"), &doc).expect("valid config");
    let stack = RunningStack::start(&config).await;

    // 1. Open persistent HTTP/2 connection with CA1 client cert + hint recorder.
    let (resolver_1, hints_1) = RecordingClientCertResolver::new(&leaf1);
    let client_cfg_1 = build_h2_client_tls_with_resolver(dev_root_store(), resolver_1);
    let tcp = TcpStream::connect(stack.mtls_addr)
        .await
        .expect("tcp connect");
    let tls_stream = TlsConnector::from(Arc::clone(&client_cfg_1))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .expect("initial CA1 TLS handshake");
    let (mut persistent_sender, persistent_conn) =
        http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("persistent h2 handshake");
    let persistent_driver = tokio::spawn(async move {
        let _ = persistent_conn.await;
    });

    let form = b"grant_type=client_credentials&client_id=svc-rot&scope=api:read";
    let pre_resp = send_on_h2(
        &mut persistent_sender,
        stack.mtls_addr,
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        form,
    )
    .await
    .expect("pre-reload token request succeeds");
    assert_eq!(pre_resp.status, StatusCode::OK);
    let pre_json: Value = serde_json::from_slice(&pre_resp.body).expect("json");
    let pre_claims = decode_jwt_payload(pre_json["access_token"].as_str().expect("access_token"));
    assert_eq!(pre_claims["cnf"]["x5t#S256"], leaf1.thumbprint.to_string());
    {
        let recorded = hints_1.lock().expect("hints 1");
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].contains(&ca1.subject_dn_der));
        assert!(!recorded[0].contains(&ca2.subject_dn_der));
    }

    // 2. Atomically replace CA bundle with CA2 and trigger reload via REST admin API.
    let next_ca = dir.write("general-ca.pem.next", &ca2.cert_pem, 0o644);
    fs::rename(&next_ca, &ca_bundle).expect("atomic rename");
    let reload_resp = try_send_h2(
        stack.admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::POST,
        "/admin/v1/tls/reload",
        &[("authorization", &format!("Bearer {DEV_ADMIN_TOKEN}"))],
        &[],
    )
    .await
    .expect("admin reload request");
    assert_eq!(reload_resp.status, StatusCode::OK);

    // 3. Pre-existing HTTP/2 connection stays alive and serves another token.
    let alive_resp = send_on_h2(
        &mut persistent_sender,
        stack.mtls_addr,
        Method::POST,
        "/oauth2/token",
        &[("content-type", "application/x-www-form-urlencoded")],
        form,
    )
    .await
    .expect("pre-existing h2 connection stays alive across reload");
    assert_eq!(alive_resp.status, StatusCode::OK);
    drop(persistent_sender);
    let _ = persistent_driver.await;

    // 4. New handshake reusing pre-reload client_cfg_1 (with cached TLS 1.3
    //    session ticket) AND a fresh client_cfg_1 both fail closed against CA2.
    let resumed_attempt = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        Arc::clone(&client_cfg_1),
        "svc-rot",
    )
    .await;
    assert!(
        resumed_attempt.is_err(),
        "pre-reload TLS 1.3 ticket resumption with CA1 must fail after CA rotation"
    );
    let fresh_old_ca = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&leaf1)),
        "svc-rot",
    )
    .await;
    assert!(
        fresh_old_ca.is_err(),
        "fresh handshake presenting old CA1 leaf must fail after CA rotation"
    );

    // 5. New handshake with CA2 succeeds, receives updated CertificateRequest
    //    hints (CA2 DN, not CA1 DN), and receives cnf.x5t#S256 bound to leaf2.
    let (resolver_2, hints_2) = RecordingClientCertResolver::new(&leaf2);
    let client_cfg_2 = build_h2_client_tls_with_resolver(dev_root_store(), resolver_2);
    let ca2_resp = request_mtls_token(stack.mtls_addr, "127.0.0.1", client_cfg_2, "svc-rot")
        .await
        .expect("new handshake with CA2 leaf succeeds");
    assert_eq!(ca2_resp.status, StatusCode::OK);
    let ca2_json: Value = serde_json::from_slice(&ca2_resp.body).expect("json");
    let ca2_claims = decode_jwt_payload(ca2_json["access_token"].as_str().expect("access_token"));
    assert_eq!(ca2_claims["cnf"]["x5t#S256"], leaf2.thumbprint.to_string());
    {
        let recorded = hints_2.lock().expect("hints 2");
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].contains(&ca2.subject_dn_der));
        assert!(!recorded[0].contains(&ca1.subject_dn_der));
    }

    stack.shutdown().await;
}

#[tokio::test]
async fn spiffe_dual_root_overlap_and_corrupt_bundle_retention_via_rest_and_grpc() {
    let dir = TempDir::new("mtls-live-spiffe-overlap");
    let v1 = mint_ca("SPIFFE Mesh V1", 31);
    let v2 = mint_ca("SPIFFE Mesh V2", 32);
    let svid_v1 = mint_client_cert(
        &v1,
        "wl-v1",
        Some("spiffe://mesh.example/ns/prod/sa/api"),
        None,
        41,
    );
    let svid_v2 = mint_client_cert(
        &v2,
        "wl-v2",
        Some("spiffe://mesh.example/ns/prod/sa/api"),
        None,
        42,
    );

    let bundle_path = dir.write("mesh-bundle.pem", &v1.cert_pem, 0o644);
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
directory = "{REPO_ROOT}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{REPO_ROOT}/fixtures/tls/dev-certificate.pem"
key = "{REPO_ROOT}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[mtls]
listen = "127.0.0.1:0"
public_url = "https://127.0.0.1:9443"

[mtls.spiffe_trust_bundles]
"mesh.example" = "{bundle}"

[admin]
listen = "127.0.0.1:0"
token_verifier = "{REPO_ROOT}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
grpc_enabled = true

[[clients]]
identifier = "mesh-api"
client_type = "web"
redirect_uris = ["https://mesh-api.example/cb"]
scopes = ["api:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_uri = "spiffe://mesh.example/ns/prod/sa/api"
tls_client_certificate_bound_access_tokens = true
"#,
        bundle = bundle_path.display(),
    );
    let config = Config::parse(Path::new("mtls-spiffe.toml"), &doc).expect("valid config");
    let stack = RunningStack::start(&config).await;
    let auth_header = format!("Bearer {DEV_ADMIN_TOKEN}");

    // Phase 1: [v1] accepts svid_v1 and rejects svid_v2.
    let ok_v1 = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_v1)),
        "mesh-api",
    )
    .await
    .expect("v1 accepted under [v1]");
    assert_eq!(ok_v1.status, StatusCode::OK);
    assert!(
        request_mtls_token(
            stack.mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_v2)),
            "mesh-api",
        )
        .await
        .is_err(),
        "v2 must fail under [v1]"
    );

    // Phase 2: [v1, v2] overlap accepts BOTH svid_v1 and svid_v2.
    let overlap_pem = format!("{}\n{}", v1.cert_pem, v2.cert_pem);
    let next = dir.write("mesh-bundle.pem.overlap", &overlap_pem, 0o644);
    fs::rename(&next, &bundle_path).expect("rename overlap");
    let reload_overlap = try_send_h2(
        stack.admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::POST,
        "/admin/v1/tls/reload",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("reload overlap");
    assert_eq!(reload_overlap.status, StatusCode::OK);

    let both_v1 = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_v1)),
        "mesh-api",
    )
    .await
    .expect("v1 accepted under [v1, v2]");
    assert_eq!(both_v1.status, StatusCode::OK);
    let both_v2 = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_v2)),
        "mesh-api",
    )
    .await
    .expect("v2 accepted under [v1, v2]");
    assert_eq!(both_v2.status, StatusCode::OK);

    // Phase 3: [v2] cutover accepts svid_v2 and rejects svid_v1.
    let next = dir.write("mesh-bundle.pem.v2", &v2.cert_pem, 0o644);
    fs::rename(&next, &bundle_path).expect("rename v2");
    let reload_v2 = try_send_h2(
        stack.admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::POST,
        "/admin/v1/tls/reload",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("reload v2");
    assert_eq!(reload_v2.status, StatusCode::OK);

    assert!(
        request_mtls_token(
            stack.mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_v1)),
            "mesh-api",
        )
        .await
        .is_err(),
        "v1 must fail after cutover to [v2]"
    );
    let cutover_v2 = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_v2)),
        "mesh-api",
    )
    .await
    .expect("v2 succeeds after cutover");
    assert_eq!(cutover_v2.status, StatusCode::OK);

    // Phase 4: Corrupt/empty bundle fails closed on both REST and gRPC,
    // increments persica_mtls_trust_bundle_reloads_total{outcome="failed"}, and
    // retains v2 trust untouched.
    fs::write(&bundle_path, "").expect("empty bundle");
    let rest_fail = try_send_h2(
        stack.admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::POST,
        "/admin/v1/tls/reload",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("rest reload fails closed");
    assert_eq!(rest_fail.status, StatusCode::BAD_REQUEST);
    let rest_err: Value = serde_json::from_slice(&rest_fail.body).expect("error json");
    assert_eq!(rest_err["error"], "invalid_mtls_trust_bundle");

    let grpc_fail = try_send_h2(
        stack.admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::POST,
        "/persica.admin.v1.AdminService/ReloadTlsCertificate",
        &[
            (AUTHORIZATION.as_str(), &auth_header),
            (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
            (TE.as_str(), "trailers"),
        ],
        &encode_unary_frame(&[]),
    )
    .await
    .expect("grpc reload fails closed");
    assert_eq!(grpc_fail.status, StatusCode::OK);
    let grpc_status = grpc_fail
        .trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .or_else(|| grpc_fail.headers.get("grpc-status"))
        .and_then(|v| v.to_str().ok());
    let grpc_message = grpc_fail
        .trailers
        .as_ref()
        .and_then(|t| t.get("grpc-message"))
        .or_else(|| grpc_fail.headers.get("grpc-message"))
        .and_then(|v| v.to_str().ok());
    assert_eq!(grpc_status, Some("3"), "expected gRPC INVALID_ARGUMENT");
    assert_eq!(grpc_message, Some("invalid_mtls_trust_bundle"));

    let metrics_resp = try_send_h2(
        stack.admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::GET,
        "/metrics",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("metrics scrape");
    assert_eq!(metrics_resp.status, StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_resp.body).expect("utf8 metrics");
    assert!(
        metrics_text.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"succeeded\"} 2\n"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"failed\"} 2\n"),
        "{metrics_text}"
    );

    // Prior SVID v2 still succeeds after both failed reloads.
    let still_v2 = request_mtls_token(
        stack.mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_v2)),
        "mesh-api",
    )
    .await
    .expect("v2 stays trusted after failed reloads");
    assert_eq!(still_v2.status, StatusCode::OK);

    stack.shutdown().await;
}

#[tokio::test]
async fn server_leaf_cert_rotation_still_works_on_mtls_listener_after_mtls_trust_reload() {
    let dir = TempDir::new("mtls-live-leaf-after-trust");
    let (srv_cert_a, srv_key_a) =
        mint_p256_certificate("2025-01-01T00:00:00Z", "2035-01-01T00:00:00Z").expect("srv A");
    let (srv_cert_b, srv_key_b) =
        mint_p256_certificate("2025-01-01T00:00:00Z", "2036-01-01T00:00:00Z").expect("srv B");
    let ca1 = mint_ca("Client Root 1", 51);
    let ca2 = mint_ca("Client Root 2", 52);
    let leaf2 = mint_client_cert(&ca2, "svc-leaf", None, Some("svc-leaf.example"), 53);

    let srv_cert_path = dir.write("server.pem", &srv_cert_a, 0o644);
    let srv_key_path = dir.write("server.key", &srv_key_a, 0o600);
    let ca_path = dir.write("client-ca.pem", &ca1.cert_pem, 0o644);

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
directory = "{REPO_ROOT}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{srv_cert}"
key = "{srv_key}"

[mtls]
listen = "127.0.0.1:0"
public_url = "https://127.0.0.1:9443"
client_ca_certs = ["{ca}"]

[admin]
listen = "127.0.0.1:0"
token_verifier = "{REPO_ROOT}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true

[[clients]]
identifier = "svc-leaf"
client_type = "web"
redirect_uris = ["https://svc-leaf.example/cb"]
scopes = ["api:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_dns = "svc-leaf.example"
tls_client_certificate_bound_access_tokens = true
"#,
        srv_cert = srv_cert_path.display(),
        srv_key = srv_key_path.display(),
        ca = ca_path.display(),
    );
    let config = Config::parse(Path::new("mtls-leaf-after-trust.toml"), &doc).expect("config");
    let stack = RunningStack::start(&config).await;
    let auth_header = format!("Bearer {DEV_ADMIN_TOKEN}");

    // 1. Reload [mtls] trust bundle from CA1 -> CA2 first (rebuilds mTLS ServerConfig).
    let next_ca = dir.write("client-ca.pem.next", &ca2.cert_pem, 0o644);
    fs::rename(&next_ca, &ca_path).expect("rename ca2");
    let first_reload = try_send_h2(
        stack.admin_addr,
        "localhost",
        build_h2_client_tls(root_store_from_pem(&srv_cert_a), None),
        Method::POST,
        "/admin/v1/tls/reload",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("first reload");
    assert_eq!(first_reload.status, StatusCode::OK);

    // Verify mTLS listener serves server cert A with client CA2.
    let under_a = request_mtls_token(
        stack.mtls_addr,
        "localhost",
        build_h2_client_tls(root_store_from_pem(&srv_cert_a), Some(&leaf2)),
        "svc-leaf",
    )
    .await
    .expect("mTLS works under server cert A + client CA2");
    assert_eq!(under_a.status, StatusCode::OK);

    // 2. Rotate server leaf cert A -> B and reload.
    dir.write("server.pem", &srv_cert_b, 0o644);
    dir.write("server.key", &srv_key_b, 0o600);
    let second_reload = try_send_h2(
        stack.admin_addr,
        "localhost",
        build_h2_client_tls(root_store_from_pem(&srv_cert_a), None),
        Method::POST,
        "/admin/v1/tls/reload",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("second reload");
    assert_eq!(second_reload.status, StatusCode::OK);

    // 3. Rebuilt mTLS listener now serves server cert B (and rejects clients
    //    trusting only server cert A).
    let under_b = request_mtls_token(
        stack.mtls_addr,
        "localhost",
        build_h2_client_tls(root_store_from_pem(&srv_cert_b), Some(&leaf2)),
        "svc-leaf",
    )
    .await
    .expect("mTLS serves rotated server cert B after prior trust reload");
    assert_eq!(under_b.status, StatusCode::OK);
    assert!(
        request_mtls_token(
            stack.mtls_addr,
            "localhost",
            build_h2_client_tls(root_store_from_pem(&srv_cert_a), Some(&leaf2)),
            "svc-leaf",
        )
        .await
        .is_err(),
        "clients trusting only old server cert A must fail on mTLS listener"
    );

    stack.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn binary_serve_auto_reloads_mtls_on_rename_self_heals_and_adds_spiffe_domain_on_sighup() {
    use support::TestServer;

    let dir = TempDir::new("mtls-live-subprocess");
    let ca_a1 = mint_ca("Subprocess Mesh A1", 61);
    let ca_a2 = mint_ca("Subprocess Mesh A2", 62);
    let ca_a3 = mint_ca("Subprocess Mesh A3", 63);
    let ca_b1 = mint_ca("Subprocess Mesh B1", 64);

    let svid_a1 = mint_client_cert(
        &ca_a1,
        "wl-a1",
        Some("spiffe://mesh-a.example/ns/prod/sa/app"),
        None,
        71,
    );
    let svid_a2 = mint_client_cert(
        &ca_a2,
        "wl-a2",
        Some("spiffe://mesh-a.example/ns/prod/sa/app"),
        None,
        72,
    );
    let svid_a3 = mint_client_cert(
        &ca_a3,
        "wl-a3",
        Some("spiffe://mesh-a.example/ns/prod/sa/app"),
        None,
        73,
    );
    let svid_b1 = mint_client_cert(
        &ca_b1,
        "wl-b1",
        Some("spiffe://mesh-b.example/ns/prod/sa/worker"),
        None,
        74,
    );

    let bundle_a = dir.write("mesh-a.pem", &ca_a1.cert_pem, 0o644);
    let bundle_b = dir.write("mesh-b.pem", &ca_b1.cert_pem, 0o644);
    let base_config = |include_mesh_b: bool| {
        let mesh_b_line = if include_mesh_b {
            format!("\"mesh-b.example\" = \"{}\"\n", bundle_b.display())
        } else {
            String::new()
        };
        format!(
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
directory = "{REPO_ROOT}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{REPO_ROOT}/fixtures/tls/dev-certificate.pem"
key = "{REPO_ROOT}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[mtls]
listen = "127.0.0.1:0"
public_url = "https://127.0.0.1:9443"
reload_interval_seconds = 1

[mtls.spiffe_trust_bundles]
"mesh-a.example" = "{bundle_a}"
{mesh_b_line}
[admin]
listen = "127.0.0.1:0"
token_verifier = "{REPO_ROOT}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true

[[clients]]
identifier = "mesh-a-client"
client_type = "web"
redirect_uris = ["https://mesh-a.example/cb"]
scopes = ["api:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_uri = "spiffe://mesh-a.example/ns/prod/sa/app"
tls_client_certificate_bound_access_tokens = true

[[clients]]
identifier = "mesh-b-client"
client_type = "web"
redirect_uris = ["https://mesh-b.example/cb"]
scopes = ["api:read"]
audience = ["https://api.example.test"]
grant_types = ["client_credentials"]
tls_client_auth_san_uri = "spiffe://mesh-b.example/ns/prod/sa/worker"
tls_client_certificate_bound_access_tokens = true
"#,
            bundle_a = bundle_a.display(),
        )
    };

    let cfg_path = dir.write("persica.toml", &base_config(false), 0o644);
    let server = TestServer::builder().config(&cfg_path).spawn();
    let mtls_addr = server.mtls_addr().expect("subprocess emitted mtls_address");
    let admin_addr = server
        .admin_addr()
        .expect("subprocess emitted admin_address");
    let auth_header = format!("Bearer {DEV_ADMIN_TOKEN}");

    // 1. Initial SVID A1 succeeds.
    let initial = request_mtls_token(
        mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_a1)),
        "mesh-a-client",
    )
    .await
    .expect("initial A1 succeeds");
    assert_eq!(initial.status, StatusCode::OK);

    // 2. Atomic rename() replacement A1 -> A2 triggers auto-reload via reload_interval_seconds = 1.
    let next_a2 = dir.write("mesh-a.pem.a2", &ca_a2.cert_pem, 0o644);
    fs::rename(&next_a2, &bundle_a).expect("atomic rename to A2");
    let mut a2_active = false;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Ok(resp) = request_mtls_token(
            mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_a2)),
            "mesh-a-client",
        )
        .await
            && resp.status == StatusCode::OK
        {
            a2_active = true;
            break;
        }
    }
    assert!(a2_active, "atomic rename must trigger auto-reload to A2");
    assert!(
        request_mtls_token(
            mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_a1)),
            "mesh-a-client",
        )
        .await
        .is_err(),
        "old A1 must fail after auto-reload to A2"
    );

    // 3. Transient corrupt file fails closed, increments failed metric, retains
    //    A2, and self-heals when replaced with valid A3.
    let corrupt_tmp = dir.write("mesh-a.pem.corrupt", "not-pem-data", 0o644);
    fs::rename(&corrupt_tmp, &bundle_a).expect("atomic rename to corrupt");
    let mut saw_failed_metric = false;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Ok(resp) = try_send_h2(
            admin_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), None),
            Method::GET,
            "/metrics",
            &[("authorization", &auth_header)],
            &[],
        )
        .await
            && resp.status == StatusCode::OK
        {
            let text = String::from_utf8(resp.body).expect("utf8");
            if !text.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"failed\"} 0\n") {
                saw_failed_metric = true;
                break;
            }
        }
    }
    assert!(
        saw_failed_metric,
        "corrupt bundle must increment failed reload metric"
    );
    let retained_a2 = request_mtls_token(
        mtls_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), Some(&svid_a2)),
        "mesh-a-client",
    )
    .await
    .expect("A2 stays active during corrupt file window");
    assert_eq!(retained_a2.status, StatusCode::OK);

    let next_a3 = dir.write("mesh-a.pem.a3", &ca_a3.cert_pem, 0o644);
    fs::rename(&next_a3, &bundle_a).expect("atomic rename to A3");
    let mut a3_active = false;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Ok(resp) = request_mtls_token(
            mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_a3)),
            "mesh-a-client",
        )
        .await
            && resp.status == StatusCode::OK
        {
            a3_active = true;
            break;
        }
    }
    assert!(
        a3_active,
        "poller must self-heal from transient corrupt bundle to valid A3"
    );

    // 4. SIGHUP adds new SPIFFE trust domain mesh-b.example live.
    assert!(
        request_mtls_token(
            mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_b1)),
            "mesh-b-client",
        )
        .await
        .is_err(),
        "mesh-b.example must fail before SIGHUP adds it"
    );
    let next_cfg = dir.write("persica.toml.next", &base_config(true), 0o644);
    fs::set_permissions(&next_cfg, fs::Permissions::from_mode(0o644)).expect("chmod config");
    fs::rename(&next_cfg, &cfg_path).expect("atomic rename config");
    server.send_sighup().expect("send SIGHUP");

    let mut b1_active = false;
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Ok(resp) = request_mtls_token(
            mtls_addr,
            "127.0.0.1",
            build_h2_client_tls(dev_root_store(), Some(&svid_b1)),
            "mesh-b-client",
        )
        .await
            && resp.status == StatusCode::OK
        {
            b1_active = true;
            break;
        }
    }
    assert!(
        b1_active,
        "SIGHUP must add new SPIFFE trust domain mesh-b.example live"
    );

    // 5. Query /admin/v1/audit for mtls_trust_bundles_reloaded records.
    let audit_resp = try_send_h2(
        admin_addr,
        "127.0.0.1",
        build_h2_client_tls(dev_root_store(), None),
        Method::GET,
        "/admin/v1/audit?event=mtls_trust_bundles_reloaded",
        &[("authorization", &auth_header)],
        &[],
    )
    .await
    .expect("query audit");
    assert_eq!(audit_resp.status, StatusCode::OK);
    let audit_json: Value = serde_json::from_slice(&audit_resp.body).expect("audit json");
    let records = audit_json["records"].as_array().expect("records array");
    assert!(
        records.len() >= 3,
        "expected audit records for A2 auto-reload, A3 self-heal, and SIGHUP domain add, got {}",
        records.len()
    );
    assert!(
        records
            .iter()
            .all(|r| r["event"].as_str() == Some("mtls_trust_bundles_reloaded"))
    );

    let status = server.shutdown_graceful(Duration::from_secs(10));
    assert_eq!(status.code(), Some(0));
}
