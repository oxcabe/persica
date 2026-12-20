//! Offline end-to-end RFC 8555 ACME + RFC 8737 `TLS-ALPN-01` + RFC 9773 ARI
//! integration tests.
//!
//! Runs a deterministic, pure-Rust in-process mock ACME server over TLS 1.3
//! and HTTP/2 (`h2`) with zero external network access.

#![cfg(unix)]

mod support;

use core::net::SocketAddr;
use core::str::FromStr as _;
use core::time::Duration;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::{KeyDirectory, Signer, Timestamp};
use carozo_crypto::sha256;
use http::header::{CONTENT_TYPE, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
use persica_server::acme::client::AcmeClient;
use persica_server::acme::protocol::{ACME_TLS_ALPN, ID_PE_ACME_IDENTIFIER_OID};
use persica_server::acme::storage::{
    AcmeStorage, FileAcmeStorage, StorageFuture, StoredAcmeAccount, StoredAcmeCertificate,
    StoredAcmeChallenge,
};
use persica_server::acme::{AcmeError, AcmeManager};
use persica_server::composition::Adapters;
use persica_server::config::{AcmeStorageConfig, Config};
use persica_server::keys::FileKeys;
use persica_server::metrics::Metrics;
use persica_server::server::Server;
use persica_server::service::Routes;
use persica_server::tls::{Tls, crypto_provider};
use persica_testkit::wire;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
use x509_cert::der::asn1::{Ia5String, OctetString};
use x509_cert::der::oid::db::rfc5280::ID_KP_SERVER_AUTH;
use x509_cert::der::{Decode as _, EncodePem as _};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::request::CertReq;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

/// Verifier used by the mock ACME server when connecting to `persica-server`'s
/// `TLS-ALPN-01` listener so it can inspect the self-signed challenge cert.
#[derive(Debug)]
struct ChallengeCertCapture {
    captured_leaf: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for ChallengeCertCapture {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.captured_leaf.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct MockAcmeState {
    base_url: String,
    challenge_target_addr: Arc<Mutex<Option<SocketAddr>>>,
    ca_key: P256SigningKey,
    ca_cert_pem: String,
    ca_ski: [u8; 20],
    force_one_bad_nonce: AtomicBool,
    force_immediate_ari: AtomicBool,
    cross_origin_new_order: AtomicBool,
    issued_count: AtomicUsize,
    order_status: Mutex<String>,
    challenge_token: String,
    account_thumbprint: Mutex<Option<String>>,
    issued_chain_pem: Mutex<Option<String>>,
    alpn_probe_succeeded: AtomicBool,
}

impl MockAcmeState {
    fn new(
        base_url: String,
        ca_key: P256SigningKey,
        ca_cert_pem: String,
        ca_ski: [u8; 20],
    ) -> Self {
        Self {
            base_url,
            challenge_target_addr: Arc::new(Mutex::new(None)),
            ca_key,
            ca_cert_pem,
            ca_ski,
            force_one_bad_nonce: AtomicBool::new(true),
            force_immediate_ari: AtomicBool::new(false),
            cross_origin_new_order: AtomicBool::new(false),
            issued_count: AtomicUsize::new(0),
            order_status: Mutex::new("pending".to_owned()),
            challenge_token: "mock-acme-token-2026".to_owned(),
            account_thumbprint: Mutex::new(None),
            issued_chain_pem: Mutex::new(None),
            alpn_probe_succeeded: AtomicBool::new(false),
        }
    }
}

struct MockAcmeServer {
    directory_url: String,
    ca_cert_path: PathBuf,
    state: Arc<MockAcmeState>,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl Drop for MockAcmeServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl MockAcmeServer {
    async fn start(work_dir: &Path) -> Self {
        let ca_key = generate_p256();
        let (ca_cert_pem, ca_ski) = mint_mock_ca(&ca_key);
        let ca_cert_path = work_dir.join("mock-acme-ca.pem");
        fs::write(&ca_cert_path, &ca_cert_pem).expect("write mock CA");

        // Mint HTTPS server certificate for the mock ACME API itself (`localhost` / `127.0.0.1`).
        let api_key = generate_p256();
        let api_spki = SubjectPublicKeyInfo::from_key(api_key.verifying_key()).unwrap();
        let api_cert_pem = sign_leaf(&ca_key, ca_ski, api_spki, "localhost", true);
        let api_key_pem = api_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let chain_pem = format!("{api_cert_pem}\n{ca_cert_pem}");

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(chain_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let key_der = PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(api_key_pem.as_bytes()).unwrap(),
        );
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("https://localhost:{}", addr.port());
        let state = Arc::new(MockAcmeState::new(
            base_url.clone(),
            ca_key,
            ca_cert_pem,
            ca_ski,
        ));
        let state_bg = Arc::clone(&state);
        let (stop_tx, mut stop_rx) = oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let acceptor = acceptor.clone();
                        let state = Arc::clone(&state_bg);
                        tokio::spawn(async move {
                            let Ok(tls_stream) = acceptor.accept(stream).await else { return };
                            let _ = http2::Builder::new(TokioExecutor::new())
                                .serve_connection(
                                    TokioIo::new(tls_stream),
                                    service_fn(move |req| handle_mock_acme(req, Arc::clone(&state))),
                                )
                                .await;
                        });
                    }
                }
            }
        });

        Self {
            directory_url: format!("{base_url}/directory"),
            ca_cert_path,
            state,
            stop_tx: Some(stop_tx),
        }
    }
}

async fn handle_mock_acme(
    req: Request<Incoming>,
    state: Arc<MockAcmeState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let body = req.into_body().collect().await?.to_bytes();

    if method == Method::GET && path == "/directory" {
        let new_order_url = if state.cross_origin_new_order.load(Ordering::SeqCst) {
            "https://evil.example.invalid/new-order".to_owned()
        } else {
            format!("{}/new-order", state.base_url)
        };
        let doc = json!({
            "newNonce": format!("{}/new-nonce", state.base_url),
            "newAccount": format!("{}/new-acct", state.base_url),
            "newOrder": new_order_url,
            "renewalInfo": format!("{}/ari", state.base_url),
        });
        return Ok(json_resp(StatusCode::OK, &doc, None));
    }

    if method == Method::HEAD && path == "/new-nonce" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", "fresh-nonce-1")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    if method == Method::GET && path.starts_with("/ari/") {
        let now_secs = persica_server::composition::system_clock().as_millis() / 1_000;
        let (start_secs, end_secs) = if state.force_immediate_ari.load(Ordering::SeqCst) {
            (now_secs - 60, now_secs + 60)
        } else {
            (now_secs + 3600, now_secs + 7200)
        };
        let ari = json!({
            "suggestedWindow": {
                "start": format_rfc3339_utc(start_secs),
                "end": format_rfc3339_utc(end_secs),
            }
        });
        return Ok(json_resp(StatusCode::OK, &ari, None));
    }

    // All remaining endpoints are signed JWS POSTs.
    let jws: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let protected_bytes = URL_SAFE_NO_PAD
        .decode(jws["protected"].as_str().unwrap_or(""))
        .unwrap_or_default();
    let protected: Value = serde_json::from_slice(&protected_bytes).unwrap_or(json!({}));

    if path == "/new-acct" {
        // Record RFC 7638 thumbprint of the account JWK so we verify TLS-ALPN-01 digest!
        if let Some(jwk) = protected.get("jwk") {
            let canonical = format!(
                "{{\"crv\":\"{}\",\"kty\":\"{}\",\"x\":\"{}\",\"y\":\"{}\"}}",
                jwk["crv"].as_str().unwrap_or(""),
                jwk["kty"].as_str().unwrap_or(""),
                jwk["x"].as_str().unwrap_or(""),
                jwk["y"].as_str().unwrap_or(""),
            );
            let thumbprint = URL_SAFE_NO_PAD.encode(sha256(canonical.as_bytes()));
            *state.account_thumbprint.lock().unwrap() = Some(thumbprint);
        }
        let loc = format!("{}/acct/1", state.base_url);
        return Ok(json_resp(
            StatusCode::CREATED,
            &json!({"status": "valid"}),
            Some(&loc),
        ));
    }

    // Inject one RFC 8555 `badNonce` error on the first `/new-order` to prove
    // automatic single retry!
    if path == "/new-order" && state.force_one_bad_nonce.swap(false, Ordering::SeqCst) {
        return Ok(json_resp(
            StatusCode::BAD_REQUEST,
            &json!({
                "type": "urn:ietf:params:acme:error:badNonce",
                "detail": "synthetic stale nonce for retry verification",
            }),
            None,
        ));
    }

    if path == "/new-order" {
        *state.order_status.lock().unwrap() = "pending".to_owned();
        let order = json!({
            "status": "pending",
            "authorizations": [format!("{}/authz/1", state.base_url)],
            "finalize": format!("{}/finalize/1", state.base_url),
        });
        let loc = format!("{}/order/1", state.base_url);
        return Ok(json_resp(StatusCode::CREATED, &order, Some(&loc)));
    }

    if path == "/authz/1" {
        let authz = json!({
            "status": "pending",
            "challenges": [{
                "type": "tls-alpn-01",
                "url": format!("{}/chall/1", state.base_url),
                "status": "pending",
                "token": state.challenge_token,
            }]
        });
        return Ok(json_resp(StatusCode::OK, &authz, None));
    }

    if path == "/chall/1" {
        // Perform REAL RFC 8737 TLS-ALPN-01 probe against the configured server listener!
        let target = *state.challenge_target_addr.lock().unwrap();
        let thumbprint = state
            .account_thumbprint
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        let expected_digest = sha256(format!("{}.{thumbprint}", state.challenge_token).as_bytes());

        let verified = if let Some(addr) = target {
            probe_tls_alpn01(addr, "localhost", &expected_digest).await
        } else {
            false
        };
        if verified {
            state.alpn_probe_succeeded.store(true, Ordering::SeqCst);
            *state.order_status.lock().unwrap() = "ready".to_owned();
        } else {
            *state.order_status.lock().unwrap() = "invalid".to_owned();
        }
        return Ok(json_resp(
            StatusCode::OK,
            &json!({"status": if verified { "valid" } else { "invalid" }}),
            None,
        ));
    }

    if path == "/order/1" {
        let status = state.order_status.lock().unwrap().clone();
        let mut order = json!({
            "status": status,
            "authorizations": [format!("{}/authz/1", state.base_url)],
            "finalize": format!("{}/finalize/1", state.base_url),
        });
        if status == "valid" {
            order["certificate"] = json!(format!("{}/cert/1", state.base_url));
        }
        return Ok(json_resp(StatusCode::OK, &order, None));
    }

    if path == "/finalize/1" {
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(jws["payload"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let payload: Value = serde_json::from_slice(&payload_bytes).unwrap_or(json!({}));
        let csr_der = URL_SAFE_NO_PAD
            .decode(payload["csr"].as_str().unwrap_or(""))
            .expect("valid base64url CSR");
        let csr = CertReq::from_der(&csr_der).expect("valid PKCS#10 DER CSR");
        let leaf_pem = sign_leaf(
            &state.ca_key,
            state.ca_ski,
            csr.info.public_key,
            "localhost",
            true,
        );
        let chain_pem = format!("{leaf_pem}\n{}", state.ca_cert_pem);
        *state.issued_chain_pem.lock().unwrap() = Some(chain_pem);
        *state.order_status.lock().unwrap() = "valid".to_owned();
        state.issued_count.fetch_add(1, Ordering::SeqCst);
        let order = json!({
            "status": "valid",
            "authorizations": [format!("{}/authz/1", state.base_url)],
            "finalize": format!("{}/finalize/1", state.base_url),
            "certificate": format!("{}/cert/1", state.base_url),
        });
        return Ok(json_resp(StatusCode::OK, &order, None));
    }

    if path == "/cert/1" {
        let pem = state
            .issued_chain_pem
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/pem-certificate-chain")
            .header("replay-nonce", "fresh-nonce-cert")
            .body(Full::new(Bytes::from(pem)))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::new()))
        .unwrap())
}

async fn probe_tls_alpn01(addr: SocketAddr, sni: &str, expected_digest: &[u8; 32]) -> bool {
    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(ChallengeCertCapture {
        captured_leaf: Arc::clone(&captured),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];

    let Ok(tcp) = TcpStream::connect(addr).await else {
        return false;
    };
    let Ok(server_name) = ServerName::try_from(sni.to_owned()) else {
        return false;
    };
    let Ok(mut tls) = TlsConnector::from(Arc::new(cfg))
        .connect(server_name, tcp)
        .await
    else {
        return false;
    };
    if tls.get_ref().1.alpn_protocol() != Some(ACME_TLS_ALPN) {
        return false;
    }

    // Confirm RFC 8737 isolation: server closes immediately instead of serving HTTP/2!
    let mut buf = [0_u8; 16];
    let closed_cleanly = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut tls, &mut buf),
    )
    .await
    .is_ok_and(|res| matches!(res, Ok(0) | Err(_)));
    if !closed_cleanly {
        return false;
    }

    let Some(der) = captured.lock().unwrap().clone() else {
        return false;
    };
    let Ok(cert) = x509_cert::Certificate::from_der(&der) else {
        return false;
    };
    let extensions = cert.tbs_certificate().extensions();
    let Some(exts) = extensions.as_ref() else {
        return false;
    };
    let Some(ext) = exts
        .iter()
        .find(|e| e.extn_id == ID_PE_ACME_IDENTIFIER_OID && e.critical)
    else {
        return false;
    };
    let Ok(inner) = OctetString::from_der(ext.extn_value.as_bytes()) else {
        return false;
    };
    inner.as_bytes() == expected_digest.as_slice()
}

fn json_resp(status: StatusCode, body: &Value, location: Option<&str>) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header("replay-nonce", "fresh-nonce-next");
    if let Some(loc) = location {
        builder = builder.header(LOCATION, loc);
    }
    builder
        .body(Full::new(Bytes::from(serde_json::to_vec(body).unwrap())))
        .unwrap()
}

fn generate_p256() -> P256SigningKey {
    loop {
        let mut scalar = [0_u8; 32];
        getrandom::fill(&mut scalar).unwrap();
        if let Ok(k) = P256SigningKey::from_slice(&scalar) {
            return k;
        }
    }
}

fn mint_mock_ca(ca_key: &P256SigningKey) -> (String, [u8; 20]) {
    let spki = SubjectPublicKeyInfo::from_key(ca_key.verifying_key()).unwrap();
    let digest = sha256(spki.subject_public_key.raw_bytes());
    let mut ski = [0_u8; 20];
    ski.copy_from_slice(&digest[..20]);
    let now = persica_server::composition::system_clock().as_millis() as u64 / 1_000;
    let validity = Validity::new(
        Time::try_from(UNIX_EPOCH + Duration::from_secs(now - 300)).unwrap(),
        Time::try_from(UNIX_EPOCH + Duration::from_secs(now + 86_400 * 365)).unwrap(),
    );
    let mut serial = [0_u8; 16];
    getrandom::fill(&mut serial).unwrap();
    serial[0] = (serial[0] & 0x7f) | 0x01;

    struct CaProf {
        subject: Name,
        ski: [u8; 20],
    }
    impl BuilderProfile for CaProf {
        fn get_issuer(&self, _: &Name) -> Name {
            self.subject.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _: SubjectPublicKeyInfoRef<'_>,
            _: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let exts = vec![
                BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                }
                .to_extension(tbs.subject(), &[])?,
                KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                    .to_extension(tbs.subject(), &[])?,
                SubjectKeyIdentifier(OctetString::new(self.ski.as_slice())?)
                    .to_extension(tbs.subject(), &[])?,
            ];
            Ok(exts)
        }
    }

    let cert = CertificateBuilder::new(
        CaProf {
            subject: Name::from_str("CN=Mock ACME Root CA").unwrap(),
            ski,
        },
        SerialNumber::new(&serial).unwrap(),
        validity,
        spki,
    )
    .unwrap()
    .build::<_, p256::ecdsa::DerSignature>(ca_key)
    .unwrap();
    (cert.to_pem(LineEnding::LF).unwrap(), ski)
}

fn sign_leaf(
    ca_key: &P256SigningKey,
    ca_ski: [u8; 20],
    spki: SubjectPublicKeyInfoOwned,
    dns: &str,
    include_loopback_ip: bool,
) -> String {
    let now = persica_server::composition::system_clock().as_millis() as u64 / 1_000;
    let validity = Validity::new(
        Time::try_from(UNIX_EPOCH + Duration::from_secs(now - 60)).unwrap(),
        Time::try_from(UNIX_EPOCH + Duration::from_secs(now + 86_400)).unwrap(),
    );
    let mut serial = [0_u8; 16];
    getrandom::fill(&mut serial).unwrap();
    serial[0] = (serial[0] & 0x7f) | 0x01;

    struct LeafProf {
        issuer: Name,
        subject: Name,
        ca_ski: [u8; 20],
        dns: String,
        include_ip: bool,
    }
    impl BuilderProfile for LeafProf {
        fn get_issuer(&self, _: &Name) -> Name {
            self.issuer.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _: SubjectPublicKeyInfoRef<'_>,
            _: SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let mut exts = Vec::with_capacity(5);
            exts.push(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]).to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                AuthorityKeyIdentifier {
                    key_identifier: Some(OctetString::new(self.ca_ski.as_slice())?),
                    authority_cert_issuer: None,
                    authority_cert_serial_number: None,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            let mut sans = vec![GeneralName::DnsName(Ia5String::new(&self.dns)?)];
            if self.include_ip {
                sans.push(GeneralName::from(core::net::IpAddr::V4(
                    core::net::Ipv4Addr::LOCALHOST,
                )));
            }
            exts.push(SubjectAltName(sans).to_extension(tbs.subject(), &exts)?);
            Ok(exts)
        }
    }

    let cert = CertificateBuilder::new(
        LeafProf {
            issuer: Name::from_str("CN=Mock ACME Root CA").unwrap(),
            subject: Name::from_str(&format!("CN={dns}")).unwrap(),
            ca_ski,
            dns: dns.to_owned(),
            include_ip: include_loopback_ip,
        },
        SerialNumber::new(&serial).unwrap(),
        validity,
        spki,
    )
    .unwrap()
    .build::<_, p256::ecdsa::DerSignature>(ca_key)
    .unwrap();
    cert.to_pem(LineEnding::LF).unwrap()
}

fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Shared in-memory [`AcmeStorage`] simulating PostgreSQL HA coordination
/// between Replica A (lease holder) and Replica B (receiving the CA probe).
#[derive(Default)]
struct SharedHaMemoryStorage {
    accounts: Mutex<HashMap<String, StoredAcmeAccount>>,
    certs: Mutex<HashMap<String, StoredAcmeCertificate>>,
    challenges: Mutex<HashMap<String, (StoredAcmeChallenge, i64)>>,
    leases: Mutex<HashMap<String, (String, i64)>>,
}

impl AcmeStorage for SharedHaMemoryStorage {
    fn load_account<'a>(
        &'a self,
        directory_url: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeAccount>> {
        let res = self.accounts.lock().unwrap().get(directory_url).cloned();
        Box::pin(async move { Ok(res) })
    }
    fn save_account<'a>(&'a self, account: &'a StoredAcmeAccount) -> StorageFuture<'a, ()> {
        self.accounts
            .lock()
            .unwrap()
            .insert(account.directory_url.clone(), account.clone());
        Box::pin(async { Ok(()) })
    }
    fn load_certificate<'a>(
        &'a self,
        domain: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeCertificate>> {
        let res = self.certs.lock().unwrap().get(domain).cloned();
        Box::pin(async move { Ok(res) })
    }
    fn save_certificate<'a>(
        &'a self,
        domain: &'a str,
        cert: &'a StoredAcmeCertificate,
    ) -> StorageFuture<'a, ()> {
        self.certs
            .lock()
            .unwrap()
            .insert(domain.to_owned(), cert.clone());
        Box::pin(async { Ok(()) })
    }
    fn try_acquire_lease<'a>(
        &'a self,
        domain: &'a str,
        owner: &'a str,
        now: Timestamp,
        ttl_ms: i64,
    ) -> StorageFuture<'a, bool> {
        let mut leases = self.leases.lock().unwrap();
        let acquired = match leases.get(domain) {
            Some((cur, exp)) if *exp > now.as_millis() && cur != owner => false,
            _ => {
                leases.insert(
                    domain.to_owned(),
                    (owner.to_owned(), now.as_millis() + ttl_ms),
                );
                true
            }
        };
        Box::pin(async move { Ok(acquired) })
    }
    fn release_lease<'a>(&'a self, domain: &'a str, owner: &'a str) -> StorageFuture<'a, ()> {
        let mut leases = self.leases.lock().unwrap();
        if leases.get(domain).is_some_and(|(cur, _)| cur == owner) {
            leases.remove(domain);
        }
        Box::pin(async { Ok(()) })
    }
    fn store_challenge<'a>(
        &'a self,
        domain: &'a str,
        challenge: &'a StoredAcmeChallenge,
        expires_at: Timestamp,
    ) -> StorageFuture<'a, ()> {
        self.challenges.lock().unwrap().insert(
            domain.to_owned(),
            (challenge.clone(), expires_at.as_millis()),
        );
        Box::pin(async { Ok(()) })
    }
    fn load_challenge<'a>(
        &'a self,
        domain: &'a str,
        now: Timestamp,
    ) -> StorageFuture<'a, Option<StoredAcmeChallenge>> {
        let res = self
            .challenges
            .lock()
            .unwrap()
            .get(domain)
            .and_then(|(c, exp)| (*exp > now.as_millis()).then(|| c.clone()));
        Box::pin(async move { Ok(res) })
    }
    fn clear_challenge<'a>(&'a self, domain: &'a str) -> StorageFuture<'a, ()> {
        self.challenges.lock().unwrap().remove(domain);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn acme_tls_alpn01_issues_cert_retries_bad_nonce_and_renews_via_ari() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let work = support::TempDir::new("acme-e2e");

    let mock = MockAcmeServer::start(work.path()).await;
    let acme_dir = work.path().join("acme-state");
    let cfg_doc = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://localhost:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "acme"
directory_url = "{dir_url}"
contact_email = "ops@example.test"
key_type = "p384"
ca_bundle = "{ca_bundle}"
storage_dir = "{storage_dir}"
accept_terms_of_service = true
poll_interval_seconds = 60
"#,
        dir_url = mock.directory_url,
        ca_bundle = mock.ca_cert_path.display(),
        storage_dir = acme_dir.display(),
    );
    let cfg = Config::parse(Path::new("acme.toml"), &cfg_doc).expect("valid ACME config");
    let acme_cfg = cfg.tls().as_acme().expect("acme mode").clone();

    let tls = Tls::pending().expect("pending TLS handle");
    assert!(!tls.is_ready(), "cold start must begin pending");

    let storage_dir = match acme_cfg.storage() {
        AcmeStorageConfig::LocalDir(dir) => dir,
        AcmeStorageConfig::PostgresMasterKey(_) => {
            panic!("single-node ACME test config must use LocalDir storage")
        }
    };
    let storage: Arc<dyn AcmeStorage> = Arc::new(FileAcmeStorage::open(storage_dir).unwrap());
    let metrics = Arc::new(Metrics::new());
    let manager = AcmeManager::new(
        acme_cfg,
        cfg.issuer(),
        storage,
        tls.clone(),
        Arc::clone(&metrics),
    )
    .await
    .expect("ACME manager builds");

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).unwrap());
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, persica_server::composition::system_clock).unwrap();
    let routes = Routes::new(&cfg, directory, signer, adapters)
        .await
        .unwrap();
    let server = Server::bind(&cfg, tls.clone(), routes)
        .await
        .unwrap()
        .with_acme_responder(manager.responder());
    let server_addr = server.local_addr();
    *mock.state.challenge_target_addr.lock().unwrap() = Some(server_addr);

    let (stop_tx, stop_rx) = oneshot::channel();
    let server_task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    // 1. Before issuance, normal HTTPS/2 client handshakes must fail closed.
    let pre_err = wire::send_async(
        &format!("https://localhost:{}/readyz", server_addr.port()),
        Some(&mock.ca_cert_path),
        &wire::Request::get(),
    )
    .await;
    assert!(pre_err.is_err(), "handshake must fail before cert issuance");

    // 2. Drive one ACME sync cycle (exercises badNonce retry + live TLS-ALPN-01!).
    let issued = manager.sync_once().await.expect("initial ACME issuance");
    assert!(issued);
    assert!(mock.state.alpn_probe_succeeded.load(Ordering::SeqCst));
    assert!(tls.is_ready());
    let fp_1 = tls
        .metadata()
        .expect("active cert 1")
        .fingerprint_sha256()
        .to_owned();

    // 3. Real TLS 1.3 + HTTP/2 client trusting ONLY the mock ACME Root CA succeeds!
    let ready_resp = wire::send_async(
        &format!("https://localhost:{}/readyz", server_addr.port()),
        Some(&mock.ca_cert_path),
        &wire::Request::get(),
    )
    .await
    .expect("readyz succeeds over ACME-issued cert");
    assert_eq!(ready_resp.status(), StatusCode::OK);

    // 4. Subsequent sync with future ARI window does NOT re-issue.
    assert!(!manager.sync_once().await.expect("steady-state sync"));
    assert_eq!(mock.state.issued_count.load(Ordering::SeqCst), 1);

    // 5. When CA ARI suggestedWindow moves to `now`, ACME renews automatically!
    mock.state.force_immediate_ari.store(true, Ordering::SeqCst);
    assert!(manager.sync_once().await.expect("ARI-triggered renewal"));
    assert_eq!(mock.state.issued_count.load(Ordering::SeqCst), 2);
    let fp_2 = tls
        .metadata()
        .expect("active cert 2")
        .fingerprint_sha256()
        .to_owned();
    assert_ne!(fp_1, fp_2, "ARI renewal replaced the active leaf cert");

    // 6. Cross-origin SSRF directory URL is refused fail-closed.
    mock.state
        .cross_origin_new_order
        .store(true, Ordering::SeqCst);
    let client = AcmeClient::new(&mock.directory_url, Some(&mock.ca_cert_path)).unwrap();
    let ssrf_err = client
        .fetch_directory()
        .await
        .expect_err("cross-origin newOrder refused");
    assert!(matches!(ssrf_err, AcmeError::CrossOriginUrl(_)));

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn ha_two_replica_acme_answers_probe_on_replica_b_and_syncs_both() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let work = support::TempDir::new("acme-ha");

    let mock = MockAcmeServer::start(work.path()).await;
    let cfg_doc = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://localhost:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "acme"
directory_url = "{dir_url}"
ca_bundle = "{ca_bundle}"
storage_dir = "{unused}"
accept_terms_of_service = true
"#,
        dir_url = mock.directory_url,
        ca_bundle = mock.ca_cert_path.display(),
        unused = work.path().join("unused").display(),
    );
    let cfg = Config::parse(Path::new("acme-ha.toml"), &cfg_doc).unwrap();
    let acme_cfg = cfg.tls().as_acme().unwrap().clone();

    let shared_storage: Arc<dyn AcmeStorage> = Arc::new(SharedHaMemoryStorage::default());

    // Replica A (initiates ACME order, does NOT receive the CA's TLS-ALPN-01 probe!)
    let tls_a = Tls::pending().unwrap();
    let manager_a = AcmeManager::new(
        acme_cfg.clone(),
        cfg.issuer(),
        Arc::clone(&shared_storage),
        tls_a.clone(),
        Arc::new(Metrics::new()),
    )
    .await
    .unwrap();

    // Replica B (does NOT initiate the order, DOES receive the CA's TLS-ALPN-01 probe!)
    let tls_b = Tls::pending().unwrap();
    let manager_b = AcmeManager::new(
        acme_cfg,
        cfg.issuer(),
        Arc::clone(&shared_storage),
        tls_b.clone(),
        Arc::new(Metrics::new()),
    )
    .await
    .unwrap();

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).unwrap());
    let adapters_b =
        Adapters::from_config(&cfg, persica_server::composition::system_clock).unwrap();
    let routes_b = Routes::new(
        &cfg,
        file_keys.clone() as Arc<dyn KeyDirectory>,
        file_keys as Arc<dyn Signer>,
        adapters_b,
    )
    .await
    .unwrap();
    let server_b = Server::bind(&cfg, tls_b.clone(), routes_b)
        .await
        .unwrap()
        .with_acme_responder(manager_b.responder());
    let addr_b = server_b.local_addr();
    // Point mock ACME validation probe strictly at Replica B!
    *mock.state.challenge_target_addr.lock().unwrap() = Some(addr_b);

    let (stop_tx, stop_rx) = oneshot::channel();
    let task_b = tokio::spawn(server_b.run(async move {
        let _ = stop_rx.await;
    }));

    // Replica A initiates the ACME order; Replica B answers the TLS-ALPN-01 probe
    // from shared storage!
    assert!(manager_a.sync_once().await.expect("Replica A issues cert"));
    assert!(tls_a.is_ready());
    let fp_a = tls_a
        .metadata()
        .expect("Replica A cert")
        .fingerprint_sha256()
        .to_owned();

    // Replica B syncs from shared storage and hot-installs the exact same cert
    // without triggering a second ACME order!
    assert!(!manager_b.sync_once().await.expect("Replica B syncs cert"));
    assert_eq!(mock.state.issued_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        tls_b
            .metadata()
            .expect("Replica B cert")
            .fingerprint_sha256(),
        fp_a
    );

    let resp_b = wire::send_async(
        &format!("https://localhost:{}/readyz", addr_b.port()),
        Some(&mock.ca_cert_path),
        &wire::Request::get(),
    )
    .await
    .expect("Replica B serves the HA-synced ACME cert");
    assert_eq!(resp_b.status(), StatusCode::OK);

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), task_b).await;
}

#[test]
fn acme_config_enforces_tos_key_type_and_store_cross_validation() {
    let base = r#"
[server]
listen = "127.0.0.1:443"
issuer = "https://auth.example.test"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "/var/lib/persica/keys"
active = "k1"
"#;

    // Missing accept_terms_of_service = true -> refused
    let no_tos = format!(
        "{base}\n[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\nstorage_dir = \"/tmp/a\"\n"
    );
    assert!(Config::parse(Path::new("t.toml"), &no_tos).is_err());

    // Ed25519 rejected for ACME public Web PKI
    let ed_key = format!(
        "{base}\n[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\nkey_type = \"ed25519\"\nstorage_dir = \"/tmp/a\"\naccept_terms_of_service = true\n"
    );
    assert!(Config::parse(Path::new("t.toml"), &ed_key).is_err());

    // [store] present without storage_key_file -> refused
    let pg_no_key = format!(
        "{base}\n[store]\nurl_env = \"PERSICA_DB\"\n[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\naccept_terms_of_service = true\n"
    );
    assert!(Config::parse(Path::new("t.toml"), &pg_no_key).is_err());

    // [store] present with storage_key_file -> accepted
    let pg_ok = format!(
        "{base}\n[store]\nurl_env = \"PERSICA_DB\"\n[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\nstorage_key_file = \"/etc/persica/acme.key\"\naccept_terms_of_service = true\n"
    );
    assert!(Config::parse(Path::new("t.toml"), &pg_ok).is_ok());
}
