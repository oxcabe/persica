//! The transport pair: loading, the guards, and the refusals that stop a
//! process before it binds.

mod support;

use std::path::Path;

use carozo_crypto::Es256SigningKey;
use persica_server::certificate::{CertificatePair, FIXTURE_THUMBPRINT};
use persica_server::tls::{ALPN, Tls};
use support::{TempDir, config_with_tls, fixture_certificate, fixture_key, fixture_tls_directory};

/// The committed certificate, in the form that the file holds.
const CERTIFICATE_PEM: &str = include_str!("../../../fixtures/tls/dev-certificate.pem");

/// The committed key, in the form that the file holds.
const KEY_PEM: &str = include_str!("../../../fixtures/tls/dev-key.pem");

/// A valid PKCS#8 Ed25519 private key, accepted by the loader and refused when
/// paired with a P-256 leaf certificate.
const ED25519_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJZSiG1u3S0A1ls9end+ihnupzW9PbQlA3Q7MDFnu6cI
-----END PRIVATE KEY-----
";

/// Returns a P-256 private key that is not the committed fixture.
///
/// The scalar is the one that RFC 6979 Appendix A.2.5 publishes, so the value
/// is a test vector rather than a secret.
fn other_key_pem() -> String {
    let scalar: [u8; 32] = [
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6,
        0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f,
        0x67, 0x21,
    ];
    Es256SigningKey::from_scalar(scalar)
        .expect("RFC 6979 Appendix A.2.5 supplies a valid scalar")
        .to_pkcs8_pem()
        .expect("the key encodes")
        .as_str()
        .to_owned()
}

/// Writes the committed pair into `directory` at the given modes.
fn write_pair(directory: &TempDir, key_mode: u32) -> (std::path::PathBuf, std::path::PathBuf) {
    let certificate = directory.write("dev-certificate.pem", CERTIFICATE_PEM, 0o644);
    let key = directory.write("dev-key.pem", KEY_PEM, key_mode);
    (certificate, key)
}

/// Loads a transport from a pair and the given opt-in.
fn load(certificate: &Path, key: &Path, accept_fixture_key: bool) -> Result<Tls, String> {
    let config = config_with_tls(certificate, key, accept_fixture_key);
    Tls::load(config.tls()).map_err(|error| error.to_string())
}

/// Returns the refusal of a transport that must not load.
fn refusal(certificate: &Path, key: &Path, accept_fixture_key: bool) -> String {
    load(certificate, key, accept_fixture_key).expect_err("the transport must be refused")
}

/// The committed pair loads with the opt-in, which the sample configuration
/// sets, and the listener serves one application protocol.
#[test]
fn the_committed_pair_loads_with_the_opt_in() {
    let config = config_with_tls(&fixture_certificate(), &fixture_key(), true);
    let pair = CertificatePair::load(config.tls()).expect("the committed pair loads");
    assert_eq!(pair.chain().len(), 1, "the fixture holds one certificate");
    assert_eq!(ALPN, b"h2", "the listener serves one protocol");

    let transport = Tls::load(config.tls()).expect("the engine accepts the pair");
    assert!(
        format!("{transport:?}").contains("TLS1.3"),
        "the transport reports its version"
    );
}

/// The constant that guards the fixture is the thumbprint of the committed
/// key, so replacing the file without the constant fails here.
#[test]
fn the_fixture_thumbprint_matches_the_committed_key() {
    let signing = Es256SigningKey::from_pkcs8_pem(KEY_PEM).expect("the fixture is a PKCS#8 key");
    assert_eq!(
        signing.public_key().thumbprint(),
        FIXTURE_THUMBPRINT,
        "the constant is the RFC 7638 thumbprint of fixtures/tls/dev-key.pem"
    );
    assert_ne!(
        signing.public_key().thumbprint(),
        persica_server::keys::FIXTURE_THUMBPRINT,
        "the transport fixture is not the signing fixture"
    );
}

/// A checkout stores the key at mode 0644, so the opt-in is what makes the
/// committed pair load. Without it the mode rule refuses the file.
#[test]
fn the_committed_pair_at_the_checkout_mode_is_refused_without_the_opt_in() {
    let directory = TempDir::new("tls-fixture");
    let (certificate, key) = write_pair(&directory, 0o644);

    let message = refusal(&certificate, &key, false);
    assert!(message.contains(&key.display().to_string()), "{message}");
    assert!(message.contains("0644"), "{message}");
    assert!(message.contains("group or a world permission"), "{message}");
    assert!(message.contains("chmod 600"), "{message}");
}

/// A copy of the committed pair at mode 0600 passes the mode rule and is still
/// refused by the thumbprint guard, so the opt-in covers the key and not the
/// mode alone.
#[test]
fn the_committed_pair_at_mode_0600_is_refused_by_its_thumbprint() {
    let directory = TempDir::new("tls-fixture-mode");
    let (certificate, key) = write_pair(&directory, 0o600);

    let message = refusal(&certificate, &key, false);
    assert!(message.contains(&key.display().to_string()), "{message}");
    assert!(message.contains(FIXTURE_THUMBPRINT), "{message}");
    assert!(message.contains("tls.accept_fixture_key"), "{message}");
}

/// The mode rule covers every group and world bit, so a key that a second
/// account can read is refused before the pair reaches the engine.
#[test]
fn a_key_that_grants_a_group_bit_is_refused_with_the_mode() {
    let directory = TempDir::new("tls-mode");
    let certificate = directory.write("dev-certificate.pem", CERTIFICATE_PEM, 0o644);
    let key = directory.write("dev-key.pem", &other_key_pem(), 0o640);

    let message = refusal(&certificate, &key, false);
    assert!(message.contains("0640"), "{message}");
    assert!(message.contains("group or a world permission"), "{message}");
    assert!(message.contains("chmod 600"), "{message}");
}

/// The opt-in covers the fixture key alone, so it cannot turn a deployment key
/// at a shared mode into a running listener.
#[test]
fn the_opt_in_does_not_waive_the_mode_of_another_key() {
    let directory = TempDir::new("tls-other-mode");
    let certificate = directory.write("dev-certificate.pem", CERTIFICATE_PEM, 0o644);
    let key = directory.write("dev-key.pem", &other_key_pem(), 0o644);

    let message = refusal(&certificate, &key, true);
    assert!(message.contains("0644"), "{message}");
    assert!(message.contains("group or a world permission"), "{message}");
}

/// A certificate and a key that are not a pair are refused at startup, where
/// an operator reads one line, rather than at every handshake.
#[test]
fn a_certificate_and_key_that_do_not_match_are_refused_at_startup() {
    let directory = TempDir::new("tls-mismatch");
    let certificate = directory.write("dev-certificate.pem", CERTIFICATE_PEM, 0o644);
    let key = directory.write("dev-key.pem", &other_key_pem(), 0o600);

    let message = refusal(&certificate, &key, true);
    assert!(message.contains(&key.display().to_string()), "{message}");
    assert!(
        message.contains("the certificate and the key are not a pair"),
        "{message}"
    );
    assert!(message.contains("leaf certificate"), "{message}");
}

/// A file that carries no certificate block is refused rather than treated as
/// an empty chain.
#[test]
fn a_certificate_file_that_holds_no_certificate_is_refused() {
    let directory = TempDir::new("tls-empty-chain");
    let certificate = directory.write("dev-certificate.pem", KEY_PEM, 0o644);
    let key = directory.write("dev-key.pem", KEY_PEM, 0o600);

    let message = refusal(&certificate, &key, true);
    assert!(message.contains("holds no certificate"), "{message}");
}

/// A key that is not a supported TLS leaf key (`P-256`, `P-384`, or `Ed25519`)
/// is refused before the engine sees it, and an `Ed25519` key paired with a
/// `P-256` certificate is refused as mismatched.
#[test]
fn unsupported_and_mismatched_tls_keys_are_refused() {
    let directory = TempDir::new("tls-unsupported-key");
    let certificate = directory.write("dev-certificate.pem", CERTIFICATE_PEM, 0o644);
    let mldsa_pem =
        carozo_crypto::MlDsaSigningKey::from_seed(carozo_crypto::MlDsaVariant::MlDsa65, [0x44; 32])
            .to_pkcs8_pem()
            .expect("ML-DSA PEM");
    let mldsa_key = directory.write("mldsa-key.pem", mldsa_pem.as_str(), 0o600);
    let message = refusal(&certificate, &mldsa_key, true);
    assert!(message.contains("P-384"), "{message}");

    let ed_key = directory.write("ed-key.pem", ED25519_PEM, 0o600);
    let mismatch = refusal(&certificate, &ed_key, true);
    assert!(mismatch.contains("not a pair"), "{mismatch}");
}

/// A file that cannot be opened is reported with its path, so an operator reads
/// the file that is missing rather than a transport failure.
#[test]
fn an_unreadable_pair_is_reported_with_its_path() {
    let directory = TempDir::new("tls-missing");
    let certificate = directory.path().join("absent-certificate.pem");
    let key = directory.path().join("absent-key.pem");

    let message = refusal(&certificate, &key, true);
    assert!(
        message.contains("absent-certificate.pem"),
        "the certificate is named: {message}"
    );
    assert!(message.contains("does not exist"), "{message}");

    let certificate = directory.write("dev-certificate.pem", CERTIFICATE_PEM, 0o644);
    let message = refusal(&certificate, &key, true);
    assert!(
        message.contains("absent-key.pem"),
        "the key is named: {message}"
    );
    assert!(message.contains("does not exist"), "{message}");
}

/// The transport that the sample configuration produces is the committed pair,
/// so the file that ships with the repository is the file that a checkout
/// serves.
#[test]
fn the_committed_files_are_the_pair_that_the_sample_names() {
    let directory = fixture_tls_directory();
    assert_eq!(
        fixture_certificate(),
        directory.join("dev-certificate.pem"),
        "the sample names the certificate"
    );
    assert_eq!(
        fixture_key(),
        directory.join("dev-key.pem"),
        "the sample names the key"
    );
    assert!(
        fixture_certificate().is_file(),
        "the certificate is committed"
    );
    assert!(fixture_key().is_file(), "the key is committed");
}

#[test]
fn expired_and_not_yet_valid_certificates_are_refused_fail_closed() {
    use carozo::Timestamp;
    use persica_testkit::cert::mint_p256_certificate;

    let directory = TempDir::new("tls-validity");
    let (cert_pem, key_pem) = mint_p256_certificate("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")
        .expect("fresh P-256 cert mints");
    let cert_path = directory.write("server.pem", &cert_pem, 0o644);
    let key_path = directory.write("server.key", &key_pem, 0o600);
    let cfg = config_with_tls(&cert_path, &key_path, false);

    // 2025-06-01 -> before notBefore
    let too_early = Timestamp::from_millis(1_748_736_000_000);
    let early_err = Tls::load_at(cfg.tls(), too_early)
        .expect_err("not-yet-valid cert must fail closed")
        .to_string();
    assert!(early_err.contains("not valid yet"), "{early_err}");

    // 2026-06-01 -> inside validity window
    let valid_now = Timestamp::from_millis(1_780_272_000_000);
    let loaded = Tls::load_at(cfg.tls(), valid_now).expect("valid cert loads");
    assert_eq!(loaded.metadata().expect("active cert").chain_len(), 1);
    assert_eq!(
        loaded
            .metadata()
            .expect("active cert")
            .fingerprint_sha256()
            .len(),
        64
    );

    // 2028-01-01 -> after notAfter
    let too_late = Timestamp::from_millis(1_830_297_600_000);
    let late_err = Tls::load_at(cfg.tls(), too_late)
        .expect_err("expired cert must fail closed")
        .to_string();
    assert!(late_err.contains("expired"), "{late_err}");
}

#[tokio::test]
async fn live_tls_rotation_swaps_cert_without_dropping_active_h2_connections_and_fails_closed() {
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use carozo::{AuditEventKind, AuditQuery, KeyDirectory, Signer, Timestamp};
    use http::header::{AUTHORIZATION, CONTENT_TYPE};
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use http_body_util::BodyExt as _;
    use persica_server::admin_auth;
    use persica_server::admin_service::AdminRoutes;
    use persica_server::composition::Adapters;
    use persica_server::config::Config;
    use persica_server::keys::FileKeys;
    use persica_server::server::Server;
    use persica_server::service::Routes;
    use persica_testkit::cert::mint_p256_certificate;
    use persica_testkit::wire::{self, Request};
    use rustls::pki_types::pem::PemObject as _;
    use tokio::sync::oneshot;

    // 2026-11-27T00:00:00Z
    fn clock_2026() -> Timestamp {
        Timestamp::from_millis(1_795_737_600_000)
    }

    let dir = TempDir::new("tls-live-rotation");
    let (cert_a, key_a) = mint_p256_certificate("2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z")
        .expect("cert A mints");
    let (cert_b, key_b) = mint_p256_certificate("2026-01-01T00:00:00Z", "2029-06-01T00:00:00Z")
        .expect("cert B mints");
    let (expired_cert, expired_key) =
        mint_p256_certificate("2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z")
            .expect("expired cert mints");

    let cert_path = dir.write("tls.pem", &cert_a, 0o644);
    let key_path = dir.write("tls.key", &key_a, 0o600);
    let ca_a_path = dir.write("ca-a.pem", &cert_a, 0o644);
    let ca_b_path = dir.write("ca-b.pem", &cert_b, 0o644);

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let doc = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"
max_connections = 64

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
certificate = "{cert}"
key = "{key}"
accept_fixture_key = false

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#,
        cert = cert_path.display(),
        key = key_path.display(),
    );
    let cfg = Config::parse(Path::new("tls-rot.toml"), &doc).expect("valid config");
    assert_eq!(cfg.max_connections(), 64);

    let tls = Tls::load_at(cfg.tls(), clock_2026()).expect("initial cert A loads");
    let fp_a = tls
        .metadata()
        .expect("active cert")
        .fingerprint_sha256()
        .to_owned();

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys load"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, clock_2026).expect("adapters build");
    let routes = Routes::new(&cfg, directory, signer, adapters.clone())
        .await
        .expect("routes build");
    let server = Server::bind(&cfg, tls.clone(), routes)
        .await
        .expect("server binds");
    let addr = server.local_addr();
    let public_routes = server.routes();

    let token_hash = admin_auth::load(cfg.admin().unwrap()).expect("admin token loads");
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters.clone(),
        public_routes,
        file_keys,
        tls.clone(),
        &cfg,
    );

    let (stop_tx, stop_rx) = oneshot::channel();
    let server_task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    // 1. Handshake over TLS 1.3 / h2 trusting cert A succeeds, and we keep
    //    one raw h2 connection open across the rotation.
    let health_url = format!("https://{addr}/healthz");
    let health_a = wire::send_async(&health_url, Some(&ca_a_path), &Request::get())
        .await
        .expect("client trusting cert A connects");
    assert_eq!(health_a.status(), StatusCode::OK);

    // Open a persistent HTTP/2 connection under cert A before rotating.
    let mut root_a = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(cert_a.as_bytes()) {
        root_a.add(cert.expect("cert A DER")).expect("add cert A");
    }
    let mut client_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(persica_tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(root_a)
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect");
    let tls_stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .expect("persistent TLS handshake under cert A");
    let (mut h2_send, h2_conn) = h2::client::handshake(tls_stream)
        .await
        .expect("h2 handshake");
    let h2_driver = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Send a request on the persistent h2 connection BEFORE rotation.
    let (resp_fut, _) = h2_send
        .send_request(
            http::Request::builder()
                .method(Method::GET)
                .uri(&health_url)
                .body(())
                .unwrap(),
            true,
        )
        .expect("send pre-rotation h2 request");
    assert_eq!(
        resp_fut.await.expect("pre-rotation resp").status(),
        StatusCode::OK
    );

    // Inspect GET /admin/v1/tls before rotation.
    let mut auth = HeaderMap::new();
    auth.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer iam-dev-admin-token-for-local-testing"),
    );
    auth.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let inspect_a = admin_routes
        .answer_with(Method::GET, "/admin/v1/tls", auth.clone(), Bytes::new())
        .await;
    assert_eq!(inspect_a.status(), StatusCode::OK);
    let inspect_a_json: serde_json::Value =
        serde_json::from_slice(&inspect_a.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(inspect_a_json["fingerprint_sha256"], fp_a);

    // 2. Replace on-disk files with cert B + key B and trigger live reload.
    dir.write("tls.pem", &cert_b, 0o644);
    dir.write("tls.key", &key_b, 0o600);
    let reload_resp = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/tls/reload",
            auth.clone(),
            Bytes::new(),
        )
        .await;
    assert_eq!(reload_resp.status(), StatusCode::OK);
    let reload_json: serde_json::Value =
        serde_json::from_slice(&reload_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let fp_b = reload_json["fingerprint_sha256"]
        .as_str()
        .expect("fingerprint string")
        .to_owned();
    assert_ne!(fp_a, fp_b, "fingerprint must change to rotated cert B");

    // 3. Existing HTTP/2 connection established under cert A continues serving 200 OK.
    let (resp_after_fut, _) = h2_send
        .send_request(
            http::Request::builder()
                .method(Method::GET)
                .uri(&health_url)
                .body(())
                .unwrap(),
            true,
        )
        .expect("send post-rotation h2 request on existing connection");
    assert_eq!(
        resp_after_fut.await.expect("post-rotation resp").status(),
        StatusCode::OK
    );
    drop(h2_send);
    let _ = h2_driver.await;

    // 4. New connection trusting cert B succeeds; new connection trusting only cert A fails.
    let health_b = wire::send_async(&health_url, Some(&ca_b_path), &Request::get())
        .await
        .expect("client trusting rotated cert B connects");
    assert_eq!(health_b.status(), StatusCode::OK);

    let stale_ca = wire::send_async(&health_url, Some(&ca_a_path), &Request::get()).await;
    assert!(
        stale_ca.is_err(),
        "new handshake trusting only old cert A must fail after rotation"
    );

    // 5. Attempting to reload an expired certificate fails closed and preserves cert B.
    dir.write("tls.pem", &expired_cert, 0o644);
    dir.write("tls.key", &expired_key, 0o600);
    let bad_reload = admin_routes
        .answer_with(
            Method::POST,
            "/admin/v1/tls/reload",
            auth.clone(),
            Bytes::new(),
        )
        .await;
    assert_eq!(bad_reload.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        tls.metadata().expect("active cert").fingerprint_sha256(),
        fp_b
    );
    let still_b = wire::send_async(&health_url, Some(&ca_b_path), &Request::get())
        .await
        .expect("previous valid cert B must remain active after failed reload");
    assert_eq!(still_b.status(), StatusCode::OK);

    // 5. Verify audit event and Prometheus metrics recorded the reload.
    let audit = adapters
        .audit()
        .query(AuditQuery::default())
        .await
        .expect("audit query");
    assert!(
        audit
            .records
            .iter()
            .any(|r| r.event == AuditEventKind::AdminTlsCertificateReloaded.as_str()),
        "expected admin_tls_certificate_reloaded in audit trail"
    );
    let metrics_resp = admin_routes
        .answer_with(Method::GET, "/metrics", auth, Bytes::new())
        .await;
    let metrics_body = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        metrics_body.contains("persica_tls_certificate_reloads_total 1\n"),
        "{metrics_body}"
    );
    assert!(
        metrics_body.contains("persica_tls_certificate_not_after_timestamp_seconds 1874966400\n"),
        "{metrics_body}"
    );

    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server stops cleanly")
        .expect("server task finishes");
}

#[cfg(unix)]
#[tokio::test]
async fn internal_pki_serves_h2_under_exported_ca_and_rotates_live_via_admin_api() {
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use carozo::{KeyDirectory, Signer};
    use http::{HeaderMap, HeaderValue, Method, StatusCode, header::AUTHORIZATION};
    use http_body_util::BodyExt as _;
    use persica_server::admin_auth;
    use persica_server::admin_service::AdminRoutes;
    use persica_server::composition::Adapters;
    use persica_server::config::Config;
    use persica_server::keys::FileKeys;
    use persica_server::server::Server;
    use persica_server::service::Routes;
    use persica_server::tls::Tls;
    use persica_server::tls_internal::InternalPki;
    use persica_testkit::wire::{self, Request};
    use tokio::sync::oneshot;

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let dir = TempDir::new("tls-internal-live");
    let storage_dir = dir.path().join("pki");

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
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "internal"
storage_dir = "{storage}"
leaf_lifetime_seconds = 3600
key_type = "p384"

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#,
        storage = storage_dir.display(),
    );
    let cfg = Config::parse(Path::new("internal-live.toml"), &doc).expect("valid internal config");
    let internal_cfg = cfg.tls().as_internal().expect("internal mode");
    let now = persica_server::composition::system_clock();
    let (pki, pair) = InternalPki::load_or_init(internal_cfg, cfg.issuer(), now)
        .expect("internal PKI initializes");
    let pki = Arc::new(pki);
    let tls = Tls::from_pair(&pair, pki.leaf_key_path()).expect("Tls accepts internal leaf");
    let fp_before = tls
        .metadata()
        .expect("active cert")
        .fingerprint_sha256()
        .to_owned();

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters =
        Adapters::from_config(&cfg, persica_server::composition::system_clock).expect("adapters");
    let routes = Routes::new(&cfg, directory, signer, adapters.clone())
        .await
        .expect("routes");
    let server = Server::bind(&cfg, tls.clone(), routes)
        .await
        .expect("server binds");
    let addr = server.local_addr();
    let public_routes = server.routes();

    let token_hash = admin_auth::load(cfg.admin().unwrap()).expect("admin token");
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters,
        public_routes,
        file_keys,
        tls.clone(),
        &cfg,
    )
    .with_internal_pki(Arc::clone(&pki));

    let (stop_tx, stop_rx) = oneshot::channel();
    let server_task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    // Client trusting ONLY the exported local Root CA succeeds over TLS 1.3 + h2.
    let health_url = format!("https://{addr}/healthz");
    let resp_1 = wire::send_async(&health_url, Some(pki.ca_cert_path()), &Request::get())
        .await
        .expect("handshake verified by exported local Root CA");
    assert_eq!(resp_1.status(), StatusCode::OK);

    // Rotate leaf via POST /admin/v1/tls/reload.
    let mut auth = HeaderMap::new();
    auth.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer iam-dev-admin-token-for-local-testing"),
    );
    let reload_resp = admin_routes
        .answer_with(Method::POST, "/admin/v1/tls/reload", auth, Bytes::new())
        .await;
    assert_eq!(reload_resp.status(), StatusCode::OK);
    let body = reload_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let view: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_ne!(
        view["fingerprint_sha256"].as_str(),
        Some(fp_before.as_str())
    );

    // The same exported local Root CA still verifies the rotated leaf!
    let resp_2 = wire::send_async(&health_url, Some(pki.ca_cert_path()), &Request::get())
        .await
        .expect("handshake after rotation verified by same local Root CA");
    assert_eq!(resp_2.status(), StatusCode::OK);

    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server stops")
        .expect("task joins");
}

#[cfg(unix)]
#[tokio::test]
async fn binary_init_and_serve_internal_pki_and_mtime_reload_work_end_to_end() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;
    use std::time::Duration;

    use http::StatusCode;
    use persica_testkit::cert::mint_p256_certificate;
    use persica_testkit::wire::{self, Request};
    use support::TestServer;

    let bin = env!("CARGO_BIN_EXE_persica");
    let work = TempDir::new("tls-bin-e2e");

    // Part A: `persica init` (default tls = internal) -> `persica serve`
    let deploy_dir = work.path().join("deploy");
    let init_out = Command::new(bin)
        .args([
            "init",
            "--dir",
            deploy_dir.to_str().expect("utf8"),
            "--issuer",
            "https://127.0.0.1:8080",
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("run init");
    assert!(
        init_out.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    // Use ephemeral admin port too so parallel tests never collide on 8443.
    let cfg_path = deploy_dir.join("persica.toml");
    let cfg_text = fs::read_to_string(&cfg_path)
        .expect("read persica.toml")
        .replace("127.0.0.1:8443", "127.0.0.1:0");
    fs::write(&cfg_path, cfg_text).expect("write persica.toml");

    let server = TestServer::builder().config(&cfg_path).spawn();
    let bound_addr = server.public_addr();
    let ca_cert_path = server
        .ca_certificate()
        .expect("exported ca-cert.pem path")
        .to_path_buf();
    assert!(ca_cert_path.is_file(), "exported ca-cert.pem exists");

    let ready = wire::send_async(
        &format!("https://{bound_addr}/readyz"),
        Some(&ca_cert_path),
        &Request::get(),
    )
    .await
    .expect("readyz succeeds over internal PKI TLS 1.3 + h2");
    assert_eq!(ready.status(), StatusCode::OK);
    drop(server);

    // Part B: file-mtime automatic reload without SIGHUP (`reload_interval_seconds = 1`).
    let mtime_dir = work.directory("mtime");
    let (cert_a, key_a) =
        mint_p256_certificate("2025-01-01T00:00:00Z", "2035-01-01T00:00:00Z").expect("cert A");
    let (cert_b, key_b) =
        mint_p256_certificate("2025-01-01T00:00:00Z", "2036-01-01T00:00:00Z").expect("cert B");
    let ca_a = mtime_dir.join("ca-a.pem");
    let ca_b = mtime_dir.join("ca-b.pem");
    let active_cert = mtime_dir.join("cert.pem");
    let active_key = mtime_dir.join("key.pem");
    fs::write(&ca_a, &cert_a).expect("ca a");
    fs::write(&ca_b, &cert_b).expect("ca b");
    fs::write(&active_cert, &cert_a).expect("active cert a");
    fs::write(&active_key, &key_a).expect("active key a");
    fs::set_permissions(&active_key, fs::Permissions::from_mode(0o600)).expect("chmod key a");

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let mtime_cfg = mtime_dir.join("mtime.toml");
    fs::write(
        &mtime_cfg,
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
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "files"
certificate = "{cert}"
key = "{key}"
reload_interval_seconds = 1
"#,
            cert = active_cert.display(),
            key = active_key.display(),
        ),
    )
    .expect("write mtime.toml");

    let mtime_server = TestServer::builder().config(&mtime_cfg).spawn();
    let mtime_addr = mtime_server.public_addr();

    let check_a = wire::send_async(
        &format!("https://{mtime_addr}/healthz"),
        Some(&ca_a),
        &Request::get(),
    )
    .await
    .expect("cert A initially served");
    assert_eq!(check_a.status(), StatusCode::OK);

    // Wait >1s so filesystem mtime advances strictly, then atomically replace both files.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let next_cert = mtime_dir.join("cert.pem.next");
    let next_key = mtime_dir.join("key.pem.next");
    fs::write(&next_cert, &cert_b).expect("write next cert");
    fs::write(&next_key, &key_b).expect("write next key");
    fs::set_permissions(&next_key, fs::Permissions::from_mode(0o600)).expect("chmod next key");
    fs::rename(&next_key, &active_key).expect("rename key");
    fs::rename(&next_cert, &active_cert).expect("rename cert");

    let mut rotated = false;
    for _ in 0..15 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if let Ok(resp) = wire::send_async(
            &format!("https://{mtime_addr}/healthz"),
            Some(&ca_b),
            &Request::get(),
        )
        .await
            && resp.status() == StatusCode::OK
        {
            rotated = true;
            break;
        }
    }
    drop(mtime_server);
    assert!(
        rotated,
        "mtime watcher must automatically reload replaced cert B without SIGHUP"
    );
}
