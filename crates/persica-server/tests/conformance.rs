//! The shared async conformance suite, run against every adapter that
//! `persica-server` serves.
//!
//! Each test drives one production or in-memory adapter through the exact port
//! contract in `persica_testkit::conformance` on a multi-thread Tokio runtime, so
//! every capability that the binary wires satisfies the same specification.

mod support;

use carozo::{KeyId, PublicKey, PublicKeySet};
use carozo_crypto::Ed25519SigningKey;
use persica_server::keys::FileKeys;
use support::{TempDir, config_with_keys, fixture_directory};

/// The identifier of the committed fixture key.
const FIXTURE_ID: &str = "es256-fixture";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_file_adapter_satisfies_the_key_conformance_suite() {
    let config = config_with_keys(&fixture_directory(), FIXTURE_ID, true);
    let keys = FileKeys::load(config.keys()).expect("the committed fixture loads with the opt-in");
    let active = KeyId::parse(FIXTURE_ID).expect("a valid identifier");
    let active_pub = keys.active_public_key();
    let (x, y) = active_pub.p256_coordinates().expect("P-256 fixture key");
    let expected = PublicKeySet::new(vec![
        PublicKey::es256(active.clone(), x, y).expect("fixture key coordinates are valid"),
    ])
    .expect("one key is a non-empty set");

    persica_testkit::conformance::key_directory(&keys, &expected).await;
    persica_testkit::conformance::signer(&keys, active, &keys).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_file_adapter_satisfies_the_ed25519_key_conformance_suite() {
    let active_id = "ed25519-conformance";
    let signing = Ed25519SigningKey::from_seed([0x2a_u8; 32]);
    let pem = signing.to_pkcs8_pem().expect("Ed25519 key encodes to PEM");
    let directory = TempDir::new("ed25519-conformance");
    directory.write(&format!("{active_id}.pem"), pem.as_str(), 0o600);

    let config = config_with_keys(directory.path(), active_id, false);
    let keys = FileKeys::load(config.keys()).expect("Ed25519 key loads at mode 0600");
    let active = KeyId::parse(active_id).expect("valid identifier");
    let expected = PublicKeySet::new(vec![
        PublicKey::ed25519(active.clone(), signing.public_key().as_bytes())
            .expect("Ed25519 public key is valid"),
    ])
    .expect("one key is a non-empty set");

    persica_testkit::conformance::key_directory(&keys, &expected).await;
    persica_testkit::conformance::signer(&keys, active, &keys).await;
}

/// Every capability that `persica-server` serves satisfies the shared conformance
/// suite.
mod served_capabilities {
    use std::path::PathBuf;

    use bytes::Bytes;
    use carozo::{
        Audience, CimdPolicy, CimdRejectionReason, Client, ClientId, ClientMetadataResolution,
        ClientMetadataUrl, ClientType, CredentialVerifier, ExternalAlgorithm,
        ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeyMaterial, ExternalKeySet,
        ExternalKeySource, ExternalPublicKey, ExternalReplayPolicy, KeyId, Lifetime, Principal,
        PrincipalId, PrincipalName, PublicKeyMaterial, RegisteredRedirects, Scope,
        SubjectMatchRule, Timestamp, TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec,
        parse_metadata_document,
    };
    use carozo_crypto::Ed25519SigningKey;
    use http::{Response, StatusCode};
    use http_body_util::Full;
    use hyper::server::conn::http2;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use persica_server::client_metadata::{
        CimdTrustMode, DisabledClientMetadataResolver, HttpClientMetadataResolver,
    };
    use persica_server::config::Config;
    use persica_server::credential_check::BlockingCredentialCheck;
    use persica_server::external_keys::CachedExternalKeyDirectory;
    use persica_server::memory::{
        ATTEMPT_LIMIT, ATTEMPT_LOCKOUT_DURATION, MemoryAttemptLimiter, MemoryAuditSink,
        MemoryChallengeStore, MemoryClientRegistry, MemoryGrants, MemoryParStore,
        MemoryPrincipalDirectory, MemoryQuotaLimiter, MemoryRandomSource, MemoryReplayStore,
        MemorySessions, MemoryTrustedIssuerRegistry,
    };
    use persica_server::outbound_http::OutboundHttpClient;
    use persica_server::random_source::SystemRandomSource;
    use persica_server::tls::Tls;
    use persica_testkit::conformance::{self, LazyFuturePorts};
    use tokio::net::TcpListener;

    /// The password corresponding to the committed development fixture verifier.
    const FIXTURE_PASSWORD: &str = "demo-password-for-development";

    /// The committed development PHC verifier string.
    const FIXTURE_VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";

    /// Deterministic baseline instant for conformance suites.
    const NOW: Timestamp = Timestamp::from_millis(1_700_000_000_000);

    fn client() -> Client {
        Client::new(
            ClientId::parse("sample-app").expect("a valid identifier"),
            RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/cb"])
                .expect("a loopback redirect"),
            Scope::parse("example:read").expect("a valid scope"),
            Audience::parse_single("https://api.example.test").expect("an absolute audience"),
        )
    }

    fn record() -> (Principal, CredentialVerifier) {
        let verifier =
            CredentialVerifier::parse(FIXTURE_VERIFIER).expect("the committed verifier parses");
        let principal = Principal::new(
            PrincipalId::parse("demo").expect("a valid identifier"),
            PrincipalName::parse("demo").expect("a valid name"),
        );
        (principal, verifier)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_client_ports_satisfy_the_suite() {
        let client = client();
        let registry =
            MemoryClientRegistry::new(vec![client.clone()]).expect("one distinct identifier");
        conformance::clients(&registry, &registry, &[client], NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_principal_ports_satisfy_the_suite() {
        let records = vec![record()];
        let directory =
            MemoryPrincipalDirectory::new(records.clone()).expect("one distinct identifier");
        conformance::principals(
            &directory, &directory, &directory, &directory, &directory, &records, NOW,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_blocking_credential_check_satisfies_the_suite() {
        let (_, verifier) = record();
        let checker = BlockingCredentialCheck::new();
        conformance::credential_check(&checker, verifier, FIXTURE_PASSWORD).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sessions_satisfy_the_suite() {
        let source = MemoryRandomSource::new();
        conformance::sessions(&MemorySessions::new(), &source, NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_challenge_store_satisfies_the_suite() {
        conformance::challenge_store(&MemoryChallengeStore::new(), NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_par_store_satisfies_the_suite() {
        conformance::par_store(&MemoryParStore::new(), NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_attempt_limiter_satisfies_the_suite() {
        let limiter = MemoryAttemptLimiter::new();
        conformance::attempt_limiter(
            &limiter,
            PrincipalName::parse("demo").expect("a valid name"),
            ATTEMPT_LIMIT,
            ATTEMPT_LOCKOUT_DURATION,
            NOW,
        )
        .await;

        let custom = carozo::LockoutPolicy::new(
            3,
            carozo::Lifetime::from_millis(10_000),
            carozo::Lifetime::from_millis(45_000),
        )
        .expect("valid custom lockout policy");
        let custom_limiter = MemoryAttemptLimiter::with_policy(custom);
        conformance::attempt_limiter_with_policy(
            &custom_limiter,
            PrincipalName::parse("custom-demo").expect("a valid name"),
            custom,
            NOW,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_grants_satisfy_the_suite() {
        conformance::grants(&MemoryGrants::new(), &MemoryRandomSource::new()).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_replay_store_satisfies_the_suite() {
        conformance::replay_store(&MemoryReplayStore::new(), NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_audit_sink_satisfies_the_suite() {
        conformance::audit_sink(&MemoryAuditSink::new(), NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_trusted_issuers_ports_satisfy_the_suite() {
        let registry =
            MemoryTrustedIssuerRegistry::new(std::iter::empty()).expect("empty issuer registry");
        conformance::trusted_issuers(&registry, &registry, NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_quota_limiter_satisfies_the_suite() {
        conformance::quota_limiter(&MemoryQuotaLimiter::new(), NOW).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_cached_external_key_directory_satisfies_the_suite() {
        let http = OutboundHttpClient::new(None, false).expect("outbound HTTP client builds");
        let directory = CachedExternalKeyDirectory::new(http, core::time::Duration::from_secs(30));
        let signing = Ed25519SigningKey::from_seed([0x5a_u8; 32]);
        let key = ExternalPublicKey::new(
            Some(KeyId::parse("ext-conformance-1").expect("valid kid")),
            Some(ExternalAlgorithm::Ed25519),
            ExternalKeyMaterial::Native(
                PublicKeyMaterial::ed25519(signing.public_key().as_bytes())
                    .expect("valid ed25519 public key"),
            ),
            None,
            None,
        )
        .expect("valid external key");
        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("static-conformance").expect("valid issuer id"),
            issuer_url: ExternalIssuerUrl::parse("https://static.conformance.example")
                .expect("valid issuer url"),
            key_source: ExternalKeySource::StaticKeys(
                ExternalKeySet::new(vec![key]).expect("non-empty key set"),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
            accepted_audiences: vec!["https://iam.example".to_owned()],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("api:read").expect("valid scope"),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .expect("valid trusted issuer");
        conformance::external_key_directory(&directory, &issuer).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_client_metadata_resolvers_satisfy_the_suite() {
        let disabled = DisabledClientMetadataResolver::new();
        let sample_url =
            ClientMetadataUrl::parse("https://agent.example.test/client.json").expect("valid URL");
        conformance::client_metadata_lazy_future(
            &disabled,
            &sample_url,
            &ClientMetadataResolution::Rejected(CimdRejectionReason::Disabled),
            NOW,
        )
        .await;

        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tls");
        let cert_path = base.join("dev-certificate.pem");
        let key_path = base.join("dev-key.pem");
        let cfg_text = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{keys}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = true
"#,
            keys = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/keys")
                .display(),
            cert = cert_path.display(),
            key = key_path.display(),
        );
        let cfg = Config::parse(std::path::Path::new("cimd-conformance.toml"), &cfg_text)
            .expect("valid config");
        let tls = Tls::load(cfg.tls()).expect("TLS builds");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let resolved_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/agent.json"))
                .expect("valid resolved URL");
        let not_found_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/missing.json"))
                .expect("valid missing URL");
        let rejected_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/secret.json"))
                .expect("valid rejected URL");

        let valid_doc = serde_json::json!({
            "client_id": resolved_url.as_str(),
            "redirect_uris": ["http://127.0.0.1:42100/cb"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "scope": "mcp:read"
        })
        .to_string();
        let secret_doc = serde_json::json!({
            "client_id": rejected_url.as_str(),
            "redirect_uris": ["http://127.0.0.1:42100/cb"],
            "client_secret": "forbidden"
        })
        .to_string();

        let valid_doc_srv = valid_doc.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = tls.acceptor();
                let valid_doc = valid_doc_srv.clone();
                let secret_doc = secret_doc.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let valid_doc = valid_doc.clone();
                        let secret_doc = secret_doc.clone();
                        async move {
                            let resp = match req.uri().path() {
                                "/agent.json" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("cache-control", "max-age=300")
                                    .body(Full::new(Bytes::from(valid_doc)))
                                    .unwrap(),
                                "/secret.json" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(secret_doc)))
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, core::convert::Infallible>(resp)
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        let policy = CimdPolicy::new(
            Audience::parse_single("https://mcp.example.test").expect("valid audience"),
            Scope::parse("mcp:read").expect("valid scope"),
        );
        let expected_client =
            parse_metadata_document(&resolved_url, valid_doc.as_bytes(), &policy, NOW)
                .expect("expected metadata client parses");
        let http = OutboundHttpClient::new(Some(&cert_path), true).expect("outbound HTTP builds");
        let resolver = HttpClientMetadataResolver::new(
            http,
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            policy,
        );

        conformance::client_metadata_resolver(
            &resolver,
            &resolved_url,
            &expected_client,
            &not_found_url,
            &rejected_url,
            CimdRejectionReason::ForbiddenSecret,
            NOW,
        )
        .await;

        server_task.abort();
    }

    #[test]
    fn the_memory_random_source_satisfies_the_suite() {
        conformance::random_source(&MemoryRandomSource::new());
    }

    #[test]
    fn the_system_random_source_satisfies_the_suite() {
        conformance::random_source(&SystemRandomSource::new());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_memory_adapters_defer_mutations_until_polled() {
        let clients = MemoryClientRegistry::new(std::iter::empty()).expect("empty client registry");
        let principals =
            MemoryPrincipalDirectory::new(std::iter::empty()).expect("empty principal directory");
        let sessions = MemorySessions::new();
        let challenges = MemoryChallengeStore::new();
        let par = MemoryParStore::new();
        let grants = MemoryGrants::new();
        let replay = MemoryReplayStore::new();
        let limiter = MemoryAttemptLimiter::new();
        let trusted_issuers =
            MemoryTrustedIssuerRegistry::new(std::iter::empty()).expect("empty issuer registry");
        let quota = MemoryQuotaLimiter::new();

        conformance::assert_lazy_future_conformance(
            LazyFuturePorts {
                client_lookup: &clients,
                client_admin: &clients,
                principal_lookup: &principals,
                principal_admin: &principals,
                totp: &principals,
                passkeys: &principals,
                sessions: &sessions,
                challenges: &challenges,
                par: &par,
                grants: &grants,
                replay: &replay,
                limiter: &limiter,
                trusted_issuer_lookup: &trusted_issuers,
                trusted_issuer_admin: &trusted_issuers,
                quota: &quota,
            },
            ATTEMPT_LIMIT,
            NOW,
        )
        .await;
    }
}
