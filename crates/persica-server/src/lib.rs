//! Storage, HTTP decoding and encoding, routing, administrative API,
//! configuration, and the binary. This crate owns every adapter.
//!
//! # Purity invariant
//!
//! The impurity of the system is confined here. An adapter that reaches a
//! runtime, a socket, a file, or a database lives in this crate and nowhere
//! else. A core crate cannot depend on this one, so the dependency graph fixes
//! the direction of every side effect.
//!
//! # Module Layout
//!
//! | Module | Contents |
//! | --- | --- |
//! | `accounts` | `AccountError`, `load`, `read_verifier`, the verifier file loader |
//! | `acme` | `AcmeChallengeResponder`, `AcmeCryptoBox`, `AcmeError`, `AcmeManager`, `AcmeStorage`, `FileAcmeStorage`, `PostgresAcmeStorage`, built-in pure-Rust RFC 8555 ACME with `TLS-ALPN-01` and ARI |
//! | `admin_auth` | `AdminAuthError`, `FIXTURE_ADMIN_TOKEN_VERIFIER`, `load`, the admin Bearer token verifier loader |
//! | `admin_control` | `AdminControl`, `AdminError`, `AdminTokenReloadError`, `AdminTokenRing`, `ClientDraft`, `Page`, `PrincipalDraft`, `PrincipalPutDraft`, the transport-neutral administrative control plane |
//! | `admin_grpc` | `GRPC_CONTENT_TYPE_PROTO`, `GrpcCode`, `GrpcMethod`, `MAX_GRPC_TIMEOUT`, `decode_unary_frame`, `encode_unary_frame`, `parse_grpc_timeout`, `percent_encode_grpc_message`, the unary administrative gRPC adapter |
//! | `admin_router` | `AdminRoute`, `AdminResolution`, `resolve`, the isolated administrative route table |
//! | `admin_service` | `AdminRoutes`, `ResponseBody`, the isolated administrative HTTP adapter |
//! | `authorize` | `AUTHORIZE_CONSENT_PATH`, `AUTHORIZE_PATH`, `AuthorizationAnswer`, `RedirectValues`, `RefusalRedirect`, `authorization_location`, `location`, `refusal_response`, `serve_consent_page`, `serve_request`, `serve_submission`, the authorization endpoint |
//! | `certificate` | `CertificatePair`, `CertificateError`, the certificate and key loader |
//! | `cli` | `Invocation`, `CliError`, the `--config`, `--help`, and `--version` surface |
//! | `client_metadata` | `CimdTrustMode`, `DisabledClientMetadataResolver`, `HttpClientMetadataResolver`, SSRF-hardened Client ID Metadata Document resolver and cache |
//! | `clients` | `ClientSecretLoadError`, `FIXTURE_CLIENT_SECRET_VERIFIER`, `load`, `read_secret_verifier`, the confidential client secret verifier loader |
//! | `composition` | `Adapters`, `Clock`, `CompositionError`, `system_clock`, the composition root |
//! | `config` | `AccountConfig`, `ClientSecretConfig`, `Config`, `EndpointConfig`, `KeysConfig`, `PrincipalsConfig`, `StoreConfig`, `StoreUrlSource`, `TlsConfig`, `ConfigError`, the loader for the TOML file |
//! | `cors` | `CorsConfig`, `Origin`, `OriginError`, `VARY_VALUE`, `answer`, the cross-origin answer |
//! | `cookie` | `CORRELATOR_COOKIE`, `SESSION_COOKIE`, `correlator_cookie`, `session_cookie`, `value`, the two cookies |
//! | `credential_check` | `BlockingCredentialCheck`, `MAX_CONCURRENT_VERIFICATIONS`, `VERIFICATION_PERMIT_TIMEOUT`, `VERIFICATION_RETRY_AFTER`, the bounded credential check |
//! | `diagnostics` | `init`, `persist_audit`, `persist_decision`, `record_audit`, `record_decision`, the JSON subscriber and audit trail emitter |
//! | `discovery` | `DiscoveryBody`, `PublishError`, `publish`, the discovery document |
//! | `dpop` | `DPOP_HEADER`, `DPOP_NONCE_HEADER`, `DpopNonceKeyLoadError`, `FIXTURE_DPOP_NONCE_KEY`, `load_or_generate_nonce_key`, `read_nonce_key`, DPoP HTTP helpers and nonce secret loader |
//! | `external_keys` | `CachedExternalKeyDirectory`, `DEFAULT_REFRESH_COOLDOWN`, `MAX_CACHED_ISSUERS`, `MAX_JWKS_CACHE_TTL`, `MIN_JWKS_CACHE_TTL`, bounded singleflight external JWKS cache with refresh cooldown |
//! | `file_mode` | `PrivateFile`, `ReadError`, `ModeRefusal`, the mode rule and shared loader for secret files |
//! | `introspect` | `INTROSPECT_PATH`, `serve`, the token introspection endpoint |
//! | `keys` | `FIXTURE_THUMBPRINT`, `FileKeys`, `KeySetBody`, `KeyError`, the key file adapter |
//! | `logout` | `END_SESSION_PATH`, `serve_get`, `serve_post`, the RP-initiated logout endpoint |
//! | `memory` | `MAX_GRANTS`, `MemoryAttemptLimiter`, `MemoryAuditSink`, `MemoryClientRegistry`, `MemoryGrants`, `MemoryPrincipalDirectory`, `MemoryQuotaLimiter`, `MemoryRandomSource`, `MemorySessions`, `MemoryTrustedIssuerRegistry`, `RegistrationError`, the in-memory capability implementations |
//! | `metrics` | `Metrics`, `MetricRoute`, `MetricSurface`, `PROMETHEUS_CONTENT_TYPE`, zero-dependency Prometheus `0.0.4` metrics registry |
//! | `mtls` | `MAX_CA_BUNDLE_BYTES`, `MtlsClientCertVerifier`, `MtlsConfigError`, `MtlsTrust`, `MtlsTrustSpec`, `MtlsTrustSummary`, `StagedMtlsReload`, `extract_presented_client_cert`, pure X.509 SAN extractor, RFC 8705 TLS 1.3 client certificate verifier, and live trust-bundle manager |
//! | `outbound_http` | `MAX_CONCURRENT_OUTBOUND_REQUESTS`, `MAX_OUTBOUND_BODY_BYTES`, `OUTBOUND_REQUEST_TIMEOUT`, `OutboundHttpClient`, `OutboundHttpError`, `OutboundJsonResponse`, `OutboundProtocolPolicy`, `is_globally_routable_ip`, SSRF-hardened DNS-pinning TLS 1.3 outbound client (`h2` default with opt-in HTTP/1.1 fallback) |
//! | `pages` | `BrandingAssets`, `BrandingLoadError`, `Page`, `CACHE_CONTROL`, `CONTENT_SECURITY_POLICY`, `NOSNIFF`, `OVERRIDE_CSS_PATH`, `PERSICA_CSS_PATH`, `REFERRER_POLICY`, `WEBAUTHN_CONTENT_SECURITY_POLICY`, `WEBAUTHN_JS_PATH`, `response`, the compiled HTML documents and static browser assets |
//! | `par` | `PAR_PATH`, `CACHE_CONTROL`, `PRAGMA`, `serve`, the pushed authorization request endpoint |
//! | `postgres` | `MigrationReport`, `PRUNE_INTERVAL`, `PostgresStore`, `PruneReport`, `READINESS_PING_TIMEOUT`, `StoreError`, `migrator`, the PostgreSQL store adapter and migration runner |
//! | `proto_wire` | `MAX_PROTO_BYTES`, `MAX_PROTO_DEPTH`, `MAX_PROTO_FIELDS`, `MAX_REPEATED_ITEMS`, `ProtoError`, `ProtoReader`, `ProtoWriter`, `WireType`, `expect_wire_type`, bounded linear Proto3 wire codec |
//! | `provisioning` | `HashPasswordOptions`, `InitOptions`, `InitStoreMode`, `InitTlsMode`, `KeyAlgorithm`, `KeygenKind`, `KeygenOptions`, `ProvisionError`, `run_hash_password`, `run_init`, `run_keygen`, offline local artifact and secret generators |
//! | `random_source` | `SystemRandomSource`, the source that draws from the operating system |
//! | `rate_limit` | `RateLimitConfig`, `RateLimiter`, `RateLimitVerdict`, bounded per-peer HTTP rate limiting |
//! | `reconcile` | `ReconcileError`, `ReconcileOptions`, `ReconcileSummary`, `run`, `validate_admin_url`, declarative client-only `/admin/v1/*` reconciler |
//! | `revoke` | `REVOKE_PATH`, `serve`, the token revocation endpoint |
//! | `router` | `Route`, `Resolution`, `resolve`, the fixed route table |
//! | `secret_file` | `SecretFileError`, `ensure_parent_dir`, `ensure_private_dir`, `write_public_file_atomic`, `write_public_file_exclusive`, `write_secret_file_atomic`, `write_secret_file_exclusive`, atomic mode-restricted filesystem writers |
//! | `server` | `Server`, `TrackedTasks`, the listening socket, the accept loop, and graceful shutdown |
//! | `service` | `Routes`, `handle`, `answer`, `collect_body`, the request to response adapter |
//! | `telemetry` | `OtlpEndpoint`, `SpanAttributes`, `SpanContext`, `SpanRecord`, `TelemetryError`, `TelemetryExporter`, `TelemetryHandle`, `TraceParent`, `encode_export_trace_request`, `parse_traceparent`, zero-dependency bounded OTLP trace export |
//! | `token` | `TOKEN_PATH`, `CACHE_CONTROL`, `PRAGMA`, `serve`, the token endpoint |
//! | `totp` | `TOTP_ENROLL_PATH`, `TOTP_ENROLL_BEGIN_PATH`, `TOTP_ENROLL_CONFIRM_PATH`, `serve_enroll_page`, `serve_enroll_begin`, `serve_enroll_confirm`, the RFC 6238 TOTP enrollment endpoints |
//! | `tls` | `Tls`, `TlsError`, the TLS 1.3 engine and the `h2` application protocol |
//! | `tls_internal` | `InternalPki`, `InternalTlsError`, `IssuerHost`, embedded pure-Rust local Root CA and short-lived leaf manager |
//! | `userinfo` | `USERINFO_PATH`, `serve`, the OpenID Connect UserInfo endpoint |
//! | `webauthn` | `WEBAUTHN_AUTH_PATH`, `WEBAUTHN_AUTH_OPTIONS_PATH`, `WEBAUTHN_AUTH_FINISH_PATH`, `WEBAUTHN_ENROLL_PATH`, `WEBAUTHN_ENROLL_OPTIONS_PATH`, `WEBAUTHN_ENROLL_FINISH_PATH`, the WebAuthn resident passkey ceremony endpoints |
//!
//! # Worked Example
//!
//! The slice below reads a configuration document, loads the certificate and
//! the key that it names, loads the signing key that it names, and resolves the
//! liveness route without a socket.
//!
//! ```
//! use std::path::Path;
//!
//! use persica_server::certificate::CertificatePair;
//! use persica_server::config::Config;
//! use persica_server::keys::FileKeys;
//! use persica_server::router::{Resolution, Route, resolve};
//!
//! let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/keys");
//! let transport = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/tls");
//! let document = format!(
//!     r#"
//! [server]
//! listen = "127.0.0.1:0"
//! issuer = "https://127.0.0.1:8080"
//!
//! [policy]
//! access_token_lifetime_seconds = 300
//! refresh_token_lifetime_seconds = 86400
//! authorization_code_lifetime_seconds = 60
//! id_token_lifetime_seconds = 300
//!
//! [keys]
//! directory = "{directory}"
//! active = "es256-fixture"
//! accept_fixture_key = true
//!
//! [tls]
//! certificate = "{transport}/dev-certificate.pem"
//! key = "{transport}/dev-key.pem"
//! accept_fixture_key = true
//! "#
//! );
//! let config = Config::parse(Path::new("example.toml"), &document).expect("a valid document");
//! assert!(config.listen().ip().is_loopback());
//! assert_eq!(config.policy().access_token_lifetime().as_secs(), 300);
//! assert_eq!(config.keys().active().as_str(), "es256-fixture");
//! assert_eq!(
//!     config.tls().as_files().map(|files| files.accept_fixture_key()),
//!     Some(true)
//! );
//!
//! let keys = FileKeys::load(config.keys()).expect("the committed fixture loads with the opt-in");
//! assert!(keys.jwks().bytes().starts_with(b"{\"keys\":["));
//!
//! let pair = CertificatePair::load(config.tls())
//!     .expect("the committed pair loads with the opt-in");
//! assert_eq!(pair.chain().len(), 1, "the fixture holds one certificate");
//!
//! assert_eq!(resolve(&http::Method::GET, "/healthz"), Resolution::Found(Route::Healthz));
//! assert_eq!(resolve(&http::Method::GET, "/oauth2/jwks"), Resolution::Found(Route::Jwks));
//! assert_eq!(
//!     resolve(&http::Method::GET, "/.well-known/oauth-authorization-server"),
//!     Resolution::Found(Route::Discovery),
//! );
//! assert_eq!(
//!     resolve(&http::Method::POST, "/oauth2/token"),
//!     Resolution::Found(Route::Token),
//! );
//! assert_eq!(resolve(&http::Method::GET, "/nope"), Resolution::NotFound);
//! ```

pub mod accounts;
pub mod acme;
pub mod admin_auth;
pub mod admin_control;
pub mod admin_grpc;
pub mod admin_router;
pub mod admin_service;
pub mod authorize;
pub mod certificate;
pub mod cli;
pub mod client_metadata;
pub mod clients;
pub mod composition;
pub mod config;
pub mod cookie;
pub mod cors;
pub mod credential_check;
pub mod diagnostics;
pub mod discovery;
pub mod dpop;
pub(crate) mod draft_validation;
pub mod external_keys;
pub mod file_mode;
pub(crate) mod http2_transport;
pub(crate) mod http_util;
pub mod introspect;
pub mod keys;
pub mod logout;
pub mod memory;
pub mod metrics;
pub mod mtls;
pub mod outbound_http;
pub mod pages;
pub mod par;
pub mod postgres;
pub mod proto_wire;
pub mod provisioning;
pub mod random_source;
pub mod rate_limit;
pub mod reconcile;
pub mod revoke;
pub mod router;
pub mod secret_file;
pub mod server;
pub mod service;
pub(crate) mod singleflight;
pub mod telemetry;
pub mod tls;
pub mod tls_internal;
pub mod token;
pub mod totp;
pub mod userinfo;
pub mod webauthn;
