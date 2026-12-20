//! Integration tests for Prometheus `0.0.4` `/metrics` exposition, Bearer
//! authentication, public surface isolation, and live counter/histogram/gauge
//! increments.

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{
    AuditPage, AuditQuery, AuditSink, AuditTrail, KeyDirectory, PortFuture, Signer, Timestamp,
    Unavailable,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE, ORIGIN};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::admin_auth;
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::metrics::PROMETHEUS_CONTENT_TYPE;
use persica_server::service::Routes;
use persica_server::tls::Tls;

const DEV_ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn load_config() -> Config {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml is readable");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let adjusted = base
        .replace(
            "directory = \"fixtures/keys\"",
            &format!("directory = \"{root}/fixtures/keys\""),
        )
        .replace(
            "certificate = \"fixtures/tls/dev-certificate.pem\"",
            &format!("certificate = \"{root}/fixtures/tls/dev-certificate.pem\""),
        )
        .replace(
            "key = \"fixtures/tls/dev-key.pem\"",
            &format!("key = \"{root}/fixtures/tls/dev-key.pem\""),
        )
        .replace(
            "verifier = \"fixtures/credentials/demo.phc\"",
            &format!("verifier = \"{root}/fixtures/credentials/demo.phc\""),
        )
        .replace(
            "secret_verifier = \"fixtures/credentials/sample-confidential.sha256\"",
            &format!(
                "secret_verifier = \"{root}/fixtures/credentials/sample-confidential.sha256\""
            ),
        )
        .replace(
            "token_verifier = \"fixtures/credentials/admin-token.sha256\"",
            &format!("token_verifier = \"{root}/fixtures/credentials/admin-token.sha256\""),
        );
    Config::parse(Path::new("metrics-test.toml"), &adjusted).expect("valid config")
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

struct AlwaysFailingAuditSink;

impl AuditSink for AlwaysFailingAuditSink {
    fn record(&self, _recorded_at: Timestamp, _trail: AuditTrail) -> PortFuture<'_, ()> {
        Box::pin(async { Err(Unavailable::new("audit_sink")) })
    }

    fn query(&self, _query: AuditQuery) -> PortFuture<'_, AuditPage> {
        Box::pin(async { Err(Unavailable::new("audit_sink")) })
    }
}

#[tokio::test]
async fn metrics_requires_admin_auth_is_isolated_from_public_and_tracks_live_traffic() {
    let cfg = load_config();
    let token_hash = admin_auth::load(cfg.admin().unwrap()).unwrap();
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).unwrap());
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).unwrap();
    let public_routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .unwrap(),
    );
    let tls = Tls::load(cfg.tls()).unwrap();
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters,
        Arc::clone(&public_routes),
        file_keys,
        tls,
        &cfg,
    );

    // 1. Public listener never exposes /metrics.
    let public_metrics = public_routes.answer(Method::GET, "/metrics").await;
    assert_eq!(public_metrics.status(), StatusCode::NOT_FOUND);

    // 2. Admin /metrics requires Bearer auth and emits zero CORS headers.
    let mut unauth_headers = HeaderMap::new();
    unauth_headers.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let unauth = admin_routes
        .answer_with(Method::GET, "/metrics", unauth_headers, Bytes::new())
        .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(!unauth.headers().contains_key("access-control-allow-origin"));

    // 3. Drive real public requests (/healthz, /readyz, /oauth2/jwks).
    assert_eq!(
        public_routes.answer(Method::GET, "/healthz").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        public_routes.answer(Method::GET, "/readyz").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        public_routes
            .answer(Method::GET, "/oauth2/jwks")
            .await
            .status(),
        StatusCode::OK
    );

    // 4. Scrape /metrics with valid Bearer token.
    let resp = admin_routes
        .answer_with(
            Method::GET,
            "/metrics",
            bearer_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    assert!(!resp.headers().contains_key("access-control-allow-origin"));

    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();

    for expected in [
        "# TYPE persica_http_requests_total counter",
        "persica_http_requests_total{surface=\"public\",route=\"healthz\",status_class=\"2xx\"} 1",
        "persica_http_requests_total{surface=\"public\",route=\"readyz\",status_class=\"2xx\"} 1",
        "persica_http_requests_total{surface=\"public\",route=\"jwks\",status_class=\"2xx\"} 1",
        "persica_http_requests_total{surface=\"public\",route=\"unknown\",status_class=\"4xx\"} 1",
        "persica_http_requests_total{surface=\"admin\",route=\"admin_metrics\",status_class=\"4xx\"} 1",
        "# TYPE persica_http_request_duration_seconds histogram",
        "persica_http_request_duration_seconds_count{surface=\"public\"} 4",
        "# TYPE persica_auth_attempts_total counter",
        "# TYPE persica_tokens_issued_total counter",
        "# TYPE persica_rate_limited_total counter",
        "# TYPE persica_audit_events_total counter",
        "persica_audit_events_total{event=\"admin_auth_failed\"} 1",
        "# TYPE persica_audit_sink_errors_total counter",
        "persica_audit_sink_errors_total 0",
        "# TYPE persica_active_connections gauge",
        "# TYPE persica_signing_keys_published gauge",
        "persica_signing_keys_published 1",
        "# TYPE persica_ready gauge",
        "persica_ready 1",
        "# TYPE persica_tls_certificate_not_after_timestamp_seconds gauge",
        "persica_tls_certificate_not_after_timestamp_seconds 2109110400",
        "# TYPE persica_tls_certificate_reloads_total counter",
        "persica_tls_certificate_reloads_total 0",
    ] {
        assert!(body.contains(expected), "missing `{expected}` in:\n{body}");
    }

    // Verify zero unbounded label names appear anywhere in the exposition.
    for forbidden in ["client_id=", "principal=", "ip=", "kid=", "path="] {
        assert!(
            !body.contains(forbidden),
            "unbounded label `{forbidden}` must not appear in metrics"
        );
    }
}

#[tokio::test]
async fn metrics_counts_audit_sink_write_errors() {
    let cfg = load_config();
    let token_hash = admin_auth::load(cfg.admin().unwrap()).unwrap();
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).unwrap());
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock)
        .unwrap()
        .with_audit_sink(Arc::new(AlwaysFailingAuditSink));
    let public_routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .unwrap(),
    );
    let tls = Tls::load(cfg.tls()).unwrap();
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters,
        Arc::clone(&public_routes),
        file_keys,
        tls,
        &cfg,
    );

    // Trigger an admin_auth_failed audit write against the failing sink.
    let unauth = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/clients",
            HeaderMap::new(),
            Bytes::new(),
        )
        .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let resp = admin_routes
        .answer_with(
            Method::GET,
            "/metrics",
            bearer_headers(DEV_ADMIN_TOKEN),
            Bytes::new(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body.contains("persica_audit_sink_errors_total 1\n"),
        "expected audit sink error counter to increment:\n{body}"
    );
}
