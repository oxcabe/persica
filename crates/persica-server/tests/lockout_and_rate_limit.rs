//! End-to-end tests for configurable `[lockout]` and per-peer `[rate_limit]`
//! controls.

use core::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{KeyDirectory, Signer, Timestamp};
use http::header::{CONTENT_TYPE, HeaderName, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::service::Routes;

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn config_with_controls(extra_toml: &str) -> Config {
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
    let combined = format!("{adjusted}\n{extra_toml}\n");
    Config::parse(Path::new("lockout-test.toml"), &combined).expect("valid config")
}

#[test]
fn lockout_and_rate_limit_config_validate_bounds() {
    let cfg = config_with_controls(
        r#"
[lockout]
max_attempts = 3
window_seconds = 30
lockout_seconds = 120

[rate_limit]
public_requests_per_minute = 42
admin_requests_per_minute = 15
"#,
    );
    assert_eq!(cfg.lockout().max_attempts(), 3);
    assert_eq!(cfg.lockout().window().as_secs(), 30);
    assert_eq!(cfg.lockout().lockout_duration().as_secs(), 120);
    assert_eq!(cfg.rate_limit().public_requests_per_minute(), 42);
    assert_eq!(cfg.rate_limit().admin_requests_per_minute(), 15);
}

#[tokio::test]
async fn public_rate_limiter_enforces_per_peer_cap_and_ignores_forwarded_headers() {
    let cfg = config_with_controls(
        r#"
[rate_limit]
public_requests_per_minute = 2
"#,
    );
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters");
    let routes = Routes::new(&cfg, directory, signer, adapters)
        .await
        .expect("routes");

    let peer_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let peer_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );

    // First two requests from peer A pass rate limiting (and answer 400 for empty token form).
    for attempt in 0..2 {
        let mut h = headers.clone();
        // Spoofing X-Forwarded-For must never bypass the socket IP rate limit.
        h.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_str(&format!("198.51.100.{attempt}")).expect("header"),
        );
        let resp = routes
            .answer_from(Method::POST, "/oauth2/token", h, Bytes::new(), peer_a)
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Third request from peer A hits 429 with Retry-After even with a fresh X-Forwarded-For.
    let mut spoofed = headers.clone();
    spoofed.insert(
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_static("203.0.113.99"),
    );
    let limited = routes
        .answer_from(Method::POST, "/oauth2/token", spoofed, Bytes::new(), peer_a)
        .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(RETRY_AFTER));

    // Cached health and discovery routes remain reachable from the rate-limited peer.
    for cached in [
        "/healthz",
        "/readyz",
        "/oauth2/jwks",
        "/.well-known/openid-configuration",
    ] {
        let resp = routes
            .answer_from(Method::GET, cached, HeaderMap::new(), Bytes::new(), peer_a)
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "{cached} must stay exempt");
    }

    // A separate peer IP retains its full independent quota.
    let peer_b_resp = routes
        .answer_from(Method::POST, "/oauth2/token", headers, Bytes::new(), peer_b)
        .await;
    assert_eq!(peer_b_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rate_limit_flood_coalesces_audit_writes_while_counting_every_rejection_in_metrics() {
    use carozo::{AuditEventKind, AuditQuery};

    let cfg = config_with_controls(
        r#"
[rate_limit]
public_requests_per_minute = 1
"#,
    );
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters");
    let audit = adapters.audit().clone();
    let metrics = adapters.metrics().clone();
    let routes = Routes::new(&cfg, directory, signer, adapters)
        .await
        .expect("routes");

    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );

    // First request is admitted within quota.
    let first = routes
        .answer_from(
            Method::POST,
            "/oauth2/token",
            headers.clone(),
            Bytes::new(),
            peer,
        )
        .await;
    assert_eq!(first.status(), StatusCode::BAD_REQUEST);

    // Subsequent 10 requests in the same window are all rejected with 429.
    for _ in 0..10 {
        let limited = routes
            .answer_from(
                Method::POST,
                "/oauth2/token",
                headers.clone(),
                Bytes::new(),
                peer,
            )
            .await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    // Audit sink recorded at most one rate_limited event for this peer window.
    let page = audit
        .query(AuditQuery::default())
        .await
        .expect("audit query succeeds");
    let rate_limit_events = page
        .records
        .iter()
        .filter(|r| r.event == AuditEventKind::RateLimited.as_str())
        .count();
    assert_eq!(
        rate_limit_events, 1,
        "repeated 429s in one peer window must coalesce to one audit write"
    );

    // Prometheus counter counted all 10 rejected requests.
    let rendered = metrics.render_prometheus(1);
    assert!(
        rendered.contains("persica_rate_limited_total{surface=\"public\"} 10\n"),
        "metrics must count every rejected request: {rendered}"
    );
}
