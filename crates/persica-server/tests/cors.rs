//! The cross-origin answer on the three routes that a browser page reads.

mod support;

use std::sync::Arc;

use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN, VARY};
use http::{Method, StatusCode};
use persica_server::authorize::AUTHORIZE_PATH;
use persica_server::cors::VARY_VALUE;
use persica_server::service::Routes;
use persica_server::token::TOKEN_PATH;
use support::{
    Answer, DEMO_PASSWORD, SAMPLE_ORIGIN, StubKeys, StubSigner, TempDir, ask_with,
    authorization_query, build, config_with_origins, epoch, headers,
};

/// The paths that answer a cross-origin read.
const READABLE: &[&str] = &[
    TOKEN_PATH,
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/oauth2/jwks",
];

/// Returns a surface that registers the sample client, the fixture principal,
/// and the origin that the caller names.
fn sample(directory: &TempDir, origins: &[&str]) -> Routes {
    let verifier = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), support::DEMO_SALT)
        .expect("the fixture verifier mints");
    let path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let signer = Arc::new(StubSigner::working());
    build(
        &config_with_origins(&path, true, origins),
        StubKeys::available(),
        &signer,
        epoch,
    )
}

/// Requests one path with one origin header.
async fn request(routes: &Routes, path: &str, origin: Option<&str>) -> Answer {
    let method = if path == TOKEN_PATH {
        Method::POST
    } else {
        Method::GET
    };
    let pairs: &[(&str, &str)] = match origin {
        Some(origin) => &[(ORIGIN.as_str(), origin)],
        None => &[],
    };
    ask_with(routes, method, path, headers(pairs), &[]).await
}

#[tokio::test]
async fn a_registered_origin_reads_every_readable_path() {
    let routes = sample(&TempDir::new("cors-registered"), &[SAMPLE_ORIGIN]);
    for path in READABLE {
        let answer = request(&routes, path, Some(SAMPLE_ORIGIN)).await;
        assert_ne!(
            answer.status,
            StatusCode::NOT_FOUND,
            "the path is served: {path}"
        );
        assert_eq!(
            answer
                .headers
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap_or_else(|| panic!("{path} answers the registered origin"))
                .to_str()
                .expect("a visible origin"),
            SAMPLE_ORIGIN,
            "{path}"
        );
        assert_eq!(
            answer
                .headers
                .get(VARY)
                .unwrap_or_else(|| panic!("{path} states its vary header"))
                .to_str()
                .expect("a visible value"),
            VARY_VALUE,
            "{path}"
        );
        assert!(
            answer
                .headers
                .get(http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none(),
            "{path} admits no browser credential"
        );
    }
}

#[tokio::test]
async fn an_unregistered_origin_reads_no_cross_origin_answer() {
    let routes = sample(&TempDir::new("cors-unregistered"), &[SAMPLE_ORIGIN]);
    for path in READABLE {
        for origin in [
            SAMPLE_ORIGIN.replace("127.0.0.1", "localhost"),
            "https://evil.example".to_owned(),
        ] {
            let answer = request(&routes, path, Some(&origin)).await;
            assert!(
                answer.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
                "{path} answers {origin}"
            );
            assert_eq!(
                answer
                    .headers
                    .get(VARY)
                    .unwrap_or_else(|| panic!("{path} states its vary header"))
                    .to_str()
                    .expect("a visible value"),
                VARY_VALUE,
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn an_absent_origin_reads_the_answer_without_a_cross_origin_grant() {
    let routes = sample(&TempDir::new("cors-absent"), &[SAMPLE_ORIGIN]);
    for path in READABLE {
        let answer = request(&routes, path, None).await;
        assert!(
            answer.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "{path} grants nothing without a request origin"
        );
        assert_eq!(
            answer
                .headers
                .get(VARY)
                .expect("a vary header")
                .to_str()
                .expect("a visible value"),
            VARY_VALUE,
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_document_without_the_cors_table_answers_no_origin() {
    let routes = sample(&TempDir::new("cors-absent-table"), &[]);
    let answer = request(
        &routes,
        "/.well-known/oauth-authorization-server",
        Some(SAMPLE_ORIGIN),
    )
    .await;
    assert!(answer.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    assert_eq!(
        answer
            .headers
            .get(VARY)
            .expect("a vary header")
            .to_str()
            .expect("a visible value"),
        VARY_VALUE
    );
}

#[tokio::test]
async fn a_registered_origin_reads_a_token_denial() {
    let routes = sample(&TempDir::new("cors-token-denial"), &[SAMPLE_ORIGIN]);
    let answer = request(&routes, TOKEN_PATH, Some(SAMPLE_ORIGIN)).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        answer
            .headers
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .expect("the denial is readable")
            .to_str()
            .expect("a visible origin"),
        SAMPLE_ORIGIN
    );
}

#[tokio::test]
async fn the_authorization_endpoint_answers_no_cross_origin_read() {
    let routes = sample(&TempDir::new("cors-authorize"), &[SAMPLE_ORIGIN]);
    let target = format!("{AUTHORIZE_PATH}?{}", authorization_query());
    let answer = request(&routes, &target, Some(SAMPLE_ORIGIN)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(
        answer.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
        "RFC 9700 section 2.6 forbids a cross-origin read at this endpoint"
    );
    assert!(
        answer.headers.get(VARY).is_none(),
        "the endpoint states no cross-origin variation"
    );
}

#[tokio::test]
async fn a_preflight_request_answers_405() {
    let routes = sample(&TempDir::new("cors-preflight"), &[SAMPLE_ORIGIN]);
    for (path, allow) in [
        (TOKEN_PATH, "POST"),
        ("/.well-known/oauth-authorization-server", "GET"),
        ("/.well-known/openid-configuration", "GET"),
        ("/oauth2/jwks", "GET"),
    ] {
        let answer = ask_with(
            &routes,
            Method::OPTIONS,
            path,
            headers(&[
                (ORIGIN.as_str(), SAMPLE_ORIGIN),
                ("access-control-request-method", "POST"),
            ]),
            &[],
        )
        .await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(
            answer
                .headers
                .get(http::header::ALLOW)
                .unwrap_or_else(|| panic!("{path} advertises its methods"))
                .to_str()
                .expect("a visible value"),
            allow,
            "{path}"
        );
        assert!(
            answer.headers.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "{path} answers no preflight"
        );
    }
}
