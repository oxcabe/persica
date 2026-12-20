//! The fixed route table and the answers that it produces.

mod support;

use std::sync::Arc;

use http::{Method, StatusCode};
use persica_server::router::{Resolution, Route, resolve};
use support::{ACTIVE, Answer, StubKeys, StubSigner, ask, routes};

/// The exact body that a healthy answer carries.
const HEALTH_BODY: &str = "{\"status\":\"ok\"}";

/// The exact body that a ready answer carries.
const READY_BODY: &str = "{\"status\":\"ready\",\"checks\":{\"signing\":\"ok\"}}";

/// The exact body that an unready answer carries.
const UNREADY_BODY: &str = "{\"status\":\"unready\",\"checks\":{\"signing\":\"unavailable\"}}";

/// Returns the answer from a surface whose capabilities all work.
fn working() -> (persica_server::service::Routes, Arc<StubSigner>) {
    let signer = Arc::new(StubSigner::working());
    (routes(StubKeys::available(), &signer), signer)
}

#[tokio::test]
async fn a_health_request_answers_two_hundred_and_the_exact_body() {
    let (routes, _) = working();
    let answer: Answer = ask(&routes, Method::GET, "/healthz").await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "application/json"
    );
    assert_eq!(
        answer
            .headers
            .get(http::header::X_CONTENT_TYPE_OPTIONS)
            .expect("a nosniff directive"),
        "nosniff"
    );
    assert_eq!(answer.body, HEALTH_BODY);
    assert_eq!(answer.body.len(), 15);
}

#[tokio::test]
async fn the_key_set_answers_one_public_key_with_the_configured_identifier() {
    let (routes, _) = working();
    let answer = ask(&routes, Method::GET, "/oauth2/jwks").await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "application/json"
    );

    let document: serde_json::Value =
        serde_json::from_str(&answer.body).expect("the body is a JSON document");
    let entries = document["keys"]
        .as_array()
        .expect("the document carries a keys array");
    assert_eq!(entries.len(), 1, "exactly one key is published");

    let entry = entries[0].as_object().expect("an entry is a JSON object");
    assert_eq!(entry.len(), 7, "the entry carries exactly seven members");
    assert_eq!(entry["kty"].as_str(), Some("EC"));
    assert_eq!(entry["crv"].as_str(), Some("P-256"));
    assert_eq!(entry["use"].as_str(), Some("sig"));
    assert_eq!(entry["alg"].as_str(), Some("ES256"));
    assert_eq!(entry["kid"].as_str(), Some(ACTIVE));
    for private in carozo::PRIVATE_JWK_MEMBERS {
        assert!(
            !entry.contains_key(private),
            "the entry carries the private member {private}"
        );
    }
}

#[tokio::test]
async fn jwks_serves_the_cached_document_from_startup() {
    let signer = Arc::new(StubSigner::working());
    let keys = StubKeys::available();
    let routes = routes(Arc::clone(&keys), &signer);

    // The key set is immutable for the life of the process and rendered once
    // at startup, matching discovery and readiness.
    keys.set_unavailable();

    let answer = ask(&routes, Method::GET, "/oauth2/jwks").await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer
            .headers
            .get(http::header::X_CONTENT_TYPE_OPTIONS)
            .expect("a nosniff directive"),
        "nosniff"
    );
    assert!(answer.body.starts_with("{\"keys\":["));
}

#[tokio::test]
async fn readiness_answers_two_hundred_with_the_exact_body() {
    let (routes, signer) = working();
    let answer = ask(&routes, Method::GET, "/readyz").await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "application/json"
    );
    assert_eq!(answer.body, READY_BODY);
    assert_eq!(
        signer.calls(),
        1,
        "the probe is signed once at startup and no request signs"
    );
}

#[tokio::test]
async fn a_signer_that_fails_answers_503_with_the_exact_body() {
    let signer = Arc::new(StubSigner::failing());
    let routes = routes(StubKeys::available(), &signer);

    let answer = ask(&routes, Method::GET, "/readyz").await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.body, UNREADY_BODY);
}

#[tokio::test]
async fn readiness_serves_the_answer_that_startup_signed() {
    let signer = Arc::new(StubSigner::working());
    let routes = routes(StubKeys::available(), &signer);

    assert_eq!(
        ask(&routes, Method::GET, "/readyz").await.status,
        StatusCode::OK
    );

    // The signing key is immutable for the life of the process, so the answer
    // that the startup probe produced stays valid and a request signs nothing.
    signer.set_failing(true);
    let answer = ask(&routes, Method::GET, "/readyz").await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, READY_BODY);

    signer.set_failing(false);
    assert_eq!(
        ask(&routes, Method::GET, "/readyz").await.status,
        StatusCode::OK
    );
    assert_eq!(signer.calls(), 1, "the probe is signed once at startup");
}

#[tokio::test]
async fn an_unknown_path_answers_not_found() {
    let (routes, _) = working();
    let answer = ask(&routes, Method::GET, "/nope").await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert!(answer.body.is_empty(), "the body is {:?}", answer.body);
}

#[tokio::test]
async fn a_method_that_the_route_does_not_allow_answers_method_not_allowed() {
    let (routes, _) = working();
    for (path, method, allow) in [
        ("/healthz", Method::POST, "GET"),
        ("/readyz", Method::POST, "GET"),
        (
            "/.well-known/oauth-authorization-server",
            Method::POST,
            "GET",
        ),
        ("/.well-known/openid-configuration", Method::POST, "GET"),
        ("/oauth2/jwks", Method::POST, "GET"),
        ("/oauth2/authorize", Method::PUT, "GET, POST"),
        ("/oauth2/token", Method::GET, "POST"),
        ("/oauth2/revoke", Method::GET, "POST"),
        ("/oauth2/introspect", Method::GET, "POST"),
    ] {
        let answer = ask(&routes, method.clone(), path).await;
        assert_eq!(
            answer.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "the path {path} refuses {method}"
        );
        assert_eq!(
            answer
                .headers
                .get(http::header::ALLOW)
                .expect("an allow header"),
            allow,
            "the allow header of {path}"
        );
        assert!(answer.body.is_empty(), "the body is {:?}", answer.body);
    }
}

#[tokio::test]
async fn the_path_is_matched_exactly() {
    let (routes, _) = working();
    for path in [
        "/healthz/",
        "//healthz",
        "/healthz%2F",
        "/healthz%2f",
        "/HEALTHZ",
        "/healthzx",
        "/healthz/..",
        "/./healthz",
        "/readyz/",
        "//readyz",
        "/readyz%2F",
        "/readyz/..",
        "/oauth2/jwks/",
        "//oauth2/jwks",
        "/oauth2/jwks%2F",
        "/oauth2/JWKS",
        "/oauth2/jwks/..",
        "/oauth2",
        "/oauth2/",
        "/.well-known/oauth-authorization-server/",
        "//.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server%2F",
        "/.well-known/oauth-authorization-server%2f",
        "/.well-known/OAUTH-AUTHORIZATION-SERVER",
        "/.well-known/oauth-authorization-server/..",
        "/.well-known/oauth-authorization-serverx",
        "/.well-known/openid-configuration/",
        "//.well-known/openid-configuration",
        "/.well-known/openid-configuration%2F",
        "/.well-known/openid-configuration%2f",
        "/.well-known/OPENID-CONFIGURATION",
        "/.well-known/openid-configuration/..",
        "/.well-known/openid-configurationx",
        "/.well-known",
        "/.well-known/",
        "/oauth2/authorize/",
        "//oauth2/authorize",
        "/oauth2/authorize%2F",
        "/oauth2/authorize%2f",
        "/oauth2/AUTHORIZE",
        "/oauth2/authorize/..",
        "/oauth2/authorize/x",
        "/oauth2/token/",
        "//oauth2/token",
        "/oauth2/token%2F",
        "/oauth2/token%2f",
        "/oauth2/TOKEN",
        "/oauth2/token/..",
        "/oauth2/token/x",
        "/",
        "",
    ] {
        assert_eq!(
            resolve(&Method::GET, path),
            Resolution::NotFound,
            "the path {path:?} must reach no route"
        );
        assert_eq!(
            ask(&routes, Method::GET, path).await.status,
            StatusCode::NOT_FOUND,
            "the path {path:?} must answer 404"
        );
    }
}

#[tokio::test]
async fn every_method_outside_the_table_is_refused_on_every_route() {
    let (routes, _) = working();
    for method in [
        Method::HEAD,
        Method::PUT,
        Method::DELETE,
        Method::OPTIONS,
        Method::PATCH,
        Method::TRACE,
    ] {
        for (path, route) in [
            ("/healthz", Route::Healthz),
            ("/readyz", Route::Readyz),
            ("/.well-known/oauth-authorization-server", Route::Discovery),
            ("/.well-known/openid-configuration", Route::Discovery),
            ("/oauth2/jwks", Route::Jwks),
            ("/oauth2/authorize", Route::Authorize),
            ("/oauth2/token", Route::Token),
            ("/oauth2/revoke", Route::Revoke),
            ("/oauth2/introspect", Route::Introspect),
            ("/oauth2/par", Route::Par),
        ] {
            assert_eq!(
                resolve(&method, path),
                Resolution::MethodNotAllowed(route),
                "the method {method} is refused on {path}"
            );
            assert_eq!(
                ask(&routes, method.clone(), path).await.status,
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
    }
}

#[test]
fn the_table_names_the_methods_that_a_route_accepts() {
    for route in [Route::Healthz, Route::Readyz, Route::Jwks, Route::Discovery] {
        assert!(route.accepts(&Method::GET));
        assert!(!route.accepts(&Method::POST));
        assert_eq!(route.allowed_methods(), "GET");
    }

    assert!(Route::Authorize.accepts(&Method::GET));
    assert!(Route::Authorize.accepts(&Method::POST));
    assert!(!Route::Authorize.accepts(&Method::PUT));
    assert_eq!(Route::Authorize.allowed_methods(), "GET, POST");

    for route in [Route::Token, Route::Revoke, Route::Introspect, Route::Par] {
        assert!(route.accepts(&Method::POST));
        assert!(!route.accepts(&Method::GET));
        assert_eq!(route.allowed_methods(), "POST");
    }
    assert!(Route::Revoke.reads_cross_origin());
    assert!(!Route::Introspect.reads_cross_origin());
    assert!(!Route::Par.reads_cross_origin());
}
