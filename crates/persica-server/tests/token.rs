//! The token endpoint: the exchange, the denial, and the cache directives.

mod support;

use std::sync::Arc;

use http::{Method, StatusCode};
use persica_server::authorize::AUTHORIZE_PATH;
use persica_server::service::Routes;
use persica_server::token::{CACHE_CONTROL, PRAGMA, TOKEN_PATH};
use support::{
    Answer, DEMO_PASSWORD, SAMPLE_CLIENT, SAMPLE_REDIRECT, StubKeys, StubSigner, TempDir, VERIFIER,
    ask, ask_with, build, config_with_origins, epoch, headers, location_parameter, sign_in,
    submit_consent,
};

/// Returns a surface that registers the sample client and the fixture
/// principal.
fn sample(directory: &TempDir) -> Routes {
    let verifier = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), support::DEMO_SALT)
        .expect("the fixture verifier mints");
    let path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let signer = Arc::new(StubSigner::working());
    build(
        &config_with_origins(&path, true, &[]),
        StubKeys::available(),
        &signer,
        epoch,
    )
}

/// Returns the code that one granted consent produced.
async fn code(routes: &Routes) -> String {
    let prompt = sign_in(routes, DEMO_PASSWORD).await;
    let granted = submit_consent(routes, &prompt, "approve").await;
    assert_eq!(granted.status, StatusCode::SEE_OTHER);
    location_parameter(&granted, "code").expect("the answer carries a code")
}

/// Returns the body of a code exchange.
fn exchange_body(code: &str, verifier: &str) -> String {
    format!(
        "grant_type=authorization_code&code={code}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &client_id={SAMPLE_CLIENT}&code_verifier={verifier}"
    )
}

/// Posts one exchange body to the token endpoint.
async fn exchange(routes: &Routes, body: &str) -> Answer {
    ask_with(
        routes,
        Method::POST,
        TOKEN_PATH,
        headers(&[(
            http::header::CONTENT_TYPE.as_str(),
            "application/x-www-form-urlencoded",
        )]),
        body.as_bytes(),
    )
    .await
}

/// Returns the value of one member of a flat JSON document.
///
/// The document that the endpoint renders carries string values and one number,
/// so a scan for the quoted name is enough and the scan is bounded by the body.
fn member<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("\"{name}\":");
    let rest = body.split_once(&prefix)?.1;
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    Some(rest.split(['"', ',', '}']).next().unwrap_or_default())
}

/// Asserts that an answer carries the two cache directives.
fn assert_cache_directives(answer: &Answer) {
    assert_eq!(
        answer
            .headers
            .get(http::header::CACHE_CONTROL)
            .expect("a cache directive"),
        CACHE_CONTROL
    );
    assert_eq!(
        answer
            .headers
            .get(http::header::PRAGMA)
            .expect("a pragma directive"),
        PRAGMA
    );
}

#[tokio::test]
async fn a_valid_exchange_answers_a_token() {
    let directory = TempDir::new("token-valid");
    let routes = sample(&directory);
    let code = code(&routes).await;

    let answer = exchange(&routes, &exchange_body(&code, VERIFIER)).await;

    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "application/json"
    );
    assert_cache_directives(&answer);

    let token = member(&answer.body, "access_token").expect("an access token");
    assert_eq!(
        token.matches('.').count(),
        2,
        "the token is the compact serialization: {token}"
    );
    assert_eq!(member(&answer.body, "token_type"), Some("Bearer"));
    let expires = member(&answer.body, "expires_in").expect("a lifetime");
    assert_eq!(
        expires.parse::<u64>().expect("a count of seconds"),
        300,
        "the deployment lifetime"
    );
    let refresh = member(&answer.body, "refresh_token").expect("a rotating refresh token");
    assert_eq!(
        refresh.len(),
        43,
        "a 256-bit refresh token encodes to 43 base64url characters: {refresh}"
    );
    assert!(
        !answer.body.contains(SAMPLE_REDIRECT),
        "the answer carries no request value: {}",
        answer.body
    );
}

#[tokio::test]
async fn a_second_redemption_answers_invalid_grant() {
    let directory = TempDir::new("token-replay");
    let routes = sample(&directory);
    let code = code(&routes).await;
    let body = exchange_body(&code, VERIFIER);

    let first = exchange(&routes, &body).await;
    assert_eq!(first.status, StatusCode::OK);

    let second = exchange(&routes, &body).await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST);
    assert_eq!(second.body, "{\"error\":\"invalid_grant\"}");
    assert_cache_directives(&second);
    assert!(
        member(&second.body, "access_token").is_none(),
        "a denial carries no token"
    );
}

#[tokio::test]
async fn a_wrong_verifier_answers_invalid_grant() {
    let directory = TempDir::new("token-verifier");
    let routes = sample(&directory);
    let code = code(&routes).await;

    let answer = exchange(&routes, &exchange_body(&code, "A".repeat(43).as_str())).await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.body, "{\"error\":\"invalid_grant\"}");
}

#[tokio::test]
async fn a_denial_carries_no_error_description() {
    let directory = TempDir::new("token-description");
    let routes = sample(&directory);

    let answer = exchange(&routes, &exchange_body("not-a-code", VERIFIER)).await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(
        !answer.body.contains("error_description"),
        "the denial carries no description: {}",
        answer.body
    );
    assert!(
        answer.body.contains("\"error\":"),
        "the denial names a code: {}",
        answer.body
    );
}

#[tokio::test]
async fn a_token_body_above_the_limit_answers_413_with_no_body() {
    let routes = sample(&TempDir::new("token-limit"));

    let body = vec![b'a'; persica_server::service::MAX_BODY_BYTES + 1];
    let answer = ask_with(&routes, Method::POST, TOKEN_PATH, headers(&[]), &body).await;

    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer.body.is_empty(), "the body is {:?}", answer.body);
}

#[tokio::test]
async fn a_missing_or_wrong_media_type_is_refused_and_parameters_are_accepted() {
    let directory = TempDir::new("token-content-type");
    let routes = sample(&directory);
    let code = code(&routes).await;
    let body = exchange_body(&code, VERIFIER);

    for extra in [None, Some("application/json"), Some("text/plain")] {
        let pairs: Vec<(&str, &str)> = extra
            .map(|value| vec![(http::header::CONTENT_TYPE.as_str(), value)])
            .unwrap_or_default();
        let answer = ask_with(
            &routes,
            Method::POST,
            TOKEN_PATH,
            headers(&pairs),
            body.as_bytes(),
        )
        .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{extra:?}");
        assert_eq!(answer.body, "{\"error\":\"invalid_request\"}");
        assert_cache_directives(&answer);
        assert_eq!(
            answer
                .headers
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .expect("a nosniff directive"),
            "nosniff"
        );
    }

    // The rejected requests never redeemed the code, so a request carrying a
    // case-variant media type with a charset parameter succeeds.
    let answer = ask_with(
        &routes,
        Method::POST,
        TOKEN_PATH,
        headers(&[(
            http::header::CONTENT_TYPE.as_str(),
            "APPLICATION/X-WWW-FORM-URLENCODED; charset=utf-8",
        )]),
        body.as_bytes(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer
            .headers
            .get(http::header::X_CONTENT_TYPE_OPTIONS)
            .expect("a nosniff directive"),
        "nosniff"
    );
}

#[tokio::test]
async fn the_token_route_answers_get_with_405() {
    let routes = sample(&TempDir::new("token-method"));

    let answer = ask(&routes, Method::GET, TOKEN_PATH).await;

    assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        answer
            .headers
            .get(http::header::ALLOW)
            .expect("an allow header"),
        "POST"
    );
}

#[test]
fn the_advertised_path_is_the_route_that_answers_it() {
    assert_eq!(TOKEN_PATH, "/oauth2/token");
    assert_eq!(
        persica_server::router::resolve(&Method::POST, TOKEN_PATH),
        persica_server::router::Resolution::Found(persica_server::router::Route::Token)
    );
    assert_eq!(AUTHORIZE_PATH, "/oauth2/authorize");
}
