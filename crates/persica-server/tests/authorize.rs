//! The authorization endpoint: the form, the submission, and the refusals.

mod support;

use core::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use carozo::{
    ClientState, ClientType, ErrorCode, Issuer, ProtocolError, Redirect, RegisteredRedirects,
    Timestamp,
};
use http::{Method, StatusCode};
use persica_server::authorize::AUTHORIZE_PATH;
use persica_server::authorize::{RefusalRedirect, location};
use persica_server::composition::Clock;
use persica_server::cookie::{CORRELATOR_COOKIE, SESSION_COOKIE};
use persica_server::pages::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, NOSNIFF, Page, REDIRECTING_CONTENT_SECURITY_POLICY,
    REFERRER_POLICY,
};
use persica_server::router::{Resolution, Route, resolve};
use persica_server::service::Routes;
use support::{
    Answer, CHALLENGE, SAMPLE_CLIENT, SAMPLE_REDIRECT, SAMPLE_SCOPE, StubKeys, StubSigner, TempDir,
    ask, ask_with, authorization_query, block_on, build, build_with, busy_adapters,
    config_with_client, config_with_principal, cookie_value, epoch, set_cookies,
};

/// The password that the fixture verifier accepts.
const PASSWORD: &str = "correct horse battery staple";

/// The salt of the fixture verifier.
const SALT: &[u8] = b"the fixture salt";

/// The instant that the expiry test advances.
static EXPIRY_NOW: AtomicI64 = AtomicI64::new(1_700_000_000_000);

/// Returns the instant that the expiry test runs at.
fn expiry_clock() -> Timestamp {
    Timestamp::from_millis(EXPIRY_NOW.load(Ordering::SeqCst))
}

/// Returns a surface that registers the sample client and no principal.
fn sample() -> Routes {
    let signer = Arc::new(StubSigner::working());
    build(&config_with_client(), StubKeys::available(), &signer, epoch)
}

/// Returns the path of the authorization request that the sample client sends.
fn request_path() -> String {
    format!("{AUTHORIZE_PATH}?{}", authorization_query())
}

/// Returns a surface that registers the sample client and the fixture principal.
///
/// The verifier file is minted at mode `0600`, which is the only mode that the
/// loader accepts for a credential.
fn sample_with_principal(directory: &TempDir, accept: bool, clock: Clock) -> Routes {
    let verifier = carozo_crypto::hash_password(PASSWORD.as_bytes(), SALT)
        .expect("the fixture verifier mints");
    let path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let signer = Arc::new(StubSigner::working());
    build(
        &config_with_principal(&path, accept),
        StubKeys::available(),
        &signer,
        clock,
    )
}

/// Asserts that an answer carries the page headers.
fn assert_page_headers(answer: &Answer, policy: &str) {
    assert!(
        answer.status.is_success() || answer.status.is_client_error(),
        "the answer is a page"
    );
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
            .get(http::header::CONTENT_SECURITY_POLICY)
            .expect("a content security policy"),
        policy
    );
    assert_eq!(
        answer
            .headers
            .get(http::header::REFERRER_POLICY)
            .expect("a referrer policy"),
        REFERRER_POLICY
    );
    assert_eq!(
        answer
            .headers
            .get(http::header::X_CONTENT_TYPE_OPTIONS)
            .expect("a nosniff directive"),
        NOSNIFF
    );
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "text/html; charset=utf-8"
    );
}

#[tokio::test]
async fn the_sign_in_form_appears_for_a_registered_client() {
    let routes = sample();
    let answer = ask(&routes, Method::GET, &request_path()).await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_page_headers(&answer, CONTENT_SECURITY_POLICY);
    for value in [SAMPLE_CLIENT, SAMPLE_SCOPE, "https://127.0.0.1:8080"] {
        assert!(answer.body.contains(value), "the page names {value}");
    }
    assert!(
        answer
            .body
            .contains(&format!("action=\"{AUTHORIZE_PATH}\"")),
        "the form posts to the endpoint"
    );
    assert!(
        !answer.body.contains("state-1"),
        "the page carries no received state"
    );

    let cookies = set_cookies(&answer, CORRELATOR_COOKIE);
    assert_eq!(cookies.len(), 1, "one correlator cookie is set");
    let cookie = &cookies[0];
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    let handle = cookie_value(cookie);
    assert!(
        answer
            .body
            .contains(&format!("name=\"handle\" value=\"{handle}\"")),
        "the form double-submits the cookie value"
    );
    assert!(answer.headers.get(http::header::LOCATION).is_none());
}

/// A refusal that follows a valid client and redirect reaches the client in the
/// redirect, because RFC 6749 section 4.1.2.1 requires it there and a page of
/// this origin would leave a conforming client unable to read the error.
#[tokio::test]
async fn a_refusal_after_a_valid_client_and_redirect_reaches_the_client() {
    let routes = sample();
    let path = format!(
        "{AUTHORIZE_PATH}?response_type=code&client_id={SAMPLE_CLIENT}\
         &redirect_uri={SAMPLE_REDIRECT}&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&scope=admin:all"
    );

    let answer = ask(&routes, Method::GET, &path).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    let location = answer
        .headers
        .get(http::header::LOCATION)
        .expect("the refusal carries a destination")
        .to_str()
        .expect("a valid header value");
    assert!(
        location.starts_with(SAMPLE_REDIRECT),
        "the destination is the registered value: {location}"
    );
    assert!(
        location.contains("error=invalid_scope"),
        "the destination names the registered code: {location}"
    );
    assert!(
        set_cookies(&answer, CORRELATOR_COOKIE).is_empty(),
        "a refusal parks no request and sets no cookie"
    );
}

#[tokio::test]
async fn a_refusal_without_a_destination_answers_the_error_page() {
    let routes = sample();
    for path in [
        // An unregistered client.
        format!(
            "{AUTHORIZE_PATH}?response_type=code&client_id=other-app&redirect_uri={SAMPLE_REDIRECT}\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        ),
        // A registered client and a redirect that matches by prefix.
        format!(
            "{AUTHORIZE_PATH}?response_type=code&client_id={SAMPLE_CLIENT}\
             &redirect_uri=http://127.0.0.1:5173/callbac\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        ),
    ] {
        let answer = ask(&routes, Method::GET, &path).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path}");
        assert_page_headers(&answer, CONTENT_SECURITY_POLICY);
        assert!(
            answer.headers.get(http::header::LOCATION).is_none(),
            "a refusal that carries no destination does not redirect"
        );
        assert!(
            answer.body.contains("invalid_request") || answer.body.contains("invalid_scope"),
            "the page names a registered code: {}",
            answer.body
        );
        assert!(
            set_cookies(&answer, CORRELATOR_COOKIE).is_empty(),
            "a refusal parks no request and sets no cookie"
        );
    }
}

#[tokio::test]
async fn a_prefix_of_a_registered_redirect_never_matches() {
    let routes = sample();
    let path = format!(
        "{AUTHORIZE_PATH}?{}",
        authorization_query().replace(SAMPLE_REDIRECT, "http://127.0.0.1:5173/callbac")
    );
    let answer = ask(&routes, Method::GET, &path).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.headers.get(http::header::LOCATION).is_none());
    assert!(answer.body.contains("invalid_request"), "{}", answer.body);
}

async fn post_authorization(routes: &Routes, path: &str, body: &str) -> Answer {
    ask_with(
        routes,
        Method::POST,
        path,
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        body.as_bytes(),
    )
    .await
}

#[tokio::test]
async fn an_initial_post_uses_the_same_authorization_rules_as_get() {
    let routes = sample();
    let query = authorization_query();
    let answer = post_authorization(&routes, AUTHORIZE_PATH, &query).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_page_headers(&answer, CONTENT_SECURITY_POLICY);
    assert_eq!(set_cookies(&answer, CORRELATOR_COOKIE).len(), 1);
    assert!(answer.body.contains(SAMPLE_CLIENT));

    for suffix in ["&prompt=none", "&resource=", "&resource=foo&resource=bar"] {
        let parameters = format!("{query}{suffix}");
        let get = ask(
            &routes,
            Method::GET,
            &format!("{AUTHORIZE_PATH}?{parameters}"),
        )
        .await;
        let post = post_authorization(&routes, AUTHORIZE_PATH, &parameters).await;
        assert_eq!(post.status, StatusCode::SEE_OTHER);
        assert_eq!(
            get.headers[http::header::LOCATION],
            post.headers[http::header::LOCATION]
        );
    }
}

#[tokio::test]
async fn a_post_never_combines_request_parameters_with_an_interaction_or_query() {
    let routes = sample();
    let query = authorization_query();
    for suffix in [
        "&%68andle=x",
        "&username=demo",
        "&password=",
        "&totp=123456",
        "&decision=approve",
        "&client_id=other",
    ] {
        let answer = post_authorization(&routes, AUTHORIZE_PATH, &format!("{query}{suffix}")).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{suffix}");
        assert!(answer.headers.get(http::header::LOCATION).is_none());
        assert!(set_cookies(&answer, CORRELATOR_COOKIE).is_empty());
    }
    let answer =
        post_authorization(&routes, &format!("{AUTHORIZE_PATH}?scope=openid"), &query).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_submission_whose_correlator_differs_is_refused() {
    let routes = sample();
    let answer = ask_with(
        &routes,
        Method::POST,
        AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}=one"),
            ),
        ]),
        b"handle=two&username=demo&password=guess",
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_page_headers(&answer, CONTENT_SECURITY_POLICY);
    assert!(answer.headers.get(http::header::LOCATION).is_none());
    assert!(
        set_cookies(&answer, SESSION_COOKIE).is_empty(),
        "a refused submission starts no session"
    );
}

#[tokio::test]
async fn a_submission_without_a_cookie_is_refused() {
    let routes = sample();
    for body in [
        "handle=two&username=demo&password=guess",
        "username=demo&password=guess",
        "",
    ] {
        let answer = ask_with(
            &routes,
            Method::POST,
            AUTHORIZE_PATH,
            headers(&[(
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded",
            )]),
            body.as_bytes(),
        )
        .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
        assert!(answer.headers.get(http::header::LOCATION).is_none());
        assert!(set_cookies(&answer, SESSION_COOKIE).is_empty());
    }
}

#[tokio::test]
async fn a_successful_sign_in_renders_the_consent_prompt() {
    let directory = TempDir::new("authorize-principal");
    let routes = sample_with_principal(&directory, true, epoch);

    let form = ask(&routes, Method::GET, &request_path()).await;
    assert_eq!(form.status, StatusCode::OK);
    let cookie = set_cookies(&form, CORRELATOR_COOKIE)
        .into_iter()
        .next()
        .expect("the form sets a correlator");
    let handle = cookie_value(&cookie);

    let body = format!("handle={handle}&username=demo&password={PASSWORD}");
    let answer = ask_with(
        &routes,
        Method::POST,
        AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={handle}"),
            ),
        ]),
        body.as_bytes(),
    )
    .await;

    assert_eq!(answer.status, StatusCode::OK);
    // This page answers a form submission with a redirect to the client origin,
    // and a browser applies `form-action` to that destination, so it states no
    // `form-action`.
    assert_page_headers(&answer, REDIRECTING_CONTENT_SECURITY_POLICY);
    for value in [
        SAMPLE_CLIENT,
        SAMPLE_SCOPE,
        "demo",
        "https://127.0.0.1:8080",
    ] {
        assert!(
            answer.body.contains(value),
            "the consent page names {value}"
        );
    }

    let correlators = set_cookies(&answer, CORRELATOR_COOKIE);
    assert_eq!(correlators.len(), 1, "the correlator is set again");
    let fresh = cookie_value(&correlators[0]);
    assert_ne!(fresh, handle, "the handle rotates at sign-in");
    assert!(
        answer
            .body
            .contains(&format!("name=\"handle\" value=\"{fresh}\"")),
        "the consent form carries the fresh handle"
    );
    assert_eq!(
        set_cookies(&answer, SESSION_COOKIE).len(),
        1,
        "the session cookie is set"
    );
}

#[tokio::test]
async fn a_credential_check_that_cannot_start_answers_429_with_a_delay() {
    let directory = TempDir::new("authorize-busy");
    let verifier = carozo_crypto::hash_password(PASSWORD.as_bytes(), SALT)
        .expect("the fixture verifier mints");
    let path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let config = config_with_principal(&path, true);
    let signer = Arc::new(StubSigner::working());
    let routes = build_with(
        &config,
        StubKeys::available(),
        &signer,
        busy_adapters(&config, epoch),
    );

    let form = ask(&routes, Method::GET, &request_path()).await;
    let cookie = set_cookies(&form, CORRELATOR_COOKIE)
        .into_iter()
        .next()
        .expect("the form sets a correlator");
    let handle = cookie_value(&cookie);

    let body = format!("handle={handle}&username=demo&password={PASSWORD}");
    let answer = ask_with(
        &routes,
        Method::POST,
        AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={handle}"),
            ),
        ]),
        body.as_bytes(),
    )
    .await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    let delay = answer
        .headers
        .get(http::header::RETRY_AFTER)
        .expect("a refused attempt states a delay")
        .to_str()
        .expect("a visible delay")
        .to_owned();
    assert_eq!(delay, "1", "the delay is the value that the record states");
    assert!(
        answer.body.contains("temporarily_unavailable"),
        "the page names the registered code: {}",
        answer.body
    );
    assert!(
        !answer.body.contains(PASSWORD),
        "the page carries no credential"
    );
    assert!(
        answer.headers.get(http::header::LOCATION).is_none(),
        "a saturated process redirects nowhere"
    );
    assert_eq!(
        set_cookies(&answer, SESSION_COOKIE).len(),
        0,
        "a refused check starts no session"
    );
}

#[tokio::test]
async fn an_expired_parked_request_is_refused() {
    let directory = TempDir::new("authorize-expiry");
    let routes = sample_with_principal(&directory, true, expiry_clock);
    let start = 1_700_000_000_000;
    EXPIRY_NOW.store(start, Ordering::SeqCst);

    let form = ask(&routes, Method::GET, &request_path()).await;
    let cookie = set_cookies(&form, CORRELATOR_COOKIE)
        .into_iter()
        .next()
        .expect("the form sets a correlator");
    let handle = cookie_value(&cookie).to_owned();

    // The default parked request lifetime is three hundred seconds.
    EXPIRY_NOW.store(start + 301_000, Ordering::SeqCst);

    let body = format!("handle={handle}&username=demo&password={PASSWORD}");
    let answer = ask_with(
        &routes,
        Method::POST,
        AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={handle}"),
            ),
        ]),
        body.as_bytes(),
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.headers.get(http::header::LOCATION).is_none());
    assert!(
        set_cookies(&answer, SESSION_COOKIE).is_empty(),
        "an expired request starts no session"
    );
}

#[tokio::test]
async fn a_submission_with_missing_or_wrong_content_type_is_refused() {
    let directory = TempDir::new("authorize-content-type");
    let routes = sample_with_principal(&directory, true, epoch);
    let form = ask(&routes, Method::GET, &request_path()).await;
    let cookie = set_cookies(&form, CORRELATOR_COOKIE)
        .into_iter()
        .next()
        .expect("the form sets a correlator");
    let handle = cookie_value(&cookie);
    let body = format!("handle={handle}&username=demo&password={PASSWORD}");

    for extra in [None, Some("application/json"), Some("text/plain")] {
        let mut pairs = vec![(
            http::header::COOKIE.as_str(),
            format!("{CORRELATOR_COOKIE}={handle}"),
        )];
        if let Some(media_type) = extra {
            pairs.push((http::header::CONTENT_TYPE.as_str(), media_type.to_owned()));
        }
        let borrowed: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let answer = ask_with(
            &routes,
            Method::POST,
            AUTHORIZE_PATH,
            headers(&borrowed),
            body.as_bytes(),
        )
        .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{extra:?}");
        assert!(answer.body.contains("invalid_request"), "{}", answer.body);
    }
}

#[tokio::test]
async fn a_body_above_the_limit_answers_413_with_no_body() {
    let routes = sample();
    let body = vec![b'a'; persica_server::service::MAX_BODY_BYTES + 1];
    let answer = ask_with(&routes, Method::POST, AUTHORIZE_PATH, headers(&[]), &body).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer.body.is_empty(), "the body is {:?}", answer.body);
}

#[test]
fn the_login_page_posts_to_the_route_that_answers_it() {
    let document = Page::SignIn.document();
    let action = document
        .split_once("action=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(action, _)| action)
        .expect("the page carries a form action");
    assert_eq!(action, AUTHORIZE_PATH);
    assert_eq!(
        resolve(&Method::POST, action),
        Resolution::Found(Route::Authorize)
    );
}

/// Builds a header map from the pairs that the caller names.
fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    for (name, value) in pairs {
        headers.append(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
            http::HeaderValue::from_str(value).expect("a header value"),
        );
    }
    headers
}

/// Returns every value that the property below sends as the client state.
///
/// The list is exhaustive over the accepted alphabet in one position, and it
/// adds the sequences that a delimiter attack needs in two positions.
fn received_markers() -> Vec<String> {
    let mut markers = Vec::new();
    for byte in 0x20u8..=0x7e {
        markers.push(format!("qq{}qq", char::from(byte)));
    }
    for pair in ["&&", "==", "??", "\"\"", "<>", "''", "%%", "mm"] {
        markers.push(format!("qq{pair}qq"));
    }
    markers
}

/// Percent-encodes a value for a query string.
fn escape(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut escaped = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            escaped.push(char::from(byte));
        } else {
            escaped.push('%');
            escaped.push(char::from(HEX[usize::from(byte >> 4)]));
            escaped.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    escaped
}

/// Returns the body of an answer as text.
fn body_text(answer: http::Response<http_body_util::Full<bytes::Bytes>>) -> String {
    let bytes = block_on(async move {
        use http_body_util::BodyExt as _;
        answer
            .into_body()
            .collect()
            .await
            .expect("the answer carries a body")
            .to_bytes()
    });
    String::from_utf8_lossy(&bytes).into_owned()
}

// A rendered page carries no byte of the request that produced it, whatever
// value the client state carries. The test walks every accepted byte in one
// position and the delimiter sequences that an attack needs in two.
#[test]
fn a_rendered_page_carries_no_request_text() {
    let routes = sample();
    for marker in received_markers() {
        let path = request_path().replace("state-1", &escape(&marker));
        let answer = block_on(routes.answer(Method::GET, &path));
        assert_eq!(answer.status(), StatusCode::OK, "{marker}");
        let body = body_text(answer);
        assert!(!body.contains(&marker), "the page carries {marker}");
    }
}

/// Decodes the form encoding of one value.
fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = (bytes[index + 1] as char)
                .to_digit(16)
                .expect("a hex digit");
            let low = (bytes[index + 2] as char)
                .to_digit(16)
                .expect("a hex digit");
            decoded.push((high * 16 + low) as u8);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).expect("the encoder produces text")
}

/// Splits a location into the registered destination and its decoded pairs.
fn pairs(location: &str, base: &str) -> Vec<(String, String)> {
    let query = location
        .strip_prefix(base)
        .expect("the location starts with the registered value");
    let query = query
        .strip_prefix('?')
        .or_else(|| query.strip_prefix('&'))
        .unwrap_or(query);
    query
        .split('&')
        .map(|pair| {
            let (name, value) = pair.split_once('=').expect("a name and a value");
            (decode(name), decode(value))
        })
        .collect()
}

/// Returns one accepted redirect value for the property below.
fn redirect(base: &str) -> Redirect {
    RegisteredRedirects::new(ClientType::Web, &[base])
        .or_else(|_| RegisteredRedirects::new(ClientType::Native, &[base]))
        .expect("a registered value")
        .matches(base)
        .expect("the matcher accepts the registered value")
}

// Redirect construction appends the error parameters to the registered value,
// whether that value carries a query or not, and it encodes every value so that
// no delimiter in a state can add a parameter.
#[test]
fn the_error_redirect_appends_to_both_registered_shapes() {
    let issuer = Issuer::parse("https://127.0.0.1:8080").expect("the sample issuer");
    let codes = [
        ErrorCode::InvalidRequest,
        ErrorCode::UnsupportedResponseType,
        ErrorCode::InvalidScope,
        ErrorCode::AccessDenied,
        ErrorCode::TemporarilyUnavailable,
        ErrorCode::InvalidGrant,
        ErrorCode::InvalidClient,
    ];
    let states = [
        None,
        Some("state-1"),
        Some("a&error=forged"),
        Some("a=b?c=d/e"),
        Some("%2F"),
    ];
    for base in [
        "https://client.example/cb",
        "https://client.example/cb?next=1",
        "https://client.example/cb?",
        "https://client.example/cb?next=1&other=2",
        "http://127.0.0.1:5173/callback",
    ] {
        let registered = redirect(base);
        for code in codes {
            for state in states {
                let parsed = state.map(|state| ClientState::parse(state).expect("a state"));
                let redirect = RefusalRedirect {
                    redirect: &registered,
                    state: parsed.as_ref(),
                    issuer: &issuer,
                };
                let location = location(&redirect, ProtocolError::new(code));
                let decoded = pairs(&location, base);

                assert_eq!(
                    decoded[0],
                    ("error".to_owned(), code.as_str().to_owned()),
                    "{location}"
                );
                let mut index = 1;
                if let Some(state) = state {
                    assert_eq!(
                        decoded[index],
                        ("state".to_owned(), state.to_owned()),
                        "{location}"
                    );
                    index += 1;
                }
                assert_eq!(
                    decoded[index],
                    ("iss".to_owned(), issuer.as_str().to_owned()),
                    "{location}"
                );
                assert_eq!(decoded.len(), index + 1, "{location}");
            }
        }
    }
}
