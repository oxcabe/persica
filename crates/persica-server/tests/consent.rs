//! The consent step: the prompt, both decisions, and the redirect.

mod support;

use core::sync::atomic::{AtomicI64, Ordering};
use std::path::Path;
use std::sync::Arc;

use carozo::{
    ClientState, ClientType, ErrorCode, Issuer, ProtocolError, Redirect, RegisteredRedirects,
    Timestamp,
};
use http::{Method, StatusCode};
use persica_server::authorize::{
    AUTHORIZE_CONSENT_PATH, AUTHORIZE_PATH, AuthorizationAnswer, RedirectValues,
    authorization_location,
};
use persica_server::config::Config;
use persica_server::cookie::{CORRELATOR_COOKIE, SESSION_COOKIE};
use persica_server::pages::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, NOSNIFF, Page, REDIRECTING_CONTENT_SECURITY_POLICY,
    REFERRER_POLICY,
};
use persica_server::router::{Resolution, Route, resolve};
use persica_server::service::Routes;
use support::{
    Answer, DEMO_PASSWORD, SAMPLE_CLIENT, SAMPLE_REDIRECT, SAMPLE_SCOPE, StubKeys, StubSigner,
    TempDir, ask_with, authorization_query, build, config_with_origins, cookie_value, epoch,
    handle_field, headers, location_parameter, set_cookies, sign_in, submit_consent,
    submit_consent_with,
};

/// Returns a surface that registers the sample client and the fixture
/// principal, and that mints the fixture verifier into `directory`.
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

/// Asserts that an answer carries the page headers of a consent page.
///
/// The consent page answers a form submission with a redirect to the client
/// origin, and a browser applies `form-action` to that destination, so this
/// page states no `form-action` and every other page does.
fn assert_page_headers(answer: &Answer, policy: &str) {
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
}

#[tokio::test]
async fn the_consent_prompt_renders_for_a_signed_in_principal() {
    let directory = TempDir::new("consent-prompt");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    assert_eq!(prompt.status, StatusCode::OK);
    assert_page_headers(&prompt, REDIRECTING_CONTENT_SECURITY_POLICY);
    for value in [
        SAMPLE_CLIENT,
        SAMPLE_SCOPE,
        "demo",
        "https://127.0.0.1:8080",
    ] {
        assert!(prompt.body.contains(value), "the page names {value}");
    }
    assert!(
        prompt.body.contains("value=\"approve\""),
        "the page submits an approval: {}",
        prompt.body
    );
    assert!(
        prompt.body.contains("value=\"deny\""),
        "the page submits a denial: {}",
        prompt.body
    );
    assert!(
        prompt
            .body
            .contains(&format!("action=\"{AUTHORIZE_PATH}\"")),
        "the form posts to the endpoint"
    );
    assert!(
        !prompt.body.contains("state-1"),
        "the page carries no received state"
    );
    assert!(
        !prompt.body.contains(DEMO_PASSWORD),
        "the page carries no credential"
    );

    let handle = handle_field(&prompt);
    let correlators = set_cookies(&prompt, CORRELATOR_COOKIE);
    assert_eq!(correlators.len(), 1, "the prompt double-submits a handle");
    assert_eq!(cookie_value(&correlators[0]), handle);
    assert_eq!(
        set_cookies(&prompt, SESSION_COOKIE).len(),
        1,
        "the prompt carries the session that sign-in started"
    );
    assert!(prompt.headers.get(http::header::LOCATION).is_none());
}

#[tokio::test]
async fn an_approval_answers_303_with_a_code_and_the_state() {
    let directory = TempDir::new("consent-approve");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let answer = submit_consent(&routes, &prompt, "approve").await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    let location = answer
        .headers
        .get(http::header::LOCATION)
        .expect("the answer carries a destination")
        .to_str()
        .expect("a visible location")
        .to_owned();
    assert!(
        location.starts_with(SAMPLE_REDIRECT),
        "the answer reaches the registered value: {location}"
    );
    let code = location_parameter(&answer, "code").expect("the answer carries a code");
    assert!(!code.is_empty(), "the code is not empty");
    assert_eq!(
        location_parameter(&answer, "state").as_deref(),
        Some("state-1"),
        "the state that the client sent returns"
    );
    assert_eq!(
        location_parameter(&answer, "iss").as_deref(),
        Some("https://127.0.0.1:8080"),
        "the answer names the issuer"
    );
    assert!(
        location_parameter(&answer, "error").is_none(),
        "a granted answer carries no error"
    );
}

#[tokio::test]
async fn a_denial_answers_303_with_access_denied() {
    let directory = TempDir::new("consent-deny");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let answer = submit_consent(&routes, &prompt, "deny").await;

    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(
        location_parameter(&answer, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        location_parameter(&answer, "state").as_deref(),
        Some("state-1")
    );
    assert_eq!(
        location_parameter(&answer, "iss").as_deref(),
        Some("https://127.0.0.1:8080")
    );
    assert!(
        location_parameter(&answer, "code").is_none(),
        "a denied answer carries no code"
    );
}

#[tokio::test]
async fn a_second_request_with_a_live_session_shows_the_prompt_and_grants() {
    let directory = TempDir::new("consent-session");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let session = set_cookies(&prompt, SESSION_COOKIE)
        .into_iter()
        .next()
        .expect("the sign-in answer starts a session");
    let session = cookie_value(&session).to_owned();

    // A second authorization request that carries the session cookie reaches
    // the consent step without a second credential.
    let resumed = ask_with(
        &routes,
        Method::GET,
        &format!("{AUTHORIZE_PATH}?{}", authorization_query()),
        headers(&[(
            http::header::COOKIE.as_str(),
            &format!("{SESSION_COOKIE}={session}"),
        )]),
        b"",
    )
    .await;
    assert_eq!(resumed.status, StatusCode::OK);
    assert_page_headers(&resumed, REDIRECTING_CONTENT_SECURITY_POLICY);
    assert!(
        resumed.body.contains("value=\"approve\""),
        "the answer is the consent prompt: {}",
        resumed.body
    );
    assert!(
        !resumed.body.contains("name=\"password\""),
        "the answer is not the sign-in form: {}",
        resumed.body
    );
    assert!(
        resumed.body.contains("demo"),
        "the prompt names the principal of the session"
    );
    assert!(
        !resumed.body.contains("state-1"),
        "the page carries no received state"
    );

    let handle = handle_field(&resumed);
    let correlators = set_cookies(&resumed, CORRELATOR_COOKIE);
    assert_eq!(correlators.len(), 1, "the prompt double-submits a handle");
    assert_eq!(cookie_value(&correlators[0]), handle);

    // The request that the prompt names produces the grant.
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
                &format!("{CORRELATOR_COOKIE}={handle}; {SESSION_COOKIE}={session}"),
            ),
        ]),
        format!("handle={handle}&decision=approve").as_bytes(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert!(
        location_parameter(&answer, "code").is_some(),
        "the answer carries a code"
    );
}

#[tokio::test]
async fn a_session_that_the_store_does_not_hold_shows_the_sign_in_form() {
    let directory = TempDir::new("consent-stale-session");
    let routes = sample(&directory);

    // One identifier of the right length that no sign-in minted, and one value
    // that is not the encoding of an identifier at all. The first value is the
    // unpadded base64url form of sixteen zero bytes, which no hash of a minted
    // identifier matches.
    let unknown = "AAAAAAAAAAAAAAAAAAAAAA";
    for value in [unknown, "not-a-session"] {
        let answer = ask_with(
            &routes,
            Method::GET,
            &format!("{AUTHORIZE_PATH}?{}", authorization_query()),
            headers(&[(
                http::header::COOKIE.as_str(),
                &format!("{SESSION_COOKIE}={value}"),
            )]),
            b"",
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert!(
            answer.body.contains("name=\"password\""),
            "a stale session reaches the sign-in form: {}",
            answer.body
        );
        assert!(
            !answer.body.contains("value=\"approve\""),
            "a stale session approves nothing"
        );
        assert_eq!(
            set_cookies(&answer, SESSION_COOKIE).len(),
            0,
            "a stale session is not renewed"
        );
    }
}

#[tokio::test]
async fn one_parked_request_produces_one_grant() {
    let directory = TempDir::new("consent-replay");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let granted = submit_consent(&routes, &prompt, "approve").await;
    assert_eq!(granted.status, StatusCode::SEE_OTHER);

    let replayed = submit_consent(&routes, &prompt, "approve").await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
    assert!(
        replayed.headers.get(http::header::LOCATION).is_none(),
        "a consumed handle reaches no destination"
    );
}

#[tokio::test]
async fn a_consent_submission_whose_correlator_differs_is_refused() {
    let directory = TempDir::new("consent-mismatch");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let answer = submit_consent_with(&routes, &prompt, "approve", Some("one")).await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_page_headers(&answer, CONTENT_SECURITY_POLICY);
    assert!(
        answer.headers.get(http::header::LOCATION).is_none(),
        "a refused submission reaches no destination"
    );

    // The refused submission spent nothing, so the parked request still
    // produces its grant.
    let granted = submit_consent(&routes, &prompt, "approve").await;
    assert_eq!(granted.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_consent_submission_without_a_cookie_is_refused() {
    let directory = TempDir::new("consent-no-cookie");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let handle = handle_field(&prompt);
    for body in [
        format!("handle={handle}&decision=approve"),
        "decision=approve".to_owned(),
        String::new(),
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
    }
}

#[tokio::test]
async fn a_submission_that_carries_both_kinds_is_refused() {
    let directory = TempDir::new("consent-ambiguous");
    let routes = sample(&directory);

    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    let handle = handle_field(&prompt);
    let session = set_cookies(&prompt, SESSION_COOKIE)
        .into_iter()
        .next()
        .map(|value| cookie_value(&value).to_owned())
        .expect("the prompt carries a session");
    let body = format!("handle={handle}&decision=approve&username=demo&password={DEMO_PASSWORD}");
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
                &format!("{CORRELATOR_COOKIE}={handle}; {SESSION_COOKIE}={session}"),
            ),
        ]),
        body.as_bytes(),
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.headers.get(http::header::LOCATION).is_none());
    assert!(
        answer.body.contains("invalid_request"),
        "the page names the refusal: {}",
        answer.body
    );

    // An ambiguous body creates no grant, so the parked request still answers.
    let granted = submit_consent(&routes, &prompt, "approve").await;
    assert_eq!(granted.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_consent_body_above_the_limit_answers_413_with_no_body() {
    let directory = TempDir::new("consent-limit");
    let routes = sample(&directory);

    let body = vec![b'a'; persica_server::service::MAX_BODY_BYTES + 1];
    let answer = ask_with(&routes, Method::POST, AUTHORIZE_PATH, headers(&[]), &body).await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer.body.is_empty(), "the body is {:?}", answer.body);
}

#[test]
fn the_consent_page_posts_to_the_route_that_answers_it() {
    let document = Page::Consent.document();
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

/// Returns the sequence that the property below sends as the client state.
///
/// Each entry carries a byte that an injection needs, in one or two positions,
/// so a page that copied a received value would carry one of them.
fn received_markers() -> Vec<String> {
    let mut markers = Vec::new();
    for pair in ["&&", "??", "\"\"", "<>", "''", "%%", "mm", "==", "##", "``"] {
        markers.push(format!("qq{pair}qq"));
    }
    markers
}

/// Returns the authorization request with the client state replaced.
fn request_path(marker: &str) -> String {
    let escaped = escape(marker);
    format!(
        "{AUTHORIZE_PATH}?{}",
        authorization_query().replace("state-1", &escaped)
    )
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

/// Returns the answer to one request that carries a parked handle.
async fn post_credential(routes: &Routes, token: &str) -> Answer {
    let form = support::ask(routes, Method::GET, &request_path(token)).await;
    assert_eq!(form.status, StatusCode::OK, "{token}");
    let handle = handle_field(&form);
    let form_body = format!("handle={handle}&username=demo&password={DEMO_PASSWORD}");
    ask_with(
        routes,
        Method::POST,
        AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={handle}"),
            ),
        ]),
        form_body.as_bytes(),
    )
    .await
}

// Neither the sign-in form nor the consent prompt carries a byte of the
// request that produced it, whatever value the client state carries.
#[tokio::test]
async fn a_consent_page_carries_no_request_text() {
    let directory = TempDir::new("consent-property");
    let routes = sample(&directory);
    for marker in received_markers() {
        let answer = post_credential(&routes, &marker).await;
        assert_eq!(answer.status, StatusCode::OK, "{marker}");
        assert!(
            !answer.body.contains(&marker),
            "the consent page carries {marker}"
        );
        assert!(
            !answer.body.contains(DEMO_PASSWORD),
            "the consent page carries the credential"
        );
        assert!(
            answer.body.contains("demo"),
            "the page names the authenticated subject"
        );
    }
}

// The redirect builder appends the code or the error to the registered value,
// whether that value carries a query or not, and it preserves the parameters
// that the operator registered.
#[test]
fn the_grant_redirect_appends_to_both_registered_shapes() {
    let issuer = Issuer::parse("https://127.0.0.1:8080").expect("the sample issuer");
    let state = ClientState::parse("state-1").expect("a state");
    for base in [
        "https://client.example/cb",
        "https://client.example/cb?next=1",
        "https://client.example/cb?",
        "https://client.example/cb?next=1&other=2",
        "http://127.0.0.1:5173/callback",
    ] {
        let registered = registered(base);
        let values = RedirectValues {
            redirect: &registered,
            state: Some(&state),
            issuer: &issuer,
        };

        let denied = authorization_location(
            &values,
            AuthorizationAnswer::Denial(ProtocolError::new(ErrorCode::AccessDenied)),
        );
        assert_eq!(
            appended(&denied, base),
            vec![
                ("error".to_owned(), "access_denied".to_owned()),
                ("state".to_owned(), "state-1".to_owned()),
                ("iss".to_owned(), "https://127.0.0.1:8080".to_owned()),
            ],
            "{denied}"
        );

        let granted = authorization_location(&values, AuthorizationAnswer::Code("code-value"));
        assert_eq!(
            appended(&granted, base),
            vec![
                ("code".to_owned(), "code-value".to_owned()),
                ("state".to_owned(), "state-1".to_owned()),
                ("iss".to_owned(), "https://127.0.0.1:8080".to_owned()),
            ],
            "{granted}"
        );

        // The destination is the registered value byte for byte, so the query
        // that it already carried survives the append in its original order.
        assert!(
            granted.starts_with(base),
            "the registered value is preserved: {granted}"
        );
    }
}

/// Returns one accepted redirect value for the property above.
fn registered(base: &str) -> Redirect {
    RegisteredRedirects::new(ClientType::Web, &[base])
        .or_else(|_| RegisteredRedirects::new(ClientType::Native, &[base]))
        .expect("a registered value")
        .matches(base)
        .expect("the matcher accepts the registered value")
}

/// Returns the pairs that the builder appended to the registered value.
fn appended(location: &str, base: &str) -> Vec<(String, String)> {
    let (path, registered) = match base.split_once('?') {
        Some((path, query)) => (path, query.split('&').filter(|p| !p.is_empty()).count()),
        None => (base, 0),
    };
    let rest = location
        .strip_prefix(path)
        .expect("the location starts with the registered value");
    let rest = rest.strip_prefix('?').unwrap_or(rest);
    let pairs: Vec<(String, String)> = rest
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').expect("a name and a value");
            (support::decode(name), support::decode(value))
        })
        .collect();
    assert!(
        pairs.len() >= registered,
        "the registered pairs survive: {location}"
    );
    pairs[registered..].to_vec()
}

static CONSENT_INSPECT_CLOCK_MS: AtomicI64 = AtomicI64::new(1_700_000_000_000);

fn consent_inspect_clock() -> Timestamp {
    Timestamp::from_millis(CONSENT_INSPECT_CLOCK_MS.load(Ordering::SeqCst))
}

fn two_principal_routes(directory: &TempDir) -> Routes {
    let verifier = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), support::DEMO_SALT)
        .expect("the fixture verifier mints");
    let demo_path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let other_path = directory.write("other.phc", &format!("{verifier}\n"), 0o600);
    let cert = support::fixture_certificate();
    let key = support::fixture_key();
    let document = format!(
        "[server]\n\
         listen = \"127.0.0.1:0\"\n\
         issuer = \"https://127.0.0.1:8080\"\n\
         \n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\
         \n\
         [keys]\n\
         directory = \"unused-keys\"\n\
         active = \"{active}\"\n\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"{cert}\"\n\
         key = \"{key}\"\n\
         accept_fixture_key = true\n\
         \n\
         [[clients]]\n\
         identifier = \"{client}\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"{redirect}\"]\n\
         scopes = [\"{scope}\"]\n\
         audience = [\"{audience}\"]\n\
         \n\
         [principals]\n\
         accept_fixture_credential = true\n\
         \n\
         [[principals.accounts]]\n\
         subject = \"demo\"\n\
         name = \"demo\"\n\
         verifier = \"{demo}\"\n\
         \n\
         [[principals.accounts]]\n\
         subject = \"other\"\n\
         name = \"other\"\n\
         verifier = \"{other}\"\n",
        active = support::ACTIVE,
        cert = cert.display(),
        key = key.display(),
        client = SAMPLE_CLIENT,
        redirect = SAMPLE_REDIRECT,
        scope = SAMPLE_SCOPE,
        audience = support::SAMPLE_AUDIENCE,
        demo = demo_path.display(),
        other = other_path.display(),
    );
    let config = Config::parse(Path::new("two-principals.toml"), &document)
        .expect("two-principal config parses");
    let signer = Arc::new(StubSigner::working());
    build(
        &config,
        StubKeys::available(),
        &signer,
        consent_inspect_clock,
    )
}

async fn sign_in_as(routes: &Routes, username: &str) -> (String, String, Answer) {
    let form = support::ask(
        routes,
        Method::GET,
        &format!("{AUTHORIZE_PATH}?{}", authorization_query()),
    )
    .await;
    assert_eq!(form.status, StatusCode::OK);
    let handle = handle_field(&form);
    let body = format!("handle={handle}&username={username}&password={DEMO_PASSWORD}");
    let prompt = ask_with(
        routes,
        Method::POST,
        AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{CORRELATOR_COOKIE}={handle}"),
            ),
        ]),
        body.as_bytes(),
    )
    .await;
    assert_eq!(prompt.status, StatusCode::OK);
    let consent_handle = handle_field(&prompt);
    let session = set_cookies(&prompt, SESSION_COOKIE)
        .into_iter()
        .next()
        .map(|value| cookie_value(&value).to_owned())
        .expect("session cookie set");
    (consent_handle, session, prompt)
}

#[tokio::test]
async fn authorize_consent_route_enforces_cookies_ownership_idempotence_and_expiry() {
    CONSENT_INSPECT_CLOCK_MS.store(1_700_000_000_000, Ordering::SeqCst);
    let directory = TempDir::new("consent-inspect-route");
    let routes = two_principal_routes(&directory);

    // 1. Non-GET method returns 405 Allow: GET.
    let post = ask_with(
        &routes,
        Method::POST,
        AUTHORIZE_CONSENT_PATH,
        headers(&[]),
        b"",
    )
    .await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(post.headers.get(http::header::ALLOW).unwrap(), "GET");

    // Sign in as Principal A ("demo") and Principal B ("other").
    let (handle_a, session_a, prompt_a) = sign_in_as(&routes, "demo").await;
    let (_handle_b, session_b, _prompt_b) = sign_in_as(&routes, "other").await;

    // 2. Valid cookies render the consent prompt with redirecting CSP and Referrer-Policy.
    let cookies_a = format!("{SESSION_COOKIE}={session_a}; {CORRELATOR_COOKIE}={handle_a}");
    let first = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(http::header::COOKIE.as_str(), &cookies_a)]),
        b"",
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_page_headers(&first, REDIRECTING_CONTENT_SECURITY_POLICY);
    assert_eq!(handle_field(&first), handle_a);
    assert!(first.body.contains("demo"));
    assert!(first.body.contains(SAMPLE_CLIENT));
    assert!(first.body.contains(SAMPLE_SCOPE));

    // 3. Idempotent reload succeeds without consuming the parked handle.
    let second = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(http::header::COOKIE.as_str(), &cookies_a)]),
        b"",
    )
    .await;
    assert_eq!(second.status, StatusCode::OK);
    assert_eq!(handle_field(&second), handle_a);

    // 4. Unexpected query parameters fail closed with 400 Page::Error even with valid cookies.
    let with_query = ask_with(
        &routes,
        Method::GET,
        &format!("{AUTHORIZE_CONSENT_PATH}?handle={handle_a}"),
        headers(&[(http::header::COOKIE.as_str(), &cookies_a)]),
        b"",
    )
    .await;
    assert_eq!(with_query.status, StatusCode::BAD_REQUEST);
    assert_page_headers(&with_query, CONTENT_SECURITY_POLICY);

    // 5. Missing session cookie fails closed with 400.
    let no_session = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(
            http::header::COOKIE.as_str(),
            &format!("{CORRELATOR_COOKIE}={handle_a}"),
        )]),
        b"",
    )
    .await;
    assert_eq!(no_session.status, StatusCode::BAD_REQUEST);
    assert_page_headers(&no_session, CONTENT_SECURITY_POLICY);

    // 6. Missing or malformed correlator cookie fails closed with 400.
    for bad_cookie in [
        format!("{SESSION_COOKIE}={session_a}"),
        format!("{SESSION_COOKIE}={session_a}; {CORRELATOR_COOKIE}=malformed"),
    ] {
        let resp = ask_with(
            &routes,
            Method::GET,
            AUTHORIZE_CONSENT_PATH,
            headers(&[(http::header::COOKIE.as_str(), &bad_cookie)]),
            b"",
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_page_headers(&resp, CONTENT_SECURITY_POLICY);
    }

    // 7. AwaitingSignIn handle (before authentication) fails closed with 400 even with live session.
    let signin_form = support::ask(
        &routes,
        Method::GET,
        &format!("{AUTHORIZE_PATH}?{}", authorization_query()),
    )
    .await;
    let awaiting_signin_handle = handle_field(&signin_form);
    let wrong_step = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(
            http::header::COOKIE.as_str(),
            &format!("{SESSION_COOKIE}={session_a}; {CORRELATOR_COOKIE}={awaiting_signin_handle}"),
        )]),
        b"",
    )
    .await;
    assert_eq!(wrong_step.status, StatusCode::BAD_REQUEST);

    // 8. Mismatched principal (Principal B session + Principal A handle) fails closed with 400.
    let mismatched = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(
            http::header::COOKIE.as_str(),
            &format!("{SESSION_COOKIE}={session_b}; {CORRELATOR_COOKIE}={handle_a}"),
        )]),
        b"",
    )
    .await;
    assert_eq!(mismatched.status, StatusCode::BAD_REQUEST);

    // 9. Principal A can still approve consent after all negative probes, and post-consume returns 400.
    let approved = submit_consent(&routes, &prompt_a, "approve").await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
    let after_consume = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(http::header::COOKIE.as_str(), &cookies_a)]),
        b"",
    )
    .await;
    assert_eq!(after_consume.status, StatusCode::BAD_REQUEST);

    // 10. Expired parked handle returns 400 after clock advances past parked_request_lifetime.
    let (expiring_handle, expiring_session, _) = sign_in_as(&routes, "demo").await;
    CONSENT_INSPECT_CLOCK_MS.fetch_add(600_000, Ordering::SeqCst);
    let expired = ask_with(
        &routes,
        Method::GET,
        AUTHORIZE_CONSENT_PATH,
        headers(&[(
            http::header::COOKIE.as_str(),
            &format!("{SESSION_COOKIE}={expiring_session}; {CORRELATOR_COOKIE}={expiring_handle}"),
        )]),
        b"",
    )
    .await;
    assert_eq!(expired.status, StatusCode::BAD_REQUEST);
}
