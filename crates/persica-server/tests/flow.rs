//! The consent step and the token endpoint over a socket.

mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::Method;
use http::header::{CONTENT_TYPE, COOKIE, HeaderName, LOCATION, PRAGMA, SET_COOKIE};
use persica_server::authorize::AUTHORIZE_PATH;
use persica_server::config::Config;
use persica_server::introspect::INTROSPECT_PATH;
use persica_server::revoke::REVOKE_PATH;
use persica_server::server::Server;
use persica_server::service::Routes;
use persica_server::token::{
    CACHE_CONTROL as CACHE_CONTROL_VALUE, PRAGMA as PRAGMA_VALUE, TOKEN_PATH,
};
use support::{
    DEMO_PASSWORD, SAMPLE_REDIRECT, SAMPLE_SCOPE, StubKeys, StubSigner, TempDir, VERIFIER,
    authorization_query, build, config_with_origins, epoch, fixture_certificate, tls,
};
use tokio::sync::oneshot;

/// Returns a surface that registers the sample client and the fixture
/// principal.
fn sample(directory: &TempDir) -> (Routes, Config) {
    let verifier = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), support::DEMO_SALT)
        .expect("the fixture verifier mints");
    let path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let config = config_with_origins(&path, true, &[]);
    let signer = Arc::new(StubSigner::working());
    let routes = build(&config, StubKeys::available(), &signer, epoch);
    (routes, config)
}

/// Binds the listener and runs it until the returned sender fires.
async fn start(
    routes: Routes,
    config: &Config,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>, SocketAddr) {
    let mut server = Server::bind(config, tls(), routes)
        .await
        .expect("the loopback address binds");
    server = server.with_drain_timeout(Duration::from_secs(5));
    let address = server.local_addr();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stopped.await;
            })
            .await;
    });
    (stop, task, address)
}

/// Sends one request over the socket and returns the answer.
async fn call(
    address: SocketAddr,
    method: Method,
    path: &str,
    pairs: Vec<(HeaderName, String)>,
    body: Vec<u8>,
) -> persica_testkit::wire::Response {
    let url = format!("https://{address}{path}");
    let mut request = persica_testkit::wire::Request::new(method);
    for (name, value) in pairs {
        request = request.with_header(name, value.parse().expect("a header value"));
    }
    if !body.is_empty() {
        request = request.with_body(body);
    }
    let certificate = fixture_certificate();
    tokio::task::spawn_blocking(move || {
        persica_testkit::wire::send(&url, Some(&certificate), &request)
    })
    .await
    .expect("the client task ends")
    .unwrap_or_else(|error| panic!("the exchange succeeds: {error}"))
}

/// Returns the cookie value of the first `Set-Cookie` header of an answer.
fn cookie(answer: &persica_testkit::wire::Response) -> String {
    let value = answer
        .header(&SET_COOKIE)
        .expect("the answer sets a cookie");
    value
        .split_once(';')
        .map(|(pair, _)| pair.to_owned())
        .unwrap_or_else(|| value.to_owned())
}

/// Returns the parked handle that a page carries in its form.
fn handle(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    text.split_once("name=\"handle\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(handle, _)| handle.to_owned())
        .unwrap_or_else(|| panic!("the page carries a handle: {text}"))
}

/// Returns one decoded query parameter of a `Location` header.
fn parameter(location: &str, name: &str) -> Option<String> {
    let query = location.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| support::decode(value))
    })
}

#[tokio::test]
async fn the_flow_completes_over_a_socket() {
    let directory = TempDir::new("flow-socket");
    let (routes, config) = sample(&directory);
    let (stop, task, address) = start(routes, &config).await;

    // The authorization request asks for the scope, so the endpoint renders the
    // sign-in form and parks the request.
    let form = call(
        address,
        Method::GET,
        &format!("{AUTHORIZE_PATH}?{}", authorization_query()),
        Vec::new(),
        Vec::new(),
    )
    .await;
    assert_eq!(form.status(), 200);
    let parked = handle(form.body());
    let correlator = cookie(&form);
    assert_eq!(correlator, format!("__Host-persica-correlator={parked}"));

    // The sign-in submission renders the consent prompt with a fresh handle.
    let body = format!("handle={parked}&username=demo&password={DEMO_PASSWORD}");
    let prompt = call(
        address,
        Method::POST,
        AUTHORIZE_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (COOKIE, correlator),
        ],
        body.into_bytes(),
    )
    .await;
    assert_eq!(prompt.status(), 200);
    let consent = handle(prompt.body());
    let prompt_text = String::from_utf8_lossy(prompt.body());
    for value in [SAMPLE_SCOPE, "demo"] {
        assert!(prompt_text.contains(value), "the prompt names {value}");
    }
    let fresh = cookie(&prompt);
    assert_eq!(fresh, format!("__Host-persica-correlator={consent}"));

    // The approval answers `303` with a code for the registered redirect.
    let body = format!("handle={consent}&decision=approve");
    let granted = call(
        address,
        Method::POST,
        AUTHORIZE_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (COOKIE, fresh),
        ],
        body.into_bytes(),
    )
    .await;
    assert_eq!(granted.status(), 303);
    let location = granted.header(&LOCATION).expect("a destination").to_owned();
    assert!(location.starts_with(SAMPLE_REDIRECT), "{location}");
    let code = parameter(&location, "code").expect("a code");
    assert_eq!(parameter(&location, "state").as_deref(), Some("state-1"));

    // The exchange answers the token and both cache directives.
    let body = format!(
        "grant_type=authorization_code&code={code}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &client_id=sample-app&code_verifier={VERIFIER}"
    );
    let exchange = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        body.clone().into_bytes(),
    )
    .await;
    assert_eq!(exchange.status(), 200);
    assert_eq!(exchange.content_type(), Some("application/json"));
    assert_eq!(
        exchange.header(&http::header::CACHE_CONTROL),
        Some(CACHE_CONTROL_VALUE)
    );
    assert_eq!(exchange.header(&PRAGMA), Some(PRAGMA_VALUE));
    let token = String::from_utf8_lossy(exchange.body());
    assert!(token.contains("\"token_type\":\"Bearer\""), "{token}");
    let parsed: serde_json::Value =
        serde_json::from_slice(exchange.body()).expect("valid token JSON");
    let rt0 = parsed["refresh_token"]
        .as_str()
        .expect("authorization_code exchange issues a rotating refresh token")
        .to_owned();

    // Rotating the refresh token returns a new access token and refresh token.
    let rotated = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        format!("grant_type=refresh_token&refresh_token={rt0}&client_id=sample-app").into_bytes(),
    )
    .await;
    assert_eq!(rotated.status(), 200);
    let rotated_json: serde_json::Value =
        serde_json::from_slice(rotated.body()).expect("valid rotated JSON");
    let rt1 = rotated_json["refresh_token"]
        .as_str()
        .expect("rotation returns replacement refresh token")
        .to_owned();
    assert_ne!(rt0, rt1);
    assert_ne!(
        parsed["access_token"].as_str(),
        rotated_json["access_token"].as_str()
    );

    // Replaying rt0 revokes the grant so both rt0 and successor rt1 fail.
    let replayed_rt0 = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        format!("grant_type=refresh_token&refresh_token={rt0}&client_id=sample-app").into_bytes(),
    )
    .await;
    assert_eq!(replayed_rt0.status(), 400);
    assert_eq!(
        String::from_utf8_lossy(replayed_rt0.body()),
        "{\"error\":\"invalid_grant\"}"
    );

    let revoked_rt1 = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        format!("grant_type=refresh_token&refresh_token={rt1}&client_id=sample-app").into_bytes(),
    )
    .await;
    assert_eq!(revoked_rt1.status(), 400);
    assert_eq!(
        String::from_utf8_lossy(revoked_rt1.body()),
        "{\"error\":\"invalid_grant\"}"
    );

    // The same code answers `invalid_grant` on a second redemption.
    let replay = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        body.into_bytes(),
    )
    .await;
    assert_eq!(replay.status(), 400);
    assert_eq!(
        String::from_utf8_lossy(replay.body()),
        "{\"error\":\"invalid_grant\"}"
    );

    stop.send(()).expect("the server is still running");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server stops within the timeout")
        .expect("the server task does not panic");
}

#[tokio::test]
async fn revocation_invalidates_a_live_refresh_token_over_a_socket() {
    let directory = TempDir::new("flow-revoke");
    let verifier = carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), support::DEMO_SALT)
        .expect("the fixture verifier mints");
    let path = directory.write("demo.phc", &format!("{verifier}\n"), 0o600);
    let config = config_with_origins(&path, true, &["http://127.0.0.1:5173"]);
    let signer = Arc::new(StubSigner::working());
    let routes = build(&config, StubKeys::available(), &signer, epoch);
    let (stop, task, address) = start(routes, &config).await;

    // Authorize and obtain tokens.
    let form = call(
        address,
        Method::GET,
        &format!("{AUTHORIZE_PATH}?{}", authorization_query()),
        Vec::new(),
        Vec::new(),
    )
    .await;
    let parked = handle(form.body());
    let prompt = call(
        address,
        Method::POST,
        AUTHORIZE_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (COOKIE, cookie(&form)),
        ],
        format!("handle={parked}&username=demo&password={DEMO_PASSWORD}").into_bytes(),
    )
    .await;
    let consent = handle(prompt.body());
    let granted = call(
        address,
        Method::POST,
        AUTHORIZE_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (COOKIE, cookie(&prompt)),
        ],
        format!("handle={consent}&decision=approve").into_bytes(),
    )
    .await;
    let location = granted.header(&LOCATION).expect("location").to_owned();
    let code = parameter(&location, "code").expect("code");
    let exchange = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        format!(
            "grant_type=authorization_code&code={code}\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
             &client_id=sample-app&code_verifier={VERIFIER}"
        )
        .into_bytes(),
    )
    .await;
    assert_eq!(exchange.status(), 200);
    let parsed: serde_json::Value = serde_json::from_slice(exchange.body()).unwrap();
    let rt0 = parsed["refresh_token"].as_str().unwrap().to_owned();

    // Public client calling /oauth2/introspect without an Authorization header receives
    // 400 invalid_client, NO WWW-Authenticate (RFC 6749 section 5.2), and NO CORS header.
    let unauth_introspect = call(
        address,
        Method::POST,
        INTROSPECT_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (http::header::ORIGIN, "http://127.0.0.1:5173".to_owned()),
        ],
        format!("client_id=sample-app&token={rt0}").into_bytes(),
    )
    .await;
    assert_eq!(unauth_introspect.status(), 400);
    assert_eq!(
        String::from_utf8_lossy(unauth_introspect.body()),
        "{\"error\":\"invalid_client\"}"
    );
    assert!(
        unauth_introspect
            .header(&http::header::WWW_AUTHENTICATE)
            .is_none()
    );
    assert!(
        unauth_introspect
            .header(&http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "/oauth2/introspect must never emit CORS headers"
    );

    // Invalid Authorization: Basic on /oauth2/introspect receives 401 + WWW-Authenticate: Basic.
    let bad_basic_introspect = call(
        address,
        Method::POST,
        INTROSPECT_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (
                http::header::AUTHORIZATION,
                "Basic c2FtcGxlLWFwcDp3cm9uZw==".to_owned(),
            ),
            (http::header::ORIGIN, "http://127.0.0.1:5173".to_owned()),
        ],
        format!("token={rt0}").into_bytes(),
    )
    .await;
    assert_eq!(bad_basic_introspect.status(), 401);
    assert_eq!(
        bad_basic_introspect.header(&http::header::WWW_AUTHENTICATE),
        Some("Basic realm=\"persica\"")
    );
    assert!(
        bad_basic_introspect
            .header(&http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "/oauth2/introspect must never emit CORS headers"
    );

    // Revoke with registered CORS Origin header; verify 200 empty body + ACAO.
    let revoked = call(
        address,
        Method::POST,
        REVOKE_PATH,
        vec![
            (CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned()),
            (http::header::ORIGIN, "http://127.0.0.1:5173".to_owned()),
        ],
        format!("client_id=sample-app&token={rt0}").into_bytes(),
    )
    .await;
    assert_eq!(revoked.status(), 200);
    assert!(revoked.body().is_empty());
    assert_eq!(
        revoked.header(&http::header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some("http://127.0.0.1:5173")
    );

    // Refreshing the revoked token fails immediately with 400 invalid_grant.
    let after = call(
        address,
        Method::POST,
        TOKEN_PATH,
        vec![(CONTENT_TYPE, "application/x-www-form-urlencoded".to_owned())],
        format!("grant_type=refresh_token&refresh_token={rt0}&client_id=sample-app").into_bytes(),
    )
    .await;
    assert_eq!(after.status(), 400);
    assert_eq!(
        String::from_utf8_lossy(after.body()),
        "{\"error\":\"invalid_grant\"}"
    );

    stop.send(()).expect("stop");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("timeout")
        .expect("join");
}
