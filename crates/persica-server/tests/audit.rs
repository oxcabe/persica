//! Structured audit event emission across driving ports.
//!
//! This integration test binary installs a process-wide JSON tracing
//! subscriber so that audit event capture is deterministic under parallel test
//! execution and across async worker threads.

mod support;

use std::io;
use std::sync::{Arc, Mutex};

use http::{Method, StatusCode};
use persica_server::authorize::AUTHORIZE_PATH;
use persica_server::cookie::SESSION_COOKIE;
use persica_server::service::Routes;
use persica_server::token::TOKEN_PATH;
use support::{
    DEMO_PASSWORD, SAMPLE_CLIENT, StubKeys, StubSigner, TempDir, VERIFIER, ask_with,
    authorization_query, build, config_with_origins, cookie_value, epoch, headers,
    location_parameter, set_cookies, sign_in, submit_consent,
};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;

/// Shared buffer that captures JSON tracing lines for this test process.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

/// Writer handle returned to `tracing_subscriber`.
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("capture lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CaptureWriter(Arc::clone(&self.0))
    }
}

/// Builds a route surface with the sample client and fixture principal.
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

#[tokio::test]
async fn driving_ports_emit_structured_audit_events_without_secrets() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(LevelFilter::INFO)
        .with_writer(capture.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("no other subscriber is installed in this test binary");

    let directory = TempDir::new("audit-emission");
    let routes = sample(&directory);

    // 1. Authorization request -> sign-in -> consent -> token exchange.
    let prompt = sign_in(&routes, DEMO_PASSWORD).await;
    assert_eq!(prompt.status, StatusCode::OK);
    let session_cookie = set_cookies(&prompt, SESSION_COOKIE)
        .into_iter()
        .next()
        .map(|value| cookie_value(&value).to_owned())
        .expect("the consent prompt carries a session cookie");

    let granted = submit_consent(&routes, &prompt, "approve").await;
    assert_eq!(granted.status, StatusCode::SEE_OTHER);
    let code = location_parameter(&granted, "code").expect("the redirect carries a code");

    let body = format!(
        "grant_type=authorization_code&code={code}\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &client_id={SAMPLE_CLIENT}&code_verifier={VERIFIER}"
    );
    let exchanged = ask_with(
        &routes,
        Method::POST,
        TOKEN_PATH,
        headers(&[(
            http::header::CONTENT_TYPE.as_str(),
            "application/x-www-form-urlencoded",
        )]),
        body.as_bytes(),
    )
    .await;
    assert_eq!(exchanged.status, StatusCode::OK);

    // 2. Replaying the code must emit `code_replayed`.
    let replayed = ask_with(
        &routes,
        Method::POST,
        TOKEN_PATH,
        headers(&[(
            http::header::CONTENT_TYPE.as_str(),
            "application/x-www-form-urlencoded",
        )]),
        body.as_bytes(),
    )
    .await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);

    // 3. Starting a second authorization request with the live session cookie
    //    must emit `session_resumed`.
    let target = format!("{AUTHORIZE_PATH}?{}", authorization_query());
    let resumed = ask_with(
        &routes,
        Method::GET,
        &target,
        headers(&[(
            http::header::COOKIE.as_str(),
            &format!("{SESSION_COOKIE}={session_cookie}"),
        )]),
        b"",
    )
    .await;
    assert_eq!(resumed.status, StatusCode::OK);

    let raw = String::from_utf8(capture.0.lock().expect("capture lock").clone())
        .expect("UTF-8 tracing output");
    let events: Vec<String> = raw
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|entry| entry["fields"]["event"].as_str().map(str::to_owned))
        .collect();

    for expected in [
        "authorization_request_received",
        "signin_succeeded",
        "consent_granted",
        "code_redeemed",
        "token_issued",
        "code_replayed",
        "session_resumed",
    ] {
        assert!(
            events.iter().any(|event| event == expected),
            "missing audit event {expected} in {events:?}"
        );
    }

    assert!(
        !raw.contains(DEMO_PASSWORD),
        "audit output must never contain passwords"
    );
    assert!(
        !raw.contains(&code),
        "audit output must never contain authorization codes"
    );
    assert!(
        !raw.contains(VERIFIER),
        "audit output must never contain code verifiers"
    );
    assert!(
        !raw.contains(&session_cookie),
        "audit output must never contain session identifiers"
    );
}
